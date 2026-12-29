// Divides the partitions of tables over the servers of a cluster, copies them to other servers
// while they are in use, and reads rows that only other servers have.

#include "cluster_parts.hpp"
#include "statement_context.hpp"

#include <algorithm>
#include <utility>

namespace ugarit::dbms::cluster {

using namespace std::chrono_literals;
using framework::MvccRow;
using framework::MvccTransaction;
using framework::RaftRole;
using framework::StatusDetail;

namespace {

constexpr std::size_t answer_bytes = std::size_t{4} << 20U;
constexpr std::size_t chunk_bytes = std::size_t{1} << 20U;
constexpr std::size_t chunk_rows = 1024U;
constexpr std::size_t idle_connections = 16U; // To each server
constexpr auto read_limit = 10s;
constexpr auto gone_limit = 30s; // After that, another server gets the partition.

Status error(ugarit_status_t code, std::string text) { return Status::Error(code, StatusDetail::NONE, std::move(text)); }

bool busy(const Status &status) { return status.code == UGARIT_ERR_WRITE_BUSY || status.code == UGARIT_ERR_STALE_SNAPSHOT; }

std::string plain_name(const std::string &raft_name) { return raft_name.substr(0U, raft_name.find('#')); }

framework::PageValue shared(std::vector<std::uint8_t> bytes) { return std::make_shared<const std::vector<std::uint8_t>>(std::move(bytes)); }

} // namespace

// ---- Rows of other servers -------------------------------------------------------

std::vector<Member> Cluster::order_holders(const std::vector<std::string> &servers, std::uint64_t snapshot, std::size_t *answering) {
    std::vector<std::pair<int, Member>> known;
    const auto turn = static_cast<std::size_t>(next_holder_++);
    const std::lock_guard lock(mu_);
    const auto now = Clock::now();
    for (std::size_t i = 0; i < servers.size(); ++i) {
        const auto &server = servers[(i + turn) % servers.size()];
        const auto member = std::find_if(members_.begin(), members_.end(), [&](const auto &m) { return m.raft_name() == server; });
        if (member == members_.end()) continue;
        int rank = 1; // Tried first when it is known to have this snapshot, and last when it does not answer
        if (raft_->role() == RaftRole::Main) {
            for (const auto &peer : peers_) {
                if (peer->stop || peer->raft_name != server) continue;
                if (now - peer->contact > 2 * config_.election_time || peer->copying || peer->needs_copy) rank = 2;
                else if (peer->applied >= snapshot) rank = 0;
            }
        } else {
            for (const auto &info : list_) {
                if (info.name != member->name) continue;
                if (info.role == "main" || info.state == "ready") rank = 0;
                else if (info.state != "catches up") rank = 2;
            }
        }
        known.emplace_back(rank, *member);
    }
    std::stable_sort(known.begin(), known.end(), [](const auto &a, const auto &b) { return a.first < b.first; });
    if (answering != nullptr) *answering = static_cast<std::size_t>(std::count_if(known.begin(), known.end(), [](const auto &one) { return one.first < 2; }));
    std::vector<Member> out;
    for (auto &[_, member] : known) out.push_back(std::move(member));
    return out;
}

Status Cluster::ask_holder(const Member &to, Kind kind, std::string_view body, std::chrono::milliseconds limit, std::string &answer) {
    std::unique_ptr<framework::net::Connection> connection;
    auto status = ask_with(to, kind, body, limit, answer, connection);
    if (status.ok()) give_back(to, std::move(connection));
    return status;
}

void Cluster::give_back(const Member &to, std::unique_ptr<framework::net::Connection> connection) {
    const std::lock_guard lock(pool_mu_);
    auto &idle = pool_[to.raft_name()];
    if (idle.size() < idle_connections && !stop_) idle.push_back(std::move(connection));
}

Status Cluster::ask_with(const Member &to, Kind kind, std::string_view body, std::chrono::milliseconds limit, std::string &answer, std::unique_ptr<framework::net::Connection> &out) {
    const auto name = to.raft_name();
    for (;;) {
        std::unique_ptr<framework::net::Connection> connection;
        {
            const std::lock_guard lock(pool_mu_);
            auto &idle = pool_[name];
            if (!idle.empty()) {
                connection = std::move(idle.back());
                idle.pop_back();
            }
        }
        if (connection && !reaches(to.name)) connection.reset();
        const bool used = connection != nullptr;
        auto status = Status::Ok();
        if (!used) {
            Member found;
            status = open_connection(to, 3s, false, connection, found);
            if (status.ok() && found.id != to.id) status = error(UGARIT_ERR_IO, "The server " + to.name + ": has a new data folder");
        }
        if (status.ok()) status = call(*connection, kind, body, limit, answer);
        if (status.ok()) {
            out = std::move(connection);
            return status;
        }
        // The other server may have closed a connection that was idle.
        if (!used || !statement_limits.check_now().ok() || stop_) return status;
    }
}

Status Cluster::read_rows(const std::vector<std::string> &servers, std::uint64_t snapshot, std::string_view start, bool after, std::string_view end,
                          std::size_t limit, std::vector<framework::Placement::Row> *out_rows, bool *out_done) {
    Writer body;
    body.number(snapshot).text(start).yes(after).text(end).number(limit);
    std::string why;
    ugarit_status_t code = UGARIT_ERR_IO;
    for (const auto &holder : order_holders(servers, snapshot)) {
        std::string answer;
        auto status = ask_holder(holder, Kind::Read, body.out, read_limit + 5s, answer);
        if (const auto own = statement_limits.check_now(); !own.ok()) return own;
        if (status.ok()) {
            Reader in{answer};
            const auto got = static_cast<ugarit_status_t>(in.number());
            const auto message = in.text();
            const bool done = in.yes();
            std::vector<framework::Placement::Row> rows;
            for (auto count = in.number(); count > 0U && in.good; --count) {
                auto &row = rows.emplace_back();
                row.key = in.text();
                const auto value = in.view();
                row.value = shared({value.begin(), value.end()});
            }
            if (!in.ended()) {
                status = error(UGARIT_ERR_IO, "The server " + holder.name + " has sent an answer that cannot be read");
            } else if (got == UGARIT_OK) {
                std::move(rows.begin(), rows.end(), std::back_inserter(*out_rows));
                *out_done = done;
                return status;
            } else {
                status = error(got, message);
            }
        }
        if (busy(status)) code = status.code; // Trying the statement again can help.
        why += (why.empty() ? "" : ". ") + status.message;
    }
    if (busy(Status::Error(code, StatusDetail::NONE, {}))) return error(code, why);
    return error(code, only_on(servers, why));
}

std::string only_on(const std::vector<std::string> &servers, const std::string &why) {
    std::string names;
    for (const auto &server : servers) names += (names.empty() ? "" : ", ") + plain_name(server);
    return "Some rows of this table are only on " + names + (why.empty() ? ", which the cluster does not have any more" : ". " + why);
}

std::string Cluster::serve_read(std::string_view body) {
    Reader in{body};
    const auto snapshot = in.number();
    auto start = in.text();
    bool after = in.yes();
    const auto end = in.text();
    const auto limit = in.number();
    if (!in.ended()) return {};
    auto &store = *host_.store;
    const auto until = Clock::now() + read_limit;
    while (store.committed_ts() < snapshot && !stop_ && Clock::now() < until) {
        std::unique_lock lock(mu_);
        (void)changed_.wait_for(lock, 5ms, [&] { return store.committed_ts() >= snapshot || stop_; });
    }
    Snapshot of(*this);
    auto status = store.committed_ts() >= snapshot ? store.begin_at(&of.tx, snapshot)
                                                   : error(UGARIT_ERR_WRITE_BUSY, "The server " + config_.name + " does not have the newest transactions yet");
    const auto copies = copies_.load();
    std::vector<MvccRow> rows;
    std::size_t bytes = 0;
    bool done = false;
    while (status.ok() && !done && rows.size() < limit && bytes < answer_bytes) {
        std::vector<MvccRow> page;
        const auto count = std::min<std::size_t>(limit - rows.size(), 32U);
        status = store.scan_page(of.tx, start, after, end, count, &page);
        done = page.size() < count;
        for (auto &row : page) {
            bytes += row.key.size() + row.value.size();
            rows.push_back(std::move(row));
        }
        if (!rows.empty()) start = rows.back().key;
        after = true;
    }
    // Meanwhile a copy of everything can have taken the place of the data.
    if (status.ok() && copies != copies_.load()) status = error(UGARIT_ERR_STALE_SNAPSHOT, "The server " + config_.name + " got a new copy of the data. Retry the transaction");
    if (!status.ok()) rows.clear();
    Writer out;
    out.number(static_cast<std::uint64_t>(status.code)).text(status.message).yes(done).number(rows.size());
    for (const auto &row : rows) out.text(row.key).bytes(row.value);
    return std::move(out.out);
}

// ---- Old snapshots ----------------------------------------------------------------

// The oldest one that a server uses. All servers keep the versions for it, because its rows can be anywhere.
std::uint64_t Cluster::oldest_locked(Clock::time_point now) const {
    if (!host_.places->divides()) return 0U;
    auto oldest = host_.store->oldest_snapshot();
    for (const auto &peer : peers_) {
        if (peer->stop || peer->member.id.empty() || now - std::max(peer->contact, peer->begun) > 60s) continue;
        if (peer->oldest == 0U) return hold_; // The main server before this one knew it.
        oldest = std::min(oldest, peer->oldest);
    }
    return std::max(oldest, hold_);
}

void Cluster::hold_locked(std::uint64_t snapshot) {
    // It also goes on to remove from memory what is no longer needed.
    if (snapshot != 0U || hold_ != 0U) host_.store->hold(snapshot);
    if (snapshot == hold_) return;
    hold_ = snapshot;
    if (snapshot != 0U) host_.places->forget(std::min(snapshot, host_.store->oldest_snapshot()));
}

// The first entry that a server with rows of its own can still need. It could not get a copy of them.
std::uint64_t Cluster::needed_by_holders_locked() const {
    if (!host_.places->divides()) return 0U;
    const auto placed = host_.places->newest();
    std::uint64_t needed = 0;
    for (const auto &peer : peers_) {
        if (peer->stop) continue;
        const bool holds = std::any_of(placed->tables.begin(), placed->tables.end(), [&](const auto &t) {
            return std::any_of(t.second.partitions.begin(), t.second.partitions.end(), [&](const auto &p) { return p.second.stored(peer->raft_name); });
        });
        if (!holds) continue;
        const auto stored = raft_->stored_by(peer->raft_name);
        const auto next = stored != 0U ? stored : std::max<std::uint64_t>(needed_, 1U);
        needed = needed == 0U ? next : std::min(needed, next);
    }
    return needed;
}

// ---- Who keeps which partition --------------------------------------------------------

struct Cluster::Plan {
    struct Server {
        std::string name, raft;
        bool leaving = false;
        bool ready = false; // Has all the data that it should, and answers
        bool gone = false;  // Has not answered for long
    };
    std::vector<Server> servers;
    std::vector<DividedTable> tables;
    std::shared_ptr<const Placed> placed;
    std::map<std::string, std::size_t> all; // How many partitions a server has

    [[nodiscard]] const Server *find(std::string_view raft) const {
        const auto it = std::find_if(servers.begin(), servers.end(), [&](const auto &s) { return s.raft == raft; });
        return it == servers.end() ? nullptr : &*it;
    }
    [[nodiscard]] static const std::vector<std::string> &names(const DividedTable &table, std::uint32_t partition) {
        const auto fixed = table.rule.fixed.find(partition);
        return fixed == table.rule.fixed.end() ? table.rule.servers : fixed->second;
    }
    [[nodiscard]] static bool allowed(const Server &server, const std::vector<std::string> &names) {
        return !server.leaving && (names.empty() || std::find(names.begin(), names.end(), server.name) != names.end());
    }
    [[nodiscard]] std::size_t wanted(const DividedTable &table, std::uint32_t partition) const {
        const auto &of = names(table, partition);
        const auto count = static_cast<std::size_t>(std::count_if(servers.begin(), servers.end(), [&](const auto &s) { return allowed(s, of); }));
        if (table.rule.fixed.contains(partition) || table.rule.copies == 0U) return count;
        return std::min<std::size_t>(count, table.rule.copies);
    }
};

void Cluster::list_servers(Plan &plan) const {
    const std::lock_guard lock(mu_);
    const auto now = Clock::now();
    for (const auto &m : members_) {
        if (m.id.empty()) continue;
        Plan::Server server{m.name, m.raft_name(), m.leaving, m.name == config_.name, false};
        for (const auto &peer : peers_) {
            if (peer->stop || peer->raft_name != server.raft) continue;
            server.ready = now - peer->contact < 2 * config_.election_time && !peer->copying && !peer->needs_copy && peer->applied != 0U;
            server.gone = now - std::max(peer->contact, peer->begun) > gone_limit;
        }
        plan.servers.push_back(std::move(server));
    }
}

Status Cluster::change_places(std::uint64_t term, const std::function<Status(MvccTransaction &)> &change) {
    if (writable_term() != term) return error(UGARIT_ERR_READ_ONLY, "This is not the main server any more");
    MvccTransaction tx;
    ++place_changes_;
    auto status = host_.store->begin(&tx);
    if (status.ok()) status = change(tx);
    if (status.ok()) status = host_.store->commit(tx);
    if (tx.is_active()) host_.store->abort(tx);
    ++place_changes_;
    return status;
}

void Cluster::balance() {
    while (!stop_) {
        const auto begin = Clock::now();
        bool again = false;
        if (const auto term = writable_term(); term != 0U) {
            const auto status = balance_step(term, again);
            const std::lock_guard lock(mu_);
            if (!busy(status)) balance_problem_ = status.ok() || writable_term() != term ? std::string() : status.message;
        }
        // Statements need the log and the disk too.
        const auto pause = again ? std::max<Clock::duration>((Clock::now() - begin) / 4, 1ms) : std::min<Clock::duration>(config_.election_time / 4, 500ms);
        std::unique_lock lock(mu_);
        const auto until = Clock::now() + pause;
        while (!stop_ && Clock::now() < until) (void)changed_.wait_until(lock, until);
    }
}

Status Cluster::balance_step(std::uint64_t term, bool &again) {
    MvccTransaction tx;
    auto &store = *host_.store;
    Plan plan;
    std::vector<MvccRow> moving;
    auto status = store.begin(&tx);
    if (status.ok()) status = store.scan_prefix(tx, moving_root, &moving);
    if (status.ok()) status = host_.divided_tables(tx, plan.tables);
    if (status.ok()) plan.placed = host_.places->at(tx.snapshot_ts());
    if (tx.is_active()) store.abort(tx);
    if (!status.ok()) return status;
    list_servers(plan);
    if (!moving.empty()) return go_on_moving(term, plan, moving.front(), again);
    status = let_servers_leave(plan);
    if (!status.ok() || (plan.tables.empty() && !plan.placed->divides())) return status;
    for (const auto &[_, table] : plan.placed->tables) {
        for (const auto &[number, place] : table.partitions) {
            for (const auto &server : place.complete) ++plan.all[server];
        }
    }
    status = drop_spoiled(term, plan, again);
    if (!status.ok() || again) return status;
    std::string waits;
    for (const auto &table : plan.tables) {
        status = place_table(term, plan, table, waits, again);
        if (!status.ok() || again) return status;
    }
    status = forget_dropped(term, plan, again);
    return waits.empty() ? status : error(UGARIT_ERR_IO, waits);
}

// A server that leaves the cluster stays until it has no rows that others need.
Status Cluster::let_servers_leave(const Plan &plan) {
    for (const auto &server : plan.servers) {
        if (!server.leaving) continue;
        const bool holds = std::any_of(plan.placed->tables.begin(), plan.placed->tables.end(), [&](const auto &t) {
            return std::any_of(t.second.partitions.begin(), t.second.partitions.end(), [&](const auto &p) { return p.second.stored(server.raft); });
        });
        if (holds) continue;
        return change_members([&](std::vector<Member> &members) {
            std::erase_if(members, [&](const auto &m) { return m.raft_name() == server.raft && m.leaving; });
            return Status::Ok();
        });
    }
    return Status::Ok();
}

// Servers whose rows of a partition differ from the others' get them again.
Status Cluster::drop_spoiled(std::uint64_t term, const Plan &plan, bool &again) {
    std::vector<Spoiled> spoiled;
    {
        const std::lock_guard lock(mu_);
        spoiled.swap(spoiled_);
    }
    for (const auto &bad : spoiled) {
        const auto *place = plan.placed->find(bad.table, bad.partition);
        if (place == nullptr || !place->has(bad.server) || place->complete.size() < 2U) continue;
        auto next = *place;
        std::erase(next.complete, bad.server);
        const auto status = change_places(term, [&](auto &tx) { return host_.store->put(tx, place_key(bad.table, bad.partition), encode_place(next)); });
        if (!status.ok()) return status;
        again = true;
    }
    return Status::Ok();
}

Status Cluster::place_table(std::uint64_t term, Plan &plan, const DividedTable &table, std::string &waits, bool &again) {
    auto &store = *host_.store;
    std::map<std::string, std::size_t> own;
    const auto known = plan.placed->tables.find(table.id);
    const Placed::Table none;
    const auto &places = known == plan.placed->tables.end() ? none : known->second;
    for (const auto &[number, place] : places.partitions) {
        for (const auto &server : place.complete) ++own[server];
    }
    const auto load = [&](const std::string &raft) { return std::pair{own[raft], plan.all[raft]}; };
    std::vector<std::pair<std::uint32_t, std::optional<Place>>> changes; // Without copying anything
    struct Copy {
        std::uint32_t partition;
        std::string to;
    };
    std::optional<Copy> copy;
    // The server with the fewest partitions that may have this one and does not
    const auto choose = [&](std::uint32_t partition, const Place &place) -> const Plan::Server * {
        const Plan::Server *best = nullptr;
        for (const auto &server : plan.servers) {
            if (!server.ready || place.has(server.raft) || !Plan::allowed(server, Plan::names(table, partition))) continue;
            if (best == nullptr || load(server.raft) < load(best->raft)) best = &server;
        }
        return best;
    };
    const bool everywhere = table.rule.copies == 0U && table.rule.servers.empty();
    for (const auto number : table.partitions) {
        const auto found = places.partitions.find(number);
        const bool all = everywhere && !table.rule.fixed.contains(number);
        const auto want = plan.wanted(table, number);
        if (want == 0U) {
            if (waits.empty()) waits = "None of the servers that the table " + table.name + " is allowed on is in the cluster";
            continue;
        }
        if (found == places.partitions.end()) { // On all servers until now
            if (all) continue;
            Place place;
            while (place.complete.size() < want) {
                const auto *server = choose(number, place);
                if (server == nullptr) break;
                place.complete.push_back(server->raft);
                ++own[server->raft];
                ++plan.all[server->raft];
            }
            if (!place.complete.empty()) changes.emplace_back(number, std::move(place));
            continue;
        }
        const auto &place = found->second;
        if (all && std::all_of(plan.servers.begin(), plan.servers.end(), [&](const auto &s) { return place.has(s.raft); })) {
            changes.emplace_back(number, std::nullopt);
            continue;
        }
        // Good ones may have it and are in the cluster. The others stay as long as they are needed.
        std::vector<std::string> good, others;
        for (const auto &raft : place.complete) {
            const auto *server = plan.find(raft);
            if (server != nullptr && Plan::allowed(*server, Plan::names(table, number))) good.push_back(raft);
            else if (server != nullptr) others.push_back(raft);
        }
        if (good.empty() && others.empty()) {
            if (waits.empty()) waits = "The rows of partition " + std::to_string(number) + " of the table " + table.name + " are only on a server that the cluster does not have any more";
            continue;
        }
        Place next;
        next.complete = good;
        if (good.size() < want) {
            next.complete.insert(next.complete.end(), others.begin(), others.end());
            if (!copy) {
                if (const auto *server = choose(number, place)) copy = Copy{number, server->raft};
            }
        }
        while (next.complete.size() > want && good.size() >= want) {
            const auto most = std::max_element(next.complete.begin(), next.complete.end(), [&](const auto &a, const auto &b) { return load(a) < load(b); });
            --own[*most];
            --plan.all[*most];
            next.complete.erase(most);
        }
        if (next.complete != place.complete) changes.emplace_back(number, std::move(next));
    }
    if (!changes.empty()) {
        again = true;
        // No server joins while everything is made to be on all of them.
        std::unique_lock members(members_mu_, std::defer_lock);
        if (std::any_of(changes.begin(), changes.end(), [](const auto &c) { return !c.second; })) {
            members.lock();
            Plan now;
            list_servers(now);
            if (now.servers.size() != plan.servers.size()) return Status::Ok();
        }
        return change_places(term, [&](MvccTransaction &tx) {
            // The table can be gone since then.
            bool found = false;
            std::vector<std::uint8_t> ignored;
            auto status = store.get(tx, rule_key(table.id), &found, &ignored);
            for (const auto &[number, place] : changes) {
                if (!status.ok() || !found) break;
                status = place ? store.put(tx, place_key(table.id, number), encode_place(*place)) : store.del(tx, place_key(table.id, number));
            }
            return status;
        });
    }
    if (!copy) {
        // As many partitions on each server, or one more
        const Plan::Server *least = nullptr, *most = nullptr;
        for (const auto &server : plan.servers) {
            if (!Plan::allowed(server, table.rule.servers)) continue;
            if (server.ready && (least == nullptr || load(server.raft) < load(least->raft))) least = &server;
            if (most == nullptr || load(server.raft) > load(most->raft)) most = &server;
        }
        if (least != nullptr && most != nullptr && own[most->raft] >= own[least->raft] + 2U) {
            for (const auto &[number, place] : places.partitions) {
                if (table.rule.fixed.contains(number) || !place.has(most->raft) || place.has(least->raft)) continue;
                copy = Copy{number, least->raft};
                break;
            }
        }
    }
    if (!copy) return Status::Ok();
    return begin_moving(term, plan, table.id, copy->partition, copy->to, again);
}

Status Cluster::begin_moving(std::uint64_t term, const Plan &plan, std::uint64_t table, std::uint32_t partition, const std::string &to, bool &again) {
    // Rows that it had long ago would come back.
    bool clean = false;
    if (to == host_.places->self()) {
        clean = is_clean(table, partition, true);
    } else {
        std::optional<Member> member;
        {
            const std::lock_guard lock(mu_);
            for (const auto &m : members_) {
                if (m.raft_name() == to) member = m;
            }
        }
        if (!member) return Status::Ok();
        std::string answer;
        const auto status = ask_holder(*member, Kind::Clean, Writer{}.number(table).number(partition).yes(true).out, read_limit, answer);
        if (!status.ok()) return status;
        clean = Reader{answer}.yes();
    }
    if (!clean) return Status::Ok(); // Its next checkpoint removes them.
    auto place = *plan.placed->find(table, partition);
    place.coming = to;
    again = true;
    return change_places(term, [&](MvccTransaction &tx) {
        auto status = host_.store->put(tx, place_key(table, partition), encode_place(place));
        return status.ok() ? host_.store->put(tx, moving_key(table, partition), encode_moving({to, 0U, {}, false})) : status;
    });
}

// Nothing is left of the rows, also not in the log that a start reads again. Without a partition, of the whole table
bool Cluster::is_clean(std::uint64_t table, std::optional<std::uint32_t> partition, bool hurry) {
    const auto placed = host_.places->newest();
    if (partition) {
        if (const auto *place = placed->find(table, *partition); place == nullptr || place->stored(host_.places->self())) return false;
    } else if (const auto found = placed->tables.find(table); found == placed->tables.end() || !found->second.dropped) {
        return false;
    }
    for (const auto &range : partition ? key_ranges(table, *partition) : key_ranges(table)) {
        bool found = false;
        if (!host_.store->has_any(range.begin, range.end, &found).ok()) return false;
        if (!found) continue;
        if (hurry) clean_wanted_ = true;
        return false;
    }
    return true;
}

// Once no server has anything left of a table that was dropped, nobody needs to know about it.
Status Cluster::forget_dropped(std::uint64_t term, const Plan &plan, bool &again) {
    const auto now = Clock::now();
    if (now < next_forget_) return Status::Ok();
    next_forget_ = now + 10s;
    std::vector<Member> members;
    {
        const std::lock_guard lock(mu_);
        members = members_;
    }
    const auto all_clean = [&](std::uint64_t id, std::optional<std::uint32_t> partition) {
        return std::all_of(members.begin(), members.end(), [&](const auto &m) {
            if (m.id.empty()) return true;
            if (m.name == config_.name) return is_clean(id, partition, false);
            std::string answer;
            const auto body = Writer{}.number(id).number(partition ? *partition : ~std::uint64_t{0}).yes(false).out;
            return ask_holder(m, Kind::Clean, body, 2s, answer).ok() && Reader{answer}.yes();
        });
    };
    std::vector<std::string> keys;
    for (const auto &[id, table] : plan.placed->tables) {
        if (table.dropped && all_clean(id, std::nullopt)) keys.push_back(dropped_key(id));
        for (const auto &[number, place] : table.partitions) {
            if (place.nowhere() && all_clean(id, number)) keys.push_back(place_key(id, number));
        }
        if (keys.size() >= 100U || Clock::now() > now + 5s) break;
    }
    if (keys.empty()) return Status::Ok();
    again = true;
    return change_places(term, [&](MvccTransaction &tx) {
        auto status = Status::Ok();
        for (const auto &key : keys) {
            if (status.ok()) status = host_.store->del(tx, key);
        }
        return status;
    });
}

Status Cluster::go_on_moving(std::uint64_t term, const Plan &plan, const MvccRow &row, bool &again) {
    auto &store = *host_.store;
    Moving moving;
    auto rest = std::string_view(row.key).substr(moving_root.size());
    const auto slash = rest.find('/');
    if (!decode_moving(row.value, moving) || slash == std::string_view::npos || rest.size() != slash + 5U) return error(UGARIT_ERR_CORRUPTION, "What says which rows are copied to another server is damaged");
    const auto table = std::strtoull(std::string(rest.substr(0U, slash)).c_str(), nullptr, 10);
    std::uint32_t partition = 0;
    for (const char c : rest.substr(slash + 1U)) partition = partition << 8U | static_cast<std::uint8_t>(c);
    const auto place_at = place_key(table, partition);

    const auto *place = plan.placed->find(table, partition);
    const auto *server = plan.find(moving.to);
    const bool dropped = std::none_of(plan.tables.begin(), plan.tables.end(), [&](const auto &t) { return t.id == table; });
    const bool ends = place == nullptr || place->coming != moving.to || dropped || server == nullptr || server->leaving || server->gone;
    if (ends) {
        again = true;
        return change_places(term, [&](MvccTransaction &tx) {
            auto status = store.del(tx, row.key);
            if (!status.ok() || place == nullptr || place->coming != moving.to) return status;
            auto next = *place;
            next.coming.clear();
            return store.put(tx, place_at, encode_place(next));
        });
    }
    if (!server->ready) return error(UGARIT_ERR_IO, "A partition is being copied to the server " + server->name + ", which does not answer");

    const auto ranges = key_ranges(table, partition);
    const auto status = change_places(term, [&](MvccTransaction &tx) -> Status {
        bool found = false;
        std::vector<std::uint8_t> bytes;
        auto st = store.get(tx, row.key, &found, &bytes);
        if (!st.ok() || !found || bytes != row.value) return st; // Changed meanwhile
        std::size_t size = 0, count = 0;
        while (moving.range < ranges.size() && size < chunk_bytes && count < chunk_rows) {
            const auto &range = ranges[static_cast<std::size_t>(moving.range)];
            std::vector<MvccRow> rows;
            st = store.scan_page(tx, moving.after.empty() ? range.begin : moving.after, !moving.after.empty(), range.end, 32U, &rows);
            if (!st.ok()) return st;
            for (auto &one : rows) {
                size += one.key.size() + one.value.size();
                ++count;
                st = store.put(tx, one.key, one.value);
                if (!st.ok()) return st;
                moving.after = std::move(one.key);
            }
            if (rows.size() < 32U) {
                ++moving.range;
                moving.after.clear();
            }
        }
        if (count != 0U) {
            moving.brings = true;
            return store.put(tx, row.key, encode_moving(moving));
        }
        st = store.get(tx, place_at, &found, &bytes);
        Place next;
        if (!st.ok() || !found || !decode_place(bytes, next) || next.coming != moving.to) return st;
        next.complete.push_back(std::exchange(next.coming, {}));
        st = store.put(tx, place_at, encode_place(next));
        return st.ok() ? store.del(tx, row.key) : st;
    });
    again = status.ok();
    return status;
}

// ---- Commands --------------------------------------------------------------------------

// Whether the server can be taken off the list at once. If it has rows that others need, it gives them away first.
Status Cluster::prepare_to_leave(const std::string &name, bool lose_rows, bool &at_once) {
    at_once = true;
    Plan plan;
    MvccTransaction tx;
    auto status = host_.store->begin(&tx);
    if (status.ok()) status = host_.divided_tables(tx, plan.tables);
    if (tx.is_active()) host_.store->abort(tx);
    if (!status.ok() || lose_rows) return status;
    plan.placed = host_.places->newest();
    list_servers(plan);
    const auto server = std::find_if(plan.servers.begin(), plan.servers.end(), [&](const auto &s) { return s.name == name; });
    if (server == plan.servers.end()) return status;
    for (const auto &table : plan.tables) {
        const auto places = plan.placed->tables.find(table.id);
        if (places == plan.placed->tables.end()) continue;
        for (const auto &[number, place] : places->second.partitions) {
            if (!place.has(server->raft)) continue;
            const bool other = std::any_of(place.complete.begin(), place.complete.end(), [&](const auto &raft) { return raft != server->raft && plan.find(raft) != nullptr; });
            if (!server->ready) {
                if (!other) {
                    return error(UGARIT_ERR_INVALID_ARG, "Some rows of the table " + table.name + " are only on the server " + name + ", which does not answer. Start it again first. "
                                                         "If it never comes back, --lose-rows removes it, and these rows are lost");
                }
                continue;
            }
            const auto &names = Plan::names(table, number);
            const bool can_move = std::any_of(plan.servers.begin(), plan.servers.end(), [&](const auto &s) { return s.name != name && Plan::allowed(s, names); });
            if (!can_move) return error(UGARIT_ERR_INVALID_ARG, "The table " + table.name + " has rows that may only be on the server " + name + ". Change that first, with ALTER TABLE");
            at_once = false;
        }
    }
    return status;
}

} // namespace ugarit::dbms::cluster
