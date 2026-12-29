#include "cluster_parts.hpp"

#include "ugarit/framework/crypto_openssl.h"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <set>
#include <system_error>
#include <utility>

namespace ugarit::dbms::cluster {

using namespace std::chrono_literals;
using framework::LogEntry;
using framework::LogEntryPtr;
using framework::Raft;
using framework::RaftRole;
using framework::StatusDetail;

namespace {

constexpr std::uint64_t protocol = 2U;
constexpr std::size_t part_bytes = std::size_t{1} << 20U;
constexpr std::uint64_t most_bytes = std::uint64_t{1} << 40U; // Of a message, which holds at least one whole transaction
constexpr std::uint64_t most_hello = 65536U;
constexpr std::size_t most_visitors = 1024U;
constexpr auto handshake_limit = 5s;

Status error(ugarit_status_t code, std::string text) { return Status::Error(code, StatusDetail::NONE, std::move(text)); }
Status wrong_message() { return error(UGARIT_ERR_IO, "Another server of the cluster has sent a message that cannot be read"); }

// Slow lines get enough time for large messages.
std::chrono::milliseconds time_for(std::uint64_t bytes) { return 10s + std::chrono::milliseconds(bytes / 256U); }

Status send(framework::net::Connection &connection, Kind kind, std::string_view body) {
    Writer head;
    head.number(body.size() + 1U);
    head.out.push_back(static_cast<char>(kind));
    if (body.size() <= part_bytes) return connection.send(head.out.append(body));
    const auto status = connection.send(head.out);
    return status.ok() ? connection.send(body) : status;
}

Status receive(framework::net::Connection &connection, Kind &kind, std::string &body, std::uint64_t most, bool extend) {
    std::string head;
    auto status = connection.receive(9U, head);
    if (!status.ok()) return status;
    const auto size = Reader{std::string_view(head).substr(0, 8U)}.number();
    if (size == 0U || size > most) return wrong_message();
    kind = static_cast<Kind>(head[8]);
    if (extend) connection.extend(time_for(size));
    return connection.receive(static_cast<std::size_t>(size - 1U), body);
}

} // namespace

Status call(framework::net::Connection &connection, Kind kind, std::string_view body, std::chrono::milliseconds limit, std::string &answer) {
    connection.extend(limit);
    auto status = send(connection, kind, body);
    Kind got{};
    if (status.ok()) status = receive(connection, got, answer, most_bytes, false);
    if (status.ok() && got != kind) status = wrong_message();
    return status;
}

namespace {

std::string hex(const std::uint8_t *data, std::size_t size) {
    constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (std::size_t i = 0; i < size; ++i) {
        out.push_back(digits[data[i] >> 4U]);
        out.push_back(digits[data[i] & 15U]);
    }
    return out;
}

// Of everything that a snapshot has
class RowSum {
public:
    RowSum() { good_ = ugarit_sha256_init(&context_) == UGARIT_OK; }
    ~RowSum() { ugarit_sha256_free(context_); }
    RowSum(const RowSum &) = delete;
    RowSum &operator=(const RowSum &) = delete;

    void add(std::string_view key, const std::uint8_t *value, std::size_t size) {
        Writer sizes;
        sizes.number(key.size()).number(size);
        put(sizes.out.data(), sizes.out.size());
        put(key.data(), key.size());
        put(value, size);
        ++rows;
    }
    // Empty after a failure
    [[nodiscard]] std::string finish() {
        std::array<std::uint8_t, 32> sum{};
        good_ = good_ && ugarit_sha256_final(context_, sum.data()) == UGARIT_OK;
        return good_ ? hex(sum.data(), sum.size()) : std::string();
    }

    std::uint64_t rows = 0;

private:
    void put(const void *data, std::size_t size) {
        good_ = good_ && (size == 0U || ugarit_sha256_update(context_, static_cast<const std::uint8_t *>(data), size) == UGARIT_OK);
    }

    ugarit_sha256_ctx_t *context_ = nullptr;
    bool good_ = false;
};

void write_servers(Writer &out, const std::vector<ServerInfo> &servers) {
    out.number(servers.size());
    for (const auto &s : servers) {
        out.text(s.name).text(s.role).text(s.state).text(s.address).text(s.client_address).yes(s.votes).number(s.applied_index).number(static_cast<std::uint64_t>(s.delay_ms)).number(static_cast<std::uint64_t>(s.running));
    }
}

std::vector<ServerInfo> read_servers(Reader &in) {
    std::vector<ServerInfo> out;
    for (auto count = in.number(); count > 0U && in.good; --count) {
        ServerInfo s;
        s.name = in.text();
        s.role = in.text();
        s.state = in.text();
        s.address = in.text();
        s.client_address = in.text();
        s.votes = in.yes();
        s.applied_index = in.number();
        s.delay_ms = static_cast<std::int64_t>(in.number());
        s.running = static_cast<std::int64_t>(in.number());
        out.push_back(std::move(s));
    }
    return out;
}

bool valid_name(std::string_view name) {
    return !name.empty() && name.size() <= 63U && std::all_of(name.begin(), name.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
    });
}

Status valid_address(const std::string &address) {
    framework::net::Address parsed;
    if (address.find(':') != std::string::npos && address.size() <= 255U && framework::net::parse_address(address, "", parsed) && parsed.path == "/" && !address.ends_with('/')) return Status::Ok();
    return error(UGARIT_ERR_INVALID_ARG, "The address of a server has the form host:port, not " + address);
}

// The first messages of every connection. found gets who has answered.
Status greet(framework::net::Connection &connection, const framework::net::SharedKey &key, const std::string &address, const std::string &cluster, const std::string &from,
             const std::string &to, Member &found) {
    framework::net::Address where;
    if (!framework::net::parse_address(address, "", where)) return valid_address(address);
    auto status = connection.connect(where);
    if (status.ok()) status = connection.secure_with_key(key, false);
    Writer hello;
    hello.number(protocol).text(cluster).text(from).text(to);
    if (status.ok()) status = send(connection, Kind::Hello, hello.out);
    Kind kind{};
    std::string body;
    if (status.ok()) status = receive(connection, kind, body, most_hello, false);
    if (!status.ok()) return status;
    Reader in{body};
    const auto refused = in.text();
    found.name = in.text();
    found.id = in.text();
    found.client_address = in.text();
    if (kind != Kind::Hello || !in.good) return wrong_message();
    return refused.empty() ? Status::Ok() : connection.failed(refused);
}

} // namespace

// ---- What is stored ------------------------------------------------------------

std::vector<std::uint8_t> encode_members(const std::vector<Member> &members) {
    Writer out;
    out.number(1U).number(members.size());
    for (const auto &m : members) out.text(m.name).text(m.address).text(m.client_address).text(m.id).yes(m.votes).yes(m.wants_vote).yes(m.leaving);
    return {out.out.begin(), out.out.end()};
}

bool decode_members(const std::vector<std::uint8_t> &bytes, std::vector<Member> &out) {
    Reader in{{reinterpret_cast<const char *>(bytes.data()), bytes.size()}};
    out.clear();
    if (in.number() != 1U) return false;
    for (auto count = in.number(); count > 0U && in.good; --count) {
        Member m;
        m.name = in.text();
        m.address = in.text();
        m.client_address = in.text();
        m.id = in.text();
        m.votes = in.yes();
        m.wants_vote = in.yes();
        m.leaving = in.yes();
        out.push_back(std::move(m));
    }
    return in.ended();
}

Status load_state(framework::FileSystem &fs, const std::string &data_dir, bool &found, State &out) {
    const auto path = data_dir + "/" + std::string(state_file);
    auto status = fs.exists(path, &found);
    if (!status.ok() || !found) return status;
    std::unique_ptr<framework::FileHandle> file;
    std::uint64_t size = 0;
    status = fs.open(path, framework::OpenOptions{.read = true}, &file);
    if (status.ok()) status = file->file_size(&size);
    const auto damaged = [&] { return error(UGARIT_ERR_CORRUPTION, "The file " + path + " is damaged"); };
    if (status.ok() && (size < 5U || size > most_hello)) return damaged();
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
    std::size_t got = 0;
    if (status.ok()) status = file->pread(0U, bytes.data(), bytes.size(), &got);
    if (!status.ok()) return status;
    Reader in{{reinterpret_cast<const char *>(bytes.data()), bytes.size() - 4U}};
    std::uint32_t sum = 0;
    for (unsigned i = 0; i < 4U; ++i) sum |= static_cast<std::uint32_t>(bytes[bytes.size() - 4U + i]) << (8U * i);
    if (got != bytes.size() || sum != ugarit_crc32c(0U, bytes.data(), bytes.size() - 4U) || in.number() != 1U) return damaged();
    out.cluster = in.text();
    out.id = in.text();
    out.raft.term = in.number();
    out.raft.vote = in.text();
    return in.ended() ? Status::Ok() : damaged();
}

Status save_state(framework::FileSystem &fs, const std::string &data_dir, const State &state) {
    Writer out;
    out.number(1U).text(state.cluster).text(state.id).number(state.raft.term).text(state.raft.vote);
    const auto sum = ugarit_crc32c(0U, reinterpret_cast<const std::uint8_t *>(out.out.data()), out.out.size());
    for (unsigned i = 0; i < 4U; ++i) out.out.push_back(static_cast<char>((sum >> (8U * i)) & 0xFFU));
    const auto path = data_dir + "/" + std::string(state_file);
    std::unique_ptr<framework::FileHandle> file;
    auto status = fs.open(path + ".new", framework::OpenOptions{.read = true, .write = true, .create = true, .truncate = true}, &file);
    if (status.ok()) status = file->pwrite(0U, reinterpret_cast<const std::uint8_t *>(out.out.data()), out.out.size());
    if (status.ok()) status = file->fsync();
    if (status.ok()) status = file->close();
    if (status.ok()) status = fs.atomic_replace(path + ".new", path);
    return status.ok() ? fs.sync_dir(data_dir) : status;
}

Status check_config(const ClusterConfig &config) {
    if (!valid_name(config.name)) return error(UGARIT_ERR_INVALID_ARG, "The name of a server has letters, digits, - and _, and at most 63 of them");
    if (config.election_time < 100ms || config.election_time > 60s) return error(UGARIT_ERR_INVALID_ARG, "The election time is between 100 milliseconds and 60 seconds");
    const auto status = valid_address(config.listen);
    return status.ok() ? valid_address(config.address) : status;
}

Status load_key(const std::string &file, const std::string &data_dir, framework::net::SharedKey &out) {
    const framework::KekFileKeyProvider key(file, data_dir);
    std::size_t at = 0;
    for (const std::string_view purpose : {"UGARIT-CLUSTER-1", "UGARIT-CLUSTER-2"}) {
        std::array<std::uint8_t, 32> part{};
        auto status = key.derive(purpose, &part);
        if (!status.ok()) return error(status.code, "The key of the cluster: " + status.message);
        const auto count = std::min(part.size(), out.size() - at);
        std::copy_n(part.begin(), count, out.begin() + static_cast<std::ptrdiff_t>(at));
        at += count;
        ugarit_crypto_cleanse(part.data(), part.size());
    }
    return Status::Ok();
}

// ---- The cluster ---------------------------------------------------------------

Cluster::Cluster(ClusterConfig config, framework::net::SharedKey key, State state, Host host)
    : config_(std::move(config)), key_(key), host_(std::move(host)), state_(std::move(state)) {
    log_.store = host_.store;
}

Cluster::~Cluster() {
    stop();
    ugarit_crypto_cleanse(key_.data(), key_.size());
}

Status Cluster::stopped_status() const { return stop_ ? error(UGARIT_ERR_IO, "The server stops") : Status::Ok(); }

Status Cluster::start() {
    framework::net::Address where;
    if (!framework::net::parse_address(config_.listen, "", where) || config_.listen.find(':') == std::string::npos) return valid_address(config_.listen);
    host_.store->join_log(this, config_.memory_log_bytes);
    auto status = host_.store->read_history();
    if (!status.ok()) return status;
    const auto now = Clock::now();
    {
        const std::lock_guard lock(mu_);
        raft_ = std::make_unique<Raft>(Raft::Options{config_.name + "#" + state_.id, config_.election_time, config_.election_time / 6, 0U}, state_.raft,
                                       std::vector<framework::RaftMember>{}, log_,
                                       [this](const framework::RaftState &next) {
                                           auto state = state_;
                                           state.raft = next;
                                           auto saved = save_state(*host_.fs, host_.data_dir, state);
                                           if (saved.ok()) state_ = std::move(state);
                                           return saved;
                                       },
                                       now);
        raft_->copied(host_.store->committed_ts());
        next_check_ = now + config_.check_interval;
    }
    read_members();
    status = listener_.open(where);
    if (!status.ok()) return status;
    try {
        threads_.emplace_back([this] { listen(); });
        threads_.emplace_back([this] { keep_time(); });
        threads_.emplace_back([this] { work(); });
        threads_.emplace_back([this] { after_change(); });
        threads_.emplace_back([this](std::stop_token stop) { check_rows(stop); });
        threads_.emplace_back([this] { balance(); });
    } catch (const std::system_error &) {
        return error(UGARIT_ERR_IO, "Could not start the threads of the cluster");
    }
    return Status::Ok();
}

void Cluster::stop() {
    if (stop_.exchange(true)) return;
    host_.store->abandon_waiting();
    writable_ = 0U;
    changed_.notify_all();
    for (auto &thread : threads_) thread.request_stop();
    threads_.clear();
    visitors_.clear();
    std::list<std::unique_ptr<Peer>> peers;
    {
        const std::lock_guard lock(mu_);
        peers.swap(peers_);
        for (auto &peer : peers) peer->stop = true;
    }
    changed_.notify_all();
    peers.clear();
    {
        const std::lock_guard lock(pool_mu_);
        pool_.clear();
    }
    {
        const std::lock_guard lock(check_mu_);
        check_tx_.reset();
    }
    host_.store->join_log(nullptr, 0U);
}

std::uint64_t Cluster::writable_term() const noexcept {
    const auto term = writable_.load(std::memory_order_acquire);
    return term != 0U && Clock::now().time_since_epoch().count() < lease_end_.load(std::memory_order_acquire) ? term : 0U;
}

void Cluster::appended(std::uint64_t term, std::uint64_t index) {
    const std::lock_guard lock(mu_);
    raft_->appended(term, index);
    changed_.notify_all();
}

// Whether clients can write: the main server has to know everything from before its time.
void Cluster::publish_locked(Clock::time_point) {
    const auto term = raft_->term();
    const bool ready = raft_->role() == RaftRole::Main && term_begun_ == term && handing_over_ != term && host_.store->committed_ts() >= term_begins_;
    lease_end_.store(raft_->lease_end().time_since_epoch().count(), std::memory_order_release);
    writable_.store(ready ? term : 0U, std::memory_order_release);
}

void Cluster::keep_time() {
    std::unique_lock lock(mu_);
    while (!stop_) {
        const auto now = Clock::now();
        const auto before = raft_->role();
        raft_->tick(now);
        publish_locked(now);
        if (raft_->role() == RaftRole::Main) {
            hold_locked(oldest_locked(now));
            needed_ = needed_by_holders_locked();
            const auto commit = raft_->commit();
            if (!commits_.empty() && commits_.back().second == commit) commits_.back().first = now;
            else commits_.emplace_back(now, commit);
            if (commits_.size() > 3000U) commits_.pop_front();
        } else {
            commits_.clear();
        }
        if (raft_->role() != before) changed_.notify_all();
        // Not on the condition that everybody uses, so that the time is the same under load.
        lock.unlock();
        std::this_thread::sleep_for(std::max<std::chrono::milliseconds>(config_.election_time / 75, 5ms));
        lock.lock();
    }
}

// The last time when a server with everything up to this entry had all there was
Cluster::Clock::time_point Cluster::complete_until_locked(std::uint64_t index) const {
    const auto after = std::upper_bound(commits_.begin(), commits_.end(), index, [](std::uint64_t i, const auto &c) { return i < c.second; });
    return after == commits_.begin() ? Clock::time_point{} : std::prev(after)->first;
}

void Cluster::work() {
    auto next_care = Clock::now();
    while (!stop_) {
        std::uint64_t begin = 0, commit = 0;
        {
            std::unique_lock lock(mu_);
            const auto wanted = [&] {
                begin = raft_->role() == RaftRole::Main && term_begun_ != raft_->term() ? raft_->term() : 0U;
                commit = raft_->commit();
                return stop_ || begin != 0U || commit > host_.store->committed_ts();
            };
            (void)changed_.wait_for(lock, 50ms, wanted);
        }
        if (stop_) return;
        if (begin != 0U) begin_term(begin);
        if (commit > host_.store->committed_ts()) {
            const std::lock_guard applying(applying_mu_);
            host_.store->apply(commit, [this](const LogEntry &entry, bool applied) {
                if (!applied) {
                    if (host_.applying) host_.applying(entry);
                    return;
                }
                const auto it = std::lower_bound(entry.writes.begin(), entry.writes.end(), check_key, [](const auto &w, std::string_view k) { return w.key < k; });
                if (it == entry.writes.end() || it->key != check_key) return;
                // Every server takes the sum of the same rows, the ones after this entry.
                auto tx = std::make_unique<Snapshot>(*this);
                if (!host_.store->begin(&tx->tx).ok()) return;
                {
                    const std::lock_guard lock(mu_);
                    check_wanted_ = entry.index;
                }
                {
                    const std::lock_guard lock(check_mu_);
                    check_tx_ = std::move(tx);
                }
                check_ready_.notify_all();
            });
            const std::lock_guard lock(mu_);
            publish_locked(Clock::now());
            changed_.notify_all();
        }
        if (is_main() && Clock::now() >= next_care) {
            care_for_members();
            next_care = Clock::now() + std::min<std::chrono::milliseconds>(config_.election_time / 4, 500ms);
        }
    }
}

// An entry of the own term makes everything before it final.
void Cluster::begin_term(std::uint64_t term) {
    std::uint64_t index = 0;
    const auto text = std::to_string(term) + " " + config_.name;
    const auto status = append_own(term, {{std::string(term_key), std::make_shared<const std::vector<std::uint8_t>>(text.begin(), text.end())}}, &index);
    const std::lock_guard lock(mu_);
    if (!status.ok()) {
        problem_ = status.message;
        raft_->resign(Clock::now());
        return;
    }
    if (raft_->term() != term) return;
    term_begun_ = term;
    term_begins_ = index;
    handing_over_ = 0U;
    const auto now = Clock::now();
    next_check_ = std::exchange(check_soon_, false) ? now : now + config_.check_interval;
    successor_.clear();
    problem_.clear();
    for (auto &peer : peers_) {
        peer->oldest = 0U;
        peer->caught_up = now;
        peer->check_index = 0U;
        peer->needs_copy = false;
    }
    publish_locked(now);
}

Status Cluster::append_own(std::uint64_t term, std::vector<framework::LogWrite> writes, std::uint64_t *index) {
    const bool members = std::any_of(writes.begin(), writes.end(), [](const auto &w) { return w.key == members_key; });
    const auto status = host_.store->propose(term, std::move(writes), index);
    if (!status.ok()) return status;
    if (members) read_members(); // The new list counts from now on, also for this entry.
    const std::lock_guard lock(mu_);
    raft_->appended(term, *index);
    changed_.notify_all();
    return status;
}

void Cluster::after_change() {
    std::uint64_t done = 0;
    while (!stop_) {
        const auto term = writable_term();
        if (term != 0U && term != done && host_.became_main) {
            host_.became_main([this, term] { return stop_ || writable_term() != term; });
            done = term;
        }
        if (clean_wanted_.exchange(false) && host_.write_checkpoint) host_.write_checkpoint();
        std::unique_lock lock(mu_);
        (void)changed_.wait_for(lock, 200ms, [&] { return stop_.load(); });
        if (const auto next = std::exchange(successor_, {}); !next.empty()) {
            lock.unlock();
            (void)promote(next, true);
        }
    }
}

void Cluster::read_members() {
    framework::PageValue value;
    std::vector<Member> members;
    const std::lock_guard lock(mu_);
    const auto status = host_.store->newest(members_key, &value);
    if (!status.ok() || (value && !decode_members(*value, members))) {
        problem_ = status.ok() ? "The list of the servers is damaged" : status.message;
        return;
    }
    members_ = members;
    std::vector<framework::RaftMember> known;
    for (const auto &m : members) {
        if (!m.id.empty()) known.push_back({m.raft_name(), m.votes});
    }
    raft_->set_members(std::move(known), Clock::now());
    const auto own = config_.name + "#" + state_.id;
    for (const auto &peer : peers_) {
        const auto &old = peer->member;
        const bool stays = std::any_of(members.begin(), members.end(), [&](const auto &m) { return m.name == old.name && m.id == old.id && m.address == old.address; });
        if (!stays) peer->stop = true; // The thread that listens removes it.
    }
    if (stop_) return;
    for (const auto &m : members) {
        if (m.raft_name() == own || m.name == config_.name) continue;
        const bool there = std::any_of(peers_.begin(), peers_.end(), [&](const auto &p) { return !p->stop && p->member.name == m.name; });
        if (there) continue;
        auto peer = std::make_unique<Peer>(m);
        auto &added = *peer;
        peers_.push_back(std::move(peer));
        try {
            added.beats = std::jthread([this, &added] { beats(added); });
            added.entries = std::jthread([this, &added] { entries(added); });
        } catch (const std::system_error &) {
            problem_ = "Could not start the threads for the server " + m.name;
        }
    }
    changed_.notify_all();
}

Status Cluster::open_connection(const Member &to, std::chrono::milliseconds limit, bool as_admin, std::unique_ptr<framework::net::Connection> &out, Member &found) {
    if (!reaches(to.name)) return error(UGARIT_ERR_IO, "The server " + to.name + ": cannot be reached");
    std::string cluster, from;
    {
        const std::lock_guard lock(mu_);
        cluster = state_.cluster;
        from = as_admin ? std::string() : config_.name + "#" + state_.id;
    }
    auto connection = std::make_unique<framework::net::Connection>("The server " + to.name, limit, [this] { return stopped_status(); });
    const auto status = greet(*connection, key_, to.address, cluster, from, to.name, found);
    if (status.ok()) out = std::move(connection);
    return status;
}

// Votes, and the signs of life of the main server
void Cluster::beats(Peer &peer) {
    std::unique_ptr<framework::net::Connection> connection;
    Member found;
    auto next_try = Clock::now();
    const auto gone = [&] { return stop_ || peer.stop; };
    std::unique_lock lock(mu_);
    while (!gone()) {
        const auto now = Clock::now();
        Kind kind{};
        Writer body;
        const auto vote = raft_->ask_vote(peer.raft_name);
        const auto beat = vote ? std::nullopt : raft_->beat(peer.raft_name, now);
        const auto commit = raft_->commit();
        if (vote) {
            kind = Kind::Vote;
            body.number(vote->term).number(vote->last_index).number(vote->last_term).yes(vote->only_asks).yes(vote->planned);
        } else if (beat) {
            kind = Kind::Beat;
            body.number(beat->term).number(beat->commit).number(hold_).number(needed_).number(peer.check_index);
            write_servers(body, list_locked(now));
        } else if (raft_->role() == RaftRole::Main && now >= next_try && !connection) {
            kind = Kind::Hello; // Not in the cluster yet, or with a new data folder
        } else {
            (void)changed_.wait_for(lock, raft_->role() == RaftRole::Standby ? 200ms : 15ms);
            continue;
        }
        lock.unlock();
        auto status = Status::Ok();
        std::string answer;
        if (connection && !reaches(peer.member.name)) connection.reset();
        if (!connection) {
            status = open_connection(peer.member, config_.election_time, false, connection, found);
            next_try = Clock::now() + 1s;
        }
        const bool same = found.id == peer.member.id;
        const auto sent = Clock::now();
        if (status.ok() && same && kind != Kind::Hello) status = call(*connection, kind, body.out, config_.election_time, answer);
        lock.lock();
        const auto end = Clock::now();
        if (!status.ok()) {
            peer.problem = status.message;
            connection.reset();
            (void)changed_.wait_for(lock, 50ms, gone);
            continue;
        }
        peer.found = found;
        if (!same) {
            connection.reset();
            peer.problem = peer.member.id.empty() ? "" : "has a new data folder";
            peer.contact = end;
            continue;
        }
        if (kind == Kind::Hello) continue;
        Reader in{answer};
        if (vote) {
            framework::RaftVoteAnswer got;
            got.term = in.number();
            got.granted = in.yes();
            if (in.ended()) raft_->vote_answered(peer.raft_name, *vote, got, end);
        } else {
            framework::RaftBeatAnswer got;
            got.term = in.number();
            got.accepted = in.yes();
            got.common = in.number();
            const auto applied = in.number();
            const auto check_index = in.number();
            const auto check_sum = in.text();
            const auto oldest = in.number();
            const auto running = static_cast<std::int64_t>(in.number());
            std::map<std::string, std::string> parts;
            for (auto count = in.number(); count > 0U && in.good; --count) {
                auto name = in.text();
                parts[std::move(name)] = in.text();
            }
            if (in.ended()) {
                raft_->beat_answered(peer.raft_name, *beat, got, sent, end);
                peer.contact = end;
                peer.problem.clear();
                peer.applied = applied;
                peer.oldest = oldest;
                peer.running = running;
                peer.caught_up = std::max(peer.caught_up, applied >= commit ? sent : complete_until_locked(applied));
                if (check_index != peer.check_index) {
                    peer.check_index = check_index;
                    peer.check_sum = check_sum;
                    peer.check_parts = std::move(parts);
                    compare_checks_locked(end);
                }
            }
        }
        if (!in.ended()) {
            connection.reset();
            peer.problem = wrong_message().message;
        }
        publish_locked(end);
        changed_.notify_all();
    }
}

// Sends the log, or a copy of all data when the log does not go back so far
void Cluster::entries(Peer &peer) {
    std::unique_ptr<framework::net::Connection> connection;
    std::unique_ptr<framework::LogReader> reader;
    Member found;
    auto last_use = Clock::now();
    const auto gone = [&] { return stop_ || peer.stop; };
    std::unique_lock lock(mu_);
    while (!gone()) {
        auto next = raft_->next_entries(peer.raft_name);
        if (!next && peer.needs_copy && raft_->role() == RaftRole::Main) {
            next.emplace();
            next->head.term = raft_->term();
        }
        if (!next) {
            if (connection && Clock::now() - last_use > 20s) {
                lock.unlock();
                std::string ignored;
                if (!call(*connection, Kind::Ping, {}, 10s, ignored).ok()) connection.reset();
                last_use = Clock::now();
                lock.lock();
                continue;
            }
            (void)changed_.wait_for(lock, raft_->role() == RaftRole::Main ? 50ms : 200ms);
            continue;
        }
        const auto head = next->head;
        const bool copy = next->needs_copy || peer.needs_copy;
        lock.unlock();

        auto status = Status::Ok();
        if (connection && !reaches(peer.member.name)) connection.reset();
        if (!connection) {
            status = open_connection(peer.member, 5s, false, connection, found);
            if (status.ok() && found.id != peer.member.id) status = error(UGARIT_ERR_IO, "The server " + peer.member.name + ": has a new data folder");
        }
        std::vector<LogEntryPtr> batch;
        bool from_files_gone = false;
        if (status.ok() && !copy && next->from <= next->to) {
            batch = host_.store->entries(next->from, next->to, part_bytes);
            if (batch.empty()) {
                if (!reader || reader->next_index() != next->from) reader = std::make_unique<framework::LogReader>(*host_.store, *host_.wal, next->from);
                const auto read = reader->read(next->to, part_bytes, &batch);
                from_files_gone = !read.ok();
                if (!read.ok()) reader.reset();
            } else {
                reader.reset();
            }
        }
        if (status.ok() && (copy || from_files_gone)) {
            lock.lock();
            const bool main = raft_->role() == RaftRole::Main && raft_->term() == head.term;
            lock.unlock();
            if (main) status = send_copy(peer, *connection, head.term);
            last_use = Clock::now();
        } else if (status.ok()) {
            Writer body;
            body.number(head.term).number(head.after_index).number(head.after_term).number(head.commit).number(batch.size());
            for (const auto &entry : batch) body.bytes(entry->encode());
            lock.lock();
            // While this is the main server of the term, nothing in its log is replaced.
            const bool main = raft_->role() == RaftRole::Main && raft_->term() == head.term;
            lock.unlock();
            if (main) {
                const auto sent = Clock::now();
                std::string answer;
                status = call(*connection, Kind::Entries, body.out, time_for(body.out.size()), answer);
                last_use = Clock::now();
                Reader in{answer};
                const auto term = in.number();
                const bool accepted = in.yes(), needs_copy = in.yes();
                const auto stored = in.number();
                const auto why = in.text();
                if (status.ok() && !in.ended()) status = wrong_message();
                if (status.ok()) {
                    lock.lock();
                    raft_->entries_answered(peer.raft_name, head, term, accepted, stored, sent, last_use);
                    if (needs_copy) peer.needs_copy = true;
                    publish_locked(last_use);
                    changed_.notify_all();
                    if (!why.empty()) {
                        peer.problem = why;
                        (void)changed_.wait_for(lock, 500ms, gone);
                    }
                    continue;
                }
            }
        }
        lock.lock();
        if (!status.ok()) {
            peer.problem = status.message;
            connection.reset();
            (void)changed_.wait_for(lock, 200ms, gone);
        }
    }
}

Status Cluster::send_copy(Peer &peer, framework::net::Connection &connection, std::uint64_t term) {
    auto snapshot = std::make_unique<Snapshot>(*this);
    auto &tx = snapshot->tx;
    auto status = host_.store->begin(&tx);
    if (!status.ok()) return status;
    const auto index = tx.snapshot_ts();
    const auto of = host_.store->term_at(index);
    if (!of) return error(UGARIT_ERR_WRITE_BUSY, "The log has gone on");
    // The server gets what it keeps, wherever that is now.
    const auto placed = host_.places->at(index);
    for (const auto &[_, table] : placed->tables) {
        for (const auto &[number, place] : table.partitions) {
            if (place.complete.size() == 1U && place.has(peer.raft_name)) return error(UGARIT_ERR_IO, "The server " + peer.member.name + " needs a copy of the data, and has rows itself that no other server has");
        }
    }
    auto absent = placed->absent(peer.raft_name);
    absent.push_back({}); // After the last one
    struct Mark {
        Cluster &cluster;
        Peer &peer;
        Mark(Cluster &c, Peer &p, std::uint64_t at) : cluster(c), peer(p) {
            const std::lock_guard lock(cluster.mu_);
            peer.copying = true;
            peer.copy_index = at;
        }
        ~Mark() {
            const std::lock_guard lock(cluster.mu_);
            peer.copying = false;
        }
    } mark(*this, peer, index);

    const auto refused = [&](const std::string &answer) {
        Reader in{answer};
        auto why = in.text();
        return !in.ended() ? wrong_message() : why.empty() ? Status::Ok() : connection.failed(why);
    };
    Writer begin;
    begin.number(term).number(index).number(*of);
    std::string answer;
    const auto sent = Clock::now();
    status = call(connection, Kind::CopyBegin, begin.out, 60s, answer);
    if (status.ok()) status = refused(answer);
    RowSum sum;
    Writer part;
    std::uint64_t count = 0;
    const auto send_part = [&] {
        connection.extend(60s);
        Writer head;
        head.number(count);
        head.out += part.out;
        part.out.clear();
        count = 0;
        return send(connection, Kind::CopyPart, head.out);
    };
    std::string at;
    for (const auto &range : absent) {
        for (bool after = false; status.ok(); after = true) {
            std::vector<framework::MvccRow> rows;
            status = host_.store->scan_page(tx, at, after, range.begin, 256U, &rows);
            if (!status.ok() || rows.empty()) break;
            for (const auto &row : rows) {
                sum.add(row.key, row.value.data(), row.value.size());
                part.text(row.key).bytes(row.value);
                ++count;
                if (part.out.size() >= part_bytes) status = send_part();
                if (!status.ok()) break;
            }
            at = rows.back().key;
            if (peer.stop) status = error(UGARIT_ERR_IO, "The server was removed");
            if (status.ok() && !reaches(peer.member.name)) status = connection.failed("cannot be reached");
        }
        at = range.end;
    }
    if (status.ok() && count != 0U) status = send_part();
    if (!status.ok()) return status;
    snapshot.reset();
    Writer end;
    end.number(sum.rows).text(sum.finish());
    // The other server brings everything to its disk before it answers.
    status = call(connection, Kind::CopyEnd, end.out, 30min, answer);
    if (status.ok()) status = refused(answer);
    if (!status.ok()) return status;
    const std::lock_guard lock(mu_);
    const auto now = Clock::now();
    raft_->entries_answered(peer.raft_name, {term, index, *of, 0U}, term, true, index, sent, now);
    peer.needs_copy = false;
    peer.check_index = 0U;
    peer.problem.clear();
    publish_locked(now);
    changed_.notify_all();
    return status;
}

std::uint64_t Cluster::needed_position() const {
    std::uint64_t index = 0;
    {
        const std::lock_guard lock(mu_);
        index = needed_;
        for (const auto &peer : peers_) {
            if (peer->copying && (index == 0U || peer->copy_index < index)) index = std::max<std::uint64_t>(peer->copy_index, 1U);
        }
    }
    return index == 0U ? 0U : std::max<std::uint64_t>(host_.store->log_position(index), 1U);
}

// ---- Connections from others -----------------------------------------------------

void Cluster::listen() {
    while (!stop_) {
        auto connection = listener_.accept(200ms, handshake_limit, [this] { return stopped_status(); });
        std::erase_if(visitors_, [](const auto &one) { return one->done.load(); });
        std::list<std::unique_ptr<Peer>> old;
        {
            const std::lock_guard lock(mu_);
            for (auto it = peers_.begin(); it != peers_.end();) {
                const auto here = it++;
                if ((*here)->stop) old.splice(old.end(), peers_, here);
            }
        }
        old.clear();
        if (!connection || visitors_.size() >= most_visitors) continue;
        auto visitor = std::make_unique<Visitor>();
        auto &added = *visitor;
        visitors_.push_back(std::move(visitor));
        try {
            added.thread = std::jthread([this, &added, shared = std::shared_ptr<framework::net::Connection>(std::move(connection))] {
                serve(*shared);
                added.done = true;
            });
        } catch (const std::system_error &) {
            added.done = true;
        }
    }
}

void Cluster::serve(framework::net::Connection &connection) {
    if (!connection.secure_with_key(key_, true).ok()) return;
    Kind kind{};
    std::string body;
    if (!receive(connection, kind, body, most_hello, false).ok() || kind != Kind::Hello) return;
    std::string from;
    {
        Reader in{body};
        const auto version = in.number();
        const auto cluster = in.text();
        from = in.text();
        const auto to = in.text();
        if (!in.ended()) return;
        std::string refused;
        Writer answer;
        {
            const std::lock_guard lock(mu_);
            if (version != protocol) refused = "has another version of UgaritDB, which cannot be in the same cluster";
            else if (!to.empty() && to != config_.name) refused = "is called " + config_.name + " and not " + to;
            else if (!cluster.empty() && !state_.cluster.empty() && cluster != state_.cluster) refused = "belongs to another cluster";
            else if (!cluster.empty() && state_.cluster.empty() && !from.empty()) {
                // Database::open lets only a database without data wait here.
                auto joined = state_;
                joined.cluster = cluster;
                if (const auto saved = save_state(*host_.fs, host_.data_dir, joined); saved.ok()) state_ = std::move(joined);
                else refused = saved.message;
            }
            answer.text(refused).text(config_.name).text(state_.id).text(config_.client_address);
        }
        if (!send(connection, Kind::Hello, answer.out).ok() || !refused.empty()) return;
    }
    const auto other = from.substr(0, from.find('#'));
    const bool admin = from.empty();
    std::unique_ptr<Running> running;
    auto last = Clock::now();
    while (!stop_) {
        if (!connection.wait_for_bytes(200ms)) {
            if (Clock::now() - last > 90s) return;
            continue;
        }
        connection.extend(10s);
        if (!receive(connection, kind, body, most_bytes, true).ok()) return;
        if (!admin && !reaches(other)) return;
        last = Clock::now();
        Reader in{body};
        Writer answer;
        if (admin != (kind == Kind::Command)) return;
        switch (kind) {
        case Kind::Vote: {
            framework::RaftVoteRequest asked;
            asked.term = in.number();
            asked.last_index = in.number();
            asked.last_term = in.number();
            asked.only_asks = in.yes();
            asked.planned = in.yes();
            if (!in.ended()) return;
            const std::lock_guard lock(mu_);
            // A server votes even if it does not know yet that it has a vote: the list that says so may be what
            // waits for a main server. One with a new data folder, which has forgotten what it had promised, is
            // not asked, because whoever asks compares the ID first.
            const auto got = raft_->on_vote(from, asked, last);
            answer.number(got.term).yes(got.granted);
            publish_locked(last);
            changed_.notify_all();
            break;
        }
        case Kind::Beat: {
            framework::RaftBeat asked;
            asked.term = in.number();
            asked.commit = in.number();
            const auto hold = in.number(), needed = in.number(), known_check = in.number();
            auto list = read_servers(in);
            if (!in.ended()) return;
            const std::lock_guard lock(mu_);
            const auto got = raft_->on_beat(from, asked, last);
            if (got.accepted) {
                list_ = std::move(list);
                list_time_ = last;
                hold_locked(hold);
                needed_ = needed;
            }
            answer.number(got.term).yes(got.accepted).number(got.common).number(host_.store->committed_ts()).number(check_index_).text(check_sum_).number(host_.store->oldest_snapshot()).number(host_.running ? host_.running() : 0U);
            if (known_check == check_index_) {
                answer.number(0U);
            } else {
                answer.number(check_parts_.size());
                for (const auto &[name, sum] : check_parts_) answer.text(name).text(sum);
            }
            publish_locked(last);
            changed_.notify_all();
            break;
        }
        case Kind::Entries:
            answer.out = receive_entries(from, body);
            if (answer.out.empty()) return;
            break;
        case Kind::CopyBegin:
            if (!receive_copy(connection, from, body).ok()) return;
            last = Clock::now();
            continue;
        case Kind::TakeOver: {
            const auto term = in.number();
            const bool check = in.yes();
            if (!in.ended()) return;
            const std::lock_guard lock(mu_);
            raft_->take_over(term, last);
            check_soon_ = check;
            changed_.notify_all();
            break;
        }
        case Kind::Command: {
            std::vector<std::string> words;
            while (in.good && !in.in.empty()) words.push_back(in.text());
            if (!in.good) return;
            std::string text;
            const auto status = run_command(words, text);
            answer.number(static_cast<std::uint64_t>(status.code)).text(status.ok() ? text : status.message);
            break;
        }
        case Kind::Read:
            answer.out = serve_read(body);
            if (answer.out.empty()) return;
            break;
        case Kind::Clean: {
            const auto table = in.number(), partition = in.number();
            const bool hurry = in.yes();
            if (!in.ended()) return;
            answer.yes(is_clean(table, partition == ~std::uint64_t{0} ? std::nullopt : std::optional(static_cast<std::uint32_t>(partition)), hurry));
            break;
        }
        case Kind::Run:
            running.reset();
            running = start_fragment(std::move(body));
            break;
        case Kind::Fetch:
            if (!running) return;
            fetch_part(*running, answer);
            break;
        case Kind::Ping:
            break;
        default:
            return;
        }
        connection.extend(10s);
        if (!send(connection, kind, answer.out).ok()) return;
    }
}

std::string Cluster::receive_entries(const std::string &from, std::string_view body) {
    Reader in{body};
    framework::RaftAppend head;
    head.term = in.number();
    head.after_index = in.number();
    head.after_term = in.number();
    head.commit = in.number();
    std::vector<LogEntryPtr> batch;
    for (auto count = in.number(); count > 0U && in.good; --count) {
        const auto bytes = in.view();
        auto entry = std::make_shared<LogEntry>();
        if (!in.good || !LogEntry::decode(reinterpret_cast<const std::uint8_t *>(bytes.data()), bytes.size(), entry.get()).ok()) return {};
        if (entry->index != head.after_index + batch.size() + 1U) return {};
        batch.push_back(std::move(entry));
    }
    if (!in.ended()) return {};
    const auto result = [&](bool accepted, bool needs_copy, std::uint64_t stored, const std::string &why) {
        std::uint64_t term = 0;
        {
            const std::lock_guard lock(mu_);
            term = raft_->term();
        }
        Writer out;
        out.number(term).yes(accepted).yes(needs_copy).number(stored).text(why);
        return std::move(out.out);
    };
    // Another main server from before may still send a copy.
    const std::unique_lock taking(taking_mu_, std::try_to_lock);
    if (!taking.owns_lock()) return result(false, false, head.after_index, "gets data from another server at this moment");
    auto &store = *host_.store;
    {
        const std::lock_guard lock(mu_);
        if (!raft_->accepts(from, head.term, Clock::now())) {
            Writer out;
            out.number(raft_->term()).yes(false).yes(false).number(0U).text({});
            return std::move(out.out);
        }
        publish_locked(Clock::now());
    }
    // Everything that was applied is the same on all servers.
    if (head.after_index > store.committed_ts() && store.term_at(head.after_index) != head.after_term) {
        const auto last = store.last_index();
        return result(false, false, head.after_index > last ? last : store.before_term_of(head.after_index), {});
    }
    const auto before = store.last_index();
    bool members = !batch.empty() && batch.front()->index <= before;
    for (const auto &entry : batch) members = members || std::any_of(entry->writes.begin(), entry->writes.end(), [](const auto &w) { return w.key == members_key; });
    const auto status = store.append_entries(batch);
    if (status.code == UGARIT_ERR_STALE_GENERATION) return result(false, true, head.after_index, {});
    if (!status.ok()) return result(false, false, head.after_index, status.message);
    if (members) read_members();
    const auto last = head.after_index + batch.size();
    {
        const std::lock_guard lock(mu_);
        const auto now = Clock::now();
        if (raft_->accepts(from, head.term, now)) {
            raft_->stored(head.term, last, head.commit);
            changed_.notify_all();
        }
    }
    return result(true, false, last, {});
}

Status Cluster::receive_copy(framework::net::Connection &connection, const std::string &from, std::string_view body) {
    Reader in{body};
    const auto term = in.number(), index = in.number(), index_term = in.number();
    if (!in.ended()) return wrong_message();
    const auto answer = [&](Kind kind, const std::string &why) {
        connection.extend(10s);
        return send(connection, kind, Writer{}.text(why).out);
    };
    std::unique_lock taking(taking_mu_, std::try_to_lock);
    if (!taking.owns_lock()) return answer(Kind::CopyBegin, "gets data from another server at this moment");
    const auto accepted = [&] {
        const std::lock_guard lock(mu_);
        return raft_->accepts(from, term, Clock::now());
    };
    if (!accepted()) return answer(Kind::CopyBegin, "knows a newer main server");
    if (index < host_.store->committed_ts()) return answer(Kind::CopyBegin, "has newer data than the copy");
    auto status = answer(Kind::CopyBegin, {});
    if (!status.ok()) return status;

    RowSum sum;
    std::string part;
    Reader rows;
    std::uint64_t left = 0;
    const auto source = [&](framework::PageStore::Change *change, bool *end) -> Status {
        *end = false;
        while (left == 0U) {
            if (!accepted()) return error(UGARIT_ERR_IO, "Another server has become the main server");
            connection.extend(60s);
            Kind kind{};
            auto got = receive(connection, kind, part, most_bytes, true);
            if (!got.ok()) return got;
            rows = Reader{part};
            if (kind == Kind::CopyEnd) {
                const auto count = rows.number();
                const auto expected = rows.text();
                const auto have = sum.rows;
                if (!rows.ended() || have != count || expected.empty() || sum.finish() != expected) return error(UGARIT_ERR_CORRUPTION, "The copy has other rows than the main server");
                *end = true;
                return got;
            }
            if (kind != Kind::CopyPart) return wrong_message();
            left = rows.number();
        }
        change->key = rows.text();
        const auto value = rows.view();
        if (!rows.good) return wrong_message();
        --left;
        change->value = std::make_shared<const std::vector<std::uint8_t>>(value.begin(), value.end());
        sum.add(change->key, change->value->data(), change->value->size());
        return Status::Ok();
    };
    {
        const std::lock_guard applying(applying_mu_);
        ++copies_;
        status = host_.take_copy(source, index, index_term, [this] { return stop_.load(); });
        ++copies_;
        if (status.ok()) {
            const std::lock_guard lock(mu_);
            raft_->copied(index);
            check_index_ = compared_ = 0U;
            check_sum_.clear();
            check_parts_.clear();
        }
    }
    if (status.ok()) read_members();
    const auto sent = answer(Kind::CopyEnd, status.message);
    return status.ok() ? sent : status;
}

// ---- Sums ------------------------------------------------------------------------

void Cluster::check_rows(std::stop_token stop) {
    while (!stop.stop_requested()) {
        std::unique_ptr<Snapshot> tx;
        {
            std::unique_lock lock(check_mu_);
            if (!check_ready_.wait(lock, stop, [&] { return check_tx_ != nullptr; })) return;
            tx = std::move(check_tx_);
        }
        const auto placed = host_.places->at(tx->tx.snapshot_ts());
        auto status = Status::Ok();
        const auto add = [&](RowSum &sum, const std::string &start, const std::string &end) {
            std::string at = start;
            for (bool after = false; status.ok() && !stop.stop_requested(); after = true) {
                const auto begin = Clock::now();
                std::vector<framework::MvccRow> rows;
                status = host_.store->scan_page(tx->tx, at, after, end, 1024U, &rows);
                if (!status.ok() || rows.empty()) return;
                for (const auto &row : rows) sum.add(row.key, row.value.data(), row.value.size());
                at = rows.back().key;
                std::this_thread::sleep_for((Clock::now() - begin) / 4); // Others need the disk too.
            }
        };
        // What all servers have, and then each partition that is on this one and another
        RowSum common;
        std::string start;
        for (const auto &range : placed->divided()) {
            add(common, start, range.begin);
            start = range.end;
        }
        add(common, start, {});
        std::map<std::string, std::string> parts;
        for (const auto &[id, table] : placed->tables) {
            for (const auto &[number, place] : table.partitions) {
                if (place.complete.size() < 2U || !place.has(host_.places->self())) continue;
                RowSum sum;
                for (const auto &range : key_ranges(id, number)) add(sum, range.begin, range.end);
                parts[std::to_string(id) + "/" + std::to_string(number)] = sum.finish();
            }
        }
        const auto index = tx->tx.snapshot_ts();
        tx.reset();
        if (!status.ok() || stop.stop_requested()) continue;
        const std::lock_guard lock(mu_);
        check_index_ = index;
        check_sum_ = common.finish();
        check_parts_ = std::move(parts);
        compare_checks_locked(Clock::now());
    }
}

void Cluster::compare_checks_locked(Clock::time_point now) {
    if (raft_->role() != RaftRole::Main || check_index_ == compared_ || check_index_ != check_wanted_ || check_sum_.empty()) return;
    std::map<std::string, std::size_t> servers{{check_sum_, 1U}};
    for (const auto &peer : peers_) {
        if (peer->stop || peer->member.id.empty()) continue;
        if (peer->check_index == check_index_) ++servers[peer->check_sum];
        else if (!peer->copying && !peer->needs_copy && now - peer->contact < 2 * config_.election_time) return; // It still reads.
    }
    compared_ = check_index_;
    const auto at = " at entry " + std::to_string(check_index_);
    const bool bad_parts = compare_parts_locked(at);
    if (servers.size() == 1U && bad_parts) return;
    if (servers.size() == 1U) {
        problem_.clear();
        return;
    }
    // Of two servers the main one counts. Of more, those that most have.
    auto right = servers.find(check_sum_);
    for (auto it = servers.begin(); it != servers.end(); ++it) {
        if (it->second > right->second) right = it;
    }
    for (const auto &peer : peers_) {
        if (peer->stop || peer->check_index != check_index_ || peer->needs_copy) continue;
        const bool same = peer->check_sum == right->first;
        if (right->first != check_sum_) {
            if (!same) continue;
            problem_ = "The main server " + config_.name + " has other data than most servers" + at + ", so another one takes its place";
            successor_ = peer->member.name;
            break;
        }
        if (same) continue;
        peer->needs_copy = true;
        problem_ = "The server " + peer->member.name + " had other data than the main server" + at + ", so it gets a new copy";
    }
    changed_.notify_all();
}

// Whether servers have different rows of the same partition. Those that are wrong lose it, and get it again.
bool Cluster::compare_parts_locked(const std::string &at) {
    std::map<std::string, std::vector<std::pair<std::string, std::string>>> all; // Server and sum for each partition
    for (const auto &[part, sum] : check_parts_) all[part].emplace_back(host_.places->self(), sum);
    for (const auto &peer : peers_) {
        if (peer->stop || peer->check_index != check_index_) continue;
        for (const auto &[part, sum] : peer->check_parts) all[part].emplace_back(peer->raft_name, sum);
    }
    bool found = false;
    for (const auto &[part, sums] : all) {
        std::map<std::string, std::size_t> count;
        for (const auto &[_, sum] : sums) ++count[sum];
        if (count.size() < 2U) continue;
        auto right = sums.front().second; // The one of the main server when there is no majority
        for (const auto &[sum, servers] : count) {
            if (servers > count[right]) right = sum;
        }
        const auto slash = part.find('/');
        for (const auto &[server, sum] : sums) {
            if (sum == right) continue;
            spoiled_.push_back({std::stoull(part.substr(0U, slash)), static_cast<std::uint32_t>(std::stoul(part.substr(slash + 1U))), server});
            problem_ = "The server " + server.substr(0U, server.find('#')) + " had other rows of a partition than the others" + at + ", so it gets them again";
            found = true;
        }
    }
    return found;
}

Status Cluster::order_check(std::uint64_t *index) {
    const auto term = writable_term();
    if (term == 0U) return error(UGARIT_ERR_READ_ONLY, "This is not the main server");
    const auto text = std::to_string(std::chrono::system_clock::now().time_since_epoch().count());
    return append_own(term, {{std::string(check_key), std::make_shared<const std::vector<std::uint8_t>>(text.begin(), text.end())}}, index);
}

// ---- Members -----------------------------------------------------------------------

Status Cluster::change_members(const std::function<Status(std::vector<Member> &)> &change) {
    const std::lock_guard one(members_mu_);
    const auto term = writable_term();
    if (term == 0U) return error(UGARIT_ERR_READ_ONLY, "The cluster has no main server that a majority hears");
    std::vector<Member> members;
    {
        const std::lock_guard lock(mu_);
        // Two changes at the same time could have two majorities without a common server.
        if (members_change_ > raft_->commit()) return error(UGARIT_ERR_WRITE_BUSY, "Another change of the servers has not reached the majority yet");
        members = members_;
    }
    const auto before = members;
    auto status = change(members);
    if (!status.ok() || members == before) return status;
    std::uint64_t index = 0;
    status = append_own(term, {{std::string(members_key), std::make_shared<const std::vector<std::uint8_t>>(encode_members(members))}}, &index);
    if (!status.ok()) return status;
    const std::lock_guard lock(mu_);
    members_change_ = index;
    return status;
}

void Cluster::care_for_members() {
    // One of these at a time. The next one follows soon.
    std::optional<Member> found, ready;
    bool own = false, check = false;
    {
        const std::lock_guard lock(mu_);
        const auto now = Clock::now();
        for (const auto &m : members_) own = own || (m.name == config_.name && (m.address != config_.address || m.client_address != config_.client_address));
        for (const auto &peer : peers_) {
            if (peer->stop) continue;
            const auto it = std::find_if(members_.begin(), members_.end(), [&](const auto &m) { return m.name == peer->member.name; });
            if (it == members_.end()) continue;
            const auto &m = *it;
            if (peer->found && !peer->found->id.empty() && (peer->found->id != m.id || peer->found->client_address != m.client_address)) found = Member{m.name, {}, peer->found->client_address, peer->found->id, false, true};
            const bool complete = !peer->copying && !peer->needs_copy && raft_->stored_by(peer->raft_name) + 64U >= host_.store->last_index();
            if (!m.id.empty() && m.wants_vote && !m.votes && complete && now - peer->contact < config_.election_time) ready = m;
        }
        check = config_.check_interval.count() > 0 && now >= next_check_ && members_.size() > 1U;
        if (check) next_check_ = now + config_.check_interval;
    }
    if (own || found || ready) {
        (void)change_members([&](std::vector<Member> &members) {
            for (auto &m : members) {
                if (own) {
                    if (m.name != config_.name) continue;
                    m.address = config_.address;
                    m.client_address = config_.client_address;
                } else if (found && m.name == found->name) {
                    if (m.id != found->id) m.votes = false; // What it had promised and stored is gone.
                    m.id = found->id;
                    m.client_address = found->client_address;
                } else if (!found && ready && m.name == ready->name) {
                    m.votes = true;
                }
            }
            return Status::Ok();
        });
    }
    std::uint64_t ignored = 0;
    if (check) (void)order_check(&ignored);
}

std::vector<ServerInfo> Cluster::list_locked(Clock::time_point now) const {
    std::vector<ServerInfo> out;
    const auto commit = raft_->commit();
    const auto milliseconds = [](Clock::duration time) { return std::max<std::int64_t>(0, std::chrono::duration_cast<std::chrono::milliseconds>(time).count()); };
    for (const auto &m : members_) {
        ServerInfo s{m.name, "standby", "ready", m.address, m.client_address, m.votes, 0U, -1};
        if (m.name == config_.name) {
            const auto applied = host_.store->committed_ts();
            s.role = "main";
            s.applied_index = applied;
            s.delay_ms = 0;
            s.running = static_cast<std::int64_t>(host_.running ? host_.running() : 0U);
            if (!raft_->is_main(now)) s.state = "without a majority";
            else if (handing_over_ == raft_->term()) s.state = "gives its role away";
            else if (m.leaving) s.state = "gives its rows to the others";
            out.push_back(std::move(s));
            continue;
        }
        const auto it = std::find_if(peers_.begin(), peers_.end(), [&](const auto &p) { return !p->stop && p->member.name == m.name; });
        if (it == peers_.end()) continue;
        const auto &peer = **it;
        s.applied_index = peer.applied;
        const bool heard = peer.contact != Clock::time_point{} && now - peer.contact < 2 * config_.election_time;
        if (heard) s.running = peer.running;
        if (peer.contact != Clock::time_point{}) s.delay_ms = peer.applied >= commit && heard ? 0 : milliseconds(now - peer.caught_up);
        if (peer.copying || peer.needs_copy) s.state = "gets a copy";
        else if (m.leaving) s.state = "gives its rows to the others";
        else if (!heard) s.state = peer.problem.empty() ? "not reached yet" : peer.problem;
        else if (m.id.empty() || peer.applied == 0U || (m.wants_vote && !m.votes)) s.state = "joins";
        else if (s.delay_ms > 1000) s.state = "catches up";
        out.push_back(std::move(s));
    }
    return out;
}

std::vector<ServerInfo> Cluster::servers() const {
    const std::lock_guard lock(mu_);
    const auto now = Clock::now();
    if (raft_->role() == RaftRole::Main) return list_locked(now);
    if (list_time_ != Clock::time_point{} && now - list_time_ < 2 * config_.election_time) return list_;
    std::vector<ServerInfo> out;
    for (const auto &m : members_) {
        const bool own = m.name == config_.name;
        out.push_back({m.name, "unknown", own ? "hears no main server" : "unknown", m.address, m.client_address, m.votes, own ? host_.store->committed_ts() : 0U, -1});
    }
    if (out.empty()) out.push_back({config_.name, "unknown", state_.cluster.empty() ? "waits until ugarit-admin cluster add names it" : "hears no main server", config_.address, config_.client_address, false, 0U, -1});
    return out;
}

std::string Cluster::problem() const {
    const auto now = Clock::now();
    const std::lock_guard lock(mu_);
    if (!raft_->broken().ok()) return raft_->broken().message;
    if (raft_->role() != RaftRole::Main) {
        return now - list_time_ < 2 * config_.election_time ? std::string() : "This server hears no main server";
    }
    if (!raft_->is_main(now)) return "The main server hears no majority";
    for (const auto &peer : peers_) {
        if (!peer->stop && now - peer->contact >= 2 * config_.election_time) return peer->problem.empty() ? "The server " + peer->member.name + " was not reached yet" : peer->problem;
    }
    return problem_.empty() ? balance_problem_ : problem_;
}

// ---- Commands ----------------------------------------------------------------------

Status Cluster::promote(const std::string &name, bool check) {
    std::uint64_t term = 0;
    Member to;
    {
        const std::lock_guard lock(mu_);
        const auto now = Clock::now();
        if (!raft_->is_main(now)) return error(UGARIT_ERR_READ_ONLY, "This is not the main server");
        if (name == config_.name) return Status::Ok();
        const auto it = std::find_if(peers_.begin(), peers_.end(), [&](const auto &p) { return !p->stop && p->member.name == name; });
        if (it == peers_.end()) return error(UGARIT_ERR_NOT_FOUND, "The cluster has no server " + name);
        const auto &peer = **it;
        const auto member = std::find_if(members_.begin(), members_.end(), [&](const auto &m) { return m.name == name; });
        if (member == members_.end() || !member->votes) return error(UGARIT_ERR_INVALID_ARG, "The server " + name + " has no vote, so it cannot become the main server");
        if (now - peer.contact >= config_.election_time) return error(UGARIT_ERR_IO, "The server " + name + " does not answer");
        term = raft_->term();
        to = peer.member;
        handing_over_ = term; // Nothing new is written from here on.
        publish_locked(now);
    }
    std::unique_lock lock(mu_);
    const auto complete = [&] { return stop_ || raft_->term() != term || raft_->stored_by(to.raft_name()) >= host_.store->last_index(); };
    if (!changed_.wait_for(lock, 5s, complete) || raft_->term() != term || stop_) {
        if (handing_over_ == term) handing_over_ = 0U;
        publish_locked(Clock::now());
        return error(UGARIT_ERR_WRITE_BUSY, "The server " + name + " did not get the last transactions in time, so nothing has changed");
    }
    raft_->resign(Clock::now());
    publish_locked(Clock::now());
    lock.unlock();
    std::unique_ptr<framework::net::Connection> connection;
    Member found;
    std::string answer;
    auto status = open_connection(to, 2s, false, connection, found);
    if (status.ok()) status = call(*connection, Kind::TakeOver, Writer{}.number(term).yes(check).out, 2s, answer);
    lock.lock();
    const auto done = [&] { return stop_ || (raft_->term() > term && raft_->main_server() == to.raft_name()); };
    if (changed_.wait_for(lock, 5s, done) && !stop_) return Status::Ok();
    return error(UGARIT_ERR_IO, "The server " + name + " has not become the main server. The cluster elects one by itself");
}

void Cluster::hand_over() {
    std::string best;
    {
        const std::lock_guard lock(mu_);
        const auto now = Clock::now();
        if (!raft_->is_main(now)) return;
        std::uint64_t most = 0;
        for (const auto &peer : peers_) {
            const bool votes = std::any_of(members_.begin(), members_.end(), [&](const auto &m) { return m.name == peer->member.name && m.votes; });
            const auto stored = raft_->stored_by(peer->raft_name);
            if (peer->stop || !votes || now - peer->contact >= config_.election_time || stored < most) continue;
            most = stored;
            best = peer->member.name;
        }
    }
    if (!best.empty()) (void)promote(best);
}

Status Cluster::command(const std::vector<std::string> &words, std::string &answer) { return run_command(words, answer); }

Status Cluster::run_command(const std::vector<std::string> &words, std::string &answer) {
    const auto verb = words.empty() ? std::string() : words[0];
    if (verb == "status") {
        Writer out;
        write_servers(out, servers());
        answer = std::move(out.out);
        return Status::Ok();
    }
    if (!is_main()) {
        std::optional<Member> main;
        {
            const std::lock_guard lock(mu_);
            for (const auto &m : members_) {
                if (!m.id.empty() && m.name != config_.name && m.raft_name() == raft_->main_server()) main = m;
            }
        }
        if (!main || words.back() == "forwarded") return error(UGARIT_ERR_READ_ONLY, "The cluster has no main server at this moment");
        std::unique_ptr<framework::net::Connection> connection;
        Member found;
        auto status = open_connection(*main, 5s, true, connection, found);
        Writer body;
        for (const auto &word : words) body.text(word);
        body.text("forwarded");
        std::string got;
        if (status.ok()) status = call(*connection, Kind::Command, body.out, 60s, got);
        if (!status.ok()) return status;
        Reader in{got};
        const auto code = static_cast<ugarit_status_t>(in.number());
        answer = in.text();
        return code == UGARIT_OK ? Status::Ok() : error(code, answer);
    }
    const auto wait_for = [&](const std::function<bool()> &done) {
        std::unique_lock lock(mu_);
        return changed_.wait_for(lock, 10s, [&] { return stop_ || done(); }) && !stop_;
    };
    const auto name = words.size() > 1U ? words[1] : std::string();
    std::string after = "OK";
    auto status = Status::Ok();
    if (verb == "add" && words.size() > 3U) {
        const auto &address = words[2];
        if (!valid_name(name)) return error(UGARIT_ERR_INVALID_ARG, "The name of a server has letters, digits, - and _, and at most 63 of them");
        status = valid_address(address);
        if (status.ok()) status = change_members([&](std::vector<Member> &members) {
            for (const auto &m : members) {
                if (m.name == name || m.address == address) return error(UGARIT_ERR_ALREADY_EXISTS, "The cluster already has the server " + m.name + " at " + m.address);
            }
            members.push_back({name, address, {}, {}, false, words[3] == "vote"});
            return Status::Ok();
        });
    } else if (verb == "remove" && words.size() > 1U) {
        if (name == config_.name) return error(UGARIT_ERR_INVALID_ARG, "Choose another main server first, with ugarit-admin cluster promote");
        bool at_once = true;
        status = prepare_to_leave(name, words.size() > 2U && words[2] == "lose-rows", at_once);
        if (status.ok()) status = change_members([&](std::vector<Member> &members) {
            const auto it = std::find_if(members.begin(), members.end(), [&](const auto &m) { return m.name == name; });
            if (it == members.end()) return error(UGARIT_ERR_NOT_FOUND, "The cluster has no server " + name);
            if (at_once) members.erase(it);
            else it->leaving = true;
            return Status::Ok();
        });
        if (status.ok() && !at_once) after = "The server " + name + " gives its rows to the others first, and is removed then. ugarit-admin cluster status shows it until that is done";
    } else if (verb == "promote" && words.size() > 1U) {
        return promote(name);
    } else if (verb == "check") {
        std::uint64_t index = 0;
        status = order_check(&index);
        if (!status.ok()) return status;
        std::string text;
        std::unique_lock lock(mu_);
        const auto summed = [&] {
            const auto now = Clock::now();
            return check_index_ >= index && std::all_of(peers_.begin(), peers_.end(), [&](const auto &p) {
                return p->stop || p->member.id.empty() || p->check_index >= index || p->copying || now - p->contact >= 2 * config_.election_time;
            });
        };
        const auto until = Clock::now() + 50s;
        while (!stop_ && !summed() && Clock::now() < until) (void)changed_.wait_for(lock, 100ms);
        text = config_.name + " " + (check_index_ >= index ? check_sum_ : "not finished") + "\n";
        for (const auto &peer : peers_) {
            if (peer->stop) continue;
            const auto result = peer->copying || peer->needs_copy ? std::string("different, gets a new copy") : peer->check_index < index ? std::string("not finished") : peer->check_sum;
            text += peer->member.name + " " + result + "\n";
        }
        answer = text;
        return Status::Ok();
    } else {
        return error(UGARIT_ERR_INVALID_ARG, "Unknown command for a cluster");
    }
    if (!status.ok()) return status;
    // The answer comes when a majority knows the new list.
    if (!wait_for([&] { return raft_->commit() >= members_change_; })) return error(UGARIT_ERR_WRITE_BUSY, "The change has not reached the majority of the servers yet. It may still do so");
    answer = after;
    return status;
}

Status ask(const std::string &address, const framework::net::SharedKey &key, const std::vector<std::string> &words, std::string &answer) {
    framework::net::Connection connection("The server " + address, 10s);
    Member found;
    auto status = greet(connection, key, address, {}, {}, {}, found);
    Writer body;
    for (const auto &word : words) body.text(word);
    std::string got;
    if (status.ok()) status = call(connection, Kind::Command, body.out, 70s, got);
    if (!status.ok()) return status;
    Reader in{got};
    const auto code = static_cast<ugarit_status_t>(in.number());
    answer = in.text();
    if (!in.ended()) return wrong_message();
    return code == UGARIT_OK ? Status::Ok() : error(code, answer);
}

bool read_status(std::string_view answer, std::vector<ServerInfo> &out) {
    Reader in{answer};
    out = read_servers(in);
    return in.ended();
}

} // namespace ugarit::dbms::cluster
