#include "placement.hpp"

#include "cluster_messages.hpp"

#include <algorithm>
#include <charconv>
#include <mutex>
#include <utility>

namespace ugarit::dbms::cluster {

using framework::MvccRow;
using framework::StatusDetail;
using Range = framework::Placement::Range;

namespace {

using Bytes = std::vector<std::uint8_t>;

constexpr std::string_view dropped_name = "-";
constexpr std::size_t number_bytes = 4;

Bytes finish(Writer &out) { return {out.out.begin(), out.out.end()}; }
Reader reader(const Bytes &bytes) { return {{reinterpret_cast<const char *>(bytes.data()), bytes.size()}}; }

std::string number_text(std::uint32_t number) {
    std::string out;
    for (int shift = 24; shift >= 0; shift -= 8) out.push_back(static_cast<char>(number >> static_cast<unsigned>(shift)));
    return out;
}

bool take_table(std::string_view &rest, std::uint64_t &table) {
    const auto [end, failed] = std::from_chars(rest.data(), rest.data() + rest.size(), table);
    if (failed != std::errc{} || end == rest.data() + rest.size() || *end != '/') return false;
    rest.remove_prefix(static_cast<std::size_t>(end - rest.data()) + 1U);
    return true;
}

std::uint32_t read_number(std::string_view text) {
    std::uint32_t out = 0;
    for (const char c : text.substr(0U, number_bytes)) out = out << 8U | static_cast<std::uint8_t>(c);
    return out;
}

// Which partition a row belongs to. False for everything that all servers have
bool partition_of(std::string_view key, std::uint64_t &table, std::uint32_t &partition) {
    struct Kind {
        std::string_view root, middle;
    };
    static constexpr Kind kinds[] = {{"__row/", "r/"}, {"__coldelta/", ""}, {"__colmain/", "p"}};
    for (const auto &kind : kinds) {
        if (!key.starts_with(kind.root)) continue;
        auto rest = key.substr(kind.root.size());
        if (!take_table(rest, table) || !rest.starts_with(kind.middle)) return false;
        rest.remove_prefix(kind.middle.size());
        if (rest.size() < number_bytes) return false;
        partition = read_number(rest);
        return true;
    }
    return false;
}

Status damaged() { return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "What says where the rows of a table are is damaged"); }

// Changes placed by one key below placement_root.
bool change(Placed &placed, std::string_view key, const Bytes *value) {
    auto rest = key.substr(placement_root.size());
    std::uint64_t table = 0;
    if (!take_table(rest, table)) return false;
    auto &entry = placed.tables[table];
    bool good = true;
    if (rest == dropped_name) {
        entry.dropped = value != nullptr;
    } else if (rest.size() != number_bytes) {
        good = false;
    } else if (value == nullptr) {
        entry.partitions.erase(read_number(rest));
    } else {
        good = decode_place(*value, entry.partitions[read_number(rest)]);
    }
    if (!entry.dropped && entry.partitions.empty()) placed.tables.erase(table);
    return good;
}

} // namespace

// ---- What is stored ------------------------------------------------------------

Bytes encode_rule(const Rule &rule) {
    Writer out;
    out.number(1U).number(rule.copies).texts(rule.servers).number(rule.fixed.size());
    for (const auto &[partition, servers] : rule.fixed) out.number(partition).texts(servers);
    return finish(out);
}

bool decode_rule(const Bytes &bytes, Rule &out) {
    auto in = reader(bytes);
    out = {};
    if (in.number() != 1U) return false;
    out.copies = static_cast<std::uint32_t>(in.number());
    out.servers = in.texts();
    for (auto count = in.number(); count > 0U && in.good; --count) {
        const auto partition = static_cast<std::uint32_t>(in.number());
        out.fixed[partition] = in.texts();
    }
    return in.ended();
}

bool Place::has(std::string_view server) const { return std::find(complete.begin(), complete.end(), server) != complete.end(); }

Bytes encode_place(const Place &place) {
    Writer out;
    out.number(1U).texts(place.complete).text(place.coming);
    return finish(out);
}

bool decode_place(const Bytes &bytes, Place &out) {
    auto in = reader(bytes);
    if (in.number() != 1U) return false;
    out.complete = in.texts();
    out.coming = in.text();
    return in.ended();
}

Bytes encode_moving(const Moving &moving) {
    Writer out;
    out.number(1U).text(moving.to).number(moving.range).text(moving.after).yes(moving.brings);
    return finish(out);
}

bool decode_moving(const Bytes &bytes, Moving &out) {
    auto in = reader(bytes);
    if (in.number() != 1U) return false;
    out.to = in.text();
    out.range = in.number();
    out.after = in.text();
    out.brings = in.yes();
    return in.ended();
}

std::string rule_key(std::uint64_t table) { return std::string(rules_root) + std::to_string(table); }
std::string place_prefix(std::uint64_t table) { return std::string(placement_root) + std::to_string(table) + "/"; }
std::string place_key(std::uint64_t table, std::uint32_t partition) { return place_prefix(table) + number_text(partition); }
std::string dropped_key(std::uint64_t table) { return place_prefix(table) + std::string(dropped_name); }
std::string moving_key(std::uint64_t table, std::uint32_t partition) {
    return std::string(moving_root) + std::to_string(table) + "/" + number_text(partition);
}

std::vector<Range> key_ranges(std::uint64_t table) {
    std::vector<Range> out;
    for (const std::string_view root : {"__coldelta/", "__colmain/", "__row/"}) {
        const auto start = std::string(root) + std::to_string(table);
        out.push_back({start + "/", start + "0"}); // The character after the slash
    }
    return out;
}

std::vector<Range> key_ranges(std::uint64_t table, std::uint32_t partition) {
    const auto id = std::to_string(table);
    std::vector<Range> out;
    for (const auto &start : {"__coldelta/" + id + "/", "__colmain/" + id + "/p", "__row/" + id + "/r/"}) {
        out.push_back({start + number_text(partition), start + number_text(partition + 1U)});
    }
    return out;
}

namespace {

Status rows_of(framework::MvccStore &store, const framework::MvccTransaction &tx, std::string_view root, std::uint64_t table, std::vector<MvccRow> &out) {
    return store.scan_prefix(tx, std::string(root) + std::to_string(table) + "/", &out);
}

} // namespace

Status remove_table(framework::MvccStore &store, framework::MvccTransaction &tx, std::uint64_t table) {
    std::vector<MvccRow> places, moving;
    auto status = rows_of(store, tx, placement_root, table, places);
    if (status.ok()) status = rows_of(store, tx, moving_root, table, moving);
    if (status.ok() && !places.empty()) status = store.put(tx, dropped_key(table), {1U});
    places.insert(places.end(), moving.begin(), moving.end());
    for (const auto &row : places) {
        if (status.ok()) status = store.del(tx, row.key);
    }
    return status.ok() ? store.del(tx, rule_key(table)) : status;
}

Status move_table(framework::MvccStore &store, framework::MvccTransaction &tx, std::uint64_t from, std::uint64_t to) {
    std::vector<MvccRow> places;
    bool found = false;
    Bytes rule;
    auto status = store.get(tx, rule_key(from), &found, &rule);
    if (!status.ok() || !found) return status;
    status = store.put(tx, rule_key(to), rule);
    if (status.ok()) status = rows_of(store, tx, placement_root, from, places);
    for (const auto &row : places) {
        Place place;
        if (!status.ok()) return status;
        if (!decode_place(row.value, place)) return damaged();
        if (place.nowhere()) continue;
        place.coming.clear();
        status = store.put(tx, place_prefix(to) + row.key.substr(place_prefix(from).size()), encode_place(place));
    }
    return status.ok() ? remove_table(store, tx, from) : status;
}

Status remove_partition(framework::MvccStore &store, framework::MvccTransaction &tx, std::uint64_t table, std::uint32_t partition) {
    bool found = false;
    Bytes bytes;
    auto status = store.get(tx, rule_key(table), &found, &bytes);
    if (!status.ok() || !found) return status;
    Rule rule;
    if (!decode_rule(bytes, rule)) return damaged();
    if (rule.fixed.erase(partition) != 0U) status = store.put(tx, rule_key(table), encode_rule(rule));
    if (status.ok()) status = store.get(tx, place_key(table, partition), &found, &bytes);
    if (status.ok() && found) status = store.put(tx, place_key(table, partition), encode_place({}));
    return status.ok() ? store.del(tx, moving_key(table, partition)) : status;
}

// ---- One state -------------------------------------------------------------------

const Place *Placed::find(std::uint64_t table, std::uint32_t partition) const {
    const auto t = tables.find(table);
    if (t == tables.end()) return nullptr;
    const auto p = t->second.partitions.find(partition);
    return p == t->second.partitions.end() ? nullptr : &p->second;
}

std::vector<Range> Placed::absent(std::string_view server) const {
    std::vector<Range> out;
    const auto add = [&](std::vector<Range> ranges) { std::move(ranges.begin(), ranges.end(), std::back_inserter(out)); };
    for (const auto &[id, table] : tables) {
        if (table.dropped) {
            add(key_ranges(id));
            continue;
        }
        for (const auto &[number, place] : table.partitions) {
            if (!place.stored(server)) add(key_ranges(id, number));
        }
    }
    std::sort(out.begin(), out.end(), [](const auto &a, const auto &b) { return a.begin < b.begin; });
    return out;
}

std::vector<Range> Placed::divided() const { return absent({}); }

// ---- All states that snapshots can need ----------------------------------------------

std::shared_ptr<const Places::Version> Places::make(std::shared_ptr<const Placed> placed) const {
    auto out = std::make_shared<Version>();
    const auto add = [&](std::vector<Range> ranges, const Place *place) {
        for (auto &range : ranges) out->away.push_back({std::move(range.begin), std::move(range.end), place});
    };
    for (const auto &[id, table] : placed->tables) {
        if (table.dropped) {
            add(key_ranges(id), nullptr);
            continue;
        }
        for (const auto &[number, place] : table.partitions) {
            if (!place.has(self_)) add(key_ranges(id, number), place.nowhere() ? nullptr : &place);
        }
    }
    std::sort(out->away.begin(), out->away.end(), [](const auto &a, const auto &b) { return a.begin < b.begin; });
    out->placed = std::move(placed);
    return out;
}

Status Places::load(framework::MvccStore &store) {
    framework::MvccTransaction tx;
    auto status = store.begin(&tx);
    std::vector<MvccRow> rows;
    if (status.ok()) status = store.scan_prefix(tx, placement_root, &rows);
    const auto snapshot = tx.snapshot_ts();
    if (tx.is_active()) store.abort(tx);
    return status.ok() ? replace(snapshot, rows) : status;
}

Status Places::replace(std::uint64_t snapshot, const std::vector<MvccRow> &rows) {
    auto placed = std::make_shared<Placed>();
    for (const auto &row : rows) {
        if (!change(*placed, row.key, &row.value)) return damaged();
    }
    const bool divides = placed->divides();
    auto version = make(std::move(placed));
    const std::unique_lock lock(mu_);
    versions_ = {{snapshot, std::move(version)}};
    divides_ = divides;
    return Status::Ok();
}

void Places::forget(std::uint64_t before) {
    const std::unique_lock lock(mu_);
    while (versions_.size() > 1U && std::next(versions_.begin())->first <= before) versions_.erase(versions_.begin());
    if (versions_.size() == 1U && !versions_.begin()->second->placed->divides()) divides_ = false;
}

std::shared_ptr<const Places::Version> Places::version(std::uint64_t snapshot) const {
    const std::shared_lock lock(mu_);
    const auto after = versions_.upper_bound(snapshot);
    return after == versions_.begin() ? after->second : std::prev(after)->second;
}

std::shared_ptr<const Placed> Places::at(std::uint64_t snapshot) const { return version(snapshot)->placed; }

std::shared_ptr<const Placed> Places::newest() const {
    const std::shared_lock lock(mu_);
    return std::prev(versions_.end())->second->placed;
}

bool Places::applying(const framework::LogEntry &entry) {
    only_.reset();
    const auto from = [&](std::string_view root) {
        return std::lower_bound(entry.writes.begin(), entry.writes.end(), root, [](const auto &w, std::string_view k) { return w.key < k; });
    };
    if (const auto it = from(moving_root); it != entry.writes.end() && it->key.starts_with(moving_root) && it->value) {
        Moving moving;
        if (decode_moving(*it->value, moving) && moving.brings) only_ = moving.to;
    }
    auto it = from(placement_root);
    if (it == entry.writes.end() || !it->key.starts_with(placement_root)) return only_.has_value();
    auto next = std::make_shared<Placed>(*newest());
    for (; it != entry.writes.end() && it->key.starts_with(placement_root); ++it) {
        // Only this code writes them, and every entry has a checksum.
        (void)change(*next, it->key, it->value.get());
    }
    const bool divides = next->divides();
    auto version = make(std::move(next));
    const std::unique_lock lock(mu_);
    versions_[entry.index] = std::move(version);
    divides_ = divides_ || divides;
    return only_.has_value();
}

bool Places::keeps(std::string_view key) const {
    std::uint64_t table = 0;
    std::uint32_t partition = 0;
    if (!partition_of(key, table, partition)) return true;
    if (only_) return *only_ == self_;
    const auto placed = newest();
    const auto found = placed->tables.find(table);
    if (found == placed->tables.end()) return true;
    if (found->second.dropped) return false;
    const auto place = found->second.partitions.find(partition);
    return place == found->second.partitions.end() || place->second.stored(self_);
}

const Places::Away *Places::find(const Version &version, std::string_view key) {
    const auto it = std::upper_bound(version.away.begin(), version.away.end(), key, [](std::string_view k, const auto &away) { return k < away.end; });
    return it == version.away.end() ? nullptr : &*it;
}

framework::Placement::Piece Places::piece(std::string_view key, std::uint64_t snapshot) const {
    const auto of = version(snapshot);
    const auto *next = find(*of, key);
    if (next == nullptr) return {};
    return key < next->begin ? Piece{true, next->begin} : Piece{false, next->end};
}

Status Places::get(std::uint64_t snapshot, std::string_view key, framework::PageValue *out_value) const {
    std::vector<Row> rows;
    bool done = false;
    *out_value = nullptr;
    const auto status = scan(snapshot, key, false, std::string(key) + '\0', 1U, &rows, &done);
    if (status.ok() && !rows.empty()) *out_value = std::move(rows.front().value);
    return status;
}

Status Places::scan(std::uint64_t snapshot, std::string_view start, bool after, std::string_view end, std::size_t limit,
                    std::vector<Row> *out_rows, bool *out_done) const {
    const auto of = version(snapshot);
    const auto *away = find(*of, start);
    if (away == nullptr || start < away->begin) return damaged();
    if (away->place == nullptr) {
        *out_done = true;
        return Status::Ok();
    }
    if (away->place->complete.empty() || !read_) {
        return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "Some rows of this table are on no server of the cluster that this one can ask");
    }
    return read_(away->place->complete, snapshot, start, after, end, limit, out_rows, out_done);
}

std::vector<Range> Places::absent(std::uint64_t snapshot) const { return at(snapshot)->absent(self_); }

} // namespace ugarit::dbms::cluster
