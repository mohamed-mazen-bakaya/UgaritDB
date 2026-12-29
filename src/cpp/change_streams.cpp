#include "change_streams.hpp"

#include "json.hpp"
#include "statement_context.hpp"
#include "ugarit/framework/prepared.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "sql_table_meta.hpp"
#include "storage_reclamation.hpp"
#include "time_series.hpp"

#include <algorithm>
#include <array>
#include <charconv>

namespace ugarit::dbms::streams {
namespace {

using framework::ColumnType;
using framework::MvccRow;
using sql_meta::read_str;
using sql_meta::read_u32;
using sql_meta::read_u64;
using sql_meta::write_str;
using sql_meta::write_u32;
using sql_meta::write_u64;

constexpr std::uint8_t format = 1U;
constexpr std::uint8_t in_key = 0x80U; // Beside the type of a column. Older records do not have it.
constexpr std::size_t page_rows = 256U;
constexpr std::string_view tables_root = "__sys/stream_tables/";
constexpr std::string_view last_number = "__sys/dbms/last_stream";

Status error(ugarit_status_t code, std::string message) { return Status::Error(code, framework::StatusDetail::NONE, std::move(message)); }
Status corruption() { return error(UGARIT_ERR_CORRUPTION, "Invalid record of a change stream"); }

std::string root_of(std::uint64_t number) { return "__stream/" + std::to_string(number) + "/"; }
std::string table_key(std::string_view table, const Follower &follower) {
    return std::string(tables_root) + std::string(table) + "/" + (follower.view ? "v" : "s") + follower.name;
}

void write_row(Bytes &out, const std::optional<Row> &row) {
    out.push_back(row ? 1U : 0U);
    if (!row) return;
    for (const auto &value : *row) sql_meta::write_literal(out, sql::Literal{value});
}

bool read_row(const Bytes &bytes, std::size_t &at, std::size_t columns, std::optional<Row> &out) {
    if (at >= bytes.size() || bytes[at] > 1U) return false;
    out.reset();
    if (bytes[at++] == 0U) return true;
    auto &row = out.emplace();
    for (std::size_t c = 0; c < columns; ++c) {
        std::optional<sql::Literal> value;
        if (!sql_meta::read_literal(bytes, at, value) || !value) return false;
        row.push_back(std::move(value->value));
    }
    return true;
}

Bytes encode(const Change &change) {
    Bytes out{format, static_cast<std::uint8_t>(change.kind)};
    write_u32(out, change.table_number);
    write_u64(out, static_cast<std::uint64_t>(change.micros));
    write_str(out, change.table);
    write_u32(out, static_cast<std::uint32_t>(change.columns.size()));
    for (const auto &column : change.columns) {
        write_str(out, column.name);
        out.push_back(static_cast<std::uint8_t>(static_cast<unsigned>(column.type) | (column.primary_key ? in_key : 0U)));
    }
    write_row(out, change.before);
    write_row(out, change.after);
    return out;
}

bool decode(const Bytes &bytes, Change &out) {
    if (bytes.size() < 2U || bytes[0] != format || bytes[1] > static_cast<std::uint8_t>(Change::Kind::Delete)) return false;
    out.kind = static_cast<Change::Kind>(bytes[1]);
    std::size_t at = 2;
    std::uint64_t micros = 0;
    std::uint32_t count = 0;
    if (!read_u32(bytes, at, out.table_number) || !read_u64(bytes, at, micros) || !read_str(bytes, at, out.table) || !read_u32(bytes, at, count) || count > bytes.size()) return false;
    out.micros = static_cast<std::int64_t>(micros);
    out.columns.assign(count, {});
    for (auto &column : out.columns) {
        if (!read_str(bytes, at, column.name) || at >= bytes.size()) return false;
        column.primary_key = (bytes[at] & in_key) != 0U;
        const auto type = static_cast<std::uint8_t>(bytes[at++] & ~in_key);
        if (type < static_cast<std::uint8_t>(ColumnType::INT64) || type > static_cast<std::uint8_t>(ColumnType::BOOL)) return false;
        column.type = static_cast<ColumnType>(type);
    }
    return read_row(bytes, at, count, out.before) && read_row(bytes, at, count, out.after) && at == bytes.size();
}

Status retire(MvccStore &store, MvccTransaction &tx, std::uint64_t number) {
    return store.put(tx, std::string(storage::retired_streams) + std::to_string(number), {1});
}

std::uint32_t check_of(const Bytes &value) { return ugarit_crc32c(0U, value.data(), value.size()); }

template <typename Number>
bool take(std::string_view &text, char end, Number &out, int base = 10) {
    const auto size = end == '\0' ? text.size() : text.find(end);
    if (size == std::string_view::npos || size == 0U) return false;
    const auto read = std::from_chars(text.data(), text.data() + size, out, base);
    if (read.ec != std::errc{} || read.ptr != text.data() + size) return false;
    text.remove_prefix(end == '\0' ? size : size + 1U);
    return true;
}

// The end of a key: 20 digits, "/", 10 digits
bool take_position(std::string_view key, std::size_t prefix, Position &out) {
    if (key.size() != prefix + 31U) return false;
    key.remove_prefix(prefix);
    return take(key, '/', out.commit) && take(key, '\0', out.number);
}

} // namespace

Bytes encode(const Row &values) {
    Bytes out{format};
    write_u32(out, static_cast<std::uint32_t>(values.size()));
    write_row(out, values);
    return out;
}

Status decode(const Bytes &bytes, Row &out) {
    std::size_t at = 1;
    std::uint32_t count = 0;
    std::optional<Row> row;
    if (bytes.empty() || bytes[0] != format || !read_u32(bytes, at, count) || count > bytes.size() || !read_row(bytes, at, count, row) || !row || at != bytes.size()) return corruption();
    out = std::move(*row);
    return Status::Ok();
}

std::string records_of(std::uint64_t number) { return root_of(number) + "r/"; }
std::string groups_of(std::uint64_t number) { return root_of(number) + "g/"; }
std::string position_of(std::uint64_t number) { return root_of(number) + "p"; }

Bytes encode(const Stream &stream) {
    Bytes out{format};
    write_u64(out, stream.number);
    write_str(out, stream.keep);
    write_u32(out, static_cast<std::uint32_t>(stream.tables.size()));
    for (const auto &table : stream.tables) {
        write_u32(out, table.number);
        write_str(out, table.name);
    }
    return out;
}

Bytes encode(const ContinuousView &view) {
    Bytes out{format};
    write_u64(out, view.number);
    write_str(out, view.table);
    return out;
}

Status decode(const Bytes &bytes, Stream &out) {
    std::size_t at = 1;
    std::uint32_t count = 0;
    bool good = !bytes.empty() && bytes[0] == format && read_u64(bytes, at, out.number) && read_str(bytes, at, out.keep) && read_u32(bytes, at, count) && count <= bytes.size();
    out.tables.assign(good ? count : 0U, {});
    for (auto &table : out.tables) good = good && read_u32(bytes, at, table.number) && read_str(bytes, at, table.name);
    return good && at == bytes.size() ? Status::Ok() : error(UGARIT_ERR_CORRUPTION, "Invalid definition of a change stream");
}

Status decode(const Bytes &bytes, ContinuousView &out) {
    std::size_t at = 1;
    const bool good = !bytes.empty() && bytes[0] == format && read_u64(bytes, at, out.number) && read_str(bytes, at, out.table) && at == bytes.size();
    return good ? Status::Ok() : error(UGARIT_ERR_CORRUPTION, "Invalid definition of a continuous view");
}

Status load(const MvccStore &store, const MvccTransaction &tx, std::string_view name, Stream &out) {
    bool found = false;
    Bytes bytes;
    const auto status = store.get(tx, std::string(root) + std::string(name), &found, &bytes);
    if (!status.ok()) return status;
    return found ? decode(bytes, out) : error(UGARIT_ERR_NOT_FOUND, "Stream not found: " + std::string(name));
}

Status find_view(const MvccStore &store, const MvccTransaction &tx, std::string_view name, std::optional<ContinuousView> &out) {
    out.reset();
    bool found = false;
    Bytes bytes;
    const auto status = store.get(tx, std::string(views_root) + std::string(name), &found, &bytes);
    return status.ok() && found ? decode(bytes, out.emplace()) : status;
}

Status new_number(MvccStore &store, MvccTransaction &tx, std::uint64_t &out) {
    bool found = false;
    Bytes bytes;
    auto status = store.get(tx, last_number, &found, &bytes);
    if (!status.ok()) return status;
    std::size_t at = 0;
    out = 0;
    if (found && !read_u64(bytes, at, out)) return corruption();
    ++out;
    bytes.clear();
    write_u64(bytes, out);
    return store.put(tx, last_number, bytes);
}

Status followers_of(const MvccStore &store, const MvccTransaction &tx, std::string_view table, std::vector<Follower> &out) {
    const auto prefix = table_key(table, {}).substr(0, tables_root.size() + table.size() + 1U);
    std::vector<MvccRow> rows;
    const auto status = store.scan_prefix(tx, prefix, &rows);
    for (const auto &row : rows) {
        if (row.key.size() > prefix.size() + 1U) out.push_back({row.key.substr(prefix.size() + 1U), row.key[prefix.size()] == 'v'});
    }
    return status;
}

Status follow(MvccStore &store, MvccTransaction &tx, std::string_view table, const Follower &follower, std::uint64_t number, std::uint32_t table_number) {
    Bytes value;
    write_u64(value, number);
    write_u32(value, table_number);
    return store.put(tx, table_key(table, follower), value);
}

Status unfollow(MvccStore &store, MvccTransaction &tx, std::string_view table, const Follower &follower) { return store.del(tx, table_key(table, follower)); }

Status drop(MvccStore &store, MvccTransaction &tx, std::string_view name) {
    Stream stream;
    auto status = load(store, tx, name, stream);
    for (const auto &table : stream.tables) {
        if (status.ok()) status = unfollow(store, tx, table.name, {std::string(name)});
    }
    if (status.ok()) status = store.del(tx, std::string(root) + std::string(name));
    if (status.ok()) status = retire(store, tx, stream.number);
    std::vector<MvccRow> grants;
    if (status.ok()) status = store.scan_prefix(tx, std::string(grants_root) + std::string(name) + "/", &grants);
    for (const auto &grant : grants) {
        if (status.ok()) status = store.del(tx, grant.key);
    }
    return status;
}

Status drop_view(MvccStore &store, MvccTransaction &tx, std::string_view name) {
    std::optional<ContinuousView> view;
    auto status = find_view(store, tx, name, view);
    if (!status.ok() || !view) return status;
    status = unfollow(store, tx, view->table, {std::string(name), true});
    if (status.ok()) status = store.del(tx, std::string(views_root) + std::string(name));
    return status.ok() ? retire(store, tx, view->number) : status;
}

Status remove_table(MvccStore &store, MvccTransaction &tx, std::string_view name, std::string_view table) {
    Stream stream;
    auto status = load(store, tx, name, stream);
    if (!status.ok()) return status;
    std::erase_if(stream.tables, [&](const auto &one) { return one.name == table; });
    if (stream.tables.empty()) return drop(store, tx, name);
    status = unfollow(store, tx, table, {std::string(name)});
    return status.ok() ? store.put(tx, std::string(root) + std::string(name), encode(stream)) : status;
}

std::string to_json(const Change &change, const Row &row) {
    std::string out = "{";
    for (std::size_t c = 0; c < row.size(); ++c) {
        out += (c != 0U ? "," : "") + json::quote(change.columns[c].name) + ":";
        json::add_value(out, row[c], change.columns[c].type == ColumnType::BLOB);
    }
    return out + "}";
}

std::string_view to_text(Change::Kind kind) { return kind == Change::Kind::Insert ? "INSERT" : kind == Change::Kind::Update ? "UPDATE" : "DELETE"; }

Status Recorder::open(std::string_view table) {
    streams_.clear();
    composite_key_.clear();
    const auto prefix = table_key(table, {}).substr(0, tables_root.size() + table.size() + 1U);
    std::vector<MvccRow> rows;
    auto status = store_.scan_prefix(tx_, prefix, &rows);
    bool streamed = false;
    for (const auto &row : rows) {
        std::size_t at = 0;
        streamed = streamed || (row.key.size() > prefix.size() && row.key[prefix.size()] == 's');
        auto &[number, table_number] = streams_.emplace_back();
        if (!read_u64(row.value, at, number) || !read_u32(row.value, at, table_number)) return corruption();
    }
    if (status.ok() && streamed) {
        sql_meta::TableExtendedMeta meta;
        status = sql_meta::load_table_meta(store_, tx_, std::string(table), meta);
        composite_key_ = std::move(meta.composite_pk);
    }
    return status;
}

namespace {
Status append(MvccStore &store, MvccTransaction &tx, std::uint64_t number, const Change &change) {
    auto value = encode(change);
    if (statement_context.appended != nullptr) statement_context.appended->push_back({records_of(number), value});
    return store.append(tx, records_of(number), std::move(value));
}
} // namespace

Status Recorder::add(const framework::TableSchema &table, const Row *before, const Row *after) {
    if (!used()) return Status::Ok();
    Change change{before == nullptr ? Change::Kind::Insert : after == nullptr ? Change::Kind::Delete : Change::Kind::Update, 0U, times::now().micros, table.name, table.columns, {}, {}};
    for (auto &column : change.columns) column.primary_key = column.primary_key || std::ranges::find(composite_key_, column.name) != composite_key_.end();
    if (before != nullptr) change.before = *before;
    if (after != nullptr) change.after = *after;
    for (const auto &[number, table_number] : streams_) {
        change.table_number = table_number;
        const auto status = append(store_, tx_, number, change);
        if (!status.ok()) return status;
    }
    return Status::Ok();
}

Status Recorder::start(std::uint64_t number) { return append(store_, tx_, number, Change{Change::Kind::Start, 0U, times::now().micros, {}, {}, {}, {}}); }

std::string to_text(const Position &position) {
    std::array<char, 9> check{};
    const auto end = std::to_chars(check.data(), check.data() + check.size(), position.check, 16).ptr;
    return std::to_string(position.commit) + "." + std::to_string(position.number) + "." + std::string(check.data(), end);
}

Status read_from(const MvccStore &store, const MvccTransaction &tx, std::uint64_t number, std::string &key, const Visit &visit) {
    const auto prefix = records_of(number);
    std::vector<MvccRow> rows;
    do {
        auto status = store.scan_prefix_page(tx, prefix, key, page_rows, &rows);
        if (!status.ok()) return status;
        for (const auto &row : rows) {
            Position position;
            Change change;
            if (!take_position(row.key, prefix.size(), position) || !decode(row.value, change)) return corruption();
            position.check = check_of(row.value);
            bool done = false;
            if (change.kind != Change::Kind::Start) status = visit(position, std::move(change), done);
            if (!status.ok()) return status;
            key = row.key;
            if (done) return status;
        }
    } while (rows.size() == page_rows);
    return Status::Ok();
}

Status read(const MvccStore &store, const MvccTransaction &tx, std::uint64_t number, const std::optional<std::string> &after, const Visit &visit, bool including) {
    std::string key;
    if (after) {
        std::string_view text = *after;
        Position position;
        if (!take(text, '.', position.commit) || !take(text, '.', position.number) || !take(text, '\0', position.check, 16) || position.number > 9'999'999'999U) {
            return error(UGARIT_ERR_INVALID_ARG, "Not the change_id of a stream: " + after->substr(0, 100U));
        }
        key = MvccStore::appended_key(records_of(number), position.commit, position.number);
        bool found = false;
        Bytes record;
        const auto status = store.get(tx, key, &found, &record);
        if (!status.ok()) return status;
        if (!found || check_of(record) != position.check) {
            return error(UGARIT_ERR_NOT_FOUND, "The stream does not have this change any more, so later ones can be gone too. Read the tables again and go on "
                                               "from last_change_id in information_schema.streams");
        }
        if (including) key.back() = static_cast<char>(key.back() - 1); // It begins strictly behind the key.
    }
    return read_from(store, tx, number, key, visit);
}

Status first_position(const MvccStore &store, const MvccTransaction &tx, std::uint64_t number, std::optional<Position> &out) {
    out.reset();
    const auto prefix = records_of(number);
    std::vector<MvccRow> rows;
    const auto status = store.scan_prefix_page(tx, prefix, {}, 1U, &rows);
    if (!status.ok() || rows.empty()) return status;
    if (!take_position(rows.front().key, prefix.size(), out.emplace())) return corruption();
    out->check = check_of(rows.front().value);
    return status;
}

Status last_position(const MvccStore &store, const MvccTransaction &tx, std::uint64_t number, std::optional<Position> &out) {
    out.reset();
    const auto prefix = records_of(number);
    std::vector<MvccRow> rows;
    // The commits are in order, so the last one is found by halving.
    const auto at_or_behind = [&](std::uint64_t commit, std::uint64_t item, bool &found) {
        auto key = MvccStore::appended_key(prefix, commit, item);
        key.back() = static_cast<char>(key.back() - 1); // The page begins strictly behind it.
        const auto status = store.scan_prefix_page(tx, prefix, key, 1U, &rows);
        found = !rows.empty();
        return status;
    };
    std::uint64_t low = 0, high = tx.snapshot_ts() + 2U; // Something is behind low, and nothing behind high.
    bool found = false;
    auto status = at_or_behind(0U, 0U, found);
    if (!status.ok() || !found) return status;
    while (status.ok() && high - low > 1U) {
        const auto middle = low + (high - low) / 2U;
        status = at_or_behind(middle, 0U, found);
        (found ? low : high) = middle;
    }
    const auto commit = low;
    low = 0;
    high = 10'000'000'000U;
    while (status.ok() && high - low > 1U) {
        const auto middle = low + (high - low) / 2U;
        status = at_or_behind(commit, middle, found);
        (found ? low : high) = middle;
    }
    if (status.ok()) status = at_or_behind(commit, low, found);
    if (!status.ok()) return status;
    if (!found || !take_position(rows.front().key, prefix.size(), out.emplace())) return corruption();
    out->check = check_of(rows.front().value);
    return status;
}

Status is_behind(const MvccStore &store, const MvccTransaction &tx, std::uint64_t number, bool &out) {
    bool found = false;
    Bytes position;
    auto status = store.get(tx, position_of(number), &found, &position);
    std::vector<MvccRow> rows;
    if (status.ok()) status = store.scan_prefix_page(tx, records_of(number), std::string(position.begin(), position.end()), 1U, &rows);
    out = !rows.empty();
    return status;
}

Status remove_old(MvccStore &store, MvccTransaction &tx, std::uint64_t number, std::int64_t before, std::size_t limit, std::size_t &removed) {
    const auto prefix = records_of(number);
    std::string key, old;
    std::vector<MvccRow> rows;
    do {
        auto status = store.scan_prefix_page(tx, prefix, key, page_rows, &rows);
        if (!status.ok()) return status;
        for (const auto &row : rows) {
            Change change;
            if (!decode(row.value, change)) return corruption();
            if (change.micros >= before) return Status::Ok();
            if (!old.empty()) {
                status = store.del(tx, old);
                if (!status.ok()) return status;
                ++removed;
            }
            key = old = row.key;
        }
    } while (rows.size() == page_rows && removed < limit);
    return Status::Ok();
}

const std::vector<framework::ColumnDef> &columns() {
    static const std::vector<framework::ColumnDef> all{{"change_id", ColumnType::TEXT, false, false},  {"commit_number", ColumnType::INT64, false, false},
                                                       {"changed_at", ColumnType::TEXT, false, false}, {"table_name", ColumnType::TEXT, false, false},
                                                       {"operation", ColumnType::TEXT, false, false},  {"old_row", ColumnType::TEXT, true, false},
                                                       {"new_row", ColumnType::TEXT, true, false}};
    return all;
}

const std::vector<sql::ColumnExtDef> &types() {
    static const auto all = [] {
        std::vector<sql::ColumnExtDef> out;
        for (const auto &column : columns()) out.emplace_back().name = column.name;
        out[2].logical_type = sql::LogicalType::Timestamp;
        return out;
    }();
    return all;
}

} // namespace ugarit::dbms::streams
