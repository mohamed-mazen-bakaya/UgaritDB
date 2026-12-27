#pragma once

#include "sql_planner.hpp"
#include "sql_storage_helpers.hpp"
#include "sql_table_meta.hpp"

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// The partitions of a table. In storage format 2, each one has its own part of
// the keys and its own blocks: a row ID starts with the number of its partition.
// The primary key is unique in the whole table, so an entry for each key says in
// which partition its row is.
namespace ugarit::dbms::sql_partitions {

using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;
using sql::Value;
using sql_storage::Bytes;

inline constexpr std::size_t number_bytes = 4;

// Of a RANGE table with rows from before its first partition
inline constexpr std::uint32_t no_partition = 0;

inline std::string prefix_of(std::uint32_t number) {
    std::string out;
    for (int shift = 24; shift >= 0; shift -= 8) out.push_back(static_cast<char>(number >> static_cast<unsigned>(shift)));
    return out;
}

inline std::string keys_root(std::uint64_t table_id) { return "__partkey/" + std::to_string(table_id) + "/"; }

// As information_schema.partitions shows it
inline std::string name_of(const std::string &table, const sql_meta::PartitionMeta &meta, std::uint32_t number) {
    if (meta.kind == sql::PartitionKind::Hash) return table + "_h" + std::to_string(number);
    for (const auto &range : meta.ranges) {
        if (range.id == number) return range.name;
    }
    return "(default)";
}

// All that the table has, also the one for rows from before the first partition
inline std::vector<std::uint32_t> numbers_of(const sql_meta::PartitionMeta &meta) {
    std::vector<std::uint32_t> out;
    if (meta.kind == sql::PartitionKind::Hash) {
        for (std::uint32_t i = 0; i < meta.hash_buckets; ++i) out.push_back(i);
        return out;
    }
    out.push_back(no_partition);
    for (const auto &range : meta.ranges) out.push_back(range.id);
    return out;
}

inline Status invalid(std::string message) {
    return Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, std::move(message));
}

struct Partitioning {
    std::optional<sql_meta::PartitionMeta> meta;
    std::string table;
    std::uint64_t table_id = 0;
    std::size_t column = 0;
    sql::ColumnExtDef type;
    std::optional<std::size_t> primary; // The column of a primary key on one column

    // Whether each partition has its own storage
    [[nodiscard]] bool split() const { return meta && meta->split; }
    // Whether the primary key has entries under keys_root
    [[nodiscard]] bool keyed() const { return split() && primary; }

    [[nodiscard]] int compare(const Value &a, const Value &b) const {
        if (type.logical_type == sql::LogicalType::Decimal) {
            sql_meta::i128 x = 0, y = 0;
            if (sql_meta::parse_decimal(a, type.precision, type.scale, x).ok() && sql_meta::parse_decimal(b, type.precision, type.scale, y).ok()) {
                return x < y ? -1 : x > y ? 1 : 0;
            }
        }
        return a < b ? -1 : b < a ? 1 : 0;
    }
    [[nodiscard]] static bool open(const Value &bound) { return std::holds_alternative<std::monostate>(bound); }
    [[nodiscard]] bool inside(const sql_meta::RangePartitionDef &range, const Value &value) const {
        return (open(range.from_val.value) || compare(value, range.from_val.value) >= 0) &&
               (open(range.to_val.value) || compare(value, range.to_val.value) < 0);
    }
    [[nodiscard]] std::uint32_t bucket(const Value &value) const {
        if (open(value)) return 0U;
        std::uint64_t hash = 1469598103934665603ULL;
        for (const char c : sql_storage::key_suffix(value)) {
            hash ^= static_cast<std::uint8_t>(c);
            hash *= 1099511628211ULL;
        }
        return static_cast<std::uint32_t>((hash ^ hash >> 32U) % meta->hash_buckets);
    }

    // What the row ID starts with. Refuses a row that belongs to no partition.
    Status place(const std::vector<Value> &row, std::string &prefix) const {
        prefix.clear();
        if (!meta) return Status::Ok();
        const auto &value = row[column];
        std::uint32_t number = no_partition;
        if (meta->kind == sql::PartitionKind::Hash) {
            number = bucket(value);
        } else if (!meta->ranges.empty()) {
            const auto found = std::find_if(meta->ranges.begin(), meta->ranges.end(),
                                            [&](const auto &range) { return !open(value) && inside(range, value); });
            if (found == meta->ranges.end()) return invalid("Partition key value does not match any RANGE partition on " + table);
            number = found->id;
        }
        if (split()) prefix = prefix_of(number);
        return Status::Ok();
    }

    // The same for a changed row. A row from before the first partition can keep its place.
    Status place(const std::vector<Value> &before, const std::vector<Value> &after, std::string_view id, std::string &prefix) const {
        if (!meta || before[column] != after[column]) return place(after, prefix);
        prefix = split() ? std::string(id.substr(0U, number_bytes)) : std::string{};
        return Status::Ok();
    }

    // The partitions that can have rows that pass, by their place in the list of partitions
    [[nodiscard]] std::vector<std::size_t> matching(const std::vector<sql_planner::Filter> &filters) const {
        std::vector<std::size_t> out;
        if (!meta) return out;
        const bool hash = meta->kind == sql::PartitionKind::Hash;
        const std::size_t count = hash ? meta->hash_buckets : meta->ranges.size();
        for (std::size_t i = 0; i < count; ++i) {
            const bool possible = std::all_of(filters.begin(), filters.end(), [&](const auto &filter) {
                if (filter.column != column) return true;
                if (hash) return filter.op != sql::BinaryOp::Eq || bucket(filter.value) == i;
                const auto &from = meta->ranges[i].from_val.value, &to = meta->ranges[i].to_val.value;
                const auto fits = [&](const Value &bound) { return !open(bound) && bound.index() == filter.value.index(); };
                switch (filter.op) {
                case sql::BinaryOp::Eq: return (!fits(from) || compare(filter.value, from) >= 0) && (!fits(to) || compare(filter.value, to) < 0);
                case sql::BinaryOp::Lt: return !fits(from) || compare(from, filter.value) < 0;
                case sql::BinaryOp::Le: return !fits(from) || compare(from, filter.value) <= 0;
                case sql::BinaryOp::Gt:
                case sql::BinaryOp::Ge: return !fits(to) || compare(to, filter.value) > 0;
                default: return true;
                }
            });
            if (possible) out.push_back(i);
        }
        return out;
    }
    [[nodiscard]] std::size_t count() const {
        return !meta ? 0U : meta->kind == sql::PartitionKind::Hash ? meta->hash_buckets : meta->ranges.size();
    }

    // What the IDs of all rows that can pass start with, in order; nothing when all partitions can have some
    [[nodiscard]] std::optional<std::vector<std::string>> prefixes(const std::vector<sql_planner::Filter> &filters) const {
        if (!split()) return std::nullopt;
        const auto chosen = matching(filters);
        if (chosen.size() == count()) return std::nullopt;
        std::vector<std::string> out;
        if (meta->kind == sql::PartitionKind::Range) out.push_back(prefix_of(no_partition));
        for (const auto i : chosen) out.push_back(prefix_of(meta->kind == sql::PartitionKind::Hash ? static_cast<std::uint32_t>(i) : meta->ranges[i].id));
        std::sort(out.begin(), out.end());
        return out;
    }

    // The entry of a primary key. id is a whole row ID.
    Status add_key(MvccStore &store, MvccTransaction &tx, std::string_view id) const {
        const auto key = keys_root(table_id) + std::string(id.substr(number_bytes));
        bool found = false;
        Bytes ignored;
        const auto status = store.get(tx, key, &found, &ignored);
        if (!status.ok()) return status;
        if (found) return Status::Error(UGARIT_ERR_ALREADY_EXISTS, framework::StatusDetail::NONE, "Duplicate primary key in " + table);
        return store.put(tx, key, Bytes(id.begin(), id.begin() + number_bytes));
    }
    Status erase_key(MvccStore &store, MvccTransaction &tx, std::string_view id) const {
        return store.del(tx, keys_root(table_id) + std::string(id.substr(number_bytes)));
    }
    // The row ID that belongs to a primary key
    Status find_key(const MvccStore &store, const MvccTransaction &tx, const std::string &key, std::optional<std::string> &id) const {
        id.reset();
        bool found = false;
        Bytes number;
        const auto status = store.get(tx, keys_root(table_id) + key, &found, &number);
        if (!status.ok() || !found) return status;
        if (number.size() != number_bytes) {
            return Status::Error(UGARIT_ERR_CORRUPTION, framework::StatusDetail::NONE, "Invalid partition of a key of " + table);
        }
        id = std::string(number.begin(), number.end()) + key;
        return Status::Ok();
    }
};

// What the IDs of the rows that are read start with. among: only those of these partitions. An empty text: all
inline std::vector<std::string> only_among(std::optional<std::vector<std::string>> chosen, const std::vector<std::string> *among) {
    if (among == nullptr) return chosen ? std::move(*chosen) : std::vector<std::string>{std::string{}};
    if (!chosen) return *among;
    std::erase_if(*chosen, [&](const auto &prefix) { return !std::binary_search(among->begin(), among->end(), prefix); });
    return std::move(*chosen);
}
inline bool is_among(std::string_view row_id, const std::vector<std::string> *among) {
    return among == nullptr || std::binary_search(among->begin(), among->end(), row_id.substr(0U, number_bytes));
}

inline Status load(const MvccStore &store, const MvccTransaction &tx, const framework::TableSchema &table, Partitioning &out) {
    out = {};
    out.table = table.name;
    out.table_id = table.table_id;
    bool found = false;
    Bytes data;
    auto status = store.get(tx, sql_meta::partition_key(table.name), &found, &data);
    if (!status.ok() || !found) return status;
    status = sql_meta::decode_partition_meta(data, out.meta.emplace());
    if (!status.ok()) return status;
    const auto column = std::find_if(table.columns.begin(), table.columns.end(), [&](const auto &c) { return c.name == out.meta->column; });
    if (column == table.columns.end()) {
        return Status::Error(UGARIT_ERR_CORRUPTION, framework::StatusDetail::NONE, "Missing partition column of " + table.name);
    }
    out.column = static_cast<std::size_t>(column - table.columns.begin());
    std::size_t keys = 0;
    for (std::size_t c = 0; c < table.columns.size(); ++c) {
        if (!table.columns[c].primary_key) continue;
        out.primary = c;
        ++keys;
    }
    if (keys != 1U) out.primary.reset();
    if (column->type != framework::ColumnType::TEXT) return Status::Ok();
    sql_meta::TableExtendedMeta extended;
    status = sql_meta::load_table_meta(store, tx, table.name, extended);
    if (status.ok() && extended.columns.size() == table.columns.size()) out.type = extended.columns[out.column];
    return status;
}

} // namespace ugarit::dbms::sql_partitions
