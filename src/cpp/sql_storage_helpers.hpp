#pragma once

// Shared internal helpers for SQL storage engines (row and column).
// Not part of public API.

#include "statement_context.hpp"
#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/status.hpp"

#include <algorithm>
#include <array>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms {
namespace sql_storage {

using framework::IndexDef;
using framework::MvccRow;
using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;
using sql::Value;
using Bytes = std::vector<std::uint8_t>;

inline bool valid_number(std::string_view name) {
    return !name.empty() && name.size() <= 20U && name.front() != '0' &&
           name.find_first_not_of("0123456789") == std::string_view::npos;
}

struct IndexedColumn {
    const IndexDef &index;
    std::size_t column;
    std::string physical_name;
};

inline std::string key_suffix(const Value &value) {
    if (const auto *integer = std::get_if<std::int64_t>(&value)) {
        return framework::Catalog::encode_int64_ordered(*integer);
    }
    if (const auto *number = std::get_if<double>(&value)) {
        return framework::Catalog::encode_double_ordered(*number == 0.0 ? 0.0 : *number);
    }
    if (const auto *boolean = std::get_if<bool>(&value)) {
        return std::string(1, *boolean ? '\1' : '\0');
    }
    return std::get<std::string>(value);
}

inline Status read_index_storage(const MvccStore &store, const MvccTransaction &tx,
                                 const framework::TableSchema &table, std::string_view name,
                                 bool &ready, std::string &physical_name) {
    physical_name = name;
    Bytes marker;
    auto status = store.get(tx, "__idx/" + std::to_string(table.table_id) + "/" + std::string(name) + "/", &ready, &marker);
    if (!status.ok() || !ready || marker == Bytes{1}) return status;
    if (marker.size() < 2 || marker.front() != 2) {
        return Status::Error(UGARIT_ERR_CORRUPTION, framework::StatusDetail::NONE, "Invalid SQL index marker");
    }
    const std::string generation(marker.begin() + 1, marker.end());
    if (!valid_number(generation)) return Status::Error(UGARIT_ERR_CORRUPTION, framework::StatusDetail::NONE,
                                                                 "Invalid SQL index generation");
    physical_name = "/" + generation;
    return Status::Ok();
}

inline Status load_write_indexes(const MvccStore &store, const MvccTransaction &tx,
                                 const framework::TableSchema &table,
                                 std::vector<IndexedColumn> &indexes) {
    if (std::count_if(table.columns.begin(), table.columns.end(),
                      [](const auto &col) { return col.primary_key; }) > 1) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE,
                             "This row engine requires a single-column primary key or a keyless table");
    }
    for (const auto &index : table.indexes) {
        bool ready = false;
        std::string physical_name;
        auto status = read_index_storage(store, tx, table, index.name, ready, physical_name);
        if (!status.ok()) return status;
        if (!ready) return Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE,
                                         "Recreate catalog-only index in SQL before writing: " + index.name);
        if (index.column_names.size() != 1) return Status::Error(UGARIT_ERR_CORRUPTION, framework::StatusDetail::NONE,
                                                                 "Invalid SQL index definition");
        const auto column = std::find_if(table.columns.begin(), table.columns.end(),
                                         [&](const auto &col) { return col.name == index.column_names.front(); });
        if (column == table.columns.end()) return Status::Error(UGARIT_ERR_CORRUPTION, framework::StatusDetail::NONE,
                                                                "Missing SQL index column");
        indexes.push_back({index, static_cast<std::size_t>(column - table.columns.begin()), std::move(physical_name)});
    }
    return Status::Ok();
}

template <typename Visitor>
inline Status visit_prefix(const MvccStore &store, const MvccTransaction &tx,
                           std::string_view prefix, bool &done, Visitor visit, std::string after = {}) {
    constexpr std::size_t page_size = 64;
    std::vector<MvccRow> page;
    while (!done) {
        auto status = store.scan_prefix_page(tx, prefix, after, page_size, &page);
        if (!status.ok() || page.empty()) return status;
        after = page.back().key;
        for (auto &row : page) {
            status = statement_limits.check();
            if (!status.ok()) return status;
            status = visit(std::move(row), done);
            if (!status.ok() || done) return status;
        }
        if (page.size() < page_size) break;
    }
    return Status::Ok();
}

template <typename Visitor>
inline Status visit_candidates(const MvccStore &store, const MvccTransaction &tx,
                               const framework::TableSchema &table,
                               const std::optional<sql::BoundPredicate> &where, Visitor visit) {
    const auto prefix = "__row/" + std::to_string(table.table_id) + "/r/";
    bool done = false;
    if (!where || where->op != sql::PredicateOp::Equal) {
        return visit_prefix(store, tx, prefix, done, visit);
    }
    const auto &value = where->operand.value;
    if (std::holds_alternative<std::monostate>(value)) return Status::Ok();

    const auto lookup = [&](std::string key, bool from_index, bool &stop) {
        bool found = false;
        Bytes data;
        auto status = store.get(tx, key, &found, &data);
        if (!status.ok()) return status;
        if (found) return visit({std::move(key), std::move(data)}, stop);
        return from_index ? Status::Error(UGARIT_ERR_CORRUPTION, framework::StatusDetail::NONE,
                                          "SQL index points to a missing row") : Status::Ok();
    };
    if (table.columns[where->column_index].primary_key &&
        std::count_if(table.columns.begin(), table.columns.end(),
                      [](const auto &column) { return column.primary_key; }) == 1) {
        return lookup(prefix + key_suffix(value), false, done);
    }

    for (const auto &index : table.indexes) {
        if (index.column_names.size() != 1 ||
            index.column_names.front() != table.columns[where->column_index].name) continue;
        bool ready = false;
        std::string physical_name;
        auto status = read_index_storage(store, tx, table, index.name, ready, physical_name);
        if (!status.ok()) return status;
        if (!ready) continue;
        auto key = framework::Catalog::encode_index_key(table.table_id, physical_name, key_suffix(value),
                                                        index.unique ? std::string_view{} : "");
        const auto follow_index = [&](MvccRow &&entry, bool &stop) {
            std::string row_key(entry.value.begin(), entry.value.end());
            if (!row_key.starts_with(prefix)) return Status::Error(UGARIT_ERR_CORRUPTION, framework::StatusDetail::NONE,
                                                                    "Invalid SQL index row key");
            return lookup(std::move(row_key), true, stop);
        };
        if (index.unique) {
            bool found = false;
            Bytes data;
            status = store.get(tx, key, &found, &data);
            if (!status.ok() || !found) return status;
            return follow_index({std::move(key), std::move(data)}, done);
        }
        key.resize(key.size() - 2);
        return visit_prefix(store, tx, key, done, follow_index);
    }
    return visit_prefix(store, tx, prefix, done, visit);
}

inline bool matches(const sql::BoundPredicate &predicate, const Value &cell) {
    const bool is_null = std::holds_alternative<std::monostate>(cell);
    if (predicate.op == sql::PredicateOp::IsNull) return is_null;
    if (predicate.op == sql::PredicateOp::IsNotNull) return !is_null;
    return !is_null && !std::holds_alternative<std::monostate>(predicate.operand.value) &&
           cell == predicate.operand.value;
}

inline Status guard_table(MvccStore &store, MvccTransaction &tx, const framework::TableSchema &table) {
    return store.guard_key(tx, "__sys/tables/" + table.name);
}

} // namespace sql_storage
} // namespace ugarit::dbms