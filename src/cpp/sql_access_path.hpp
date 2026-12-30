#pragma once

// What a query can already decide while it reads one of its tables: which rows
// fail a comparison of its WHERE clause, and which index finds the others.

#include "sql_indexes.hpp"
#include "sql_partitions.hpp"
#include "sql_storage_helpers.hpp"
#include "sql_table_meta.hpp"

#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace ugarit::dbms::sql_access_path {

using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;
using sql::BinaryOp;
using sql::Expr;
using sql::Value;

// column <op> value. No NULL passes it.
struct Comparison {
    std::size_t column;
    BinaryOp op;
    Value value;

    bool operator()(const Value &cell) const {
        if (cell.index() != value.index()) return false;
        switch (op) {
        case BinaryOp::Eq: return cell == value;
        case BinaryOp::Ne: return cell != value;
        case BinaryOp::Lt: return cell < value;
        case BinaryOp::Le: return cell <= value;
        case BinaryOp::Gt: return cell > value;
        case BinaryOp::Ge: return cell >= value;
        default: return true;
        }
    }
};

struct Path {
    // The index and its columns, for EXPLAIN. Empty when the whole table is read.
    std::string name;
    std::optional<sql::BoundPredicate> lookup; // The primary key or an index on one column
    std::string prefix;                        // Else the entries of a multi-column index
    bool exact = false;                        // prefix is the key of one entry
    std::string index{};                       // Of prefix. Empty for the primary key
};

// The comparisons in WHERE that every row of the table named alias must pass.
// This also holds for outer joins: a row that is missing there has NULL, which fails too.
inline std::vector<Comparison> comparisons(const sql::Select &query, const std::string &alias,
                                           const framework::TableSchema &table,
                                           const std::vector<sql::ColumnExtDef> &extensions) {
    std::vector<Comparison> found;
    const bool joined = query.join || !query.joins.empty();
    const auto name_of = [](const sql::Name &name, const std::optional<sql::Name> &other) {
        return other ? other->text : name.text;
    };
    std::size_t same_name = name_of(query.table, query.table_alias) == alias ? 1U : 0U;
    for (const auto &join : query.joins) same_name += name_of(join.table, join.alias) == alias ? 1U : 0U;
    if (same_name > 1U) return found;

    const auto add = [&](const std::optional<sql::Name> &qualifier, const sql::Name &name, BinaryOp op, const Value &value) {
        if (qualifier ? qualifier->text != alias : joined) return;
        for (std::size_t i = 0; i < table.columns.size(); ++i) {
            if (table.columns[i].name != name.text) continue;
            if (i < extensions.size() && extensions[i].logical_type != sql::LogicalType::Native) return;
            const auto type = table.columns[i].type;
            if ((type == framework::ColumnType::INT64 && std::holds_alternative<std::int64_t>(value)) ||
                (type == framework::ColumnType::TEXT && std::holds_alternative<std::string>(value)) ||
                (type == framework::ColumnType::BOOL && std::holds_alternative<bool>(value))) {
                found.push_back({i, op, value});
            }
            return;
        }
    };
    if (query.where) {
        if (query.where->op == sql::PredicateOp::Equal) {
            add(query.where->qualifier, query.where->column, BinaryOp::Eq, query.where->operand.value);
        }
        return found;
    }
    const auto visit = [&](const auto &self, const Expr *expr) -> void {
        if (!expr || expr->kind != Expr::Kind::Binary || !expr->lhs || !expr->rhs) return;
        if (expr->binary_op == BinaryOp::And) {
            self(self, expr->lhs.get());
            self(self, expr->rhs.get());
            return;
        }
        const Expr *column = expr->lhs.get();
        const Expr *literal = expr->rhs.get();
        auto op = expr->binary_op;
        if (column->kind == Expr::Kind::Literal) {
            std::swap(column, literal);
            if (op == BinaryOp::Lt) op = BinaryOp::Gt;
            else if (op == BinaryOp::Le) op = BinaryOp::Ge;
            else if (op == BinaryOp::Gt) op = BinaryOp::Lt;
            else if (op == BinaryOp::Ge) op = BinaryOp::Le;
        }
        if (column->kind != Expr::Kind::ColumnRef || literal->kind != Expr::Kind::Literal) return;
        if (op == BinaryOp::Eq || op == BinaryOp::Ne || op == BinaryOp::Lt || op == BinaryOp::Le ||
            op == BinaryOp::Gt || op == BinaryOp::Ge) {
            add(column->qualifier, column->column, op, literal->literal.value);
        }
    };
    visit(visit, query.where_expr.get());
    return found;
}

// The best index of a row table for these comparisons.
inline Status choose(const MvccStore &store, const MvccTransaction &tx, const framework::TableSchema &table,
                     const sql_meta::TableExtendedMeta &meta, const std::vector<Comparison> &filters, Path &out) {
    const auto wanted = [&](const std::string &name) -> const Comparison * {
        for (const auto &filter : filters) {
            if (filter.op == BinaryOp::Eq && table.columns[filter.column].name == name) return &filter;
        }
        return nullptr;
    };
    const auto one_column = [&](const Comparison &filter, std::string name) {
        out = {std::move(name) + " (" + table.columns[filter.column].name + ")",
               sql::BoundPredicate{filter.column, sql::PredicateOp::Equal, {filter.value, 0U}}, {}, true, {}};
    };
    if (std::count_if(table.columns.begin(), table.columns.end(), [](const auto &c) { return c.primary_key; }) == 1) {
        for (const auto &column : table.columns) {
            if (!column.primary_key) continue;
            if (const auto *filter = wanted(column.name)) {
                one_column(*filter, "PRIMARY KEY");
                return Status::Ok();
            }
        }
    }

    std::size_t covered = 0;
    const std::string root = "__midx/" + std::to_string(table.table_id) + "/";
    const auto consider = [&](const std::string &name, const std::string &shown, const std::vector<std::string> &columns,
                              bool unique, const std::string &marker, std::uint8_t complete) -> Status {
        std::vector<Value> values;
        std::string list;
        for (const auto &column : columns) {
            const auto *filter = wanted(column);
            if (!filter) break;
            values.push_back(filter->value);
            list += (list.empty() ? "" : ", ") + column;
        }
        if (values.size() <= covered) return Status::Ok();
        // The index leaves out rows with a NULL in any of its columns.
        for (std::size_t i = values.size(); i < columns.size(); ++i) {
            const auto column = std::find_if(table.columns.begin(), table.columns.end(),
                                             [&](const auto &c) { return c.name == columns[i]; });
            if (column == table.columns.end() || column->nullable) return Status::Ok();
        }
        bool found = false;
        sql_storage::Bytes state;
        const auto status = store.get(tx, marker, &found, &state);
        if (!status.ok() || !found || state != sql_storage::Bytes{complete}) return status;
        covered = values.size();
        out = {shown + " (" + list + ")", std::nullopt, root + name + "/" + sql_meta::encode_composite_tuple(values),
               unique && covered == columns.size(), name == "__pk" ? std::string() : shown};
        return Status::Ok();
    };
    if (!meta.composite_pk.empty()) {
        const auto status = consider("__pk", "PRIMARY KEY", meta.composite_pk, true,
                                     sql_meta::composite_pk_marker(table.table_id), sql_meta::composite_pk_complete);
        if (!status.ok() || out.exact) return status;
    }
    for (const auto &index : meta.composite_indexes) {
        const auto &storage = index.storage.empty() ? index.name : index.storage;
        if (index.kind == sql::IndexKind::Hash) {
            std::vector<Value> values;
            for (const auto &column : index.columns) {
                if (const auto *filter = wanted(column)) values.push_back(filter->value);
            }
            if (values.size() < index.columns.size() || values.size() <= covered) continue;
            covered = values.size();
            out = {index.name + " (" + std::to_string(covered) + " columns)", std::nullopt,
                   root + storage + "/" + sql_indexes::hash_of(values), false, index.name};
            continue;
        }
        if (index.kind != sql::IndexKind::BTree) continue;
        const auto status = consider(storage, index.name, index.columns, index.unique, root + storage + "/", 1U);
        if (!status.ok() || out.exact) return status;
    }
    if (covered > 0U) return Status::Ok();

    for (const auto &index : table.indexes) {
        const auto *filter = index.column_names.size() == 1U ? wanted(index.column_names.front()) : nullptr;
        if (!filter) continue;
        bool ready = false;
        std::string physical_name;
        const auto status = sql_storage::read_index_storage(store, tx, table, index.name, ready, physical_name);
        if (!status.ok()) return status;
        if (!ready) continue;
        one_column(*filter, index.name);
        if (index.unique) break;
    }
    return Status::Ok();
}

// Visits the stored rows that can pass one comparison. used: gets the name of an index that found them
template <typename Visitor>
inline Status visit_candidates(const MvccStore &store, const MvccTransaction &tx,
                               const framework::TableSchema &table,
                               const std::optional<sql::BoundPredicate> &where, Visitor visit, std::string *used = nullptr) {
    const auto prefix = "__row/" + std::to_string(table.table_id) + "/r/";
    bool done = false;
    if (!where || where->op != sql::PredicateOp::Equal) {
        return sql_storage::visit_prefix(store, tx, prefix, done, visit);
    }
    const auto &value = where->operand.value;
    if (std::holds_alternative<std::monostate>(value)) return Status::Ok();

    const auto lookup = [&](std::string key, bool from_index, bool &stop) {
        bool found = false;
        sql_storage::Bytes data;
        auto status = store.get(tx, key, &found, &data);
        if (!status.ok()) return status;
        if (found) return visit({std::move(key), std::move(data)}, stop);
        return from_index ? Status::Error(UGARIT_ERR_CORRUPTION, framework::StatusDetail::NONE,
                                          "SQL index points to a missing row") : Status::Ok();
    };
    if (table.columns[where->column_index].primary_key &&
        std::count_if(table.columns.begin(), table.columns.end(),
                      [](const auto &column) { return column.primary_key; }) == 1) {
        sql_partitions::Partitioning parts;
        auto status = sql_partitions::load(store, tx, table, parts);
        if (!status.ok() || !parts.keyed()) return status.ok() ? lookup(prefix + sql_storage::key_suffix(value), false, done) : status;
        std::optional<std::string> id;
        status = parts.find_key(store, tx, sql_storage::key_suffix(value), id);
        return status.ok() && id ? lookup(prefix + *id, true, done) : status;
    }

    for (const auto &index : table.indexes) {
        if (index.column_names.size() != 1 ||
            index.column_names.front() != table.columns[where->column_index].name) continue;
        bool ready = false;
        std::string physical_name;
        auto status = sql_storage::read_index_storage(store, tx, table, index.name, ready, physical_name);
        if (!status.ok()) return status;
        if (!ready) continue;
        if (used != nullptr) *used = index.name;
        auto key = framework::Catalog::encode_index_key(table.table_id, physical_name, sql_storage::key_suffix(value),
                                                        index.unique ? std::string_view{} : "");
        const auto follow_index = [&](framework::MvccRow &&entry, bool &stop) {
            std::string row_key(entry.value.begin(), entry.value.end());
            if (!row_key.starts_with(prefix)) return Status::Error(UGARIT_ERR_CORRUPTION, framework::StatusDetail::NONE,
                                                                    "Invalid SQL index row key");
            return lookup(std::move(row_key), true, stop);
        };
        if (index.unique) {
            bool found = false;
            sql_storage::Bytes data;
            status = store.get(tx, key, &found, &data);
            if (!status.ok() || !found) return status;
            return follow_index({std::move(key), std::move(data)}, done);
        }
        key.resize(key.size() - 2);
        return sql_storage::visit_prefix(store, tx, key, done, follow_index);
    }
    return sql_storage::visit_prefix(store, tx, prefix, done, visit);
}

// Visits the stored rows on this path, in the order of the table.
template <typename Visitor>
Status visit(const MvccStore &store, const MvccTransaction &tx, const framework::TableSchema &table, const Path &path,
             Visitor visitor, std::string *used = nullptr) {
    if (path.prefix.empty()) return visit_candidates(store, tx, table, path.lookup, visitor, used);
    if (used != nullptr) *used = path.index;
    std::vector<std::string> row_ids;
    sql_storage::Bytes data;
    bool found = false;
    if (path.exact) {
        const auto status = store.get(tx, path.prefix, &found, &data);
        if (!status.ok() || !found) return status;
        row_ids.emplace_back(data.begin(), data.end());
    } else {
        bool done = false;
        const auto status = sql_storage::visit_prefix(store, tx, path.prefix, done, [&](framework::MvccRow &&entry, bool &) {
            row_ids.emplace_back(entry.value.begin(), entry.value.end());
            return Status::Ok();
        });
        if (!status.ok()) return status;
        std::sort(row_ids.begin(), row_ids.end());
    }
    for (const auto &row_id : row_ids) {
        auto status = statement_limits.check();
        if (!status.ok()) return status;
        auto key = "__row/" + std::to_string(table.table_id) + "/r/" + row_id;
        status = store.get(tx, key, &found, &data);
        if (!status.ok()) return status;
        if (!found) {
            return Status::Error(UGARIT_ERR_CORRUPTION, framework::StatusDetail::NONE, "SQL index points to a missing row");
        }
        bool done = false;
        status = visitor(framework::MvccRow{std::move(key), std::move(data)}, done);
        if (!status.ok() || done) return status;
    }
    return Status::Ok();
}

} // namespace ugarit::dbms::sql_access_path
