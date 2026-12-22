#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql.hpp"
#include "ugarit/dbms/column_store.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "storage_reclamation.hpp"
#include "sql_storage_helpers.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <utility>

namespace ugarit::dbms {
namespace {

using framework::ColumnType;
using framework::IndexDef;
using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;
using sql::Value;
using Bytes = std::vector<std::uint8_t>;

constexpr std::array<std::uint8_t, 4> row_format{'U', 'G', 'R', 1};

Status error(ugarit_status_t code, std::string message) {
    return Status::Error(code, framework::StatusDetail::NONE, std::move(message));
}

void append_u64(Bytes &bytes, std::uint64_t value) {
    for (unsigned shift = 0; shift < 64; shift += 8) {
        bytes.push_back(static_cast<std::uint8_t>(value >> shift));
    }
}

bool read_u64(const Bytes &bytes, std::size_t &pos, std::uint64_t &value) {
    if (bytes.size() - pos < 8) return false;
    value = 0;
    for (unsigned shift = 0; shift < 64; shift += 8) {
        value |= static_cast<std::uint64_t>(bytes[pos++]) << shift;
    }
    return true;
}

std::string table_prefix(const framework::TableSchema &table) {
    return "__row/" + std::to_string(table.table_id) + "/";
}



std::string index_prefix(const framework::TableSchema &table, std::string_view name) {
    return "__idx/" + std::to_string(table.table_id) + "/" + std::string(name) + "/";
}

std::string index_key(const framework::TableSchema &table, std::string_view physical_name,
                      bool unique, const Value &cell, std::string_view row_key) {
    return framework::Catalog::encode_index_key(table.table_id, physical_name, sql_storage::key_suffix(cell),
                                                unique ? std::string_view{} : row_key);
}

Bytes encode_row(const std::vector<Value> &cells) {
    Bytes bytes(row_format.begin(), row_format.end());
    for (const auto &cell : cells) {
        const bool present = !std::holds_alternative<std::monostate>(cell);
        bytes.push_back(present ? 1 : 0);
        if (const auto *boolean = std::get_if<bool>(&cell)) {
            bytes.push_back(*boolean ? 1 : 0);
        } else if (const auto *integer = std::get_if<std::int64_t>(&cell)) {
            append_u64(bytes, std::bit_cast<std::uint64_t>(*integer));
        } else if (const auto *number = std::get_if<double>(&cell)) {
            append_u64(bytes, std::bit_cast<std::uint64_t>(*number));
        } else if (const auto *str = std::get_if<std::string>(&cell)) {
            append_u64(bytes, str->size());
            bytes.insert(bytes.end(), str->begin(), str->end());
        }
    }
    return bytes;
}

// Forward declarations for functions used before definition
Status put_new_row(MvccStore &store, MvccTransaction &tx, const framework::TableSchema &table,
                   const std::string &key, const std::vector<Value> &cells);
Status put_index_entry(MvccStore &store, MvccTransaction &tx, const framework::TableSchema &table,
                       const IndexDef &index, std::string_view physical_name,
                       const Value &value, const std::string &row_key);
Status erase_index_entry(MvccStore &store, MvccTransaction &tx, const framework::TableSchema &table,
                         const IndexDef &index, std::string_view physical_name,
                       const Value &value, const std::string &row_key);

bool decode_cell(const Bytes &bytes, std::size_t &pos, const framework::ColumnDef &column, Value &out) {
    if (pos == bytes.size()) return false;
    const auto present = bytes[pos++];
    if (present == 0) return column.nullable && !column.primary_key;
    if (present != 1) return false;
    std::uint64_t raw = 0;
    switch (column.type) {
    case ColumnType::BOOL:
        if (pos == bytes.size() || bytes[pos] > 1) return false;
        out = bytes[pos++] != 0;
        return true;
    case ColumnType::INT64:
        if (!read_u64(bytes, pos, raw)) return false;
        out = std::bit_cast<std::int64_t>(raw);
        return true;
    case ColumnType::DOUBLE:
        if (!read_u64(bytes, pos, raw)) return false;
        out = std::bit_cast<double>(raw);
        return true;
    case ColumnType::TEXT:
        if (!read_u64(bytes, pos, raw) || raw > bytes.size() - pos) return false;
        out = std::string(reinterpret_cast<const char *>(bytes.data() + pos), static_cast<std::size_t>(raw));
        pos += static_cast<std::size_t>(raw);
        return true;
    case ColumnType::BLOB:
        return false; // The current grammar supports only NULL for a BLOB cell.
    }
    return false;
}

bool decode_row(const Bytes &bytes, const framework::TableSchema &table, std::vector<Value> &out) {
    if (bytes.size() < row_format.size() ||
        !std::equal(row_format.begin(), row_format.end(), bytes.begin())) {
        return false;
    }
    std::size_t pos = row_format.size();
    out.resize(table.columns.size());
    for (std::size_t i = 0; i < table.columns.size(); ++i) {
        if (!decode_cell(bytes, pos, table.columns[i], out[i])) return false;
    }
    return pos == bytes.size();
}

Status select_rows(const MvccStore &store, const MvccTransaction &tx,
                   const sql::BoundSelect &query, sql::QueryResult &out, std::size_t result_budget) {
    sql::QueryResult result;
    const auto too_large = [] { return error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit"); };
    const auto charge = [&](std::size_t bytes) {
        if (bytes > result_budget) return false;
        result_budget -= bytes;
        return true;
    };
    if (!charge(16U)) return too_large();
    for (const auto i : query.projection) {
        const auto &column = query.table.columns[i];
        if (!charge(6U) || !charge(column.name.size())) return too_large();
        result.columns.push_back(column);
    }
    if (query.limit != 0U) {
        auto remaining_offset = query.offset;
        auto status = sql_storage::visit_candidates(store, tx, query.table, query.where,
            [&](framework::MvccRow &&row, bool &done) {
                std::vector<Value> cells;
                if (!decode_row(row.value, query.table, cells)) {
                    return error(UGARIT_ERR_CORRUPTION, "Invalid persisted SQL row in " + query.table.name);
                }
                if (query.where && !sql_storage::matches(*query.where, cells[query.where->column_index])) return Status::Ok();
                if (remaining_offset != 0) {
                    --remaining_offset;
                    return Status::Ok();
                }
                for (const auto i : query.projection) {
                    const auto &value = cells[i];
                    if (!charge(1U)) return too_large();
                    if (const auto *text = std::get_if<std::string>(&value)) {
                        if (!charge(4U) || !charge(text->size())) return too_large();
                    } else if (std::holds_alternative<bool>(value)) {
                        if (!charge(1U)) return too_large();
                    } else if (!std::holds_alternative<std::monostate>(value) && !charge(8U)) {
                        return too_large();
                    }
                }
                auto &projected = result.rows.emplace_back();
                for (const auto i : query.projection) projected.push_back(cells[i]);
                done = query.limit == result.rows.size();
                return Status::Ok();
            });
        if (!status.ok()) return status;
    }
    out = std::move(result);
    return Status::Ok();
}

Status insert_rows(MvccStore &store, MvccTransaction &tx,
                   const sql::BoundInsert &query, sql::QueryResult &out) {
    const auto &columns = query.table.columns;
    std::vector<sql_storage::IndexedColumn> indexes;
    auto status = sql_storage::load_write_indexes(store, tx, query.table, indexes);
    if (!status.ok()) return status;
    status = sql_storage::guard_table(store, tx, query.table);
    if (!status.ok()) return status;

    const auto primary = std::find_if(columns.begin(), columns.end(), [](const auto &col) { return col.primary_key; });
    const auto prefix = table_prefix(query.table) + "r/";
    for (const auto &values : query.rows) {
        std::vector<Value> row(columns.size());
        for (std::size_t i = 0; i < query.columns.size(); ++i) row[query.columns[i]] = values[i].value;
        auto key = prefix;
        if (primary == columns.end()) {
            std::array<std::uint8_t, 16> id{};
            if (ugarit_crypto_random_bytes(id.data(), id.size()) != UGARIT_OK) {
                return error(UGARIT_ERR_IO, "Could not generate keyless row ID");
            }
            key.append(reinterpret_cast<const char *>(id.data()), id.size());
        } else {
            key += sql_storage::key_suffix(row[static_cast<std::size_t>(primary - columns.begin())]);
        }
        status = put_new_row(store, tx, query.table, key, row);
        if (!status.ok()) return status;
        for (const auto &[index, column, physical_name] : indexes) {
            status = put_index_entry(store, tx, query.table, index, physical_name, row[column], key);
            if (!status.ok()) return status;
        }
    }
    out = sql::QueryResult{{}, {}, query.rows.size()};
    return Status::Ok();
}

Status put_index_entry(MvccStore &store, MvccTransaction &tx, const framework::TableSchema &table,
                       const IndexDef &index, std::string_view physical_name,
                       const Value &value, const std::string &row_key) {
    if (std::holds_alternative<std::monostate>(value)) return Status::Ok();
    const auto key = index_key(table, physical_name, index.unique, value, row_key);
    if (index.unique) {
        bool found = false;
        Bytes existing;
        auto status = store.get(tx, key, &found, &existing);
        if (!status.ok()) return status;
        if (found) return error(UGARIT_ERR_ALREADY_EXISTS, "Duplicate value for unique index " + index.name);
    }
    return store.put(tx, key, Bytes(row_key.begin(), row_key.end()));
}

Status erase_index_entry(MvccStore &store, MvccTransaction &tx, const framework::TableSchema &table,
                         const IndexDef &index, std::string_view physical_name,
                       const Value &value, const std::string &row_key) {
    if (std::holds_alternative<std::monostate>(value)) return Status::Ok();
    return store.del(tx, index_key(table, physical_name, index.unique, value, row_key));
}

Status put_new_row(MvccStore &store, MvccTransaction &tx, const framework::TableSchema &table,
                   const std::string &key, const std::vector<Value> &cells) {
    bool found = false;
    Bytes existing;
    auto status = store.get(tx, key, &found, &existing);
    if (!status.ok()) return status;
    if (found) return error(UGARIT_ERR_ALREADY_EXISTS, "Duplicate row key in " + table.name);
    return store.put(tx, key, encode_row(cells));
}

Status mutate_rows(MvccStore &store, MvccTransaction &tx,
                   const sql::BoundMutation &query, sql::QueryResult &out) {
    if (query.limit == 0U) {
        out = {};
        return Status::Ok();
    }
    std::vector<sql_storage::IndexedColumn> indexes;
    auto status = sql_storage::load_write_indexes(store, tx, query.table, indexes);
    if (!status.ok()) return status;
    const auto primary_assignment = std::find_if(
        query.assignments.begin(), query.assignments.end(),
        [&](const auto &assignment) { return query.table.columns[assignment.column_index].primary_key; });
    std::size_t affected = 0;
    const auto apply = [&](framework::MvccRow &&row, bool &done) -> Status {
        std::vector<Value> cells;
        if (!decode_row(row.value, query.table, cells)) {
            return error(UGARIT_ERR_CORRUPTION, "Invalid persisted SQL row in " + query.table.name);
        }
        if (query.where && !sql_storage::matches(*query.where, cells[query.where->column_index])) return Status::Ok();
        if (affected == 0) {
            status = sql_storage::guard_table(store, tx, query.table);
            if (!status.ok()) return status;
        }
        if (query.kind == sql::MutationKind::Delete) {
            for (const auto &[index, column, physical_name] : indexes) {
                status = erase_index_entry(store, tx, query.table, index, physical_name, cells[column], row.key);
                if (!status.ok()) return status;
            }
            status = store.del(tx, row.key);
        } else {
            const auto prior_cells = indexes.empty() ? std::vector<Value>{} : cells;
            for (const auto &assignment : query.assignments) cells[assignment.column_index] = assignment.value;
            auto key = primary_assignment == query.assignments.end() ? row.key :
                table_prefix(query.table) + "r/" + sql_storage::key_suffix(primary_assignment->value);
            if (key == row.key) {
                status = store.put(tx, key, encode_row(cells));
            } else {
                status = put_new_row(store, tx, query.table, key, cells);
                if (!status.ok()) return status;
                status = store.del(tx, row.key);
            }
            if (!status.ok()) return status;
            for (const auto &[index, column, physical_name] : indexes) {
                if (key == row.key && prior_cells[column] == cells[column]) continue;
                status = erase_index_entry(store, tx, query.table, index, physical_name, prior_cells[column], row.key);
                if (!status.ok()) return status;
                status = put_index_entry(store, tx, query.table, index, physical_name, cells[column], key);
                if (!status.ok()) return status;
            }
        }
        if (!status.ok()) return status;
        ++affected;
        done = query.limit == affected;
        return Status::Ok();
    };
    if (query.kind == sql::MutationKind::Delete) {
        status = sql_storage::visit_candidates(store, tx, query.table, query.where, apply);
        if (!status.ok()) return status;
    } else {
        std::vector<framework::MvccRow> candidates;
        status = sql_storage::visit_candidates(store, tx, query.table, query.where,
            [&](framework::MvccRow &&row, bool &) {
                candidates.push_back(std::move(row));
                return Status::Ok();
            });
        if (!status.ok()) return status;
        bool done = false;
        for (auto &row : candidates) {
            status = apply(std::move(row), done);
            if (!status.ok()) return status;
        }
    }
    out = sql::QueryResult{{}, {}, affected};
    return Status::Ok();
}

} // namespace

Status Database::stage_create_index(MvccTransaction &tx, const sql::CreateIndex &create) {
    const IndexDef index{create.name.text, {create.column.text}, create.unique};
    framework::TableSchema table;
    auto status = catalog_->create_index(tx, create.table.text, index, &table);
    if (!status.ok()) return status;
    TableStorageKind storage_kind;
    status = get_table_storage_kind_locked(tx, table.name, storage_kind);
    if (!status.ok()) return status;
    bool legacy_prefix_retired = false;
    Bytes marker;
    status = store_->get(tx, storage::retired_index_key(table.table_id, index.name), &legacy_prefix_retired, &marker);
    if (!status.ok()) return status;
    const auto generation = std::to_string(table.schema_version);
    const auto physical_name = legacy_prefix_retired ? "/" + generation : index.name;
    std::vector<framework::MvccRow> entries;
    status = store_->scan_prefix_page(tx, index_prefix(table, physical_name), {}, 1U, &entries);
    if (!status.ok()) return status;
    if (!entries.empty()) return error(UGARIT_ERR_CORRUPTION, "Index storage already exists without a catalog definition");
    const auto column = std::find_if(table.columns.begin(), table.columns.end(),
                                     [&](const auto &col) { return col.name == create.column.text; });
    if (column->type == ColumnType::BLOB) return error(UGARIT_ERR_INVALID_ARG, "BLOB indexes are unsupported");
    const auto ordinal = static_cast<std::size_t>(column - table.columns.begin());
    if (storage_kind == TableStorageKind::Column) {
        ColumnStore column_store(*store_, *catalog_);
        status = column_store.create_index(tx, table, index, physical_name);
        if (!status.ok()) return status;
    } else {
        std::vector<framework::MvccRow> rows;
        status = store_->scan_prefix(tx, table_prefix(table) + "r/", &rows);
        if (!status.ok()) return status;
        for (const auto &row : rows) {
            std::vector<Value> cells;
            if (!decode_row(row.value, table, cells)) {
                return error(UGARIT_ERR_CORRUPTION, "Invalid persisted SQL row in " + table.name);
            }
            status = put_index_entry(*store_, tx, table, index, physical_name, cells[ordinal], row.key);
            if (!status.ok()) return status;
        }
    }
    marker = Bytes{1};
    if (legacy_prefix_retired) {
        marker.front() = 2;
        marker.insert(marker.end(), generation.begin(), generation.end());
    }
    return store_->put(tx, index_prefix(table, index.name), marker);
}

Status Database::stage_drop_index(MvccTransaction &tx, const sql::DropIndex &drop) {
    framework::TableSchema table;
    auto status = catalog_->drop_index(tx, drop.table.text, drop.name.text, &table);
    if (!status.ok()) return status;
    bool ready = false;
    std::string physical_name;
    status = sql_storage::read_index_storage(*store_, tx, table, drop.name.text, ready, physical_name);
    if (!status.ok()) return status;
    if (ready) {
        status = store_->del(tx, index_prefix(table, drop.name.text));
        if (!status.ok()) return status;
    }
    if (!ready) {
        std::vector<framework::MvccRow> entries;
        status = store_->scan_prefix_page(tx, index_prefix(table, physical_name), {}, 1U, &entries);
        if (!status.ok() || entries.empty()) return status;
    }
    return store_->put(tx, storage::retired_index_key(table.table_id, physical_name), {1});
}

Status Database::execute_dml(MvccTransaction &tx, std::string_view input, sql::QueryResult &out) {
    sql::Statement statement;
    auto status = sql::parse(input, statement);
    if (!status.ok()) return status;
    std::shared_lock lock(lifecycle_mu_);
    if (!open_) return error(UGARIT_ERR_INVALID_ARG, "Database is not open");
    return execute_dml_locked(tx, statement, out);
}

Status Database::execute_dml_locked(MvccTransaction &tx, const sql::Statement &statement, sql::QueryResult &out,
                                    std::size_t result_budget,
                                    std::string_view caller_user,
                                    bool caller_is_admin) {
    Status status;
    if (const auto *explain = std::get_if<sql::Explain>(&statement)) {
        return execute_explain_locked(tx, *explain, out, result_budget);
    }
    if (const auto *select = std::get_if<sql::Select>(&statement)) {
        const bool needs_analytics =
            !select->has_from ||
            !select->ctes.empty() ||
            select->from_subquery != nullptr ||
            !select->joins.empty() ||
            select->join.has_value() ||
            select->distinct ||
            (select->where_expr && !select->where) ||
            !select->group_by_exprs.empty() ||
            !select->group_by.empty() ||
            select->having_expr != nullptr ||
            !select->order_by.empty() ||
            !select->unions.empty() ||
            (select->where && select->where->qualifier.has_value()) ||
            std::any_of(select->items.begin(), select->items.end(), [](const sql::SelectItem &item) {
                if (item.agg != sql::AggregateFunc::None || item.qualifier.has_value() ||
                    item.alias.has_value() || item.is_func_call || item.is_star) {
                    return true;
                }
                return item.expr && item.expr->kind != sql::Expr::Kind::ColumnRef;
            });
        if (needs_analytics) {
            return execute_analytics_select_locked(tx, *select, out, result_budget, caller_user, caller_is_admin);
        }
        sql::BoundSelect bound;
        status = sql::bind_select(*select, *catalog_, tx, bound);
        if (!status.ok()) return status;
        TableStorageKind kind;
        status = get_table_storage_kind_locked(tx, bound.table.name, kind);
        if (!status.ok()) return status;
        if (kind == TableStorageKind::Column) {
            ColumnStore col_store(*store_, *catalog_);
            return col_store.select(bound.table, tx, bound, out, result_budget);
        }
        return select_rows(*store_, tx, bound, out, result_budget);
    }
    if (const auto *insert = std::get_if<sql::Insert>(&statement)) {
        sql::Insert materialized;
        const sql::Insert *ins_ptr = insert;
        if (insert->select_source) {
            sql::QueryResult sel_res;
            status = execute_analytics_select_locked(tx, *insert->select_source, sel_res,
                                                     result_budget, caller_user, caller_is_admin);
            if (!status.ok()) { store_->abort(tx); return status; }
            materialized.table = insert->table;
            materialized.columns = insert->columns;
            materialized.rows.reserve(sel_res.rows.size());
            for (const auto &r : sel_res.rows) {
                std::vector<sql::Literal> lrow;
                lrow.reserve(r.size());
                for (const auto &v : r) lrow.push_back(sql::Literal{v, insert->table.offset});
                materialized.rows.push_back(std::move(lrow));
            }
            ins_ptr = &materialized;
        }
        sql::BoundInsert bound;
        status = sql::bind_insert(*ins_ptr, *catalog_, tx, bound);
        if (!status.ok()) return status;
        TableStorageKind kind;
        status = get_table_storage_kind_locked(tx, bound.table.name, kind);
        if (!status.ok()) return status;
        if (kind == TableStorageKind::Column) {
            ColumnStore col_store(*store_, *catalog_);
            status = col_store.insert(tx, bound.table, bound, out);
        } else {
            status = insert_rows(*store_, tx, bound, out);
        }
        if (!status.ok()) store_->abort(tx);
        return status;
    }
    if (const auto *call = std::get_if<sql::CallRoutine>(&statement)) {
        std::vector<Value> arg_vals;
        arg_vals.reserve(call->args.size());
        for (const auto &lit : call->args) arg_vals.push_back(lit.value);
        status = call_routine_as(tx, sql::RoutineKind::Procedure, call->routine.text,
                                 arg_vals, {}, true, 0U, out, result_budget);
        if (!status.ok()) store_->abort(tx);
        return status;
    }
    if (const auto *update = std::get_if<sql::Update>(&statement)) {
        const bool expr_where = update->where_expr && !update->where;
        const bool expr_assign = std::any_of(update->assignments.begin(), update->assignments.end(),
            [](const sql::Assignment &a) { return a.expr && a.expr->kind != sql::Expr::Kind::Literal; });
        if (expr_where || expr_assign) {
            return execute_expr_mutation_locked(tx, statement, out, result_budget, caller_user, caller_is_admin);
        }
    } else if (const auto *remove = std::get_if<sql::Delete>(&statement)) {
        if (remove->where_expr && !remove->where) {
            return execute_expr_mutation_locked(tx, statement, out, result_budget, caller_user, caller_is_admin);
        }
    }
    sql::BoundMutation bound;
    if (const auto *update = std::get_if<sql::Update>(&statement)) {
        status = sql::bind_update(*update, *catalog_, tx, bound);
    } else if (const auto *remove = std::get_if<sql::Delete>(&statement)) {
        status = sql::bind_delete(*remove, *catalog_, tx, bound);
    } else {
        return error(UGARIT_ERR_INVALID_ARG, "Expected SELECT, INSERT, UPDATE, or DELETE");
    }
    if (!status.ok()) return status;
    TableStorageKind kind;
    status = get_table_storage_kind_locked(tx, bound.table.name, kind);
    if (!status.ok()) return status;
    if (kind == TableStorageKind::Column) {
        ColumnStore col_store(*store_, *catalog_);
        if (std::holds_alternative<sql::Update>(statement)) {
            status = col_store.update(tx, bound.table, bound, out);
        } else {
            status = col_store.delete_rows(tx, bound.table, bound, out);
        }
    } else {
        status = mutate_rows(*store_, tx, bound, out);
    }
    if (!status.ok()) store_->abort(tx);
    return status;
}

Status Database::stage_convert_table_storage(MvccTransaction &tx,
                                             std::string_view table_name,
                                             TableStorageKind target_kind) {
    framework::TableSchema table;
    auto status = catalog_->get_table(tx, std::string(table_name), &table);
    if (!status.ok()) return status;

    TableStorageKind current_kind = TableStorageKind::Row;
    status = get_table_storage_kind_locked(tx, table.name, current_kind);
    if (!status.ok()) return status;

    // Acquire exclusive write lock on the table catalog entry so concurrent
    // guarded DML (and concurrent DDL) fails with UGARIT_ERR_WRITE_BUSY.
    bool table_key_found = false;
    Bytes table_key_bytes;
    const std::string table_catalog_key = "__sys/tables/" + table.name;
    status = store_->get(tx, table_catalog_key, &table_key_found, &table_key_bytes);
    if (!status.ok()) return status;
    if (!table_key_found) return error(UGARIT_ERR_CORRUPTION, "Missing catalog entry for " + table.name);
    status = store_->put(tx, table_catalog_key, table_key_bytes);
    if (!status.ok()) return status;

    if (current_kind == target_kind) {
        return write_table_storage_kind_locked(tx, table.name, target_kind);
    }

    std::vector<sql_storage::IndexedColumn> indexes;
    status = sql_storage::load_write_indexes(*store_, tx, table, indexes);
    if (!status.ok()) return status;

    std::optional<std::size_t> pk_col;
    for (std::size_t i = 0; i < table.columns.size(); ++i) {
        if (table.columns[i].primary_key) {
            pk_col = i;
            break;
        }
    }

    ColumnStore col_store(*store_, *catalog_);
    if (target_kind == TableStorageKind::Column) {
        const std::string row_prefix = table_prefix(table) + "r/";
        std::vector<framework::MvccRow> row_entries;
        status = store_->scan_prefix(tx, row_prefix, &row_entries);
        if (!status.ok()) return status;

        std::map<std::string, std::vector<Value>> converted;
        for (const auto &entry : row_entries) {
            std::vector<Value> cells;
            if (!decode_row(entry.value, table, cells)) {
                return error(UGARIT_ERR_CORRUPTION, "Invalid persisted SQL row in " + table.name);
            }
            const std::string rid = pk_col ? sql_storage::key_suffix(cells[*pk_col]) : entry.key.substr(row_prefix.size());
            if (!converted.emplace(rid, std::move(cells)).second) {
                return error(UGARIT_ERR_ALREADY_EXISTS, "Duplicate primary key in " + table.name);
            }
        }

        std::vector<ColumnIndexSpec> col_indexes;
        col_indexes.reserve(indexes.size());
        for (const auto &idx : indexes) {
            col_indexes.push_back({idx.index, idx.column, idx.physical_name});
        }
        status = col_store.import_rows(tx, table, converted, col_indexes);
        if (!status.ok()) return status;

        for (const auto &entry : row_entries) {
            status = store_->del(tx, entry.key);
            if (!status.ok()) return status;
        }
        for (const auto &idx : indexes) {
            const std::string pfx = index_prefix(table, idx.physical_name);
            const std::string marker_key = index_prefix(table, idx.index.name);
            std::vector<framework::MvccRow> idx_entries;
            status = store_->scan_prefix(tx, pfx, &idx_entries);
            if (!status.ok()) return status;
            for (const auto &entry : idx_entries) {
                if (entry.key == marker_key) continue;
                status = store_->del(tx, entry.key);
                if (!status.ok()) return status;
            }
        }
        return write_table_storage_kind_locked(tx, table.name, TableStorageKind::Column);
    }

    std::map<std::string, std::vector<Value>> exported;
    status = col_store.export_rows(tx, table, exported);
    if (!status.ok()) return status;

    const std::string row_prefix = table_prefix(table) + "r/";
    for (const auto &[rid, cells] : exported) {
        const std::string row_key = row_prefix + (pk_col ? sql_storage::key_suffix(cells[*pk_col]) : rid);
        status = put_new_row(*store_, tx, table, row_key, cells);
        if (!status.ok()) return status;
        for (const auto &idx : indexes) {
            status = put_index_entry(*store_, tx, table, idx.index, idx.physical_name, cells[idx.column], row_key);
            if (!status.ok()) return status;
        }
    }

    status = col_store.reclaim_table(tx, table.table_id);
    if (!status.ok()) return status;

    return write_table_storage_kind_locked(tx, table.name, TableStorageKind::Row);
}

} // namespace ugarit::dbms
