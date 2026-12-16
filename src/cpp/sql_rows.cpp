#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "storage_reclamation.hpp"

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

std::string key_suffix(const Value &value) {
    if (const auto *integer = std::get_if<std::int64_t>(&value)) {
        return framework::Catalog::encode_int64_ordered(*integer);
    }
    if (const auto *number = std::get_if<double>(&value)) {
        // SQL considers both signs of zero equal.
        return framework::Catalog::encode_double_ordered(*number == 0.0 ? 0.0 : *number);
    }
    if (const auto *boolean = std::get_if<bool>(&value)) {
        return std::string(1, *boolean ? '\1' : '\0');
    }
    return std::get<std::string>(value);
}

std::string index_prefix(const framework::TableSchema &table, std::string_view name) {
    return "__idx/" + std::to_string(table.table_id) + "/" + std::string(name) + "/";
}

std::string index_key(const framework::TableSchema &table, std::string_view physical_name,
                      bool unique, const Value &cell, std::string_view row_key) {
    return framework::Catalog::encode_index_key(table.table_id, physical_name, key_suffix(cell),
                                                unique ? std::string_view{} : row_key);
}

Status read_index_storage(const MvccStore &store, const MvccTransaction &tx,
                          const framework::TableSchema &table, std::string_view name,
                          bool &ready, std::string &physical_name) {
    // The logical prefix is the readiness marker. A legacy marker selects
    // that same physical prefix. Version 2 selects a separate generation.
    physical_name = name;
    Bytes marker;
    auto status = store.get(tx, index_prefix(table, name), &ready, &marker);
    if (!status.ok() || !ready || marker == Bytes{1}) return status;
    if (marker.size() < 2 || marker.front() != 2) {
        return error(UGARIT_ERR_CORRUPTION, "Invalid SQL index marker");
    }
    const std::string generation(marker.begin() + 1, marker.end());
    if (!storage::valid_number(generation)) return error(UGARIT_ERR_CORRUPTION, "Invalid SQL index generation");
    physical_name = "/" + generation;
    return Status::Ok();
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

bool matches(const sql::BoundPredicate &predicate, const Value &cell) {
    const bool is_null = std::holds_alternative<std::monostate>(cell);
    if (predicate.op == sql::PredicateOp::IsNull) return is_null;
    if (predicate.op == sql::PredicateOp::IsNotNull) return !is_null;
    return !is_null && !std::holds_alternative<std::monostate>(predicate.operand.value) &&
           cell == predicate.operand.value;
}

template <typename Visitor>
Status visit_prefix(const MvccStore &store, const MvccTransaction &tx,
                    std::string_view prefix, bool &done, Visitor visit) {
    constexpr std::size_t page_size = 64;
    std::string after;
    std::vector<framework::MvccRow> page;
    while (!done) {
        auto status = store.scan_prefix_page(tx, prefix, after, page_size, &page);
        if (!status.ok() || page.empty()) return status;
        after = page.back().key;
        for (auto &row : page) {
            status = visit(std::move(row), done);
            if (!status.ok() || done) return status;
        }
        if (page.size() < page_size) break;
    }
    return Status::Ok();
}

template <typename Visitor>
Status visit_candidates(const MvccStore &store, const MvccTransaction &tx,
                         const framework::TableSchema &table,
                         const std::optional<sql::BoundPredicate> &where, Visitor visit) {
    const auto prefix = table_prefix(table) + "r/";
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
        return from_index ? error(UGARIT_ERR_CORRUPTION, "SQL index points to a missing row") : Status::Ok();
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
        auto key = index_key(table, physical_name, index.unique, value, {});
        const auto follow_index = [&](framework::MvccRow &&entry, bool &stop) {
            std::string row_key(entry.value.begin(), entry.value.end());
            if (!row_key.starts_with(prefix)) return error(UGARIT_ERR_CORRUPTION, "Invalid SQL index row key");
            return lookup(std::move(row_key), true, stop);
        };
        if (index.unique) {
            bool found = false;
            Bytes data;
            status = store.get(tx, key, &found, &data);
            if (!status.ok() || !found) return status;
            return follow_index({std::move(key), std::move(data)}, done);
        }
        // Catalog encodes the empty second field as a two-byte terminator.
        key.resize(key.size() - 2);
        return visit_prefix(store, tx, key, done, follow_index);
    }
    return visit_prefix(store, tx, prefix, done, visit);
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
    // Wire v1 includes a 16-byte result header, then column names with type and flag bytes.
    if (!charge(16U)) return too_large();
    for (const auto i : query.projection) {
        const auto &column = query.table.columns[i];
        if (!charge(6U) || !charge(column.name.size())) return too_large();
        result.columns.push_back(column);
    }
    if (query.limit != 0U) {
        auto remaining_offset = query.offset;
        auto status = visit_candidates(store, tx, query.table, query.where,
            [&](framework::MvccRow &&row, bool &done) {
                std::vector<Value> cells;
                if (!decode_row(row.value, query.table, cells)) {
                    return error(UGARIT_ERR_CORRUPTION, "Invalid persisted SQL row in " + query.table.name);
                }
                if (query.where && !matches(*query.where, cells[query.where->column_index])) return Status::Ok();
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

Status guard_table(MvccStore &store, MvccTransaction &tx, const framework::TableSchema &table) {
    return store.guard_key(tx, "__sys/tables/" + table.name);
}

struct IndexedColumn {
    const IndexDef &index;
    std::size_t column;
    std::string physical_name;
};

Status load_write_indexes(const MvccStore &store, const MvccTransaction &tx,
                          const framework::TableSchema &table, std::vector<IndexedColumn> &indexes) {
    if (std::count_if(table.columns.begin(), table.columns.end(), [](const auto &col) { return col.primary_key; }) > 1) {
        return error(UGARIT_ERR_INVALID_ARG, "This row engine requires a single-column primary key or a keyless table");
    }
    for (const auto &index : table.indexes) {
        bool ready = false;
        std::string physical_name;
        auto status = read_index_storage(store, tx, table, index.name, ready, physical_name);
        if (!status.ok()) return status;
        if (!ready) return error(UGARIT_ERR_INVALID_ARG, "Recreate catalog-only index in SQL before writing: " + index.name);
        if (index.column_names.size() != 1) return error(UGARIT_ERR_CORRUPTION, "Invalid SQL index definition");
        const auto column = std::find_if(table.columns.begin(), table.columns.end(),
                                         [&](const auto &col) { return col.name == index.column_names.front(); });
        if (column == table.columns.end()) return error(UGARIT_ERR_CORRUPTION, "Missing SQL index column");
        indexes.push_back({index, static_cast<std::size_t>(column - table.columns.begin()), std::move(physical_name)});
    }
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

Status insert_rows(MvccStore &store, MvccTransaction &tx,
                   const sql::BoundInsert &query, sql::QueryResult &out) {
    const auto &columns = query.table.columns;
    std::vector<IndexedColumn> indexes;
    auto status = load_write_indexes(store, tx, query.table, indexes);
    if (!status.ok()) return status;
    status = guard_table(store, tx, query.table);
    if (!status.ok()) return status;

    const auto primary = std::find_if(columns.begin(), columns.end(), [](const auto &col) { return col.primary_key; });
    const auto prefix = table_prefix(query.table) + "r/";
    for (const auto &values : query.rows) {
        std::vector<Value> row(columns.size());
        for (std::size_t i = 0; i < query.columns.size(); ++i) row[query.columns[i]] = values[i].value;
        auto key = prefix;
        if (primary == columns.end()) {
            // Legacy sequence IDs are eight bytes. Sixteen-byte IDs share the
            // row namespace and do not contend on a table-wide counter.
            std::array<std::uint8_t, 16> id{};
            if (ugarit_crypto_random_bytes(id.data(), id.size()) != UGARIT_OK) {
                return error(UGARIT_ERR_IO, "Could not generate keyless row ID");
            }
            key.append(reinterpret_cast<const char *>(id.data()), id.size());
        } else {
            key += key_suffix(row[static_cast<std::size_t>(primary - columns.begin())]);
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

Status mutate_rows(MvccStore &store, MvccTransaction &tx,
                   const sql::BoundMutation &query, sql::QueryResult &out) {
    if (query.limit == 0U) {
        out = {};
        return Status::Ok();
    }
    std::vector<IndexedColumn> indexes;
    auto status = load_write_indexes(store, tx, query.table, indexes);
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
        if (query.where && !matches(*query.where, cells[query.where->column_index])) return Status::Ok();
        if (affected == 0) {
            status = guard_table(store, tx, query.table);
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
                table_prefix(query.table) + "r/" + key_suffix(primary_assignment->value);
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
        status = visit_candidates(store, tx, query.table, query.where, apply);
        if (!status.ok()) return status;
    } else {
        // Updates can move a row or index entry while the statement runs. Hold
        // the input set fixed so a newly written key cannot be visited twice.
        std::vector<framework::MvccRow> candidates;
        status = visit_candidates(store, tx, query.table, query.where,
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
    // The catalog write takes the same table fence as row writes. Backfill,
    // metadata, and the readiness marker become visible at the same commit.
    auto status = catalog_->create_index(tx, create.table.text, index, &table);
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
    status = read_index_storage(*store_, tx, table, drop.name.text, ready, physical_name);
    if (!status.ok()) return status;
    if (ready) {
        status = store_->del(tx, index_prefix(table, drop.name.text));
        if (!status.ok()) return status;
    }
    if (!ready) {
        // A catalog-only index may still have physical keys written through the
        // Framework. Check for one key without materializing the whole range.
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
                                    std::size_t result_budget) {
    Status status;
    if (const auto *select = std::get_if<sql::Select>(&statement)) {
        sql::BoundSelect bound;
        status = sql::bind_select(*select, *catalog_, tx, bound);
        if (!status.ok()) return status;
        return select_rows(*store_, tx, bound, out, result_budget);
    }
    if (const auto *insert = std::get_if<sql::Insert>(&statement)) {
        sql::BoundInsert bound;
        status = sql::bind_insert(*insert, *catalog_, tx, bound);
        if (!status.ok()) return status;
        status = insert_rows(*store_, tx, bound, out);
        if (!status.ok()) store_->abort(tx);
        return status;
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
    status = mutate_rows(*store_, tx, bound, out);
    if (!status.ok()) store_->abort(tx);
    return status;
}

} // namespace ugarit::dbms
