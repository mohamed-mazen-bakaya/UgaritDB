#include "governance/governance.hpp"
#include "change_streams.hpp"
#include "csv.hpp"
#include "foreign.hpp"
#include "ugarit/framework/bytes.hpp"
#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql.hpp"
#include "ugarit/dbms/sql_executor.hpp"
#include "ugarit/dbms/column_store.hpp"
#include "ugarit/dbms/ugaritscript.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "storage_reclamation.hpp"
#include "sql_storage_helpers.hpp"
#include "sql_access_path.hpp"
#include "sql_indexes.hpp"
#include "sql_partitions.hpp"
#include "sql_planner.hpp"
#include "sql_access.hpp"
#include "sql_table_meta.hpp"
#include "text_functions.hpp"
#include "statement_context.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <functional>
#include <limits>
#include <set>
#include <fstream>
#include <map>
#include <unordered_set>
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

using framework::bytes::read_u64;
using framework::bytes::write_u64;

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
            write_u64(bytes, std::bit_cast<std::uint64_t>(*integer));
        } else if (const auto *number = std::get_if<double>(&cell)) {
            write_u64(bytes, std::bit_cast<std::uint64_t>(*number));
        } else if (const auto *str = std::get_if<std::string>(&cell)) {
            write_u64(bytes, str->size());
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
    case ColumnType::BLOB:
        if (!read_u64(bytes, pos, raw) || raw > bytes.size() - pos) return false;
        out = std::string(reinterpret_cast<const char *>(bytes.data() + pos), static_cast<std::size_t>(raw));
        pos += static_cast<std::size_t>(raw);
        return true;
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

Status insert_rows(MvccStore &store, MvccTransaction &tx,
                   const sql::BoundInsert &query, sql::QueryResult &out,
                   std::vector<std::string> *out_row_ids = nullptr) {
    const auto &columns = query.table.columns;
    std::vector<sql_storage::IndexedColumn> indexes;
    auto status = sql_storage::load_write_indexes(store, tx, query.table, indexes);
    if (!status.ok()) return status;
    status = sql_storage::guard_table(store, tx, query.table);
    if (!status.ok()) return status;

    const auto primary = std::find_if(columns.begin(), columns.end(), [](const auto &col) { return col.primary_key; });
    const auto prefix = table_prefix(query.table) + "r/";
    sql_partitions::Partitioning partitions;
    status = sql_partitions::load(store, tx, query.table, partitions);
    if (!status.ok()) return status;
    for (const auto &values : query.rows) {
        statement_context.at_row(static_cast<std::size_t>(&values - query.rows.data()), query.rows.size());
        std::vector<Value> row(columns.size());
        for (std::size_t i = 0; i < query.columns.size(); ++i) row[query.columns[i]] = values[i].value;
        std::string part;
        status = partitions.place(row, part);
        if (!status.ok()) return status;
        auto key = prefix + part;
        if (primary == columns.end()) {
            std::array<std::uint8_t, 16> id{};
            if (ugarit_crypto_random_bytes(id.data(), id.size()) != UGARIT_OK) {
                return error(UGARIT_ERR_IO, "Could not generate keyless row ID");
            }
            key.append(reinterpret_cast<const char *>(id.data()), id.size());
        } else {
            key += sql_storage::key_suffix(row[static_cast<std::size_t>(primary - columns.begin())]);
        }
        if (partitions.keyed()) status = partitions.add_key(store, tx, std::string_view(key).substr(prefix.size()));
        if (status.ok()) status = put_new_row(store, tx, query.table, key, row);
        if (!status.ok()) return status;
        for (const auto &[index, column, physical_name] : indexes) {
            status = put_index_entry(store, tx, query.table, index, physical_name, row[column], key);
            if (!status.ok()) return status;
        }
        if (out_row_ids) out_row_ids->push_back(key.substr(prefix.size()));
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
    sql_partitions::Partitioning partitions; // A change of its column or of the primary key does not come here.
    status = sql_partitions::load(store, tx, query.table, partitions);
    if (!status.ok()) return status;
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
            if (partitions.keyed()) {
                status = partitions.erase_key(store, tx, std::string_view(row.key).substr(table_prefix(query.table).size() + 2U));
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
        status = sql_access_path::visit_candidates(store, tx, query.table, query.where, apply);
        if (!status.ok()) return status;
    } else {
        std::vector<framework::MvccRow> candidates;
        status = sql_access_path::visit_candidates(store, tx, query.table, query.where,
            [&](framework::MvccRow &&row, bool &) {
                candidates.push_back(std::move(row));
                return statement_limits.charge(sizeof(framework::MvccRow) + candidates.back().value.size());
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

std::vector<sql_planner::Filter> equal_to(const std::vector<std::size_t> &columns, const std::vector<Value> &values) {
    std::vector<sql_planner::Filter> out;
    for (std::size_t k = 0; k < columns.size(); ++k) out.push_back({columns[k], sql::BinaryOp::Eq, values[k]});
    return out;
}

} // namespace

bool sql_storage::decode_stored_row(const Bytes &bytes, const framework::TableSchema &table, std::vector<Value> &out) {
    return decode_row(bytes, table, out);
}

Status Database::stage_create_index(MvccTransaction &tx, const sql::CreateIndex &create) {
    if (create.columns.size() > 1U || create.kind != sql::IndexKind::BTree) {
        framework::TableSchema table;
        auto status = catalog_->get_table(tx, create.table.text, &table);
        if (!status.ok()) return status;
        for (const auto &idx : table.indexes) {
            if (idx.name == create.name.text) {
                return error(UGARIT_ERR_ALREADY_EXISTS, "Index already exists: " + create.name.text);
            }
        }
        sql_meta::TableExtendedMeta meta;
        status = sql_meta::load_table_meta(*store_, tx, table.name, meta);
        if (!status.ok()) return status;
        for (const auto &ci : meta.composite_indexes) {
            if (ci.name == create.name.text) {
                return error(UGARIT_ERR_ALREADY_EXISTS, "Index already exists: " + create.name.text);
            }
        }
        status = sql_meta::ready_for_new_index(meta, table.name);
        if (!status.ok()) return status;
        std::vector<std::string> col_names;
        const auto names = create.columns.empty() ? std::vector<sql::Name>{create.column} : create.columns;
        for (const auto &cn : names) {
            const auto it = std::find_if(table.columns.begin(), table.columns.end(),
                                         [&](const auto &c) { return c.name == cn.text; });
            if (it == table.columns.end()) return error(UGARIT_ERR_NOT_FOUND, "Unknown column " + cn.text);
            if (it->type == ColumnType::BLOB) return error(UGARIT_ERR_INVALID_ARG, "BLOB indexes are unsupported");
            if (create.kind == sql::IndexKind::FullText && it->type != ColumnType::TEXT) {
                return error(UGARIT_ERR_INVALID_ARG, "A FULLTEXT index needs a column of type TEXT, and " + cn.text + " is not");
            }
            const auto number = static_cast<std::size_t>(it - table.columns.begin());
            if (create.kind == sql::IndexKind::Spatial &&
                (number >= meta.columns.size() || meta.columns[number].logical_type != sql::LogicalType::Geometry)) {
                return error(UGARIT_ERR_INVALID_ARG, "A SPATIAL index needs a column of type GEOMETRY, and " + cn.text + " is not");
            }
            col_names.push_back(cn.text);
        }
        sql_meta::CompositeIndexMeta added{create.name.text, std::move(col_names), create.unique, create.kind, {}, {}};
        if (create.kind == sql::IndexKind::FullText) {
            const auto language = text_search::find_language(create.language);
            if (!language) return error(UGARIT_ERR_INVALID_ARG, "The language of a FULLTEXT index is simple, english, german or arabic, not " + create.language);
            added.language = text_search::name_of(*language);
            if (std::any_of(meta.composite_indexes.begin(), meta.composite_indexes.end(), [&](const auto &other) {
                    return other.kind == sql::IndexKind::FullText && other.columns == added.columns;
                })) return error(UGARIT_ERR_ALREADY_EXISTS, "Column " + added.columns.front() + " already has a FULLTEXT index");
        }
        std::vector<std::string> storages;
        status = new_index_storages_locked(tx, table, meta, 2U, storages);
        if (!status.ok()) return status;
        added.storage = storages[0];
        const auto index = sql_indexes::target_of(table, added);
        std::optional<std::string> new_numbers;
        std::optional<sql_indexes::RowNumbers> numbers;
        if (create.kind == sql::IndexKind::Bitmap && meta.row_numbers.empty()) {
            meta.row_numbers = storages[1];
            new_numbers = sql_indexes::root_of(table.table_id, meta.row_numbers);
        } else if (create.kind == sql::IndexKind::Bitmap) {
            status = numbers.emplace(*store_, tx, sql_indexes::root_of(table.table_id, meta.row_numbers)).open();
            if (!status.ok()) return status;
        }
        sql_indexes::Builder builder(*store_, {*index}, std::move(new_numbers), numbers ? &*numbers : nullptr);
        status = visit_rows_locked(tx, table, [&](const std::string &row, const std::vector<Value> &cells) { return builder.add(tx, row, cells); });
        if (status.ok()) status = builder.finish(tx);
        if (!status.ok()) return status;
        meta.composite_indexes.push_back(std::move(added));
        return sql_meta::save_table_meta(*store_, tx, table.name, meta);
    }

    sql_meta::TableExtendedMeta extended;
    auto status = sql_meta::load_table_meta(*store_, tx, create.table.text, extended);
    if (status.ok()) status = sql_meta::ready_for_new_index(extended, create.table.text);
    if (!status.ok()) return status;
    if (std::any_of(extended.composite_indexes.begin(), extended.composite_indexes.end(), [&](const auto &index) { return index.name == create.name.text; })) {
        return error(UGARIT_ERR_ALREADY_EXISTS, "Index already exists: " + create.name.text);
    }
    const IndexDef index{create.name.text, {create.column.text}, create.unique};
    framework::TableSchema table;
    status = catalog_->create_index(tx, create.table.text, index, &table);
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
    sql_meta::TableExtendedMeta extended;
    auto status = sql_meta::load_table_meta(*store_, tx, drop.table.text, extended);
    if (status.ok()) status = sql_meta::ready_for_new_index(extended, drop.table.text);
    if (!status.ok()) return status;
    status = catalog_->drop_index(tx, drop.table.text, drop.name.text, &table);
    if (status.code == UGARIT_ERR_NOT_FOUND) {
        if (!catalog_->get_table(tx, drop.table.text, &table).ok()) return status;
        sql_meta::TableExtendedMeta meta;
        auto mst = sql_meta::load_table_meta(*store_, tx, table.name, meta);
        if (!mst.ok()) return mst;
        const auto it = std::find_if(meta.composite_indexes.begin(), meta.composite_indexes.end(),
                                     [&](const auto &ci) { return ci.name == drop.name.text; });
        if (it == meta.composite_indexes.end()) return status;
        const auto dropped = *it;
        meta.composite_indexes.erase(it);
        if (!meta.row_numbers.empty() && std::none_of(meta.composite_indexes.begin(), meta.composite_indexes.end(),
                                                      [](const auto &index) { return index.kind == sql::IndexKind::Bitmap; })) {
            mst = store_->put(tx, storage::retired_index_key(table.table_id, std::exchange(meta.row_numbers, {})), {1});
            if (!mst.ok()) return mst;
        }
        mst = sql_meta::save_table_meta(*store_, tx, table.name, meta);
        if (!mst.ok()) return mst;
        if (!dropped.storage.empty()) return store_->put(tx, storage::retired_index_key(table.table_id, dropped.storage), {1});
        std::vector<framework::MvccRow> entries;
        const std::string midx_pfx = "__midx/" + std::to_string(table.table_id) + "/" + drop.name.text + "/";
        mst = store_->scan_prefix(tx, midx_pfx, &entries);
        if (!mst.ok()) return mst;
        for (const auto &e : entries) {
            mst = store_->del(tx, e.key);
            if (!mst.ok()) return mst;
        }
        return Status::Ok();
    }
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

Status Database::fire_triggers_locked(MvccTransaction &tx,
                                        std::string_view table_name,
                                        sql::TriggerTiming timing,
                                        sql::TriggerEvent event,
                                        const framework::TableSchema &schema,
                                        const std::vector<sql::Value> *old_row,
                                        const std::vector<sql::Value> *new_row,
                                        std::string_view caller_user,
                                        bool caller_is_admin,
                                        std::size_t depth) {
    if (depth >= 8U) {
        return error(UGARIT_ERR_LIMIT_EXCEEDED, "Trigger recursion depth exceeded");
    }
    std::vector<framework::MvccRow> entries;
    auto st = store_->scan_prefix(tx, sql_meta::trigger_prefix(table_name), &entries);
    if (!st.ok() || entries.empty()) return st;

    std::vector<sql_meta::StoredTrigger> matched;
    const auto pfx_len = sql_meta::trigger_prefix(table_name).size();
    for (const auto &e : entries) {
        sql_meta::StoredTrigger tr;
        st = sql_meta::decode_trigger(e.value, table_name, std::string_view(e.key).substr(pfx_len), tr);
        if (!st.ok()) return st;
        if (tr.timing == timing && tr.event == event) matched.push_back(std::move(tr));
    }
    if (matched.empty()) return Status::Ok();
    std::sort(matched.begin(), matched.end(), [](const auto &a, const auto &b) { return a.name < b.name; });
    auto trigger_context = statement_context;
    ++trigger_context.trigger_depth;
    const StatementContextScope context(trigger_context);

    for (const auto &tr : matched) {
        ScriptContext ctx{*this, tx, std::string(caller_user), caller_is_admin, depth, 0U, ScriptLimits{}, nullptr, nullptr, nullptr};
        if (new_row && new_row->size() == schema.columns.size()) {
            auto &rec = ctx.initial_records["new"];
            for (std::size_t i = 0; i < schema.columns.size(); ++i) {
                rec[schema.columns[i].name] = (*new_row)[i];
            }
        }
        if (old_row && old_row->size() == schema.columns.size()) {
            auto &rec = ctx.initial_records["old"];
            for (std::size_t i = 0; i < schema.columns.size(); ++i) {
                rec[schema.columns[i].name] = (*old_row)[i];
            }
        }
        ctx.exec_sql = [&](std::string_view stmt_sql, const std::vector<sql::CteDef> &tables, sql::QueryResult &stmt_out) -> Status {
            sql::Statement parsed;
            auto pst = sql::parse(stmt_sql, parsed);
            if (pst.ok()) pst = attach_table_variables(parsed, tables);
            if (!pst.ok()) return pst;
            pst = audit_script_statement_locked(tx, parsed);
            if (!pst.ok()) return pst;
            return execute_dml_locked(tx, parsed, stmt_out, std::numeric_limits<std::size_t>::max(),
                                      caller_user, caller_is_admin);
        };
        ctx.call_nested = [&](sql::RoutineKind nkind, std::string_view nname,
                              const std::vector<sql::Value> &nargs, sql::QueryResult &nout,
                              std::size_t ndepth) -> Status {
            return call_routine_as(tx, nkind, nname, nargs, caller_user, caller_is_admin,
                                   ndepth, nout, std::numeric_limits<std::size_t>::max());
        };
        ctx.get_routine_sig = [&](sql::RoutineKind rkind, std::string_view rname, sql::RoutineSignature &out_sig) -> Status {
            return get_routine_locked(tx, rkind, rname, out_sig);
        };
        sql::RoutineSignature sig{sql::RoutineKind::Procedure, {tr.name}, {}, {},
                                  sql::RoutineSecurity::Invoker, tr.definer, tr.body};
        sql::QueryResult ignored;
        st = execute_ugaritscript(ctx, sig, {}, ignored);
        if (!st.ok()) return st;
    }
    return Status::Ok();
}

Status Database::check_write_constraints_locked(MvccTransaction &tx,
                                                 const framework::TableSchema &table,
                                                 std::vector<sql::Value> &row) {
    sql_meta::TableExtendedMeta meta;
    bool meta_found = false;
    auto st = sql_meta::load_table_meta(*store_, tx, table.name, meta, &meta_found);
    if (!st.ok()) return st;

    if (!meta_found) return Status::Ok();

    // 1. Normalize logical types (DECIMAL, DATE, TIMESTAMP)
    if (meta.columns.size() == table.columns.size()) {
        for (std::size_t i = 0; i < table.columns.size(); ++i) {
            sql::Value norm;
            st = sql_meta::normalize_logical_value(meta.columns[i], row[i], norm);
            if (!st.ok()) return st;
            row[i] = std::move(norm);
        }
    }

    // 2. Column-level and table-level CHECK constraints
    for (const auto &ce : meta.columns) {
        if (ce.check_sql.empty()) continue;
        bool passed = false;
        st = eval_row_check_locked(tx, table, row, ce.check_sql, passed);
        if (!st.ok()) return st;
        if (!passed) return error(UGARIT_ERR_INVALID_ARG, "CHECK constraint failed on column " + ce.name);
    }
    for (std::size_t i = 0; i < meta.table_checks.size(); ++i) {
        bool passed = false;
        st = eval_row_check_locked(tx, table, row, meta.table_checks[i], passed);
        if (!st.ok()) return st;
        const auto name = meta.check_name(i);
        if (!passed && name.starts_with(governance::refusing_prefix)) return error(UGARIT_ERR_INVALID_ARG, "The " + name + " on " + table.name + " refuses the row");
        if (!passed) return error(UGARIT_ERR_INVALID_ARG, "Table CHECK constraint failed on " + table.name);
    }

    // 3. Composite PRIMARY KEY columns. Uniqueness is checked when the entries
    // of the row are stored, by update_composite_indexes_locked.
    for (const auto &pkc : meta.composite_pk) {
        const auto it = std::find_if(table.columns.begin(), table.columns.end(),
                                     [&](const auto &c) { return c.name == pkc; });
        if (it == table.columns.end()) return error(UGARIT_ERR_CORRUPTION, "Missing composite PK column");
        if (std::holds_alternative<std::monostate>(row[static_cast<std::size_t>(it - table.columns.begin())])) {
            return error(UGARIT_ERR_INVALID_ARG, "PRIMARY KEY column " + pkc + " cannot be NULL");
        }
    }
    return meta.composite_pk.empty() ? Status::Ok() : ensure_composite_pk_index_locked(tx, table);
}

// 1.0.0 lost the entries of a composite PRIMARY KEY when ALTER TABLE rebuilt the
// table. A table without this marker gets its entries before its next write.
Status Database::ensure_composite_pk_index_locked(MvccTransaction &tx, const framework::TableSchema &table) {
    sql_meta::TableExtendedMeta meta;
    auto st = sql_meta::load_table_meta(*store_, tx, table.name, meta);
    if (!st.ok() || meta.composite_pk.empty()) return st;
    const auto marker = sql_meta::composite_pk_marker(table.table_id);
    bool found = false;
    Bytes data;
    st = store_->get(tx, marker, &found, &data);
    if (!st.ok() || found) return st;

    std::vector<std::size_t> ordinals;
    for (const auto &name : meta.composite_pk) {
        const auto it = std::find_if(table.columns.begin(), table.columns.end(),
                                     [&](const auto &c) { return c.name == name; });
        if (it == table.columns.end()) return error(UGARIT_ERR_CORRUPTION, "Missing composite PK column");
        ordinals.push_back(static_cast<std::size_t>(it - table.columns.begin()));
    }
    TableStorageKind kind = TableStorageKind::Row;
    st = get_table_storage_kind_locked(tx, table.name, kind);
    if (!st.ok()) return st;
    std::map<std::string, std::vector<Value>> rows;
    if (kind == TableStorageKind::Column) {
        ColumnStore col_store(*store_, *catalog_);
        st = col_store.export_rows(tx, table, rows);
        if (!st.ok()) return st;
    } else {
        const std::string pfx = table_prefix(table) + "r/";
        std::vector<framework::MvccRow> stored;
        st = store_->scan_prefix(tx, pfx, &stored);
        if (!st.ok()) return st;
        for (const auto &row : stored) {
            if (!decode_row(row.value, table, rows[row.key.substr(pfx.size())])) {
                return error(UGARIT_ERR_CORRUPTION, "Invalid persisted SQL row in " + table.name);
            }
        }
    }
    bool unique = true;
    for (const auto &[rid, cells] : rows) {
        std::vector<Value> values;
        for (const auto ordinal : ordinals) values.push_back(cells[ordinal]);
        const auto key = marker + "/" + sql_meta::encode_composite_tuple(values);
        st = store_->get(tx, key, &found, &data);
        if (!st.ok()) return st;
        if (found) { // 1.0.0 could store a duplicate; the first row keeps the entry.
            unique = false;
            continue;
        }
        st = store_->put(tx, key, Bytes(rid.begin(), rid.end()));
        if (!st.ok()) return st;
    }
    return store_->put(tx, marker, {unique ? sql_meta::composite_pk_complete : std::uint8_t{1}});
}

Status Database::check_foreign_keys_locked(MvccTransaction &tx, const framework::TableSchema &table,
                                           const std::vector<sql::Value> &row) {
    sql_meta::TableExtendedMeta meta;
    auto st = sql_meta::load_table_meta(*store_, tx, table.name, meta);
    if (!st.ok()) return st;
    for (const auto &fk : meta.foreign_keys) {
        std::vector<Value> fk_vals;
        bool any_null = false;
        for (const auto &cn : fk.columns) {
            const auto it = std::find_if(table.columns.begin(), table.columns.end(),
                                         [&](const auto &c) { return c.name == cn; });
            if (it == table.columns.end()) return error(UGARIT_ERR_CORRUPTION, "Missing FK column " + cn);
            const auto &v = row[static_cast<std::size_t>(it - table.columns.begin())];
            if (std::holds_alternative<std::monostate>(v)) { any_null = true; break; }
            fk_vals.push_back(v);
        }
        if (any_null) continue;

        framework::TableSchema ref_schema;
        st = catalog_->get_table(tx, fk.ref_table, &ref_schema);
        if (!st.ok()) return st;
        std::vector<std::size_t> ref_ords;
        for (const auto &rc : fk.ref_columns) {
            const auto it = std::find_if(ref_schema.columns.begin(), ref_schema.columns.end(),
                                         [&](const auto &c) { return c.name == rc; });
            if (it == ref_schema.columns.end()) return error(UGARIT_ERR_CORRUPTION, "Missing FK ref column " + rc);
            ref_ords.push_back(static_cast<std::size_t>(it - ref_schema.columns.begin()));
        }
        TableStorageKind ref_kind = TableStorageKind::Row;
        st = get_table_storage_kind_locked(tx, ref_schema.name, ref_kind);
        if (!st.ok()) return st;

        // The primary key or an index finds the row without reading the table.
        // DOUBLE is left out, because 0.0 and -0.0 are equal but have two keys.
        const bool keyed = std::none_of(fk_vals.begin(), fk_vals.end(), [](const auto &value) {
            return std::holds_alternative<double>(value);
        });
        sql_access_path::Path path;
        if (keyed) {
            sql_meta::TableExtendedMeta ref_meta;
            st = sql_meta::load_table_meta(*store_, tx, ref_schema.name, ref_meta);
            if (!st.ok()) return st;
            std::vector<sql_access_path::Comparison> wanted;
            for (std::size_t k = 0; k < fk_vals.size(); ++k) {
                wanted.push_back({ref_ords[k], sql::BinaryOp::Eq, fk_vals[k]});
            }
            st = sql_access_path::choose(*store_, tx, ref_schema, ref_meta, wanted, path);
            if (!st.ok()) return st;
        }

        bool matched = false;
        if (ref_kind == TableStorageKind::Column) {
            ColumnStore col_store(*store_, *catalog_);
            if (path.lookup && fk_vals.size() == 1U) {
                bool known = false;
                std::optional<std::string> row_id;
                st = col_store.find_row(tx, ref_schema, ref_ords.front(), fk_vals.front(), known, row_id);
                if (!st.ok()) return st;
                if (known) {
                    if (!row_id) {
                        return error(UGARIT_ERR_INVALID_ARG, "FOREIGN KEY constraint violation referencing " + fk.ref_table);
                    }
                    st = col_store.guard_row(tx, ref_schema, *row_id);
                    if (!st.ok()) return st;
                    continue;
                }
            }
            if (path.exact && !path.prefix.empty()) { // A unique index on several columns
                bool found = false;
                Bytes row_id;
                st = store_->get(tx, path.prefix, &found, &row_id);
                if (!st.ok()) return st;
                if (found) {
                    st = col_store.guard_row(tx, ref_schema, std::string(row_id.begin(), row_id.end()));
                    if (!st.ok()) return st;
                    continue;
                }
            }
            const auto filters = equal_to(ref_ords, fk_vals);
            ColumnScan scan;
            scan.filters = &filters;
            std::string parent;
            st = col_store.scan(tx, ref_schema, scan, [&](const std::string &rrid, std::vector<Value> &&, bool &done) {
                parent = rrid;
                done = matched = true;
                return Status::Ok();
            });
            if (st.ok() && matched) st = col_store.guard_row(tx, ref_schema, parent);
            if (!st.ok()) return st;
        } else {
            std::string parent_key;
            st = sql_access_path::visit(*store_, tx, ref_schema, path, [&](framework::MvccRow &&rr, bool &done) -> Status {
                std::vector<Value> rcells;
                if (!decode_row(rr.value, ref_schema, rcells)) return Status::Ok();
                for (std::size_t k = 0; k < fk_vals.size(); ++k) {
                    if (rcells[ref_ords[k]] != fk_vals[k]) return Status::Ok();
                }
                parent_key = std::move(rr.key);
                done = matched = true;
                return Status::Ok();
            });
            if (!st.ok()) return st;
            if (matched) {
                st = store_->guard_key(tx, parent_key);
                if (!st.ok()) return st;
            }
        }
        if (!matched) {
            return error(UGARIT_ERR_INVALID_ARG,
                         "FOREIGN KEY constraint violation referencing " + fk.ref_table);
        }
    }
    return Status::Ok();
}

Status Database::update_composite_indexes_locked(MvccTransaction &tx,
                                                 const framework::TableSchema &table,
                                                 std::string_view rid,
                                                 const std::vector<sql::Value> *old_row,
                                                 const std::vector<sql::Value> *new_row,
                                                 const std::vector<sql::Value> *other_row) {
    sql_meta::TableExtendedMeta meta;
    bool meta_found = false;
    auto st = sql_meta::load_table_meta(*store_, tx, table.name, meta, &meta_found);
    if (!st.ok() || !meta_found) return st;

    auto key_for = [&](const std::string &idx_name, bool unique, const std::vector<std::string> &cols,
                       const std::vector<Value> &r, std::string &out_key) -> bool {
        std::vector<Value> tup;
        for (const auto &cn : cols) {
            const auto it = std::find_if(table.columns.begin(), table.columns.end(),
                                         [&](const auto &c) { return c.name == cn; });
            if (it == table.columns.end()) return false;
            const auto &v = r[static_cast<std::size_t>(it - table.columns.begin())];
            if (std::holds_alternative<std::monostate>(v)) return false;
            tup.push_back(v);
        }
        const std::string pfx = "__midx/" + std::to_string(table.table_id) + "/" + idx_name + "/" +
                                sql_meta::encode_composite_tuple(tup);
        out_key = unique ? pfx : (pfx + "/" + std::string(rid));
        return true;
    };

    const auto replace = [&](const std::string &name, bool unique, const std::vector<std::string> &columns,
                             const std::string &duplicate) -> Status {
        std::string key;
        if (old_row && key_for(name, unique, columns, *old_row, key)) {
            auto status = store_->del(tx, key);
            if (!status.ok()) return status;
        }
        if (!new_row || !key_for(name, unique, columns, *new_row, key)) return Status::Ok();
        if (unique) {
            // Whatever row the entry names, it is another one: a row's own
            // entries are erased before its new ones are stored.
            bool found = false;
            Bytes existing;
            auto status = store_->get(tx, key, &found, &existing);
            if (!status.ok()) return status;
            if (found) return error(UGARIT_ERR_ALREADY_EXISTS, duplicate);
        }
        return store_->put(tx, key, Bytes(rid.begin(), rid.end()));
    };
    if (!meta.composite_pk.empty()) {
        st = replace("__pk", true, meta.composite_pk, "Duplicate composite PRIMARY KEY in " + table.name);
        if (!st.ok()) return st;
    }
    for (const auto &cidx : meta.composite_indexes) {
        const auto index = sql_indexes::target_of(table, cidx);
        if (!index) return error(UGARIT_ERR_CORRUPTION, "Missing column of index " + cidx.name);
        const auto *known = old_row ? old_row : new_row;
        if (other_row && known && std::all_of(index->columns.begin(), index->columns.end(), [&](std::size_t c) { return (*known)[c] == (*other_row)[c]; })) continue;
        if (index->kind == sql::IndexKind::Bitmap) {
            st = store_->put(tx, index->root + "d" + std::string(rid), new_row ? sql_indexes::bitmap_value((*new_row)[index->columns.front()]) : Bytes{});
        } else {
            if (old_row) st = sql_indexes::entries(*index, rid, *old_row, [&](std::string &&key, Bytes &&) { return store_->del(tx, key); });
            if (st.ok() && new_row) st = sql_indexes::entries(*index, rid, *new_row, [&](std::string &&key, Bytes &&value) {
                if (index->unique) {
                    bool found = false;
                    Bytes existing;
                    const auto status = store_->get(tx, key, &found, &existing);
                    if (!status.ok()) return status;
                    if (found) return error(UGARIT_ERR_ALREADY_EXISTS, "Duplicate value for unique index " + cidx.name);
                }
                return store_->put(tx, key, value);
            });
        }
        if (!st.ok()) return st;
    }
    // REINDEX looks at these rows again.
    if (!meta.rebuild.empty()) return store_->put(tx, sql_indexes::root_of(table.table_id, meta.rebuild.front()) + std::string(rid), {1});
    return Status::Ok();
}

Status Database::fk_referenced_columns_locked(const MvccTransaction &tx, std::string_view table_name,
                                              std::unordered_set<std::string> &columns) const {
    std::vector<framework::MvccRow> metas;
    auto st = store_->scan_prefix(tx, "__sys/table_meta/", &metas);
    if (!st.ok()) return st;
    for (const auto &m : metas) {
        sql_meta::TableExtendedMeta meta;
        st = sql_meta::decode_table_meta(m.value, meta);
        if (!st.ok()) return st;
        for (const auto &fk : meta.foreign_keys) {
            if (fk.ref_table == table_name) columns.insert(fk.ref_columns.begin(), fk.ref_columns.end());
        }
    }
    return Status::Ok();
}

Status Database::row_exists_locked(const MvccTransaction &tx, const framework::TableSchema &table, std::string_view rid,
                                   bool columnar, bool &found) const {
    if (columnar) return ColumnStore(*store_, *catalog_).has_row(tx, table, rid, found);
    Bytes ignored;
    return store_->get(tx, table_prefix(table) + "r/" + std::string(rid), &found, &ignored);
}

// The rows of table whose columns hold these values, with their row IDs.
Status Database::find_rows_locked(const MvccTransaction &tx, const framework::TableSchema &table, bool columnar,
                                  const std::vector<std::size_t> &columns, const std::vector<sql::Value> &values,
                                  std::vector<std::pair<std::string, std::vector<sql::Value>>> &out) const {
    out.clear();
    const auto matches = [&](const std::vector<Value> &cells) {
        for (std::size_t k = 0; k < columns.size(); ++k) {
            if (cells[columns[k]] != values[k]) return false;
        }
        return true;
    };
    if (columnar) {
        const auto filters = equal_to(columns, values);
        ColumnScan scan;
        scan.filters = &filters;
        return ColumnStore(*store_, *catalog_).scan(tx, table, scan, [&](const std::string &rid, std::vector<Value> &&cells, bool &) {
            out.emplace_back(rid, std::move(cells));
            return Status::Ok();
        });
    }
    sql_access_path::Path path;
    // DOUBLE is left out, because 0.0 and -0.0 are equal but have two keys.
    if (std::none_of(values.begin(), values.end(), [](const auto &value) { return std::holds_alternative<double>(value); })) {
        sql_meta::TableExtendedMeta meta;
        auto st = sql_meta::load_table_meta(*store_, tx, table.name, meta);
        if (!st.ok()) return st;
        std::vector<sql_access_path::Comparison> wanted;
        for (std::size_t k = 0; k < columns.size(); ++k) wanted.push_back({columns[k], sql::BinaryOp::Eq, values[k]});
        st = sql_access_path::choose(*store_, tx, table, meta, wanted, path);
        if (!st.ok()) return st;
    }
    const auto prefix = table_prefix(table).size() + 2U; // "r/"
    return sql_access_path::visit(*store_, tx, table, path, [&](framework::MvccRow &&row, bool &) -> Status {
        std::vector<Value> cells;
        if (decode_row(row.value, table, cells) && matches(cells)) out.emplace_back(row.key.substr(prefix), std::move(cells));
        return Status::Ok();
    });
}

Status Database::enforce_parent_fk_locked(MvccTransaction &tx,
                                          const framework::TableSchema &parent,
                                          std::string_view parent_rid,
                                          const std::vector<sql::Value> &old_row,
                                          const std::vector<sql::Value> *new_row,
                                          std::string_view caller_user,
                                          bool caller_is_admin,
                                          std::size_t depth) {
    struct Reference {
        std::string child;
        sql::ForeignKeyDef key;
    };
    std::vector<Reference> references;
    std::vector<framework::MvccRow> metas;
    auto st = store_->scan_prefix(tx, "__sys/table_meta/", &metas);
    if (!st.ok()) return st;
    for (const auto &m : metas) {
        sql_meta::TableExtendedMeta meta;
        st = sql_meta::decode_table_meta(m.value, meta);
        if (!st.ok()) return st;
        for (auto &key : meta.foreign_keys) {
            references.push_back({m.key.substr(std::string_view("__sys/table_meta/").size()), std::move(key)});
        }
    }

    // One row whose dependent rows are being handled. A list of these instead of
    // recursion lets a cascade go as deep as the data does.
    struct Level {
        framework::TableSchema table;
        bool columnar = false;
        std::string rid;
        std::vector<Value> cells;
        std::size_t reference = 0; // The next one to look at
        bool locked = false;
        std::vector<std::pair<std::string, std::vector<Value>>> children;
        framework::TableSchema child;
        bool child_columnar = false;
    };
    std::set<std::pair<std::uint64_t, std::string>> deleting; // Ends a circle of references
    std::vector<Level> levels(1U);
    TableStorageKind kind = TableStorageKind::Row;
    st = get_table_storage_kind_locked(tx, parent.name, kind);
    if (!st.ok()) return st;
    levels.back().table = parent;
    levels.back().columnar = kind == TableStorageKind::Column;
    levels.back().rid = std::string(parent_rid);
    levels.back().cells = old_row;
    if (!new_row) deleting.emplace(parent.table_id, levels.back().rid);

    const auto ordinals = [](const framework::TableSchema &table, const std::vector<std::string> &names,
                             std::vector<std::size_t> &out) {
        for (const auto &name : names) {
            const auto it = std::find_if(table.columns.begin(), table.columns.end(), [&](const auto &c) { return c.name == name; });
            if (it == table.columns.end()) return false;
            out.push_back(static_cast<std::size_t>(it - table.columns.begin()));
        }
        return true;
    };
    const auto fire = [&](const Level &level, sql::TriggerTiming timing) {
        return fire_triggers_locked(tx, level.table.name, timing, sql::TriggerEvent::Delete, level.table, &level.cells, nullptr,
                                    caller_user, caller_is_admin, depth + 1U);
    };

    while (!levels.empty()) {
        st = statement_limits.check();
        if (!st.ok()) return st;
        auto &level = levels.back();
        if (!level.children.empty()) {
            auto [rid, cells] = std::move(level.children.back());
            level.children.pop_back();
            if (deleting.contains({level.child.table_id, rid})) continue;
            Level next;
            next.table = level.child;
            next.columnar = level.child_columnar;
            next.rid = std::move(rid);
            next.cells = std::move(cells);
            deleting.emplace(next.table.table_id, next.rid);
            st = statement_limits.charge(row_bytes(next.cells) + sizeof(Level));
            if (!st.ok()) return st;
            st = fire(next, sql::TriggerTiming::Before);
            if (!st.ok()) return st;
            levels.push_back(std::move(next));
            continue;
        }
        if (level.reference < references.size()) {
            const auto &[child_name, fk] = references[level.reference++];
            if (fk.ref_table != level.table.name) continue;
            st = catalog_->get_table(tx, child_name, &level.child);
            if (!st.ok()) return st;
            std::vector<std::size_t> parent_columns, child_columns;
            if (!ordinals(level.table, fk.ref_columns, parent_columns)) return error(UGARIT_ERR_CORRUPTION, "Missing parent FK column");
            if (!ordinals(level.child, fk.columns, child_columns)) return error(UGARIT_ERR_CORRUPTION, "Missing child FK column");
            if (new_row && std::all_of(parent_columns.begin(), parent_columns.end(), [&](std::size_t ordinal) {
                    return old_row[ordinal] == (*new_row)[ordinal];
                })) {
                continue;
            }
            std::vector<Value> values;
            for (const auto ordinal : parent_columns) values.push_back(level.cells[ordinal]);
            // NULL refers to nothing, so no child depends on a NULL parent value.
            if (std::any_of(values.begin(), values.end(), [](const auto &value) {
                    return std::holds_alternative<std::monostate>(value);
                })) {
                continue;
            }
            if (level.columnar && !level.locked) { // A row table conflicts on the row key itself.
                st = ColumnStore(*store_, *catalog_).lock_row(tx, level.table, level.rid);
                if (!st.ok()) return st;
                level.locked = true;
            }
            st = get_table_storage_kind_locked(tx, level.child.name, kind);
            if (!st.ok()) return st;
            level.child_columnar = kind == TableStorageKind::Column;
            st = find_rows_locked(tx, level.child, level.child_columnar, child_columns, values, level.children);
            if (!st.ok()) return st;
            std::erase_if(level.children, [&](const auto &row) { return deleting.contains({level.child.table_id, row.first}); });
            std::reverse(level.children.begin(), level.children.end()); // Taken from the end
            if (!level.children.empty() && (new_row || fk.on_delete == sql::OnDeleteAction::Restrict)) {
                return error(UGARIT_ERR_INVALID_ARG, "FOREIGN KEY constraint prevents modification on " + level.table.name);
            }
            continue;
        }
        // Nothing depends on this row any more. The caller deletes the first one.
        if (levels.size() > 1U) {
            governance::RowCount::add(level.table.name, 1U);
            if (level.columnar) {
                std::size_t affected = 0;
                st = ColumnStore(*store_, *catalog_).delete_row_ids(tx, level.table, {level.rid}, affected);
                if (!st.ok()) return st;
            } else {
                std::vector<sql_storage::IndexedColumn> indexes;
                st = sql_storage::load_write_indexes(*store_, tx, level.table, indexes);
                if (!st.ok()) return st;
                const auto key = table_prefix(level.table) + "r/" + level.rid;
                for (const auto &[index, column, physical_name] : indexes) {
                    st = erase_index_entry(*store_, tx, level.table, index, physical_name, level.cells[column], key);
                    if (!st.ok()) return st;
                }
                sql_partitions::Partitioning partitions;
                st = sql_partitions::load(*store_, tx, level.table, partitions);
                if (st.ok() && partitions.keyed()) st = partitions.erase_key(*store_, tx, level.rid);
                if (st.ok()) st = store_->del(tx, key);
                if (!st.ok()) return st;
            }
            st = update_composite_indexes_locked(tx, level.table, level.rid, &level.cells, nullptr);
            streams::Recorder recorder(*store_, tx);
            if (st.ok()) st = recorder.open(level.table.name);
            if (st.ok()) st = recorder.add(level.table, &level.cells, nullptr);
            if (!st.ok()) return st;
            st = fire(level, sql::TriggerTiming::After);
            if (!st.ok()) return st;
        }
        levels.pop_back();
    }
    return Status::Ok();
}

Status Database::replace_row_locked(MvccTransaction &tx, const framework::TableSchema &table, const std::string &rid, const std::vector<Value> *after) {
    const auto key = table_prefix(table) + "r/" + rid;
    bool found = false;
    Bytes data;
    auto status = store_->get(tx, key, &found, &data);
    if (!status.ok()) return status;
    std::vector<Value> before;
    if (found && !decode_row(data, table, before)) return error(UGARIT_ERR_CORRUPTION, "Invalid persisted SQL row in " + table.name);
    if (found ? after != nullptr && before == *after : after == nullptr) return status;
    std::vector<sql_storage::IndexedColumn> indexes;
    status = sql_storage::load_write_indexes(*store_, tx, table, indexes);
    for (const auto &[index, column, physical_name] : indexes) {
        if (status.ok() && found) status = erase_index_entry(*store_, tx, table, index, physical_name, before[column], key);
    }
    if (status.ok()) status = after != nullptr ? store_->put(tx, key, encode_row(*after)) : store_->del(tx, key);
    for (const auto &[index, column, physical_name] : indexes) {
        if (status.ok() && after != nullptr) status = put_index_entry(*store_, tx, table, index, physical_name, (*after)[column], key);
    }
    if (status.ok()) status = update_composite_indexes_locked(tx, table, rid, found ? &before : nullptr, after);
    streams::Recorder recorder(*store_, tx);
    if (status.ok()) status = recorder.open(table.name);
    return status.ok() ? recorder.add(table, found ? &before : nullptr, after) : status;
}

namespace {

// A COPY FROM that runs. The records stay until they are stored, because a statement can be repeated.
struct CopyJob {
    struct Record {
        std::uint64_t line = 0;
        std::vector<csv::Field> fields{};
        std::string text{}; // For REJECT_TABLE
    };
    std::ifstream file{};
    std::unique_ptr<csv::Reader> reader{};
    std::vector<Record> records{};
    bool header_done = false, end = false;
    bool next = true;           // The records are stored, and the next ones are to be read.
    std::uint64_t rejected = 0; // In the batches before
};

// Of the statement with BATCH that this thread runs
thread_local CopyJob *copy_job = nullptr;

constexpr std::array<std::pair<std::string_view, std::string_view>, 5> copy_reject_columns{
    {{"rejected_at", "TIMESTAMP NOT NULL"}, {"file", "TEXT NOT NULL"}, {"line", "BIGINT NOT NULL"}, {"reason", "TEXT NOT NULL"}, {"record", "TEXT NOT NULL"}}};

} // namespace

bool Database::copies_in_parts() { return copy_job != nullptr; }

Status Database::execute_copy_locked(MvccTransaction &tx,
                                     const sql::CopyTable &copy,
                                     sql::QueryResult &out,
                                     std::size_t result_budget,
                                     std::string_view caller_user,
                                     bool caller_is_admin) {
    const std::string special{copy.delimiter, '"', '\r', '\n'};
    const auto null_text = copy.null_text.value_or("");
    auto format_csv_cell = [&](const Value &v, ColumnType type) -> std::string {
        if (std::holds_alternative<std::monostate>(v)) return null_text;
        std::string s;
        if (const auto *sv = std::get_if<std::string>(&v)) s = type == ColumnType::BLOB ? "\\x" + framework::text::to_hex(*sv) : *sv;
        else if (const auto *iv = std::get_if<std::int64_t>(&v)) s = std::to_string(*iv);
        else if (const auto *dv = std::get_if<double>(&v)) { // The shortest text that reads back as the same DOUBLE
            std::array<char, 32> digits{};
            s.assign(digits.data(), std::to_chars(digits.data(), digits.data() + digits.size(), *dv).ptr);
        }
        else if (const auto *bv = std::get_if<bool>(&v)) s = *bv ? "true" : "false";
        const bool need_quote = s.find_first_of(special) != std::string::npos || s.empty() || s == null_text;
        if (!need_quote) return s;
        std::string q = "\"";
        for (char c : s) {
            if (c == '"') q += "\"\"";
            else q.push_back(c);
        }
        q.push_back('"');
        return q;
    };

    if (!copy.from_file) {
        sql::QueryResult data;
        const bool to_client = copy.path.empty();
        auto st = execute_analytics_select_locked(tx, *copy.query, data,
                                                  to_client ? result_budget : std::numeric_limits<std::size_t>::max(),
                                                  caller_user, caller_is_admin);
        if (!st.ok()) return st;
        std::ofstream file;
        sql::QueryResult lines;
        if (to_client) {
            lines.columns.push_back({"copy", ColumnType::TEXT, false, false});
        } else {
            file.open(framework::path_of(copy.path), std::ios::binary | std::ios::trunc);
            if (!file) return error(UGARIT_ERR_IO, "Cannot open COPY TO file: " + copy.path);
        }
        const auto write = [&](std::string line) -> Status {
            if (!to_client) {
                file << line << '\n';
                return Status::Ok();
            }
            const auto bytes = line.size() + 5U;
            if (bytes > result_budget) return error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit");
            result_budget -= bytes;
            lines.rows.push_back({std::move(line)});
            return Status::Ok();
        };
        if (copy.header) {
            std::string line;
            for (std::size_t i = 0; i < data.columns.size(); ++i) {
                if (i > 0) line += copy.delimiter;
                line += format_csv_cell(data.columns[i].name, ColumnType::TEXT);
            }
            st = write(std::move(line));
            if (!st.ok()) return st;
        }
        for (const auto &row : data.rows) {
            std::string line;
            for (std::size_t i = 0; i < row.size(); ++i) {
                if (i > 0) line += copy.delimiter;
                line += format_csv_cell(row[i], data.columns[i].type);
            }
            st = write(std::move(line));
            if (!st.ok()) return st;
        }
        if (!to_client && !file.flush()) return error(UGARIT_ERR_IO, "Failed writing COPY TO file: " + copy.path);
        lines.affected_rows = data.rows.size();
        out = std::move(lines);
        return Status::Ok();
    }

    framework::TableSchema table;
    auto st = catalog_->get_table(tx, copy.table.text, &table);
    if (!st.ok()) return st;

    // COPY FROM. With BATCH the job lives longer than this transaction.
    CopyJob whole;
    CopyJob &job = copy_job != nullptr ? *copy_job : whole;
    if (!job.reader) {
        job.file.open(framework::path_of(copy.path), std::ios::binary);
        if (!job.file) return error(UGARIT_ERR_IO, "Cannot open COPY FROM file: " + copy.path);
        job.reader = std::make_unique<csv::Reader>(job.file, copy.delimiter);
    }
    std::vector<std::size_t> target_ords;
    if (copy.columns.empty()) {
        for (std::size_t i = 0; i < table.columns.size(); ++i) target_ords.push_back(i);
    } else {
        for (const auto &cn : copy.columns) {
            const auto it = std::find_if(table.columns.begin(), table.columns.end(),
                                         [&](const auto &c) { return c.name == cn.text; });
            if (it == table.columns.end()) return error(UGARIT_ERR_NOT_FOUND, "Unknown column " + cn.text);
            target_ords.push_back(static_cast<std::size_t>(it - table.columns.begin()));
        }
    }

    // The file is read and stored part by part.
    constexpr std::size_t part = 10'000U;
    constexpr std::size_t part_bytes = 16U * 1024U * 1024U;
    const std::size_t most = copy.batch != 0U ? static_cast<std::size_t>(copy.batch) : part;

    const auto read = [&]() -> Status {
        job.records.clear();
        std::size_t bytes = 0;
        while (!job.end && job.records.size() < most && (copy.batch != 0U || bytes < part_bytes)) {
            CopyJob::Record record;
            const auto result = job.reader->next(record.fields, copy.reject_table ? &record.text : nullptr);
            record.line = job.reader->line_number();
            const auto at = [&] { return " in line " + std::to_string(record.line) + " of COPY FROM"; };
            if (result == csv::Reader::Result::End) {
                job.end = true;
                break;
            }
            if (result == csv::Reader::Result::OpenQuote) return error(UGARIT_ERR_INVALID_ARG, "Unterminated CSV quote" + at());
            if (result == csv::Reader::Result::TooLong) return error(UGARIT_ERR_LIMIT_EXCEEDED, "A record is larger than 64 MiB" + at());
            if (result == csv::Reader::Result::Failed) return error(UGARIT_ERR_IO, "Cannot read COPY FROM file: " + copy.path);
            if (copy.header && !std::exchange(job.header_done, true)) continue;
            for (const auto &field : record.fields) bytes += sizeof(field) + field.text.size();
            bytes += record.text.size();
            job.records.push_back(std::move(record));
            const auto stop = statement_limits.check();
            if (!stop.ok()) return stop;
        }
        return Status::Ok();
    };
    const auto literals_of = [&](const CopyJob::Record &record, std::vector<sql::Literal> &row) -> Status {
        const auto &rec = record.fields;
        const auto at = [&](std::size_t place) { return " in line " + std::to_string(record.line) + (place < target_ords.size() ? ", column " + table.columns[target_ords[place]].name : std::string{}); };
        if (rec.size() != target_ords.size()) {
            return error(UGARIT_ERR_INVALID_ARG, "CSV column count mismatch in COPY FROM: " + std::to_string(rec.size()) + " fields for " + std::to_string(target_ords.size()) + " columns" + at(target_ords.size()));
        }
        row.reserve(rec.size());
        for (std::size_t ci = 0; ci < rec.size(); ++ci) {
            const auto &col = table.columns[target_ords[ci]];
            const auto &[quoted, field] = rec[ci];
            if (!quoted && field == copy.null_text.value_or("")) {
                row.push_back({std::monostate{}, 0U});
                continue;
            }
            const auto *end = field.data() + field.size();
            if (col.type == ColumnType::INT64) {
                std::int64_t iv = 0;
                auto [ptr, ec] = std::from_chars(field.data(), end, iv);
                if (ec != std::errc{} || ptr != end) return error(UGARIT_ERR_INVALID_ARG, "Invalid BIGINT in CSV" + at(ci));
                row.push_back({iv, 0U});
            } else if (col.type == ColumnType::DOUBLE) {
                double dv = 0.0;
                auto [ptr, ec] = std::from_chars(field.data(), end, dv);
                if (ec != std::errc{} || ptr != end) return error(UGARIT_ERR_INVALID_ARG, "Invalid DOUBLE in CSV" + at(ci));
                row.push_back({dv, 0U});
            } else if (col.type == ColumnType::BOOL) {
                if (field == "true" || field == "1" || field == "t") row.push_back({true, 0U});
                else if (field == "false" || field == "0" || field == "f") row.push_back({false, 0U});
                else return error(UGARIT_ERR_INVALID_ARG, "Invalid BOOLEAN in CSV" + at(ci));
            } else if (col.type == ColumnType::BLOB && field.starts_with("\\x")) {
                std::string bytes;
                if (!framework::text::from_hex(std::string_view(field).substr(2U), bytes)) return error(UGARIT_ERR_INVALID_ARG, "Invalid BLOB in CSV" + at(ci));
                row.push_back({std::move(bytes), 0U, true});
            } else {
                row.push_back({field, 0U});
            }
        }
        return Status::Ok();
    };

    struct Rejected {
        const CopyJob::Record *record;
        std::string reason;
    };
    std::vector<Rejected> rejected;
    std::uint64_t stored = 0, left_out = 0;
    const auto reject = [&](const CopyJob::Record &record, std::string reason) -> Status {
        ++left_out;
        if (copy.reject_limit && job.rejected + left_out > *copy.reject_limit) {
            return error(UGARIT_ERR_LIMIT_EXCEEDED, "COPY FROM leaves out more than " + std::to_string(*copy.reject_limit) + " lines. The last one: " + reason);
        }
        if (copy.reject_table) rejected.push_back({&record, std::move(reason)});
        return Status::Ok();
    };
    // Errors that come from the row, and not from the server or another session
    const auto of_row = [](const Status &status) { return status.code == UGARIT_ERR_INVALID_ARG || status.code == UGARIT_ERR_ALREADY_EXISTS; };
    // A failed statement would end the transaction. Here only its own changes are undone.
    struct Keep {
        bool before = std::exchange(statement_context.keep_transaction, true);
        ~Keep() { statement_context.keep_transaction = before; }
    };
    using Line = std::pair<const CopyJob::Record *, std::vector<sql::Literal>>;
    std::vector<Line> lines;
    const std::function<Status(std::size_t, std::size_t)> store = [&](std::size_t from, std::size_t to) -> Status {
        if (from == to) return Status::Ok();
        const MemoryScope memory;
        sql::Insert insert;
        insert.table = copy.table;
        insert.columns = copy.columns;
        insert.rows.reserve(to - from);
        for (auto i = from; i < to; ++i) insert.rows.push_back(std::move(lines[i].second));
        sql::Statement statement{std::move(insert)};
        if (!copy.skip_errors) {
            statement_context.row = 0;
            sql::QueryResult done;
            auto status = execute_dml_locked(tx, statement, done, std::numeric_limits<std::size_t>::max(), caller_user, caller_is_admin);
            if (status.ok()) stored += to - from;
            else if (of_row(status)) status.message += " in line " + std::to_string(lines[std::min(from + statement_context.row, to - 1U)].first->line);
            return status;
        }
        const auto appended = statement_context.appended != nullptr ? statement_context.appended->size() : 0U;
        std::size_t savepoint = 0;
        auto status = store_->set_savepoint(tx, &savepoint);
        if (!status.ok()) return status;
        sql::QueryResult done;
        {
            const Keep keep;
            status = execute_dml_locked(tx, statement, done, std::numeric_limits<std::size_t>::max(), caller_user, caller_is_admin);
        }
        if (!tx.is_active()) return status;
        if (status.ok()) {
            stored += to - from;
            return store_->release_savepoint(tx, savepoint);
        }
        if (!of_row(status)) return status;
        auto undone = store_->rollback_to_savepoint(tx, savepoint);
        if (statement_context.appended != nullptr) statement_context.appended->resize(appended);
        if (undone.ok()) undone = store_->release_savepoint(tx, savepoint);
        if (!undone.ok()) return undone;
        if (to - from == 1U) {
            status.message += " in line " + std::to_string(lines[from].first->line);
            return reject(*lines[from].first, std::move(status.message));
        }
        // The halves show which row it is.
        for (auto i = from; i < to; ++i) lines[i].second = std::move(std::get<sql::Insert>(statement).rows[i - from]);
        const auto middle = from + (to - from) / 2U;
        undone = store(from, middle);
        return undone.ok() ? store(middle, to) : undone;
    };

    do {
        if (std::exchange(job.next, copy.batch == 0U)) {
            st = read();
            if (!st.ok()) return st;
        }
        lines.clear();
        for (const auto &record : job.records) {
            std::vector<sql::Literal> row;
            st = literals_of(record, row);
            if (st.ok()) lines.emplace_back(&record, std::move(row));
            else if (copy.skip_errors) st = reject(record, std::move(st.message));
            if (!st.ok()) return st;
        }
        for (std::size_t from = 0; from < lines.size(); from += part) {
            st = store(from, std::min(from + part, lines.size()));
            if (!st.ok()) return st;
        }
        if (!rejected.empty()) {
            const MemoryScope memory;
            const auto now = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
            const auto day = std::chrono::floor<std::chrono::days>(now);
            const std::chrono::year_month_day date(day);
            const std::chrono::hh_mm_ss time(now - day);
            std::array<char, 40> when{};
            (void)std::snprintf(when.data(), when.size(), "%04d-%02u-%02u %02d:%02d:%02d", static_cast<int>(date.year()), static_cast<unsigned>(date.month()), static_cast<unsigned>(date.day()),
                                static_cast<int>(time.hours().count()), static_cast<int>(time.minutes().count()), static_cast<int>(time.seconds().count()));
            sql::Insert insert;
            insert.table = *copy.reject_table;
            for (const auto &column : copy_reject_columns) insert.columns.push_back({std::string(column.first)});
            // The lines in their order
            std::stable_sort(rejected.begin(), rejected.end(), [](const auto &a, const auto &b) { return a.record->line < b.record->line; });
            for (auto &[record, reason] : rejected) {
                auto text = record->text;
                while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();
                insert.rows.push_back({{std::string(when.data()), 0U}, {copy.path, 0U}, {static_cast<std::int64_t>(record->line), 0U}, {std::move(reason), 0U}, {std::move(text), 0U}});
            }
            rejected.clear();
            sql::QueryResult done;
            st = execute_dml_locked(tx, sql::Statement{std::move(insert)}, done, std::numeric_limits<std::size_t>::max(), caller_user, caller_is_admin);
            if (!st.ok()) {
                st.message = "REJECT_TABLE " + copy.reject_table->text + ": " + st.message;
                return st;
            }
        }
    } while (copy.batch == 0U && !job.end);

    out = {};
    out.affected_rows = static_cast<std::size_t>(stored);
    if (copy.skip_errors) {
        out.columns.push_back({"stored_rows", ColumnType::INT64, false, false});
        out.columns.push_back({"rejected_lines", ColumnType::INT64, false, false});
        out.rows.push_back({static_cast<std::int64_t>(stored), static_cast<std::int64_t>(left_out)});
    }
    return Status::Ok();
}

// COPY FROM with BATCH or with a REJECT_TABLE is several statements: one that makes the table, and one for each
// batch, which has its own transaction and time limit.
Status Database::copy_statement(const SqlSession &session, std::string_view input, const sql::CopyTable &copy, const std::vector<std::string> &search_path, bool in_block,
                                MvccTransaction *block, sql::QueryResult &out, std::size_t result_budget) {
    if (copy.batch != 0U && in_block) return error(UGARIT_ERR_INVALID_ARG, "COPY FROM with BATCH commits each batch, so it cannot run inside a transaction");
    if (copy.reject_table) {
        const auto &name = copy.reject_table->text;
        bool there = false;
        {
            { const std::lock_guard gate(gate_); }
            const std::shared_lock lock(lifecycle_mu_);
            if (!open_ || session.database_scope_.lock() != session_scope_) return error(UGARIT_ERR_PERMISSION_DENIED, "Database session required");
            MvccTransaction now;
            auto status = block != nullptr ? Status::Ok() : store_->begin(&now);
            std::vector<std::string> names{name};
            if (name.find('.') == std::string::npos && !search_path.empty()) {
                names.clear();
                for (const auto &schema : search_path) names.push_back(schema == "public" ? name : schema + "." + name);
            }
            for (const auto &one : names) {
                framework::TableSchema table;
                if (!status.ok() || there) break;
                status = catalog_->get_table(block != nullptr ? *block : now, one, &table);
                there = status.ok();
                if (status.code == UGARIT_ERR_NOT_FOUND) status = Status::Ok();
            }
            if (now.is_active()) store_->abort(now);
            if (!status.ok()) return status;
        }
        if (!there) {
            std::string create = "CREATE ROW TABLE \"";
            for (const char c : name) create += c == '.' ? std::string("\".\"") : std::string(c == '"' ? 2U : 1U, c);
            create += "\" (";
            for (const auto &[column, type] : copy_reject_columns) create += (column == copy_reject_columns[0].first ? "" : ", ") + std::string(column) + " " + std::string(type);
            sql::QueryResult ignored;
            const auto status = execute_sql_bounded(session, create + ")", ignored, {}, result_budget);
            // Another session can be faster.
            if (!status.ok() && status.code != UGARIT_ERR_ALREADY_EXISTS) return status;
        }
    }
    CopyJob job;
    const struct Current {
        CopyJob *before;
        ~Current() { copy_job = before; }
    } current{std::exchange(copy_job, &job)};
    std::int64_t stored = 0;
    std::uint64_t last = 0;
    do {
        sql::QueryResult done;
        auto status = execute_sql_bounded(session, input, done, {}, result_budget);
        if (!status.ok()) {
            if (copy.batch != 0U) status.message += stored + static_cast<std::int64_t>(job.rejected) == 0 ? ". No line is stored" : ". The lines up to " + std::to_string(last) + " are done, with " + std::to_string(stored) + " stored rows";
            return status;
        }
        stored += static_cast<std::int64_t>(done.affected_rows);
        if (!done.rows.empty()) job.rejected += static_cast<std::uint64_t>(std::get<std::int64_t>(done.rows[0][1]));
        if (!job.records.empty()) last = job.records.back().line;
        job.next = true;
        out = std::move(done);
    } while (!job.end);
    out.affected_rows = static_cast<std::size_t>(stored);
    if (!out.rows.empty()) out.rows[0] = {stored, static_cast<std::int64_t>(job.rejected)};
    return Status::Ok();
}

Status Database::execute_dml(MvccTransaction &tx, std::string_view input, sql::QueryResult &out) {
    sql::Statement statement;
    auto status = sql::parse(input, statement);
    if (!status.ok()) return status;
    std::shared_lock lock(lifecycle_mu_);
    if (!open_) return error(UGARIT_ERR_INVALID_ARG, "Database is not open");
    status = execute_dml_locked(tx, statement, out);
    return status.ok() ? flush_sequences_locked() : status;
}

Status Database::execute_dml_locked(MvccTransaction &tx, const sql::Statement &statement, sql::QueryResult &out,
                                    std::size_t result_budget,
                                    std::string_view caller_user,
                                    bool caller_is_admin,
                                    std::string_view raw_sql) {
    // Guardrails count for everyone who changes or deletes rows of a table.
    const auto *update = std::get_if<sql::Update>(&statement);
    const auto *remove = std::get_if<sql::Delete>(&statement);
    const auto *insert = std::get_if<sql::Insert>(&statement);
    if (!update && !remove && !std::holds_alternative<sql::Merge>(statement) && !(insert && insert->on_conflict)) {
        return execute_unguarded_dml_locked(tx, statement, out, result_budget, caller_user, caller_is_admin, raw_sql);
    }
    auto status = Status::Ok();
    if (update && !update->where && !update->where_expr) status = governance::guard_where(*store_, tx, update->table.text, "UPDATE");
    if (remove && !remove->where && !remove->where_expr) status = governance::guard_where(*store_, tx, remove->table.text, "DELETE");
    if (!status.ok()) {
        discard_locked(tx);
        return status;
    }
    governance::RowCount count;
    status = execute_unguarded_dml_locked(tx, statement, out, result_budget, caller_user, caller_is_admin, raw_sql);
    if (!status.ok()) return status;
    if (update || remove) governance::RowCount::add(update ? update->table.text : remove->table.text, out.affected_rows);
    status = count.check(*store_, tx);
    if (!status.ok()) discard_locked(tx);
    return status;
}

Status Database::execute_unguarded_dml_locked(MvccTransaction &tx, const sql::Statement &statement, sql::QueryResult &out,
                                    std::size_t result_budget,
                                    std::string_view caller_user,
                                    bool caller_is_admin,
                                    std::string_view raw_sql) {
    Status status;
    if (std::holds_alternative<sql::ShowHealth>(statement)) {
        out = health_locked();
        return Status::Ok();
    }
    const auto *into = std::get_if<sql::Insert>(&statement);
    const auto *merged = std::get_if<sql::Merge>(&statement);
    const auto *updated = std::get_if<sql::Update>(&statement);
    const auto *deleted = std::get_if<sql::Delete>(&statement);
    if (const auto *target = into ? &into->table : merged ? &merged->table : updated ? &updated->table : deleted ? &deleted->table : nullptr) {
        std::string server;
        status = foreign::server_of(*store_, tx, target->text, server);
        if (!status.ok()) return status;
        if (!server.empty()) return error(UGARIT_ERR_INVALID_ARG, target->text + " is a foreign table, which can only be read");
        std::optional<streams::ContinuousView> view;
        status = streams::find_view(*store_, tx, target->text, view);
        if (!status.ok()) return status;
        if (view) return error(UGARIT_ERR_INVALID_ARG, target->text + " is a continuous materialized view, which only follows the table " + view->table);
    }
    if (std::holds_alternative<sql::ShowTables>(statement)) {
        std::vector<framework::TableSchema> tables;
        status = catalog_->list_tables(tx, &tables);
        if (!status.ok()) return status;
        std::sort(tables.begin(), tables.end(), [](const auto &a, const auto &b) { return a.name < b.name; });
        sql::QueryResult res;
        res.columns = {
            {"table_name", ColumnType::TEXT, false, false},
            {"table_type", ColumnType::TEXT, false, false},
            {"storage_kind", ColumnType::TEXT, false, false},
        };
        SqlAccess::Visible visible;
        if (!caller_is_admin) {
            status = SqlAccess::visible_objects(*this, tx, caller_user, visible);
            if (!status.ok()) return status;
        }
        for (const auto &t : tables) {
            if (!caller_is_admin && !visible.tables.contains(t.name)) continue;
            TableStorageKind k = TableStorageKind::Row;
            status = get_table_storage_kind_locked(tx, t.name, k);
            if (!status.ok()) return status;
            const bool elsewhere = k == TableStorageKind::Foreign;
            res.rows.push_back({t.name, std::string(elsewhere ? "FOREIGN TABLE" : "BASE TABLE"),
                                std::string(elsewhere ? "FOREIGN" : k == TableStorageKind::Column ? "COLUMN" : "ROW")});
        }
        std::vector<framework::MvccRow> views;
        status = store_->scan_prefix(tx, "__sys/views/", &views);
        if (!status.ok()) return status;
        for (const auto &v : views) {
            const auto view = v.key.substr(std::string_view("__sys/views/").size());
            if (!caller_is_admin && !visible.tables.contains(view)) continue;
            res.rows.push_back({view,
                                std::string("VIEW"), std::string("VIRTUAL")});
        }
        out = std::move(res);
        return Status::Ok();
    }
    if (const auto *lock = std::get_if<sql::LockTable>(&statement)) {
        out = {};
        for (const auto &name : lock->tables) {
            framework::TableSchema table;
            status = catalog_->get_table(tx, name.text, &table);
            if (status.ok()) {
                status = store_->lock_key(tx, "__sys/tables/" + table.name, lock->exclusive ? framework::LockMode::EXCLUSIVE : framework::LockMode::SHARE);
            }
            if (!status.ok()) return status;
        }
        return Status::Ok();
    }
    if (const auto *copy = std::get_if<sql::CopyTable>(&statement)) {
        status = execute_copy_locked(tx, *copy, out, result_budget, caller_user, caller_is_admin);
        if (!status.ok()) discard_locked(tx);
        return status;
    }
    if (const auto *explain = std::get_if<sql::Explain>(&statement)) {
        return sql::SqlExecutor::execute_explain(*this, tx, *explain, out, result_budget, caller_user, caller_is_admin);
    }
    if (const auto *select = std::get_if<sql::Select>(&statement)) {
        return sql::SqlExecutor::execute_select(*this, tx, *select, out, result_budget, caller_user, caller_is_admin, raw_sql);
    }
    if (merged || (into && into->on_conflict)) {
        status = execute_merge_locked(tx, statement, out, caller_user, caller_is_admin);
        if (!status.ok()) discard_locked(tx);
        return status;
    }
    if (const auto *insert = std::get_if<sql::Insert>(&statement)) {
        sql::Insert materialized;
        const sql::Insert *ins_ptr = insert;
        if (insert->select_source) {
            sql::QueryResult sel_res;
            status = execute_analytics_select_locked(tx, *insert->select_source, sel_res,
                                                     result_budget, caller_user, caller_is_admin);
            if (!status.ok()) { discard_locked(tx); return status; }
            materialized.table = insert->table;
            materialized.columns = insert->columns;
            materialized.rows.reserve(sel_res.rows.size());
            for (const auto &r : sel_res.rows) {
                std::vector<sql::Literal> lrow;
                lrow.reserve(r.size());
                for (std::size_t i = 0; i < r.size(); ++i) {
                    lrow.push_back(sql::Literal{r[i], insert->table.offset, sel_res.columns[i].type == ColumnType::BLOB});
                }
                materialized.rows.push_back(std::move(lrow));
            }
            ins_ptr = &materialized;
        }

        framework::TableSchema tbl_schema;
        status = catalog_->get_table(tx, ins_ptr->table.text, &tbl_schema);
        if (!status.ok()) return status;
        sql_meta::TableExtendedMeta meta;
        bool meta_found = false;
        status = sql_meta::load_table_meta(*store_, tx, tbl_schema.name, meta, &meta_found);
        if (!status.ok()) return status;
        std::vector<framework::MvccRow> trig_probe;
        status = store_->scan_prefix_page(tx, sql_meta::trigger_prefix(tbl_schema.name), {}, 1U, &trig_probe);
        if (!status.ok()) return status;
        const bool has_triggers = !trig_probe.empty();
        streams::Recorder recorder(*store_, tx);
        status = recorder.open(tbl_schema.name);
        if (!status.ok()) return status;

        // Apply DEFAULT values for omitted columns when meta_found
        if (meta_found && !ins_ptr->columns.empty() && meta.columns.size() == tbl_schema.columns.size()) {
            if (ins_ptr != &materialized) {
                materialized = *ins_ptr;
                ins_ptr = &materialized;
            }
            std::unordered_set<std::string> provided;
            for (const auto &cn : materialized.columns) provided.insert(cn.text);
            std::vector<sql::Literal> extra_defs;
            for (std::size_t ci = 0; ci < tbl_schema.columns.size(); ++ci) {
                if (!provided.contains(tbl_schema.columns[ci].name) && meta.columns[ci].default_value) {
                    materialized.columns.push_back({tbl_schema.columns[ci].name, materialized.table.offset});
                    extra_defs.push_back(*meta.columns[ci].default_value);
                }
            }
            for (auto &r : materialized.rows) {
                for (const auto &dv : extra_defs) r.push_back(dv);
            }
        }

        sql::BoundInsert bound;
        status = sql::bind_insert(*ins_ptr, *catalog_, tx, bound, meta.columns);
        if (!status.ok()) return status;
        TableStorageKind kind;
        status = get_table_storage_kind_locked(tx, bound.table.name, kind);
        if (!status.ok()) return status;

        const auto full = [&](const std::vector<sql::Literal> &values) {
            std::vector<Value> row(bound.table.columns.size());
            for (std::size_t i = 0; i < bound.columns.size(); ++i) row[bound.columns[i]] = values[i].value;
            return row;
        };
        if (!meta_found && !has_triggers) {
            if (kind == TableStorageKind::Column) {
                ColumnStore col_store(*store_, *catalog_);
                status = col_store.insert(tx, bound.table, bound, out);
            } else {
                status = insert_rows(*store_, tx, bound, out);
            }
            for (std::size_t r = 0; r < bound.rows.size() && recorder.used() && status.ok(); ++r) {
                const auto row = full(bound.rows[r]);
                status = recorder.add(bound.table, nullptr, &row);
            }
            if (!status.ok()) discard_locked(tx);
            return status;
        }

        std::size_t total_inserted = 0;
        for (const auto &lit_row : bound.rows) {
            statement_context.at_row(static_cast<std::size_t>(&lit_row - bound.rows.data()), bound.rows.size());
            auto full_row = full(lit_row);
            status = check_write_constraints_locked(tx, bound.table, full_row);
            if (!status.ok()) { discard_locked(tx); return status; }

            status = fire_triggers_locked(tx, bound.table.name, sql::TriggerTiming::Before, sql::TriggerEvent::Insert,
                                          bound.table, nullptr, &full_row, caller_user, caller_is_admin, 0U);
            if (!status.ok()) { discard_locked(tx); return status; }
            status = check_foreign_keys_locked(tx, bound.table, full_row);
            if (!status.ok()) { discard_locked(tx); return status; }

            sql::BoundInsert one;
            one.table = bound.table;
            for (std::size_t ci = 0; ci < bound.table.columns.size(); ++ci) one.columns.push_back(ci);
            auto &one_row = one.rows.emplace_back();
            for (const auto &v : full_row) one_row.push_back({v, 0U});

            sql::QueryResult one_out;
            std::vector<std::string> row_ids;
            if (kind == TableStorageKind::Column) {
                ColumnStore col_store(*store_, *catalog_);
                status = col_store.insert(tx, bound.table, one, one_out, &row_ids);
            } else {
                status = insert_rows(*store_, tx, one, one_out, &row_ids);
            }
            if (!status.ok()) { discard_locked(tx); return status; }

            status = update_composite_indexes_locked(tx, bound.table, row_ids.front(), nullptr, &full_row);
            if (status.ok()) status = recorder.add(bound.table, nullptr, &full_row);
            if (!status.ok()) { discard_locked(tx); return status; }

            status = fire_triggers_locked(tx, bound.table.name, sql::TriggerTiming::After, sql::TriggerEvent::Insert,
                                          bound.table, nullptr, &full_row, caller_user, caller_is_admin, 0U);
            if (!status.ok()) { discard_locked(tx); return status; }
            ++total_inserted;
        }
        out = sql::QueryResult{{}, {}, total_inserted};
        return Status::Ok();
    }
    if (const auto *call = std::get_if<sql::CallRoutine>(&statement)) {
        std::vector<Value> arg_vals;
        arg_vals.reserve(call->args.size());
        for (const auto &lit : call->args) arg_vals.push_back(lit.value);
        status = call_routine_as(tx, sql::RoutineKind::Procedure, call->routine.text,
                                 arg_vals, {}, true, 0U, out, result_budget);
        if (!status.ok()) discard_locked(tx);
        return status;
    }
    if (!caller_is_admin) {
        const auto *changed = std::get_if<sql::Update>(&statement);
        const auto *removed = std::get_if<sql::Delete>(&statement);
        if (changed || removed) {
            bool secured = false;
            status = sql_meta::has_row_security(*store_, tx, changed ? changed->table.text : removed->table.text, secured);
            if (!status.ok()) return status;
            if (secured) {
                return execute_expr_mutation_locked(tx, statement, out, result_budget, caller_user, caller_is_admin);
            }
        }
    }
    if (const auto *update = std::get_if<sql::Update>(&statement)) {
        const bool expr_where = update->where_expr && !update->where;
        const bool expr_assign = std::any_of(update->assignments.begin(), update->assignments.end(),
            [](const sql::Assignment &a) { return a.expr && a.expr->kind != sql::Expr::Kind::Literal; });
        sql_meta::TableExtendedMeta meta;
        bool meta_found = false;
        (void)sql_meta::load_table_meta(*store_, tx, update->table.text, meta, &meta_found);
        std::vector<framework::MvccRow> trig_probe;
        (void)store_->scan_prefix_page(tx, sql_meta::trigger_prefix(update->table.text), {}, 1U, &trig_probe);
        const auto assigns = [&](const std::string &column) {
            return std::any_of(update->assignments.begin(), update->assignments.end(),
                               [&](const sql::Assignment &a) { return a.column.text == column; });
        };
        framework::TableSchema schema;
        status = catalog_->get_table(tx, update->table.text, &schema);
        if (!status.ok()) return status;
        sql_partitions::Partitioning partitions;
        status = sql_partitions::load(*store_, tx, schema, partitions);
        if (!status.ok()) return status;
        const bool partitioned = partitions.meta && (assigns(partitions.meta->column) ||
                                                     (partitions.keyed() && assigns(schema.columns[*partitions.primary].name)));
        std::unordered_set<std::string> referenced;
        status = fk_referenced_columns_locked(tx, update->table.text, referenced);
        streams::Recorder recorder(*store_, tx);
        if (status.ok()) status = recorder.open(schema.name);
        if (!status.ok()) return status;
        if (recorder.used() || expr_where || expr_assign || meta_found || !trig_probe.empty() || partitioned ||
            std::any_of(referenced.begin(), referenced.end(), assigns)) {
            return execute_expr_mutation_locked(tx, statement, out, result_budget, caller_user, caller_is_admin);
        }
    } else if (const auto *remove = std::get_if<sql::Delete>(&statement)) {
        sql_meta::TableExtendedMeta meta;
        bool meta_found = false;
        (void)sql_meta::load_table_meta(*store_, tx, remove->table.text, meta, &meta_found);
        std::vector<framework::MvccRow> trig_probe;
        (void)store_->scan_prefix_page(tx, sql_meta::trigger_prefix(remove->table.text), {}, 1U, &trig_probe);
        std::unordered_set<std::string> referenced;
        status = fk_referenced_columns_locked(tx, remove->table.text, referenced);
        streams::Recorder recorder(*store_, tx);
        if (status.ok()) status = recorder.open(remove->table.text);
        if (!status.ok()) return status;
        if (recorder.used() || (remove->where_expr && !remove->where) || meta_found || !trig_probe.empty() || !referenced.empty()) {
            return execute_expr_mutation_locked(tx, statement, out, result_budget, caller_user, caller_is_admin);
        }
    }
    sql::BoundMutation bound;
    if (const auto *update = std::get_if<sql::Update>(&statement)) {
        status = sql::bind_update(*update, *catalog_, tx, bound);
    } else if (const auto *remove = std::get_if<sql::Delete>(&statement)) {
        status = sql::bind_delete(*remove, *catalog_, tx, bound);
    } else {
        return error(UGARIT_ERR_INVALID_ARG, "Expected SELECT, INSERT, UPDATE, DELETE, or MERGE");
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
    if (!status.ok()) discard_locked(tx);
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
    sql_meta::TableExtendedMeta extended;
    status = sql_meta::load_table_meta(*store_, tx, table.name, extended);
    if (status.ok()) status = sql_meta::ready_for_new_index(extended, table.name);
    if (!status.ok()) return status;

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

    sql_partitions::Partitioning partitions;
    status = sql_partitions::load(*store_, tx, table, partitions);
    if (!status.ok()) return status;
    if (partitions.keyed()) { // They come back with the rows.
        bool done = false;
        status = sql_storage::visit_prefix(*store_, tx, sql_partitions::keys_root(table.table_id), done,
                                           [&](framework::MvccRow &&entry, bool &) { return store_->del(tx, entry.key); });
        if (!status.ok()) return status;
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
            const std::string rid = pk_col && !partitions.split() ? sql_storage::key_suffix(cells[*pk_col]) : entry.key.substr(row_prefix.size());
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
        const std::string row_key = row_prefix + (pk_col && !partitions.split() ? sql_storage::key_suffix(cells[*pk_col]) : rid);
        if (partitions.keyed()) status = partitions.add_key(*store_, tx, rid);
        if (status.ok()) status = put_new_row(*store_, tx, table, row_key, cells);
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
