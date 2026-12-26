#include "ugarit/dbms/column_store.hpp"
#include "statement_context.hpp"
#include "ugarit/framework/cpu_features.h"
#include "ugarit/framework/crypto_openssl.h"
#include "sql_storage_helpers.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <limits>
#include <map>
#include <utility>

namespace ugarit::dbms {

namespace {

using framework::ColumnType;
using framework::IndexDef;
using framework::MvccRow;
using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;
using sql::Value;
using sql_storage::IndexedColumn;
using sql_storage::load_write_indexes;
using sql_storage::read_index_storage;
using sql_storage::guard_table;
using sql_storage::matches;
using sql_storage::visit_candidates;
using sql_storage::key_suffix;
using Bytes = std::vector<std::uint8_t>;

constexpr std::array<std::uint8_t, 4> col_format{'U', 'G', 'C', 1};
constexpr std::array<std::uint8_t, 4> col_magic{'U', 'G', 'C', 'D'};
constexpr std::uint8_t col_version = 1;
constexpr std::array<std::uint8_t, 4> segment_magic{'U', 'G', 'C', 'M'};
constexpr std::array<std::uint8_t, 4> delta_magic{'U', 'G', 'D', 'R'};
constexpr std::array<std::uint8_t, 4> tombstone_magic{'U', 'G', 'D', 'T'};

void append_u64(Bytes &bytes, std::uint64_t value);
bool read_u64(const Bytes &bytes, std::size_t &pos, std::uint64_t &value);

std::string delta_prefix(std::uint64_t id) { return "__coldelta/" + std::to_string(id) + "/"; }
std::string segment_root(std::uint64_t id) { return "__colmain/" + std::to_string(id) + "/"; }
std::string generation_key(std::uint64_t id) { return "__colmeta/" + std::to_string(id) + "/active"; }

std::uint64_t checksum(const Bytes &bytes, std::size_t size) {
    std::uint64_t hash = 1469598103934665603ULL;
    for (std::size_t i = 0; i < size; ++i) { hash ^= bytes[i]; hash *= 1099511628211ULL; }
    return hash;
}

void append_bytes(Bytes &to, const Bytes &from) {
    append_u64(to, from.size());
    to.insert(to.end(), from.begin(), from.end());
}

bool take_bytes(const Bytes &from, std::size_t &pos, Bytes &to) {
    std::uint64_t size = 0;
    if (!read_u64(from, pos, size) || size > from.size() - pos) return false;
    to.assign(from.begin() + static_cast<std::ptrdiff_t>(pos),
              from.begin() + static_cast<std::ptrdiff_t>(pos + size));
    pos += static_cast<std::size_t>(size);
    return true;
}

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

} // namespace

std::string ColumnStore::col_main_prefix(std::uint64_t table_id, std::size_t col_idx) {
    return "__col/" + std::to_string(table_id) + "/" + std::to_string(col_idx) + "/";
}

std::string ColumnStore::col_delta_prefix(std::uint64_t table_id, std::size_t col_idx) {
    return "__coldelta/" + std::to_string(table_id) + "/" + std::to_string(col_idx) + "/";
}

std::string ColumnStore::col_exist_prefix(std::uint64_t table_id) {
    return "__colexist/" + std::to_string(table_id) + "/";
}

std::string ColumnStore::col_pk_prefix(std::uint64_t table_id) {
    return "__colpk/" + std::to_string(table_id) + "/";
}

std::string ColumnStore::col_idx_prefix(std::uint64_t table_id, std::string_view index_name) {
    return "__colidx/" + std::to_string(table_id) + "/" + std::string(index_name) + "/";
}

std::string ColumnStore::encode_row_id(const sql::Value &value) {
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

std::string ColumnStore::encode_row_id_random() {
    std::array<std::uint8_t, 16> id{};
    if (ugarit_crypto_random_bytes(id.data(), id.size()) != UGARIT_OK) {
        const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        for (size_t i = 0; i < 16; ++i) {
            id[i] = static_cast<std::uint8_t>((now >> (i * 8)) & 0xFF);
        }
    }
    return std::string(reinterpret_cast<char *>(id.data()), 16);
}

std::string ColumnStore::pk_value_to_row_id(const sql::Value &pk_value) {
    return encode_row_id(pk_value);
}

std::vector<std::uint8_t> ColumnStore::encode_value(const sql::Value &value,
                                                     const framework::ColumnDef &) {
    Bytes bytes(col_format.begin(), col_format.end());
    const bool present = !std::holds_alternative<std::monostate>(value);
    bytes.push_back(present ? 1 : 0);
    if (!present) return bytes;

    if (const auto *boolean = std::get_if<bool>(&value)) {
        bytes.push_back(*boolean ? 1 : 0);
    } else if (const auto *integer = std::get_if<std::int64_t>(&value)) {
        append_u64(bytes, std::bit_cast<std::uint64_t>(*integer));
    } else if (const auto *number = std::get_if<double>(&value)) {
        append_u64(bytes, std::bit_cast<std::uint64_t>(*number));
    } else if (const auto *str = std::get_if<std::string>(&value)) {
        append_u64(bytes, str->size());
        bytes.insert(bytes.end(), str->begin(), str->end());
    }
    return bytes;
}

bool ColumnStore::decode_value(const std::vector<std::uint8_t> &bytes,
                                std::size_t &pos,
                                const framework::ColumnDef &col,
                                sql::Value &out) {
    if (pos >= bytes.size()) return false;
    if (bytes.size() < col_format.size() + 1 ||
        !std::equal(col_format.begin(), col_format.end(), bytes.begin())) {
        return false;
    }
    pos = col_format.size();
    const auto present = bytes[pos++];
    if (present == 0) {
        out = std::monostate{};
        return col.nullable && !col.primary_key;
    }
    if (present != 1) return false;

    std::uint64_t raw = 0;
    switch (col.type) {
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

template <typename Visitor>
Status ColumnStore::scan_column(const framework::MvccTransaction &tx,
                                std::uint64_t table_id,
                                std::size_t col_idx,
                                std::string_view start_after,
                                bool &done,
                                Visitor visit) const {
    constexpr std::size_t page_size = 64;
    std::string after(start_after);
    std::vector<MvccRow> page;
    const std::string prefix = col_main_prefix(table_id, col_idx);

    while (!done) {
        auto status = store_.scan_prefix_page(tx, prefix, after, page_size, &page);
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

Status ColumnStore::read_column_value(const framework::MvccTransaction &tx,
                                      std::uint64_t table_id,
                                      std::size_t col_idx,
                                      std::string_view row_id,
                                      const framework::ColumnDef &col,
                                      sql::Value &out) const {
    const std::string key = col_main_prefix(table_id, col_idx) + std::string(row_id);
    bool found = false;
    Bytes data;
    auto status = store_.get(tx, key, &found, &data);
    if (!status.ok()) return status;
    if (!found) return error(UGARIT_ERR_NOT_FOUND, "Column value not found");
    std::size_t pos = 0;
    return decode_value(data, pos, col, out) ? Status::Ok() : error(UGARIT_ERR_CORRUPTION, "Invalid column value");
}

Status ColumnStore::read_visible_rows(const framework::MvccTransaction &tx,
                                      const framework::TableSchema &table,
                                      std::map<std::string, std::vector<Value>> &rows) const {
    rows.clear();
    const MemoryScope memory;
    const auto charge = [](const std::vector<Value> &cells) { return statement_limits.charge(row_bytes(cells)); };
    bool has_generation = false;
    Bytes generation_bytes;
    auto status = store_.get(tx, generation_key(table.table_id), &has_generation, &generation_bytes);
    if (!status.ok()) return status;
    if (has_generation) {
        if (generation_bytes.size() != 13 || !std::equal(generation_bytes.begin(), generation_bytes.begin() + 4,
                std::array<std::uint8_t,4>{'U','G','C','G'}.begin()) || generation_bytes[4] != 1)
            return error(UGARIT_ERR_CORRUPTION, "Invalid UGCM generation metadata");
        std::size_t p = 5; std::uint64_t generation = 0;
        if (!read_u64(generation_bytes, p, generation) || generation == 0)
            return error(UGARIT_ERR_CORRUPTION, "Invalid UGCM generation metadata");
        bool found = false; Bytes segment;
        status = store_.get(tx, segment_root(table.table_id) + std::to_string(generation), &found, &segment);
        if (!status.ok()) return status;
        if (!found || segment.size() < 4 + 1 + 8 + 8 ||
            !std::equal(segment.begin(), segment.begin()+4, segment_magic.begin()) || segment[4] != 1)
            return error(UGARIT_ERR_CORRUPTION, "Invalid UGCM main segment");
        std::size_t pos = 5; std::uint64_t count = 0;
        if (!read_u64(segment, pos, count) || count > segment.size()) return error(UGARIT_ERR_CORRUPTION, "Invalid UGCM row count");
        for (std::uint64_t n = 0; n < count; ++n) {
            Bytes rid;
            if (!take_bytes(segment, pos, rid) || rid.empty()) return error(UGARIT_ERR_CORRUPTION, "Invalid UGCM row id");
            std::vector<Value> cells(table.columns.size());
            for (std::size_t i = 0; i < cells.size(); ++i) {
                Bytes encoded;
                if (!take_bytes(segment, pos, encoded)) return error(UGARIT_ERR_CORRUPTION, "Invalid UGCM column array");
                std::size_t vp = 0;
                if (!decode_value(encoded, vp, table.columns[i], cells[i]) || vp != encoded.size())
                    return error(UGARIT_ERR_CORRUPTION, "Invalid UGCM column value");
            }
            status = charge(cells);
            if (!status.ok()) return status;
            if (!rows.emplace(std::string(rid.begin(), rid.end()), std::move(cells)).second)
                return error(UGARIT_ERR_CORRUPTION, "Duplicate UGCM row id");
        }
        if (segment.size() - pos != 8) return error(UGARIT_ERR_CORRUPTION, "Invalid UGCM segment length");
        std::size_t cp = pos; std::uint64_t stored = 0;
        if (!read_u64(segment, cp, stored) || stored != checksum(segment, pos))
            return error(UGARIT_ERR_CORRUPTION, "UGCM checksum mismatch");
    } else {
        // No committed segment yet: load only legacy pre-delta rows here; the
        // delta scan below validates and applies all __coldelta/ rows & tombstones.
        const std::string exist_prefix = col_exist_prefix(table.table_id);
        std::vector<MvccRow> keys;
        status = store_.scan_prefix(tx, exist_prefix, &keys);
        if (!status.ok()) return status;
        for (const auto &key : keys) {
            const auto rid = key.key.substr(exist_prefix.size());
            bool delta_found = false;
            Bytes delta_data;
            auto dstatus = store_.get(tx, delta_prefix(table.table_id) + rid, &delta_found, &delta_data);
            if (!dstatus.ok()) return dstatus;
            if (delta_found) continue;
            std::vector<Value> cells(table.columns.size());
            for (std::size_t i = 0; i < cells.size(); ++i) {
                status = read_column_value(tx, table.table_id, i, rid, table.columns[i], cells[i]);
                if (!status.ok()) return status;
            }
            status = charge(cells);
            if (!status.ok()) return status;
            rows.emplace(rid, std::move(cells));
        }
    }
    std::vector<MvccRow> deltas;
    status = store_.scan_prefix(tx, delta_prefix(table.table_id), &deltas);
    if (!status.ok()) return status;
    for (const auto &entry : deltas) {
        const auto rid = entry.key.substr(delta_prefix(table.table_id).size());
        const auto &data = entry.value;
        if (data.size() == 5 && std::equal(data.begin(), data.begin()+4, tombstone_magic.begin()) && data[4] == 1) {
            rows.erase(rid);
            continue;
        }
        if (data.size() < 13 || !std::equal(data.begin(), data.begin()+4, delta_magic.begin()) || data[4] != 1)
            return error(UGARIT_ERR_CORRUPTION, "Invalid column delta row");
        std::size_t pos = 5; std::uint64_t ncols = 0;
        if (!read_u64(data, pos, ncols) || ncols != table.columns.size()) return error(UGARIT_ERR_CORRUPTION, "Invalid column delta row");
        std::vector<Value> cells(table.columns.size());
        for (std::size_t i = 0; i < cells.size(); ++i) {
            Bytes encoded;
            if (!take_bytes(data, pos, encoded)) return error(UGARIT_ERR_CORRUPTION, "Invalid column delta value");
            std::size_t vp = 0;
            if (!decode_value(encoded, vp, table.columns[i], cells[i]) || vp != encoded.size())
                return error(UGARIT_ERR_CORRUPTION, "Invalid column delta value");
        }
        if (pos != data.size()) return error(UGARIT_ERR_CORRUPTION, "Invalid column delta trailing bytes");
        status = charge(cells);
        if (!status.ok()) return status;
        rows[rid] = std::move(cells);
    }
    return Status::Ok();
}

Status ColumnStore::write_delta_row(framework::MvccTransaction &tx,
                                    const framework::TableSchema &table,
                                    std::string_view row_id,
                                    const std::vector<Value> *cells) {
    Bytes data;
    if (cells == nullptr) {
        data.assign(tombstone_magic.begin(), tombstone_magic.end()); data.push_back(1);
    } else {
        data.assign(delta_magic.begin(), delta_magic.end()); data.push_back(1);
        append_u64(data, cells->size());
        for (std::size_t i = 0; i < cells->size(); ++i) append_bytes(data, encode_value((*cells)[i], table.columns[i]));
    }
    return store_.put(tx, delta_prefix(table.table_id) + std::string(row_id), data);
}

namespace {

// Ends at the first slash, so a text must not contain one.
std::string index_value(const Value &value) {
    const auto *text = std::get_if<std::string>(&value);
    if (!text) return key_suffix(value);
    std::string out;
    for (const char c : *text) {
        if (c == '/') out += std::string_view("\0s", 2U);
        else if (c == '\0') out += std::string_view("\0z", 2U);
        else out.push_back(c);
    }
    return out;
}

} // namespace

Status ColumnStore::put_index_entry(framework::MvccTransaction &tx,
                                    std::uint64_t table_id,
                                    const framework::IndexDef &,
                                    std::string_view physical_name,
                                    const sql::Value &cell_value,
                                    std::string_view row_id) {
    if (std::holds_alternative<std::monostate>(cell_value)) return Status::Ok();
    return store_.put(tx, col_idx_prefix(table_id, physical_name) + index_value(cell_value) + "/" + std::string(row_id), {});
}

Status ColumnStore::erase_index_entry(framework::MvccTransaction &tx,
                                      std::uint64_t table_id,
                                      const framework::IndexDef &,
                                      std::string_view physical_name,
                                      const sql::Value &cell_value,
                                      std::string_view row_id) {
    if (std::holds_alternative<std::monostate>(cell_value)) return Status::Ok();
    const auto prefix = col_idx_prefix(table_id, physical_name);
    const auto value = index_value(cell_value);
    auto key = prefix + value + "/" + std::string(row_id);
    if (const auto old_value = key_suffix(cell_value); old_value != value) {
        bool found = false;
        Bytes ignored;
        auto status = store_.get(tx, key, &found, &ignored);
        if (!status.ok()) return status;
        if (!found) key = prefix + old_value + "/" + std::string(row_id); // As 1.0.0 stored it
    }
    return store_.del(tx, key);
}

Status ColumnStore::claim_unique_value(framework::MvccTransaction &tx,
                                       const framework::TableSchema &table,
                                       const framework::IndexDef &index,
                                       std::string_view physical_name,
                                       const sql::Value &cell_value,
                                       std::string_view own_row_id) {
    if (!index.unique || std::holds_alternative<std::monostate>(cell_value)) return Status::Ok();
    const auto prefix = col_idx_prefix(table.table_id, physical_name);
    const auto value = index_value(cell_value);
    // The entries of two rows have different keys, so this key makes the writers
    // conflict. It never holds a value.
    auto status = store_.del(tx, "__colclaim/" + prefix + value);
    if (!status.ok()) return status;

    const auto old_value = key_suffix(cell_value);
    for (const auto &stored : {value, old_value}) {
        const auto entry_prefix = prefix + stored + "/";
        std::vector<MvccRow> entries;
        status = store_.scan_prefix(tx, entry_prefix, &entries);
        if (!status.ok()) return status;
        for (const auto &entry : entries) {
            const auto row_id = entry.key.substr(entry_prefix.size());
            if (row_id == own_row_id || !row_visible(tx, table.table_id, row_id)) continue;
            if (stored != value) {
                // An entry of 1.0.0 with a slash does not tell where the text
                // ends, so the row decides.
                std::map<std::string, std::vector<Value>> rows;
                status = read_visible_rows(tx, table, rows);
                if (!status.ok()) return status;
                const auto column = std::find_if(table.columns.begin(), table.columns.end(), [&](const auto &item) {
                    return item.name == index.column_names.front();
                });
                const auto row = rows.find(row_id);
                if (column == table.columns.end() || row == rows.end() ||
                    row->second[static_cast<std::size_t>(column - table.columns.begin())] != cell_value) continue;
            }
            return error(UGARIT_ERR_ALREADY_EXISTS, "Duplicate value for unique index " + index.name);
        }
        if (old_value == value) break;
    }
    return Status::Ok();
}

Status ColumnStore::guard_table(framework::MvccTransaction &tx,
                                const framework::TableSchema &table) const {
    return store_.guard_key(tx, "__sys/tables/" + table.name);
}

std::optional<std::size_t> ColumnStore::find_pk_column(const framework::TableSchema &table) const {
    for (std::size_t i = 0; i < table.columns.size(); ++i) {
        if (table.columns[i].primary_key) return i;
    }
    return std::nullopt;
}

bool ColumnStore::row_visible(const framework::MvccTransaction &tx,
                              std::uint64_t table_id,
                              std::string_view row_id) const {
    const std::string key = col_exist_prefix(table_id) + std::string(row_id);
    bool found = false;
    Bytes data;
    auto status = store_.get(tx, key, &found, &data);
    return status.ok() && found;
}

ColumnStore::ColumnStore(framework::MvccStore &store, framework::Catalog &) : store_(store) {}

Status ColumnStore::select(const framework::TableSchema &table,
                           const framework::MvccTransaction &tx,
                           const sql::BoundSelect &query,
                           sql::QueryResult &out,
                           std::size_t result_budget) const {
    sql::QueryResult result;
    // const auto too_large = [] { return error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit"); };
    const auto charge = [&](std::size_t bytes) {
        if (bytes > result_budget) return false;
        result_budget -= bytes;
        return true;
    };

    if (!charge(16U)) return error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit");
    for (const auto i : query.projection) {
        const auto &column = query.table.columns[i];
        if (!charge(6U) || !charge(column.name.size())) return error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit");
        result.columns.push_back(column);
    }

    if (query.limit != 0U) {
        auto remaining_offset = query.offset;
        std::map<std::string, std::vector<Value>> rows;
        auto status = read_visible_rows(tx, table, rows);
        if (!status.ok()) return status;

        auto emit_row = [&](const std::vector<Value> &cells) -> Status {
            if (remaining_offset != 0) {
                --remaining_offset;
                return Status::Ok();
            }
            for (const auto i : query.projection) {
                const auto &value = cells[i];
                if (!charge(1U)) return error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit");
                if (const auto *text = std::get_if<std::string>(&value)) {
                    if (!charge(4U) || !charge(text->size())) return error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit");
                } else if (std::holds_alternative<bool>(value)) {
                    if (!charge(1U)) return error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit");
                } else if (!std::holds_alternative<std::monostate>(value) && !charge(8U)) {
                    return error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit");
                }
            }
            auto &projected = result.rows.emplace_back();
            for (const auto i : query.projection) projected.push_back(cells[i]);
            return Status::Ok();
        };

        if (query.where && query.where->op == sql::PredicateOp::Equal &&
            table.columns[query.where->column_index].type == ColumnType::INT64 &&
            std::holds_alternative<std::int64_t>(query.where->operand.value)) {
            const auto target = std::get<std::int64_t>(query.where->operand.value);
            const auto col_idx = query.where->column_index;
            std::vector<std::int64_t> values;
            std::vector<std::uint8_t> valid_mask;
            std::vector<const std::vector<Value> *> row_ptrs;
            values.reserve(rows.size());
            valid_mask.reserve(rows.size());
            row_ptrs.reserve(rows.size());
            for (const auto &[row_id, cells] : rows) {
                (void)row_id;
                row_ptrs.push_back(&cells);
                if (const auto *iv = std::get_if<std::int64_t>(&cells[col_idx])) {
                    values.push_back(*iv);
                    valid_mask.push_back(1U);
                } else {
                    values.push_back(0);
                    valid_mask.push_back(0U);
                }
            }
            std::vector<std::uint32_t> matched;
            status = filter_eq_i64_with_nulls(values.data(), valid_mask.data(), values.size(),
                                              target, false, matched);
            if (!status.ok()) return status;
            for (const auto idx : matched) {
                status = emit_row(*row_ptrs[idx]);
                if (!status.ok()) return status;
                if (query.limit && *query.limit == result.rows.size()) break;
            }
        } else {
            for (const auto &[row_id, cells] : rows) {
                (void)row_id;
                if (query.where && !matches(*query.where, cells[query.where->column_index])) continue;
                status = emit_row(cells);
                if (!status.ok()) return status;
                if (query.limit && *query.limit == result.rows.size()) break;
            }
        }
    }
    out = std::move(result);
    return Status::Ok();
}

Status ColumnStore::insert(framework::MvccTransaction &tx,
                           const framework::TableSchema &table,
                           const sql::BoundInsert &query,
                           sql::QueryResult &out,
                           std::vector<std::string> *out_row_ids) {
    auto guard_status = guard_table(tx, table);
    if (!guard_status.ok()) return guard_status;
    const auto &columns = query.table.columns;
    const auto pk_col = find_pk_column(table);
    const auto prefix = col_exist_prefix(table.table_id);
    std::vector<std::string> row_ids;
    row_ids.reserve(query.rows.size());

    for (const auto &values : query.rows) {
        std::vector<Value> row(columns.size());
        for (std::size_t i = 0; i < query.columns.size(); ++i) row[query.columns[i]] = values[i].value;

        std::string row_id;
        if (pk_col) {
            row_id = pk_value_to_row_id(row[*pk_col]);
        } else {
            row_id = encode_row_id_random();
        }

        if (pk_col) {
            const std::string pk_key = col_pk_prefix(table.table_id) + row_id;
            bool found = false;
            Bytes dummy;
            auto status = store_.get(tx, pk_key, &found, &dummy);
            if (!status.ok()) return status;
            if (found) return error(UGARIT_ERR_ALREADY_EXISTS, "Duplicate primary key in " + table.name);
        }

        Status status = write_delta_row(tx, table, row_id, &row);
        if (!status.ok()) return status;

        status = store_.put(tx, prefix + row_id, Bytes(col_magic.begin(), col_magic.end()));
        if (!status.ok()) return status;

        if (pk_col) {
            status = store_.put(tx, col_pk_prefix(table.table_id) + row_id, {});
            if (!status.ok()) return status;
        }

        std::vector<IndexedColumn> indexes;
        status = load_write_indexes(store_, tx, table, indexes);
        if (!status.ok()) return status;

        for (const auto &idx_col : indexes) {
            status = claim_unique_value(tx, table, idx_col.index, idx_col.physical_name, row[idx_col.column]);
            if (!status.ok()) return status;
            status = put_index_entry(tx, table.table_id, idx_col.index, idx_col.physical_name, row[idx_col.column], row_id);
            if (!status.ok()) return status;
        }

        row_ids.push_back(std::move(row_id));
    }

    out = sql::QueryResult{{}, {}, query.rows.size()};
    if (out_row_ids) *out_row_ids = std::move(row_ids);
    return Status::Ok();
}

Status ColumnStore::guard_row(framework::MvccTransaction &tx, const framework::TableSchema &table,
                              std::string_view row_id) {
    return store_.guard_key(tx, col_exist_prefix(table.table_id) + std::string(row_id));
}

Status ColumnStore::lock_row(framework::MvccTransaction &tx, const framework::TableSchema &table,
                             std::string_view row_id) {
    return store_.put(tx, col_exist_prefix(table.table_id) + std::string(row_id),
                      Bytes(col_magic.begin(), col_magic.end()));
}

Status ColumnStore::find_row(const framework::MvccTransaction &tx, const framework::TableSchema &table,
                             std::size_t column, const sql::Value &value, bool &known,
                             std::optional<std::string> &row_id) const {
    known = false;
    row_id.reset();
    // A value of another type never equals a cell, but its key could match one.
    const auto type = table.columns[column].type;
    if (!((type == ColumnType::INT64 && std::holds_alternative<std::int64_t>(value)) ||
          (type == ColumnType::TEXT && std::holds_alternative<std::string>(value)) ||
          (type == ColumnType::BOOL && std::holds_alternative<bool>(value)))) return Status::Ok();
    if (find_pk_column(table) == column) {
        auto id = pk_value_to_row_id(value);
        bool found = false;
        Bytes ignored;
        const auto status = store_.get(tx, col_pk_prefix(table.table_id) + id, &found, &ignored);
        if (!status.ok()) return status;
        known = true;
        if (found) row_id = std::move(id);
        return Status::Ok();
    }
    const auto encoded = index_value(value);
    if (encoded != key_suffix(value)) return Status::Ok(); // 1.0.0 stored such a text differently
    for (const auto &index : table.indexes) {
        if (index.column_names.size() != 1U || index.column_names.front() != table.columns[column].name) continue;
        bool ready = false;
        std::string physical_name;
        auto status = sql_storage::read_index_storage(store_, tx, table, index.name, ready, physical_name);
        if (!status.ok()) return status;
        if (!ready) continue;
        const auto prefix = col_idx_prefix(table.table_id, physical_name) + encoded + "/";
        bool done = false;
        status = sql_storage::visit_prefix(store_, tx, prefix, done, [&](MvccRow &&entry, bool &stop) {
            auto id = entry.key.substr(prefix.size());
            if (row_visible(tx, table.table_id, id)) {
                row_id = std::move(id);
                stop = true;
            }
            return Status::Ok();
        });
        if (!status.ok()) return status;
        known = true;
        return Status::Ok();
    }
    return Status::Ok();
}

Status ColumnStore::has_row(const framework::MvccTransaction &tx, const framework::TableSchema &table,
                            std::string_view row_id, bool &found) const {
    Bytes data;
    auto status = store_.get(tx, delta_prefix(table.table_id) + std::string(row_id), &found, &data);
    if (!status.ok()) return status;
    if (found) { // The newest state of the row, or that it was deleted
        found = data.size() < tombstone_magic.size() || !std::equal(tombstone_magic.begin(), tombstone_magic.end(), data.begin());
        return Status::Ok();
    }
    return store_.get(tx, col_exist_prefix(table.table_id) + std::string(row_id), &found, &data);
}

Status ColumnStore::update(framework::MvccTransaction &tx,
                           const framework::TableSchema &table,
                           const sql::BoundMutation &query,
                           sql::QueryResult &out) {
    if (query.limit == 0U) {
        out = {};
        return Status::Ok();
    }

    std::vector<IndexedColumn> indexes;
    auto status = load_write_indexes(store_, tx, table, indexes);
    if (!status.ok()) return status;

    const auto pk_col = find_pk_column(table);
    std::size_t affected = 0;
    std::map<std::string, std::vector<Value>> visible_rows;
    status = read_visible_rows(tx, table, visible_rows);
    if (!status.ok()) return status;

    const auto apply = [&](MvccRow &&row, bool &done) -> Status {
        const std::string prefix = col_exist_prefix(table.table_id);
        std::string row_id = row.key.substr(prefix.size());
        const auto row_it = visible_rows.find(row_id);
        if (row_it == visible_rows.end()) return Status::Ok();
        std::vector<Value> cells = row_it->second;
        if (query.where && !matches(*query.where, cells[query.where->column_index])) return Status::Ok();
        if (affected == 0) {
            status = guard_table(tx, table);
            if (!status.ok()) return status;
        }

        const auto prior_cells = cells;
        for (const auto &assignment : query.assignments) cells[assignment.column_index] = assignment.value;

        std::string new_row_id = row_id;
        if (pk_col && cells[*pk_col] != prior_cells[*pk_col]) {
            new_row_id = pk_value_to_row_id(cells[*pk_col]);
            bool exists = false;
            Bytes ignored;
            status = store_.get(tx, col_pk_prefix(table.table_id) + new_row_id, &exists, &ignored);
            if (!status.ok()) return status;
            if (exists) return error(UGARIT_ERR_ALREADY_EXISTS, "Duplicate primary key in " + table.name);
        }

        status = write_delta_row(tx, table, new_row_id, &cells);
        if (!status.ok()) return status;
        if (new_row_id != row_id) {
            status = store_.put(tx, col_exist_prefix(table.table_id) + new_row_id, Bytes(col_magic.begin(), col_magic.end()));
            if (!status.ok()) return status;
            status = store_.put(tx, col_pk_prefix(table.table_id) + new_row_id, {});
            if (!status.ok()) return status;
        }

        for (const auto &idx_col : indexes) {
            if (prior_cells[idx_col.column] == cells[idx_col.column] && new_row_id == row_id) continue;
            status = claim_unique_value(tx, table, idx_col.index, idx_col.physical_name, cells[idx_col.column], row_id);
            if (!status.ok()) return status;
            status = erase_index_entry(tx, table.table_id, idx_col.index, idx_col.physical_name, prior_cells[idx_col.column], row_id);
            if (!status.ok()) return status;
            status = put_index_entry(tx, table.table_id, idx_col.index, idx_col.physical_name, cells[idx_col.column], new_row_id);
            if (!status.ok()) return status;
        }
        if (new_row_id != row_id) {
            status = write_delta_row(tx, table, row_id, nullptr);
            if (!status.ok()) return status;
            status = store_.del(tx, col_pk_prefix(table.table_id) + row_id);
            if (!status.ok()) return status;
        }

        ++affected;
        done = query.limit == affected;
        return Status::Ok();
    };

    bool done = false;
    const auto prefix = col_exist_prefix(table.table_id);
    status = sql_storage::visit_prefix(store_, tx, prefix, done, apply);
    if (status.ok()) out = sql::QueryResult{{}, {}, affected};
    return status;
}

Status ColumnStore::delete_rows(framework::MvccTransaction &tx,
                                const framework::TableSchema &table,
                                const sql::BoundMutation &query,
                                sql::QueryResult &out) {
    if (query.limit == 0U) {
        out = {};
        return Status::Ok();
    }

    std::vector<IndexedColumn> indexes;
    auto status = load_write_indexes(store_, tx, table, indexes);
    if (!status.ok()) return status;

    const auto pk_col = find_pk_column(table);
    std::size_t affected = 0;
    std::map<std::string, std::vector<Value>> visible_rows;
    status = read_visible_rows(tx, table, visible_rows);
    if (!status.ok()) return status;

    const auto apply = [&](MvccRow &&row, bool &done) -> Status {
        if (affected == 0) {
            status = guard_table(tx, table);
            if (!status.ok()) return status;
        }

        const std::string prefix = col_exist_prefix(table.table_id);
        std::string row_id = row.key.substr(prefix.size());
        const auto row_it = visible_rows.find(row_id);
        if (row_it == visible_rows.end()) return Status::Ok();
        const auto &cells = row_it->second;
        if (query.where && !matches(*query.where, cells[query.where->column_index])) return Status::Ok();

        for (const auto &idx_col : indexes) {
            status = erase_index_entry(tx, table.table_id, idx_col.index, idx_col.physical_name, cells[idx_col.column], row_id);
            if (!status.ok()) return status;
        }

        if (pk_col) {
            status = store_.del(tx, col_pk_prefix(table.table_id) + row_id);
            if (!status.ok()) return status;
        }

        status = write_delta_row(tx, table, row_id, nullptr);
        if (!status.ok()) return status;

        ++affected;
        done = query.limit == affected;
        return Status::Ok();
    };

    const auto prefix = col_exist_prefix(table.table_id);
    bool done = false;
    status = sql_storage::visit_prefix(store_, tx, prefix, done, apply);
    if (status.ok()) out = sql::QueryResult{{}, {}, affected};
    return status;
}

Status ColumnStore::delete_row_ids(framework::MvccTransaction &tx,
                                   const framework::TableSchema &table,
                                   const std::vector<std::string> &row_ids,
                                   std::size_t &out_affected) {
    out_affected = 0;
    if (row_ids.empty()) return Status::Ok();
    auto status = guard_table(tx, table);
    if (!status.ok()) return status;
    std::vector<IndexedColumn> indexes;
    status = load_write_indexes(store_, tx, table, indexes);
    if (!status.ok()) return status;
    std::map<std::string, std::vector<Value>> visible_rows;
    status = read_visible_rows(tx, table, visible_rows);
    if (!status.ok()) return status;
    const auto pk_col = find_pk_column(table);
    for (const auto &row_id : row_ids) {
        const auto it = visible_rows.find(row_id);
        if (it == visible_rows.end()) continue;
        const auto &cells = it->second;
        for (const auto &idx_col : indexes) {
            status = erase_index_entry(tx, table.table_id, idx_col.index, idx_col.physical_name,
                                       cells[idx_col.column], row_id);
            if (!status.ok()) return status;
        }
        if (pk_col) {
            status = store_.del(tx, col_pk_prefix(table.table_id) + row_id);
            if (!status.ok()) return status;
        }
        status = write_delta_row(tx, table, row_id, nullptr);
        if (!status.ok()) return status;
        ++out_affected;
    }
    return Status::Ok();
}

Status ColumnStore::update_rows_by_id(
    framework::MvccTransaction &tx,
    const framework::TableSchema &table,
    const std::vector<std::pair<std::string, std::vector<sql::Value>>> &updates,
    std::size_t &out_affected) {
    out_affected = 0;
    if (updates.empty()) return Status::Ok();
    auto status = guard_table(tx, table);
    if (!status.ok()) return status;
    std::vector<IndexedColumn> indexes;
    status = load_write_indexes(store_, tx, table, indexes);
    if (!status.ok()) return status;
    std::map<std::string, std::vector<Value>> visible_rows;
    status = read_visible_rows(tx, table, visible_rows);
    if (!status.ok()) return status;
    const auto pk_col = find_pk_column(table);
    struct Change {
        const std::string &row_id;
        const std::vector<Value> &prior;
        const std::vector<Value> &next;
        std::string new_row_id;
    };
    std::vector<Change> changes;
    changes.reserve(updates.size());
    for (const auto &[row_id, next] : updates) {
        const auto it = visible_rows.find(row_id);
        if (it == visible_rows.end()) continue;
        const bool moves = pk_col && next[*pk_col] != it->second[*pk_col];
        changes.push_back({row_id, it->second, next, moves ? pk_value_to_row_id(next[*pk_col]) : row_id});
    }
    // Every old key goes before any new key is stored, so a row can take a key
    // that another row of the same statement gives up.
    for (const auto &change : changes) {
        const bool moves = change.new_row_id != change.row_id;
        for (const auto &idx_col : indexes) {
            if (!moves && change.prior[idx_col.column] == change.next[idx_col.column]) continue;
            status = erase_index_entry(tx, table.table_id, idx_col.index, idx_col.physical_name,
                                       change.prior[idx_col.column], change.row_id);
            if (!status.ok()) return status;
        }
        if (!moves) continue;
        status = write_delta_row(tx, table, change.row_id, nullptr);
        if (!status.ok()) return status;
        status = store_.del(tx, col_pk_prefix(table.table_id) + change.row_id);
        if (!status.ok()) return status;
    }
    for (const auto &change : changes) {
        const bool moves = change.new_row_id != change.row_id;
        if (moves) {
            const std::string pk_key = col_pk_prefix(table.table_id) + change.new_row_id;
            bool exists = false;
            Bytes ignored;
            status = store_.get(tx, pk_key, &exists, &ignored);
            if (!status.ok()) return status;
            if (exists) return error(UGARIT_ERR_ALREADY_EXISTS, "Duplicate primary key in " + table.name);
            status = store_.put(tx, pk_key, {});
            if (!status.ok()) return status;
            status = store_.put(tx, col_exist_prefix(table.table_id) + change.new_row_id,
                                Bytes(col_magic.begin(), col_magic.end()));
            if (!status.ok()) return status;
        }
        status = write_delta_row(tx, table, change.new_row_id, &change.next);
        if (!status.ok()) return status;
        for (const auto &idx_col : indexes) {
            const auto &value = change.next[idx_col.column];
            if (!moves && change.prior[idx_col.column] == value) continue;
            status = claim_unique_value(tx, table, idx_col.index, idx_col.physical_name, value);
            if (!status.ok()) return status;
            status = put_index_entry(tx, table.table_id, idx_col.index, idx_col.physical_name,
                                     value, change.new_row_id);
            if (!status.ok()) return status;
        }
    }
    out_affected = changes.size();
    return Status::Ok();
}

Status ColumnStore::merge_table(framework::MvccTransaction &tx,
                                const framework::TableSchema &table) {
    auto status = guard_table(tx, table);
    if (!status.ok()) return status;
    std::map<std::string, std::vector<Value>> rows;
    status = read_visible_rows(tx, table, rows);
    if (!status.ok()) return status;

    bool has_generation = false;
    Bytes metadata;
    status = store_.get(tx, generation_key(table.table_id), &has_generation, &metadata);
    if (!status.ok()) return status;
    std::uint64_t old_generation = 0;
    if (has_generation) {
        if (metadata.size() != 13 || metadata[0] != 'U' || metadata[1] != 'G' || metadata[2] != 'C' ||
            metadata[3] != 'G' || metadata[4] != 1) return error(UGARIT_ERR_CORRUPTION, "Invalid UGCM generation metadata");
        std::size_t p = 5;
        if (!read_u64(metadata, p, old_generation) || old_generation == 0)
            return error(UGARIT_ERR_CORRUPTION, "Invalid UGCM generation metadata");
    }
    if (old_generation == std::numeric_limits<std::uint64_t>::max())
        return error(UGARIT_ERR_LIMIT_EXCEEDED, "UGCM generation exhausted");
    const auto generation = old_generation + 1;

    Bytes segment(segment_magic.begin(), segment_magic.end());
    segment.push_back(1);
    append_u64(segment, rows.size());
    for (const auto &[row_id, cells] : rows) {
        append_bytes(segment, Bytes(row_id.begin(), row_id.end()));
        for (std::size_t i = 0; i < cells.size(); ++i) append_bytes(segment, encode_value(cells[i], table.columns[i]));
    }
    append_u64(segment, checksum(segment, segment.size()));
    status = store_.put(tx, segment_root(table.table_id) + std::to_string(generation), segment);
    if (!status.ok()) return status;
    Bytes next{'U','G','C','G',1};
    append_u64(next, generation);
    status = store_.put(tx, generation_key(table.table_id), next);
    if (!status.ok()) return status;

    std::vector<MvccRow> entries;
    status = store_.scan_prefix(tx, delta_prefix(table.table_id), &entries);
    if (!status.ok()) return status;
    for (const auto &entry : entries) {
        status = store_.del(tx, entry.key);
        if (!status.ok()) return status;
    }
    const std::string exist_prefix = col_exist_prefix(table.table_id);
    status = store_.scan_prefix(tx, exist_prefix, &entries);
    if (!status.ok()) return status;
    for (const auto &entry : entries) {
        const auto rid = entry.key.substr(exist_prefix.size());
        if (rows.find(rid) == rows.end()) {
            status = store_.del(tx, entry.key);
            if (!status.ok()) return status;
        }
    }
    status = store_.scan_prefix(tx, "__col/" + std::to_string(table.table_id) + "/", &entries);
    if (!status.ok()) return status;
    for (const auto &entry : entries) {
        status = store_.del(tx, entry.key);
        if (!status.ok()) return status;
    }
    if (old_generation != 0) {
        status = store_.del(tx, segment_root(table.table_id) + std::to_string(old_generation));
        if (!status.ok()) return status;
    }
    return Status::Ok();
}

Status ColumnStore::export_rows(const framework::MvccTransaction &tx,
                                const framework::TableSchema &table,
                                std::map<std::string, std::vector<Value>> &rows) const {
    return read_visible_rows(tx, table, rows);
}

Status ColumnStore::import_rows(framework::MvccTransaction &tx,
                                const framework::TableSchema &table,
                                const std::map<std::string, std::vector<Value>> &rows,
                                const std::vector<ColumnIndexSpec> &indexes) {
    auto status = guard_table(tx, table);
    if (!status.ok()) return status;

    const auto pk_col = find_pk_column(table);
    const auto exist_prefix = col_exist_prefix(table.table_id);

    for (const auto &[row_id, cells] : rows) {
        if (cells.size() != table.columns.size()) {
            return error(UGARIT_ERR_CORRUPTION, "Converted row width mismatch");
        }
        if (pk_col) {
            const std::string pk_key = col_pk_prefix(table.table_id) + row_id;
            bool found = false;
            Bytes dummy;
            status = store_.get(tx, pk_key, &found, &dummy);
            if (!status.ok()) return status;
            if (found) return error(UGARIT_ERR_ALREADY_EXISTS, "Duplicate primary key in " + table.name);
            status = store_.put(tx, pk_key, {});
            if (!status.ok()) return status;
        }
        status = write_delta_row(tx, table, row_id, &cells);
        if (!status.ok()) return status;
        status = store_.put(tx, exist_prefix + row_id, Bytes(col_magic.begin(), col_magic.end()));
        if (!status.ok()) return status;

        for (const auto &idx_spec : indexes) {
            const auto &val = cells[idx_spec.column_index];
            status = claim_unique_value(tx, table, idx_spec.index, idx_spec.physical_name, val);
            if (!status.ok()) return status;
            status = put_index_entry(tx, table.table_id, idx_spec.index, idx_spec.physical_name, val, row_id);
            if (!status.ok()) return status;
        }
    }

    for (const auto &idx_spec : indexes) {
        Bytes marker{col_version, 1};
        status = store_.put(tx, col_idx_prefix(table.table_id, idx_spec.index.name), marker);
        if (!status.ok()) return status;
    }

    return merge_table(tx, table);
}

Status ColumnStore::create_index(framework::MvccTransaction &tx,
                                 const framework::TableSchema &table,
                                 const framework::IndexDef &index,
                                 const std::string &physical_name) {
    const auto column = std::find_if(table.columns.begin(), table.columns.end(),
                                     [&](const auto &col) { return col.name == index.column_names.front(); });
    if (column == table.columns.end()) return error(UGARIT_ERR_CORRUPTION, "Missing index column");
    const auto ordinal = static_cast<std::size_t>(column - table.columns.begin());

    std::map<std::string, std::vector<Value>> rows;
    auto status = read_visible_rows(tx, table, rows);
    if (!status.ok()) return status;

    for (const auto &[row_id, cells] : rows) {
        const auto &val = cells[ordinal];
        status = claim_unique_value(tx, table, index, physical_name, val);
        if (!status.ok()) return status;
        status = put_index_entry(tx, table.table_id, index, physical_name, val, row_id);
        if (!status.ok()) return status;
    }

    Bytes marker{col_version, 1};
    return store_.put(tx, col_idx_prefix(table.table_id, index.name), marker);
}

Status ColumnStore::drop_index(framework::MvccTransaction &tx,
                               const framework::TableSchema &table,
                               const std::string &index_name,
                               const std::string &physical_name) {
    const std::string prefix = col_idx_prefix(table.table_id, physical_name);
    std::vector<MvccRow> entries;
    auto status = store_.scan_prefix(tx, prefix, &entries);
    if (!status.ok()) return status;
    for (const auto &entry : entries) {
        status = store_.del(tx, entry.key);
        if (!status.ok()) return status;
    }
    return store_.del(tx, col_idx_prefix(table.table_id, index_name));
}

Status ColumnStore::reclaim_table(framework::MvccTransaction &tx,
                                  std::uint64_t table_id) {
    constexpr std::size_t page_size = 256;
    std::vector<MvccRow> entries;

    const std::vector<std::string> roots = {"__col/" + std::to_string(table_id) + "/",
        "__coldelta/" + std::to_string(table_id) + "/", "__colexist/" + std::to_string(table_id) + "/",
        "__colpk/" + std::to_string(table_id) + "/", "__colidx/" + std::to_string(table_id) + "/",
        segment_root(table_id), "__colmeta/" + std::to_string(table_id) + "/"};
    for (const auto &prefix : roots) {
        std::string after;
        while (true) {
            auto status = store_.scan_prefix_page(tx, prefix, after, page_size, &entries);
            if (!status.ok()) return status;
            if (entries.empty()) break;
            after = entries.back().key;
            for (const auto &entry : entries) {
                auto st = store_.del(tx, entry.key);
                if (!st.ok()) return st;
            }
        }
    }

    return Status::Ok();
}

Status ColumnStore::reclaim_index(framework::MvccTransaction &tx,
                                  std::uint64_t table_id,
                                  const std::string &physical_name) {
    const std::string prefix = col_idx_prefix(table_id, physical_name);
    std::vector<MvccRow> entries;
    auto status = store_.scan_prefix(tx, prefix, &entries);
    if (!status.ok()) return status;
    for (const auto &entry : entries) {
        auto st = store_.del(tx, entry.key);
        if (!st.ok()) return st;
    }
    return store_.del(tx, col_idx_prefix(table_id, physical_name));
}

Status ColumnStore::filter_eq_i64_with_nulls(const std::int64_t *values,
                                             const std::uint8_t *valid_mask,
                                             std::size_t count,
                                             std::int64_t target,
                                             bool force_scalar,
                                             std::vector<std::uint32_t> &out_indices) {
    out_indices.clear();
    if (count == 0U) return Status::Ok();
    if (!values || !valid_mask) return error(UGARIT_ERR_INVALID_ARG, "Null pointer in filter_eq_i64_with_nulls");

    ugarit_cpu_features_t features{};
    const ugarit_status_t det_rc = ugarit_cpu_detect(&features);
    const bool use_avx2 = !force_scalar && det_rc == UGARIT_OK &&
                          features.has_avx2 != 0U && features.osxsave_verified != 0U;

    std::vector<std::uint32_t> raw(count);
    std::size_t raw_count = 0;
    const ugarit_status_t rc = use_avx2
        ? ugarit_avx2_filter_eq_i64(values, count, target, raw.data(), raw.size(), &raw_count)
        : ugarit_scalar_filter_eq_i64(values, count, target, raw.data(), raw.size(), &raw_count);
    if (rc != UGARIT_OK) {
        return error(rc, "Native INT64 equality filter failed");
    }
    out_indices.reserve(raw_count);
    for (std::size_t i = 0; i < raw_count; ++i) {
        const auto idx = raw[i];
        if (idx < count && valid_mask[idx] != 0U) {
            out_indices.push_back(idx);
        }
    }
    return Status::Ok();
}

} // namespace ugarit::dbms
