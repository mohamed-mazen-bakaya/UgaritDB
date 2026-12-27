#include "ugarit/dbms/column_store.hpp"
#include "column_blocks.hpp"
#include "statement_context.hpp"
#include "ugarit/framework/cpu_features.h"
#include "ugarit/framework/crypto_openssl.h"
#include "sql_partitions.hpp"
#include "sql_storage_helpers.hpp"

#include <algorithm>
#include <span>
#include <mutex>
#include <atomic>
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
using sql_storage::column_index_value;
using sql_storage::guard_table;
using sql_storage::key_suffix;
using sql_partitions::Partitioning;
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

// A changed row, or the mark of a deleted one
bool ColumnStore::decode_delta(const std::vector<std::uint8_t> &data, const framework::TableSchema &table,
                               std::vector<Value> &cells, bool &deleted) {
    deleted = data.size() == 5U && std::equal(tombstone_magic.begin(), tombstone_magic.end(), data.begin()) && data[4] == 1U;
    if (deleted) return true;
    if (data.size() < 13U || !std::equal(delta_magic.begin(), delta_magic.end(), data.begin()) || data[4] != 1U) return false;
    std::size_t pos = 5;
    std::uint64_t columns = 0;
    if (!read_u64(data, pos, columns) || columns != table.columns.size()) return false;
    cells.assign(table.columns.size(), {});
    for (std::size_t i = 0; i < cells.size(); ++i) {
        Bytes encoded;
        std::size_t used = 0;
        if (!take_bytes(data, pos, encoded) || !decode_value(encoded, used, table.columns[i], cells[i]) || used != encoded.size()) return false;
    }
    return pos == data.size();
}

Status ColumnStore::read_old_rows(const framework::MvccTransaction &tx,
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
        std::vector<Value> cells;
        bool deleted = false;
        if (!decode_delta(entry.value, table, cells, deleted)) return error(UGARIT_ERR_CORRUPTION, "Invalid column delta row");
        if (deleted) {
            rows.erase(rid);
            continue;
        }
        status = charge(cells);
        if (!status.ok()) return status;
        rows[rid] = std::move(cells);
    }
    return Status::Ok();
}

namespace {

using column_blocks::Chunk;
using column_blocks::ChunkInfo;
using column_blocks::Reader;

constexpr std::size_t block_rows = 4096;
constexpr std::size_t few_rows = 1024; // A smaller block joins the next one when it is written.
constexpr std::size_t block_bytes = std::size_t{1} << 20U;

struct Block {
    std::uint64_t number = 0;
    std::uint32_t rows = 0;
    bool whole_ids = false; // The IDs are the keys of whole numbers, after the number of the partition if there is one.
    bool placed = false;    // Its keys begin with its partition, which other servers can have.
    std::string first, last;
    std::uint32_t id_bytes = 0;
    std::vector<ChunkInfo> columns;
};

struct Directory {
    std::uint64_t generation = 0; // 0 when nothing was merged yet
    bool has_blocks = true;       // Else the rows are where older versions stored them
    std::uint64_t next_block = 1;
    std::vector<Block> blocks;
};

// The row IDs of a block follow its columns.
std::string chunk_key(std::uint64_t table_id, const Block &block, std::size_t column) {
    const auto place = block.placed ? "p" + block.first.substr(0U, sql_partitions::number_bytes) + "/" : std::string{};
    return segment_root(table_id) + place + "b" + std::to_string(block.number) + "/" + std::to_string(column);
}

Bytes encode_directory(const Directory &directory, std::size_t columns) {
    Bytes out(segment_magic.begin(), segment_magic.end());
    out.push_back(2);
    append_u64(out, directory.next_block);
    append_u64(out, columns);
    append_u64(out, directory.blocks.size());
    for (const auto &block : directory.blocks) {
        append_u64(out, block.number);
        column_blocks::append_u32(out, block.rows);
        out.push_back(static_cast<std::uint8_t>((block.whole_ids ? 1U : 0U) | (block.placed ? 2U : 0U)));
        for (const auto *id : {&block.first, &block.last}) {
            append_u64(out, id->size());
            out.insert(out.end(), id->begin(), id->end());
        }
        column_blocks::append_u32(out, block.id_bytes);
        for (const auto &column : block.columns) column.append(out);
    }
    append_u64(out, checksum(out, out.size()));
    return out;
}

bool decode_directory(const Bytes &data, const framework::TableSchema &table, Directory &out) {
    if (data.size() < 13U || !std::equal(segment_magic.begin(), segment_magic.end(), data.begin()) || data[4] != 2U) return false;
    std::size_t end = data.size() - 8U;
    std::uint64_t stored = 0, columns = 0, blocks = 0;
    if (!read_u64(data, end, stored) || stored != checksum(data, data.size() - 8U)) return false;
    Reader in(data.data() + 5U, data.size() - 13U);
    if (!in.u64(out.next_block) || !in.u64(columns) || columns != table.columns.size() || !in.u64(blocks) || blocks > in.left()) return false;
    out.blocks.resize(static_cast<std::size_t>(blocks));
    const std::string *before = nullptr;
    for (auto &block : out.blocks) {
        std::uint8_t whole = 0;
        if (!in.u64(block.number) || !in.u32(block.rows) || block.rows == 0U || !in.u8(whole) || !in.text(block.first) || !in.text(block.last) ||
            !in.u32(block.id_bytes) || block.first > block.last || (before != nullptr && *before >= block.first)) return false;
        before = &block.last;
        block.whole_ids = (whole & 1U) != 0U;
        block.placed = (whole & 2U) != 0U;
        if (whole > 3U || (block.placed && block.first.size() < sql_partitions::number_bytes)) return false;
        if (block.whole_ids && (block.first.size() < 8U || block.first.size() != block.last.size())) return false;
        block.columns.resize(table.columns.size());
        for (std::size_t c = 0; c < block.columns.size(); ++c) {
            if (!block.columns[c].read(in, table.columns[c].type)) return false;
        }
    }
    return in.left() == 0U;
}

Status load_directory(const MvccStore &store, const MvccTransaction &tx, const framework::TableSchema &table, Directory &out) {
    out = {};
    bool found = false;
    Bytes data;
    auto status = store.get(tx, generation_key(table.table_id), &found, &data);
    if (!status.ok()) return status;
    if (!found) {
        std::vector<MvccRow> old;
        status = store.scan_prefix_page(tx, "__col/" + std::to_string(table.table_id) + "/", {}, 1U, &old);
        out.has_blocks = old.empty();
        return status;
    }
    const std::array<std::uint8_t, 4> magic{'U', 'G', 'C', 'G'};
    std::size_t pos = 5;
    if (data.size() != 13U || !std::equal(magic.begin(), magic.end(), data.begin()) || data[4] == 0U || data[4] > 2U ||
        !read_u64(data, pos, out.generation) || out.generation == 0U) {
        return error(UGARIT_ERR_CORRUPTION, "Invalid UGCM generation metadata");
    }
    out.has_blocks = data[4] == 2U;
    if (!out.has_blocks) return Status::Ok();
    status = store.get(tx, segment_root(table.table_id) + std::to_string(out.generation), &found, &data);
    if (!status.ok()) return status;
    return found && decode_directory(data, table, out) ? Status::Ok()
                                                       : error(UGARIT_ERR_CORRUPTION, "The list of blocks of table " + table.name + " is damaged");
}

// The bytes of an ID that is the key of a whole number, in the order of the keys
std::int64_t id_number(std::string_view id) {
    std::uint64_t number = 0;
    for (const char c : id) number = number << 8U | static_cast<std::uint8_t>(c);
    return std::bit_cast<std::int64_t>(number ^ 1ULL << 63U);
}

// Reads the columns of a block when they are needed.
class BlockReader {
public:
    BlockReader(const MvccStore &store, const MvccTransaction &tx, const framework::TableSchema &table, const Block &block)
        : store_(store), tx_(tx), table_(table), block_(block), columns_(table.columns.size() + 1U) {}

    Status load(std::size_t column) {
        auto &chunk = columns_[column];
        if (chunk) return Status::Ok();
        const bool ids = column == table_.columns.size();
        bool found = false;
        Bytes data;
        auto status = store_.get(tx_, chunk_key(table_.table_id, block_, column), &found, &data);
        if (status.ok()) status = held_.add(data.size());
        if (!status.ok()) return status;
        const auto type = !ids ? table_.columns[column].type : block_.whole_ids ? ColumnType::INT64 : ColumnType::BLOB;
        if (found && chunk.emplace().open(std::move(data), type, block_.rows)) return Status::Ok();
        return error(UGARIT_ERR_CORRUPTION, "Block " + std::to_string(block_.number) + " of table " + table_.name + " is damaged");
    }
    Status load_ids() { return load(table_.columns.size()); }
    Status load_all(const std::vector<bool> *wanted) {
        auto status = Status::Ok();
        for (std::size_t c = 0; c < table_.columns.size() && status.ok(); ++c) {
            if (wanted == nullptr || (*wanted)[c]) status = load(c);
        }
        return status;
    }
    [[nodiscard]] const Chunk &column(std::size_t column) const { return *columns_[column]; }
    [[nodiscard]] std::string id(std::size_t row) const {
        const auto value = columns_.back()->at(row);
        if (!block_.whole_ids) return std::get<std::string>(value);
        return block_.first.substr(0U, block_.first.size() - 8U) + framework::Catalog::encode_int64_ordered(std::get<std::int64_t>(value));
    }
    // The first row whose ID is not before the wanted one
    [[nodiscard]] std::size_t place_of(const std::string &wanted, bool &found) const {
        std::size_t low = 0, high = block_.rows;
        while (low < high) {
            const auto middle = (low + high) / 2U;
            if (id(middle) < wanted) low = middle + 1U;
            else high = middle;
        }
        found = low < block_.rows && id(low) == wanted;
        return low;
    }
    [[nodiscard]] std::optional<std::size_t> find(const std::string &wanted) const {
        bool found = false;
        const auto place = place_of(wanted, found);
        return found ? std::optional(place) : std::nullopt;
    }
    [[nodiscard]] bool loaded(std::size_t column) const { return columns_[column].has_value(); }
    // Columns that nobody loaded are NULL.
    [[nodiscard]] std::vector<Value> row(std::size_t row) const {
        std::vector<Value> cells(table_.columns.size());
        for (std::size_t c = 0; c < cells.size(); ++c) {
            if (columns_[c]) cells[c] = columns_[c]->at(row);
        }
        return cells;
    }

private:
    const MvccStore &store_;
    const MvccTransaction &tx_;
    const framework::TableSchema &table_;
    const Block &block_;
    std::vector<std::optional<Chunk>> columns_;
    MemoryHold held_;
};

// The changed rows of a table, in the order of their IDs
class Deltas {
public:
    // parts: what the wanted IDs start with, in order. range: only IDs after the first and not after the second
    Deltas(const MvccStore &store, const MvccTransaction &tx, std::uint64_t table_id, const std::set<std::string> *only,
           std::vector<std::string> parts, const std::pair<const std::string *, const std::string *> &range = {})
        : store_(store), tx_(tx), prefix_(delta_prefix(table_id)), only_(only), parts_(std::move(parts)), after_(range.first), last_(range.second) {
        if (only != nullptr) next_ = after_ != nullptr ? only->upper_bound(*after_) : only->begin();
        while (after_ != nullptr && next_part_ < parts_.size() && parts_[next_part_] < *after_ && !after_->starts_with(parts_[next_part_])) ++next_part_;
        end_ = only == nullptr && next_part_ == parts_.size();
    }

    // Null at the end. The ID is what follows the prefix in the key.
    Status peek(const MvccRow *&out) {
        out = nullptr;
        while (at_ == part_.size() && !end_) {
            at_ = 0;
            if (only_ == nullptr) {
                std::string after = part_.empty() || new_part_ ? std::string{} : prefix_ + part_.back().key;
                if (after.empty() && after_ != nullptr && after_->starts_with(parts_[next_part_])) after = prefix_ + *after_;
                const auto status = store_.scan_prefix_page(tx_, prefix_ + parts_[next_part_], after, part_rows, &part_);
                if (!status.ok()) return status;
                const bool last = part_.size() < part_rows;
                new_part_ = last;
                if (last) end_ = ++next_part_ == parts_.size();
                for (auto &row : part_) row.key.erase(0U, prefix_.size());
                continue;
            }
            part_.clear();
            if (next_ == only_->end() || (last_ != nullptr && *next_ > *last_)) {
                end_ = true;
                break;
            }
            bool found = false;
            Bytes data;
            const auto status = store_.get(tx_, prefix_ + *next_, &found, &data);
            if (!status.ok()) return status;
            if (found) part_.push_back({*next_, std::move(data)});
            ++next_;
        }
        if (at_ < part_.size() && last_ != nullptr && part_[at_].key > *last_) {
            part_.clear();
            at_ = 0;
            end_ = true;
        }
        if (at_ < part_.size()) out = &part_[at_];
        return Status::Ok();
    }
    void pop() { ++at_; }
    // The next rows, some hundred at most. None at the end
    Status take(std::vector<MvccRow> &out) {
        const MvccRow *first = nullptr;
        const auto status = peek(first);
        out.clear();
        if (!status.ok() || first == nullptr) return status;
        out.assign(part_.begin() + static_cast<std::ptrdiff_t>(at_), part_.end());
        at_ = part_.size();
        return status;
    }

private:
    static constexpr std::size_t part_rows = 256;
    const MvccStore &store_;
    const MvccTransaction &tx_;
    std::string prefix_;
    const std::set<std::string> *only_;
    std::set<std::string>::const_iterator next_{};
    std::vector<std::string> parts_;
    const std::string *after_, *last_;
    std::size_t next_part_ = 0;
    bool new_part_ = false;
    std::vector<MvccRow> part_;
    std::size_t at_ = 0;
    bool end_ = false;
};

} // namespace

namespace {

bool passes(const ColumnScan &scan, const std::vector<Value> &cells) {
    return scan.filters == nullptr ||
           std::all_of(scan.filters->begin(), scan.filters->end(), [&](const auto &filter) { return filter(cells[filter.column]); });
}

// What the wanted IDs start with. Empty: all of them
Status wanted_partitions(const MvccStore &store, const MvccTransaction &tx, const framework::TableSchema &table, const ColumnScan &scan,
                         std::optional<std::vector<std::string>> &out) {
    if (scan.partition != nullptr) {
        out.emplace().push_back(*scan.partition);
        return Status::Ok();
    }
    const bool filtered = scan.filters != nullptr && !scan.filters->empty();
    if (!filtered && scan.among == nullptr) return Status::Ok();
    Partitioning partitions;
    const auto status = filtered ? sql_partitions::load(store, tx, table, partitions) : Status::Ok();
    if (status.ok() && filtered) out = partitions.prefixes(*scan.filters);
    if (scan.among != nullptr) out = sql_partitions::only_among(std::move(out), scan.among);
    return status;
}

// Some rows of a block, with changed rows between them
class BlockColumns final : public batches::Columns {
public:
    // places: rows of the block, and behind them those of changed. Empty: all rows of the block
    BlockColumns(const BlockReader &reader, const framework::TableSchema &table, std::size_t block_rows, const std::vector<std::vector<Value>> &changed,
                 const std::vector<std::uint32_t> &places)
        : reader_(reader), table_(table), block_rows_(block_rows), changed_(changed), places_(places) {}

    bool load(std::size_t column, batches::Vector &out) override {
        using batches::Kind;
        const auto rows = places_.empty() ? block_rows_ : places_.size();
        if (!reader_.loaded(column)) {
            out.start(Kind::Null, rows);
            return true;
        }
        batches::Vector all;
        reader_.column(column).read(places_.empty() ? out : all);
        if (places_.empty()) return true;
        if (!changed_.empty() && all.kind == Kind::Null) {
            const auto type = table_.columns[column].type;
            all.start(type == ColumnType::INT64 ? Kind::Whole : type == ColumnType::DOUBLE ? Kind::Real : type == ColumnType::BOOL ? Kind::Bool : Kind::Text, block_rows_);
            all.nulls.assign(block_rows_, 1U);
        }
        for (const auto &cells : changed_) {
            const auto &value = cells[column];
            const bool null = value.index() == 0U;
            if (null && all.nulls.empty()) all.nulls.assign(all.rows, 0U);
            if (!all.nulls.empty()) all.nulls.push_back(null ? 1U : 0U);
            ++all.rows;
            switch (all.kind) {
            case Kind::Bool: all.truth.push_back(!null && std::get<bool>(value) ? 1U : 0U); break;
            case Kind::Whole: all.whole.push_back(null ? 0 : std::get<std::int64_t>(value)); break;
            case Kind::Real: all.real.push_back(null ? 0.0 : std::get<double>(value)); break;
            default: all.text.push_back(null ? std::string_view{} : std::string_view(std::get<std::string>(value)));
            }
        }
        batches::gather(all, places_, out);
        return true;
    }
    Value at(std::size_t column, std::size_t row) override {
        const std::size_t place = places_.empty() ? row : places_[row];
        if (place >= block_rows_) return changed_[place - block_rows_][column];
        return reader_.loaded(column) ? reader_.column(column).at(place) : Value{};
    }

private:
    const BlockReader &reader_;
    const framework::TableSchema &table_;
    std::size_t block_rows_;
    const std::vector<std::vector<Value>> &changed_;
    const std::vector<std::uint32_t> &places_;
};

// Rows of blocks that follow each other, and the changes in the range of IDs that belongs to them
Status scan_blocks(const MvccStore &store, const MvccTransaction &tx, const framework::TableSchema &table, ColumnScan &scan,
                   const std::optional<std::vector<std::string>> &parts, std::span<const Block> blocks,
                   const std::pair<const std::string *, const std::string *> &range, const ColumnStore::Visitor &visit,
                   const ColumnStore::BatchVisitor &visit_batch = {}) {
    bool done = false;
    std::vector<std::vector<Value>> waiting; // Changed rows for the next batch
    const auto send = [&]() -> Status {
        if (waiting.empty()) return Status::Ok();
        batches::RowColumns columns(waiting.data(), waiting.size());
        batches::Batch batch(columns, table.columns.size(), waiting.size());
        const auto sent = visit_batch(batch);
        waiting.clear();
        return sent;
    };
    constexpr std::size_t batch_rows = 1024U;
    auto status = Status::Ok();
    Deltas deltas(store, tx, table.table_id, scan.only, parts ? *parts : std::vector<std::string>{std::string{}}, range);
    const auto show_delta = [&](const MvccRow &row) -> Status {
        std::vector<Value> cells;
        bool deleted = false;
        if (!ColumnStore::decode_delta(row.value, table, cells, deleted)) return error(UGARIT_ERR_CORRUPTION, "Invalid column delta row");
        ++scan.rows_read;
        if (deleted || !passes(scan, cells)) return statement_limits.check();
        if (!visit_batch) return visit(row.key, std::move(cells), done);
        waiting.push_back(std::move(cells));
        return waiting.size() < batch_rows ? Status::Ok() : send();
    };
    // The changes before an ID, or all of them
    const auto show_deltas = [&](const std::string *until) -> Status {
        const MvccRow *delta = nullptr;
        while (!done) {
            auto st = deltas.peek(delta);
            if (!st.ok() || delta == nullptr || (until != nullptr && delta->key >= *until)) return st;
            st = show_delta(*delta);
            if (!st.ok()) return st;
            deltas.pop();
        }
        return Status::Ok();
    };

    for (const auto &block : blocks) {
        if (parts && std::none_of(parts->begin(), parts->end(), [&](const auto &part) { return block.first.starts_with(part); })) {
            ++scan.blocks;
            ++scan.blocks_skipped;
            continue;
        }
        MemoryHold held; // Not a MemoryScope, because visit may keep rows.
        status = show_deltas(&block.first);
        if (!status.ok() || done) return status;
        status = statement_limits.check_now();
        if (!status.ok()) return status;
        std::vector<MvccRow> changed;
        for (const MvccRow *delta = nullptr;; deltas.pop()) {
            status = deltas.peek(delta);
            if (!status.ok()) return status;
            if (delta == nullptr || delta->key > block.last) break;
            status = held.add(delta->value.size());
            if (!status.ok()) return status;
            changed.push_back(*delta);
        }

        BlockReader reader(store, tx, table, block);
        std::vector<std::uint8_t> keep;
        ++scan.blocks;
        bool read = scan.filters == nullptr || std::all_of(scan.filters->begin(), scan.filters->end(), [&](const auto &filter) {
            return block.columns[filter.column].may_pass(filter);
        });
        if (read && scan.only != nullptr) {
            const auto from = scan.only->lower_bound(block.first);
            read = from != scan.only->end() && *from <= block.last;
            if (read) {
                status = reader.load_ids();
                if (!status.ok()) return status;
                keep.assign(block.rows, 0U);
                for (auto it = from; it != scan.only->end() && *it <= block.last; ++it) {
                    if (const auto row = reader.find(*it)) {
                        keep[*row] = 1U;
                        ++scan.rows_read;
                    }
                }
            }
        } else if (read) {
            keep.assign(block.rows, 1U);
            scan.rows_read += block.rows;
        }
        if (!read) ++scan.blocks_skipped;
        const auto any = [&] { return std::find(keep.begin(), keep.end(), 1U) != keep.end(); };
        if (read && scan.filters != nullptr) {
            for (const auto &filter : *scan.filters) {
                if (!any()) break;
                status = reader.load(filter.column);
                if (!status.ok()) return status;
                reader.column(filter.column).filter(filter, keep);
            }
        }
        if (read && any()) {
            status = reader.load_all(scan.columns);
            if (status.ok() && (scan.ids || !changed.empty())) status = reader.load_ids();
            if (!status.ok()) return status;
            for (const auto &row : changed) {
                if (const auto at = reader.find(row.key)) keep[*at] = 0U;
            }
        } else {
            keep.clear();
        }
        if (visit_batch && !keep.empty()) {
            status = send();
            if (!status.ok()) return status;
            std::vector<std::vector<Value>> rows;
            std::vector<std::uint32_t> places;
            const auto kept = static_cast<std::size_t>(batches::count_used(keep.data(), keep.size()));
            if (!changed.empty() || kept < block.rows / 4U) {
                std::size_t row = 0;
                const auto up_to = [&](std::size_t end) {
                    for (; row < end; ++row) {
                        if (keep[row] != 0U) places.push_back(static_cast<std::uint32_t>(row));
                    }
                };
                for (const auto &change : changed) {
                    bool found = false, deleted = false;
                    const auto place = reader.place_of(change.key, found);
                    up_to(place);
                    std::vector<Value> cells;
                    if (!ColumnStore::decode_delta(change.value, table, cells, deleted)) return error(UGARIT_ERR_CORRUPTION, "Invalid column delta row");
                    ++scan.rows_read;
                    if (deleted || !passes(scan, cells)) continue;
                    places.push_back(static_cast<std::uint32_t>(block.rows + rows.size()));
                    rows.push_back(std::move(cells));
                }
                up_to(block.rows);
                if (places.empty()) continue;
            }
            BlockColumns columns(reader, table, block.rows, rows, places);
            batches::Batch batch(columns, table.columns.size(), places.empty() ? block.rows : places.size());
            if (places.empty()) batch.on = keep;
            status = visit_batch(batch);
            if (!status.ok()) return status;
            continue;
        }
        auto next = changed.begin();
        for (std::size_t row = 0; row < keep.size() && !done; ++row) {
            if (keep[row] == 0U) continue;
            const auto id = scan.ids || !changed.empty() ? reader.id(row) : std::string{};
            for (; next != changed.end() && next->key < id && !done; ++next) {
                status = show_delta(*next);
                if (!status.ok()) return status;
            }
            if (done) break;
            status = visit(id, reader.row(row), done);
            if (!status.ok()) return status;
        }
        for (; next != changed.end() && !done; ++next) {
            status = show_delta(*next);
            if (!status.ok()) return status;
        }
        if (done) return Status::Ok();
    }
    status = show_deltas(nullptr);
    return status.ok() ? send() : status;
}

struct Parts final : ColumnParts {
    Directory directory;
    std::optional<std::vector<std::string>> partitions;
    std::uint64_t count = 0;
    std::atomic<std::size_t> next = 0; // Block. The changes behind the last one are a part too.
    // Without blocks, some hundred changed rows are a part.
    std::mutex mu;
    std::unique_ptr<Deltas> deltas;
    std::uint64_t number = 0;

    [[nodiscard]] std::uint64_t rows() const override { return count; }
};

} // namespace

Status ColumnStore::scan(const framework::MvccTransaction &tx, const framework::TableSchema &table, ColumnScan &scan,
                         const Visitor &visit) const {
    Directory directory;
    auto status = load_directory(store_, tx, table, directory);
    if (!status.ok()) return status;
    std::optional<std::vector<std::string>> partitions;
    status = wanted_partitions(store_, tx, table, scan, partitions);
    if (!status.ok()) return status;
    if (directory.has_blocks) return scan_blocks(store_, tx, table, scan, partitions, directory.blocks, {}, visit);
    bool done = false;
    std::map<std::string, std::vector<Value>> rows;
    status = read_old_rows(tx, table, rows);
    for (auto it = rows.begin(); it != rows.end() && status.ok() && !done; ++it) {
        if (scan.only != nullptr && !scan.only->contains(it->first)) continue;
        ++scan.rows_read;
        if (passes(scan, it->second)) status = visit(it->first, std::move(it->second), done);
    }
    return status;
}

Status ColumnStore::divide(const framework::MvccTransaction &tx, const framework::TableSchema &table, const ColumnScan &scan,
                           std::unique_ptr<ColumnParts> &out) const {
    out.reset();
    auto parts = std::make_unique<Parts>();
    auto status = load_directory(store_, tx, table, parts->directory);
    if (status.ok()) status = wanted_partitions(store_, tx, table, scan, parts->partitions);
    if (!status.ok() || !parts->directory.has_blocks || scan.only != nullptr) return status;
    for (const auto &block : parts->directory.blocks) parts->count += block.rows;
    if (parts->directory.blocks.empty()) {
        const auto prefixes = parts->partitions ? *parts->partitions : std::vector<std::string>{std::string{}};
        parts->deltas = std::make_unique<Deltas>(store_, tx, table.table_id, nullptr, prefixes);
        parts->count = std::numeric_limits<std::uint64_t>::max();
    }
    out = std::move(parts);
    return status;
}

Status ColumnStore::scan_part(const framework::MvccTransaction &tx, const framework::TableSchema &table, ColumnScan &scan, ColumnParts &divided,
                              bool &more, std::optional<std::uint64_t> &part, const BatchVisitor &visit,
                              const std::function<void(std::uint64_t number)> &begin) const {
    auto &parts = static_cast<Parts &>(divided);
    const auto &blocks = parts.directory.blocks;
    if (!parts.deltas) {
        const auto number = parts.next++;
        more = number < blocks.size();
        if (number > blocks.size()) return Status::Ok();
        begin(part.emplace(number));
        const std::pair range{number == 0U ? nullptr : &blocks[number - 1U].last, more ? &blocks[number].last : nullptr};
        const auto own = more ? std::span<const Block>(blocks).subspan(number, 1U) : std::span<const Block>{};
        return scan_blocks(store_, tx, table, scan, parts.partitions, own, range, {}, visit);
    }
    std::vector<MvccRow> rows;
    std::uint64_t number = 0;
    {
        const std::lock_guard lock(parts.mu);
        number = parts.number++;
        const auto status = parts.deltas->take(rows);
        if (!status.ok()) return status;
    }
    more = !rows.empty();
    begin(part.emplace(number));
    std::vector<std::vector<Value>> found;
    for (const auto &row : rows) {
        std::vector<Value> cells;
        bool deleted = false;
        if (!decode_delta(row.value, table, cells, deleted)) return error(UGARIT_ERR_CORRUPTION, "Invalid column delta row");
        ++scan.rows_read;
        if (!deleted && passes(scan, cells)) found.push_back(std::move(cells));
    }
    const auto status = statement_limits.check_now();
    if (!status.ok() || found.empty()) return status;
    batches::RowColumns columns(found.data(), found.size());
    batches::Batch batch(columns, table.columns.size(), found.size());
    return visit(batch);
}

Status ColumnStore::describe(const framework::MvccTransaction &tx, const framework::TableSchema &table, std::vector<ColumnUse> &out) const {
    out.assign(table.columns.size(), {});
    Directory directory;
    const auto status = load_directory(store_, tx, table, directory);
    if (!status.ok()) return status;
    for (std::size_t c = 0; c < out.size(); ++c) {
        std::set<column_blocks::Encoding> methods;
        for (const auto &block : directory.blocks) {
            const auto &info = block.columns[c];
            ++out[c].blocks;
            out[c].rows += block.rows;
            out[c].bytes += info.bytes;
            out[c].raw_bytes += info.raw_bytes;
            methods.insert(info.encoding);
        }
        for (const auto method : methods) out[c].methods += (out[c].methods.empty() ? "" : ", ") + std::string(column_blocks::name_of(method));
    }
    return status;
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

Status ColumnStore::put_index_entry(framework::MvccTransaction &tx,
                                    std::uint64_t table_id,
                                    const framework::IndexDef &,
                                    std::string_view physical_name,
                                    const sql::Value &cell_value,
                                    std::string_view row_id) {
    if (std::holds_alternative<std::monostate>(cell_value)) return Status::Ok();
    return store_.put(tx, col_idx_prefix(table_id, physical_name) + column_index_value(cell_value) + "/" + std::string(row_id), {});
}

Status ColumnStore::erase_index_entry(framework::MvccTransaction &tx,
                                      std::uint64_t table_id,
                                      const framework::IndexDef &,
                                      std::string_view physical_name,
                                      const sql::Value &cell_value,
                                      std::string_view row_id) {
    if (std::holds_alternative<std::monostate>(cell_value)) return Status::Ok();
    const auto prefix = col_idx_prefix(table_id, physical_name);
    const auto value = column_index_value(cell_value);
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
    const auto value = column_index_value(cell_value);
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
                const std::set<std::string> only{row_id};
                status = export_rows(tx, table, rows, &only);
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
    Partitioning partitions;
    auto part_status = sql_partitions::load(store_, tx, table, partitions);
    if (!part_status.ok()) return part_status;

    for (const auto &values : query.rows) {
        std::vector<Value> row(columns.size());
        for (std::size_t i = 0; i < query.columns.size(); ++i) row[query.columns[i]] = values[i].value;

        std::string row_id;
        part_status = partitions.place(row, row_id);
        if (!part_status.ok()) return part_status;
        row_id += pk_col ? pk_value_to_row_id(row[*pk_col]) : encode_row_id_random();

        if (partitions.keyed()) {
            part_status = partitions.add_key(store_, tx, row_id);
            if (!part_status.ok()) return part_status;
        } else if (pk_col) {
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

        if (pk_col && !partitions.keyed()) {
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
        Partitioning partitions;
        auto status = sql_partitions::load(store_, tx, table, partitions);
        if (!status.ok()) return status;
        if (partitions.keyed()) {
            known = true;
            return partitions.find_key(store_, tx, id, row_id);
        }
        bool found = false;
        Bytes ignored;
        status = store_.get(tx, col_pk_prefix(table.table_id) + id, &found, &ignored);
        if (!status.ok()) return status;
        known = true;
        if (found) row_id = std::move(id);
        return Status::Ok();
    }
    const auto encoded = column_index_value(value);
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
    std::vector<std::pair<std::string, std::vector<Value>>> updates;
    auto status = find_matches(tx, table, query, [&](const std::string &row_id, std::vector<Value> &&cells) {
        for (const auto &assignment : query.assignments) cells[assignment.column_index] = assignment.value;
        const auto bytes = row_bytes(cells);
        updates.emplace_back(row_id, std::move(cells));
        return statement_limits.charge(bytes);
    });
    std::size_t affected = 0;
    if (status.ok()) status = update_rows_by_id(tx, table, updates, affected);
    if (status.ok()) out = sql::QueryResult{{}, {}, affected};
    return status;
}

Status ColumnStore::delete_rows(framework::MvccTransaction &tx,
                                const framework::TableSchema &table,
                                const sql::BoundMutation &query,
                                sql::QueryResult &out) {
    std::vector<std::string> row_ids;
    auto status = find_matches(tx, table, query, [&](const std::string &row_id, std::vector<Value> &&) {
        row_ids.push_back(row_id);
        return statement_limits.charge(sizeof(std::string) + row_id.size());
    });
    std::size_t affected = 0;
    if (status.ok()) status = delete_row_ids(tx, table, row_ids, affected);
    if (status.ok()) out = sql::QueryResult{{}, {}, affected};
    return status;
}

// The rows that a simple UPDATE or DELETE changes
Status ColumnStore::find_matches(const framework::MvccTransaction &tx, const framework::TableSchema &table, const sql::BoundMutation &query,
                                 const std::function<Status(const std::string &, std::vector<Value> &&)> &visit) const {
    if (query.limit == 0U) return Status::Ok();
    std::vector<sql_planner::Filter> filters;
    if (query.where && query.where->op == sql::PredicateOp::Equal) {
        filters.push_back({query.where->column_index, sql::BinaryOp::Eq, query.where->operand.value});
    }
    ColumnScan scan;
    scan.filters = &filters;
    std::size_t found = 0;
    return this->scan(tx, table, scan, [&](const std::string &row_id, std::vector<Value> &&cells, bool &done) {
        if (query.where && !sql_storage::matches(*query.where, cells[query.where->column_index])) return Status::Ok();
        done = query.limit == ++found;
        return visit(row_id, std::move(cells));
    });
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
    const std::set<std::string> only(row_ids.begin(), row_ids.end());
    status = export_rows(tx, table, visible_rows, &only);
    if (!status.ok()) return status;
    const auto pk_col = find_pk_column(table);
    Partitioning partitions;
    status = sql_partitions::load(store_, tx, table, partitions);
    if (!status.ok()) return status;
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
            status = partitions.keyed() ? partitions.erase_key(store_, tx, row_id) : store_.del(tx, col_pk_prefix(table.table_id) + row_id);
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
    std::set<std::string> only;
    for (const auto &update : updates) only.insert(update.first);
    status = export_rows(tx, table, visible_rows, &only);
    if (!status.ok()) return status;
    const auto pk_col = find_pk_column(table);
    Partitioning partitions;
    status = sql_partitions::load(store_, tx, table, partitions);
    if (!status.ok()) return status;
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
        std::string next_id;
        status = partitions.place(it->second, next, row_id, next_id);
        if (!status.ok()) return status;
        const bool new_key = pk_col && next[*pk_col] != it->second[*pk_col];
        next_id += new_key ? pk_value_to_row_id(next[*pk_col]) : row_id.substr(next_id.size());
        changes.push_back({row_id, it->second, next, std::move(next_id)});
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
        status = partitions.keyed() ? partitions.erase_key(store_, tx, change.row_id)
                                    : store_.del(tx, col_pk_prefix(table.table_id) + change.row_id);
        if (!status.ok()) return status;
    }
    for (const auto &change : changes) {
        const bool moves = change.new_row_id != change.row_id;
        if (moves) {
            if (partitions.keyed()) {
                status = partitions.add_key(store_, tx, change.new_row_id);
            } else {
                const std::string pk_key = col_pk_prefix(table.table_id) + change.new_row_id;
                bool exists = false;
                Bytes ignored;
                status = store_.get(tx, pk_key, &exists, &ignored);
                if (!status.ok()) return status;
                if (exists) return error(UGARIT_ERR_ALREADY_EXISTS, "Duplicate primary key in " + table.name);
                status = store_.put(tx, pk_key, {});
            }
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

Status ColumnStore::has_changes(const framework::MvccTransaction &tx, const framework::TableSchema &table, bool &out_changed) const {
    out_changed = true;
    Directory directory;
    auto status = load_directory(store_, tx, table, directory);
    if (!status.ok() || (!directory.has_blocks && store_.pages())) return status;
    std::vector<MvccRow> first;
    status = store_.scan_prefix_page(tx, delta_prefix(table.table_id), {}, 1U, &first);
    out_changed = !first.empty();
    return status;
}

Status ColumnStore::count_changes(const framework::MvccTransaction &tx, const framework::TableSchema &table, std::size_t limit,
                                  std::size_t &out_changes, std::uint64_t &out_rows) const {
    out_changes = 0;
    out_rows = 0;
    Directory directory;
    auto status = load_directory(store_, tx, table, directory);
    if (!status.ok()) return status;
    for (const auto &block : directory.blocks) out_rows += block.rows;
    limit = std::max<std::size_t>(limit, static_cast<std::size_t>(out_rows / 10U));
    const auto prefix = delta_prefix(table.table_id);
    std::string after;
    while (out_changes < limit) {
        std::vector<MvccRow> page;
        status = store_.scan_prefix_page(tx, prefix, after, 256U, &page);
        if (!status.ok() || page.empty()) return status;
        out_changes += page.size();
        after = std::move(page.back().key);
    }
    return status;
}

namespace {

// Writes rows that come in order into new blocks.
class BlockWriter {
public:
    // Each block holds rows of one partition. number_bytes: the length of its number in the IDs
    BlockWriter(MvccStore &store, MvccTransaction &tx, const framework::TableSchema &table, Directory &directory, std::size_t number_bytes)
        : store_(store), tx_(tx), table_(table), directory_(directory), number_bytes_(number_bytes) {}

    Status add(std::string id, std::vector<Value> cells) {
        if (!rows_.empty() && id.compare(0U, number_bytes_, rows_.back().first, 0U, number_bytes_) != 0) {
            const auto status = close();
            if (!status.ok()) return status;
        }
        bytes_ += id.size() + row_bytes(cells);
        rows_.emplace_back(std::move(id), std::move(cells));
        // The last block takes some more, so that no small one follows it.
        return rows_.size() < 2U * block_rows + few_rows && bytes_ < 2U * block_bytes ? Status::Ok() : write(block_rows);
    }
    [[nodiscard]] bool empty() const { return rows_.empty(); }
    [[nodiscard]] bool small() const { return rows_.size() < few_rows && bytes_ < block_bytes / 4U; }
    Status close() {
        while (!rows_.empty()) {
            const auto status = write(rows_.size() <= block_rows + few_rows ? rows_.size() : std::min(block_rows, (rows_.size() + 1U) / 2U));
            if (!status.ok()) return status;
        }
        return Status::Ok();
    }

private:
    Status write(std::size_t wanted) {
        std::size_t count = 0, bytes = 0;
        bool whole_ids = true;
        while (count < wanted && (count == 0U || bytes < block_bytes)) {
            const auto &[id, cells] = rows_[count++];
            bytes += id.size() + row_bytes(cells);
            whole_ids = whole_ids && id.size() == number_bytes_ + 8U;
        }
        Block block;
        block.number = directory_.next_block++;
        block.rows = static_cast<std::uint32_t>(count);
        block.whole_ids = whole_ids;
        block.placed = number_bytes_ != 0U;
        block.first = rows_.front().first;
        block.last = rows_[count - 1U].first;
        block.columns.resize(table_.columns.size());
        std::vector<Value> values(count);
        for (std::size_t c = 0; c <= table_.columns.size(); ++c) {
            const bool ids = c == table_.columns.size();
            for (std::size_t i = 0; i < count; ++i) {
                auto &[id, cells] = rows_[i];
                if (!ids) values[i] = std::move(cells[c]);
                else if (whole_ids) values[i] = id_number(std::string_view(id).substr(number_bytes_));
                else values[i] = id;
            }
            ChunkInfo info;
            const auto type = !ids ? table_.columns[c].type : whole_ids ? ColumnType::INT64 : ColumnType::BLOB;
            const auto status = store_.put(tx_, chunk_key(table_.table_id, block, c), column_blocks::encode(values, type, info));
            if (!status.ok()) return status;
            if (ids) block.id_bytes = info.bytes;
            else block.columns[c] = std::move(info);
        }
        rows_.erase(rows_.begin(), rows_.begin() + static_cast<std::ptrdiff_t>(count));
        bytes_ -= std::min(bytes_, bytes);
        directory_.blocks.push_back(std::move(block));
        return Status::Ok();
    }

    MvccStore &store_;
    MvccTransaction &tx_;
    const framework::TableSchema &table_;
    Directory &directory_;
    std::size_t number_bytes_;
    std::vector<std::pair<std::string, std::vector<Value>>> rows_;
    std::size_t bytes_ = 0;
};

} // namespace

namespace {

// Makes next the merged part of the table. data is what it is stored as.
Status publish(MvccStore &store, MvccTransaction &tx, const framework::TableSchema &table, std::uint64_t old_generation,
               const Directory &next, const Bytes &data) {
    if (old_generation != 0U) {
        const auto status = store.del(tx, segment_root(table.table_id) + std::to_string(old_generation));
        if (!status.ok()) return status;
    }
    const auto status = store.put(tx, segment_root(table.table_id) + std::to_string(next.generation), data);
    if (!status.ok()) return status;
    Bytes active{'U', 'G', 'C', 'G', next.has_blocks ? std::uint8_t{2} : std::uint8_t{1}};
    append_u64(active, next.generation);
    return store.put(tx, generation_key(table.table_id), active);
}

} // namespace

Status ColumnStore::merge_table(framework::MvccTransaction &tx,
                                const framework::TableSchema &table) {
    auto status = guard_table(tx, table);
    if (!status.ok()) return status;
    Directory old;
    status = load_directory(store_, tx, table, old);
    if (!status.ok()) return status;
    if (old.generation == std::numeric_limits<std::uint64_t>::max()) return error(UGARIT_ERR_LIMIT_EXCEEDED, "UGCM generation exhausted");
    std::vector<MvccRow> deltas;
    status = store_.scan_prefix(tx, delta_prefix(table.table_id), &deltas);
    if (!status.ok()) return status;

    Partitioning partitions;
    status = sql_partitions::load(store_, tx, table, partitions);
    if (!status.ok()) return status;
    const std::size_t number_bytes = partitions.split() ? sql_partitions::number_bytes : 0U;

    Directory next;
    next.generation = old.generation + 1U;
    next.next_block = old.next_block;
    // An older version can still open a database without pages, so its tables keep the old form.
    next.has_blocks = store_.pages() != nullptr;
    Bytes merged;
    if (old.has_blocks && next.has_blocks) {
        BlockWriter writer(store_, tx, table, next, number_bytes);
        auto delta = deltas.begin();
        const auto add_delta = [&]() -> Status {
            const auto row_id = delta->key.substr(delta_prefix(table.table_id).size());
            std::vector<Value> cells;
            bool deleted = false;
            if (!decode_delta(delta->value, table, cells, deleted)) return error(UGARIT_ERR_CORRUPTION, "Invalid column delta row");
            ++delta;
            return deleted ? store_.del(tx, col_exist_prefix(table.table_id) + row_id) : writer.add(row_id, std::move(cells));
        };
        const auto prefix = delta_prefix(table.table_id);
        for (std::size_t b = 0; b < old.blocks.size(); ++b) {
            const auto &block = old.blocks[b];
            const auto before = [&](std::string_view id) { return delta != deltas.end() && std::string_view(delta->key).substr(prefix.size()) < id; };
            const auto number = std::string_view(block.first).substr(0U, number_bytes);
            if (number_bytes > 0U && (b == 0U || !old.blocks[b - 1U].first.starts_with(number))) { // The first block of a partition
                while (before(number)) {
                    status = add_delta();
                    if (!status.ok()) return status;
                }
                status = writer.close();
                if (!status.ok()) return status;
            }
            const bool last = b + 1U == old.blocks.size() || !old.blocks[b + 1U].first.starts_with(number);
            // Whether the next change belongs to this block
            const auto here = [&] {
                if (!last) return before(old.blocks[b + 1U].first);
                return delta != deltas.end() && std::string_view(delta->key).substr(prefix.size()).starts_with(number);
            };
            if (writer.empty() && !here() && block.placed == (number_bytes != 0U)) {
                next.blocks.push_back(block);
                continue;
            }
            BlockReader reader(store_, tx, table, block);
            status = reader.load_all(nullptr);
            if (status.ok()) status = reader.load_ids();
            if (!status.ok()) return status;
            for (std::size_t row = 0; row < block.rows; ++row) {
                auto id = reader.id(row);
                while (before(id)) {
                    status = add_delta();
                    if (!status.ok()) return status;
                }
                const bool replaced = delta != deltas.end() && std::string_view(delta->key).substr(prefix.size()) == id;
                status = replaced ? add_delta() : writer.add(std::move(id), reader.row(row));
                if (!status.ok()) return status;
            }
            while (here()) {
                status = add_delta();
                if (!status.ok()) return status;
            }
            for (std::size_t c = 0; c <= table.columns.size(); ++c) {
                status = store_.del(tx, chunk_key(table.table_id, block, c));
                if (!status.ok()) return status;
            }
            if (!writer.small()) {
                status = writer.close();
                if (!status.ok()) return status;
            }
        }
        while (delta != deltas.end()) {
            status = add_delta();
            if (!status.ok()) return status;
        }
        status = writer.close();
        if (!status.ok()) return status;
        merged = encode_directory(next, table.columns.size());
    } else {
        std::map<std::string, std::vector<Value>> rows;
        status = export_rows(tx, table, rows);
        if (!status.ok()) return status;
        const auto exist_prefix = col_exist_prefix(table.table_id);
        std::vector<MvccRow> entries;
        status = store_.scan_prefix(tx, exist_prefix, &entries);
        if (!status.ok()) return status;
        for (const auto &entry : entries) {
            if (rows.contains(entry.key.substr(exist_prefix.size()))) continue;
            status = store_.del(tx, entry.key);
            if (!status.ok()) return status;
        }
        if (next.has_blocks) {
            BlockWriter writer(store_, tx, table, next, number_bytes);
            for (auto &[row_id, cells] : rows) {
                status = writer.add(row_id, std::move(cells));
                if (!status.ok()) return status;
            }
            status = writer.close();
            if (!status.ok()) return status;
            merged = encode_directory(next, table.columns.size());
        } else {
            merged.assign(segment_magic.begin(), segment_magic.end());
            merged.push_back(1);
            append_u64(merged, rows.size());
            for (const auto &[row_id, cells] : rows) {
                append_bytes(merged, Bytes(row_id.begin(), row_id.end()));
                for (std::size_t i = 0; i < cells.size(); ++i) append_bytes(merged, encode_value(cells[i], table.columns[i]));
            }
            append_u64(merged, checksum(merged, merged.size()));
        }
        status = store_.scan_prefix(tx, "__col/" + std::to_string(table.table_id) + "/", &entries);
        if (!status.ok()) return status;
        for (const auto &entry : entries) {
            status = store_.del(tx, entry.key);
            if (!status.ok()) return status;
        }
    }
    for (const auto &delta : deltas) {
        status = store_.del(tx, delta.key);
        if (!status.ok()) return status;
    }
    return publish(store_, tx, table, old.generation, next, merged);
}

Status ColumnStore::place_blocks(framework::MvccTransaction &tx, const framework::TableSchema &table) {
    Directory directory;
    const auto status = load_directory(store_, tx, table, directory);
    if (!status.ok() || (directory.has_blocks && std::all_of(directory.blocks.begin(), directory.blocks.end(), [](const auto &block) { return block.placed; }))) return status;
    return merge_table(tx, table);
}

Status ColumnStore::drop_partition(framework::MvccTransaction &tx, const framework::TableSchema &table, const std::string &partition,
                                   const Visitor &visit) {
    auto status = guard_table(tx, table);
    if (!status.ok()) return status;
    std::vector<IndexedColumn> indexes;
    status = load_write_indexes(store_, tx, table, indexes);
    if (!status.ok()) return status;
    Partitioning partitions;
    status = sql_partitions::load(store_, tx, table, partitions);
    if (!status.ok()) return status;
    ColumnScan rows;
    rows.partition = &partition;
    status = scan(tx, table, rows, [&](const std::string &row_id, std::vector<Value> &&cells, bool &done) {
        for (const auto &index : indexes) {
            const auto st = erase_index_entry(tx, table.table_id, index.index, index.physical_name, cells[index.column], row_id);
            if (!st.ok()) return st;
        }
        const auto st = partitions.keyed() ? partitions.erase_key(store_, tx, row_id) : Status::Ok();
        return st.ok() ? visit(row_id, std::move(cells), done) : st;
    });
    if (!status.ok()) return status;

    Directory old;
    status = load_directory(store_, tx, table, old);
    if (!status.ok()) return status;
    Directory next = old;
    std::erase_if(next.blocks, [&](const Block &block) { return block.first.starts_with(partition); });
    if (next.blocks.size() != old.blocks.size()) {
        for (const auto &block : old.blocks) {
            if (!block.first.starts_with(partition)) continue;
            for (std::size_t c = 0; c <= table.columns.size(); ++c) {
                status = store_.del(tx, chunk_key(table.table_id, block, c));
                if (!status.ok()) return status;
            }
        }
        next.generation = old.generation + 1U;
        status = publish(store_, tx, table, old.generation, next, encode_directory(next, table.columns.size()));
        if (!status.ok()) return status;
    }
    for (const auto &root : {delta_prefix(table.table_id), col_exist_prefix(table.table_id)}) {
        bool done = false;
        status = sql_storage::visit_prefix(store_, tx, root + partition, done, [&](MvccRow &&entry, bool &) { return store_.del(tx, entry.key); });
        if (!status.ok()) return status;
    }
    return Status::Ok();
}

Status ColumnStore::export_rows(const framework::MvccTransaction &tx,
                                const framework::TableSchema &table,
                                std::map<std::string, std::vector<Value>> &rows,
                                const std::set<std::string> *only) const {
    rows.clear();
    ColumnScan scan;
    scan.only = only;
    MemoryHold held; // The caller charges what it keeps.
    return this->scan(tx, table, scan, [&](const std::string &row_id, std::vector<Value> &&cells, bool &) {
        const auto bytes = row_bytes(cells);
        rows.emplace_hint(rows.end(), row_id, std::move(cells));
        return held.add(bytes);
    });
}

Status ColumnStore::import_rows(framework::MvccTransaction &tx,
                                const framework::TableSchema &table,
                                const std::map<std::string, std::vector<Value>> &rows,
                                const std::vector<ColumnIndexSpec> &indexes) {
    auto status = guard_table(tx, table);
    if (!status.ok()) return status;

    const auto pk_col = find_pk_column(table);
    const auto exist_prefix = col_exist_prefix(table.table_id);
    Partitioning partitions;
    status = sql_partitions::load(store_, tx, table, partitions);
    if (!status.ok()) return status;

    for (const auto &[row_id, cells] : rows) {
        if (cells.size() != table.columns.size()) {
            return error(UGARIT_ERR_CORRUPTION, "Converted row width mismatch");
        }
        if (partitions.keyed()) {
            status = partitions.add_key(store_, tx, row_id);
            if (!status.ok()) return status;
        } else if (pk_col) {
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

    ColumnScan all;
    const auto status = scan(tx, table, all, [&](const std::string &row_id, std::vector<Value> &&cells, bool &) {
        auto st = claim_unique_value(tx, table, index, physical_name, cells[ordinal]);
        if (st.ok()) st = put_index_entry(tx, table.table_id, index, physical_name, cells[ordinal], row_id);
        return st;
    });
    if (!status.ok()) return status;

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
