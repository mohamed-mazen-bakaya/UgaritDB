#pragma once

// Indexes on several columns, and hash, bitmap and full-text indexes. All of them are
// keys below __midx/<table>/<storage>/, and that key itself marks a complete index.
//   B-tree:    <values>[/<row>] -> row
//   Hash:      <hash of the values><row> -> row
//   Full text: w<word>\0<row> -> the numbers of the word in the text
//   Spatial:   <square>/<row> -> row, for the squares that cover a geometry
//   Bitmap:    v<value><block> -> one bit for each row, by its number
//              d<row> -> the value of a row that changed since the bitmaps were built
// All bitmap indexes of a table share the numbers of its rows, which have a storage of
// their own: <block> -> rows. Only building an index again gives new numbers, so
// writers of different rows never write the same key.

#include "geometry.hpp"
#include "sql_storage_helpers.hpp"
#include "sql_table_meta.hpp"
#include "text_search.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ugarit::dbms::sql_indexes {

using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;
using sql::Value;
using sql_storage::Bytes;

std::string root_of(std::uint64_t table_id, std::string_view storage);
std::string root_of(std::uint64_t table_id, const sql_meta::CompositeIndexMeta &index);
// What the entries of a hash index with these values start with, after the root
std::string hash_of(const std::vector<Value> &values);
// The first key behind all that start with prefix
std::string behind(std::string prefix);
std::string_view name_of(sql::IndexKind kind);

// An index of a table, also one on a single column that the catalog keeps
struct Target {
    std::string name;
    sql::IndexKind kind = sql::IndexKind::BTree;
    bool unique = false;
    text_search::Language language = text_search::Language::Simple;
    std::vector<std::size_t> columns;
    std::string storage;
    std::string root;
    bool in_catalog = false;
    bool columnar = false;
    std::string rows; // What the keys of the rows of a row table start with
};

// Empty when a column does not exist.
std::optional<Target> target_of(const framework::TableSchema &table, const sql_meta::CompositeIndexMeta &index);
Target target_of(const framework::TableSchema &table, const framework::IndexDef &index, std::string storage, bool columnar);

using Put = std::function<Status(std::string &&key, Bytes &&value)>;
// The entries of a row in any index but a bitmap. A row with a NULL has none.
Status entries(const Target &index, std::string_view row, const std::vector<Value> &cells, const Put &put);
// Empty for NULL
Bytes bitmap_value(const Value &value);

// ---- Bitmaps ----

inline constexpr std::uint32_t block_rows = 8192U;
using Block = std::array<std::uint64_t, block_rows / 64U>;

// Finds the numbers of rows and the rows of numbers. Fast when it is asked in order.
class RowNumbers {
public:
    RowNumbers(const MvccStore &store, const MvccTransaction &tx, std::string root) : store_(store), tx_(tx), root_(std::move(root)) {}

    [[nodiscard]] Status open();
    [[nodiscard]] Status find(std::string_view row, std::optional<std::uint64_t> &number);
    [[nodiscard]] Status row(std::uint64_t number, std::string &out);

private:
    [[nodiscard]] Status load(std::uint32_t block);

    const MvccStore &store_;
    const MvccTransaction &tx_;
    std::string root_;
    std::vector<std::string> firsts_; // Row of each block
    std::vector<std::string> rows_;
    std::uint32_t block_ = UINT32_MAX;
};

struct BitmapRows {
    std::map<std::uint32_t, Block> numbered;
    std::set<std::string> others; // Rows without a number

    void keep(const BitmapRows &also);
    void add(const BitmapRows &also);
};

Status read_bitmap(const MvccStore &store, const MvccTransaction &tx, const std::string &root, const Value &value,
                   RowNumbers &numbers, BitmapRows &out);
// The rows in the order of the table
Status rows_of(const BitmapRows &rows, RowNumbers &numbers, std::vector<std::string> &out);
// How many rows changed since the bitmaps were built, up to limit
Status count_changes(const MvccStore &store, const MvccTransaction &tx, const std::string &root, std::size_t limit, std::size_t &out);

// ---- Full text ----

// Rows that can match. A row whose text has one word very often can be too many.
Status find_text(const MvccStore &store, const MvccTransaction &tx, const std::string &root, const text_search::Query &query,
                 std::set<std::string> &out);

// ---- Geometry ----

// Rows whose geometry can meet what is searched.
Status find_geometry(const MvccStore &store, const MvccTransaction &tx, const std::string &root, const geometry::Search &search,
                     std::set<std::string> &out);

// ---- Building and checking ----

// Fills empty indexes from the rows of a table, which come in the order of the table.
class Builder {
public:
    // new_numbers: where the numbers of the rows go. Without it, bitmaps use known.
    Builder(MvccStore &store, std::vector<Target> indexes, std::optional<std::string> new_numbers, RowNumbers *known);

    // Writes to tx, which can be another one each time.
    [[nodiscard]] Status add(MvccTransaction &tx, const std::string &row, const std::vector<Value> &cells);
    // Also marks the indexes as complete, except those in the catalog.
    [[nodiscard]] Status finish(MvccTransaction &tx);
    [[nodiscard]] std::size_t bytes() const { return bytes_; }

private:
    [[nodiscard]] Status put(MvccTransaction &tx, const std::string &key, const Bytes &value);
    [[nodiscard]] Status claim(const MvccTransaction &tx, const Target &index, const std::string &key, std::size_t row_bytes);
    [[nodiscard]] Status write_block(MvccTransaction &tx);

    MvccStore &store_;
    std::vector<Target> indexes_;
    std::vector<std::map<std::string, Block>> bitmaps_; // Of the block that is being filled
    std::optional<std::string> new_numbers_;
    RowNumbers *known_;
    std::vector<std::string> firsts_;
    Bytes rows_;
    std::string last_;
    std::uint32_t block_ = 0;
    std::uint64_t count_ = 0;
    std::size_t bytes_ = 0;
};

struct Checked {
    std::uint64_t entries = 0;
    std::uint64_t missing = 0; // Entries that rows should have
    std::uint64_t extra = 0;   // Entries without such a row
    std::string error;         // Why it cannot be read

    [[nodiscard]] bool good() const { return missing == 0U && extra == 0U && error.empty(); }
};

// Compares an index with the rows, which visit_rows gives in the order of the table.
using VisitRow = std::function<Status(const std::string &row, const std::vector<Value> &cells)>;
Status check(const MvccStore &store, const MvccTransaction &tx, const Target &index, const std::string &numbers_root,
             const std::function<Status(const VisitRow &)> &visit_rows, Checked &out);

} // namespace ugarit::dbms::sql_indexes
