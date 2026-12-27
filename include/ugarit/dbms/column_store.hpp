#pragma once

#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/status.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms {

namespace sql_planner {
struct Filter;
}

// Tables that are stored by columns, in the MvccStore:
// - __colmeta/<table>/active -> the number and the version of the merged part
// - __colmain/<table>/<number> -> a list of its blocks, with the bounds of every column (version 2),
//   or all rows (version 1, in databases without pages)
// - __colmain/<table>/b<block>/<column> -> the values of one column in some thousand rows, compressed.
//   In a table with partitions, p<partition>/ comes before the block.
// - __coldelta/<table>/<row_id> -> a new or changed row, or a mark that it was deleted
// - __colexist/<table>/<row_id>, __colpk/<table>/<row_id> -> for locks and unique keys
// - A row ID in a table with partitions starts with the number of its partition, see sql_partitions.hpp
// - __colidx/<table>/<index>/<value>/<row_id> -> empty
// - __col/<table>/<column>/<row_id> -> a value, as versions before 1.0.0 stored it

struct ColumnIndexSpec {
    framework::IndexDef index;
    std::size_t column_index = 0;
    std::string physical_name;
};

// Which rows to read, and what that took
struct ColumnScan {
    const std::vector<sql_planner::Filter> *filters = nullptr; // Blocks that cannot match are not read.
    const std::set<std::string> *only = nullptr;               // Row IDs
    const std::string *partition = nullptr;                    // What the row IDs start with
    const std::vector<std::string> *among = nullptr;           // The same, for some partitions
    const std::vector<bool> *columns = nullptr;                // Those that visit gets, the others are NULL
    bool ids = true;                                           // Whether visit gets the row IDs
    std::uint64_t rows_read = 0;
    std::uint64_t blocks = 0;
    std::uint64_t blocks_skipped = 0;
};

namespace batches {
class Batch;
}

// The parts of a table that several threads read. Those with a higher number have higher row IDs.
class ColumnParts {
public:
    virtual ~ColumnParts() = default;
    [[nodiscard]] virtual std::uint64_t rows() const = 0; // At most, as far as it is known
};

// How the merged part of a column is stored
struct ColumnUse {
    std::uint64_t blocks = 0;
    std::uint64_t rows = 0;
    std::uint64_t bytes = 0;
    std::uint64_t raw_bytes = 0; // As a row table stores them
    std::string methods;
};

class ColumnStore {
public:
    using Visitor = std::function<framework::Status(const std::string &row_id, std::vector<sql::Value> &&cells, bool &done)>;

    explicit ColumnStore(framework::MvccStore &store, framework::Catalog &catalog);
    ~ColumnStore() = default;

    ColumnStore(const ColumnStore &) = delete;
    ColumnStore &operator=(const ColumnStore &) = delete;
    ColumnStore(ColumnStore &&) = delete;
    ColumnStore &operator=(ColumnStore &&) = delete;

    // INSERT multiple rows
    [[nodiscard]] framework::Status insert(framework::MvccTransaction &tx,
                                           const framework::TableSchema &table,
                                           const sql::BoundInsert &query,
                                           sql::QueryResult &out,
                                           std::vector<std::string> *out_row_ids = nullptr);

    // A foreign key guards the parent row it found; whoever deletes that row or
    // changes a referenced value locks it. The two then conflict.
    [[nodiscard]] framework::Status guard_row(framework::MvccTransaction &tx,
                                              const framework::TableSchema &table,
                                              std::string_view row_id);
    [[nodiscard]] framework::Status lock_row(framework::MvccTransaction &tx,
                                             const framework::TableSchema &table,
                                             std::string_view row_id);

    // Finds a row by its primary key or by an index on one column. known is
    // false when neither can answer and the table has to be read.
    [[nodiscard]] framework::Status find_row(const framework::MvccTransaction &tx,
                                             const framework::TableSchema &table,
                                             std::size_t column,
                                             const sql::Value &value,
                                             bool &known,
                                             std::optional<std::string> &row_id) const;

    [[nodiscard]] framework::Status has_row(const framework::MvccTransaction &tx,
                                            const framework::TableSchema &table,
                                            std::string_view row_id,
                                            bool &found) const;

    // UPDATE rows matching predicate
    [[nodiscard]] framework::Status update(framework::MvccTransaction &tx,
                                           const framework::TableSchema &table,
                                           const sql::BoundMutation &query,
                                           sql::QueryResult &out);

    // DELETE rows matching predicate
    [[nodiscard]] framework::Status delete_rows(framework::MvccTransaction &tx,
                                                const framework::TableSchema &table,
                                                const sql::BoundMutation &query,
                                                sql::QueryResult &out);

    // Mutate explicit row IDs (for expression-based UPDATE/DELETE)
    [[nodiscard]] framework::Status delete_row_ids(framework::MvccTransaction &tx,
                                                   const framework::TableSchema &table,
                                                   const std::vector<std::string> &row_ids,
                                                   std::size_t &out_affected);

    [[nodiscard]] framework::Status update_rows_by_id(
        framework::MvccTransaction &tx,
        const framework::TableSchema &table,
        const std::vector<std::pair<std::string, std::vector<sql::Value>>> &updates,
        std::size_t &out_affected);

    // Removes the rows whose IDs start with partition. Blocks of others stay as they are.
    [[nodiscard]] framework::Status drop_partition(framework::MvccTransaction &tx, const framework::TableSchema &table,
                                                   const std::string &partition, const Visitor &visit);

    // Create secondary index (backfill)
    [[nodiscard]] framework::Status create_index(framework::MvccTransaction &tx,
                                                 const framework::TableSchema &table,
                                                 const framework::IndexDef &index,
                                                 const std::string &physical_name);

    // Drop secondary index
    [[nodiscard]] framework::Status drop_index(framework::MvccTransaction &tx,
                                               const framework::TableSchema &table,
                                               const std::string &index_name,
                                               const std::string &physical_name);

    // Reclaim all storage for a dropped table (called from table_reclamation)
    [[nodiscard]] framework::Status reclaim_table(framework::MvccTransaction &tx,
                                                  std::uint64_t table_id);

    // Stores the blocks of a table with partitions so that each partition can be on other servers.
    [[nodiscard]] framework::Status place_blocks(framework::MvccTransaction &tx, const framework::TableSchema &table);
    // Whether merge_table has something to do
    [[nodiscard]] framework::Status has_changes(const framework::MvccTransaction &tx, const framework::TableSchema &table,
                                                bool &out_changed) const;

    // Counts changes up to limit, and the rows in blocks.
    [[nodiscard]] framework::Status count_changes(const framework::MvccTransaction &tx, const framework::TableSchema &table,
                                                  std::size_t limit, std::size_t &out_changes, std::uint64_t &out_rows) const;

    // Moves the changes of all rows visible to tx into the merged part. Only the
    // blocks that they belong to are written again.
    [[nodiscard]] framework::Status merge_table(framework::MvccTransaction &tx,
                                                const framework::TableSchema &table);

    // Calls visit for the visible rows that pass the filters, in the order of their IDs.
    [[nodiscard]] framework::Status scan(const framework::MvccTransaction &tx, const framework::TableSchema &table,
                                         ColumnScan &scan, const Visitor &visit) const;

    // Divides that work. scan must stay the same, but its counters are for each call.
    [[nodiscard]] framework::Status divide(const framework::MvccTransaction &tx, const framework::TableSchema &table,
                                           const ColumnScan &scan, std::unique_ptr<ColumnParts> &out) const;
    // Reads the next part, whose number is empty when there was none. begin gets it before the first row.
    using BatchVisitor = std::function<framework::Status(batches::Batch &batch)>; // Many rows at once
    [[nodiscard]] framework::Status scan_part(const framework::MvccTransaction &tx, const framework::TableSchema &table, ColumnScan &scan,
                                              ColumnParts &parts, bool &more, std::optional<std::uint64_t> &number, const BatchVisitor &visit,
                                              const std::function<void(std::uint64_t number)> &begin) const;

    // For each column of the table
    [[nodiscard]] framework::Status describe(const framework::MvccTransaction &tx, const framework::TableSchema &table,
                                             std::vector<ColumnUse> &out) const;

    // Export all visible rows (for transactional Column -> Row conversion).
    [[nodiscard]] framework::Status export_rows(const framework::MvccTransaction &tx,
                                                const framework::TableSchema &table,
                                                std::map<std::string, std::vector<sql::Value>> &rows,
                                                const std::set<std::string> *only = nullptr) const;

    // Import rows and rebuild column indexes + immutable segment (Row -> Column).
    [[nodiscard]] framework::Status import_rows(framework::MvccTransaction &tx,
                                                const framework::TableSchema &table,
                                                const std::map<std::string, std::vector<sql::Value>> &rows,
                                                const std::vector<ColumnIndexSpec> &indexes);

    // Reclaim a dropped secondary index
    [[nodiscard]] framework::Status reclaim_index(framework::MvccTransaction &tx,
                                                  std::uint64_t table_id,
                                                  const std::string &physical_name);

    // AVX2 / scalar INT64 equality filter with NULL validity mask
    [[nodiscard]] static framework::Status filter_eq_i64_with_nulls(
        const std::int64_t *values,
        const std::uint8_t *valid_mask,
        std::size_t count,
        std::int64_t target,
        bool force_scalar,
        std::vector<std::uint32_t> &out_indices);

    // A changed row as it is stored
    static bool decode_delta(const std::vector<std::uint8_t> &data, const framework::TableSchema &table,
                             std::vector<sql::Value> &cells, bool &deleted);

private:
    framework::MvccStore &store_;

    // Key prefixes
    static std::string col_main_prefix(std::uint64_t table_id, std::size_t col_idx);
    static std::string col_delta_prefix(std::uint64_t table_id, std::size_t col_idx);
    static std::string col_exist_prefix(std::uint64_t table_id);
    static std::string col_pk_prefix(std::uint64_t table_id);
    static std::string col_idx_prefix(std::uint64_t table_id, std::string_view index_name);

    // Row ID encoding (16-byte random for keyless, PK value for PK tables)
    static std::string encode_row_id(const sql::Value &value);
    static std::string encode_row_id_random();
    static std::string pk_value_to_row_id(const sql::Value &pk_value);

    // Value encoding per column type
    static std::vector<std::uint8_t> encode_value(const sql::Value &value,
                                                  const framework::ColumnDef &col);
    static bool decode_value(const std::vector<std::uint8_t> &bytes,
                             std::size_t &pos,
                             const framework::ColumnDef &col,
                             sql::Value &out);

    [[nodiscard]] framework::Status find_matches(
        const framework::MvccTransaction &tx, const framework::TableSchema &table, const sql::BoundMutation &query,
        const std::function<framework::Status(const std::string &, std::vector<sql::Value> &&)> &visit) const;

    // Reads what has no blocks: a table of version 1, or of a version before 1.0.0
    [[nodiscard]] framework::Status read_column_value(const framework::MvccTransaction &tx,
                                                      std::uint64_t table_id,
                                                      std::size_t col_idx,
                                                      std::string_view row_id,
                                                      const framework::ColumnDef &col,
                                                      sql::Value &out) const;
    [[nodiscard]] framework::Status read_old_rows(const framework::MvccTransaction &tx,
                                                      const framework::TableSchema &table,
                                                      std::map<std::string, std::vector<sql::Value>> &rows) const;
    [[nodiscard]] framework::Status write_delta_row(framework::MvccTransaction &tx,
                                                    const framework::TableSchema &table,
                                                    std::string_view row_id,
                                                    const std::vector<sql::Value> *cells);

    // Index operations
    [[nodiscard]] framework::Status put_index_entry(framework::MvccTransaction &tx,
                                                    std::uint64_t table_id,
                                                    const framework::IndexDef &index,
                                                    std::string_view physical_name,
                                                    const sql::Value &cell_value,
                                                    std::string_view row_id);
    [[nodiscard]] framework::Status erase_index_entry(framework::MvccTransaction &tx,
                                                      std::uint64_t table_id,
                                                      const framework::IndexDef &index,
                                                      std::string_view physical_name,
                                                      const sql::Value &cell_value,
                                                      std::string_view row_id);
    // Fails if another row than own_row_id holds the value in a unique index.
    // Transactions that check the same value conflict, whichever commits first.
    [[nodiscard]] framework::Status claim_unique_value(framework::MvccTransaction &tx,
                                                       const framework::TableSchema &table,
                                                       const framework::IndexDef &index,
                                                       std::string_view physical_name,
                                                       const sql::Value &cell_value,
                                                       std::string_view own_row_id = {});

    // Guard table metadata
    [[nodiscard]] framework::Status guard_table(framework::MvccTransaction &tx,
                                                const framework::TableSchema &table) const;

    // Find primary key column index
    [[nodiscard]] std::optional<std::size_t> find_pk_column(const framework::TableSchema &table) const;

    // Check if a row exists and is visible in the current snapshot
    [[nodiscard]] bool row_visible(const framework::MvccTransaction &tx,
                                   std::uint64_t table_id,
                                   std::string_view row_id) const;
};

} // namespace ugarit::dbms
