#pragma once

#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/status.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms {

// Columnar storage engine for TableStorageKind::Column tables.
// Uses MvccStore as backend with column-oriented layout:
// - Main storage: __col/<table_id>/<col_idx>/<row_id> -> value (per-column, per-row)
// - Delta storage: __coldelta/<table_id>/<col_idx>/<tx_id>/<row_id> -> value (MVCC versions)
// - Row existence: __colexist/<table_id>/<row_id> -> version (for DELETE/UPDATE visibility)
// - Primary key index: __colpk/<table_id>/<pk_value> -> row_id
// - Secondary indexes: __colidx/<table_id>/<index_name>/<col_value>/<row_id> -> empty

struct ColumnIndexSpec {
    framework::IndexDef index;
    std::size_t column_index = 0;
    std::string physical_name;
};

class ColumnStore {
public:
    explicit ColumnStore(framework::MvccStore &store, framework::Catalog &catalog);
    ~ColumnStore() = default;

    ColumnStore(const ColumnStore &) = delete;
    ColumnStore &operator=(const ColumnStore &) = delete;
    ColumnStore(ColumnStore &&) = delete;
    ColumnStore &operator=(ColumnStore &&) = delete;

    // SELECT with projection, WHERE (equality on PK or secondary index), LIMIT/OFFSET
    [[nodiscard]] framework::Status select(const framework::TableSchema &table,
                                           const framework::MvccTransaction &tx,
                                           const sql::BoundSelect &query,
                                           sql::QueryResult &out,
                                           std::size_t result_budget) const;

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

    // Atomically publish an immutable segment for all rows visible to tx and
    // retire its writable delta generation.
    [[nodiscard]] framework::Status merge_table(framework::MvccTransaction &tx,
                                                const framework::TableSchema &table);

    // Export all visible rows (for transactional Column -> Row conversion).
    [[nodiscard]] framework::Status export_rows(const framework::MvccTransaction &tx,
                                                const framework::TableSchema &table,
                                                std::map<std::string, std::vector<sql::Value>> &rows) const;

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

    // Scan helpers
    template <typename Visitor>
    [[nodiscard]] framework::Status scan_column(const framework::MvccTransaction &tx,
                                                std::uint64_t table_id,
                                                std::size_t col_idx,
                                                std::string_view start_after,
                                                bool &done,
                                                Visitor visit) const;

    [[nodiscard]] framework::Status read_column_value(const framework::MvccTransaction &tx,
                                                      std::uint64_t table_id,
                                                      std::size_t col_idx,
                                                      std::string_view row_id,
                                                      const framework::ColumnDef &col,
                                                      sql::Value &out) const;
    [[nodiscard]] framework::Status read_visible_rows(const framework::MvccTransaction &tx,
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
