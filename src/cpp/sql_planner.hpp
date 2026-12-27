#pragma once

// Turns a query into a logical plan, which says what has to be calculated, and
// that into a physical plan, which says how: the order of the joins, the way to
// read each table, and the methods for joining, grouping and sorting. The
// estimated cost decides, by the statistics of ANALYZE.

#include "sql_table_meta.hpp"
#include "ugarit/dbms/storage_kind.hpp"
#include "ugarit/framework/catalog.hpp"
#include "ugarit/framework/mvcc.hpp"

#include <compare>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace ugarit::dbms::sql_planner {

using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;
using sql::BinaryOp;
using sql::Expr;
using sql::JoinKind;
using sql::Value;

// A column of the rows that FROM gives. The columns of the tables follow each
// other in the order of the statement.
struct CombinedCol {
    std::string source_alias;
    std::string source_table;
    framework::ColumnDef def;
    sql::ColumnExtDef ext_def{};
};

bool is_source_alias(std::span<const CombinedCol> cols, const std::string &name);
Status resolve_combined_column(std::span<const CombinedCol> cols, const std::optional<sql::Name> &qualifier,
                               const sql::Name &name, std::size_t &out_idx);

// ---- Logical plan ----

struct LogicalPlan {
    struct Join {
        JoinKind kind = JoinKind::Inner;
        std::vector<std::shared_ptr<Expr>> conditions; // All of them must hold
    };
    const sql::Select *select = nullptr;
    std::vector<Join> joins; // Of FROM with the first table, and so on
    std::vector<std::shared_ptr<Expr>> filters;
    std::vector<std::shared_ptr<Expr>> groups;
    bool grouped = false;
    bool windows = false;
};

LogicalPlan build_logical_plan(const sql::Select &select);
// One line for each operation, from the last to the first, as EXPLAIN LOGICAL shows them.
std::vector<std::pair<std::string, std::string>> describe(const LogicalPlan &plan);
std::string to_text(const Expr &expr);

// ---- Access to one table ----

// Whether two values in this order pass a comparison
template <typename Order>
bool compares(Order order, BinaryOp op) {
    switch (op) {
    case BinaryOp::Eq: return order == 0;
    case BinaryOp::Ne: return order != 0;
    case BinaryOp::Lt: return order < 0;
    case BinaryOp::Le: return order <= 0;
    case BinaryOp::Gt: return order > 0;
    case BinaryOp::Ge: return order >= 0;
    default: return true;
    }
}

// column <op> value, with the column as its number in the table. No NULL passes it.
struct Filter {
    std::size_t column = 0;
    BinaryOp op = BinaryOp::Eq;
    Value value;

    bool operator()(const Value &cell) const;
};

struct Index {
    enum class Kind { PrimaryKey, OneColumn, Composite, Hash, Bitmap, FullText, Spatial };
    Kind kind = Kind::PrimaryKey;
    std::string name;
    std::vector<std::size_t> columns;
    bool unique = true;
    std::string root; // What all its entries start with
    bool with_part = false; // The value of an entry is the number of the partition, and the row ID starts with it.
    std::string language{}; // Of a full-text index
};

// Rows from bitmap indexes: those with a value, or what all or any of the parts have
struct Bitmaps {
    Index index;
    Value value;
    bool all = true;
    std::vector<Bitmaps> parts; // Empty for a value
};

// The rows of a table that an index gives: those with the first columns equal to
// some values, and the next one between two bounds.
struct IndexScan {
    Index index;
    std::vector<Value> equal;
    std::optional<Value> low, high;
    bool ordered = false; // In the order of the index, else in that of the table
    bool descending = false;
    std::string text{}; // What a full-text index looks for
    std::optional<geometry::Box> area{}; // Where a spatial index looks
    std::shared_ptr<const Bitmaps> bitmaps{};

    [[nodiscard]] bool one_row() const { return index.unique && equal.size() == index.columns.size(); }
};

struct TableAccess {
    const framework::TableSchema *schema = nullptr;
    const sql_meta::TableExtendedMeta *meta = nullptr;
    TableStorageKind kind = TableStorageKind::Row;
};

Status usable_indexes(const MvccStore &store, const MvccTransaction &tx, const TableAccess &table, std::vector<Index> &out);

// Calls visit(row_id) for the entries of an index until it sets done.
Status visit_index(const MvccStore &store, const MvccTransaction &tx, const TableAccess &table, const IndexScan &scan,
                   const std::function<Status(std::string &&row_id, bool &done)> &visit);

// ---- Physical plan ----

struct Source {
    std::string alias;
    std::string table;
    std::size_t first_column = 0; // In the columns of FROM
    std::size_t columns = 0;
    std::optional<TableAccess> stored; // Empty for a result that is already in memory
    double rows = 0.0;                 // Of a result in memory
    std::shared_ptr<const sql_meta::StoredTableStats> stats;
    bool hides_rows = false;           // Row policies apply
    std::vector<std::size_t> masked;   // Columns whose values the user does not see
    bool lateral = false;              // A function that runs for each row of the sources before it
    double away = 0.0;                 // The share of the rows that only other servers have
};

struct Scan {
    std::vector<Filter> filters;
    std::vector<std::shared_ptr<Expr>> conditions; // Others that need only this table
    std::optional<IndexScan> index;
    std::optional<std::size_t> stop_after; // Rows, for LIMIT
    std::string partitions;                // Those that are read, when others are not
    std::shared_ptr<const std::vector<std::string>> among{}; // Only the rows of these partitions, in order. Other servers read the rest.
    double table_rows = 0.0;
    double read_rows = 0.0; // From storage
    double rows = 0.0;
    double cost = 0.0;
};

enum class JoinMethod {
    Hash,      // Table of the new rows, then the rows so far look into it
    HashLeft,  // Table of the rows so far
    Merge,     // Both in the order of the key
    IndexLoop, // Only the new rows with a key of the rows so far are read
    NestedLoop,
    Cross,
    Lateral // The new source has rows of its own for each row so far
};

struct Step {
    std::size_t source = 0;
    JoinKind kind = JoinKind::Inner;
    JoinMethod method = JoinMethod::Hash;
    std::optional<std::pair<std::size_t, std::size_t>> key; // Columns of FROM: of the rows so far, and of the new ones
    std::vector<std::shared_ptr<Expr>> conditions;          // Besides the key
    std::shared_ptr<Expr> key_condition;
    std::optional<Index> index; // For IndexLoop
    double rows = 0.0;
    double cost = 0.0;
};

enum class GroupMethod { None, Hash, Sorted };
enum class SortMethod { None, Full, TopN, Index };

struct Plan {
    std::vector<Scan> scans; // Of each source
    std::size_t first = 0;
    std::vector<Step> steps;
    bool reordered = false;
    GroupMethod group = GroupMethod::None;
    SortMethod sort = SortMethod::None;
    double groups = 0.0;
    double rows = 1.0;
    double cost = 0.0;
    std::size_t workers = 1; // Threads, at most
    bool traced = false; // EXPLAIN shows this one
};

Status make_plan(const MvccStore &store, const MvccTransaction &tx, const LogicalPlan &logical,
                 std::span<const CombinedCol> cols, const std::vector<Source> &sources, Plan &out);

const char *name_of(JoinMethod method);

// What EXPLAIN shows of the outermost query, and what EXPLAIN ANALYZE counts.
struct Trace {
    bool plan_only = false; // Nothing is read and no function runs
    bool filled = false;
    double rows = 1.0;      // Estimate of the query that was planned last
    Plan plan;
    std::vector<Source> sources; // Without the schemas
    std::vector<CombinedCol> columns;
    std::vector<std::uint64_t> rows_read; // Of each source
    std::vector<std::uint64_t> rows_kept;
    std::vector<std::uint64_t> rows_after; // Each step
    std::uint64_t groups = 0;
};

} // namespace ugarit::dbms::sql_planner
