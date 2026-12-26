#pragma once

#include "ugarit/dbms/sql_binder.hpp"
#include "ugarit/dbms/storage_kind.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/status.hpp"

#include <cstdint>
#include <functional>
#include <list>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace ugarit::dbms::sql {

// L3 Query Optimizer (RBO + CBO + Statistics + Partition Pruning + Plan Cache).

struct ColumnStats {
    std::uint64_t ndv = 0;
    double null_fraction = 0.0;
};

struct TableStats {
    std::uint64_t row_count = 0;
    std::unordered_map<std::string, ColumnStats> columns;
};

enum class ScanMethod {
    ValuesRow,
    RowScan,
    ColumnScan,
    ColumnAvx2Eq,
    IndexEq,
    ViewScan,
    CteScan,
    VirtualScan,
    DerivedScan
};

enum class JoinAlgorithm {
    Hash,
    NestedLoop,
    Cartesian
};

struct PartitionPruneInfo {
    bool pruned = false;
    PartitionKind strategy = PartitionKind::None;
    std::string detail;
    std::vector<std::string> selected_partitions;
    std::optional<std::size_t> hash_bucket;
};

struct ScanPlanNode {
    std::string table_name;
    std::string alias;
    ScanMethod method = ScanMethod::RowScan;
    std::vector<std::string> required_columns;
    std::size_t pushed_comparisons = 0; // Comparisons in WHERE that the scan itself applies
    std::string index;                  // The index that finds the rows, with its columns
    bool row_storage = false;
    PartitionPruneInfo partition_prune;
    double estimated_rows = 100.0;
    double estimated_cost = 100.0;
};

struct JoinPlanNode {
    JoinKind kind = JoinKind::Inner;
    JoinAlgorithm algorithm = JoinAlgorithm::Hash;
    ScanPlanNode right_scan;
    double estimated_rows = 100.0;
    double estimated_cost = 100.0;
};

struct PhysicalPlan {
    Select optimized_select;
    BoundQuery bound;
    std::vector<std::pair<std::string, bool>> ctes;
    std::optional<ScanPlanNode> base_scan;
    std::vector<JoinPlanNode> joins;
    bool constant_folded = false;
    bool short_circuit_empty = false;
    bool has_residual_filter = false;
    bool has_fast_eq_filter = false;
    std::string fast_filter_column;
    bool has_aggregate = false;
    bool has_having = false;
    bool has_distinct = false;
    std::vector<bool> union_all_flags;
    std::size_t sort_keys = 0;
    bool has_limit_or_offset = false;
    double estimated_rows = 1.0;
    double estimated_cost = 1.0;
    double selectivity = 1.0;
    std::vector<std::string> applied_passes;
};

[[nodiscard]] framework::Status optimize_query(
    const BoundQuery &bound,
    const framework::MvccStore &store,
    const framework::MvccTransaction &tx,
    const std::function<framework::Status(std::string_view, TableStorageKind &)> &get_storage_kind,
    PhysicalPlan &out);

void format_explain_plan(const PhysicalPlan &plan, QueryResult &out);

// Thread-safe bounded LRU Plan Cache keyed by (normalized_sql, schema_epoch).
class SqlPlanCache {
public:
    explicit SqlPlanCache(std::size_t capacity = 256U) : capacity_(capacity) {}

    bool lookup(const std::string &sql_key, std::uint64_t schema_epoch, PhysicalPlan &out);
    void insert(const std::string &sql_key, std::uint64_t schema_epoch, const PhysicalPlan &plan);
    void clear();

private:
    struct Entry {
        std::string key;
        std::uint64_t epoch = 0;
        PhysicalPlan plan;
    };
    std::size_t capacity_;
    std::mutex mu_;
    std::list<Entry> lru_;
    std::unordered_map<std::string, std::list<Entry>::iterator> index_;
};

} // namespace ugarit::dbms::sql
