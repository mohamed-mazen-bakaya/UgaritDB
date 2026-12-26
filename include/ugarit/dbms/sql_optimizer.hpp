#pragma once

#include "ugarit/dbms/sql_binder.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/status.hpp"

#include <cstdint>
#include <list>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace ugarit::dbms::sql {

// Rewrites a query by rules before it runs. How it runs, such as the order of
// its joins and the indexes, is planned later with the statistics of ANALYZE.

struct PartitionPruneInfo {
    bool pruned = false;
    PartitionKind strategy = PartitionKind::None;
    std::string detail;
    std::vector<std::string> selected_partitions;
    std::optional<std::size_t> hash_bucket;
};

struct OptimizedQuery {
    Select optimized_select;
    BoundQuery bound;
    std::vector<std::pair<std::string, bool>> ctes;
    PartitionPruneInfo partition_prune; // Of the first table
    bool constant_folded = false;
    bool short_circuit_empty = false;
    std::vector<std::string> applied_passes;
};

[[nodiscard]] framework::Status optimize_query(
    const BoundQuery &bound,
    const framework::MvccStore &store,
    const framework::MvccTransaction &tx,
    OptimizedQuery &out);

// Thread-safe bounded LRU Plan Cache keyed by (normalized_sql, schema_epoch).
class SqlPlanCache {
public:
    explicit SqlPlanCache(std::size_t capacity = 256U) : capacity_(capacity) {}

    bool lookup(const std::string &sql_key, std::uint64_t schema_epoch, OptimizedQuery &out);
    void insert(const std::string &sql_key, std::uint64_t schema_epoch, const OptimizedQuery &plan);
    void clear();

private:
    struct Entry {
        std::string key;
        std::uint64_t epoch = 0;
        OptimizedQuery plan;
    };
    std::size_t capacity_;
    std::mutex mu_;
    std::list<Entry> lru_;
    std::unordered_map<std::string, std::list<Entry>::iterator> index_;
};

} // namespace ugarit::dbms::sql
