#pragma once

#include <atomic>
#include <cstdint>
#include <ctime>
#include <deque>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms {

struct SlowQueryRecord {
    std::uint64_t seq = 0;
    std::string timestamp_utc;
    std::string username;
    std::uint64_t duration_us = 0;
    std::string sql_text;
};

struct MonitorMetricsSnapshot {
    std::uint64_t queries_total = 0;
    std::uint64_t errors_total = 0;
    std::uint64_t tx_commits = 0;
    std::uint64_t tx_rollbacks = 0;
    std::uint64_t plan_cache_hits = 0;
    std::uint64_t plan_cache_misses = 0;
    std::uint64_t slow_queries_total = 0;
    std::uint64_t vacuum_runs = 0;
    std::uint64_t analyze_runs = 0;
    std::uint64_t shared_queries = 0; // That other servers of the cluster ran
};

// L11 Monitoring, Metrics & Slow Query Logger.
class SqlMonitor {
public:
    explicit SqlMonitor(std::uint64_t slow_threshold_ms = 100U)
        : slow_threshold_us_(slow_threshold_ms * 1000ULL) {}

    void set_slow_threshold_ms(std::uint64_t ms) noexcept {
        slow_threshold_us_.store(ms * 1000ULL, std::memory_order_relaxed);
    }

    void record_query(std::string_view username, std::string_view sql_text,
                      std::uint64_t duration_us, bool ok);
    void record_tx_commit() noexcept { tx_commits_.fetch_add(1U, std::memory_order_relaxed); }
    void record_tx_rollback() noexcept { tx_rollbacks_.fetch_add(1U, std::memory_order_relaxed); }
    void record_plan_cache_hit() noexcept { plan_cache_hits_.fetch_add(1U, std::memory_order_relaxed); }
    void record_plan_cache_miss() noexcept { plan_cache_misses_.fetch_add(1U, std::memory_order_relaxed); }
    void record_vacuum() noexcept { vacuum_runs_.fetch_add(1U, std::memory_order_relaxed); }
    void record_analyze() noexcept { analyze_runs_.fetch_add(1U, std::memory_order_relaxed); }

    void record_shared_query() noexcept { shared_queries_.fetch_add(1U, std::memory_order_relaxed); }

    [[nodiscard]] MonitorMetricsSnapshot snapshot() const noexcept;
    [[nodiscard]] std::vector<SlowQueryRecord> slow_queries() const;

private:
    std::atomic<std::uint64_t> slow_threshold_us_{100000ULL};
    std::atomic<std::uint64_t> queries_total_{0};
    std::atomic<std::uint64_t> errors_total_{0};
    std::atomic<std::uint64_t> tx_commits_{0};
    std::atomic<std::uint64_t> tx_rollbacks_{0};
    std::atomic<std::uint64_t> plan_cache_hits_{0};
    std::atomic<std::uint64_t> plan_cache_misses_{0};
    std::atomic<std::uint64_t> slow_queries_total_{0};
    std::atomic<std::uint64_t> vacuum_runs_{0};
    std::atomic<std::uint64_t> analyze_runs_{0};
    std::atomic<std::uint64_t> shared_queries_{0};

    mutable std::mutex slow_mu_;
    std::uint64_t slow_seq_ = 0;
    std::deque<SlowQueryRecord> slow_ring_;
};

} // namespace ugarit::dbms
