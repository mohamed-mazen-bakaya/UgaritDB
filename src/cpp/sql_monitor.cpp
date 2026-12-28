#include "ugarit/dbms/sql_monitor.hpp"

#include <cstdio>

namespace ugarit::dbms {

void SqlMonitor::record_query(std::string_view username, std::string_view sql_text,
                              std::uint64_t duration_us, bool ok) {
    queries_total_.fetch_add(1U, std::memory_order_relaxed);
    if (!ok) {
        errors_total_.fetch_add(1U, std::memory_order_relaxed);
    }
    const std::uint64_t thresh = slow_threshold_us_.load(std::memory_order_relaxed);
    if (duration_us >= thresh) {
        slow_queries_total_.fetch_add(1U, std::memory_order_relaxed);
        const std::time_t now = std::time(nullptr);
        std::tm tm_utc{};
#if defined(_WIN32)
        gmtime_s(&tm_utc, &now);
#else
        gmtime_r(&now, &tm_utc);
#endif
        char tbuf[32]{};
        std::strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%S", &tm_utc);

        std::lock_guard<std::mutex> lk(slow_mu_);
        constexpr std::size_t kMaxSlowEntries = 64U;
        if (slow_ring_.size() >= kMaxSlowEntries) {
            slow_ring_.pop_front();
        }
        slow_ring_.push_back(SlowQueryRecord{
            ++slow_seq_,
            tbuf,
            std::string(username),
            duration_us,
            std::string(sql_text.substr(0, 512U)),
        });
    }
}

MonitorMetricsSnapshot SqlMonitor::snapshot() const noexcept {
    MonitorMetricsSnapshot snap;
    snap.queries_total = queries_total_.load(std::memory_order_relaxed);
    snap.errors_total = errors_total_.load(std::memory_order_relaxed);
    snap.tx_commits = tx_commits_.load(std::memory_order_relaxed);
    snap.tx_rollbacks = tx_rollbacks_.load(std::memory_order_relaxed);
    snap.plan_cache_hits = plan_cache_hits_.load(std::memory_order_relaxed);
    snap.plan_cache_misses = plan_cache_misses_.load(std::memory_order_relaxed);
    snap.slow_queries_total = slow_queries_total_.load(std::memory_order_relaxed);
    snap.shared_queries = shared_queries_.load(std::memory_order_relaxed);
    snap.vacuum_runs = vacuum_runs_.load(std::memory_order_relaxed);
    snap.analyze_runs = analyze_runs_.load(std::memory_order_relaxed);
    return snap;
}

std::vector<SlowQueryRecord> SqlMonitor::slow_queries() const {
    std::lock_guard<std::mutex> lk(slow_mu_);
    return {slow_ring_.begin(), slow_ring_.end()};
}

} // namespace ugarit::dbms
