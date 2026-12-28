// A server of a cluster that has much to do gives whole queries to servers that have less.
// The query sees the same data there, and its rows go back through this server.

#include "cluster_parts.hpp"
#include "sql_codec.hpp"
#include "sql_dependencies.hpp"
#include "sql_planner.hpp"
#include "sql_table_meta.hpp"
#include "statement_context.hpp"

#include "ugarit/dbms/database.hpp"

#include <algorithm>
#include <thread>
#include <utility>

namespace ugarit::dbms {

using framework::MvccTransaction;
using framework::Status;
using framework::StatusDetail;

namespace {

constexpr std::size_t part_bytes = 256U * 1024U;
constexpr double few_rows = 200.0; // Read as fast as a query is sent

Status error(ugarit_status_t code, std::string text) { return Status::Error(code, StatusDetail::NONE, std::move(text)); }

} // namespace

namespace cluster {

// The server with the least to do, or nothing when that is this one. here: what runs here beside this query.
// in_turn: servers with the same work take turns, and otherwise this one is the first of them.
std::optional<Member> Cluster::less_busy(std::size_t here, bool in_turn) {
    const auto servers = this->servers();
    const std::lock_guard lock(mu_);
    std::vector<const Member *> best{nullptr}; // Null for this server
    std::size_t least = here;
    for (const auto &s : servers) {
        if (s.name == config_.name || s.state != "ready" || s.running < 0 || s.delay_ms < 0 || s.delay_ms > 1000) continue;
        const auto member = std::find_if(members_.begin(), members_.end(), [&](const auto &m) { return m.name == s.name; });
        if (member == members_.end()) continue;
        const auto sent = shared_.find(s.name); // The number from there is some milliseconds old.
        const auto load = std::max(static_cast<std::size_t>(s.running), sent == shared_.end() ? std::size_t{0} : sent->second);
        if (load > least) continue;
        if (load < least) best.clear();
        least = load;
        best.push_back(&*member);
    }
    if (best.front() == nullptr && !in_turn) return std::nullopt;
    const auto *chosen = best[static_cast<std::size_t>(next_shared_++ % best.size())];
    if (chosen == nullptr) return std::nullopt;
    ++shared_[chosen->name];
    return *chosen;
}

void Cluster::shared_ended(const std::string &name) {
    const std::lock_guard lock(mu_);
    if (const auto known = shared_.find(name); known != shared_.end() && --known->second == 0U) shared_.erase(known);
}

} // namespace cluster

// Whether another server gives the same answer
bool Database::may_share_locked(const MvccTransaction &tx, std::string_view text, unsigned depth) const {
    // The first two change something. The others are about this server or this session.
    for (const std::string_view name : {"nextval", "currval", "lastval", "information_schema", "predict", "current_schema"}) {
        if (sql::mentions(text, name)) return false;
    }
    std::vector<framework::MvccRow> functions;
    constexpr std::string_view root = "__sys/routines/functions/";
    if (depth > 16U || !store_->scan_prefix(tx, std::string(root), &functions).ok()) return false;
    for (const auto &function : functions) { // They can change tables.
        const auto name = std::string_view(function.key).substr(root.size());
        if (sql::mentions(text, name.substr(name.rfind('.') + 1U))) return false;
    }
    for (const auto &source : sql_deps::query_sources(text)) {
        if (source.starts_with("information_schema.")) return false;
        bool found = false;
        std::vector<std::uint8_t> bytes;
        if (!store_->get(tx, "__sys/views/" + source, &found, &bytes).ok()) return false;
        if (found) {
            sql_meta::StoredView view;
            if (!sql_meta::decode_view(bytes, source, view).ok() || !may_share_locked(tx, view.select_sql, depth + 1U)) return false;
            continue;
        }
        TableStorageKind kind{};
        if (get_table_storage_kind_locked(tx, source, kind).ok() && kind == TableStorageKind::Foreign) return false; // Each server has its own files.
    }
    return true;
}

// Lets another server run the query. done is false when this one has to do it, also after a mistake there.
Status Database::share_query_locked(MvccTransaction &tx, const sql::Select &query, std::string_view text, const std::string &user, bool admin, std::size_t result_budget, sql::QueryResult &out, bool &done) {
    done = false;
    const auto from = share_from_ != 0U ? share_from_ : std::max<std::size_t>(std::thread::hardware_concurrency(), 1U);
    const auto here = running_.load(); // Without this one
    if (!cluster_ || !shares_queries_ || here + 1U < from || !query.has_from || query.locks || text.empty()) return Status::Ok();
    if (!may_share_locked(tx, text, 0U)) return Status::Ok();
    {
        sql_planner::Trace trace;
        trace.plan_only = true;
        auto planning = statement_context;
        planning.trace = &trace;
        const StatementContextScope scope(planning);
        const MemoryScope memory;
        sql::QueryResult nothing;
        const auto status = execute_analytics_select_locked(tx, query, nothing, result_budget, user, admin);
        if (!status.ok()) return Status::Ok(); // The mistake is reported when it runs here.
        double rows = 0.0;
        for (const auto &scan : trace.plan.scans) rows += scan.read_rows;
        if (share_from_ != 1U && trace.filled && rows <= few_rows) return Status::Ok();
    }
    const auto to = cluster_->less_busy(here, share_from_ == 1U);
    if (!to) return Status::Ok();
    struct Ended {
        cluster::Cluster &cluster;
        const std::string &name;
        ~Ended() { cluster.shared_ended(name); }
    } const ended{*cluster_, to->name};

    sql_codec::Whole whole{tx.snapshot_ts(), user, admin, 0U, result_budget, std::string(text)};
    if (const auto deadline = statement_limits.deadline; deadline != StatementLimits::Clock::time_point::max()) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - StatementLimits::Clock::now()).count();
        whole.time_ms = static_cast<std::uint64_t>(std::max<std::int64_t>(left, 1));
    }
    sql::QueryResult result;
    MemoryHold held;
    const auto parts = cluster_->run_elsewhere(whole.snapshot, {{std::string(), {to->raft_name()}}}, [&](const auto &) { return sql_codec::encode(whole); });
    for (bool first = true, end = false;; first = false) {
        std::string part;
        auto status = parts->next(part, end);
        if (const auto stopped = statement_limits.check_now(); !stopped.ok()) return stopped;
        if (!status.ok() || (end && first)) return Status::Ok();
        if (end) break;
        if (!(first ? sql_codec::read_columns(part, result) : sql_codec::read_rows(part, result))) return Status::Ok();
        status = held.add(part.size());
        if (!status.ok()) return Status::Ok();
    }
    out = std::move(result);
    done = true;
    monitor_.record_shared_query();
    return Status::Ok();
}

Status Database::run_whole_locked(MvccTransaction &tx, const sql_codec::Whole &whole, const std::function<Status(std::string &&part)> &send) {
    sql::Statement statement;
    auto status = sql::parse(whole.text, statement);
    if (!status.ok()) return status;
    const auto *query = std::get_if<sql::Select>(&statement);
    if (query == nullptr || query->locks) return error(UGARIT_ERR_INVALID_ARG, "Another server can only run queries");
    sql::QueryResult result;
    status = execute_dml_locked(tx, statement, result, static_cast<std::size_t>(whole.result_budget), whole.user, whole.admin, whole.text);
    if (status.ok()) status = send(sql_codec::write_columns(result));
    for (std::size_t at = 0; status.ok() && at < result.rows.size();) {
        const auto start = at;
        for (std::size_t bytes = 0; at < result.rows.size() && bytes < part_bytes; ++at) bytes += row_bytes(result.rows[at]);
        status = send(sql_codec::write_rows(result, start, at));
    }
    return status;
}

} // namespace ugarit::dbms
