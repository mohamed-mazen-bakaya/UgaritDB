#include "ugarit/dbms/sql_executor.hpp"
#include "ugarit/dbms/database.hpp"
#include "sql_planner.hpp"
#include "sql_table_meta.hpp"
#include "statement_context.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>

namespace ugarit::dbms::sql {
namespace {

using framework::MvccTransaction;
using framework::Status;
using framework::StatusDetail;

void describe_logical(const OptimizedQuery &query, QueryResult &out) {
    out = {};
    out.columns = {{"step", framework::ColumnType::INT64, false, false},
                   {"operator", framework::ColumnType::TEXT, false, false},
                   {"detail", framework::ColumnType::TEXT, false, false}};
    const auto add = [&](std::string name, std::string detail) {
        out.rows.push_back({static_cast<std::int64_t>(out.rows.size()) + 1, std::move(name), std::move(detail)});
    };
    for (const auto &[name, recursive] : query.ctes) add(recursive ? "CTE_RECURSIVE" : "CTE", name);
    for (auto &[name, detail] : sql_planner::describe(sql_planner::build_logical_plan(query.optimized_select))) {
        add(std::move(name), std::move(detail));
    }
}

const char *scan_name(const BoundQuery &bound, const sql_planner::Source &source, std::size_t number) {
    if (source.stored && source.stored->kind == TableStorageKind::Foreign) return "SCAN_FOREIGN";
    if (source.stored) return source.stored->kind == TableStorageKind::Column ? "SCAN_COLUMN" : "SCAN_ROW";
    const BoundSource *from = number == 0U && bound.from ? &*bound.from : nullptr;
    for (const auto &join : bound.joins) {
        if (number > 0U && !from && join.source.alias == source.alias) from = &join.source;
    }
    if (from != nullptr && from->kind == BoundSource::Kind::Cte) return "SCAN_CTE";
    if (from != nullptr && from->kind == BoundSource::Kind::View) return "SCAN_VIEW";
    if (from != nullptr && from->kind == BoundSource::Kind::VirtualSchema) return "SCAN_VIRTUAL";
    return "SCAN_DERIVED";
}

void describe_plan(const OptimizedQuery &query, const sql_planner::Trace &trace, bool analyze, QueryResult &out) {
    out = {};
    out.columns = {{"step", framework::ColumnType::INT64, false, false},
                   {"operator", framework::ColumnType::TEXT, false, false},
                   {"detail", framework::ColumnType::TEXT, false, false},
                   {"estimated_rows", framework::ColumnType::INT64, true, false}};
    if (analyze) {
        out.columns.push_back({"actual_rows", framework::ColumnType::INT64, true, false});
        out.columns.push_back({"rows_read", framework::ColumnType::INT64, true, false});
    }
    // Estimates of many joins can exceed a BIGINT.
    const auto whole = [](double number) { return static_cast<std::int64_t>(std::llround(std::min(number, 9.0e18))); };
    const auto add = [&](std::string name, std::string detail, std::optional<double> estimate = std::nullopt,
                         std::optional<std::uint64_t> actual = std::nullopt, std::optional<std::uint64_t> read = std::nullopt) {
        const auto count = [](const std::optional<std::uint64_t> &number) {
            return number ? Value{static_cast<std::int64_t>(*number)} : Value{std::monostate{}};
        };
        std::vector<Value> row{static_cast<std::int64_t>(out.rows.size()) + 1, std::move(name), std::move(detail),
                               estimate ? Value{whole(*estimate)} : Value{std::monostate{}}};
        if (analyze) {
            row.push_back(count(actual));
            row.push_back(count(read));
        }
        out.rows.push_back(std::move(row));
    };
    const Select &select = query.optimized_select;
    const auto &plan = trace.plan;
    for (const auto &[cte, recursive] : query.ctes) add(recursive ? "CTE_RECURSIVE" : "CTE", cte);
    if (query.short_circuit_empty) {
        add("EMPTY_RESULT", "Constant-folded predicate is always FALSE/NULL");
    } else if (trace.sources.empty()) {
        add("VALUES_ROW", "Table-less projection");
    }

    const auto name = [&](std::size_t column) { return trace.columns[column].source_alias + "." + trace.columns[column].def.name; };
    const auto access = [&](std::size_t number, const std::optional<sql_planner::Index> &by_key) {
        const auto &source = trace.sources[number];
        const auto &scan = plan.scans[number];
        if (!scan.partitions.empty() && !scan.index && !by_key) add("PARTITION_PRUNE", scan.partitions);
        const auto columns = [&](const sql_planner::Index &index, std::size_t used) {
            std::string names;
            for (std::size_t i = 0; i < used; ++i) names += (i == 0U ? "" : ", ") + trace.columns[source.first_column + index.columns[i]].def.name;
            return index.name + " (" + names + ")";
        };
        if (by_key) {
            add("INDEX_LOOKUP", columns(*by_key, 1U) + " for each key");
        } else if (scan.index && scan.index->bitmaps) {
            const auto describe = [&](const auto &self, const sql_planner::Bitmaps &part) -> std::string {
                if (part.parts.empty()) return columns(part.index, 1U);
                std::string text;
                for (const auto &inner : part.parts) text += (text.empty() ? "" : part.all ? " AND " : " OR ") + self(self, inner);
                return part.parts.size() > 1U ? "(" + text + ")" : text;
            };
            add("BITMAP_LOOKUP", describe(describe, *scan.index->bitmaps));
        } else if (scan.index && scan.index->index.kind == sql_planner::Index::Kind::FullText) {
            add("FULLTEXT_LOOKUP", columns(scan.index->index, 1U));
        } else if (scan.index && scan.index->index.kind == sql_planner::Index::Kind::Spatial) {
            add("SPATIAL_LOOKUP", columns(scan.index->index, 1U));
        } else if (scan.index) {
            const auto &use = *scan.index;
            const std::size_t used = use.equal.size() + (use.low || use.high || use.equal.empty() ? 1U : 0U);
            add("INDEX_LOOKUP", columns(use.index, used) + (use.ordered ? (use.descending ? " in descending order" : " in order") : ""));
        }
        const std::size_t pushed = scan.filters.size() + scan.conditions.size();
        if (pushed > 0U) add("FILTER_PUSHED", std::to_string(pushed) + " predicate(s) pushed to " + source.alias);
    };
    // The number of rows read would tell how many rows a policy hides.
    const auto counts = [&](std::size_t number, const std::vector<std::uint64_t> &all) {
        return analyze && !trace.sources[number].hides_rows ? std::optional{all[number]} : std::nullopt;
    };
    if (!trace.sources.empty()) {
        const auto &first = trace.sources[plan.first];
        add(scan_name(query.bound, first, plan.first), first.table, plan.scans[plan.first].rows, counts(plan.first, trace.rows_kept),
            counts(plan.first, trace.rows_read));
        access(plan.first, std::nullopt);
        for (std::size_t i = 0; i < plan.steps.size(); ++i) {
            const auto &step = plan.steps[i];
            const auto &source = trace.sources[step.source];
            static constexpr const char *kinds[] = {"JOIN_INNER", "JOIN_LEFT", "JOIN_RIGHT", "JOIN_FULL", "JOIN_CROSS"};
            const std::string on = step.key ? " ON " + name(step.key->first) + " = " + name(step.key->second) : "";
            add(kinds[static_cast<std::size_t>(step.kind)], source.table + " [" + sql_planner::name_of(step.method) + "]" + on, step.rows,
                analyze ? std::optional{trace.rows_after[i]} : std::nullopt, counts(step.source, trace.rows_read));
            access(step.source, step.index);
        }
        if (select.where_expr || select.where) add("FILTER", "WHERE");
    }
    if (plan.group != sql_planner::GroupMethod::None) {
        add("AGGREGATE", plan.group == sql_planner::GroupMethod::Sorted ? "GROUP BY of sorted rows" : "GROUP BY hash aggregation", plan.groups,
            analyze ? std::optional{trace.groups} : std::nullopt);
    }
    if (select.having_expr) add("HAVING", "Group filter");
    add("PROJECT", select.all_columns ? "*" : std::to_string(select.items.size()) + " item(s)");
    if (select.distinct) add("DISTINCT", "Hash deduplication");
    for (const auto &next : select.unions) add(next.all ? "UNION_ALL" : "UNION", "Set union");
    if (!select.order_by.empty()) {
        const auto sort = plan.sort;
        add("SORT", std::to_string(select.order_by.size()) + " key(s)" +
                        (sort == sql_planner::SortMethod::Index ? " [BY INDEX]" : sort == sql_planner::SortMethod::TopN ? " [TOP N]" : ""));
    }
    if (select.limit || select.offset > 0U) add("LIMIT", "offset/limit");
    const double rows = query.short_circuit_empty ? 0.0 : plan.rows;
    if (plan.workers > 1U && !trace.sources.empty()) add("PARALLEL", "up to " + std::to_string(plan.workers) + " threads for large tables");
    add("CBO_ESTIMATE", "rows=" + std::to_string(whole(rows)) + " cost=" + std::to_string(whole(plan.cost)), rows);
}

} // namespace

Status SqlExecutor::build_or_fetch_plan(Database &db,
                                        MvccTransaction &tx,
                                        const Select &ast,
                                        std::string_view raw_sql_key,
                                        OptimizedQuery &out_plan) {
    const std::uint64_t changed = db.schema_index_.load(std::memory_order_acquire);
    const std::uint64_t epoch = db.schema_epoch_.load(std::memory_order_acquire) + changed;
    if (tx.snapshot_ts() < changed) raw_sql_key = {}; // This transaction still sees the older schema.
    if (!raw_sql_key.empty() && db.plan_cache_.lookup(std::string(raw_sql_key), epoch, out_plan)) {
        db.monitor_.record_plan_cache_hit();
        return Status::Ok();
    }
    db.monitor_.record_plan_cache_miss();

    BoundQuery bound;
    auto st = bind_query(ast, *db.store(), *db.catalog(), tx, bound);
    if (!st.ok()) return st;

    st = optimize_query(bound, out_plan);
    if (!st.ok()) return st;

    if (!raw_sql_key.empty()) {
        db.plan_cache_.insert(std::string(raw_sql_key), epoch, out_plan);
    }
    return Status::Ok();
}

Status SqlExecutor::execute_select(Database &db,
                                   MvccTransaction &tx,
                                   const Select &ast,
                                   QueryResult &out,
                                   std::size_t result_budget,
                                   std::string_view caller_user,
                                   bool caller_is_admin,
                                   std::string_view raw_sql_key) {
    OptimizedQuery plan;
    auto st = build_or_fetch_plan(db, tx, ast, raw_sql_key, plan);
    if (!st.ok()) return st;

    if (plan.short_circuit_empty) {
        out = {};
        out.columns = plan.bound.output_columns;
        return Status::Ok();
    }

    st = db.execute_analytics_select_locked(tx, plan.optimized_select, out, result_budget, caller_user, caller_is_admin);
    if (!st.ok()) return st;

    if (db.max_query_rows_ > 0U && out.rows.size() > db.max_query_rows_) {
        return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE,
                             "Query result exceeds max_query_rows resource governor limit");
    }
    return Status::Ok();
}

Status SqlExecutor::execute_explain(Database &db,
                                    MvccTransaction &tx,
                                    const Explain &explain,
                                    QueryResult &out,
                                    std::size_t result_budget,
                                    std::string_view caller_user,
                                    bool caller_is_admin) {
    OptimizedQuery plan;
    auto st = build_or_fetch_plan(db, tx, *explain.select, {}, plan);
    if (!st.ok()) return st;

    if (explain.logical) {
        describe_logical(plan, out);
        return Status::Ok();
    }
    sql_planner::Trace trace;
    trace.plan_only = !explain.analyze;
    QueryResult result;
    const auto start = std::chrono::steady_clock::now();
    if (!plan.short_circuit_empty) {
        auto context = statement_context;
        context.trace = &trace;
        const StatementContextScope scope(context);
        st = db.execute_analytics_select_locked(tx, plan.optimized_select, result, result_budget, caller_user, caller_is_admin);
        if (!st.ok()) return st;
    }
    const auto us = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - start).count();
    describe_plan(plan, trace, explain.analyze, out);
    if (explain.analyze) {
        const auto add = [&](std::string name, std::string detail, Value rows) {
            out.rows.push_back({static_cast<std::int64_t>(out.rows.size()) + 1, std::move(name), std::move(detail), std::monostate{},
                                std::move(rows), std::monostate{}});
        };
        const auto rows = static_cast<std::int64_t>(result.rows.size());
        add("ACTUAL_ROWS", std::to_string(rows), rows);
        add("ACTUAL_TIME_US", std::to_string(us), std::monostate{});
    }
    return Status::Ok();
}

} // namespace ugarit::dbms::sql
