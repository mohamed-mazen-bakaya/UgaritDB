#include "ugarit/dbms/sql_executor.hpp"
#include "ugarit/dbms/column_store.hpp"
#include "ugarit/dbms/database.hpp"
#include "sql_table_meta.hpp"

#include <algorithm>
#include <chrono>

namespace ugarit::dbms::sql {
namespace {

using framework::MvccTransaction;
using framework::Status;
using framework::StatusDetail;

bool requires_analytics_path(Database &db,
                             MvccTransaction &tx,
                             const Select &sel,
                             bool caller_is_admin) {
    bool is_virtual_or_meta = false;
    if (sel.has_from && !sel.from_subquery) {
        if (sel.table.text.rfind("information_schema.", 0) == 0 ||
            sel.table.text.rfind("INFORMATION_SCHEMA.", 0) == 0) {
            is_virtual_or_meta = true;
        } else {
            bool vfound = false;
            std::vector<std::uint8_t> vdummy;
            if (db.store()->get(tx, sql_meta::view_key(sel.table.text), &vfound, &vdummy).ok() && vfound) {
                is_virtual_or_meta = true;
            } else {
                sql_meta::TableExtendedMeta tmeta;
                bool mfound = false;
                if (sql_meta::load_table_meta(*db.store(), tx, sel.table.text, tmeta, &mfound).ok() && mfound) {
                    for (const auto &ce : tmeta.columns) {
                        if (ce.logical_type != LogicalType::Native) { is_virtual_or_meta = true; break; }
                    }
                }
                if (!is_virtual_or_meta && !caller_is_admin) {
                    std::vector<framework::MvccRow> gov_probe;
                    if (db.store()->scan_prefix_page(tx, sql_meta::rls_prefix(sel.table.text), {}, 1U, &gov_probe).ok() && !gov_probe.empty()) {
                        is_virtual_or_meta = true;
                    } else if (db.store()->scan_prefix_page(tx, sql_meta::mask_prefix(sel.table.text), {}, 1U, &gov_probe).ok() && !gov_probe.empty()) {
                        is_virtual_or_meta = true;
                    }
                }
            }
        }
    }
    return is_virtual_or_meta ||
           !sel.has_from ||
           !sel.ctes.empty() ||
           sel.from_subquery != nullptr ||
           !sel.joins.empty() ||
           sel.join.has_value() ||
           sel.distinct ||
           (sel.where_expr && !sel.where) ||
           !sel.group_by_exprs.empty() ||
           !sel.group_by.empty() ||
           sel.having_expr != nullptr ||
           !sel.order_by.empty() ||
           !sel.unions.empty() ||
           (sel.where && sel.where->qualifier.has_value()) ||
           std::any_of(sel.items.begin(), sel.items.end(), [](const SelectItem &item) {
               if (item.agg != AggregateFunc::None || item.qualifier.has_value() ||
                   item.alias.has_value() || item.is_func_call || item.is_star) {
                   return true;
               }
               return item.expr && item.expr->kind != Expr::Kind::ColumnRef;
           });
}

} // namespace

Status SqlExecutor::build_or_fetch_plan(Database &db,
                                        MvccTransaction &tx,
                                        const Select &ast,
                                        std::string_view raw_sql_key,
                                        PhysicalPlan &out_plan) {
    const std::uint64_t epoch = db.schema_epoch_.load(std::memory_order_acquire);
    if (!raw_sql_key.empty() && db.plan_cache_.lookup(std::string(raw_sql_key), epoch, out_plan)) {
        db.monitor_.record_plan_cache_hit();
        return Status::Ok();
    }
    db.monitor_.record_plan_cache_miss();

    BoundQuery bound;
    auto st = bind_query(ast, *db.store(), *db.catalog(), tx, bound);
    if (!st.ok()) return st;

    st = optimize_query(
        bound, *db.store(), tx,
        [&](std::string_view tname, TableStorageKind &sk) -> Status {
            return db.get_table_storage_kind_locked(tx, tname, sk);
        },
        out_plan);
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
    PhysicalPlan plan;
    auto st = build_or_fetch_plan(db, tx, ast, raw_sql_key, plan);
    if (!st.ok()) return st;

    if (plan.short_circuit_empty) {
        out = {};
        out.columns = plan.bound.output_columns;
        return Status::Ok();
    }

    const Select &exec_sel = plan.optimized_select;
    if (requires_analytics_path(db, tx, exec_sel, caller_is_admin)) {
        st = db.execute_analytics_select_locked(tx, exec_sel, out, result_budget, caller_user, caller_is_admin);
    } else {
        BoundSelect bound;
        st = bind_select(exec_sel, *db.catalog(), tx, bound);
        if (!st.ok()) return st;
        TableStorageKind kind = TableStorageKind::Row;
        st = db.get_table_storage_kind_locked(tx, bound.table.name, kind);
        if (!st.ok()) return st;
        if (kind == TableStorageKind::Column) {
            ColumnStore col_store(*db.store(), *db.catalog());
            st = col_store.select(bound.table, tx, bound, out, result_budget);
        } else {
            st = db.execute_row_select_locked(tx, bound, out, result_budget);
        }
    }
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
    PhysicalPlan plan;
    auto st = build_or_fetch_plan(db, tx, *explain.select, {}, plan);
    if (!st.ok()) return st;

    format_explain_plan(plan, out);
    if (explain.analyze) {
        const auto t0 = std::chrono::steady_clock::now();
        QueryResult exec_out;
        st = execute_select(db, tx, *explain.select, exec_out, result_budget, caller_user, caller_is_admin);
        if (!st.ok()) return st;
        const auto us = std::chrono::duration_cast<std::chrono::microseconds>(
                            std::chrono::steady_clock::now() - t0)
                            .count();
        const std::int64_t next_step = static_cast<std::int64_t>(out.rows.size()) + 1;
        out.rows.push_back({next_step, std::string("ACTUAL_ROWS"), std::to_string(exec_out.rows.size())});
        out.rows.push_back({next_step + 1, std::string("ACTUAL_TIME_US"), std::to_string(us)});
    }
    return Status::Ok();
}

} // namespace ugarit::dbms::sql
