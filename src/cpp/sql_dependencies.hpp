#pragma once

// Which tables and views a stored query really reads, taken from its parsed
// form rather than from its text.

#include "ugarit/dbms/sql.hpp"

#include <string>
#include <string_view>
#include <unordered_set>
#include <variant>

namespace ugarit::dbms::sql_deps {

using NameSet = std::unordered_set<std::string>;

inline void collect_sources(const sql::Select &select, NameSet ctes, NameSet &out);

inline void collect_sources(const sql::Expr *expr, const NameSet &ctes, NameSet &out) {
    if (!expr) return;
    if (expr->subquery) collect_sources(*expr->subquery, ctes, out);
    collect_sources(expr->lhs.get(), ctes, out);
    collect_sources(expr->rhs.get(), ctes, out);
    collect_sources(expr->third.get(), ctes, out);
    for (const auto &arg : expr->args) collect_sources(arg.get(), ctes, out);
    for (const auto &branch : expr->when_clauses) {
        collect_sources(branch.when_expr.get(), ctes, out);
        collect_sources(branch.then_expr.get(), ctes, out);
    }
    if (expr->window) {
        for (const auto &key : expr->window->partition_by) collect_sources(key.get(), ctes, out);
        for (const auto &key : expr->window->order_by) collect_sources(key.expr.get(), ctes, out);
    }
}

inline void collect_sources(const sql::Select &select, NameSet ctes, NameSet &out) {
    if (select.graph) out.insert(select.graph->graph.text);
    for (const auto &cte : select.ctes) {
        if (cte.query && cte.recursive) {
            // The first term runs before the recursive name exists, so there
            // the name still means a stored table.
            sql::Select anchor = *cte.query;
            anchor.unions.clear();
            collect_sources(anchor, ctes, out);
            ctes.insert(cte.name.text);
            for (const auto &term : cte.query->unions) {
                if (term.right) collect_sources(*term.right, ctes, out);
            }
        } else if (cte.query) {
            collect_sources(*cte.query, ctes, out);
        }
        ctes.insert(cte.name.text);
    }
    if (select.has_from) {
        if (select.from_subquery) collect_sources(*select.from_subquery, ctes, out);
        else if (!ctes.contains(select.table.text)) out.insert(select.table.text);
        for (const auto &join : select.joins) {
            if (join.derived_subquery) collect_sources(*join.derived_subquery, ctes, out);
            else if (!ctes.contains(join.table.text)) out.insert(join.table.text);
            collect_sources(join.on_expr.get(), ctes, out);
        }
    }
    for (const auto &item : select.items) collect_sources(item.expr.get(), ctes, out);
    collect_sources(select.where_expr.get(), ctes, out);
    for (const auto &key : select.group_by_exprs) collect_sources(key.get(), ctes, out);
    collect_sources(select.having_expr.get(), ctes, out);
    for (const auto &key : select.order_by) collect_sources(key.expr.get(), ctes, out);
    for (const auto &term : select.unions) {
        if (term.right) collect_sources(*term.right, ctes, out);
    }
}

// Empty for text that no longer parses: such a query cannot run either.
inline NameSet query_sources(std::string_view query_sql) {
    NameSet out;
    sql::Statement statement;
    if (sql::parse(query_sql, statement).ok()) {
        if (const auto *select = std::get_if<sql::Select>(&statement)) collect_sources(*select, {}, out);
        if (const auto *graph = std::get_if<sql::CreateGraph>(&statement)) {
            for (const auto &element : graph->vertices) out.insert(element.table.text);
            for (const auto &element : graph->edges) out.insert(element.table.text);
        }
    }
    return out;
}

} // namespace ugarit::dbms::sql_deps
