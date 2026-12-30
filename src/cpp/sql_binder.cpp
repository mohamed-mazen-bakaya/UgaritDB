#include "governance/governance.hpp"
#include "statement_context.hpp"
#include "models.hpp"
#include "scripts.hpp"
#include "aggregates.hpp"
#include "ugarit/dbms/sql_binder.hpp"
#include "geometry.hpp"
#include "graphs.hpp"
#include "json.hpp"
#include "time_series.hpp"
#include "xml.hpp"
#include "recursion_guard.hpp"
#include "sql_table_meta.hpp"

#include <cctype>
#include <numeric>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace ugarit::dbms::sql {
namespace {

using framework::ColumnDef;
using framework::ColumnType;
using framework::Status;
using framework::StatusDetail;

using ColumnIndexes = std::unordered_map<std::string_view, std::size_t>;

Status at(std::size_t offset, std::string message, ugarit_status_t code = UGARIT_ERR_INVALID_ARG) {
    return Status::Error(code, StatusDetail::NONE, "SQL at byte " + std::to_string(offset) + ": " + message);
}

ColumnIndexes index_columns(const framework::TableSchema &table) {
    ColumnIndexes columns;
    for (std::size_t i = 0; i < table.columns.size(); ++i) {
        columns.emplace(table.columns[i].name, i);
    }
    return columns;
}

Status resolve(const ColumnIndexes &columns, const Name &name, std::size_t &out) {
    const auto found = columns.find(name.text);
    if (found == columns.end()) {
        return at(name.offset, "Unknown column " + name.text, UGARIT_ERR_NOT_FOUND);
    }
    out = found->second;
    return Status::Ok();
}

Status bind_literal(const ColumnDef &column, Literal &literal, bool writing) {
    auto &value = literal.value;
    if (std::holds_alternative<std::monostate>(value)) {
        if (writing && (!column.nullable || column.primary_key)) {
            return at(literal.offset, "Column " + column.name + " requires a non-NULL value");
        }
        return Status::Ok();
    }
    switch (column.type) {
    case ColumnType::INT64:
        if (std::holds_alternative<std::int64_t>(value)) return Status::Ok();
        break;
    case ColumnType::DOUBLE:
        if (const auto *integer = std::get_if<std::int64_t>(&value)) {
            value = static_cast<double>(*integer);
        }
        if (std::holds_alternative<double>(value)) return Status::Ok();
        break;
    case ColumnType::TEXT:
        if (std::holds_alternative<std::string>(value) && !literal.binary) return Status::Ok();
        break;
    case ColumnType::BLOB: // A text gives its UTF-8 bytes
        if (std::holds_alternative<std::string>(value)) return Status::Ok();
        break;
    case ColumnType::BOOL:
        if (std::holds_alternative<bool>(value)) return Status::Ok();
        break;
    }
    return at(literal.offset, "Literal type does not match column " + column.name);
}

Status bind_where(const framework::TableSchema &table, const ColumnIndexes &columns,
                  const std::optional<Predicate> &where, std::optional<BoundPredicate> &out) {
    if (!where) return Status::Ok();
    std::size_t index = 0;
    auto status = resolve(columns, where->column, index);
    if (!status.ok()) return status;
    BoundPredicate predicate{index, where->op, where->operand};
    if (predicate.op == PredicateOp::Equal) {
        status = bind_literal(table.columns[index], predicate.operand, false);
        if (!status.ok()) return status;
    }
    out = std::move(predicate);
    return Status::Ok();
}

} // namespace

Status bind_insert(const Insert &statement,
                   const framework::Catalog &catalog,
                   const framework::MvccTransaction &tx,
                   BoundInsert &out,
                   const std::vector<ColumnExtDef> &exts) {
    BoundInsert result;
    auto status = catalog.get_table(tx, statement.table.text, &result.table);
    if (!status.ok()) return status;
    const auto &schema_columns = result.table.columns;

    if (statement.columns.empty()) {
        result.columns.resize(schema_columns.size());
        std::iota(result.columns.begin(), result.columns.end(), std::size_t{0});
    } else {
        const auto columns = index_columns(result.table);
        std::vector<bool> included(schema_columns.size());
        for (const auto &name : statement.columns) {
            std::size_t index = 0;
            status = resolve(columns, name, index);
            if (!status.ok()) return status;
            if (included[index]) return at(name.offset, "Duplicate INSERT column " + name.text);
            included[index] = true;
            result.columns.push_back(index);
        }
        for (std::size_t i = 0; i < schema_columns.size(); ++i) {
            const auto &column = schema_columns[i];
            if (!included[i] && (!column.nullable || column.primary_key)) {
                return at(statement.table.offset, "INSERT omits required column " + column.name);
            }
        }
    }

    for (const auto &row : statement.rows) {
        statement_context.at_row(static_cast<std::size_t>(&row - statement.rows.data()), statement.rows.size());
        if (row.size() != result.columns.size()) {
            return at(row.empty() ? statement.table.offset : row.front().offset,
                      "INSERT value count does not match the target columns");
        }
        auto &bound_row = result.rows.emplace_back(row);
        for (std::size_t i = 0; i < bound_row.size(); ++i) {
            const auto column = result.columns[i];
            const auto &literal = bound_row[i];
            // The number gets the digits of the column when its limits are checked.
            if (column < exts.size() && exts[column].logical_type == LogicalType::Decimal &&
                (std::holds_alternative<std::int64_t>(literal.value) || std::holds_alternative<double>(literal.value))) {
                if (literal.rounded) return at(literal.offset, "A number with more than 15 digits for column " + schema_columns[column].name + " must be in quotes");
                continue;
            }
            status = bind_literal(schema_columns[column], bound_row[i], true);
            if (!status.ok()) return status;
        }
    }
    out = std::move(result);
    return Status::Ok();
}

Status bind_update(const Update &statement,
                   const framework::Catalog &catalog,
                   const framework::MvccTransaction &tx,
                   BoundMutation &out) {
    BoundMutation result;
    auto status = catalog.get_table(tx, statement.table.text, &result.table);
    if (!status.ok()) return status;
    const auto columns = index_columns(result.table);
    std::vector<bool> assigned(result.table.columns.size());
    for (const auto &assignment : statement.assignments) {
        std::size_t index = 0;
        status = resolve(columns, assignment.column, index);
        if (!status.ok()) return status;
        if (assigned[index]) return at(assignment.column.offset, "Duplicate UPDATE column " + assignment.column.text);
        assigned[index] = true;
        auto value = assignment.value;
        status = bind_literal(result.table.columns[index], value, true);
        if (!status.ok()) return status;
        result.assignments.push_back({index, std::move(value.value)});
    }
    status = bind_where(result.table, columns, statement.where, result.where);
    if (!status.ok()) return status;
    out = std::move(result);
    return Status::Ok();
}

Status bind_delete(const Delete &statement,
                   const framework::Catalog &catalog,
                   const framework::MvccTransaction &tx,
                   BoundMutation &out) {
    BoundMutation result;
    result.kind = MutationKind::Delete;
    auto status = catalog.get_table(tx, statement.table.text, &result.table);
    if (!status.ok()) return status;
    status = bind_where(result.table, index_columns(result.table), statement.where, result.where);
    if (!status.ok()) return status;
    result.limit = statement.limit;
    out = std::move(result);
    return Status::Ok();
}

namespace {

std::string lower_fn(std::string_view sv) {
    std::string out(sv);
    for (char &c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

bool info_schema_columns(std::string_view table_name, std::vector<framework::ColumnDef> &cols) {
    const std::string t = lower_fn(table_name);
    constexpr std::string_view schema = "information_schema.";
    if (const auto *of_governance = t.starts_with(schema) ? governance::view_columns(std::string_view(t).substr(schema.size())) : nullptr) {
        cols = *of_governance;
        return true;
    }
    if (t == "information_schema.tables") {
        cols = {{"table_name", ColumnType::TEXT, false, false},
                {"table_type", ColumnType::TEXT, false, false},
                {"storage_kind", ColumnType::TEXT, false, false}};
        return true;
    }
    if (t == "information_schema.columns") {
        cols = {{"table_name", ColumnType::TEXT, false, false},
                {"column_name", ColumnType::TEXT, false, false},
                {"ordinal_position", ColumnType::INT64, false, false},
                {"data_type", ColumnType::TEXT, false, false},
                {"is_nullable", ColumnType::TEXT, false, false},
                {"is_primary_key", ColumnType::BOOL, false, false},
                {"column_default", ColumnType::TEXT, true, false},
                {"sensitivity_label", ColumnType::TEXT, true, false}};
        return true;
    }
    if (t == "information_schema.routines") {
        cols = {{"routine_name", ColumnType::TEXT, false, false},
                {"routine_type", ColumnType::TEXT, false, false},
                {"package_name", ColumnType::TEXT, true, false},
                {"security", ColumnType::TEXT, false, false},
                {"language", ColumnType::TEXT, false, false},
                {"language_version", ColumnType::TEXT, false, false}};
        return true;
    }
    if (t == "information_schema.jobs") {
        cols = {{"job_name", ColumnType::TEXT, false, false},
                {"owner", ColumnType::TEXT, false, false},
                {"schedule", ColumnType::TEXT, false, false},
                {"paused", ColumnType::BOOL, false, false},
                {"next_run", ColumnType::TEXT, true, false},
                {"last_run", ColumnType::TEXT, true, false},
                {"milliseconds", ColumnType::DOUBLE, true, false},
                {"runs", ColumnType::INT64, false, false},
                {"failures", ColumnType::INT64, false, false},
                {"last_error", ColumnType::TEXT, true, false},
                {"statement", ColumnType::TEXT, false, false}};
        return true;
    }
    if (t == "information_schema.views") {
        cols = {{"table_name", ColumnType::TEXT, false, false},
                {"view_definition", ColumnType::TEXT, false, false}};
        return true;
    }
    if (t == "information_schema.property_graphs") {
        cols = {{"graph_name", ColumnType::TEXT, false, false},
                {"graph_definition", ColumnType::TEXT, false, false}};
        return true;
    }
    if (t == "information_schema.foreign_servers") {
        cols = {{"foreign_server_name", ColumnType::TEXT, false, false},
                {"foreign_data_wrapper_name", ColumnType::TEXT, false, false},
                {"options", ColumnType::TEXT, false, false}};
        return true;
    }
    if (t == "information_schema.models") {
        cols = {{"model_name", ColumnType::TEXT, false, false},
                {"inputs", ColumnType::TEXT, false, false},
                {"outputs", ColumnType::TEXT, false, false},
                {"size_bytes", ColumnType::INT64, false, false}};
        return true;
    }
    if (t == "information_schema.streams") {
        cols = {{"stream_name", ColumnType::TEXT, false, false},
                {"table_names", ColumnType::TEXT, false, false},
                {"keep", ColumnType::TEXT, true, false},
                {"last_change_id", ColumnType::TEXT, true, false}};
        return true;
    }
    if (t == "information_schema.prepared_transactions") {
        cols = {{"transaction_name", ColumnType::TEXT, false, false},
                {"username", ColumnType::TEXT, false, false},
                {"prepared_at", ColumnType::TEXT, false, false},
                {"changes", ColumnType::INT64, false, false}};
        return true;
    }
    if (t == "information_schema.pipes") {
        cols = {{"pipe_name", ColumnType::TEXT, false, false},
                {"server_name", ColumnType::TEXT, false, false},
                {"topic", ColumnType::TEXT, false, false},
                {"paused", ColumnType::BOOL, false, false},
                {"messages", ColumnType::INT64, false, false},
                {"skipped", ColumnType::INT64, false, false},
                {"places", ColumnType::TEXT, false, false},
                {"last_error", ColumnType::TEXT, true, false},
                {"statement", ColumnType::TEXT, true, false},
                {"stream_name", ColumnType::TEXT, true, false}};
        return true;
    }
    if (t == "information_schema.continuous_views") {
        cols = {{"view_name", ColumnType::TEXT, false, false},
                {"table_name", ColumnType::TEXT, false, false},
                {"up_to_date", ColumnType::BOOL, false, false},
                {"last_error", ColumnType::TEXT, true, false}};
        return true;
    }
    if (t == "information_schema.foreign_tables") {
        cols = {{"foreign_table_name", ColumnType::TEXT, false, false},
                {"foreign_server_name", ColumnType::TEXT, false, false},
                {"options", ColumnType::TEXT, false, false}};
        return true;
    }
    if (t == "information_schema.triggers") {
        cols = {{"trigger_name", ColumnType::TEXT, false, false},
                {"event_object_table", ColumnType::TEXT, false, false},
                {"action_timing", ColumnType::TEXT, false, false},
                {"event_manipulation", ColumnType::TEXT, false, false},
                {"action_orientation", ColumnType::TEXT, false, false},
                {"language_version", ColumnType::TEXT, false, false}};
        return true;
    }
    if (t == "information_schema.spatial_ref_sys") {
        cols = {{"srid", ColumnType::INT64, false, false}, {"name", ColumnType::TEXT, false, false}, {"unit", ColumnType::TEXT, false, false}};
        return true;
    }
    if (t == "information_schema.table_constraints") {
        cols = {{"table_name", ColumnType::TEXT, false, false},
                {"constraint_type", ColumnType::TEXT, false, false},
                {"detail", ColumnType::TEXT, false, false},
                {"constraint_name", ColumnType::TEXT, false, false}};
        return true;
    }
    if (t == "information_schema.key_column_usage") {
        cols = {{"table_name", ColumnType::TEXT, false, false},
                {"constraint_name", ColumnType::TEXT, false, false},
                {"constraint_type", ColumnType::TEXT, false, false},
                {"column_name", ColumnType::TEXT, false, false},
                {"ordinal_position", ColumnType::INT64, false, false},
                {"referenced_table_name", ColumnType::TEXT, true, false},
                {"referenced_column_name", ColumnType::TEXT, true, false},
                {"delete_rule", ColumnType::TEXT, true, false}};
        return true;
    }
    if (t == "information_schema.indexes") {
        cols = {{"table_name", ColumnType::TEXT, false, false},
                {"index_name", ColumnType::TEXT, false, false},
                {"column_name", ColumnType::TEXT, false, false},
                {"ordinal_position", ColumnType::INT64, false, false},
                {"is_unique", ColumnType::BOOL, false, false},
                {"index_type", ColumnType::TEXT, false, false},
                {"language", ColumnType::TEXT, true, false}};
        return true;
    }
    if (t == "information_schema.audit_log") {
        cols = {{"seq", ColumnType::INT64, false, false},
                {"timestamp_utc", ColumnType::TEXT, false, false},
                {"username", ColumnType::TEXT, false, false},
                {"action", ColumnType::TEXT, false, false},
                {"target", ColumnType::TEXT, false, false},
                {"status", ColumnType::TEXT, false, false}};
        return true;
    }
    if (t == "information_schema.partitions") {
        cols = {{"table_name", ColumnType::TEXT, false, false},
                {"partition_name", ColumnType::TEXT, false, false},
                {"strategy", ColumnType::TEXT, false, false},
                {"partition_column", ColumnType::TEXT, false, false},
                {"bound_detail", ColumnType::TEXT, false, false},
                {"retention", ColumnType::TEXT, true, false}};
        return true;
    }
    if (t == "information_schema.column_storage") {
        cols = {{"table_name", ColumnType::TEXT, false, false},
                {"column_name", ColumnType::TEXT, false, false},
                {"methods", ColumnType::TEXT, false, false},
                {"block_count", ColumnType::INT64, false, false},
                {"row_count", ColumnType::INT64, false, false},
                {"stored_bytes", ColumnType::INT64, false, false},
                {"raw_bytes", ColumnType::INT64, false, false}};
        return true;
    }
    if (t == "information_schema.table_statistics") {
        cols = {{"table_name", ColumnType::TEXT, false, false},
                {"row_count", ColumnType::INT64, false, false},
                {"column_name", ColumnType::TEXT, false, false},
                {"ndv", ColumnType::INT64, false, false},
                {"null_fraction", ColumnType::DOUBLE, false, false}};
        return true;
    }
    if (t == "information_schema.roles") {
        cols = {{"role_name", ColumnType::TEXT, false, false}, {"sensitivity_label", ColumnType::TEXT, false, false}};
        return true;
    }
    if (t == "information_schema.metrics") {
        cols = {{"metric_name", ColumnType::TEXT, false, false},
                {"metric_value", ColumnType::INT64, false, false}};
        return true;
    }
    if (t == "information_schema.locks") {
        cols = {{"transaction_id", ColumnType::INT64, false, false},
                {"username", ColumnType::TEXT, false, false},
                {"table_name", ColumnType::TEXT, true, false},
                {"lock_target", ColumnType::TEXT, false, false},
                {"lock_mode", ColumnType::TEXT, false, false},
                {"is_granted", ColumnType::BOOL, false, false},
                {"lock_count", ColumnType::INT64, false, false},
                {"waiting_ms", ColumnType::INT64, true, false}};
        return true;
    }
    if (t == "information_schema.slow_queries") {
        cols = {{"seq", ColumnType::INT64, false, false},
                {"timestamp_utc", ColumnType::TEXT, false, false},
                {"username", ColumnType::TEXT, false, false},
                {"duration_us", ColumnType::INT64, false, false},
                {"sql_text", ColumnType::TEXT, false, false}};
        return true;
    }
    if (t == "information_schema.cluster_servers") {
        cols = {{"server_name", ColumnType::TEXT, false, false},
                {"role", ColumnType::TEXT, false, false},
                {"state", ColumnType::TEXT, false, false},
                {"client_address", ColumnType::TEXT, false, false},
                {"cluster_address", ColumnType::TEXT, false, false},
                {"votes", ColumnType::BOOL, false, false},
                {"applied_index", ColumnType::INT64, false, false},
                {"delay_ms", ColumnType::INT64, true, false},
                {"running_statements", ColumnType::INT64, true, false}};
        return true;
    }
    if (t == "information_schema.cluster_partitions") {
        cols = {{"table_name", ColumnType::TEXT, false, false},
                {"partition_name", ColumnType::TEXT, false, false},
                {"server_name", ColumnType::TEXT, false, false},
                {"state", ColumnType::TEXT, false, false}};
        return true;
    }
    if (t == "information_schema.object_usage") {
        cols = {{"object_type", ColumnType::TEXT, false, false},
                {"object_name", ColumnType::TEXT, false, false},
                {"table_name", ColumnType::TEXT, true, false},
                {"size_bytes", ColumnType::INT64, true, false},
                {"known_since", ColumnType::TEXT, true, false},
                {"last_read", ColumnType::TEXT, true, false},
                {"last_write", ColumnType::TEXT, true, false},
                {"unused_days", ColumnType::INT64, true, false},
                {"needed_for", ColumnType::TEXT, true, false}};
        return true;
    }
    if (t == "information_schema.components") {
        cols = {{"name", ColumnType::TEXT, false, false},
                {"version", ColumnType::TEXT, false, false},
                {"status", ColumnType::TEXT, false, false},
                {"problem_id", ColumnType::TEXT, true, false},
                {"severity", ColumnType::TEXT, true, false},
                {"fixed_in", ColumnType::TEXT, true, false},
                {"summary", ColumnType::TEXT, true, false}};
        return true;
    }
    if (t == "information_schema.health") {
        cols = {{"component", ColumnType::TEXT, false, false},
                {"status", ColumnType::TEXT, false, false},
                {"detail", ColumnType::TEXT, false, false}};
        return true;
    }
    if (t == "information_schema.schemata") {
        cols = {{"schema_name", ColumnType::TEXT, false, false},
                {"owner", ColumnType::TEXT, false, false}};
        return true;
    }
    if (t == "information_schema.sequences") {
        cols = {{"sequence_name", ColumnType::TEXT, false, false},
                {"current_value", ColumnType::INT64, false, false},
                {"increment_by", ColumnType::INT64, false, false}};
        return true;
    }
    if (t == "information_schema.object_dependencies") {
        cols = {{"object_type", ColumnType::TEXT, false, false},
                {"object_name", ColumnType::TEXT, false, false},
                {"depends_on_table", ColumnType::TEXT, false, false}};
        return true;
    }
    return false;
}

// What a qualifier names: an alias, or else the table behind one.
std::string BoundSource::*source_naming(const std::vector<BoundSource> &sources, const std::optional<Name> &qualifier) {
    const bool alias = qualifier && std::any_of(sources.begin(), sources.end(),
                                                [&](const auto &source) { return source.alias == qualifier->text; });
    return alias ? &BoundSource::alias : &BoundSource::name;
}

Status resolve_source_column(const std::vector<BoundSource> &local_sources,
                             const std::vector<BoundSource> *outer_sources,
                             const std::optional<Name> &qualifier,
                             const Name &col_name,
                             BoundColumnRef &out_ref) {
    auto search_in = [&](const std::vector<BoundSource> &srcs, bool is_outer) -> int {
        int matches = 0;
        const auto source = source_naming(srcs, qualifier);
        // In a subquery an alias of the query around it comes before the name of
        // a table that has another alias.
        if (!is_outer && outer_sources != nullptr && qualifier && source == &BoundSource::name &&
            source_naming(*outer_sources, qualifier) == &BoundSource::alias) return 0;
        for (const auto &s : srcs) {
            if (qualifier && s.*source != qualifier->text) continue;
            for (const auto &c : s.columns) {
                if (c.name == col_name.text) {
                    out_ref = BoundColumnRef{s.alias, c.name, c.type, is_outer};
                    ++matches;
                }
            }
        }
        return matches;
    };

    const int local_matches = search_in(local_sources, false);
    if (local_matches > 1) {
        return at(col_name.offset, "Ambiguous column " + col_name.text, UGARIT_ERR_INVALID_ARG);
    }
    if (local_matches == 1) {
        return Status::Ok();
    }
    if (outer_sources != nullptr) {
        // They hold every query around this one, the nearest last, and the nearest
        // wins. The executor reports two matches in the same query.
        if (search_in(*outer_sources, true) > 0) return Status::Ok();
    }
    return at(col_name.offset,
              qualifier ? ("Unknown column " + qualifier->text + "." + col_name.text)
                        : ("Unknown column " + col_name.text),
              UGARIT_ERR_NOT_FOUND);
}

Status bind_expr_node(const Expr &expr, const std::vector<BoundSource> &local_sources, const std::vector<BoundSource> *outer_sources,
                      const std::vector<framework::ColumnDef> *output_aliases, const framework::MvccStore &store, const framework::Catalog &catalog,
                      const framework::MvccTransaction &tx, const std::unordered_map<std::string, std::vector<framework::ColumnDef>> &ctes,
                      BoundQuery &bound, ColumnType &out_type);

Status bind_source_spec(const Name &table_name,
                        const std::optional<Name> &alias,
                        const std::shared_ptr<Select> &subq,
                        const framework::MvccStore &store,
                        const framework::Catalog &catalog,
                        const framework::MvccTransaction &tx,
                        const std::vector<BoundSource> *outer_sources,
                        const std::unordered_map<std::string, std::vector<framework::ColumnDef>> &ctes,
                        const std::vector<BoundSource> &before,
                        BoundSource &out_source) {
    if (subq && subq->function) {
        // Its arguments see the tables before it.
        BoundQuery arguments;
        for (const auto &item : subq->items) {
            ColumnType type = ColumnType::TEXT;
            const auto st = bind_expr_node(*item.expr, before, outer_sources, nullptr, store, catalog, tx, ctes, arguments, type);
            if (!st.ok()) return st;
        }
        if (arguments.has_aggregates || arguments.has_windows) return at(table_name.offset, "A function in FROM takes no aggregates");
        for (const auto &edges : subq->function->edges) {
            BoundQuery bound;
            const auto st = bind_query(*edges.query, store, catalog, tx, bound, outer_sources, nullptr);
            if (!st.ok()) return st;
        }
        out_source.kind = BoundSource::Kind::DerivedSubquery;
        out_source.name = out_source.alias = table_name.text;
        out_source.columns = subq->function->columns;
        if (subq->function->kind == sql::TableFunction::Kind::Routine) {
            sql::RoutineSignature routine;
            std::vector<sql::ColumnExtDef> types;
            auto st = scripts::load(store, tx, sql::RoutineKind::Function, subq->function->routine, routine);
            if (st.ok()) st = scripts::table_columns(*subq->function, routine, out_source.columns, types);
            if (!st.ok()) return at(table_name.offset, st.message, st.code);
        }
        return Status::Ok();
    }
    if (subq) {
        BoundQuery sub_bound;
        Status st;
        if (subq->graph) {
            Select expanded;
            st = graphs::expand(store, tx, catalog, *subq->graph, expanded);
            if (st.ok()) st = bind_query(expanded, store, catalog, tx, sub_bound, outer_sources, nullptr);
        } else {
            st = bind_query(*subq, store, catalog, tx, sub_bound, outer_sources, &ctes);
        }
        if (!st.ok()) return st;
        out_source.kind = BoundSource::Kind::DerivedSubquery;
        out_source.name = alias ? alias->text : "subquery";
        out_source.alias = alias ? alias->text : "subquery";
        out_source.columns = std::move(sub_bound.output_columns);
        return Status::Ok();
    }
    std::vector<framework::ColumnDef> vcols;
    if (info_schema_columns(table_name.text, vcols)) {
        out_source.kind = BoundSource::Kind::VirtualSchema;
        out_source.name = table_name.text;
        out_source.alias = alias ? alias->text : table_name.text;
        out_source.columns = std::move(vcols);
        return Status::Ok();
    }
    if (auto cit = ctes.find(table_name.text); cit != ctes.end()) {
        out_source.kind = BoundSource::Kind::Cte;
        out_source.name = table_name.text;
        out_source.alias = alias ? alias->text : table_name.text;
        out_source.columns = cit->second;
        return Status::Ok();
    }
    {
        bool vfound = false;
        std::vector<std::uint8_t> vraw;
        auto st = store.get(tx, sql_meta::view_key(table_name.text), &vfound, &vraw);
        if (!st.ok()) return st;
        if (vfound) {
            const RecursionScope scope(view_nesting, max_view_nesting);
            if (!scope.within_limit()) {
                return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE,
                                     "View nesting exceeds limit at " + table_name.text);
            }
            sql_meta::StoredView sv;
            st = sql_meta::decode_view(vraw, table_name.text, sv);
            if (!st.ok()) return st;
            Statement vstmt;
            st = parse(sv.select_sql, vstmt);
            if (!st.ok()) return st;
            const auto *vsel = std::get_if<Select>(&vstmt);
            if (!vsel) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "View is not a SELECT");
            BoundQuery vbound;
            st = bind_query(*vsel, store, catalog, tx, vbound, nullptr, nullptr); // Never the names of the query around it
            if (!st.ok()) return st;
            out_source.kind = BoundSource::Kind::View;
            out_source.name = table_name.text;
            out_source.alias = alias ? alias->text : table_name.text;
            out_source.columns = std::move(vbound.output_columns);
            return Status::Ok();
        }
    }
    framework::TableSchema tbl;
    auto st = catalog.get_table(tx, table_name.text, &tbl);
    if (!st.ok()) return st;
    out_source.kind = BoundSource::Kind::BaseTable;
    out_source.name = tbl.name;
    out_source.alias = alias ? alias->text : tbl.name;
    out_source.columns = tbl.columns;
    out_source.table_schema = std::move(tbl);
    return Status::Ok();
}

Status bind_expr_node(const Expr &expr,
                      const std::vector<BoundSource> &local_sources,
                      const std::vector<BoundSource> *outer_sources,
                      const std::vector<framework::ColumnDef> *output_aliases,
                      const framework::MvccStore &store,
                      const framework::Catalog &catalog,
                      const framework::MvccTransaction &tx,
                      const std::unordered_map<std::string, std::vector<framework::ColumnDef>> &ctes,
                      BoundQuery &bound,
                      ColumnType &out_type) {
    const RecursionScope recursion(evaluation_depth, max_evaluation_depth);
    if (!recursion.within_limit()) {
        return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE, "Query nesting exceeds limit");
    }
    switch (expr.kind) {
    case Expr::Kind::Literal:
        if (std::holds_alternative<std::int64_t>(expr.literal.value)) out_type = ColumnType::INT64;
        else if (std::holds_alternative<double>(expr.literal.value)) out_type = ColumnType::DOUBLE;
        else if (std::holds_alternative<bool>(expr.literal.value)) out_type = ColumnType::BOOL;
        else out_type = expr.literal.binary ? ColumnType::BLOB : ColumnType::TEXT;
        return Status::Ok();

    case Expr::Kind::ColumnRef: {
        BoundColumnRef ref;
        auto st = resolve_source_column(local_sources, outer_sources, expr.qualifier, expr.column, ref);
        if (!st.ok() && !expr.qualifier && output_aliases != nullptr) {
            for (const auto &oa : *output_aliases) {
                if (oa.name == expr.column.text) {
                    out_type = oa.type;
                    return Status::Ok();
                }
            }
        }
        if (!st.ok()) return st;
        out_type = ref.type;
        bound.resolved_columns.push_back(std::move(ref));
        return Status::Ok();
    }

    case Expr::Kind::Unary: {
        ColumnType t = ColumnType::TEXT;
        auto st = bind_expr_node(*expr.lhs, local_sources, outer_sources, output_aliases, store, catalog, tx, ctes, bound, t);
        if (!st.ok()) return st;
        if (expr.unary_op == UnaryOp::Not || expr.unary_op == UnaryOp::IsNull || expr.unary_op == UnaryOp::IsNotNull) {
            out_type = ColumnType::BOOL;
        } else {
            out_type = t;
        }
        return Status::Ok();
    }

    case Expr::Kind::Binary: {
        ColumnType lt = ColumnType::TEXT, rt = ColumnType::TEXT;
        auto st = bind_expr_node(*expr.lhs, local_sources, outer_sources, output_aliases, store, catalog, tx, ctes, bound, lt);
        if (!st.ok()) return st;
        st = bind_expr_node(*expr.rhs, local_sources, outer_sources, output_aliases, store, catalog, tx, ctes, bound, rt);
        if (!st.ok()) return st;
        switch (expr.binary_op) {
        case BinaryOp::Or:
        case BinaryOp::And:
        case BinaryOp::Eq:
        case BinaryOp::Ne:
        case BinaryOp::Lt:
        case BinaryOp::Le:
        case BinaryOp::Gt:
        case BinaryOp::Ge:
            out_type = ColumnType::BOOL;
            break;
        case BinaryOp::Concat:
            out_type = ColumnType::TEXT;
            break;
        case BinaryOp::Add:
        case BinaryOp::Sub:
        case BinaryOp::Mul:
        case BinaryOp::Div:
        case BinaryOp::Mod:
            out_type = (lt == ColumnType::DOUBLE || rt == ColumnType::DOUBLE ||
                        (expr.binary_op == BinaryOp::Div && (lt != ColumnType::INT64 || rt != ColumnType::INT64)))
                           ? ColumnType::DOUBLE
                           : ColumnType::INT64;
            break;
        }
        return Status::Ok();
    }

    case Expr::Kind::Like: {
        ColumnType lt = ColumnType::TEXT, rt = ColumnType::TEXT;
        auto st = bind_expr_node(*expr.lhs, local_sources, outer_sources, output_aliases, store, catalog, tx, ctes, bound, lt);
        if (!st.ok()) return st;
        st = bind_expr_node(*expr.rhs, local_sources, outer_sources, output_aliases, store, catalog, tx, ctes, bound, rt);
        if (!st.ok()) return st;
        out_type = ColumnType::BOOL;
        return Status::Ok();
    }

    case Expr::Kind::Between: {
        ColumnType t = ColumnType::TEXT;
        auto st = bind_expr_node(*expr.lhs, local_sources, outer_sources, output_aliases, store, catalog, tx, ctes, bound, t);
        if (!st.ok()) return st;
        st = bind_expr_node(*expr.rhs, local_sources, outer_sources, output_aliases, store, catalog, tx, ctes, bound, t);
        if (!st.ok()) return st;
        st = bind_expr_node(*expr.third, local_sources, outer_sources, output_aliases, store, catalog, tx, ctes, bound, t);
        if (!st.ok()) return st;
        out_type = ColumnType::BOOL;
        return Status::Ok();
    }

    case Expr::Kind::InList: {
        ColumnType t = ColumnType::TEXT;
        auto st = bind_expr_node(*expr.lhs, local_sources, outer_sources, output_aliases, store, catalog, tx, ctes, bound, t);
        if (!st.ok()) return st;
        for (const auto &a : expr.args) {
            st = bind_expr_node(*a, local_sources, outer_sources, output_aliases, store, catalog, tx, ctes, bound, t);
            if (!st.ok()) return st;
        }
        out_type = ColumnType::BOOL;
        return Status::Ok();
    }

    case Expr::Kind::InSubquery: {
        ColumnType t = ColumnType::TEXT;
        auto st = bind_expr_node(*expr.lhs, local_sources, outer_sources, output_aliases, store, catalog, tx, ctes, bound, t);
        if (!st.ok()) return st;
        std::vector<BoundSource> merged_outer;
        if (outer_sources) merged_outer.insert(merged_outer.end(), outer_sources->begin(), outer_sources->end());
        merged_outer.insert(merged_outer.end(), local_sources.begin(), local_sources.end());
        BoundQuery sq_bound;
        st = bind_query(*expr.subquery, store, catalog, tx, sq_bound, &merged_outer, &ctes);
        if (!st.ok()) return st;
        out_type = ColumnType::BOOL;
        return Status::Ok();
    }

    case Expr::Kind::Exists:
    case Expr::Kind::ScalarSubquery: {
        std::vector<BoundSource> merged_outer;
        if (outer_sources) merged_outer.insert(merged_outer.end(), outer_sources->begin(), outer_sources->end());
        merged_outer.insert(merged_outer.end(), local_sources.begin(), local_sources.end());
        BoundQuery sq_bound;
        auto st = bind_query(*expr.subquery, store, catalog, tx, sq_bound, &merged_outer, &ctes);
        if (!st.ok()) return st;
        if (expr.kind == Expr::Kind::Exists) {
            out_type = ColumnType::BOOL;
        } else {
            out_type = sq_bound.output_columns.empty() ? ColumnType::TEXT : sq_bound.output_columns.front().type;
        }
        return Status::Ok();
    }

    case Expr::Kind::Case: {
        ColumnType res_type = ColumnType::TEXT;
        if (expr.lhs) {
            ColumnType t = ColumnType::TEXT;
            auto st = bind_expr_node(*expr.lhs, local_sources, outer_sources, output_aliases, store, catalog, tx, ctes, bound, t);
            if (!st.ok()) return st;
        }
        for (const auto &wc : expr.when_clauses) {
            ColumnType wt = ColumnType::TEXT, tt = ColumnType::TEXT;
            auto st = bind_expr_node(*wc.when_expr, local_sources, outer_sources, output_aliases, store, catalog, tx, ctes, bound, wt);
            if (!st.ok()) return st;
            st = bind_expr_node(*wc.then_expr, local_sources, outer_sources, output_aliases, store, catalog, tx, ctes, bound, tt);
            if (!st.ok()) return st;
            res_type = tt;
        }
        if (expr.third) {
            ColumnType et = ColumnType::TEXT;
            auto st = bind_expr_node(*expr.third, local_sources, outer_sources, output_aliases, store, catalog, tx, ctes, bound, et);
            if (!st.ok()) return st;
        }
        out_type = res_type;
        return Status::Ok();
    }

    case Expr::Kind::Cast: {
        ColumnType t = ColumnType::TEXT;
        auto st = bind_expr_node(*expr.lhs, local_sources, outer_sources, output_aliases, store, catalog, tx, ctes, bound, t);
        if (!st.ok()) return st;
        out_type = expr.cast_type;
        return Status::Ok();
    }

    case Expr::Kind::FuncCall:
    case Expr::Kind::WindowCall: {
        const std::string fn = lower_fn(expr.func_name);
        const bool is_agg = is_aggregate_function(fn);
        const bool is_win = (expr.kind == Expr::Kind::WindowCall) || is_window_function(fn);
        if (is_agg) bound.has_aggregates = true;
        if (is_win) bound.has_windows = true;
        if (!is_builtin_scalar_function(fn) && !is_agg && !is_win) {
            bool udf_found = false;
            std::vector<std::uint8_t> udf_raw;
            auto st = store.get(tx, "__sys/routines/functions/" + fn, &udf_found, &udf_raw);
            if (!st.ok()) return st;
            if (!udf_found && fn.find('.') != std::string::npos) {
                sql::RoutineSignature of_package;
                st = scripts::load(store, tx, sql::RoutineKind::Function, expr.func_name, of_package);
                if (!st.ok()) return at(expr.offset, st.message, st.code);
                udf_found = true;
            }
            if (!udf_found) {
                return at(expr.offset, "Unknown function " + expr.func_name, UGARIT_ERR_NOT_FOUND);
            }
        }
        ColumnType first = ColumnType::TEXT;
        for (const auto &a : expr.args) {
            ColumnType aty = ColumnType::TEXT;
            auto st = bind_expr_node(*a, local_sources, outer_sources, output_aliases, store, catalog, tx, ctes, bound, aty);
            if (!st.ok()) return st;
            if (a == expr.args.front()) first = aty;
        }
        if (expr.window) {
            for (const auto &pb : expr.window->partition_by) {
                ColumnType pt = ColumnType::TEXT;
                auto st = bind_expr_node(*pb, local_sources, outer_sources, output_aliases, store, catalog, tx, ctes, bound, pt);
                if (!st.ok()) return st;
            }
            for (const auto &ob : expr.window->order_by) {
                ColumnType ot = ColumnType::TEXT;
                auto st = bind_expr_node(*ob.expr, local_sources, outer_sources, output_aliases, store, catalog, tx, ctes, bound, ot);
                if (!st.ok()) return st;
            }
        }
        if (const auto *spatial = geometry::find_function(fn)) {
            out_type = spatial->type;
        } else if (const auto known = aggregates::type_of(fn)) {
            out_type = *known;
        } else if (fn == "grouping") {
            out_type = ColumnType::INT64;
        } else if (fn == "predict") {
            models::Entry model;
            const auto *name = expr.args.empty() ? nullptr : std::get_if<std::string>(&expr.args[0]->literal.value);
            auto st = name == nullptr ? at(expr.offset, "PREDICT needs a model") : models::load(store, tx, *name, model);
            if (st.ok()) st = models::type_of(model, expr, out_type);
            if (!st.ok()) return at(expr.offset, st.message, st.code);
        } else if (times::is_function(fn)) {
            out_type = times::type_of(fn, first);
        } else if (xml::is_function(fn)) {
            out_type = xml::type_of(fn);
        } else if (json::is_function(fn)) {
            out_type = json::type_of(fn);
        } else if (fn == "first_value" || fn == "last_value") {
            out_type = first;
        } else if (fn == "count" || fn == "row_number" || fn == "rank" || fn == "dense_rank" ||
            fn == "length" || fn == "char_length" || fn == "ascii" || fn == "strpos" ||
            fn == "instr" || fn == "epoch_seconds" || fn == "unix_timestamp" ||
            fn == "octet_length" || fn == "nextval" || fn == "currval" || fn == "json_array_length") {
            out_type = ColumnType::INT64;
        } else if (fn == "avg" || fn == "sqrt" || fn == "pow" || fn == "power" || fn == "exp" ||
                   fn == "ln" || fn == "log" || fn == "log10" || fn == "pi" || fn == "text_rank" || fn == "interpolate") {
            out_type = ColumnType::DOUBLE;
        } else if (fn == "unhex") {
            out_type = ColumnType::BLOB;
        } else if (fn == "json_valid" || fn == "text_match") {
            out_type = ColumnType::BOOL;
        } else {
            out_type = ColumnType::TEXT;
        }
        return Status::Ok();
    }
    }
    return Status::Ok();
}

std::string infer_item_name(const SelectItem &item, std::size_t idx) {
    if (item.alias) return item.alias->text;
    if (!item.column.text.empty()) return item.column.text;
    if (item.expr && item.expr->kind == Expr::Kind::ColumnRef) return item.expr->column.text;
    if (item.expr && (item.expr->kind == Expr::Kind::FuncCall || item.expr->kind == Expr::Kind::WindowCall)) {
        return lower_fn(item.expr->func_name);
    }
    return "col_" + std::to_string(idx);
}

} // namespace

bool is_builtin_scalar_function(std::string_view fn) {
    static const std::unordered_set<std::string_view> kScalarFns{
        "abs", "ascii", "ceil", "ceiling", "char_length", "chr", "coalesce", "concat", "concat_ws",
        "current_date", "current_timestamp", "current_user", "currval", "epoch_seconds", "exp",
        "floor", "greatest", "grouping", "hex", "ifnull", "instr", "json_array_length", "json_extract", "json_keys",
        "json_type", "json_valid", "lcase", "least", "left", "length", "ln", "log", "log10",
        "lower", "lpad", "ltrim", "mod", "nextval", "now", "nullif", "nvl", "octet_length", "pi", "pow", "power", "predict",
        "repeat", "replace", "reverse", "right", "round", "rpad", "rtrim", "sign", "sqrt",
        "strpos", "substr", "substring", "text_match", "text_rank", "trim", "trunc", "truncate", "ucase", "unhex", "unix_timestamp",
        "ugaritscript_version", "upper", "version"
    };
    const auto name = lower_fn(fn);
    return kScalarFns.contains(name) || geometry::find_function(name) != nullptr || times::is_function(name) || xml::is_function(name) || json::is_function(name);
}

bool is_aggregate_function(std::string_view fn) {
    return aggregates::find(lower_fn(fn)) != AggregateFunc::None;
}

bool is_window_function(std::string_view fn) {
    static const std::unordered_set<std::string_view> kWinFns{
        "row_number", "rank", "dense_rank", "lag", "lead", "first_value", "last_value", "interpolate"
    };
    const auto name = lower_fn(fn);
    const auto function = aggregates::find(name);
    return kWinFns.contains(name) || (function != AggregateFunc::None && function != AggregateFunc::XmlAgg && !aggregates::keeps_values(function));
}

Status bind_query(const Select &select,
                  const framework::MvccStore &store,
                  const framework::Catalog &catalog,
                  const framework::MvccTransaction &tx,
                  BoundQuery &out,
                  const std::vector<BoundSource> *outer_sources,
                  const std::unordered_map<std::string, std::vector<framework::ColumnDef>> *outer_ctes) {
    BoundQuery result;
    result.ast = &select;

    std::unordered_map<std::string, std::vector<framework::ColumnDef>> local_ctes;
    if (outer_ctes) local_ctes = *outer_ctes;

    for (const auto &cte : select.ctes) {
        result.cte_names.push_back(cte.name.text);
        result.cte_recursive.push_back(cte.recursive);
        auto apply_cte_aliases = [&](std::vector<framework::ColumnDef> &cols) -> Status {
            if (!cte.column_aliases.empty()) {
                if (cte.column_aliases.size() != cols.size()) {
                    return at(cte.name.offset, "CTE column alias count mismatch");
                }
                for (std::size_t i = 0; i < cte.column_aliases.size(); ++i) {
                    cols[i].name = cte.column_aliases[i].text;
                }
            }
            return Status::Ok();
        };
        if (cte.rows) {
            local_ctes[cte.name.text] = cte.rows->columns;
        } else if (cte.recursive && !cte.query->unions.empty()) {
            Select base_only = *cte.query;
            base_only.unions.clear();
            BoundQuery base_bound;
            auto st = bind_query(base_only, store, catalog, tx, base_bound, outer_sources, &local_ctes);
            if (!st.ok()) return st;
            st = apply_cte_aliases(base_bound.output_columns);
            if (!st.ok()) return st;
            local_ctes[cte.name.text] = std::move(base_bound.output_columns);
            for (const auto &u : cte.query->unions) {
                BoundQuery ubound;
                st = bind_query(*u.right, store, catalog, tx, ubound, outer_sources, &local_ctes);
                if (!st.ok()) return st;
            }
        } else {
            BoundQuery cte_bound;
            auto st = bind_query(*cte.query, store, catalog, tx, cte_bound, outer_sources, &local_ctes);
            if (!st.ok()) return st;
            st = apply_cte_aliases(cte_bound.output_columns);
            if (!st.ok()) return st;
            local_ctes[cte.name.text] = std::move(cte_bound.output_columns);
        }
    }

    std::vector<BoundSource> local_sources;
    if (select.has_from) {
        BoundSource base;
        auto st = bind_source_spec(select.table, select.table_alias, select.from_subquery,
                                   store, catalog, tx, outer_sources, local_ctes, local_sources, base);
        if (!st.ok()) return st;
        local_sources.push_back(base);
        result.from = std::move(base);

        auto bind_join_clause = [&](const JoinClause &jc) -> Status {
            BoundSource jsrc;
            auto jst = bind_source_spec(jc.table, jc.alias, jc.derived_subquery,
                                        store, catalog, tx, outer_sources, local_ctes, local_sources, jsrc);
            if (!jst.ok()) return jst;
            local_sources.push_back(jsrc);
            result.joins.push_back({jc.kind, std::move(jsrc)});
            if (jc.on_expr) {
                ColumnType ot = ColumnType::BOOL;
                jst = bind_expr_node(*jc.on_expr, local_sources, outer_sources, nullptr, store, catalog, tx, local_ctes, result, ot);
                if (!jst.ok()) return jst;
            } else if (jc.kind != JoinKind::Cross && !jc.left_column.text.empty()) {
                BoundColumnRef ref;
                jst = resolve_source_column(local_sources, outer_sources, jc.left_qualifier, jc.left_column, ref);
                if (!jst.ok()) return jst;
                result.resolved_columns.push_back(std::move(ref));
                jst = resolve_source_column(local_sources, outer_sources, jc.right_qualifier, jc.right_column, ref);
                if (!jst.ok()) return jst;
                result.resolved_columns.push_back(std::move(ref));
            }
            return Status::Ok();
        };

        if (!select.joins.empty()) {
            for (const auto &jc : select.joins) {
                st = bind_join_clause(jc);
                if (!st.ok()) return st;
            }
        } else if (select.join) {
            st = bind_join_clause(*select.join);
            if (!st.ok()) return st;
        }
    }

    if (select.where_expr) {
        ColumnType wt = ColumnType::BOOL;
        auto st = bind_expr_node(*select.where_expr, local_sources, outer_sources, nullptr, store, catalog, tx, local_ctes, result, wt);
        if (!st.ok()) return st;
    } else if (select.where) {
        BoundColumnRef ref;
        auto st = resolve_source_column(local_sources, outer_sources, select.where->qualifier, select.where->column, ref);
        if (!st.ok()) return st;
        result.resolved_columns.push_back(std::move(ref));
    }

    if (select.all_columns && select.items.empty()) {
        for (const auto &s : local_sources) {
            result.output_columns.insert(result.output_columns.end(), s.columns.begin(), s.columns.end());
        }
    } else {
        for (std::size_t idx = 0; idx < select.items.size(); ++idx) {
            const auto &item = select.items[idx];
            if (item.is_star) {
                bool matched_src = false;
                const auto source = source_naming(local_sources, item.qualifier);
                for (const auto &s : local_sources) {
                    if (!item.qualifier || s.*source == item.qualifier->text) {
                        result.output_columns.insert(result.output_columns.end(), s.columns.begin(), s.columns.end());
                        matched_src = true;
                    }
                }
                if (!matched_src && item.qualifier) {
                    return at(item.qualifier->offset, "Unknown table qualifier " + item.qualifier->text, UGARIT_ERR_NOT_FOUND);
                }
                continue;
            }
            ColumnType col_type = ColumnType::TEXT;
            if (item.expr) {
                auto st = bind_expr_node(*item.expr, local_sources, outer_sources, nullptr, store, catalog, tx, local_ctes, result, col_type);
                if (!st.ok()) return st;
            } else if (item.agg != AggregateFunc::None) {
                result.has_aggregates = true;
                if (item.agg != AggregateFunc::CountStar && !item.column.text.empty()) {
                    BoundColumnRef ref;
                    auto st = resolve_source_column(local_sources, outer_sources, item.qualifier, item.column, ref);
                    if (!st.ok()) return st;
                    result.resolved_columns.push_back(std::move(ref));
                }
                col_type = (item.agg == AggregateFunc::CountStar || item.agg == AggregateFunc::Count)
                               ? ColumnType::INT64
                               : ColumnType::DOUBLE;
            } else if (!item.column.text.empty()) {
                BoundColumnRef ref;
                auto st = resolve_source_column(local_sources, outer_sources, item.qualifier, item.column, ref);
                if (!st.ok()) return st;
                col_type = ref.type;
                result.resolved_columns.push_back(std::move(ref));
            }
            result.output_columns.push_back({infer_item_name(item, idx), col_type, true, false});
        }
        if (result.output_columns.empty() && select.all_columns) {
            for (const auto &s : local_sources) {
                result.output_columns.insert(result.output_columns.end(), s.columns.begin(), s.columns.end());
            }
        }
    }

    for (const auto &gb : select.group_by_exprs) {
        ColumnType gt = ColumnType::TEXT;
        auto st = bind_expr_node(*gb, local_sources, outer_sources, &result.output_columns, store, catalog, tx, local_ctes, result, gt);
        if (!st.ok()) return st;
    }
    if (select.having_expr) {
        ColumnType ht = ColumnType::BOOL;
        auto st = bind_expr_node(*select.having_expr, local_sources, outer_sources, &result.output_columns, store, catalog, tx, local_ctes, result, ht);
        if (!st.ok()) return st;
    }
    for (const auto &ob : select.order_by) {
        if (ob.expr->kind == Expr::Kind::Literal && std::holds_alternative<std::int64_t>(ob.expr->literal.value)) {
            const auto ord = std::get<std::int64_t>(ob.expr->literal.value);
            if (ord < 1 || static_cast<std::size_t>(ord) > result.output_columns.size()) {
                return at(ob.expr->offset, "ORDER BY column ordinal out of range");
            }
            continue;
        }
        ColumnType ot = ColumnType::TEXT;
        auto st = bind_expr_node(*ob.expr, local_sources, outer_sources, &result.output_columns, store, catalog, tx, local_ctes, result, ot);
        if (!st.ok()) return st;
    }
    for (const auto &u : select.unions) {
        BoundQuery ubound;
        auto st = bind_query(*u.right, store, catalog, tx, ubound, outer_sources, &local_ctes);
        if (!st.ok()) return st;
    }

    out = std::move(result);
    return Status::Ok();
}

} // namespace ugarit::dbms::sql
