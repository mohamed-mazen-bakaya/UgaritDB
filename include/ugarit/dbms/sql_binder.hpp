#pragma once

#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/catalog.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/status.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace ugarit::dbms::sql {

// L2 SQL Binder & Semantic Validator Module.
// Resolves tables, views, materialized views, CTEs, information_schema virtual
// tables, columns, aliases, data types, and functions against a catalog snapshot.

[[nodiscard]] bool is_builtin_scalar_function(std::string_view fn);
[[nodiscard]] bool is_aggregate_function(std::string_view fn);
[[nodiscard]] bool is_window_function(std::string_view fn);

struct BoundColumnRef {
    std::string source_alias;
    std::string column_name;
    framework::ColumnType type = framework::ColumnType::TEXT;
    bool from_outer_scope = false;
};

struct BoundSource {
    enum class Kind { BaseTable, View, MaterializedView, Cte, VirtualSchema, DerivedSubquery };
    Kind kind = Kind::BaseTable;
    std::string name;
    std::string alias;
    std::optional<framework::TableSchema> table_schema;
    std::vector<framework::ColumnDef> columns;
};

struct BoundJoin {
    JoinKind kind = JoinKind::Inner;
    BoundSource source;
};

struct BoundQuery {
    const Select *ast = nullptr;
    std::vector<std::string> cte_names;
    std::vector<bool> cte_recursive;
    std::optional<BoundSource> from;
    std::vector<BoundJoin> joins;
    std::vector<framework::ColumnDef> output_columns;
    std::vector<BoundColumnRef> resolved_columns;
    bool has_aggregates = false;
    bool has_windows = false;
};

[[nodiscard]] framework::Status bind_query(
    const Select &select,
    const framework::MvccStore &store,
    const framework::Catalog &catalog,
    const framework::MvccTransaction &tx,
    BoundQuery &out,
    const std::vector<BoundSource> *outer_sources = nullptr,
    const std::unordered_map<std::string, std::vector<framework::ColumnDef>> *outer_ctes = nullptr);

} // namespace ugarit::dbms::sql
