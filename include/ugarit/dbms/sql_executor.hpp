#pragma once

#include "ugarit/dbms/sql_optimizer.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/status.hpp"

#include <cstddef>
#include <string_view>

namespace ugarit::dbms { class Database; }

namespace ugarit::dbms::sql {

// L4 Query Execution Engine (orchestrates Binder -> Optimizer -> Physical Execution).
class SqlExecutor {
public:
    [[nodiscard]] static framework::Status execute_select(
        Database &db,
        framework::MvccTransaction &tx,
        const Select &ast,
        QueryResult &out,
        std::size_t result_budget,
        std::string_view caller_user,
        bool caller_is_admin,
        std::string_view raw_sql_key = {});

    [[nodiscard]] static framework::Status execute_explain(
        Database &db,
        framework::MvccTransaction &tx,
        const Explain &explain,
        QueryResult &out,
        std::size_t result_budget,
        std::string_view caller_user = {},
        bool caller_is_admin = true);

private:
    [[nodiscard]] static framework::Status build_or_fetch_plan(
        Database &db,
        framework::MvccTransaction &tx,
        const Select &ast,
        std::string_view raw_sql_key,
        OptimizedQuery &out_plan);
};

} // namespace ugarit::dbms::sql
