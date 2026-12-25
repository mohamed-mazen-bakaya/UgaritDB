#pragma once

#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/status.hpp"

#include <cstddef>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace ugarit::dbms {

class Database;

struct ScriptLimits {
    std::size_t max_steps = 50000;
    std::size_t max_loop_iterations = 10000;
    std::size_t max_call_depth = 16;
    std::size_t max_result_bytes = 16U * 1024U * 1024U;
};

struct ScriptContext {
    Database &db;
    framework::MvccTransaction &tx;
    std::string effective_user;
    bool effective_is_admin = false;
    std::size_t depth = 0;
    std::size_t steps = 0;
    ScriptLimits limits{};
    // The statement reads the table variable x as the table ":x".
    std::function<framework::Status(std::string_view sql, const std::vector<sql::CteDef> &table_variables,
                                    sql::QueryResult &out)> exec_sql;
    std::function<framework::Status(sql::RoutineKind kind, std::string_view name,
                                    const std::vector<sql::Value> &args,
                                    sql::QueryResult &out, std::size_t depth)> call_nested;
    std::function<framework::Status(sql::RoutineKind kind, std::string_view name,
                                    sql::RoutineSignature &out)> get_routine_sig = nullptr;
    std::unordered_map<std::string, std::unordered_map<std::string, sql::Value>> initial_records{};
};

// Gives a SELECT or INSERT ... SELECT the table variables that it reads.
[[nodiscard]] framework::Status attach_table_variables(sql::Statement &statement,
                                                       const std::vector<sql::CteDef> &table_variables);

[[nodiscard]] framework::Status execute_ugaritscript(
    ScriptContext &ctx,
    const sql::RoutineSignature &routine,
    const std::vector<sql::Value> &args,
    sql::QueryResult &out);

} // namespace ugarit::dbms
