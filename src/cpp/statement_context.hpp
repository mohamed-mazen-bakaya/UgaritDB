#pragma once

// State of the statement that this thread runs for a session. Routines and
// triggers run on the same thread, so the SQL inside them sees it too.

#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/statement_limits.hpp"
#include "ugarit/framework/status.hpp"
#include "ugarit/framework/value.hpp"
#include "ugarit/libugarit.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

namespace ugarit::framework::prepared {
struct Appended;
}

namespace ugarit::dbms {

namespace sql_planner {
struct Trace;
}
namespace scripts {
struct Run;
}

// The rows of a statement for its triggers FOR EACH STATEMENT: before and after, for INSERT, UPDATE and DELETE
struct ChangedRows {
    using Rows = std::vector<std::vector<framework::Value>>;
    std::string table;
    std::array<std::pair<Rows, Rows>, 3> of{};
};

struct AuditEvent {
    std::string action;
    std::string target;
    bool operator==(const AuditEvent &) const = default;
};

struct StatementContext {
    // Objects reached by SQL inside routines. Null when nothing is audited.
    std::vector<AuditEvent> *audit = nullptr;
    // The last number each sequence gave this session.
    std::unordered_map<std::string, std::int64_t> *sequence_values = nullptr;
    // A failed statement of a transaction block keeps the transaction, so that
    // ROLLBACK TO SAVEPOINT can undo its writes.
    bool keep_transaction = false;
    // Triggers are written by an administrator and run for everyone who may
    // write the table.
    unsigned trigger_depth = 0;
    // Set by EXPLAIN, and filled by the first query that is planned.
    sql_planner::Trace *trace = nullptr;
    // In a transaction block: what it adds to the ends of lists, for PREPARE TRANSACTION
    std::vector<framework::prepared::Appended> *appended = nullptr;
    // The row of an INSERT with several rows that is worked on, for the error of COPY FROM
    std::size_t row = 0;
    // What all scripts of the statement share
    scripts::Run *script = nullptr;
    // The thread holds the database alone, and no query is running: a script can change definitions.
    bool alone = false;
    // Gets the rows that the statement changes, when a trigger wants them
    ChangedRows *changed = nullptr;
    // For checks that the database makes by itself, or an operator: they do not count as use of a table.
    bool unnoticed = false;

    void at_row(std::size_t number, std::size_t count) {
        if (count > 1U) row = number;
    }
};

inline thread_local StatementContext statement_context;

// Keeps a changed row for the triggers of the statement.
inline framework::Status note_changed(const std::string &table, sql::TriggerEvent event, const std::vector<framework::Value> *before, const std::vector<framework::Value> *after) {
    if (statement_context.changed == nullptr || statement_context.changed->table != table) return framework::Status::Ok();
    auto &rows = statement_context.changed->of[static_cast<std::size_t>(event)];
    std::size_t bytes = 0;
    if (before != nullptr) bytes += framework::row_bytes(rows.first.emplace_back(*before));
    if (after != nullptr) bytes += framework::row_bytes(rows.second.emplace_back(*after));
    return framework::statement_limits.charge(bytes);
}

// Counts a statement while this server works on it.
class Working {
public:
    explicit Working(std::atomic<std::size_t> &count) : count_(count) { ++count_; }
    ~Working() { --count_; }
    Working(const Working &) = delete;
    Working &operator=(const Working &) = delete;

private:
    std::atomic<std::size_t> &count_;
};

class StatementContextScope {
public:
    explicit StatementContextScope(StatementContext next) : previous_(statement_context) { statement_context = next; }
    ~StatementContextScope() { statement_context = previous_; }
    StatementContextScope(const StatementContextScope &) = delete;
    StatementContextScope &operator=(const StatementContextScope &) = delete;

private:
    StatementContext previous_;
};

// While it lives, what this thread reads is no use of a table.
class Unnoticed {
public:
    Unnoticed() : scope_(quiet()) {}

private:
    static StatementContext quiet() {
        auto next = statement_context;
        next.unnoticed = true;
        return next;
    }
    StatementContextScope scope_;
};

// The time and the memory that it may use
using framework::cancel_request;
using framework::CancelRequest;
using framework::CancelRequestScope;
using framework::MemoryBudget;
using framework::MemoryHold;
using framework::MemoryScope;
using framework::SharedMemory;
using framework::statement_limits;
using framework::StatementLimits;
using framework::StatementLimitsPause;
using framework::StatementLimitsScope;

static_assert(static_cast<std::uint32_t>(framework::StatusDetail::CANCELLED) == UGARIT_DETAIL_CANCELLED);

using framework::row_bytes;
using framework::rows_bytes;

} // namespace ugarit::dbms
