#pragma once

// State of the statement that this thread runs for a session. Routines and
// triggers run on the same thread, so the SQL inside them sees it too.

#include "ugarit/framework/statement_limits.hpp"
#include "ugarit/framework/status.hpp"
#include "ugarit/libugarit.h"

#include <algorithm>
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

    void at_row(std::size_t number, std::size_t count) {
        if (count > 1U) row = number;
    }
};

inline thread_local StatementContext statement_context;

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

template <typename Row>
[[nodiscard]] std::size_t row_bytes(const Row &row) {
    std::size_t bytes = sizeof(Row) + row.size() * sizeof(typename Row::value_type);
    for (const auto &value : row) {
        if (const auto *text = std::get_if<std::string>(&value)) bytes += text->size();
    }
    return bytes;
}

template <typename Rows>
[[nodiscard]] std::size_t rows_bytes(const Rows &rows) {
    std::size_t bytes = 0;
    for (const auto &row : rows) bytes += row_bytes(row);
    return bytes;
}

} // namespace ugarit::dbms
