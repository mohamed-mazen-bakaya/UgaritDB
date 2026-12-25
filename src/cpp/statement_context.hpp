#pragma once

// State of the statement that this thread runs for a session. Routines and
// triggers run on the same thread, so the SQL inside them sees it too.

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace ugarit::dbms {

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
};

inline thread_local StatementContext statement_context;

class StatementContextScope {
public:
    explicit StatementContextScope(StatementContext next) : previous_(statement_context) { statement_context = next; }
    ~StatementContextScope() { statement_context = previous_; }
    StatementContextScope(const StatementContextScope &) = delete;
    StatementContextScope &operator=(const StatementContextScope &) = delete;

private:
    StatementContext previous_;
};

} // namespace ugarit::dbms
