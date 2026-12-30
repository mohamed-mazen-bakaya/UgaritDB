#pragma once

// UgaritScript in this database: the language is the project UgaritScript, and this is its Host.
//   __sys/packages/<name> -> a package

#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugaritscript/debugger.hpp"
#include "ugaritscript/script.hpp"

#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms {

class Database;

namespace scripts {

using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;

inline constexpr std::string_view packages_root = "__sys/packages/";

// What all scripts that one statement starts have in common
struct Run {
    script::Limits limits{};
    std::map<std::string, script::PackageState, std::less<>> packages{};
    std::vector<std::string> *printed = nullptr;
    script::Watcher *watcher = nullptr;
    bool shows_values = false; // The watcher shows variables. A user does not see those of code with other rights,
    bool sees_all = false;     // unless this one is an administrator.
    // DEBUG START: runs its argument, which waits, while others use the database
    script::Debugger *debugger = nullptr;
    std::function<Status(const std::function<void()> &wait)> pause{};
    std::size_t stops = 0;                            // How often it stood still
    std::vector<std::string> *last_printed = nullptr; // What PRINT wrote behind the last stop
    std::vector<script::Missing> missing{};           // What the routines that the statement creates do not find
    std::vector<sql::VacuumStmt> vacuums{}; // For the time behind the commit
    bool may_vacuum = false;
    // COMMIT and ROLLBACK of a script. Empty where they are not possible, such as in a function or in a transaction of the session
    std::function<Status(MvccTransaction &, bool commit)> end_transaction{};
    std::size_t transactions = 0; // Ended by the script
    bool closed = false;          // The database was closed between two transactions. Nothing may touch it any more.
};

// Between these, a script cannot end the transaction.
class KeepsTransaction {
public:
    explicit KeepsTransaction(Run &run, bool wanted = true) : run_(run), wanted_(wanted) {
        if (wanted_) run_.end_transaction.swap(kept_);
    }
    ~KeepsTransaction() {
        if (wanted_) run_.end_transaction.swap(kept_);
    }
    KeepsTransaction(const KeepsTransaction &) = delete;
    KeepsTransaction &operator=(const KeepsTransaction &) = delete;

private:
    Run &run_;
    bool wanted_;
    std::function<Status(MvccTransaction &, bool)> kept_{};
};

// While code with other rights runs, its variables stay hidden.
class HidesValues {
public:
    HidesValues(Run &run, bool wanted) : run_(run), kept_(run.watcher) {
        if (wanted && run.shows_values && !run.sees_all) run.watcher = nullptr;
    }
    ~HidesValues() { run_.watcher = kept_; }
    HidesValues(const HidesValues &) = delete;
    HidesValues &operator=(const HidesValues &) = delete;

private:
    Run &run_;
    script::Watcher *kept_;
};

[[nodiscard]] script::Type type_of(const sql::RoutineType &type);
[[nodiscard]] script::Routine routine_of(const sql::RoutineSignature &signature);
[[nodiscard]] script::Variable variable_of(sql::Value value);
[[nodiscard]] script::ScalarType scalar_of(framework::ColumnType storage, const sql::ColumnExtDef &ext);
// The columns that a FUNCTION gives to FROM. Not those of one that returns a single value
[[nodiscard]] Status table_columns(const sql::TableFunction &function, const sql::RoutineSignature &routine, std::vector<framework::ColumnDef> &columns,
                                   std::vector<sql::ColumnExtDef> &types);

// A routine, also one of a package, which is named package.routine. In sql_catalog.cpp
[[nodiscard]] Status load(const MvccStore &store, const MvccTransaction &tx, sql::RoutineKind kind, std::string_view name, sql::RoutineSignature &out);
[[nodiscard]] Status load_from_package(const MvccStore &store, const MvccTransaction &tx, sql::RoutineKind kind, std::string_view name, sql::RoutineSignature &out);
[[nodiscard]] Status load_package(const MvccStore &store, const MvccTransaction &tx, std::string_view name, sql::CreatePackage &out, int &revision);
[[nodiscard]] Status store_package(MvccStore &store, MvccTransaction &tx, const sql::CreatePackage &package);
[[nodiscard]] Status drop_package(MvccStore &store, MvccTransaction &tx, std::string_view name);

// What a statement creates, alters or drops. No event for all others. In sql_security.cpp
struct Definition {
    std::uint8_t event = 0; // sql::DdlEvent
    std::string type, name, table;
};
[[nodiscard]] Definition definition_of(const sql::Statement &statement);

// Whether a script can run it at all, wherever it stands
[[nodiscard]] bool allowed(const sql::Statement &statement);

// Gives a SELECT or INSERT ... SELECT the table variables that it reads.
[[nodiscard]] Status attach_tables(sql::Statement &statement, const std::vector<sql::CteDef> &tables);

// Runs the statements of a script with the rights of a user.
class Host final : public script::Host {
public:
    Host(Database &db, MvccTransaction &tx, std::string user, bool admin, std::size_t budget) : db_(db), tx_(tx), user_(std::move(user)), admin_(admin), budget_(budget) {}

    // A trigger writes for everyone who may change its table.
    bool checks_rights = true;
    std::shared_ptr<const script::Package> package{}; // That the script is a part of

    Status execute(std::string_view sql, const std::vector<script::TableVariable> &tables, script::QueryResult &out) override;
    Status check_syntax(std::string_view sql, const std::vector<script::TableVariable> &tables) override;
    Status find_missing(std::string_view sql, const std::vector<script::TableVariable> &tables, std::string &missing, std::vector<script::Column> &columns, bool &known) override;
    Status find_routine(script::RoutineKind kind, std::string_view name, bool &found, script::Routine &out) override;
    Status call(script::RoutineKind kind, std::string_view name, std::vector<script::Variable> &args, std::size_t depth, script::Variable &returned) override;
    Status columns_of(std::string_view table, std::vector<script::Column> &out) override;
    Status begin_undo(std::size_t &mark) override;
    Status end_undo(std::size_t mark, bool take_back) override;
    Status set_savepoint(std::size_t &mark) override;
    Status rollback_to_savepoint(std::size_t mark) override;
    Status release_savepoint(std::size_t mark) override;
    Status end_transaction(bool commit) override;
    [[nodiscard]] script::Failure describe(const Status &status) const override; // Also knows the rules of a table
    [[nodiscard]] script::PythonEngine *python() override;
    void print(std::string text) override;
    [[nodiscard]] std::string user() const override { return user_; }
    [[nodiscard]] std::string product() const override;

private:
    Database &db_;
    MvccTransaction &tx_;
    std::string user_;
    bool admin_;
    std::size_t budget_;
    struct Mark {
        std::size_t number = 0;       // Of the savepoint in the transaction
        std::size_t transaction = 0;  // Run::transactions
        std::size_t appended = 0;     // How much statement_context.appended had
    };
    std::vector<Mark> marks_{};
    std::vector<bool> kept_{}; // statement_context.keep_transaction before each begin_undo
};

} // namespace scripts
} // namespace ugarit::dbms
