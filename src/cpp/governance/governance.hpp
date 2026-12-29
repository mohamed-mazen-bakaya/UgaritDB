#pragma once

// The Governance & Maturity sub-framework: quality rules of tables, data domains with an owner and
// requirements, guardrails that refuse statements, and the maturity level of each domain.
// Everything it stores is under __sys/gov/ and changes in the transaction of the statement.

#include "../sql_table_meta.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms::governance {

using framework::Catalog;
using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;

// ---- Quality rules ----

struct QualityRule {
    std::string table, name;
    std::string condition;            // On one row. Empty for UNIQUE
    std::vector<std::string> columns; // Of UNIQUE
    bool refuse = false;
    std::optional<double> at_least; // Percent
    std::string every;              // An interval, or empty
};

struct QualityResult {
    std::int64_t micros = 0;
    std::uint64_t rows = 0, failed = 0;
    std::string problem; // Why the rule could not be checked

    [[nodiscard]] double score() const { return rows == 0U ? 100.0 : 100.0 * static_cast<double>(rows - failed) / static_cast<double>(rows); }
};

// A REFUSE rule is a named CHECK of its table, so every way to write a row knows it. The name of such a CHECK:
inline constexpr std::string_view refusing_prefix = "quality rule ";
[[nodiscard]] std::string constraint_name(const std::string &rule);

[[nodiscard]] Status load_rules(const MvccStore &store, const MvccTransaction &tx, std::string_view table, std::vector<QualityRule> &out); // Empty: of all tables
[[nodiscard]] Status find_rule(const MvccStore &store, const MvccTransaction &tx, std::string_view table, std::string_view name, std::optional<QualityRule> &out);
[[nodiscard]] Status save_rule(MvccStore &store, MvccTransaction &tx, const QualityRule &rule);
[[nodiscard]] Status drop_rule(MvccStore &store, MvccTransaction &tx, const QualityRule &rule);
// The results, from the oldest
[[nodiscard]] Status load_results(const MvccStore &store, const MvccTransaction &tx, const QualityRule &rule, std::vector<QualityResult> &out);
[[nodiscard]] Status last_result(const MvccStore &store, const MvccTransaction &tx, const QualityRule &rule, std::optional<QualityResult> &out);
[[nodiscard]] Status add_result(MvccStore &store, MvccTransaction &tx, const QualityRule &rule, const QualityResult &result);
[[nodiscard]] bool is_good(const QualityRule &rule, const QualityResult &result);
// A query that gives the count of the rows and of those that do not fit
[[nodiscard]] std::string measuring_query(const QualityRule &rule);
[[nodiscard]] std::string to_sql(const QualityRule &rule);

// ---- Data domains ----

struct Domain {
    std::string name, owner, purpose;
    // REQUIRE
    bool key = false, labels = false, audit = false, retention = false;
    std::optional<double> quality; // Percent
    // GUARD
    bool requirements = false, drops = false, where = false;
    std::optional<std::uint64_t> rows;
};

[[nodiscard]] Status load_domains(const MvccStore &store, const MvccTransaction &tx, std::vector<Domain> &out);
[[nodiscard]] Status find_domain(const MvccStore &store, const MvccTransaction &tx, std::string_view name, std::optional<Domain> &out);
[[nodiscard]] Status save_domain(MvccStore &store, MvccTransaction &tx, const Domain &domain);
[[nodiscard]] Status drop_domain(MvccStore &store, MvccTransaction &tx, std::string_view name); // Its tables stay, without a domain.
[[nodiscard]] Status domain_of(const MvccStore &store, const MvccTransaction &tx, std::string_view table, std::optional<Domain> &out);
[[nodiscard]] Status set_domain_of(MvccStore &store, MvccTransaction &tx, std::string_view table, std::string_view domain); // Empty: none
[[nodiscard]] Status tables_of(const MvccStore &store, const MvccTransaction &tx, std::vector<std::pair<std::string, std::string>> &out); // Table and domain
[[nodiscard]] std::string requirements_sql(const Domain &domain); // Such as (KEY, QUALITY 95), or NONE
[[nodiscard]] std::string guard_sql(const Domain &domain);
[[nodiscard]] std::string to_sql(const Domain &domain); // Without the guardrails, so that tables can enter

// ---- What is fulfilled ----

struct Line {
    std::string domain;
    std::string table; // Empty: of the domain
    std::string principle;
    bool good = false;
    bool absent = false; // Something is not there at all, which is more than a low score
    std::string detail;
};
// The owner, and for each table what its domain requires
[[nodiscard]] Status report(const MvccStore &store, const MvccTransaction &tx, const Catalog &catalog, std::vector<Line> &out);

struct Maturity {
    std::string domain;
    int level = 0;
    std::string missing; // For the next level
};
inline constexpr std::string_view level_names[] = {"none", "Known", "Managed", "Defined", "Measured", "Guarded"};
[[nodiscard]] Status maturity(const MvccStore &store, const MvccTransaction &tx, const Catalog &catalog, std::vector<Maturity> &out);

// ---- What the views show ----

// The columns of a view of information_schema that belongs to this framework, or nothing
[[nodiscard]] const std::vector<framework::ColumnDef> *view_columns(std::string_view view);
// Those who are no administrators see the domains whose owner role they have.
[[nodiscard]] Status view_rows(const MvccStore &store, const MvccTransaction &tx, const Catalog &catalog, std::string_view view, std::string_view user, bool admin, std::vector<std::vector<sql::Value>> &out);
[[nodiscard]] Status owned_domains(const MvccStore &store, const MvccTransaction &tx, std::string_view user, std::set<std::string> &out);
[[nodiscard]] std::string status_text(const QualityRule &rule, const std::optional<QualityResult> &result);
[[nodiscard]] std::string moment_text(std::int64_t micros);

// ---- Changes ----

struct Change {
    std::int64_t micros = 0;
    std::string user, statement;
};
[[nodiscard]] Status record(MvccStore &store, MvccTransaction &tx, std::string_view user, std::string_view statement);
[[nodiscard]] Status load_changes(const MvccStore &store, const MvccTransaction &tx, std::vector<Change> &out);

// ---- Tables and columns that change ----

[[nodiscard]] Status table_dropped(MvccStore &store, MvccTransaction &tx, const std::string &table);
[[nodiscard]] Status table_renamed(MvccStore &store, MvccTransaction &tx, const std::string &from, const std::string &to);
[[nodiscard]] Status column_renamed(MvccStore &store, MvccTransaction &tx, const std::string &table, const std::string &from, const std::string &to);
[[nodiscard]] Status refuse_dropped_column(const MvccStore &store, const MvccTransaction &tx, const std::string &table, const std::string &column);
[[nodiscard]] Status refuse_dropped_role(const MvccStore &store, const MvccTransaction &tx, const std::string &role);

// ---- Guardrails ----

// For DROP TABLE, and for UPDATE and DELETE without WHERE
[[nodiscard]] Status guard_drop(const MvccStore &store, const MvccTransaction &tx, std::string_view table);
[[nodiscard]] Status guard_where(const MvccStore &store, const MvccTransaction &tx, std::string_view table, std::string_view statement);

// Counts the rows of each table that one statement changes or deletes, also through foreign keys.
class RowCount {
public:
    RowCount() : previous_(current_) { current_ = this; }
    ~RowCount() { current_ = previous_; }
    RowCount(const RowCount &) = delete;
    RowCount &operator=(const RowCount &) = delete;

    static void add(const std::string &table, std::size_t rows) {
        if (current_ != nullptr && rows != 0U) current_->tables_[table] += rows;
    }
    [[nodiscard]] Status check(const MvccStore &store, const MvccTransaction &tx) const;

private:
    std::map<std::string, std::size_t> tables_;
    RowCount *previous_;
    static thread_local RowCount *current_;
};

// Statements of rules and domains, which their owners and administrators run
[[nodiscard]] bool is_statement(const sql::Statement &statement);

// Of GUARD (REQUIREMENTS): refuses a change that takes away what a domain requires.
class Requirements {
public:
    [[nodiscard]] Status before(const MvccStore &store, const MvccTransaction &tx, const Catalog &catalog);
    [[nodiscard]] Status after(const MvccStore &store, const MvccTransaction &tx, const Catalog &catalog) const;

private:
    [[nodiscard]] static Status absent(const MvccStore &store, const MvccTransaction &tx, const Catalog &catalog, std::vector<Line> &out);
    bool used_ = false;
    std::vector<Line> before_;
};

} // namespace ugarit::dbms::governance
