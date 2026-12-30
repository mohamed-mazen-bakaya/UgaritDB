// The parts of the database that run the statements of the Governance & Maturity sub-framework,
// measure quality rules, and hold the guardrails around other statements.

#include "governance.hpp"

#include "../statement_context.hpp"
#include "../time_series.hpp"
#include "ugarit/dbms/database.hpp"

#include <algorithm>
#include <condition_variable>

namespace ugarit::dbms {

using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;

namespace {

Status error(ugarit_status_t code, std::string message) { return Status::Error(code, framework::StatusDetail::NONE, std::move(message)); }
Status invalid(std::string message) { return error(UGARIT_ERR_INVALID_ARG, std::move(message)); }

bool valid_name(std::string_view name) { return !name.empty() && name.size() <= 128U && name.find('/') == std::string_view::npos && name.find('\0') == std::string_view::npos; }

// Administrators may do everything, and the owner of a domain may work with the rules of its tables.
Status authorize_owner(const MvccStore &store, const MvccTransaction &tx, std::string_view user, bool admin, const std::string &table) {
    if (admin) return Status::Ok();
    std::set<std::string> owned;
    auto status = governance::owned_domains(store, tx, user, owned);
    std::optional<governance::Domain> domain;
    if (status.ok()) status = governance::domain_of(store, tx, table, domain);
    if (!status.ok() || (domain && owned.contains(domain->name))) return status;
    return error(UGARIT_ERR_PERMISSION_DENIED, "Quality rules of " + table + " need an administrator, or the owner role of its data domain");
}

void collect_functions(const sql::Expr *expr, std::set<std::string> &out) {
    if (expr == nullptr) return;
    if (expr->kind == sql::Expr::Kind::FuncCall) out.insert(expr->func_name);
    for (const auto *part : {expr->lhs.get(), expr->rhs.get(), expr->third.get()}) collect_functions(part, out);
    for (const auto &arg : expr->args) collect_functions(arg.get(), out);
    for (const auto &branch : expr->when_clauses) {
        collect_functions(branch.when_expr.get(), out);
        collect_functions(branch.then_expr.get(), out);
    }
}

std::uint64_t count_of(const sql::Value &value) {
    if (const auto *whole = std::get_if<std::int64_t>(&value)) return static_cast<std::uint64_t>(*whole);
    const auto *real = std::get_if<double>(&value);
    return real != nullptr ? static_cast<std::uint64_t>(*real) : 0U;
}

} // namespace

namespace governance {

bool is_statement(const sql::Statement &statement) {
    return std::holds_alternative<sql::CreateQualityRule>(statement) || std::holds_alternative<sql::DropQualityRule>(statement) ||
           std::holds_alternative<sql::DefineDomain>(statement) || std::holds_alternative<sql::DropDomain>(statement) || std::holds_alternative<sql::SetTableDomain>(statement);
}

} // namespace governance

Status Database::execute_governance_locked(MvccTransaction &tx, const sql::Statement &statement, std::string_view input, std::string_view caller_user, bool caller_is_admin) {
    auto status = Status::Ok();
    const auto *rule = std::get_if<sql::CreateQualityRule>(&statement);
    const auto *drop_rule = std::get_if<sql::DropQualityRule>(&statement);
    if (rule || drop_rule) {
        const auto &table = rule ? rule->table.text : drop_rule->table.text;
        status = authorize_owner(*store_, tx, caller_user, caller_is_admin, table);
        governance::Requirements guard;
        if (status.ok()) status = guard.before(*store_, tx, *catalog_);
        if (status.ok()) status = rule ? stage_quality_rule(tx, *rule, caller_user, caller_is_admin) : stage_drop_quality_rule(tx, table, drop_rule->name.text);
        if (status.ok()) status = guard.after(*store_, tx, *catalog_);
    } else if (!caller_is_admin) {
        return error(UGARIT_ERR_PERMISSION_DENIED, "Data domains need administrator permission");
    } else if (const auto *define = std::get_if<sql::DefineDomain>(&statement)) {
        status = stage_domain(tx, *define);
    } else if (const auto *change = std::get_if<sql::SetTableDomain>(&statement)) {
        status = stage_table_domain(tx, *change);
    } else {
        const auto &name = std::get<sql::DropDomain>(statement).name.text;
        std::optional<governance::Domain> domain;
        status = governance::find_domain(*store_, tx, name, domain);
        if (status.ok() && !domain) status = error(UGARIT_ERR_NOT_FOUND, "Unknown data domain " + name);
        if (status.ok() && domain->requirements) status = error(UGARIT_ERR_PERMISSION_DENIED, "The guardrail REQUIREMENTS of the data domain " + name + " refuses to drop it. Turn the guardrail off first");
        if (status.ok()) status = governance::drop_domain(*store_, tx, name);
    }
    while (!input.empty() && (input.back() == ';' || input.back() == ' ' || input.back() == '\n' || input.back() == '\r' || input.back() == '\t')) input.remove_suffix(1U);
    return status.ok() ? governance::record(*store_, tx, caller_user, input) : status;
}

Status Database::stage_quality_rule(MvccTransaction &tx, const sql::CreateQualityRule &create, std::string_view caller_user, bool caller_is_admin) {
    if (!valid_name(create.name.text)) return invalid("Invalid name of a quality rule");
    framework::TableSchema table;
    auto status = catalog_->get_table(tx, create.table.text, &table);
    std::optional<governance::QualityRule> old;
    if (status.ok()) status = governance::find_rule(*store_, tx, table.name, create.name.text, old);
    if (!status.ok()) return status;
    if (old && !create.replace) return error(UGARIT_ERR_ALREADY_EXISTS, "Quality rule already exists: " + create.name.text);

    governance::QualityRule rule{table.name, create.name.text, create.condition, {}, create.refuse, create.at_least, create.every};
    if (rule.condition.empty() && rule.refuse) return invalid("A UNIQUE quality rule can only warn. A unique index refuses double values: CREATE UNIQUE INDEX");
    for (const auto &column : create.columns) {
        if (std::none_of(table.columns.begin(), table.columns.end(), [&](const auto &one) { return one.name == column.text; })) return error(UGARIT_ERR_NOT_FOUND, "Unknown column " + column.text);
        if (std::find(rule.columns.begin(), rule.columns.end(), column.text) != rule.columns.end()) return invalid("Column " + column.text + " is there twice");
        rule.columns.push_back(column.text);
    }
    if (!rule.every.empty()) {
        times::Interval every;
        status = times::parse_interval(rule.every, every);
        if (!status.ok()) return status;
        if (every.months < 0 || every.micros < 0 || (every.months == 0 && every.micros < 1'000'000)) return invalid("EVERY needs at least one second");
    }
    if (!rule.condition.empty()) {
        if (sql::mentions(rule.condition, "select")) return invalid("The condition of a quality rule works on one row, without a subquery");
        const std::map<std::string, std::vector<sql::Value>> none{{std::string(), std::vector<sql::Value>(table.columns.size())}};
        status = eval_for_rows_locked(tx, table, rule.condition, none, [](const std::string &, sql::Value &&) { return Status::Ok(); });
        if (!status.ok()) return status;
    }
    if (!caller_is_admin) {
        // The score tells something about the values, so it needs the right to read them all.
        bool secured = false;
        status = sql_meta::has_row_security(*store_, tx, table.name, secured);
        if (status.ok() && secured) return error(UGARIT_ERR_PERMISSION_DENIED, "Only administrators create quality rules for " + table.name + ", because it has a row policy or a mask");
        if (status.ok()) status = authorize_query_locked(tx, caller_user, governance::measuring_query(rule));
        sql::Statement parsed;
        if (status.ok() && !rule.condition.empty()) status = sql::parse("SELECT " + rule.condition, parsed);
        std::set<std::string> functions;
        if (const auto *query = std::get_if<sql::Select>(&parsed)) for (const auto &item : query->items) collect_functions(item.expr.get(), functions);
        for (const auto &name : functions) {
            sql::RoutineSignature routine;
            if (status.ok() && get_routine_locked(tx, sql::RoutineKind::Function, name, routine).ok()) status = authorize_routine_execute_locked(tx, caller_user, sql::RoutineKind::Function, name);
        }
        if (!status.ok()) return status;
    }

    // What it measured is still true when it measures the same.
    const bool same = old && old->condition == rule.condition && old->columns == rule.columns;
    if (same && old->refuse == rule.refuse) return governance::save_rule(*store_, tx, rule);
    if (old) status = stage_drop_quality_rule(tx, table.name, rule.name, same);
    if (status.ok() && rule.refuse) {
        sql::AlterTableChange change{{table.name}, sql::AlterTableChange::Kind::AddCheck, {governance::constraint_name(rule.name)}};
        change.check = rule.condition;
        change.quality = true;
        status = execute_ddl_locked(tx, change);
    }
    return status.ok() ? governance::save_rule(*store_, tx, rule) : status;
}

Status Database::stage_drop_quality_rule(MvccTransaction &tx, const std::string &table, const std::string &name, bool keep_results) {
    std::optional<governance::QualityRule> rule;
    auto status = governance::find_rule(*store_, tx, table, name, rule);
    if (status.ok() && !rule) return error(UGARIT_ERR_NOT_FOUND, "Table " + table + " has no quality rule " + name);
    if (status.ok() && rule->refuse) {
        sql::AlterTableChange change{{table}, sql::AlterTableChange::Kind::DropConstraint, {governance::constraint_name(name)}};
        change.quality = true;
        status = execute_ddl_locked(tx, change);
    }
    return status.ok() && !keep_results ? governance::drop_rule(*store_, tx, *rule) : status;
}

Status Database::stage_domain(MvccTransaction &tx, const sql::DefineDomain &define) {
    if (!valid_name(define.name.text)) return invalid("Invalid name of a data domain");
    std::optional<governance::Domain> old;
    auto status = governance::find_domain(*store_, tx, define.name.text, old);
    if (!status.ok()) return status;
    if (define.alter && !old) return error(UGARIT_ERR_NOT_FOUND, "Unknown data domain " + define.name.text);
    if (!define.alter && old && !define.replace) return error(UGARIT_ERR_ALREADY_EXISTS, "Data domain already exists: " + define.name.text);
    governance::Domain domain;
    if (define.alter) domain = *old;
    domain.name = define.name.text;
    if (define.owner) {
        bool found = false;
        std::vector<std::uint8_t> ignored;
        status = store_->get(tx, "__sys/auth/roles/" + define.owner->text, &found, &ignored);
        if (status.ok() && !found) status = error(UGARIT_ERR_NOT_FOUND, "Unknown role " + define.owner->text);
        if (!status.ok()) return status;
        domain.owner = define.owner->text;
    }
    if (define.purpose) domain.purpose = *define.purpose;
    if (define.requirements) {
        domain.key = define.requirements->key;
        domain.labels = define.requirements->labels;
        domain.audit = define.requirements->audit;
        domain.retention = define.requirements->retention;
        domain.quality = define.requirements->quality;
    }
    if (define.guard) {
        domain.requirements = define.guard->requirements;
        domain.drops = define.guard->drops;
        domain.where = define.guard->where;
        domain.rows = define.guard->rows;
    }
    if (old && old->requirements && domain.requirements &&
        ((old->key && !domain.key) || (old->labels && !domain.labels) || (old->audit && !domain.audit) || (old->retention && !domain.retention) || (old->quality && !domain.quality))) {
        return error(UGARIT_ERR_PERMISSION_DENIED, "The guardrail REQUIREMENTS of the data domain " + domain.name + " refuses to require less. Turn the guardrail off first");
    }
    return governance::save_domain(*store_, tx, domain);
}

Status Database::stage_table_domain(MvccTransaction &tx, const sql::SetTableDomain &change) {
    framework::TableSchema table;
    auto status = catalog_->get_table(tx, change.table.text, &table);
    std::optional<governance::Domain> old, wanted;
    if (status.ok()) status = governance::domain_of(*store_, tx, table.name, old);
    if (status.ok() && change.domain) status = governance::find_domain(*store_, tx, change.domain->text, wanted);
    if (!status.ok()) return status;
    if (change.domain && !wanted) return error(UGARIT_ERR_NOT_FOUND, "Unknown data domain " + change.domain->text);
    if (old && wanted && old->name == wanted->name) return status;
    if (old && old->requirements) return error(UGARIT_ERR_PERMISSION_DENIED, "The guardrail REQUIREMENTS of the data domain " + old->name + " refuses to take " + table.name + " out of it");
    governance::Requirements guard;
    status = guard.before(*store_, tx, *catalog_);
    if (status.ok()) status = governance::set_domain_of(*store_, tx, table.name, wanted ? wanted->name : std::string());
    return status.ok() ? guard.after(*store_, tx, *catalog_) : status;
}

Status Database::execute_guarded_ddl_locked(MvccTransaction &tx, const sql::Statement &statement) {
    auto status = Status::Ok();
    if (const auto *drop = std::get_if<sql::DropTable>(&statement)) status = governance::guard_drop(*store_, tx, drop->table.text);
    if (const auto *partition = std::get_if<sql::AlterPartition>(&statement); partition && !partition->detach) status = governance::guard_drop(*store_, tx, partition->table.text);
    // New names and new columns take nothing away.
    const auto *change = std::get_if<sql::AlterTableChange>(&statement);
    const bool harmless = std::holds_alternative<sql::AlterTableAddColumn>(statement) ||
                          (change && (change->kind == sql::AlterTableChange::Kind::RenameTable || change->kind == sql::AlterTableChange::Kind::RenameColumn));
    governance::Requirements guard;
    if (status.ok() && !harmless) status = guard.before(*store_, tx, *catalog_);
    if (status.ok()) status = execute_ddl_locked(tx, statement);
    if (status.ok()) status = guard.after(*store_, tx, *catalog_);
    if (!status.ok() && tx.is_active()) discard_locked(tx);
    return status;
}

// ---- Quality ----

Status Database::check_quality_locked(MvccTransaction &tx, const sql::CheckQuality &check, std::string_view caller_user, bool caller_is_admin, sql::QueryResult &out) {
    auto status = Status::Ok();
    if (check.table) {
        framework::TableSchema table;
        status = catalog_->get_table(tx, check.table->text, &table);
        if (!status.ok() && !caller_is_admin) return error(UGARIT_ERR_PERMISSION_DENIED, "Table access denied");
        if (status.ok()) status = authorize_owner(*store_, tx, caller_user, caller_is_admin, table.name);
    } else if (!caller_is_admin) {
        return error(UGARIT_ERR_PERMISSION_DENIED, "CHECK QUALITY for all tables needs administrator permission");
    }
    std::vector<governance::QualityRule> rules;
    if (status.ok()) status = governance::load_rules(*store_, tx, check.table ? std::string_view(check.table->text) : std::string_view(), rules);
    if (!status.ok()) return status;
    out = {};
    using framework::ColumnType;
    out.columns = {{"table_name", ColumnType::TEXT, false, false}, {"rule_name", ColumnType::TEXT, false, false}, {"checked_rows", ColumnType::INT64, true, false},
                   {"failed_rows", ColumnType::INT64, true, false}, {"score", ColumnType::DOUBLE, true, false}, {"at_least", ColumnType::DOUBLE, false, false},
                   {"status", ColumnType::TEXT, false, false}, {"problem", ColumnType::TEXT, true, false}};
    for (const auto &rule : rules) {
        governance::QualityResult result;
        status = measure_quality_locked(tx, rule, result);
        if (!status.ok()) return status;
        const bool counted = result.problem.empty();
        const auto shown = [&](sql::Value value) { return counted ? std::move(value) : sql::Value{}; };
        out.rows.push_back({rule.table, rule.name, shown(static_cast<std::int64_t>(result.rows)), shown(static_cast<std::int64_t>(result.failed)), shown(result.score()),
                            rule.at_least.value_or(100.0), governance::status_text(rule, result), counted ? sql::Value{} : sql::Value{result.problem}});
    }
    return status;
}

// Fails only when the statement cannot go on. A condition that has an error is a result too.
Status Database::measure_quality_locked(MvccTransaction &tx, const governance::QualityRule &rule, governance::QualityResult &result) {
    result.micros = times::now().micros;
    const Unnoticed unnoticed;
    sql::Statement query;
    sql::QueryResult counted;
    auto status = sql::parse(governance::measuring_query(rule), query);
    if (status.ok()) status = execute_analytics_select_locked(tx, std::get<sql::Select>(query), counted, std::numeric_limits<std::size_t>::max());
    if (!status.ok()) {
        const auto stopped = statement_limits.check_now();
        if (!stopped.ok() || !tx.is_active() || status.code == UGARIT_ERR_IO || status.code == UGARIT_ERR_CORRUPTION) return stopped.ok() ? status : stopped;
        result.problem = status.message.empty() ? "The rule could not be checked" : status.message;
    } else if (counted.rows.size() == 1U && counted.rows[0].size() == 2U) {
        result.rows = count_of(counted.rows[0][0]);
        result.failed = count_of(counted.rows[0][1]);
    } else {
        return error(UGARIT_ERR_CORRUPTION, "Unexpected result of a quality rule");
    }
    return governance::add_result(*store_, tx, rule, result);
}

void Database::run_quality(std::stop_token stop) {
    struct Stopped : CancelRequest {
        std::stop_token stop;
        bool cancelled() override { return stop.stop_requested(); }
    } stopped;
    stopped.stop = stop;
    const CancelRequestScope cancel(stopped);
    std::condition_variable_any wake;
    std::mutex sleep_mu;
    std::unique_lock sleeper(sleep_mu);
    while (!stop.stop_requested()) {
        wake.wait_for(sleeper, stop, quality_interval_, [] { return false; });
        // One rule for each time that it takes the lock, so that other changes come between two rules.
        std::set<std::pair<std::string, std::string>> done;
        for (bool found = true; found && !stop.stop_requested();) {
            found = false;
            // Close can hold lifecycle_mu_ while it waits for this worker, so that lock is only tried.
            const std::shared_lock lock(lifecycle_mu_, std::try_to_lock);
            if (!lock.owns_lock() || wal_->is_poisoned() || !main_locked() || (max_log_bytes_ != 0U && log_bytes_ > max_log_bytes_)) break;
            StatementLimits limits;
            limits.budget = memory_budget_.get();
            const StatementLimitsScope limited(limits);
            MvccTransaction tx;
            std::vector<governance::QualityRule> rules;
            auto status = store_->begin(&tx);
            if (status.ok()) status = governance::load_rules(*store_, tx, {}, rules);
            const auto now = times::now().micros;
            for (const auto &rule : rules) {
                if (!status.ok() || found) break;
                times::Interval every;
                if (rule.every.empty() || !times::parse_interval(rule.every, every).ok() || done.contains({rule.table, rule.name})) continue;
                std::optional<governance::QualityResult> last;
                status = governance::last_result(*store_, tx, rule, last);
                if (!status.ok()) break;
                const auto due = last ? times::add(last->micros, every) : std::optional(now);
                if (!due || *due > now) continue;
                found = true;
                done.emplace(rule.table, rule.name);
                governance::QualityResult result;
                status = measure_quality_locked(tx, rule, result);
                if (status.ok()) status = store_->commit(tx);
            }
            if (tx.is_active()) store_->abort(tx);
        }
    }
}

void Database::add_governance_health_locked(const std::function<void(const char *, const char *, std::string)> &add) const {
    MvccTransaction tx;
    if (!store_->begin(&tx).ok()) return;
    std::vector<governance::QualityRule> rules;
    auto status = governance::load_rules(*store_, tx, {}, rules);
    std::size_t bad = 0;
    std::string names;
    for (const auto &rule : rules) {
        std::optional<governance::QualityResult> last;
        if (status.ok()) status = governance::last_result(*store_, tx, rule, last);
        if (!last || governance::is_good(rule, *last)) continue;
        if (++bad <= 10U) names += (names.empty() ? " rules=" : ",") + rule.table + "." + rule.name;
    }
    if (!status.ok()) add("quality", "FAILED", status.message);
    else if (!rules.empty()) add("quality", bad == 0U ? "OK" : "FAILED", "failed=" + std::to_string(bad) + names);
    std::vector<governance::Line> lines;
    status = governance::report(*store_, tx, *catalog_, lines);
    std::set<std::string> domains;
    std::size_t missing = 0;
    for (const auto &line : lines) {
        if (line.good) continue;
        ++missing;
        domains.insert(line.domain);
    }
    names.clear();
    for (const auto &domain : domains) names += (names.empty() ? " domains=" : ",") + domain;
    if (!status.ok()) add("governance", "FAILED", status.message);
    else if (!lines.empty()) add("governance", missing == 0U ? "OK" : "FAILED", "missing=" + std::to_string(missing) + names);
    store_->abort(tx);
}

} // namespace ugarit::dbms
