#include "scripts.hpp"

#include "ddl_triggers.hpp"
#include "object_usage.hpp"
#include "sql_access.hpp"
#include "sql_table_meta.hpp"
#include "statement_context.hpp"
#include "text_functions.hpp"
#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql_binder.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <functional>
#include <set>

namespace ugarit::dbms {
namespace scripts {
namespace {

using framework::ColumnType;
using Bytes = std::vector<std::uint8_t>;
using Shape = script::Type::Shape;

constexpr std::string_view package_magic = "UGPK";
constexpr std::uint8_t package_version = 1;

Status error(ugarit_status_t code, std::string message) { return Status::Error(code, framework::StatusDetail::NONE, std::move(message)); }
std::string package_key(std::string_view name) { return std::string(packages_root) + std::string(name); }
std::string grants_of(std::string_view package) { return "__sys/auth/exec/packages/" + std::string(package) + "/"; }

script::Type type_of_columns(const std::vector<framework::ColumnDef> &columns) {
    script::Type out;
    out.shape = Shape::Table;
    for (const auto &column : columns) out.columns.push_back({column.name, {column.type}, column.nullable});
    return out;
}

// A package is read once for all calls that follow each other on this thread.
Status read(const sql::CreatePackage &stored, int revision, std::shared_ptr<const script::Package> &out) {
    struct Last {
        std::string name, body;
        int revision = 0;
        std::shared_ptr<const script::Package> package;
    };
    thread_local Last last;
    if (last.package && last.name == stored.name.text && last.revision == revision && last.body == stored.body) {
        out = last.package;
        return Status::Ok();
    }
    auto package = std::make_shared<script::Package>();
    const auto status = script::read_package(stored.name.text, stored.body, *package);
    if (!status.ok()) return status;
    for (auto &routine : package->routines) {
        routine.revision = revision;
        routine.first_line += stored.first_line - 1U;
    }
    package->first_line += stored.first_line - 1U;
    last = {stored.name.text, stored.body, revision, package};
    out = std::move(package);
    return Status::Ok();
}

} // namespace

script::Type type_of(const sql::RoutineType &type) {
    if (const auto *scalar = std::get_if<ColumnType>(&type)) {
        script::Type out;
        out.scalar.storage = *scalar;
        return out;
    }
    if (const auto *table = std::get_if<sql::TableType>(&type)) return type_of_columns(table->columns);
    return std::get<script::Type>(type);
}

script::Routine routine_of(const sql::RoutineSignature &signature) {
    script::Routine out;
    out.kind = signature.kind == sql::RoutineKind::Function ? script::RoutineKind::Function : script::RoutineKind::Procedure;
    out.name = signature.name.text;
    for (const auto &parameter : signature.parameters) {
        out.parameters.push_back({parameter.name.text, static_cast<script::ParameterMode>(parameter.mode), type_of(parameter.type), parameter.default_value});
    }
    if (signature.returns) out.returns = type_of(*signature.returns);
    out.body = signature.body;
    out.revision = signature.revision;
    out.first_line = signature.first_line;
    out.language = signature.language;
    return out;
}

script::Variable variable_of(sql::Value value) {
    script::Variable out;
    out.type.scalar.storage = std::holds_alternative<std::int64_t>(value) ? ColumnType::INT64
                              : std::holds_alternative<double>(value)     ? ColumnType::DOUBLE
                              : std::holds_alternative<bool>(value)       ? ColumnType::BOOL
                                                                          : ColumnType::TEXT;
    out.value = std::move(value);
    return out;
}

script::ScalarType scalar_of(ColumnType storage, const sql::ColumnExtDef &ext) {
    const bool decimal = ext.logical_type == sql::LogicalType::Decimal;
    return {storage, ext.logical_type, decimal ? ext.precision : std::uint8_t{0}, decimal ? ext.scale : std::uint8_t{0}};
}

Status table_columns(const sql::TableFunction &function, const sql::RoutineSignature &routine, std::vector<framework::ColumnDef> &columns,
                     std::vector<sql::ColumnExtDef> &types) {
    const auto type = routine.returns ? type_of(*routine.returns) : script::Type{};
    if (type.shape != Shape::Table && type.shape != Shape::List) return error(UGARIT_ERR_INVALID_ARG, "FROM needs a function that returns a table: " + function.routine);
    auto of = type.columns;
    if (type.shape == Shape::List) of = {{"value", type.scalar}};
    if (function.names.size() > of.size()) return error(UGARIT_ERR_INVALID_ARG, "More names than columns for " + function.routine);
    columns.clear();
    types.clear();
    for (std::size_t c = 0; c < of.size(); ++c) {
        auto &name = c < function.names.size() ? function.names[c] : of[c].name;
        auto &ext = types.emplace_back();
        ext.name = name;
        ext.logical_type = of[c].type.logical;
        ext.precision = of[c].type.precision;
        ext.scale = of[c].type.scale;
        columns.push_back({name, of[c].type.storage, of[c].nullable, false});
    }
    return Status::Ok();
}

Status load_package(const MvccStore &store, const MvccTransaction &tx, std::string_view name, sql::CreatePackage &out, int &revision) {
    bool found = false;
    Bytes bytes;
    const auto status = store.get(tx, package_key(name), &found, &bytes);
    if (!status.ok()) return status;
    if (!found) return error(UGARIT_ERR_NOT_FOUND, "Package does not exist: " + std::string(name));
    std::size_t at = package_magic.size() + 3U;
    std::uint32_t line = 0;
    const bool good = bytes.size() > at && std::equal(package_magic.begin(), package_magic.end(), bytes.begin()) && bytes[4] == package_version && bytes[5] <= 1U &&
                      sql_meta::read_u32(bytes, at, line) && sql_meta::read_str(bytes, at, out.definer) && sql_meta::read_str(bytes, at, out.body) && at == bytes.size();
    if (!good) return error(UGARIT_ERR_CORRUPTION, "Invalid definition of a package");
    out.name.text = std::string(name);
    out.security = static_cast<sql::RoutineSecurity>(bytes[5]);
    out.first_line = line;
    revision = bytes[6];
    return Status::Ok();
}

Status load_from_package(const MvccStore &store, const MvccTransaction &tx, sql::RoutineKind kind, std::string_view name, sql::RoutineSignature &out) {
    const auto dot = name.find('.');
    sql::CreatePackage stored;
    int revision = 0;
    auto status = load_package(store, tx, name.substr(0, dot), stored, revision);
    std::shared_ptr<const script::Package> package;
    if (status.ok()) status = read(stored, revision, package);
    if (!status.ok()) return status;
    const auto *routine = package->find(kind == sql::RoutineKind::Function ? script::RoutineKind::Function : script::RoutineKind::Procedure, name.substr(dot + 1U));
    if (routine == nullptr) return error(UGARIT_ERR_NOT_FOUND, "Package " + stored.name.text + " has no routine " + std::string(name.substr(dot + 1U)));
    out = {kind, {std::string(name)}, {}, {}, stored.security, stored.definer, routine->body, false, routine->revision, routine->first_line, package};
    for (const auto &parameter : routine->parameters) out.parameters.push_back({{parameter.name}, static_cast<sql::ParameterMode>(parameter.mode), parameter.type, parameter.default_value});
    if (routine->returns) {
        const auto &type = *routine->returns;
        if (type.shape == Shape::Scalar && type.like_table.empty() && type.scalar.logical == script::LogicalType::Native) out.returns = type.scalar.storage;
        else out.returns = type;
    }
    return status;
}

Status store_package(MvccStore &store, MvccTransaction &tx, const sql::CreatePackage &package) {
    const auto &name = package.name.text;
    if (name.empty() || name.size() > 128U || name.find_first_of(std::string_view("/.\0", 3U)) != std::string::npos) return error(UGARIT_ERR_INVALID_ARG, "Invalid name of a package");
    bool found = false;
    Bytes bytes;
    const auto status = store.get(tx, package_key(name), &found, &bytes);
    if (!status.ok()) return status;
    if (found && !package.replace) return error(UGARIT_ERR_ALREADY_EXISTS, "Package already exists: " + name);
    bytes.assign(package_magic.begin(), package_magic.end());
    bytes.insert(bytes.end(), {package_version, static_cast<std::uint8_t>(package.security), static_cast<std::uint8_t>(script::current_revision)});
    sql_meta::write_u32(bytes, static_cast<std::uint32_t>(package.first_line));
    sql_meta::write_str(bytes, package.definer);
    sql_meta::write_str(bytes, package.body);
    return store.put(tx, package_key(name), bytes);
}

Status drop_package(MvccStore &store, MvccTransaction &tx, std::string_view name) {
    bool found = false;
    Bytes bytes;
    std::vector<framework::MvccRow> grants;
    auto status = store.get(tx, package_key(name), &found, &bytes);
    if (status.ok() && !found) status = error(UGARIT_ERR_NOT_FOUND, "Package does not exist: " + std::string(name));
    if (status.ok()) status = store.scan_prefix(tx, grants_of(name), &grants);
    for (const auto &grant : grants) {
        if (status.ok()) status = store.del(tx, grant.key);
    }
    return status.ok() ? store.del(tx, package_key(name)) : status;
}

bool allowed(const sql::Statement &statement) {
    return std::visit([](const auto &one) {
        using S = std::decay_t<decltype(one)>;
        const auto any = [](auto... no) { return (std::is_same_v<S, typename decltype(no)::type> || ...); };
        // They belong to the session or the whole server, end the transaction, or have a password.
        return !any(std::type_identity<sql::TxControl>{}, std::type_identity<sql::PrepareStmt>{}, std::type_identity<sql::ExecuteStmt>{}, std::type_identity<sql::DeallocateStmt>{},
                    std::type_identity<sql::SetSearchPath>{}, std::type_identity<sql::ShowSearchPath>{}, std::type_identity<sql::SetLockTimeout>{},
                    std::type_identity<sql::ShowLockTimeout>{}, std::type_identity<sql::SetParallelWorkers>{}, std::type_identity<sql::ShowParallelWorkers>{},
                    std::type_identity<sql::SetScriptLimit>{}, std::type_identity<sql::ShowScriptLimit>{}, std::type_identity<sql::ShowServerRole>{},
                    std::type_identity<sql::BackupDatabase>{}, std::type_identity<sql::ChangeKey>{}, std::type_identity<sql::Reindex>{}, std::type_identity<sql::ShowHealth>{},
                    std::type_identity<sql::CreateUser>{}, std::type_identity<sql::AlterUserPassword>{}, std::type_identity<sql::DropUser>{}, std::type_identity<sql::CopyTable>{},
                    std::type_identity<sql::CallRoutine>{}, std::type_identity<sql::DoBlock>{}, std::type_identity<sql::RunTests>{}, std::type_identity<sql::DebugCommand>{});
    }, statement);
}

Status attach_tables(sql::Statement &statement, const std::vector<sql::CteDef> &tables) {
    if (tables.empty()) return Status::Ok();
    auto *select = std::get_if<sql::Select>(&statement);
    if (auto *insert = std::get_if<sql::Insert>(&statement)) select = insert->select_source.get();
    if (auto *merge = std::get_if<sql::Merge>(&statement)) select = merge->source.get();
    // Columns can be named after the variable, as in t.id for a source :t.
    const auto name_source = [](const sql::Name &table, std::optional<sql::Name> &alias) {
        if (!alias && table.text.starts_with(':')) alias = sql::Name{table.text.substr(1), table.offset};
    };
    std::function<void(sql::Expr *)> name_in;
    const std::function<void(sql::Select &)> name_sources = [&](sql::Select &query) {
        name_source(query.table, query.table_alias);
        if (query.join) name_source(query.join->table, query.join->alias);
        for (auto &join : query.joins) {
            name_source(join.table, join.alias);
            if (join.derived_subquery) name_sources(*join.derived_subquery);
        }
        if (query.from_subquery) name_sources(*query.from_subquery);
        for (auto &cte : query.ctes) if (cte.query) name_sources(*cte.query);
        for (auto &term : query.unions) if (term.right) name_sources(*term.right);
        for (auto &item : query.items) name_in(item.expr.get());
        for (auto &join : query.joins) name_in(join.on_expr.get());
        name_in(query.where_expr.get());
        name_in(query.having_expr.get());
    };
    name_in = [&](sql::Expr *expr) {
        if (expr == nullptr) return;
        if (expr->subquery) name_sources(*expr->subquery);
        for (auto *part : {expr->lhs.get(), expr->rhs.get(), expr->third.get()}) name_in(part);
        for (auto &arg : expr->args) name_in(arg.get());
        for (auto &branch : expr->when_clauses) {
            name_in(branch.when_expr.get());
            name_in(branch.then_expr.get());
        }
    };
    if (auto *update = std::get_if<sql::Update>(&statement)) {
        for (auto &assignment : update->assignments) name_in(assignment.expr.get());
        name_in(update->where_expr.get());
        update->tables = tables;
        return Status::Ok();
    }
    if (auto *remove = std::get_if<sql::Delete>(&statement)) {
        name_in(remove->where_expr.get());
        remove->tables = tables;
        return Status::Ok();
    }
    if (select == nullptr) return error(UGARIT_ERR_INVALID_ARG, "This statement cannot read a table variable");
    name_sources(*select);
    select->ctes.insert(select->ctes.begin(), tables.begin(), tables.end());
    return Status::Ok();
}

// ---- Host ----

namespace {

Status parse(std::string_view sql, const std::vector<script::TableVariable> &tables, sql::Statement &out) {
    auto status = sql::parse(sql, out);
    if (!status.ok()) return status;
    std::vector<sql::CteDef> definitions;
    for (const auto &table : tables) definitions.push_back({{table.name}, {}, nullptr, false, table.rows});
    return attach_tables(out, definitions);
}

} // namespace

Status Host::execute(std::string_view sql, const std::vector<script::TableVariable> &tables, script::QueryResult &out) {
    sql::Statement statement;
    const auto status = parse(sql, tables, statement);
    return status.ok() ? db_.execute_script_statement_locked(tx_, statement, sql, user_, admin_, checks_rights, out, budget_) : status;
}

Status Host::check_syntax(std::string_view sql, const std::vector<script::TableVariable> &tables) {
    sql::Statement statement;
    const auto status = parse(sql, tables, statement);
    if (status.ok() && !allowed(statement)) return error(UGARIT_ERR_PERMISSION_DENIED, "This statement cannot run inside UgaritScript");
    return status;
}

Status Host::find_missing(std::string_view sql, const std::vector<script::TableVariable> &tables, std::string &missing, std::vector<script::Column> &columns, bool &known) {
    missing.clear();
    known = false;
    sql::Statement statement;
    if (!parse(sql, tables, statement).ok()) return Status::Ok();
    sql::BoundQuery bound;
    const auto bind = [&](const sql::Select &query) { return sql::bind_query(query, *db_.store_, *db_.catalog_, tx_, bound); };
    framework::TableSchema table;
    const auto has = [&](const sql::Name &column) {
        const bool found = std::any_of(table.columns.begin(), table.columns.end(), [&](const auto &one) { return one.name == column.text; });
        return found ? Status::Ok() : error(UGARIT_ERR_NOT_FOUND, "Unknown column " + column.text + " of " + table.name);
    };
    // A query with the same names as the statement
    sql::Select names;
    names.all_columns = true;
    const auto use = [&](const std::shared_ptr<sql::Expr> &expr) {
        if (expr) names.items.emplace_back().expr = expr;
    };
    const auto change = [&](const std::vector<sql::Assignment> &assignments) {
        auto status = Status::Ok();
        for (const auto &one : assignments) {
            if (status.ok()) status = has(one.column);
            use(one.expr);
        }
        return status;
    };
    const auto work = [&]() -> Status {
        auto status = Status::Ok();
        if (const auto *query = std::get_if<sql::Select>(&statement)) {
            status = bind(*query);
            known = status.ok();
            for (const auto &column : bound.output_columns) columns.push_back({column.name, {column.type}});
            return status;
        }
        if (const auto *explain = std::get_if<sql::Explain>(&statement)) return bind(*explain->select);
        const auto *insert = std::get_if<sql::Insert>(&statement);
        const auto *update = std::get_if<sql::Update>(&statement);
        const auto *remove = std::get_if<sql::Delete>(&statement);
        const auto *merge = std::get_if<sql::Merge>(&statement);
        const auto *target = insert ? &insert->table : update ? &update->table : remove ? &remove->table : merge ? &merge->table : nullptr;
        if (target == nullptr) return status;
        status = db_.catalog_->get_table(tx_, target->text, &table);
        if (status.code == UGARIT_ERR_NOT_FOUND) return error(status.code, "Table not found: " + target->text);
        names.table = *target;
        names.table_alias = sql::Name{target->text.substr(target->text.find('.') + 1U), target->offset}; // As in UPDATE sales.t SET a = t.b
        if (update) {
            names.ctes = update->tables;
            names.where = update->where;
            names.where_expr = update->where_expr;
            if (status.ok()) status = change(update->assignments);
        } else if (remove) {
            names.ctes = remove->tables;
            names.where = remove->where;
            names.where_expr = remove->where_expr;
        } else {
            const auto &source = insert ? insert->select_source : merge->source;
            if (status.ok() && source) status = bind(*source);
            const auto columns_exist = [&](const std::vector<sql::Name> &all) {
                for (const auto &column : all) {
                    if (status.ok()) status = has(column);
                }
            };
            auto &rows = names.joins.emplace_back();
            if (insert) {
                columns_exist(insert->columns);
                if (!status.ok() || !insert->on_conflict) return status;
                columns_exist(insert->on_conflict->columns);
                rows.kind = sql::JoinKind::Cross;
                rows.table = *target;
                rows.alias = sql::Name{"excluded", 0U};
                if (status.ok()) status = change(insert->on_conflict->assignments);
                names.where_expr = insert->on_conflict->where;
            } else {
                if (merge->alias) names.table_alias = merge->alias;
                rows.derived_subquery = merge->source;
                rows.alias = sql::Name{merge->source_name, 0U};
                rows.on_expr = merge->on;
                for (const auto &when : merge->whens) {
                    use(when.condition);
                    columns_exist(when.columns);
                    if (status.ok()) status = change(when.assignments);
                    for (const auto &value : when.values) use(value);
                }
            }
        }
        return status.ok() ? bind(names) : status;
    };
    const auto status = work();
    if (status.code != UGARIT_ERR_NOT_FOUND) return Status::Ok(); // Other mistakes show when it runs.
    missing = status.message;
    // The place in the statement means nothing to the one who wrote the script.
    if (constexpr std::string_view place = "SQL at byte "; missing.starts_with(place)) {
        if (const auto text = missing.find(": "); text != std::string::npos) missing.erase(0, text + 2U);
    }
    return Status::Ok();
}

Status Host::find_routine(script::RoutineKind kind, std::string_view name, bool &found, script::Routine &out) {
    sql::RoutineSignature signature;
    const auto status = db_.get_routine_locked(tx_, kind == script::RoutineKind::Function ? sql::RoutineKind::Function : sql::RoutineKind::Procedure, name, signature);
    found = status.ok();
    if (found) out = routine_of(signature);
    return status.code == UGARIT_ERR_NOT_FOUND || status.code == UGARIT_ERR_INVALID_ARG ? Status::Ok() : status;
}

Status Host::call(script::RoutineKind kind, std::string_view name, std::vector<script::Variable> &args, std::size_t depth, script::Variable &returned) {
    const auto of = kind == script::RoutineKind::Function ? sql::RoutineKind::Function : sql::RoutineKind::Procedure;
    const auto dot = name.rfind('.');
    const bool inside = package && dot != std::string_view::npos && name.substr(0, dot) == package->name;
    if (!admin_ && checks_rights && !inside) {
        const auto status = db_.authorize_routine_execute_locked(tx_, user_, of, name);
        if (!status.ok()) return status;
    }
    return db_.run_routine_locked(tx_, of, name, args, user_, admin_, depth, inside, returned, nullptr, budget_);
}

Status Host::columns_of(std::string_view table, std::vector<script::Column> &out) {
    framework::TableSchema schema;
    auto status = db_.catalog_->get_table(tx_, std::string(table), &schema);
    if (status.ok()) {
        sql_meta::TableExtendedMeta meta;
        status = sql_meta::load_table_meta(*db_.store_, tx_, schema.name, meta);
        for (std::size_t c = 0; c < schema.columns.size(); ++c) {
            const auto &column = schema.columns[c];
            out.push_back({column.name, scalar_of(column.type, c < meta.columns.size() ? meta.columns[c] : sql::ColumnExtDef{}), true});
        }
        return status;
    }
    if (status.code != UGARIT_ERR_NOT_FOUND) return status;
    script::QueryResult none; // A view
    const Unnoticed unnoticed;
    std::string name;
    for (std::size_t start = 0; start <= table.size();) {
        const auto dot = std::min(table.find('.', start), table.size());
        name += (start == 0U ? "" : ".") + sql::quoted_name(table.substr(start, dot - start));
        start = dot + 1U;
    }
    status = execute("SELECT * FROM " + name + " LIMIT 0", {}, none);
    for (std::size_t c = 0; status.ok() && c < none.columns.size(); ++c) out.push_back({none.columns[c].name, script::type_of(none, c), true});
    return status;
}

namespace {
std::size_t transactions() { return statement_context.script != nullptr ? statement_context.script->transactions : 0U; }
bool closed() { return statement_context.script != nullptr && statement_context.script->closed; }
Status closed_error() { return error(UGARIT_ERR_PERMISSION_DENIED, "Database session expired"); }
} // namespace

Status Host::set_savepoint(std::size_t &mark) {
    Mark made{0U, transactions(), statement_context.appended != nullptr ? statement_context.appended->size() : 0U};
    const auto status = db_.store_->set_savepoint(tx_, &made.number);
    mark = marks_.size();
    if (status.ok()) marks_.push_back(made);
    return status;
}

Status Host::rollback_to_savepoint(std::size_t mark) {
    if (closed()) return closed_error();
    const auto &to = marks_.at(mark);
    if (to.transaction != transactions()) return error(UGARIT_ERR_NOT_FOUND, "The savepoint ended with a COMMIT or ROLLBACK of the script");
    const auto status = db_.store_->rollback_to_savepoint(tx_, to.number);
    if (status.ok() && statement_context.appended != nullptr) statement_context.appended->resize(to.appended);
    // Plans can have been made for tables that are gone now.
    if (status.ok() && statement_context.alone) db_.schema_epoch_.fetch_add(1U, std::memory_order_release);
    marks_.resize(mark + 1U);
    return status;
}

Status Host::release_savepoint(std::size_t mark) {
    if (closed()) return closed_error();
    const auto released = marks_.at(mark);
    marks_.resize(mark);
    // A COMMIT has released the older ones.
    return released.transaction == transactions() ? db_.store_->release_savepoint(tx_, released.number) : Status::Ok();
}

Status Host::begin_undo(std::size_t &mark) {
    const auto status = set_savepoint(mark);
    if (status.ok()) kept_.push_back(std::exchange(statement_context.keep_transaction, true));
    return status;
}

Status Host::end_undo(std::size_t mark, bool take_back) {
    statement_context.keep_transaction = kept_.back();
    kept_.pop_back();
    if (closed()) return closed_error();
    auto status = Status::Ok();
    if (take_back && marks_.at(mark).transaction != transactions()) status = end_transaction(false); // What came after the last COMMIT
    else if (take_back) status = rollback_to_savepoint(mark);
    if (status.ok()) status = release_savepoint(mark);
    return status;
}

Status Host::end_transaction(bool commit) {
    auto *run = statement_context.script;
    if (run == nullptr || !run->end_transaction) {
        return error(UGARIT_ERR_INVALID_ARG, "COMMIT and ROLLBACK need a script that CALL, DO or a job starts outside of a transaction, and no function, trigger or test around them");
    }
    return run->end_transaction(tx_, commit);
}

script::Failure Host::describe(const Status &status) const {
    auto out = script::Host::describe(status);
    if (status.code != UGARIT_ERR_INVALID_ARG) return out;
    const auto says = [&](std::string_view text) { return status.message.find(text) != std::string::npos; };
    if (says("FOREIGN KEY constraint")) out.state = "23503";
    else if (says("CHECK constraint")) out.state = "23514";
    else if (says("NOT NULL")) out.state = "23502";
    return out;
}

void Host::print(std::string text) {
    constexpr std::size_t most = 10'000;
    if (statement_context.script == nullptr || statement_context.script->printed == nullptr) return;
    auto &lines = *statement_context.script->printed;
    if (lines.size() < most) lines.push_back(std::move(text));
}

script::PythonEngine *Host::python() { return db_.python_.get(); }

std::string Host::product() const { return "UgaritDB " UGARIT_VERSION; }

} // namespace scripts

// ---- Calls ----

using framework::ColumnType;
using framework::MvccTransaction;
using framework::Status;

namespace {

Status error(ugarit_status_t code, std::string message) { return Status::Error(code, framework::StatusDetail::NONE, std::move(message)); }

// The scripts of a statement share this. Those of a worker or of the C++ interface have no statement around them.
class SharedRun {
public:
    SharedRun() : own_(statement_context.script == nullptr) {
        if (own_) statement_context.script = &run_;
    }
    ~SharedRun() {
        if (own_) statement_context.script = nullptr;
    }
    SharedRun(const SharedRun &) = delete;
    SharedRun &operator=(const SharedRun &) = delete;

private:
    scripts::Run run_;
    bool own_;
};

script::Record record_of(std::string name, const std::vector<script::Column> &columns, bool changeable, bool table) { return {std::move(name), columns, changeable, table}; }

std::vector<script::Column> columns_of(const framework::TableSchema &schema, const sql_meta::TableExtendedMeta &meta) {
    std::vector<script::Column> out;
    for (std::size_t c = 0; c < schema.columns.size(); ++c) {
        out.push_back({schema.columns[c].name, scripts::scalar_of(schema.columns[c].type, c < meta.columns.size() ? meta.columns[c] : sql::ColumnExtDef{}), true});
    }
    return out;
}

double milliseconds(std::chrono::nanoseconds time) { return std::round(std::chrono::duration<double, std::milli>(time).count() * 1000.0) / 1000.0; }

// PROFILE: how often each statement ran, and how long
class Profiler final : public script::Watcher {
public:
    Status before(const script::Place &, script::Inspector &) override { return Status::Ok(); }
    void after(const script::Place &place, std::chrono::nanoseconds time) override {
        auto &line = lines_[{std::string(place.routine), place.line, std::string(place.statement)}];
        ++line.first;
        line.second += time;
    }
    [[nodiscard]] sql::QueryResult result() const {
        sql::QueryResult out;
        out.columns = {{"routine", ColumnType::TEXT, false, false}, {"line", ColumnType::INT64, false, false}, {"statement", ColumnType::TEXT, false, false},
                       {"runs", ColumnType::INT64, false, false},   {"milliseconds", ColumnType::DOUBLE, false, false}};
        for (const auto &[place, line] : lines_) {
            out.rows.push_back({std::get<0>(place), static_cast<std::int64_t>(std::get<1>(place)), std::get<2>(place), static_cast<std::int64_t>(line.first), milliseconds(line.second)});
        }
        return out;
    }

private:
    std::map<std::tuple<std::string, std::size_t, std::string>, std::pair<std::size_t, std::chrono::nanoseconds>> lines_;
};

// DEBUG: every statement in the order in which it ran, with the variables before it
class Tracer final : public script::Watcher {
public:
    explicit Tracer(std::size_t budget) : budget_(std::min<std::size_t>(budget, 8U << 20U)) {
        out.columns = {{"step", ColumnType::INT64, false, false}, {"routine", ColumnType::TEXT, false, false},   {"line", ColumnType::INT64, true, false},
                       {"depth", ColumnType::INT64, true, false}, {"statement", ColumnType::TEXT, false, false}, {"variables", ColumnType::TEXT, true, false}};
    }
    Status before(const script::Place &place, script::Inspector &inspector) override {
        ++steps_;
        if (budget_ == 0U) return Status::Ok();
        std::string text;
        for (const auto &[name, value] : inspector.variables()) {
            text += (text.empty() ? "" : ", ") + name + " = " + (value.size() > 200U ? value.substr(0, 200U) + "..." : value);
        }
        const auto bytes = text.size() + place.routine.size() + place.statement.size() + 64U;
        budget_ -= std::min(budget_, bytes);
        out.rows.push_back({steps_, std::string(place.routine), static_cast<std::int64_t>(place.line), static_cast<std::int64_t>(place.depth), std::string(place.statement), std::move(text)});
        return Status::Ok();
    }
    void after(const script::Place &, std::chrono::nanoseconds) override {}
    void note(std::string what, std::string text) { out.rows.push_back({++steps_, std::string(), {}, {}, std::move(what), std::move(text)}); }

    sql::QueryResult out{};

private:
    std::size_t budget_;
    std::int64_t steps_ = 0;
};

// DEBUG START: what a script needs to stand still
class Stops final : public script::Debugger::Surroundings {
public:
    Stops(scripts::Run &run, const std::vector<std::string> &all) : run_(run), all_(all) { run.debugger->attach(this); }
    ~Stops() override {
        if (run_.last_printed != nullptr) *run_.last_printed = printed();
        run_.debugger->attach(nullptr);
    }
    Stops(const Stops &) = delete;
    Stops &operator=(const Stops &) = delete;
    bool may_stop() override { return run_.pause && statement_context.alone; }
    Status pause(const std::function<void()> &wait) override { return run_.pause(wait); }
    std::vector<std::string> printed() override {
        std::vector<std::string> out(all_.begin() + static_cast<std::ptrdiff_t>(given_), all_.end());
        given_ = all_.size();
        return out;
    }

private:
    scripts::Run &run_;
    const std::vector<std::string> &all_;
    std::size_t given_ = 0;
};

} // namespace

Status Database::run_routine_locked(MvccTransaction &tx, sql::RoutineKind kind, std::string_view name, std::vector<script::Variable> &args, std::string_view user, bool admin,
                                    std::size_t depth, bool from_package, script::Variable &returned, script::Routine *called, std::size_t budget) {
    sql::RoutineSignature signature;
    auto status = get_routine_locked(tx, kind, name, signature);
    if (!status.ok()) return status;
    const bool function = kind == sql::RoutineKind::Function;
    SqlAccess::note_use(*this, signature.package ? object_usage::package_key(signature.package->name) : object_usage::routine_key(function, name));
    const auto routine_kind = function ? script::RoutineKind::Function : script::RoutineKind::Procedure;
    if (signature.package && !from_package && signature.package->is_private(routine_kind, name.substr(name.rfind('.') + 1U))) {
        return error(UGARIT_ERR_PERMISSION_DENIED, std::string(name) + " is PRIVATE to its package");
    }
    std::string as(user);
    const bool was_admin = admin;
    if (signature.security == sql::RoutineSecurity::Definer && !signature.definer.empty()) {
        status = read_definer_locked(tx, signature.definer, admin);
        if (!status.ok()) return status;
        as = signature.definer;
    }
    const SharedRun shared;
    auto &run = *statement_context.script;
    const scripts::HidesValues hides(run, !was_admin && as != user);
    scripts::Host host(*this, tx, std::move(as), admin, budget);
    host.package = signature.package;
    script::RunOptions options;
    options.limits = run.limits;
    options.depth = depth;
    options.watcher = run.watcher;
    if (signature.package) {
        options.package = signature.package.get();
        options.state = &run.packages[signature.package->name];
    }
    const auto routine = scripts::routine_of(signature);
    const scripts::KeepsTransaction keeps(run, function);
    status = script::run(host, routine, args, returned, options);
    if (called != nullptr) *called = routine;
    return status;
}

Status Database::call_routine_as(MvccTransaction &tx, sql::RoutineKind kind, std::string_view name, const std::vector<sql::Value> &args, std::string_view caller_user,
                                 bool caller_is_admin, std::size_t depth, sql::QueryResult &out, std::size_t result_budget) {
    std::vector<script::Variable> variables;
    variables.reserve(args.size());
    for (const auto &arg : args) variables.push_back(scripts::variable_of(arg));
    script::Variable returned;
    script::Routine routine;
    const auto status = run_routine_locked(tx, kind, name, variables, caller_user, caller_is_admin, depth, false, returned, &routine, result_budget);
    if (!status.ok()) return status;
    out = {};
    if (kind == sql::RoutineKind::Procedure) {
        out = script::call_result(routine, variables);
    } else if (returned.type.shape == script::Type::Shape::Scalar) {
        script::set_columns(out, {{"return_value", returned.type.scalar}});
        out.rows.push_back({std::move(returned.value)});
    } else if (returned.rows) {
        out = *returned.rows;
    }
    return status;
}

Status Database::execute_call_locked(MvccTransaction &tx, const sql::Statement &statement, std::string_view user, bool admin, sql::QueryResult &out, std::size_t budget) {
    const auto *call = std::get_if<sql::CallRoutine>(&statement);
    const auto *block = std::get_if<sql::DoBlock>(&statement);
    const SharedRun shared;
    auto &run = *statement_context.script;
    std::vector<std::string> printed;
    Profiler profiler;
    Tracer tracer(budget);
    const auto watch = call ? call->watch : block->watch;
    run.printed = &printed;
    if (watch == sql::CallRoutine::Watch::Profile) run.watcher = &profiler;
    if (watch == sql::CallRoutine::Watch::Debug) run.watcher = &tracer;
    if (run.debugger != nullptr) run.watcher = run.debugger;
    run.shows_values = watch == sql::CallRoutine::Watch::Debug || run.debugger != nullptr;
    run.sees_all = admin;
    std::optional<Stops> stops;
    if (run.debugger != nullptr) stops.emplace(run, printed);
    struct Back {
        scripts::Run &run;
        ~Back() {
            run.printed = nullptr;
            run.watcher = nullptr;
            run.shows_values = false;
        }
    } const back{run};

    scripts::Host host(*this, tx, std::string(user), admin, budget);
    const auto work = [&]() -> Status {
        std::vector<script::Variable> args;
        script::Variable returned;
        script::Routine routine;
        if (block) {
            routine.name = "DO";
            routine.body = block->body.find_first_not_of(" \t\r\n") == std::string::npos ? ";" : block->body;
            routine.first_line = block->first_line;
            const auto status = script::check(host, routine);
            script::RunOptions options;
            options.limits = run.limits;
            options.watcher = run.watcher;
            return status.ok() ? script::run(host, routine, args, returned, options) : status;
        }
        for (std::size_t i = 0; i < call->args.size(); ++i) {
            if (i >= call->expressions.size() || call->expressions[i].empty()) {
                args.push_back(scripts::variable_of(call->args[i].value));
                continue;
            }
            const auto status = script::evaluate(host, call->expressions[i], args.emplace_back());
            if (!status.ok()) return status;
        }
        const auto status = run_routine_locked(tx, sql::RoutineKind::Procedure, call->routine.text, args, user, admin, 0U, false, returned, &routine, budget);
        if (status.ok()) out = script::call_result(routine, args);
        return status;
    };
    if (watch == sql::CallRoutine::Watch::Debug) {
        // The way to an error is worth more than the error alone. Its changes are taken back.
        std::size_t mark = 0;
        auto status = host.begin_undo(mark);
        if (!status.ok()) return status;
        const auto done = work();
        status = host.end_undo(mark, !done.ok());
        if (!status.ok()) return status;
        for (auto &line : printed) tracer.note("PRINT", std::move(line));
        if (!done.ok()) tracer.note("ERROR", done.message);
        out = std::move(tracer.out);
        return done.code == UGARIT_ERR_PERMISSION_DENIED ? done : status;
    }
    const auto status = work();
    if (status.ok() && watch == sql::CallRoutine::Watch::Profile) out = profiler.result();
    if (status.ok() && out.columns.empty() && !printed.empty() && run.debugger == nullptr) {
        out.columns = {{"message", ColumnType::TEXT, false, false}};
        for (auto &line : printed) out.rows.push_back({std::move(line)});
    }
    return status;
}

// Each test begins with what is in the database now, and leaves nothing behind.
Status Database::run_tests_locked(MvccTransaction &tx, const sql::RunTests &tests, std::string_view user, bool admin, sql::QueryResult &out, std::size_t budget) {
    std::set<std::string> names;
    std::vector<framework::MvccRow> rows;
    constexpr std::string_view procedures = "__sys/routines/procedures/";
    auto status = store_->scan_prefix(tx, std::string(procedures) + "test_", &rows);
    for (const auto &row : rows) names.insert(row.key.substr(procedures.size()));
    rows.clear();
    if (status.ok()) status = store_->scan_prefix(tx, std::string(scripts::packages_root), &rows);
    for (const auto &row : rows) {
        const auto package = row.key.substr(scripts::packages_root.size());
        sql::CreatePackage stored;
        script::Package read;
        int revision = 0;
        if (status.ok()) status = scripts::load_package(*store_, tx, package, stored, revision);
        if (status.ok()) status = script::read_package(package, stored.body, read);
        for (const auto &routine : read.routines) {
            if (routine.kind == script::RoutineKind::Procedure && routine.name.starts_with("test_") && !read.is_private(routine.kind, routine.name)) names.insert(package + "." + routine.name);
        }
    }
    if (!status.ok()) return status;
    out = {};
    out.columns = {{"test", ColumnType::TEXT, false, false}, {"result", ColumnType::TEXT, false, false}, {"message", ColumnType::TEXT, true, false}, {"milliseconds", ColumnType::DOUBLE, false, false}};
    const auto limits = statement_context.script != nullptr ? statement_context.script->limits : script::Limits{};
    for (const auto &name : names) {
        if (!tests.pattern.empty() && !framework::text::like(name, tests.pattern)) continue;
        if (!admin && !authorize_routine_execute_locked(tx, user, sql::RoutineKind::Procedure, name).ok()) continue;
        status = statement_limits.check_now();
        if (!status.ok()) return status;
        scripts::Run alone; // Every test has its own package variables.
        alone.limits = limits;
        auto context = statement_context;
        context.unnoticed = true;
        context.script = &alone;
        const StatementContextScope scope(context);
        scripts::Host host(*this, tx, std::string(user), admin, budget);
        std::size_t mark = 0;
        status = host.begin_undo(mark);
        if (!status.ok()) return status;
        const auto start = std::chrono::steady_clock::now();
        std::vector<script::Variable> args;
        script::Variable returned;
        const auto done = run_routine_locked(tx, sql::RoutineKind::Procedure, name, args, user, admin, 0U, false, returned, nullptr, budget);
        const auto time = std::chrono::steady_clock::now() - start;
        status = host.end_undo(mark, true);
        if (!status.ok()) return status;
        out.rows.push_back({name, std::string(done.ok() ? "PASSED" : "FAILED"), done.ok() ? sql::Value{} : sql::Value{done.message}, milliseconds(time)});
    }
    return status;
}

// ---- What is found when it is created ----

namespace {
// Where a check puts what it does not find
std::vector<script::Missing> *missing_names() { return statement_context.script != nullptr ? &statement_context.script->missing : nullptr; }
} // namespace

Status Database::check_routine_locked(MvccTransaction &tx, const sql::RoutineSignature &routine) {
    if (routine.body.empty()) return Status::Ok();
    scripts::Host host(*this, tx, routine.definer, true, std::numeric_limits<std::size_t>::max());
    return script::check(host, scripts::routine_of(routine), {}, nullptr, missing_names());
}

Status Database::stage_create_package(MvccTransaction &tx, const sql::CreatePackage &create) {
    script::Package package;
    auto status = script::read_package(create.name.text, create.body, package);
    package.first_line += create.first_line - 1U;
    for (auto &routine : package.routines) routine.first_line += create.first_line - 1U;
    scripts::Host host(*this, tx, create.definer, true, std::numeric_limits<std::size_t>::max());
    if (status.ok()) status = script::check(host, package, missing_names());
    return status.ok() ? scripts::store_package(*store_, tx, create) : status;
}

Status Database::check_trigger_locked(MvccTransaction &tx, const sql::CreateTrigger &trigger, const framework::TableSchema &table) {
    sql_meta::TableExtendedMeta meta;
    const auto status = sql_meta::load_table_meta(*store_, tx, table.name, meta);
    if (!status.ok()) return status;
    const auto columns = columns_of(table, meta);
    std::vector<script::Record> records;
    const bool before = trigger.timing == sql::TriggerTiming::Before;
    if (trigger.for_statement) {
        if (!before && trigger.event != sql::TriggerEvent::Delete) records.push_back(record_of("new_table", columns, false, true));
        if (!before && trigger.event != sql::TriggerEvent::Insert) records.push_back(record_of("old_table", columns, false, true));
    } else {
        if (trigger.event != sql::TriggerEvent::Delete) records.push_back(record_of("new", columns, before, false));
        if (trigger.event != sql::TriggerEvent::Insert) records.push_back(record_of("old", columns, false, false));
    }
    scripts::Host host(*this, tx, trigger.definer, true, std::numeric_limits<std::size_t>::max());
    script::Routine routine;
    routine.name = trigger.name.text;
    routine.body = trigger.body;
    routine.first_line = trigger.first_line;
    routine.may_commit = false;
    return script::check(host, routine, records, nullptr, missing_names());
}

Status Database::check_routines_locked(MvccTransaction &tx, const sql::CheckRoutines &check, sql::QueryResult &out) {
    using Kind = sql::CheckRoutines::Kind;
    out = {};
    out.columns = {{"routine", ColumnType::TEXT, false, false}, {"line", ColumnType::INT64, true, false}, {"problem", ColumnType::TEXT, false, false}};
    scripts::Run alone;
    auto context = statement_context;
    context.script = &alone;
    const StatementContextScope scope(context);
    const auto add = [&](const std::string &name, const Status &status) {
        for (auto &one : alone.missing) out.rows.push_back({std::move(one.routine), static_cast<std::int64_t>(one.line), std::move(one.message)});
        alone.missing.clear();
        if (!status.ok()) out.rows.push_back({name, {}, status.message}); // Such as a table for %ROWTYPE that is gone
    };
    const auto routine = [&](sql::RoutineKind kind, const std::string &name) {
        sql::RoutineSignature signature;
        auto status = get_routine_locked(tx, kind, name, signature);
        if (!status.ok()) return status;
        if (signature.package) {
            scripts::Host host(*this, tx, signature.definer, true, std::numeric_limits<std::size_t>::max());
            add(name, script::check(host, scripts::routine_of(signature), {}, signature.package.get(), &alone.missing));
        } else {
            add(name, check_routine_locked(tx, signature));
        }
        return statement_limits.check_now();
    };
    const auto package = [&](const std::string &name) {
        std::shared_ptr<const script::Package> body;
        sql::CreatePackage stored;
        int revision = 0;
        auto status = scripts::load_package(*store_, tx, name, stored, revision);
        if (!status.ok()) return status;
        script::Package read;
        status = script::read_package(name, stored.body, read);
        read.first_line += stored.first_line - 1U;
        for (auto &one : read.routines) one.first_line += stored.first_line - 1U;
        scripts::Host host(*this, tx, stored.definer, true, std::numeric_limits<std::size_t>::max());
        add(name, status.ok() ? script::check(host, read, &alone.missing) : status);
        return statement_limits.check_now();
    };
    if (check.kind == Kind::Package) return package(check.name);
    if (check.kind != Kind::All) return routine(check.kind == Kind::Function ? sql::RoutineKind::Function : sql::RoutineKind::Procedure, check.name);

    std::vector<framework::MvccRow> rows;
    const auto each = [&](std::string_view prefix, const auto &work) {
        rows.clear();
        auto status = store_->scan_prefix(tx, std::string(prefix), &rows);
        for (const auto &row : rows) {
            if (status.ok()) status = work(row);
        }
        return status;
    };
    const auto name_of = [](const framework::MvccRow &row, std::string_view prefix) { return row.key.substr(prefix.size()); };
    constexpr std::string_view procedures = "__sys/routines/procedures/", functions = "__sys/routines/functions/";
    auto status = each(procedures, [&](const auto &row) { return routine(sql::RoutineKind::Procedure, name_of(row, procedures)); });
    if (status.ok()) status = each(functions, [&](const auto &row) { return routine(sql::RoutineKind::Function, name_of(row, functions)); });
    if (status.ok()) status = each(scripts::packages_root, [&](const auto &row) { return package(name_of(row, scripts::packages_root)); });
    std::vector<framework::TableSchema> tables;
    if (status.ok()) status = catalog_->list_tables(tx, &tables);
    for (const auto &table : tables) {
        const auto prefix = sql_meta::trigger_prefix(table.name);
        if (status.ok()) status = each(prefix, [&](const auto &row) {
            sql_meta::StoredTrigger stored;
            const auto read = sql_meta::decode_trigger(row.value, table.name, name_of(row, prefix), stored);
            if (!read.ok()) return read;
            sql::CreateTrigger trigger;
            trigger.name.text = stored.name;
            trigger.table.text = table.name;
            trigger.timing = stored.timing;
            trigger.event = stored.event;
            trigger.definer = stored.definer;
            trigger.body = stored.body;
            trigger.first_line = stored.first_line;
            trigger.for_statement = stored.for_statement;
            add(stored.name, check_trigger_locked(tx, trigger, table));
            return statement_limits.check_now();
        });
    }
    std::vector<ddl_triggers::Trigger> of_database;
    if (status.ok()) status = ddl_triggers::load(*store_, tx, of_database);
    for (const auto &trigger : of_database) add(trigger.script.name, check_ddl_trigger_locked(tx, trigger.script.name, trigger.script.body, trigger.script.first_line, trigger.script.definer));
    return status;
}

Status Database::check_ddl_trigger_locked(MvccTransaction &tx, const std::string &name, const std::string &body, std::size_t first_line, const std::string &definer) {
    scripts::Host host(*this, tx, definer, true, std::numeric_limits<std::size_t>::max());
    script::Routine routine;
    routine.name = name;
    routine.body = body;
    routine.first_line = first_line;
    routine.may_commit = false;
    return script::check(host, routine, {record_of("event", ddl_triggers::event_columns(), false, false)}, nullptr, missing_names());
}

Status Database::renew_transaction_locked(MvccTransaction &tx, bool commit, const std::string &user, bool admin, std::vector<AuditEvent> &events, scripts::Run &run,
                                          const std::function<bool()> &relock) {
    auto status = flush_sequences_locked(); // Numbers of a sequence never come back.
    if (status.ok() && commit) status = append_audit_events_locked(tx, user, events, "ALLOW");
    if (status.ok() && commit) status = store_->commit(tx);
    if (tx.is_active()) store_->abort(tx);
    if (!commit || !status.ok()) {
        const auto logged = commit_audit_events_locked(user, events, status.ok() ? "ALLOW" : "DENY");
        if (status.ok()) status = logged;
        schema_epoch_.fetch_add(1U, std::memory_order_release);
    }
    commit && status.ok() ? monitor_.record_tx_commit() : monitor_.record_tx_rollback();
    events.clear();
    ++run.transactions;
    if (!relock()) {
        run.closed = true;
        return error(UGARIT_ERR_PERMISSION_DENIED, "Database session expired");
    }
    const auto begun = store_->begin(&tx);
    if (!begun.ok()) return begun;
    tx.set_owner(user);
    if (cluster_) {
        if (!main_locked()) return error(UGARIT_ERR_PERMISSION_DENIED, "This server is not the main server of its cluster any more");
        const auto loaded = load_prepared_locked();
        if (!loaded.ok()) return loaded;
    }
    if (max_log_bytes_ != 0U && log_bytes_ > max_log_bytes_) return error(UGARIT_ERR_LIMIT_EXCEEDED, "The log has reached its size limit, so the script cannot go on");
    bool now = false;
    const auto known = read_definer_locked(tx, user, now);
    if (!known.ok() || now != admin) return error(UGARIT_ERR_PERMISSION_DENIED, "The rights of the user were changed while the script ran");
    return status;
}

// ---- Triggers ----

namespace {

script::Variable rows_variable(const std::vector<script::Column> &columns, script::Type::Shape shape, std::vector<std::vector<sql::Value>> rows, bool constant) {
    script::Variable out;
    out.type.shape = shape;
    out.type.columns = columns;
    out.constant = constant;
    out.rows = std::make_shared<script::QueryResult>();
    script::set_columns(*out.rows, columns);
    out.rows->rows = std::move(rows);
    return out;
}

} // namespace

Status Database::stage_create_ddl_trigger(MvccTransaction &tx, const sql::CreateDdlTrigger &trigger) {
    const auto status = check_ddl_trigger_locked(tx, trigger.name.text, trigger.body, trigger.first_line, trigger.definer);
    return status.ok() ? ddl_triggers::store_trigger(*store_, tx, trigger) : status;
}

Status Database::with_ddl_triggers_locked(MvccTransaction &tx, const sql::Statement &statement, std::string_view text, const std::string &user, const std::function<Status()> &work) {
    const auto what = scripts::definition_of(statement);
    std::vector<ddl_triggers::Trigger> all;
    // Triggers ON DATABASE do not see each other. So a wrong one can always be dropped.
    const auto *dropped = std::get_if<sql::DropTrigger>(&statement);
    if (what.event == 0U || (dropped && dropped->of_database)) return work();
    auto status = ddl_triggers::load(*store_, tx, all);
    if (!status.ok()) return status;
    const auto fire = [&](sql::TriggerTiming timing) {
        std::vector<sql_meta::StoredTrigger> triggers;
        for (const auto &trigger : all) {
            if (trigger.script.timing == timing && (trigger.events & what.event) != 0U) triggers.push_back(trigger.script);
        }
        if (triggers.empty()) return Status::Ok();
        const auto or_null = [](const std::string &value) { return value.empty() ? sql::Value{} : sql::Value{value}; };
        std::unordered_map<std::string, script::Variable> records;
        records.emplace("event", rows_variable(ddl_triggers::event_columns(), script::Type::Shape::Record,
                                               {{ddl_triggers::names_of(what.event), what.type, or_null(what.name), or_null(what.table), user, or_null(std::string(text))}}, true));
        return run_triggers_locked(tx, triggers, records, user, true, statement_context.trigger_depth);
    };
    status = fire(sql::TriggerTiming::Before);
    if (status.ok()) status = work();
    return status.ok() ? fire(sql::TriggerTiming::After) : status;
}

Status Database::load_triggers_locked(const MvccTransaction &tx, std::string_view table, sql::TriggerTiming timing, sql::TriggerEvent event, bool for_statement,
                                      std::vector<sql_meta::StoredTrigger> &out) const {
    std::vector<framework::MvccRow> entries;
    const auto prefix = sql_meta::trigger_prefix(table);
    auto status = store_->scan_prefix(tx, prefix, &entries);
    for (const auto &entry : entries) {
        sql_meta::StoredTrigger trigger;
        if (status.ok()) status = sql_meta::decode_trigger(entry.value, table, std::string_view(entry.key).substr(prefix.size()), trigger);
        if (!status.ok()) return status;
        if (trigger.timing == timing && trigger.event == event && trigger.for_statement == for_statement) out.push_back(std::move(trigger));
    }
    std::sort(out.begin(), out.end(), [](const auto &a, const auto &b) { return a.name < b.name; });
    return status;
}

Status Database::run_triggers_locked(MvccTransaction &tx, const std::vector<sql_meta::StoredTrigger> &triggers, std::unordered_map<std::string, script::Variable> &records,
                                     std::string_view user, bool admin, std::size_t depth) {
    const SharedRun shared;
    auto context = statement_context;
    ++context.trigger_depth;
    context.alone = false;
    context.changed = nullptr;
    const StatementContextScope scope(context);
    const scripts::KeepsTransaction keeps(*context.script);
    const scripts::HidesValues hides(*context.script, true); // Triggers belong to an administrator.
    for (const auto &trigger : triggers) {
        scripts::Host host(*this, tx, std::string(user), admin, std::numeric_limits<std::size_t>::max());
        host.checks_rights = false;
        script::Routine routine;
        routine.name = trigger.name;
        routine.body = trigger.body;
        routine.revision = trigger.revision;
        routine.first_line = trigger.first_line;
        script::RunOptions options;
        options.limits = context.script->limits;
        options.depth = depth;
        options.records = &records;
        options.watcher = context.script->watcher;
        std::vector<script::Variable> args;
        script::Variable returned;
        const auto status = script::run(host, routine, args, returned, options);
        if (!status.ok()) return status;
    }
    return Status::Ok();
}

Status Database::fire_triggers_locked(MvccTransaction &tx, std::string_view table_name, sql::TriggerTiming timing, sql::TriggerEvent event, const framework::TableSchema &schema,
                                      const std::vector<sql::Value> *old_row, const std::vector<sql::Value> *new_row, std::string_view caller_user, bool caller_is_admin,
                                      std::size_t depth, std::vector<sql::Value> *changed) {
    if (depth >= 8U) return error(UGARIT_ERR_LIMIT_EXCEEDED, "Trigger recursion depth exceeded");
    std::vector<sql_meta::StoredTrigger> triggers;
    auto status = load_triggers_locked(tx, table_name, timing, event, false, triggers);
    if (!status.ok() || triggers.empty()) return status;
    sql_meta::TableExtendedMeta meta;
    status = sql_meta::load_table_meta(*store_, tx, schema.name, meta);
    if (!status.ok()) return status;
    const auto columns = columns_of(schema, meta);
    std::unordered_map<std::string, script::Variable> records;
    using Shape = script::Type::Shape;
    if (new_row != nullptr && new_row->size() == columns.size()) records.emplace("new", rows_variable(columns, Shape::Record, {*new_row}, changed == nullptr));
    if (old_row != nullptr && old_row->size() == columns.size()) records.emplace("old", rows_variable(columns, Shape::Record, {*old_row}, true));
    status = run_triggers_locked(tx, triggers, records, caller_user, caller_is_admin, depth);
    if (!status.ok() || changed == nullptr) return status;
    const auto &row = records.at("new").rows->rows.at(0);
    if (row != *changed) {
        *changed = row;
        // The new values have to keep the rules of the table too.
        status = check_write_constraints_locked(tx, schema, *changed);
    }
    return status;
}

Status Database::fire_statement_triggers_locked(MvccTransaction &tx, const framework::TableSchema &schema, sql::TriggerTiming timing, sql::TriggerEvent event, ChangedRows *rows,
                                                std::string_view caller_user, bool caller_is_admin) {
    std::vector<sql_meta::StoredTrigger> triggers;
    auto status = load_triggers_locked(tx, schema.name, timing, event, true, triggers);
    if (!status.ok() || triggers.empty()) return status;
    if (statement_context.trigger_depth >= 8U) return error(UGARIT_ERR_LIMIT_EXCEEDED, "Trigger recursion depth exceeded");
    std::unordered_map<std::string, script::Variable> records;
    if (rows != nullptr) {
        sql_meta::TableExtendedMeta meta;
        status = sql_meta::load_table_meta(*store_, tx, schema.name, meta);
        if (!status.ok()) return status;
        const auto columns = columns_of(schema, meta);
        auto &[before, after] = rows->of[static_cast<std::size_t>(event)];
        if (event != sql::TriggerEvent::Delete) records.emplace("new_table", rows_variable(columns, script::Type::Shape::Table, std::move(after), true));
        if (event != sql::TriggerEvent::Insert) records.emplace("old_table", rows_variable(columns, script::Type::Shape::Table, std::move(before), true));
    }
    return run_triggers_locked(tx, triggers, records, caller_user, caller_is_admin, statement_context.trigger_depth);
}

Status Database::has_statement_triggers_locked(const MvccTransaction &tx, std::string_view table, bool &out) const {
    out = false;
    std::vector<framework::MvccRow> entries;
    const auto prefix = sql_meta::trigger_prefix(table);
    auto status = store_->scan_prefix(tx, prefix, &entries);
    for (const auto &entry : entries) {
        sql_meta::StoredTrigger trigger;
        if (status.ok()) status = sql_meta::decode_trigger(entry.value, table, std::string_view(entry.key).substr(prefix.size()), trigger);
        out = out || trigger.for_statement;
    }
    return status;
}

Status Database::execute_with_statement_triggers_locked(MvccTransaction &tx, const sql::Statement &statement, const sql::Name &target, sql::QueryResult &out, std::size_t budget,
                                                        std::string_view caller_user, bool caller_is_admin) {
    using Event = sql::TriggerEvent;
    std::set<Event> events;
    if (const auto *insert = std::get_if<sql::Insert>(&statement)) {
        events.insert(Event::Insert);
        if (insert->on_conflict && insert->on_conflict->update) events.insert(Event::Update);
    } else if (const auto *merge = std::get_if<sql::Merge>(&statement)) {
        for (const auto &when : merge->whens) {
            if (when.action == sql::MergeAction::Insert) events.insert(Event::Insert);
            if (when.action == sql::MergeAction::Update) events.insert(Event::Update);
            if (when.action == sql::MergeAction::Delete) events.insert(Event::Delete);
        }
    } else {
        events.insert(std::holds_alternative<sql::Update>(statement) ? Event::Update : Event::Delete);
    }
    framework::TableSchema table;
    auto status = catalog_->get_table(tx, target.text, &table);
    if (!status.ok()) return status;
    for (const auto event : events) {
        if (status.ok()) status = fire_statement_triggers_locked(tx, table, sql::TriggerTiming::Before, event, nullptr, caller_user, caller_is_admin);
    }
    ChangedRows rows{table.name};
    if (status.ok()) {
        auto context = statement_context;
        context.changed = &rows;
        const StatementContextScope scope(context);
        status = execute_unguarded_dml_locked(tx, statement, out, budget, caller_user, caller_is_admin, {});
    }
    for (const auto event : events) {
        if (status.ok()) status = fire_statement_triggers_locked(tx, table, sql::TriggerTiming::After, event, &rows, caller_user, caller_is_admin);
    }
    if (!status.ok()) discard_locked(tx);
    return status;
}

} // namespace ugarit::dbms
