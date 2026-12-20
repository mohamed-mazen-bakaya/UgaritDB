#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql.hpp"

#include <cstdlib>
#include <iostream>
#include <limits>
#include <utility>

namespace sql = ugarit::dbms::sql;
namespace fw = ugarit::framework;
using ugarit::dbms::Database;
using ugarit::dbms::DatabaseConfig;

#define CHECK(condition)                                                        \
    do {                                                                        \
        if (!(condition)) {                                                     \
            std::cerr << "D2 check failed at line " << __LINE__                  \
                      << ": " << #condition << '\n';                           \
            std::exit(EXIT_FAILURE);                                            \
        }                                                                       \
    } while (false)

namespace {

template <typename T>
T parse_ok(std::string_view text) {
    sql::Statement statement;
    const auto status = sql::parse(text, statement);
    if (!status.ok()) std::cerr << status.format() << '\n';
    CHECK(status.ok());
    CHECK(std::holds_alternative<T>(statement));
    return std::get<T>(std::move(statement));
}

void check_parser() {
    // ---- bare CREATE TABLE defaults Column (v2) ----
    const auto table_default = parse_ok<sql::CreateTable>(
        R"(CREATE TABLE AcCoUnTs (ID BIGINT PRIMARY KEY, "from" TEXT NOT NULL))");
    CHECK(table_default.storage_kind == ugarit::dbms::TableStorageKind::Column);
    CHECK(table_default.table.text == "accounts");
    CHECK(table_default.columns.size() == 2);
    CHECK(table_default.columns[0].name == "id");
    CHECK(table_default.columns[1].name == "from");
    CHECK(table_default.columns[0].primary_key && !table_default.columns[0].nullable);

    // ---- CREATE ROW TABLE ----
    const auto table_row = parse_ok<sql::CreateTable>(
        R"(/* header */ CREATE ROW TABLE AcCoUnTs (ID BIGINT PRIMARY KEY, "from" TEXT NOT NULL, "a""b" BOOLEAN); -- end)");
    CHECK(table_row.storage_kind == ugarit::dbms::TableStorageKind::Row);
    CHECK(table_row.table.text == "accounts");
    CHECK(table_row.columns.size() == 3);
    CHECK(table_row.columns[0].name == "id");
    CHECK(table_row.columns[0].primary_key && !table_row.columns[0].nullable);
    CHECK(table_row.columns[1].name == "from" && !table_row.columns[1].nullable);
    CHECK(table_row.columns[2].name == "a\"b" && table_row.columns[2].nullable);

    // ---- CREATE COLUMN TABLE ----
    const auto table_col = parse_ok<sql::CreateTable>(
        R"(CREATE COLUMN TABLE AcCoUnTs (ID BIGINT PRIMARY KEY, "from" TEXT NOT NULL))");
    CHECK(table_col.storage_kind == ugarit::dbms::TableStorageKind::Column);
    CHECK(table_col.table.text == "accounts");
    CHECK(table_col.columns.size() == 2);
    CHECK(table_col.columns[0].name == "id");
    CHECK(table_col.columns[0].primary_key && !table_col.columns[0].nullable);
    CHECK(table_col.columns[1].name == "from");

    const auto select = parse_ok<sql::Select>(R"(SELECT "from" FROM "select" WHERE "NULL" IS NOT NULL)");
    CHECK(select.table.text == "select");
    CHECK(select.columns.front().text == "from");
    CHECK(select.where && select.where->op == sql::PredicateOp::IsNotNull);
    CHECK(select.where->column.text == "NULL");

    const auto rows = parse_ok<sql::Insert>(
        "INSERT INTO t VALUES (NULL, 'NULL', 'O''Brien; --', -9223372036854775808, +.25e+2, TRUE)");
    const auto &values = rows.rows.front();
    CHECK(std::holds_alternative<std::monostate>(values[0].value));
    CHECK(std::get<std::string>(values[1].value) == "NULL");
    CHECK(std::get<std::string>(values[2].value) == "O'Brien; --");
    CHECK(std::get<std::int64_t>(values[3].value) == std::numeric_limits<std::int64_t>::min());
    CHECK(std::get<double>(values[4].value) == 25.0);
    CHECK(std::get<bool>(values[5].value));

    // Routine words are contextual and remain available as ordinary names.
    CHECK(parse_ok<sql::DropTable>("DROP TABLE procedure").table.text == "procedure");
    CHECK(parse_ok<sql::Select>("SELECT ugaritscript FROM function").table.text == "function");
    const auto signature = parse_ok<sql::RoutineSignature>(
        "CREATE PROCEDURE totals(IN region TEXT, OUT amount DOUBLE PRECISION) LANGUAGE UGARITSCRIPT");
    CHECK(signature.kind == sql::RoutineKind::Procedure && !signature.returns);
    CHECK(signature.parameters.size() == 2 && signature.parameters[1].mode == sql::ParameterMode::Out);
    CHECK(std::get<fw::ColumnType>(signature.parameters[1].type) == fw::ColumnType::DOUBLE);
    const auto scalar = parse_ok<sql::RoutineSignature>(
        "CREATE FUNCTION total() RETURNS BIGINT LANGUAGE UGARITSCRIPT");
    CHECK(scalar.returns && std::get<fw::ColumnType>(*scalar.returns) == fw::ColumnType::INT64);
    const auto shaped = parse_ok<sql::RoutineSignature>(
        R"(CREATE FUNCTION grouped(IN input TABLE ("select" VARCHAR NOT NULL)) RETURNS TABLE (total BIGINT) LANGUAGE UGARITSCRIPT)");
    const auto &input = std::get<sql::TableType>(shaped.parameters.front().type).columns;
    CHECK(input.size() == 1 && input.front().name == "select");
    CHECK(input.front().type == fw::ColumnType::TEXT && !input.front().nullable);
    CHECK(shaped.returns && std::get<sql::TableType>(*shaped.returns).columns.front().name == "total");
    CHECK(parse_ok<sql::DropRoutine>(R"(DROP FUNCTION "Total")").name.text == "Total");

    const auto proc_u1 = parse_ok<sql::RoutineSignature>(
        "CREATE PROCEDURE calc_totals(IN p_region VARCHAR, OUT o_totals TABLE (region VARCHAR, total BIGINT)) "
        "LANGUAGE UGARITSCRIPT SQL SECURITY INVOKER AS BEGIN IF p_region = 'eu' THEN INSERT INTO t VALUES (1); END IF; END");
    CHECK(proc_u1.security == sql::RoutineSecurity::Invoker);
    CHECK(!proc_u1.body.empty());

    const auto func_u1 = parse_ok<sql::RoutineSignature>(
        "CREATE FUNCTION double_it(IN x BIGINT) RETURNS BIGINT LANGUAGE UGARITSCRIPT SQL SECURITY DEFINER AS BEGIN RETURN x * 2; END");
    CHECK(func_u1.security == sql::RoutineSecurity::Definer);
    CHECK(!func_u1.body.empty());

    const auto call_stmt = parse_ok<sql::CallRoutine>("CALL calc_totals('eu', 42)");
    CHECK(call_stmt.routine.text == "calc_totals" && call_stmt.args.size() == 2);

    const auto grant_exec = parse_ok<sql::ChangeRoutinePrivilege>("GRANT EXECUTE ON PROCEDURE calc_totals TO analyst");
    CHECK(grant_exec.kind == sql::RoutineKind::Procedure && !grant_exec.revoke && grant_exec.role.text == "analyst");
    const auto revoke_exec = parse_ok<sql::ChangeRoutinePrivilege>("REVOKE EXECUTE ON FUNCTION double_it FROM analyst");
    CHECK(revoke_exec.kind == sql::RoutineKind::Function && revoke_exec.revoke && revoke_exec.role.text == "analyst");

    const auto join_q = parse_ok<sql::Select>(
        "SELECT c.id AS cid, o.amount FROM customers AS c INNER JOIN orders o ON c.id = o.cust_id WHERE o.amount = 10 LIMIT 5 OFFSET 1");
    CHECK(join_q.table.text == "customers" && join_q.table_alias && join_q.table_alias->text == "c");
    CHECK(join_q.join && join_q.join->kind == sql::JoinKind::Inner && join_q.join->table.text == "orders");
    CHECK(join_q.join->alias && join_q.join->alias->text == "o");
    CHECK(join_q.where && join_q.where->qualifier && join_q.where->qualifier->text == "o");

    const auto agg_q = parse_ok<sql::Select>(
        "SELECT region, COUNT(*) AS cnt, SUM(amount) AS total, MIN(amount), MAX(amount), AVG(amount) "
        "FROM sales LEFT OUTER JOIN regions r ON sales.region_id = r.id GROUP BY region");
    CHECK(agg_q.join && agg_q.join->kind == sql::JoinKind::Left);
    CHECK(agg_q.items.size() == 6 && agg_q.items[1].agg == sql::AggregateFunc::CountStar);
    CHECK(agg_q.items[2].agg == sql::AggregateFunc::Sum && agg_q.group_by.size() == 1);

    CHECK(parse_ok<sql::Select>("SELECT * FROM t LIMIT 0").limit == 0U);
    const auto alter_col = parse_ok<sql::AlterTableStorage>("ALTER TABLE AcCoUnTs CONVERT TO COLUMN");
    CHECK(alter_col.table.text == "accounts" && alter_col.storage_kind == ugarit::dbms::TableStorageKind::Column);
    const auto alter_row = parse_ok<sql::AlterTableStorage>("ALTER TABLE AcCoUnTs CONVERT TO ROW");
    CHECK(alter_row.table.text == "accounts" && alter_row.storage_kind == ugarit::dbms::TableStorageKind::Row);
    CHECK(parse_ok<sql::Select>("SELECT * FROM t LIMIT 10 OFFSET 20").offset == 20U);
    CHECK(parse_ok<sql::Delete>("DELETE FROM t WHERE id = 1 LIMIT 2").limit == 2U);
    CHECK(parse_ok<sql::Select>("SELECT * FROM \"Caf\xC3\xA9\"").table.text == "Caf\xC3\xA9");
    CHECK(parse_ok<sql::Insert>("INSERT INTO t VALUES ('\xF0\x9F\x8C\x8D')").rows.size() == 1);

    sql::Statement rejected = sql::DropTable{};
    for (const auto *invalid : {
             "", "SELECT FROM t", "SELECT * FROM \"lost", "SELECT * FROM t /*",
             "INSERT INTO t VALUES ('lost)", "INSERT INTO t VALUES (1e+)",
             "INSERT INTO t VALUES (9223372036854775808)", "INSERT INTO t VALUES (1e1000)",
             "CREATE TABLE t (x TEXT, X TEXT)", "CREATE TABLE t (x BIGINT PRIMARY KEY, y BIGINT PRIMARY KEY)",
             "CREATE FOO TABLE t (id BIGINT PRIMARY KEY)",
             "CREATE ROW COLUMN TABLE t (id BIGINT PRIMARY KEY)",
             "CREATE COLUMN ROW TABLE t (id BIGINT PRIMARY KEY)",
             "CREATE ROW t (id BIGINT PRIMARY KEY)",
             "CREATE COLUMN t (id BIGINT PRIMARY KEY)",
             "ALTER TABLE t CONVERT TO FOO",
             "ALTER TABLE t TO ROW",
             "ALTER TABLE t CONVERT ROW",
             "CREATE PROCEDURE p() LANGUAGE UGARITSCRIPT SQL SECURITY FOO AS BEGIN RETURN; END",
             "CREATE PROCEDURE p() LANGUAGE UGARITSCRIPT AS BEGIN RETURN;",
             "CALL p(",
             "GRANT EXECUTE ON TABLE t TO analyst",
             "SELECT * FROM t GROUP region",
             "SELECT COUNT() FROM t",
             "SELECT * FROM a JOIN b",
             "CREATE FUNCTION f(x TEXT, x TEXT) RETURNS BIGINT LANGUAGE UGARITSCRIPT",
             "CREATE FUNCTION f() RETURNS TABLE () LANGUAGE UGARITSCRIPT",
             "CREATE FUNCTION f() RETURNS TABLE (a BIGINT, A TEXT) LANGUAGE UGARITSCRIPT",
             "CREATE PROCEDURE p(IN t TABLE (x TABLE (y TEXT))) LANGUAGE UGARITSCRIPT",
             "SELECT * FROM t LIMIT -1", "DELETE FROM t LIMIT 1.5",
             "SELECT * FROM t LIMIT 10 OFFSET -2", "SELECT * FROM t OFFSET 2",
             "SELECT * FROM t LIMIT 18446744073709551616",
             "INSERT INTO t VALUES ('\xFF')", "INSERT INTO t VALUES ('\xED\xA0\x80')",
             "INSERT INTO t VALUES ('\xE0\x80\x80')",
             "CREATE TABLE \"A\xE2\x80\x8B\" (id BIGINT)",
             "CREATE TABLE t (\"A\tB\" TEXT)", "CREATE INDEX \"A\xFF\" ON t (id)",
             "CREATE PROCEDURE f(IN \"A\tB\" TEXT) LANGUAGE UGARITSCRIPT",
             "SELECT * FROM t -- \xFF",
             "SELECT * FROM t; DROP TABLE t"}) {
        const auto status = sql::parse(invalid, rejected);
        CHECK(status.code == UGARIT_ERR_INVALID_ARG);
        CHECK(status.message.starts_with("SQL at byte "));
        CHECK(std::holds_alternative<sql::DropTable>(rejected));
    }
    CHECK(sql::parse("SELECT * FROM " + std::string(129U, 'x'), rejected).code == UGARIT_ERR_INVALID_ARG);
    CHECK(parse_ok<sql::Select>("SELECT * FROM " + std::string(128U, 'x')).table.text.size() == 128U);
    constexpr char with_nul[] = "SELECT * FROM t --\0 embedded";
    CHECK(sql::parse(std::string_view(with_nul, sizeof(with_nul) - 1), rejected).code == UGARIT_ERR_INVALID_ARG);
    CHECK(sql::parse(std::string(1024U * 1024U + 1U, ' '), rejected).code == UGARIT_ERR_LIMIT_EXCEEDED);
}

void check_binding() {
    fw::MvccStore store;
    fw::Catalog catalog(store);
    fw::MvccTransaction old_snapshot;
    CHECK(store.begin(&old_snapshot).ok());

    fw::MvccTransaction ddl;
    const auto table = parse_ok<sql::CreateTable>(
        R"(CREATE TABLE t (id BIGINT PRIMARY KEY, "from" TEXT, weight DOUBLE, active BOOLEAN NOT NULL))");
    CHECK(store.begin(&ddl).ok());
    CHECK(catalog.create_table(ddl, table.table.text, table.columns).ok());
    CHECK(store.commit(ddl).ok());

    const auto statement = parse_ok<sql::Select>(R"(SELECT "from", id FROM T WHERE "from" = 'NULL')");
    sql::BoundSelect selected;
    CHECK(sql::bind_select(statement, catalog, old_snapshot, selected).code == UGARIT_ERR_NOT_FOUND);

    fw::MvccTransaction tx;
    CHECK(store.begin(&tx).ok());
    CHECK(sql::bind_select(statement, catalog, tx, selected).ok());
    CHECK((selected.projection == std::vector<std::size_t>{1, 0}));
    CHECK(selected.where && selected.where->column_index == 1);
    CHECK(std::get<std::string>(selected.where->operand.value) == "NULL");
    CHECK(sql::bind_select(parse_ok<sql::Select>(R"(SELECT * FROM t WHERE "from" IS NULL)"),
                           catalog, tx, selected).ok());
    CHECK((selected.projection == std::vector<std::size_t>{0, 1, 2, 3}));
    CHECK(selected.where && selected.where->op == sql::PredicateOp::IsNull);
    CHECK(sql::bind_select(parse_ok<sql::Select>(R"(SELECT ID FROM t WHERE id = '1')"),
                           catalog, tx, selected).code == UGARIT_ERR_INVALID_ARG);
    CHECK(sql::bind_select(parse_ok<sql::Select>(R"(SELECT "ID" FROM t)"),
                           catalog, tx, selected).code == UGARIT_ERR_NOT_FOUND);
    CHECK(selected.projection.size() == 4);

    sql::BoundInsert inserted;
    CHECK(sql::bind_insert(parse_ok<sql::Insert>(
              R"(INSERT INTO t (active, id, weight) VALUES (true, 1, 2), (false, 2, null))"),
                          catalog, tx, inserted).ok());
    CHECK((inserted.columns == std::vector<std::size_t>{3, 0, 2}));
    CHECK(std::get<double>(inserted.rows[0][2].value) == 2.0);
    CHECK(std::holds_alternative<std::monostate>(inserted.rows[1][2].value));
    for (const auto *invalid : {
             "INSERT INTO t (id) VALUES (5)", "INSERT INTO t (id, ID, active) VALUES (5, 6, true)",
             "INSERT INTO t (id, active) VALUES (NULL, true)", "INSERT INTO t (id, active) VALUES (5)",
             "INSERT INTO t VALUES (1, 'NULL', .5, true), (2, 'ok', .5, 1)"}) {
        CHECK(sql::bind_insert(parse_ok<sql::Insert>(invalid), catalog, tx, inserted).code == UGARIT_ERR_INVALID_ARG);
        CHECK(inserted.rows.size() == 2);
    }
    CHECK(sql::bind_insert(parse_ok<sql::Insert>("INSERT INTO t (id, active, missing) VALUES (1, false, null)"),
                           catalog, tx, inserted).code == UGARIT_ERR_NOT_FOUND);
}

void check_catalog_ddl() {
    fw::FaultFileSystem filesystem;
    DatabaseConfig config;
    config.data_dir = "/d2_catalog";
    config.filesystem = &filesystem;
    config.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    CHECK(Database::init_fresh(config).ok());

    constexpr auto procedure =
        R"(CREATE PROCEDURE "Sum"(IN region TEXT, INOUT amount DOUBLE,
                     OUT totals TABLE (region VARCHAR NOT NULL, total BIGINT)) LANGUAGE UGARITSCRIPT)";
    constexpr auto function = R"(CREATE FUNCTION "Sum"(region TEXT) RETURNS BIGINT LANGUAGE UGARITSCRIPT)";
    constexpr auto table_function =
        "CREATE FUNCTION totals() RETURNS TABLE (total BIGINT NOT NULL) LANGUAGE UGARITSCRIPT";

    {
        Database database;
        CHECK(database.open(config).ok());
        fw::MvccTransaction old_snapshot;
        fw::MvccTransaction write;
        CHECK(database.store()->begin(&old_snapshot).ok());
        CHECK(database.store()->begin(&write).ok());
        CHECK(database.execute_ddl(write, "CREATE ROW TABLE function (id BIGINT PRIMARY KEY)").ok());
        CHECK(database.execute_ddl(write, procedure).ok());
        // Exact UGRS v1 bytes written by the D2 preview for a scalar function.
        const auto bigint = static_cast<std::uint8_t>(fw::ColumnType::INT64);
        CHECK(database.store()->put(write, "__sys/routines/functions/legacy_total",
                                     {'U', 'G', 'R', 'S', 1, bigint, 1, 'x', 0, bigint}).ok());
        sql::RoutineSignature signature{};
        CHECK(database.get_routine(write, sql::RoutineKind::Procedure, "Sum", signature).ok());
        CHECK(signature.parameters[1].mode == sql::ParameterMode::InOut);
        CHECK(database.get_routine(old_snapshot, sql::RoutineKind::Procedure, "Sum", signature).code ==
              UGARIT_ERR_NOT_FOUND);
        CHECK(database.store()->commit(write).ok());
        CHECK(database.get_routine(old_snapshot, sql::RoutineKind::Procedure, "Sum", signature).code ==
              UGARIT_ERR_NOT_FOUND);
        database.store()->abort(old_snapshot);

        CHECK(database.store()->begin(&write).ok());
        CHECK(database.execute_ddl(write, "DROP TABLE function").ok());
        CHECK(database.execute_ddl(write, procedure).code == UGARIT_ERR_ALREADY_EXISTS);
        CHECK(!write.is_active());
        CHECK(database.store()->begin(&write).ok());
        fw::TableSchema table;
        CHECK(database.catalog()->get_table(write, "function", &table).ok());
        CHECK(database.execute_ddl(write, "SELECT * FROM function").code == UGARIT_ERR_INVALID_ARG);
        CHECK(write.is_active());
        database.store()->abort(write);

        // Checkpoint the table-shaped procedure and the preview entry. Replay the functions from WAL.
        CHECK(database.checkpoint().ok());
        CHECK(database.store()->begin(&write).ok());
        CHECK(database.execute_ddl(write, function).ok());
        CHECK(database.execute_ddl(write, table_function).ok());
        CHECK(database.store()->commit(write).ok());
    }

    filesystem.simulate_power_loss();
    {
        Database reopened;
        CHECK(reopened.open(config).ok());
        fw::MvccTransaction tx;
        CHECK(reopened.store()->begin(&tx).ok());
        fw::TableSchema table;
        CHECK(reopened.catalog()->get_table(tx, "function", &table).ok());
        sql::RoutineSignature signature{};
        CHECK(reopened.get_routine(tx, sql::RoutineKind::Procedure, "Sum", signature).ok());
        CHECK(!signature.returns && signature.parameters.size() == 3);
        CHECK(signature.parameters[2].name.text == "totals");
        CHECK(signature.parameters[2].mode == sql::ParameterMode::Out);
        const auto &columns = std::get<sql::TableType>(signature.parameters[2].type).columns;
        CHECK(columns.size() == 2 && columns[0].name == "region" && !columns[0].nullable);
        CHECK(columns[1].name == "total" && columns[1].type == fw::ColumnType::INT64 && columns[1].nullable);
        CHECK(reopened.get_routine(tx, sql::RoutineKind::Function, "legacy_total", signature).ok());
        CHECK(signature.parameters.size() == 1 && signature.parameters.front().name.text == "x");
        CHECK(signature.returns && std::get<fw::ColumnType>(*signature.returns) == fw::ColumnType::INT64);
        CHECK(reopened.get_routine(tx, sql::RoutineKind::Function, "Sum", signature).ok());
        CHECK(signature.returns && std::get<fw::ColumnType>(*signature.returns) == fw::ColumnType::INT64);
        CHECK(reopened.get_routine(tx, sql::RoutineKind::Function, "sum", signature).code == UGARIT_ERR_NOT_FOUND);
        CHECK(reopened.get_routine(tx, sql::RoutineKind::Function, "totals", signature).ok());
        const auto &result = std::get<sql::TableType>(*signature.returns).columns;
        CHECK(result.size() == 1 && result.front().name == "total" && !result.front().nullable);

        // Reject a table descriptor cut off before its terminator.
        CHECK(reopened.store()->put(tx, "__sys/routines/functions/incomplete",
                                    {'U', 'G', 'R', 'S', 2, 0x80, 1, 'x', 1, 0}).ok());
        CHECK(reopened.get_routine(tx, sql::RoutineKind::Function, "incomplete", signature).code ==
              UGARIT_ERR_CORRUPTION);
        CHECK(signature.name.text == "totals");
        reopened.store()->abort(tx);
        CHECK(reopened.store()->begin(&tx).ok());

        CHECK(reopened.execute_ddl(tx, R"(DROP PROCEDURE "Sum")").ok());
        CHECK(reopened.get_routine(tx, sql::RoutineKind::Function, "Sum", signature).ok());
        CHECK(reopened.execute_ddl(tx, "DROP TABLE function").ok());
        CHECK(reopened.store()->commit(tx).ok());
        CHECK(reopened.close().ok());
    }

    Database reopened;
    CHECK(reopened.open(config).ok());
    fw::MvccTransaction tx;
    CHECK(reopened.store()->begin(&tx).ok());
    fw::TableSchema table;
    CHECK(reopened.catalog()->get_table(tx, "function", &table).code == UGARIT_ERR_NOT_FOUND);
    sql::RoutineSignature signature{};
    CHECK(reopened.get_routine(tx, sql::RoutineKind::Procedure, "Sum", signature).code == UGARIT_ERR_NOT_FOUND);
    CHECK(reopened.get_routine(tx, sql::RoutineKind::Function, "Sum", signature).ok());
    reopened.store()->abort(tx);
    CHECK(reopened.close().ok());
}

void check_legacy_quoted_names() {
    fw::FaultFileSystem fs;
    DatabaseConfig cfg;
    cfg.data_dir = "/d2_legacy_names";
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    CHECK(Database::init_fresh(cfg).ok());
    Database db;
    CHECK(db.open(cfg).ok());
    fw::MvccTransaction tx;
    CHECK(db.begin_transaction(tx).ok());
    const std::string table_name = "Imported\tLedger";
    const std::string column_name = "Amount\xFF";
    CHECK(db.catalog()->create_table(tx, table_name,
                                    {{column_name, fw::ColumnType::INT64, false, true}}).ok());
    CHECK(db.commit_transaction(tx).ok());
    CHECK(db.close().ok() && db.open(cfg).ok());
    CHECK(db.begin_transaction(tx).ok());
    sql::QueryResult rows;
    CHECK(db.execute_dml(tx, "INSERT INTO \"" + table_name + "\" (\"" + column_name + "\") VALUES (42)", rows).ok());
    CHECK(db.execute_dml(tx, "SELECT \"" + column_name + "\" FROM \"" + table_name + "\"", rows).ok());
    CHECK(rows.rows.size() == 1 && std::get<std::int64_t>(rows.rows[0][0]) == 42);
    CHECK(db.commit_transaction(tx).ok());
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_ddl(tx, "DROP TABLE \"" + table_name + "\"").ok());
    CHECK(db.commit_transaction(tx).ok());
    CHECK(db.close().ok());
}

} // namespace

int main() {
    check_parser();
    check_binding();
    check_catalog_ddl();
    check_legacy_quoted_names();
    std::cout << "D2 SQL front-end checks passed\n";
}
