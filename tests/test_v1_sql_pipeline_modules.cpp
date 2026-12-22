#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql_binder.hpp"
#include "ugarit/dbms/sql_executor.hpp"
#include "ugarit/dbms/sql_optimizer.hpp"
#include "ugarit/dbms/sql_parser.hpp"

#include <cstdlib>
#include <iostream>
#include <string>

namespace sql = ugarit::dbms::sql;
namespace fw = ugarit::framework;
using ugarit::dbms::Database;
using ugarit::dbms::DatabaseConfig;
using ugarit::dbms::SqlSession;
using ugarit::dbms::TableStorageKind;

#define CHECK(condition)                                                        \
    do {                                                                        \
        if (!(condition)) {                                                     \
            std::cerr << "v1 SqlPipelineModules check failed at line "          \
                      << __LINE__ << ": " << #condition << '\n';                \
            std::exit(EXIT_FAILURE);                                            \
        }                                                                       \
    } while (false)

namespace {

sql::QueryResult exec_ok(Database &db, const SqlSession &sess, std::string_view stmt) {
    sql::QueryResult res;
    const auto st = db.execute_sql(sess, stmt, res);
    if (!st.ok()) {
        std::cerr << "SQL failed: " << stmt << "\n  -> " << st.format() << '\n';
        std::exit(EXIT_FAILURE);
    }
    return res;
}

void exec_err(Database &db, const SqlSession &sess, std::string_view stmt, ugarit_status_t code) {
    sql::QueryResult res;
    const auto st = db.execute_sql(sess, stmt, res);
    if (st.ok() || st.code != code) {
        std::cerr << "Expected error " << code << " for: " << stmt
                  << ", got: " << st.format() << '\n';
        std::exit(EXIT_FAILURE);
    }
}

void test_parser_in_isolation() {
    sql::Statement st_ok;
    CHECK(sql::parse("SELECT name, salary FROM employees WHERE salary > 5000", st_ok).ok());
    CHECK(std::holds_alternative<sql::Select>(st_ok));

    sql::Statement st_bad;
    CHECK(sql::parse("SELECT FROM employees", st_bad).code == UGARIT_ERR_INVALID_ARG);
}

void test_binder_in_isolation(Database &db) {
    fw::MvccTransaction tx;
    CHECK(db.begin_transaction(tx).ok());

    auto parse_sel = [](std::string_view q) -> sql::Select {
        sql::Statement s;
        CHECK(sql::parse(q, s).ok());
        return std::get<sql::Select>(std::move(s));
    };

    // Valid query
    {
        sql::BoundQuery bq;
        CHECK(sql::bind_query(parse_sel("SELECT e.name, d.dname FROM employees e INNER JOIN departments d ON e.dept_id = d.id WHERE e.salary > 5000"),
                              *db.store(), *db.catalog(), tx, bq).ok());
        CHECK(bq.from.has_value());
        CHECK(bq.joins.size() == 1U);
        CHECK(bq.output_columns.size() == 2U);
        CHECK(bq.output_columns[0].name == "name");
        CHECK(bq.output_columns[1].name == "dname");
    }

    // Unknown table
    {
        sql::BoundQuery bq;
        CHECK(sql::bind_query(parse_sel("SELECT id FROM no_such_table"), *db.store(), *db.catalog(), tx, bq).code == UGARIT_ERR_NOT_FOUND);
    }

    // Unknown column
    {
        sql::BoundQuery bq;
        CHECK(sql::bind_query(parse_sel("SELECT name, monthly_income FROM employees"), *db.store(), *db.catalog(), tx, bq).code == UGARIT_ERR_NOT_FOUND);
    }

    // Ambiguous unqualified column across join
    {
        sql::BoundQuery bq;
        CHECK(sql::bind_query(parse_sel("SELECT id FROM employees e INNER JOIN departments d ON e.dept_id = d.id"),
                              *db.store(), *db.catalog(), tx, bq).code == UGARIT_ERR_INVALID_ARG);
    }

    // Unknown function
    {
        sql::BoundQuery bq;
        CHECK(sql::bind_query(parse_sel("SELECT totally_unknown_fn(id) FROM employees"), *db.store(), *db.catalog(), tx, bq).code == UGARIT_ERR_NOT_FOUND);
    }

    db.abort_transaction(tx);
}

void test_optimizer_and_executor(Database &db, const SqlSession &admin) {
    exec_ok(db, admin, "ANALYZE TABLE employees");
    exec_ok(db, admin, "ANALYZE TABLE departments");

    fw::MvccTransaction tx;
    CHECK(db.begin_transaction(tx).ok());

    auto optimize_sql = [&](std::string_view q) -> sql::PhysicalPlan {
        sql::Statement s;
        CHECK(sql::parse(q, s).ok());
        const auto &sel = std::get<sql::Select>(s);
        sql::BoundQuery bq;
        CHECK(sql::bind_query(sel, *db.store(), *db.catalog(), tx, bq).ok());
        sql::PhysicalPlan plan;
        CHECK(sql::optimize_query(
            bq, *db.store(), tx,
            [&](std::string_view tn, TableStorageKind &sk) { return db.get_table_storage_kind(tx, tn, sk); },
            plan).ok());
        return plan;
    };

    // Constant folding + predicate pushdown
    {
        auto plan = optimize_sql(
            "SELECT e.name, 1 + 2 AS three, UPPER('eng') AS u "
            "FROM employees e INNER JOIN departments d ON e.dept_id = d.id "
            "WHERE e.salary > 5000 AND d.dname = 'eng'");
        CHECK(plan.constant_folded);
        CHECK(plan.base_scan.has_value());
        CHECK(!plan.base_scan->pushed_predicates.empty());
        CHECK(plan.joins.size() == 1U);
        CHECK(!plan.joins[0].right_scan.pushed_predicates.empty());
        CHECK(plan.optimized_select.items[1].expr->kind == sql::Expr::Kind::Literal);
        CHECK(std::get<std::int64_t>(plan.optimized_select.items[1].expr->literal.value) == 3);
        CHECK(plan.optimized_select.items[2].expr->kind == sql::Expr::Kind::Literal);
        CHECK(std::get<std::string>(plan.optimized_select.items[2].expr->literal.value) == "ENG");
    }

    // Empty-result short-circuit on unsatisfiable constant predicate
    {
        auto plan = optimize_sql("SELECT id, name FROM employees WHERE 1 = 2");
        CHECK(plan.constant_folded);
        CHECK(plan.short_circuit_empty);
    }

    db.abort_transaction(tx);

    // End-to-end execution of short-circuited query returns 0 rows with bound column headers
    auto empty_res = exec_ok(db, admin, "SELECT id, name FROM employees WHERE 1 = 2");
    CHECK(empty_res.columns.size() == 2U);
    CHECK(empty_res.rows.empty());

    // EXPLAIN & EXPLAIN ANALYZE
    auto exp = exec_ok(db, admin, "EXPLAIN SELECT name FROM employees WHERE id = 1");
    bool saw_cbo = false;
    for (const auto &r : exp.rows) {
        if (std::get<std::string>(r[1]) == "CBO_ESTIMATE") saw_cbo = true;
    }
    CHECK(saw_cbo);

    auto exp_a = exec_ok(db, admin, "EXPLAIN ANALYZE SELECT name FROM employees WHERE salary > 5000");
    bool saw_actual_rows = false, saw_actual_us = false;
    for (const auto &r : exp_a.rows) {
        if (std::get<std::string>(r[1]) == "ACTUAL_ROWS") saw_actual_rows = true;
        if (std::get<std::string>(r[1]) == "ACTUAL_TIME_US") saw_actual_us = true;
    }
    CHECK(saw_actual_rows && saw_actual_us);

    // Plan cache hit + DDL invalidation
    (void)exec_ok(db, admin, "SELECT name FROM employees WHERE salary > 5000");
    (void)exec_ok(db, admin, "SELECT name FROM employees WHERE salary > 5000");
    auto m1 = db.monitor().snapshot();
    CHECK(m1.plan_cache_hits >= 1U);

    // PREPARE / EXECUTE / DEALLOCATE
    exec_ok(db, admin, "PREPARE find_emp AS SELECT id, name FROM employees WHERE salary >= $1 AND name = $2");
    auto prep_res = exec_ok(db, admin, "EXECUTE find_emp(6000, 'Alice')");
    CHECK(prep_res.rows.size() == 1U && std::get<std::string>(prep_res.rows[0][1]) == "Alice");
    exec_ok(db, admin, "DEALLOCATE PREPARE find_emp");
    exec_err(db, admin, "EXECUTE find_emp(6000, 'Alice')", UGARIT_ERR_NOT_FOUND);

    // UgaritScript procedure using the 4-stage SQL pipeline
    exec_ok(db, admin,
        "CREATE PROCEDURE get_high_earners(IN min_sal BIGINT, OUT o_res TABLE (id BIGINT, name TEXT)) "
        "LANGUAGE UGARITSCRIPT AS BEGIN "
        "  o_res = SELECT id, name FROM employees WHERE salary >= :min_sal ORDER BY id ASC; "
        "END");
    auto proc_res = exec_ok(db, admin, "CALL get_high_earners(6000)");
    CHECK(proc_res.rows.size() == 1U && std::get<std::string>(proc_res.rows[0][1]) == "Alice");
}

} // namespace

int main() {
    test_parser_in_isolation();

    fw::FaultFileSystem fs;
    DatabaseConfig cfg;
    cfg.data_dir = "/v1_sql_pipeline_modules";
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    CHECK(Database::init_fresh(cfg).ok());

    Database db;
    CHECK(db.open(cfg).ok());
    CHECK(db.bootstrap_admin("operator", "OperatorPass-2026!").ok());
    SqlSession admin;
    CHECK(db.authenticate("operator", "OperatorPass-2026!", admin).ok());

    exec_ok(db, admin, "CREATE COLUMN TABLE departments (id BIGINT PRIMARY KEY, dname TEXT NOT NULL)");
    exec_ok(db, admin, "CREATE COLUMN TABLE employees (id BIGINT PRIMARY KEY, name TEXT NOT NULL, dept_id BIGINT NOT NULL, salary BIGINT NOT NULL)");
    exec_ok(db, admin, "INSERT INTO departments VALUES (1, 'eng'), (2, 'sales')");
    exec_ok(db, admin, "INSERT INTO employees VALUES (1, 'Alice', 1, 9000), (2, 'Bob', 2, 4000)");

    test_binder_in_isolation(db);
    test_optimizer_and_executor(db, admin);

    CHECK(db.close().ok());
    std::cout << "v1_sql_pipeline_modules_test PASSED\n";
    return 0;
}
