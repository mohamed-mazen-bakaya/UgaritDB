#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace sql = ugarit::dbms::sql;
namespace fw = ugarit::framework;
using ugarit::dbms::Database;
using ugarit::dbms::DatabaseConfig;
using ugarit::dbms::SqlSession;

#define CHECK(expr)                                                                                 \
    do {                                                                                            \
        if (!(expr)) {                                                                              \
            std::cerr << "CHECK FAILED at line " << __LINE__ << ": " << #expr << "\n";              \
            std::exit(1);                                                                           \
        }                                                                                           \
    } while (false)

namespace {

DatabaseConfig make_fault_config(fw::FaultFileSystem &fs, std::string dir) {
    DatabaseConfig cfg;
    cfg.data_dir = std::move(dir);
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    return cfg;
}

void check_mixed_row_column_and_table_vars() {
    fw::FaultFileSystem fs;
    const auto cfg = make_fault_config(fs, "/d7d_table_vars");
    CHECK(Database::init_fresh(cfg).ok());

    Database db;
    CHECK(db.open(cfg).ok());
    CHECK(db.bootstrap_admin("admin", "AdminPass123!").ok());

    SqlSession admin;
    CHECK(db.authenticate("admin", "AdminPass123!", admin).ok());
    sql::QueryResult res;
    CHECK(db.execute_sql(admin, "CREATE COLUMN TABLE sales (id BIGINT PRIMARY KEY, region TEXT, amount BIGINT)", res).ok());
    CHECK(db.execute_sql(admin, "CREATE ROW TABLE audit_log (id BIGINT PRIMARY KEY, tag TEXT)", res).ok());
    CHECK(db.execute_sql(admin, "INSERT INTO sales VALUES (1, 'eu', 50), (2, 'us', 100), (3, 'eu', 250)", res).ok());

    CHECK(db.execute_sql(admin,
        "CREATE PROCEDURE filter_sales ("
        "    IN p_region VARCHAR,"
        "    IN p_min BIGINT,"
        "    OUT o_res TABLE (id BIGINT, amount BIGINT)"
        ") LANGUAGE UGARITSCRIPT SQL SECURITY INVOKER AS "
        "BEGIN "
        "    DECLARE lt_region TABLE (id BIGINT, region TEXT, amount BIGINT); "
        "    lt_region = SELECT id, region, amount FROM sales WHERE region = :p_region; "
        "    o_res = SELECT id, amount FROM :lt_region WHERE amount >= :p_min; "
        "    INSERT INTO audit_log VALUES (1, :p_region); "
        "    UPDATE sales SET amount = 99 WHERE id = 1; "
        "END", res).ok());

    CHECK(db.execute_sql(admin, "CALL filter_sales('eu', 100)", res).ok());
    CHECK(res.columns.size() == 2 && res.rows.size() == 1);
    CHECK(std::get<std::int64_t>(res.rows[0][0]) == 3 && std::get<std::int64_t>(res.rows[0][1]) == 250);

    // Verify both row audit_log and column sales were updated atomically by CALL
    CHECK(db.execute_sql(admin, "SELECT tag FROM audit_log WHERE id = 1", res).ok() && res.rows.size() == 1);
    CHECK(std::get<std::string>(res.rows[0][0]) == "eu");
    CHECK(db.execute_sql(admin, "SELECT amount FROM sales WHERE id = 1", res).ok() && res.rows.size() == 1);
    CHECK(std::get<std::int64_t>(res.rows[0][0]) == 99);
    CHECK(db.close().ok());
}

void check_control_flow_functions_and_exceptions() {
    fw::FaultFileSystem fs;
    const auto cfg = make_fault_config(fs, "/d7d_control_flow");
    CHECK(Database::init_fresh(cfg).ok());

    Database db;
    CHECK(db.open(cfg).ok());
    CHECK(db.bootstrap_admin("admin", "AdminPass123!").ok());

    SqlSession admin;
    CHECK(db.authenticate("admin", "AdminPass123!", admin).ok());
    sql::QueryResult res;
    CHECK(db.execute_sql(admin, "CREATE COLUMN TABLE items (id BIGINT PRIMARY KEY, name TEXT)", res).ok());

    // IF / ELSEIF / ELSE + WHILE + FOR + nested CALL + FUNCTION RETURN
    CHECK(db.execute_sql(admin,
        "CREATE PROCEDURE add_one (IN x BIGINT, OUT y BIGINT) LANGUAGE UGARITSCRIPT AS "
        "BEGIN y := x + 1; END", res).ok());

    CHECK(db.execute_sql(admin,
        "CREATE PROCEDURE compute_sum (IN n BIGINT, OUT total BIGINT, OUT label TEXT) LANGUAGE UGARITSCRIPT AS "
        "BEGIN "
        "    DECLARE acc BIGINT := 0; "
        "    DECLARE step BIGINT := 1; "
        "    FOR i IN 1 .. n DO "
        "        acc := acc + i; "
        "    END FOR; "
        "    WHILE step <= 2 DO "
        "        CALL add_one(acc, acc); "
        "        step := step + 1; "
        "    END WHILE; "
        "    total := acc; "
        "    IF total < 10 THEN "
        "        label := 'small'; "
        "    ELSEIF total < 20 THEN "
        "        label := 'medium'; "
        "    ELSE "
        "        label := 'large'; "
        "    END IF; "
        "END", res).ok());

    // n=4 -> sum(1..4)=10 -> +2 = 12 -> 'medium'
    CHECK(db.execute_sql(admin, "CALL compute_sum(4)", res).ok());
    CHECK(res.rows.size() == 1 && res.rows[0].size() == 2);
    CHECK(std::get<std::int64_t>(res.rows[0][0]) == 12);
    CHECK(std::get<std::string>(res.rows[0][1]) == "medium");

    // Scalar FUNCTION called via call_routine
    CHECK(db.execute_sql(admin,
        "CREATE FUNCTION tri_area (IN base BIGINT, IN height BIGINT) RETURNS DOUBLE LANGUAGE UGARITSCRIPT AS "
        "BEGIN RETURN (base * height) / 2.0; END", res).ok());
    {
        fw::MvccTransaction tx;
        CHECK(db.begin_transaction(tx).ok());
        CHECK(db.call_routine(tx, sql::RoutineKind::Function, "tri_area",
                              {std::int64_t{5}, std::int64_t{3}}, res).ok());
        CHECK(res.rows.size() == 1 && std::get<double>(res.rows[0][0]) == 7.5);
        db.abort_transaction(tx);
    }

    // Caught SIGNAL via DECLARE EXIT HANDLER FOR SQLEXCEPTION
    CHECK(db.execute_sql(admin,
        "CREATE PROCEDURE safe_div (IN a BIGINT, IN b BIGINT, OUT q BIGINT, OUT status_msg TEXT) LANGUAGE UGARITSCRIPT AS "
        "BEGIN "
        "    DECLARE EXIT HANDLER FOR SQLEXCEPTION BEGIN q := -1; status_msg := 'caught'; END; "
        "    IF b = 0 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'zero divisor'; END IF; "
        "    q := a / b; "
        "    status_msg := 'ok'; "
        "END", res).ok());
    CHECK(db.execute_sql(admin, "CALL safe_div(10, 0)", res).ok());
    CHECK(std::get<std::int64_t>(res.rows[0][0]) == -1 && std::get<std::string>(res.rows[0][1]) == "caught");

    // Uncaught SIGNAL aborts CALL and rolls back DML in the same CALL
    CHECK(db.execute_sql(admin,
        "CREATE PROCEDURE fail_after_insert () LANGUAGE UGARITSCRIPT AS "
        "BEGIN "
        "    INSERT INTO items VALUES (1, 'rolled_back'); "
        "    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'boom'; "
        "END", res).ok());
    CHECK(!db.execute_sql(admin, "CALL fail_after_insert()", res).ok());
    CHECK(db.execute_sql(admin, "SELECT id FROM items", res).ok() && res.rows.empty());
    CHECK(db.close().ok());
}

void check_security_limits_and_recovery() {
    fw::FaultFileSystem fs;
    const auto cfg = make_fault_config(fs, "/d7d_sec_limits");
    CHECK(Database::init_fresh(cfg).ok());

    {
        Database db;
        CHECK(db.open(cfg).ok());
        CHECK(db.bootstrap_admin("admin", "AdminPass123!").ok());

        SqlSession admin;
        CHECK(db.authenticate("admin", "AdminPass123!", admin).ok());
        sql::QueryResult res;
        CHECK(db.execute_sql(admin, "CREATE USER alice", res, "AlicePass123!").ok());
        CHECK(db.execute_sql(admin, "CREATE ROLE analyst", res).ok());
        CHECK(db.execute_sql(admin, "GRANT analyst TO alice", res).ok());
        CHECK(db.execute_sql(admin, "CREATE COLUMN TABLE secret_t (id BIGINT PRIMARY KEY, val BIGINT)", res).ok());
        CHECK(db.execute_sql(admin, "INSERT INTO secret_t VALUES (1, 42)", res).ok());

        CHECK(db.execute_sql(admin,
            "CREATE PROCEDURE read_invoker (OUT v BIGINT) LANGUAGE UGARITSCRIPT SQL SECURITY INVOKER AS "
            "BEGIN "
            "    DECLARE lt TABLE (val BIGINT); "
            "    lt = SELECT val FROM secret_t WHERE id = 1; "
            "    v := 7; "
            "END", res).ok());
        CHECK(db.execute_sql(admin,
            "CREATE PROCEDURE read_definer (OUT v BIGINT) LANGUAGE UGARITSCRIPT SQL SECURITY DEFINER AS "
            "BEGIN "
            "    DECLARE lt TABLE (val BIGINT); "
            "    lt = SELECT val FROM secret_t WHERE id = 1; "
            "    v := 99; "
            "END", res).ok());
        CHECK(db.execute_sql(admin,
            "CREATE PROCEDURE inf_loop () LANGUAGE UGARITSCRIPT AS "
            "BEGIN WHILE TRUE DO DECLARE x BIGINT := 1; END WHILE; END", res).ok());
        CHECK(db.execute_sql(admin,
            "CREATE PROCEDURE inf_rec () LANGUAGE UGARITSCRIPT AS "
            "BEGIN CALL inf_rec(); END", res).ok());

        // Limits: infinite loop & infinite recursion must return LIMIT_EXCEEDED
        CHECK(db.execute_sql(admin, "CALL inf_loop()", res).code == UGARIT_ERR_LIMIT_EXCEEDED);
        CHECK(db.execute_sql(admin, "CALL inf_rec()", res).code == UGARIT_ERR_LIMIT_EXCEEDED);

        SqlSession alice;
        CHECK(db.authenticate("alice", "AlicePass123!", alice).ok());
        // No EXECUTE grant yet
        CHECK(db.execute_sql(alice, "CALL read_invoker()", res).code == UGARIT_ERR_PERMISSION_DENIED);
        CHECK(db.execute_sql(alice, "CALL read_definer()", res).code == UGARIT_ERR_PERMISSION_DENIED);

        // Grant EXECUTE on both
        CHECK(db.execute_sql(admin, "GRANT EXECUTE ON PROCEDURE read_invoker TO analyst", res).ok());
        CHECK(db.execute_sql(admin, "GRANT EXECUTE ON PROCEDURE read_definer TO analyst", res).ok());
        // INVOKER fails without table SELECT privilege; DEFINER succeeds!
        CHECK(db.execute_sql(alice, "CALL read_invoker()", res).code == UGARIT_ERR_PERMISSION_DENIED);
        CHECK(db.execute_sql(alice, "CALL read_definer()", res).ok() && std::get<std::int64_t>(res.rows[0][0]) == 99);

        // Grant SELECT on secret_t -> INVOKER now succeeds
        CHECK(db.execute_sql(admin, "GRANT SELECT ON TABLE secret_t TO analyst", res).ok());
        CHECK(db.execute_sql(alice, "CALL read_invoker()", res).ok() && std::get<std::int64_t>(res.rows[0][0]) == 7);

        // Revoke EXECUTE -> denied again
        CHECK(db.execute_sql(admin, "REVOKE EXECUTE ON PROCEDURE read_invoker FROM analyst", res).ok());
        CHECK(db.execute_sql(alice, "CALL read_invoker()", res).code == UGARIT_ERR_PERMISSION_DENIED);

        CHECK(db.checkpoint().ok());
        CHECK(db.close().ok());
    }

    fs.simulate_power_loss();

    Database reopened;
    CHECK(reopened.open(cfg).ok());
    SqlSession alice;
    CHECK(reopened.authenticate("alice", "AlicePass123!", alice).ok());
    sql::QueryResult res;
    CHECK(reopened.execute_sql(alice, "CALL read_invoker()", res).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(reopened.execute_sql(alice, "CALL read_definer()", res).ok() && std::get<std::int64_t>(res.rows[0][0]) == 99);
    CHECK(reopened.close().ok());
}

} // namespace

int main() {
    check_mixed_row_column_and_table_vars();
    check_control_flow_functions_and_exceptions();
    check_security_limits_and_recovery();
    std::cout << "D7d UgaritScript U1 runtime checks passed\n";
    return 0;
}
