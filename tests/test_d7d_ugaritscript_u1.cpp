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

void check_standard_sql_stdlib_and_inline_functions() {
    fw::FaultFileSystem fs;
    const auto cfg = make_fault_config(fs, "/d7d_stdlib");
    CHECK(Database::init_fresh(cfg).ok());

    Database db;
    CHECK(db.open(cfg).ok());
    CHECK(db.bootstrap_admin("admin", "AdminPass123!").ok());

    SqlSession admin;
    CHECK(db.authenticate("admin", "AdminPass123!", admin).ok());
    sql::QueryResult res;

    CHECK(db.execute_sql(admin, "CREATE USER bob", res, "BobPass12345!").ok());
    CHECK(db.execute_sql(admin, "CREATE ROLE reader", res).ok());
    CHECK(db.execute_sql(admin, "GRANT reader TO bob", res).ok());
    CHECK(db.execute_sql(admin, "CREATE COLUMN TABLE orders (id BIGINT PRIMARY KEY, customer TEXT, amount BIGINT)", res).ok());
    CHECK(db.execute_sql(admin, "INSERT INTO orders VALUES (1, '  Alice ', 100), (2, 'Bob', 250), (3, 'Charlie', 50)", res).ok());

    // 1. String, Math, NULL, CASE, LIKE, Date/System functions
    CHECK(db.execute_sql(admin,
        "CREATE FUNCTION fmt_label (IN raw TEXT, IN amt BIGINT) RETURNS TEXT LANGUAGE UGARITSCRIPT AS "
        "BEGIN "
        "    DECLARE cleaned TEXT := UPPER(TRIM(COALESCE(raw, 'unknown'))); "
        "    DECLARE tier TEXT := CASE "
        "        WHEN amt >= 200 THEN 'VIP' "
        "        WHEN amt >= 100 THEN 'STD' "
        "        ELSE 'LOW' "
        "    END; "
        "    RETURN CONCAT_WS('-', cleaned, tier, LPAD(CAST(amt AS TEXT), 4, '0')); "
        "END", res).ok());

    // Test CREATE OR REPLACE FUNCTION + GRANT EXECUTE persistence
    CHECK(db.execute_sql(admin, "GRANT EXECUTE ON FUNCTION fmt_label TO reader", res).ok());
    CHECK(db.execute_sql(admin, "GRANT SELECT ON TABLE orders TO reader", res).ok());
    CHECK(db.execute_sql(admin,
        "CREATE OR REPLACE FUNCTION fmt_label (IN raw TEXT, IN amt BIGINT) RETURNS TEXT LANGUAGE UGARITSCRIPT AS "
        "BEGIN "
        "    DECLARE cleaned TEXT := UPPER(TRIM(COALESCE(NULLIF(raw, ''), 'unknown'))); "
        "    DECLARE tier TEXT := CASE WHEN amt >= 200 THEN 'VIP' WHEN amt >= 100 THEN 'STD' ELSE 'LOW' END; "
        "    RETURN CONCAT_WS(':', cleaned, tier, LPAD(CAST(amt AS TEXT), 4, '0')); "
        "END", res).ok());

    // Table-less SELECT fn(...) and table-backed SELECT id, fn(...) FROM orders
    CHECK(db.execute_sql(admin, "SELECT fmt_label('  test ', 250) AS lbl", res).ok());
    CHECK(res.rows.size() == 1 && std::get<std::string>(res.rows[0][0]) == "TEST:VIP:0250");

    SqlSession bob;
    CHECK(db.authenticate("bob", "BobPass12345!", bob).ok());
    CHECK(db.execute_sql(bob, "SELECT id, fmt_label(customer, amount) AS tag FROM orders", res).ok());
    CHECK(res.rows.size() == 3);
    CHECK(std::get<std::string>(res.rows[0][1]) == "ALICE:STD:0100");
    CHECK(std::get<std::string>(res.rows[1][1]) == "BOB:VIP:0250");
    CHECK(std::get<std::string>(res.rows[2][1]) == "CHARLIE:LOW:0050");

    // Non-admin denied for function without GRANT EXECUTE
    CHECK(db.execute_sql(admin,
        "CREATE FUNCTION priv_fn (IN x BIGINT) RETURNS BIGINT LANGUAGE UGARITSCRIPT AS BEGIN RETURN x * 2; END", res).ok());
    CHECK(db.execute_sql(bob, "SELECT priv_fn(5)", res).code == UGARIT_ERR_PERMISSION_DENIED);

    // 2. Comprehensive built-in library + SELECT...INTO + FOR cursor + BREAK/CONTINUE + INOUT + nested UDF
    CHECK(db.execute_sql(admin,
        "CREATE PROCEDURE p_inout (IN mul BIGINT, INOUT acc BIGINT, OUT tag TEXT) LANGUAGE UGARITSCRIPT AS "
        "BEGIN "
        "    acc := acc * mul; "
        "    tag := REPEAT('x', 3); "
        "END", res).ok());

    CHECK(db.execute_sql(admin,
        "CREATE OR REPLACE PROCEDURE test_stdlib ("
        "    IN target_id BIGINT,"
        "    OUT s_ok BOOLEAN,"
        "    OUT m_ok BOOLEAN,"
        "    OUT d_ok BOOLEAN,"
        "    OUT into_name TEXT,"
        "    OUT loop_sum BIGINT,"
        "    OUT empty_flag BOOLEAN,"
        "    OUT row_cnt BIGINT,"
        "    OUT inout_val BIGINT"
        ") LANGUAGE UGARITSCRIPT AS "
        "BEGIN "
        "    DECLARE lt TABLE (id BIGINT, customer TEXT, amount BIGINT); "
        "    lt = SELECT id, customer, amount FROM orders; "
        "    empty_flag := IS_EMPTY(:lt); "
        "    row_cnt := RECORD_COUNT(:lt); "
        "    s_ok := (LENGTH('abc') = 3) AND (LOWER('AB') = 'ab') AND (LTRIM('  x') = 'x') AND (RTRIM('x  ') = 'x') "
        "            AND (SUBSTRING('ugarit', 2, 3) = 'gar') AND (REPLACE('a-b-c', '-', ':') = 'a:b:c') "
        "            AND (INSTR('hello', 'll') = 3) AND (POSITION('lo' IN 'hello') = 4) "
        "            AND (LEFT('hello', 2) = 'he') AND (RIGHT('hello', 2) = 'lo') "
        "            AND (REVERSE('abc') = 'cba') AND (RPAD('a', 3, '.') = 'a..') "
        "            AND (ASCII('A') = 65) AND (CHR(66) = 'B') "
        "            AND ('hello_world' LIKE 'hello%d') AND ('abc' NOT LIKE 'z%'); "
        "    m_ok := (ABS(-7) = 7) AND (ROUND(3.14159, 2) = 3.14) AND (FLOOR(2.9) = 2.0) AND (CEIL(2.1) = 3.0) "
        "            AND (TRUNC(2.987, 1) = 2.9) AND (SQRT(9) = 3.0) AND (POWER(2, 3) = 8.0) "
        "            AND (MOD(10, 3) = 1) AND (SIGN(-5) = -1) AND (LEAST(5, 2, 9) = 2) AND (GREATEST(5, 2, 9) = 9) "
        "            AND (EXP(0) = 1.0) AND (LOG10(100) = 2.0) AND (LN(1) = 0.0) AND (PI() > 3.14) "
        "            AND (IFNULL(NULL, 9) = 9) AND (priv_fn(4) = 8); "
        "    d_ok := (LENGTH(CURRENT_DATE) = 10) AND (LENGTH(CURRENT_TIMESTAMP) = 19) "
        "            AND (UNIX_TIMESTAMP() > 0) AND (CURRENT_USER = 'admin') AND (VERSION() LIKE 'Ugarit-DBMS%'); "
        "    SELECT customer INTO :into_name FROM orders WHERE id = :target_id; "
        "    into_name := TRIM(into_name); "
        "    loop_sum := 0; "
        "    FOR rec AS SELECT id, amount FROM orders DO "
        "        IF rec.id = 3 THEN CONTINUE; END IF; "
        "        loop_sum := loop_sum + rec.amount; "
        "        IF loop_sum >= 350 THEN BREAK; END IF; "
        "    END FOR; "
        "    DECLARE tmp_tag TEXT; "
        "    inout_val := 5; "
        "    CALL p_inout(4, :inout_val, :tmp_tag); "
        "    IF tmp_tag <> 'xxx' THEN inout_val := -1; END IF; "
        "END", res).ok());

    CHECK(db.execute_sql(admin, "CALL test_stdlib(1)", res).ok());
    CHECK(res.rows.size() == 1 && res.rows[0].size() == 8);
    CHECK(std::get<bool>(res.rows[0][0]) == true);
    CHECK(std::get<bool>(res.rows[0][1]) == true);
    CHECK(std::get<bool>(res.rows[0][2]) == true);
    CHECK(std::get<std::string>(res.rows[0][3]) == "Alice");
    CHECK(std::get<std::int64_t>(res.rows[0][4]) == 350);
    CHECK(std::get<bool>(res.rows[0][5]) == false);
    CHECK(std::get<std::int64_t>(res.rows[0][6]) == 3);
    CHECK(std::get<std::int64_t>(res.rows[0][7]) == 20);

    // SELECT INTO with 0 rows caught by EXIT HANDLER
    CHECK(db.execute_sql(admin,
        "CREATE PROCEDURE test_into_miss (OUT msg TEXT) LANGUAGE UGARITSCRIPT AS "
        "BEGIN "
        "    DECLARE x TEXT; "
        "    DECLARE EXIT HANDLER FOR SQLEXCEPTION BEGIN msg := 'no_data'; END; "
        "    SELECT customer INTO x FROM orders WHERE id = 999; "
        "    msg := x; "
        "END", res).ok());
    CHECK(db.execute_sql(admin, "CALL test_into_miss()", res).ok());
    CHECK(std::get<std::string>(res.rows[0][0]) == "no_data");

    CHECK(db.close().ok());
}

} // namespace

int main() {
    check_mixed_row_column_and_table_vars();
    check_control_flow_functions_and_exceptions();
    check_security_limits_and_recovery();
    check_standard_sql_stdlib_and_inline_functions();
    std::cout << "D7d UgaritScript U1 runtime checks passed\n";
    return 0;
}
