// UgaritScript in the database: every part of the language that needs UgaritDB, on the sample database
#include "audit_server.hpp"
#include "dbtest_sql.hpp"

#include "ugaritscript/script.hpp"

#include <chrono>
#include <fstream>
#include <thread>

namespace {

constexpr auto invalid = UGARIT_ERR_INVALID_ARG;
constexpr auto denied = UGARIT_ERR_PERMISSION_DENIED;

std::string lines(const Rows &rows) {
    std::string out;
    for (const auto &row : rows) {
        std::string line;
        for (const auto &value : row) line += (line.empty() ? "" : " ") + show(value);
        out += (out.empty() ? "" : "|") + line;
    }
    return out;
}

void same(Server &s, const std::string &statement, const std::string &wanted) {
    const auto got = lines(s.ok(statement));
    if (got != wanted) std::cerr << statement << "\n  got:    " << got << "\n  wanted: " << wanted << "\n";
    CHECK(got == wanted);
}
// What the PRINTs of a block show
void prints(Server &s, const std::string &body, const std::string &wanted) { same(s, "DO BEGIN " + body + " END", wanted); }

void fails(Server &s, SqlSession &session, const std::string &statement, ugarit_status_t code, const std::string &words = {}) {
    sql::QueryResult result;
    const auto status = s.db->execute_sql(session, statement, result);
    if (status.code != code || status.message.find(words) == std::string::npos) {
        std::cerr << statement << "\n  -> " << status.format() << "\n  wanted: " << words << "\n";
        CHECK(false);
    }
}
void fails(Server &s, const std::string &statement, ugarit_status_t code = invalid, const std::string &words = {}) { fails(s, s.admin, statement, code, words); }

SqlSession user(Server &s, const std::string &name) {
    sql::QueryResult result;
    CHECK(s.db->execute_sql(s.admin, "CREATE USER " + name, result, "AnotherPass-2026!").ok());
    SqlSession session;
    CHECK(s.db->authenticate(name, "AnotherPass-2026!", session).ok());
    return session;
}
Rows by(Server &s, SqlSession &session, const std::string &statement) {
    sql::QueryResult result;
    const auto status = s.db->execute_sql(session, statement, result);
    if (!status.ok()) std::cerr << statement << "\n  -> " << status.format() << "\n";
    CHECK(status.ok());
    return result.rows;
}

// Types, expressions, and queries in expressions
void language(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    const auto top = show(s.ok("SELECT MAX(salary) FROM hr.employees")[0][0]);
    prints(s, "DECLARE m hr.employees.salary%TYPE; SELECT MAX(salary) INTO m FROM hr.employees; PRINT m; PRINT m = (SELECT MAX(salary) FROM hr.employees);", top + "|TRUE");
    prints(s, "DECLARE e hr.employees%ROWTYPE; SELECT * INTO e FROM hr.employees WHERE id = 1; PRINT e.name; e.salary := e.salary * 2; PRINT e.salary > 0;",
           show(s.ok("SELECT name FROM hr.employees WHERE id = 1")[0][0]) + "|TRUE");
    prints(s, "DECLARE n BIGINT; WITH big AS (SELECT id FROM sales.customers WHERE id > 190) SELECT COUNT(*) INTO n FROM big; PRINT n; PRINT EXISTS (SELECT 1 FROM sales.customers WHERE id = :n);", "10|TRUE");
    prints(s, "DECLARE c TEXT := 'DE'; IF 5 IN (SELECT id FROM sales.customers) AND c BETWEEN 'AA' AND 'ZZ' THEN PRINT 'yes'; END IF;", "yes");
    prints(s, "DECLARE j JSON := '{\"a\": {\"b\": 7}}'; PRINT JSON_VALUE(j, '$.a.b'); DECLARE g GEOMETRY := ST_GeomFromText('POINT(1 2)'); PRINT ST_X(g); DECLARE x XML := '<a><b>5</b></a>'; PRINT x;", "7|1|<a><b>5</b></a>");
    prints(s, "PRINT DATE '2026-01-31' + '1 month'; PRINT UPPER(SUBSTR('dbtest', 1, 2)); PRINT with_vat(100, 19); PRINT UGARITSCRIPT_VERSION();", "2026-02-28|DB|119|v1");
    same(s, "SELECT UGARITSCRIPT_VERSION()", "v1");
    // Statements that change rows
    prints(s, "UPDATE sales.products SET stock = 5 WHERE id <= 3; PRINT ROW_COUNT(); DECLARE t TABLE (id BIGINT, stock BIGINT); t = SELECT id, stock FROM sales.products WHERE id <= 3; "
              "UPDATE :t SET stock = stock + id; DELETE FROM :t WHERE id = 1; PRINT RECORD_COUNT(:t); INSERT INTO :t VALUES (9, 9); PRINT (SELECT SUM(stock) FROM :t);", "3|2|24");
    prints(s, "DECLARE w TEXT := 'sales.products'; DECLARE n BIGINT; EXECUTE IMMEDIATE 'SELECT COUNT(*) FROM ' || w || ' WHERE id <= ?' INTO n USING 3; PRINT n; EXECUTE IMMEDIATE 'UPDATE sales.products SET stock = ? WHERE id = 1' USING n; PRINT ROW_COUNT();", "3|1");
    prints(s, "DECLARE c CURSOR FOR SELECT id, name FROM sales.products ORDER BY id; DECLARE i BIGINT; DECLARE n TEXT; OPEN c; LOOP FETCH c INTO i, n; BREAK WHEN c%NOTFOUND OR i > 2; PRINT i; END LOOP; CLOSE c;", "1|2");
    // More rows than the 10,000 of before
    prints(s, "DECLARE n BIGINT := 0; FOR r IN (SELECT a.id FROM sales.customers a CROSS JOIN sales.customers b) DO n := n + 1; END FOR; PRINT n;", "40000");
    // Mistakes are found when it is created.
    fails(s, "CREATE PROCEDURE bad() LANGUAGE UGARITSCRIPT AS BEGIN\nPRINT 1;\nPRINT y;\nEND", UGARIT_ERR_NOT_FOUND, "Unknown variable: y (line 3)");
    fails(s, "CREATE PROCEDURE bad() LANGUAGE UGARITSCRIPT AS BEGIN SELEC 1; END");
    fails(s, "CREATE PROCEDURE bad() LANGUAGE UGARITSCRIPT AS BEGIN UPDATE sales.products SET stock = ; END");
    fails(s, "CALL bad()", UGARIT_ERR_NOT_FOUND);
    // Rows of a variable keep their types, and every statement can read them.
    prints(s, "t = SELECT id, price FROM sales.products WHERE id <= 5; DECLARE a DECIMAL(18,2); SELECT SUM(price) INTO a FROM :t; PRINT a = (SELECT SUM(price) FROM sales.products WHERE id <= 5); "
              "UPDATE sales.products SET stock = (SELECT COUNT(*) FROM :t WHERE t.price <= sales.products.price) WHERE id IN (SELECT id FROM :t); PRINT ROW_COUNT(); PRINT (SELECT MAX(stock) FROM sales.products WHERE id <= 5); "
              "DELETE FROM sales.product_names WHERE product_id IN (SELECT id FROM :t) AND language = 'en'; PRINT ROW_COUNT() > 0;", "TRUE|5|5|TRUE");
    fails(s, "DO BEGIN DECLARE n BIGINT := 1; UPDATE sales.products SET stock = n; END", UGARIT_ERR_NOT_FOUND, "the variable is :n");
    // Statements that a script cannot run
    for (const std::string no : {"BEGIN TRANSACTION", "PREPARE TRANSACTION 'x'", "BACKUP TO '/x'"}) fails(s, "DO BEGIN " + no + "; END");
}

void errors(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    const auto stock = show(s.ok("SELECT SUM(stock) FROM sales.products")[0][0]);
    // A statement that failed leaves nothing, and the script goes on.
    prints(s, "DECLARE CONTINUE HANDLER FOR SQLSTATE '23505' PRINT 'twice'; INSERT INTO sales.languages VALUES ('zz', 900, 'a', 'a'); INSERT INTO sales.languages VALUES ('yy', 901, 'a', 'a'), ('zz', 902, 'b', 'b'); PRINT (SELECT COUNT(*) FROM sales.languages WHERE place >= 900);", "twice|1");
    prints(s, "DECLARE EXIT HANDLER FOR SQLEXCEPTION PRINT ERROR_CODE(); UPDATE sales.products SET price = '-1.00' WHERE id = 1;", "23514");
    // What came before the error stays, unless the script goes back to a savepoint.
    prints(s, "SAVEPOINT a; BEGIN DECLARE EXIT HANDLER FOR SQLEXCEPTION BEGIN PRINT (SELECT SUM(stock) FROM sales.products); ROLLBACK TO a; END; UPDATE sales.products SET stock = 0; SIGNAL 'x'; END; PRINT (SELECT SUM(stock) FROM sales.products);", "0|" + stock);
    prints(s, "DECLARE n BIGINT := 1; DECLARE CONTINUE HANDLER FOR NOT FOUND PRINT 'none'; SELECT id INTO n FROM sales.products WHERE id = -1; PRINT 'on';", "none|on");
    prints(s, "SAVEPOINT a; DELETE FROM sales.web_orders; ROLLBACK TO a; PRINT (SELECT COUNT(*) FROM sales.web_orders) > 0;", "TRUE");
    fails(s, "DO BEGIN UPDATE sales.products SET stock = 0; SIGNAL SQLSTATE '45001' SET MESSAGE_TEXT = 'stop'; END", invalid, "stop");
    same(s, "SELECT SUM(stock) FROM sales.products", stock);
    // In a transaction of the session
    s.ok("BEGIN");
    s.ok("DO BEGIN UPDATE sales.products SET stock = 0; END");
    s.ok("ROLLBACK");
    same(s, "SELECT SUM(stock) FROM sales.products", stock);
    // The limits of a session
    s.ok("SET script_max_iterations = 100");
    same(s, "SHOW script_max_iterations", "100");
    fails(s, "DO BEGIN FOR i IN 1..101 DO END FOR; END", UGARIT_ERR_LIMIT_EXCEEDED, "iteration limit");
    s.ok("RESET script_max_iterations");
    s.ok("DO BEGIN FOR i IN 1..101 DO END FOR; END");
    s.ok("SET script_max_steps = 10");
    fails(s, "DO BEGIN FOR i IN 1..101 DO PRINT 1; END FOR; END", UGARIT_ERR_LIMIT_EXCEEDED);
}

void routines(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    // Values by default, lists, and variables of a table type as arguments
    s.ok("CREATE FUNCTION price_of(p_id BIGINT, p_rate DECIMAL(4,2) DEFAULT 0.19) RETURNS DECIMAL(10,2) LANGUAGE UGARITSCRIPT AS BEGIN DECLARE p DECIMAL(10,2); SELECT price INTO p FROM sales.products WHERE id = :p_id; RETURN p * (1 + p_rate); END");
    s.ok("UPDATE sales.products SET price = '100.00' WHERE id = 1");
    same(s, "SELECT price_of(1), price_of(1, '0.07')", "119.00 107.00");
    s.ok("CREATE PROCEDURE add_all(IN p TABLE (id BIGINT, n BIGINT), OUT total BIGINT) LANGUAGE UGARITSCRIPT AS BEGIN SELECT SUM(n) INTO total FROM :p; END");
    prints(s, "DECLARE t TABLE (id BIGINT, n BIGINT); DECLARE x BIGINT; INSERT INTO :t VALUES (1, 4), (2, 5); CALL add_all(:t, x); PRINT x;", "9");
    s.ok("CREATE PROCEDURE ids(IN p BIGINT ARRAY, OUT n BIGINT) LANGUAGE UGARITSCRIPT AS BEGIN n := CARDINALITY(p); END");
    same(s, "CALL ids(ARRAY[4, 5, 6], NULL)", "3");
    s.ok("CREATE PROCEDURE one(IN p BIGINT) LANGUAGE UGARITSCRIPT AS BEGIN PRINT p; END");
    same(s, "CALL one(2 * (SELECT COUNT(*) FROM sales.customers))", "400");
    // A function that returns a table, in FROM
    s.ok("CREATE FUNCTION best(p_n BIGINT) RETURNS TABLE (id BIGINT, price DECIMAL(10,2)) LANGUAGE UGARITSCRIPT AS BEGIN RETURN SELECT id, price FROM sales.products ORDER BY price DESC, id LIMIT :p_n; END");
    same(s, "SELECT COUNT(*), MAX(b.price) = (SELECT MAX(price) FROM sales.products) FROM best(4) b JOIN sales.products p ON p.id = b.id", "4 true");
    s.ok("CREATE VIEW best_names AS SELECT p.name FROM best(3) b JOIN sales.products p ON p.id = b.id");
    same(s, "SELECT COUNT(*) FROM best_names", "3");
    s.restart(true);
    same(s, "SELECT price_of(1)", "119.00");
    same(s, "SELECT COUNT(*) FROM best_names", "3");
    same(s, "SELECT routine_type, security, language_version, package_name FROM information_schema.routines WHERE routine_name = 'best'", "FUNCTION INVOKER v1 NULL");
    // Objects and administration
    prints(s, "CREATE ROW TABLE log (id BIGINT PRIMARY KEY, t TEXT); INSERT INTO log VALUES (1, 'a'); ALTER TABLE log ADD COLUMN n BIGINT; CREATE INDEX log_t ON log (t); UPDATE log SET n = 4; PRINT (SELECT n FROM log); ANALYZE log; REFRESH MATERIALIZED VIEW sales.units_by_country; DROP TABLE log;", "4");
    fails(s, "SELECT * FROM log", UGARIT_ERR_NOT_FOUND);
    s.ok("DO BEGIN CREATE ROLE clerks; GRANT SELECT ON sales.products TO clerks; REVOKE SELECT ON sales.products FROM clerks; LOCK TABLE sales.products IN EXCLUSIVE MODE; END");
    s.ok("DO BEGIN VACUUM; END");
    s.ok("BEGIN");
    fails(s, "DO BEGIN VACUUM; END");
    s.ok("ROLLBACK");
}

void triggers(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    for (const std::string kind : {"ROW", "COLUMN"}) {
        s.ok("CREATE " + kind + " TABLE t (id BIGINT PRIMARY KEY, name TEXT, price DECIMAL(10,2) CHECK (price < '100.00'))");
        s.ok("CREATE ROW TABLE log (id BIGINT, what TEXT)");
        s.ok("CREATE TRIGGER tidy BEFORE INSERT ON t FOR EACH ROW LANGUAGE UGARITSCRIPT AS BEGIN NEW.name := UPPER(TRIM(NEW.name)); NEW.price := NEW.price * 2; END");
        s.ok("INSERT INTO t VALUES (1, ' ab ', '1.25'), (2, 'c', '3')");
        same(s, "SELECT * FROM t ORDER BY id", "1 AB 2.50|2 C 6.00");
        fails(s, "INSERT INTO t VALUES (3, 'x', '60.00')", invalid); // 120 after the trigger
        s.ok("CREATE TRIGGER counts AFTER UPDATE ON t FOR EACH STATEMENT LANGUAGE UGARITSCRIPT AS BEGIN INSERT INTO log SELECT n.id, o.name || n.name FROM :new_table n JOIN :old_table o ON o.id = n.id; END");
        s.ok("UPDATE t SET name = 'z'");
        same(s, "SELECT * FROM log ORDER BY id", "1 ABz|2 Cz");
        s.ok("CREATE TRIGGER once AFTER DELETE ON t FOR EACH STATEMENT LANGUAGE UGARITSCRIPT AS BEGIN INSERT INTO log SELECT COUNT(*), 'gone' FROM :old_table; END");
        s.ok("DELETE FROM t WHERE id = 77");
        s.ok("DELETE FROM t");
        same(s, "SELECT * FROM log WHERE what = 'gone' ORDER BY id", "0 gone|2 gone");
        same(s, "SELECT trigger_name, action_orientation, language_version FROM information_schema.triggers WHERE event_object_table = 't' ORDER BY trigger_name", "counts STATEMENT v1|once STATEMENT v1|tidy ROW v1");
        s.ok("DROP TABLE t");
        s.ok("DROP TABLE log");
    }
    fails(s, "CREATE TRIGGER bad AFTER INSERT ON sales.products FOR EACH ROW LANGUAGE UGARITSCRIPT AS BEGIN PRINT NEW.nme; END", UGARIT_ERR_NOT_FOUND, "no column nme");
    // The one of the sample database
    s.ok("UPDATE sales.products SET stock = stock + 1 WHERE id = 1");
    same(s, "SELECT COUNT(*) FROM sales.stock_changes WHERE product_id = 1 AND new_stock = old_stock + 1", "1");
}

void packages(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    const std::string body = "DECLARE rate CONSTANT DECIMAL(4,2) := 0.19; DECLARE calls BIGINT := 0; "
                             "FUNCTION gross(x DECIMAL(10,2)) RETURNS DECIMAL(10,2) BEGIN calls := calls + 1; RETURN x + part(x); END; "
                             "PRIVATE FUNCTION part(x DECIMAL(10,2)) RETURNS DECIMAL(10,2) BEGIN RETURN x * rate; END; "
                             "PROCEDURE restock(p_id BIGINT, p_n BIGINT DEFAULT 10) BEGIN UPDATE sales.products SET stock = stock + :p_n WHERE id = :p_id; PRINT calls; END; "
                             "PROCEDURE test_gross() BEGIN ASSERT gross(100) = 119, 'gross'; END; ";
    s.ok("CREATE PACKAGE shop AS BEGIN " + body + "END");
    fails(s, "CREATE PACKAGE shop AS BEGIN " + body + "END", UGARIT_ERR_ALREADY_EXISTS);
    s.ok("CREATE OR REPLACE PACKAGE shop AS BEGIN " + body + "END");
    same(s, "SELECT shop.gross(100)", "119.00");
    fails(s, "SELECT shop.part(100)", denied, "PRIVATE");
    prints(s, "PRINT shop.gross(1); PRINT shop.gross(2); CALL shop.restock(1);", "1.19|2.38|2");
    same(s, "SELECT routine_name FROM information_schema.routines WHERE package_name = 'shop' ORDER BY routine_name", "shop.gross|shop.restock|shop.test_gross");
    same(s, "SELECT shop.gross(100) FROM sales.products WHERE id < 3", "119.00|119.00");
    // Rights are for the whole package.
    auto ann = user(s, "ann");
    fails(s, ann, "SELECT shop.gross(1)", denied);
    s.ok("CREATE ROLE sellers");
    s.ok("GRANT sellers TO ann");
    s.ok("GRANT EXECUTE ON PACKAGE shop TO sellers");
    CHECK(lines(by(s, ann, "SELECT shop.gross(1)")) == "1.19");
    fails(s, ann, "CALL shop.restock(1)", denied); // INVOKER: ann cannot change the table.
    CHECK(by(s, ann, "SELECT routine_name FROM information_schema.routines WHERE package_name = 'shop'").size() == 3U);
    s.ok("REVOKE EXECUTE ON PACKAGE shop FROM sellers");
    fails(s, ann, "SELECT shop.gross(1)", denied);
    CHECK(by(s, ann, "SELECT routine_name FROM information_schema.routines").empty());
    s.restart(true);
    same(s, "SELECT shop.gross(100)", "119.00");
    s.ok("DROP PACKAGE shop");
    fails(s, "SELECT shop.gross(100)", UGARIT_ERR_NOT_FOUND);
    fails(s, "CREATE PACKAGE bad AS BEGIN FUNCTION f() RETURNS BIGINT BEGIN RETURN nothing; END; END", UGARIT_ERR_NOT_FOUND, "Unknown variable: nothing");
}

// PROFILE, DEBUG and RUN TESTS
void tools(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    s.ok("CREATE PROCEDURE work() LANGUAGE UGARITSCRIPT AS BEGIN\nDECLARE n BIGINT := 0;\nFOR i IN 1..5 DO\nn := n + i;\nEND FOR;\nUPDATE sales.products SET stock = :n WHERE id = 1;\nEND");
    const auto profile = lines(s.ok("PROFILE CALL work()"));
    if (profile.find(" 5 ") == std::string::npos) std::cerr << profile << "\n";
    CHECK(profile.find("work") != std::string::npos && profile.find(" 5 ") != std::string::npos);
    const auto trace = lines(s.ok("DEBUG CALL work()"));
    if (trace.find("15") == std::string::npos) std::cerr << trace << "\n";
    CHECK(trace.find("15") != std::string::npos);
    s.ok("CREATE PROCEDURE test_good() LANGUAGE UGARITSCRIPT AS BEGIN DELETE FROM sales.web_orders; ASSERT (SELECT COUNT(*) FROM sales.web_orders) = 0; END");
    s.ok("CREATE PROCEDURE test_wrong() LANGUAGE UGARITSCRIPT AS BEGIN\nASSERT 1 = 2, 'one is not two';\nEND");
    auto rows = s.ok("RUN TESTS");
    for (auto &row : rows) row.pop_back();
    if (lines(rows) != "test_good PASSED NULL|test_wrong FAILED one is not two (line 2)") std::cerr << lines(rows) << "\n";
    CHECK(lines(rows) == "test_good PASSED NULL|test_wrong FAILED one is not two (line 2)");
    CHECK(s.ok("SELECT COUNT(*) FROM sales.web_orders")[0][0] != sql::Value{std::int64_t{0}});
    CHECK(s.ok("RUN TESTS LIKE '%good'").size() == 1U);
}

void waits(Server &s, const std::string &query, const std::string &wanted) {
    std::string got;
    for (int i = 0; i < 400; ++i) {
        got = lines(s.ok(query));
        if (got == wanted) return;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    std::cerr << query << "\n  got: " << got << "\n";
    CHECK(false);
}

void jobs(Fixture &) {
    DatabaseConfig cfg;
    cfg.automatic_jobs = true;
    cfg.job_interval = std::chrono::milliseconds(20);
    Server s(cfg);
    s.load(kDbtestSql);
    s.ok("CREATE ROW TABLE runs (n BIGINT)");
    s.ok("INSERT INTO runs VALUES (0)");
    s.ok("CREATE PROCEDURE more(p BIGINT) LANGUAGE UGARITSCRIPT AS BEGIN UPDATE runs SET n = n + :p; END");
    fails(s, "CREATE JOB j SCHEDULE EVERY 'often' AS CALL more(1)");
    fails(s, "CREATE JOB j SCHEDULE EVERY '0 seconds' AS CALL more(1)");
    fails(s, "CREATE JOB j SCHEDULE EVERY '1 day' AS CALL nobody()", UGARIT_ERR_NOT_FOUND);
    fails(s, "CREATE JOB j SCHEDULE EVERY '1 day' AS DO BEGIN PRINT y; END", UGARIT_ERR_NOT_FOUND, "Unknown variable");
    // Due at once, and then tomorrow
    s.ok("CREATE JOB j SCHEDULE EVERY '1 day' AS CALL more(5)");
    fails(s, "CREATE JOB j SCHEDULE EVERY '1 day' AS CALL more(5)", UGARIT_ERR_ALREADY_EXISTS);
    waits(s, "SELECT n FROM runs", "5");
    same(s, "SELECT owner, schedule, paused, runs, failures, last_error, statement, next_run > last_run FROM information_schema.jobs", "operator 1 day false 1 0 NULL CALL more(5) true");
    const auto next = show(s.ok("SELECT next_run FROM information_schema.jobs")[0][0]);
    s.ok("ALTER JOB j RUN");
    waits(s, "SELECT n FROM runs", "10");
    same(s, "SELECT next_run FROM information_schema.jobs", next); // The time of the day stays.
    s.ok("ALTER JOB j PAUSE");
    fails(s, "ALTER JOB j RUN", invalid, "paused");
    s.ok("ALTER JOB j RESUME");
    // One that fails leaves nothing but its error.
    s.ok("CREATE JOB bad SCHEDULE EVERY '1 month' STARTING AT '2020-01-31 00:00:00' AS DO BEGIN UPDATE runs SET n = 0; SIGNAL 'broken'; END");
    waits(s, "SELECT runs, failures FROM information_schema.jobs WHERE job_name = 'bad'", "1 1");
    same(s, "SELECT n FROM runs", "10");
    CHECK(show(s.ok("SELECT last_error FROM information_schema.jobs WHERE job_name = 'bad'")[0][0]).find("broken") != std::string::npos);
    CHECK(show(s.ok("SELECT next_run FROM information_schema.jobs WHERE job_name = 'bad'")[0][0]).find("-31 ") != std::string::npos || show(s.ok("SELECT next_run FROM information_schema.jobs WHERE job_name = 'bad'")[0][0]).find("-28 ") != std::string::npos);
    // Every second
    s.ok("CREATE JOB fast SCHEDULE EVERY '1 second' AS CALL more(1)");
    for (int i = 0; i < 400 && s.ok("SELECT n FROM runs WHERE n >= 12").empty(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(20));
    CHECK(!s.ok("SELECT n FROM runs WHERE n >= 12").empty());
    s.ok("DROP JOB fast");
    // The rights are those of the owner, and only administrators see and make jobs.
    auto ann = user(s, "ann");
    fails(s, ann, "CREATE JOB a SCHEDULE EVERY '1 day' AS CALL more(1)", denied);
    CHECK(by(s, ann, "SELECT job_name FROM information_schema.jobs").empty());
    s.restart(true);
    same(s, "SELECT job_name, runs FROM information_schema.jobs ORDER BY job_name", "bad 1|j 2");
    s.ok("CREATE OR REPLACE JOB j SCHEDULE EVERY '1 day' STARTING AT '2999-01-01 00:00:00' AS CALL more(1)");
    same(s, "SELECT next_run, runs FROM information_schema.jobs WHERE job_name = 'j'", "2999-01-01 00:00:00 0");
    s.ok("DROP JOB j");
    s.ok("DROP JOB bad");
    fails(s, "DROP JOB j", UGARIT_ERR_NOT_FOUND);
    s.restart(false);
    CHECK(s.ok("SELECT * FROM information_schema.jobs").empty());
}

// COMMIT and ROLLBACK in a script
void commits(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    s.ok("CREATE ROW TABLE t (id BIGINT PRIMARY KEY)");
    const std::string count = "SELECT COUNT(*) FROM t";
    // What was committed stays, although the script fails later.
    fails(s, "DO BEGIN FOR i IN 1..10 DO INSERT INTO t VALUES (:i); IF i % 4 = 0 THEN COMMIT; END IF; END FOR; SIGNAL 'x'; END");
    same(s, count, "8");
    prints(s, "INSERT INTO t VALUES (50); ROLLBACK; PRINT (SELECT COUNT(*) FROM t); INSERT INTO t VALUES (51);", "8");
    same(s, count, "9");
    // In a loop over rows, with a handler, a savepoint and DDL
    prints(s, "DECLARE CONTINUE HANDLER FOR SQLSTATE '23505' PRINT 'twice'; FOR r IN (SELECT id FROM t WHERE id <= 3) DO INSERT INTO t VALUES (:r.id + 100); COMMIT; INSERT INTO t VALUES (:r.id); END FOR; "
              "SAVEPOINT a; INSERT INTO t VALUES (200); ROLLBACK TO a; CREATE ROW TABLE u (id BIGINT PRIMARY KEY); COMMIT; INSERT INTO u VALUES (1); ROLLBACK; PRINT (SELECT COUNT(*) FROM u);", "twice|twice|twice|0");
    same(s, count, "12");
    // A CALL that fails after its COMMIT: only the rest is taken back.
    s.ok("CREATE PROCEDURE half() LANGUAGE UGARITSCRIPT AS BEGIN INSERT INTO t VALUES (301); COMMIT; INSERT INTO t VALUES (302); SIGNAL 'half'; END");
    prints(s, "DECLARE CONTINUE HANDLER FOR SQLEXCEPTION PRINT ERROR_MESSAGE(); INSERT INTO t VALUES (300); CALL half(); INSERT INTO t VALUES (303);", "half");
    same(s, "SELECT id FROM t WHERE id >= 300 ORDER BY id", "300|301|303");
    s.ok("CREATE PROCEDURE ends() LANGUAGE UGARITSCRIPT AS BEGIN COMMIT; END");
    fails(s, "DO BEGIN SAVEPOINT a; CALL ends(); ROLLBACK TO a; END", UGARIT_ERR_NOT_FOUND, "savepoint ended");
    // Not where something around the script needs the transaction
    s.ok("BEGIN");
    fails(s, "CALL ends()", invalid, "outside of a transaction");
    s.ok("ROLLBACK");
    s.ok("CREATE FUNCTION tricky() RETURNS BIGINT LANGUAGE UGARITSCRIPT AS BEGIN CALL ends(); RETURN 1; END");
    fails(s, "SELECT tricky()", invalid, "outside of a transaction");
    fails(s, "DO BEGIN PRINT tricky(); END", invalid, "outside of a transaction");
    fails(s, "CREATE FUNCTION bad() RETURNS BIGINT LANGUAGE UGARITSCRIPT AS BEGIN COMMIT; RETURN 1; END", invalid, "not possible in a function");
    fails(s, "CREATE TRIGGER bad AFTER INSERT ON t FOR EACH ROW LANGUAGE UGARITSCRIPT AS BEGIN COMMIT; END", invalid, "a trigger");
    s.ok("CREATE TRIGGER sly AFTER INSERT ON t FOR EACH ROW LANGUAGE UGARITSCRIPT AS BEGIN CALL ends(); END");
    fails(s, "DO BEGIN INSERT INTO t VALUES (400); END", invalid, "outside of a transaction");
    s.ok("DROP TRIGGER sly ON t");
    s.ok("CREATE PROCEDURE test_ends() LANGUAGE UGARITSCRIPT AS BEGIN COMMIT; END");
    CHECK(show(s.ok("RUN TESTS")[0][1]) == "FAILED");
    // Others work between two transactions, and an administrator who is none any more is stopped.
    s.ok("CREATE ROW TABLE seen (n BIGINT)");
    s.ok("CREATE PROCEDURE waits() LANGUAGE UGARITSCRIPT AS BEGIN DECLARE n BIGINT := 0; WHILE n = 0 DO COMMIT; SELECT COUNT(*) INTO n FROM seen; END WHILE; PRINT n; END");
    s.ok("SET script_max_iterations = 100000000");
    s.ok("SET script_max_steps = 100000000");
    SqlSession other;
    CHECK(s.db->authenticate(kUser, kPassword, other).ok());
    std::thread writer([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        by(s, other, "INSERT INTO seen VALUES (1)");
    });
    same(s, "CALL waits()", "1");
    writer.join();
    s.ok("CREATE AUDIT POLICY p ON t");
    s.ok("DO BEGIN INSERT INTO t VALUES (500); COMMIT; INSERT INTO t VALUES (501); ROLLBACK; END");
    s.restart(false);
    same(s, "SELECT id FROM t WHERE id >= 500", "500");
}

// Triggers for CREATE, ALTER and DROP
void ddl(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    s.ok("CREATE ROW TABLE history (n BIGINT PRIMARY KEY, what TEXT)");
    s.ok("CREATE TRIGGER note AFTER CREATE OR ALTER OR DROP ON DATABASE LANGUAGE UGARITSCRIPT AS BEGIN DECLARE n BIGINT; SELECT COUNT(*) INTO n FROM history; "
         "INSERT INTO history VALUES (:n, EVENT.action || ' ' || EVENT.object_type || ' ' || EVENT.object_name || ' ' || COALESCE(EVENT.table_name, '-') || ' ' || EVENT.user_name); END");
    s.ok("CREATE TRIGGER keep BEFORE DROP ON DATABASE LANGUAGE UGARITSCRIPT AS BEGIN IF EVENT.object_type = 'TABLE' AND EVENT.object_name LIKE 'sales.%' THEN SIGNAL SQLSTATE '45010' SET MESSAGE_TEXT = 'sales stays: ' || EVENT.statement; END IF; END");
    s.ok("CREATE ROW TABLE x (id BIGINT PRIMARY KEY, a BIGINT)");
    s.ok("ALTER TABLE x ADD COLUMN b BIGINT");
    s.ok("CREATE INDEX x_a ON x (a)");
    s.ok("CREATE VIEW v AS SELECT id FROM x");
    s.ok("CREATE FUNCTION f() RETURNS BIGINT LANGUAGE UGARITSCRIPT AS BEGIN RETURN 1; END");
    s.ok("DO BEGIN CREATE ROLE clerks; DROP VIEW v; END");
    (void)user(s, "ann");
    s.ok("GRANT clerks TO ann");
    s.ok("DROP TABLE x");
    same(s, "SELECT what FROM history ORDER BY n", "CREATE TABLE x x operator|ALTER TABLE x x operator|CREATE INDEX x_a x operator|CREATE VIEW v v operator|CREATE FUNCTION f - operator|"
                                                   "CREATE ROLE clerks - operator|DROP VIEW v v operator|CREATE USER ann - operator|DROP TABLE x x operator");
    fails(s, "DROP TABLE sales.web_orders", invalid, "sales stays: DROP TABLE sales.web_orders");
    CHECK(!s.ok("SELECT * FROM sales.web_orders LIMIT 1").empty());
    same(s, "SELECT COUNT(*) FROM history", "9");
    same(s, "SELECT trigger_name, action_timing, event_manipulation FROM information_schema.triggers WHERE event_object_table = 'DATABASE' ORDER BY trigger_name", "keep BEFORE DROP|note AFTER CREATE OR ALTER OR DROP");
    // One that always fails can still be dropped.
    s.ok("CREATE TRIGGER never BEFORE CREATE OR DROP ON DATABASE LANGUAGE UGARITSCRIPT AS BEGIN SIGNAL 'never'; END");
    fails(s, "CREATE ROLE r", invalid, "never");
    fails(s, "CREATE TRIGGER never BEFORE CREATE ON DATABASE LANGUAGE UGARITSCRIPT AS BEGIN SIGNAL 'never'; END", UGARIT_ERR_ALREADY_EXISTS);
    s.restart(false);
    fails(s, "CREATE ROLE r", invalid, "never");
    s.ok("DROP TRIGGER never ON DATABASE");
    s.ok("CREATE ROLE r");
    fails(s, "DROP TRIGGER never ON DATABASE", UGARIT_ERR_NOT_FOUND);
    fails(s, "CREATE TRIGGER bad AFTER CREATE ON DATABASE LANGUAGE UGARITSCRIPT AS BEGIN PRINT EVENT.nme; END", UGARIT_ERR_NOT_FOUND, "no column nme");
    SqlSession ann;
    CHECK(s.db->authenticate("ann", "AnotherPass-2026!", ann).ok());
    fails(s, ann, "CREATE TRIGGER mine AFTER CREATE ON DATABASE LANGUAGE UGARITSCRIPT AS BEGIN PRINT 1; END", denied);
    // In a transaction that is rolled back, the history is too.
    const auto before = lines(s.ok("SELECT COUNT(*) FROM history"));
    s.ok("BEGIN");
    s.ok("CREATE ROLE gone");
    s.ok("ROLLBACK");
    same(s, "SELECT COUNT(*) FROM history", before);
}

// Rights are checked for each statement of a script.
void rights(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    auto ann = user(s, "ann");
    for (const std::string body : {"DELETE FROM sales.products", "CREATE ROW TABLE x (id BIGINT PRIMARY KEY)", "CREATE ROLE r", "GRANT SELECT ON sales.products TO ann", "VACUUM", "DROP TABLE sales.products",
                                   "EXECUTE IMMEDIATE 'DELETE FROM sales.products'", "DECLARE n BIGINT; SELECT COUNT(*) INTO n FROM sales.products", "PRINT (SELECT COUNT(*) FROM sales.products)"}) {
        fails(s, ann, "DO BEGIN " + body + "; END", denied);
    }
    CHECK(lines(by(s, ann, "DO BEGIN PRINT CURRENT_USER; END")) == "ann");
    s.ok("CREATE PROCEDURE as_owner() LANGUAGE UGARITSCRIPT SQL SECURITY DEFINER AS BEGIN PRINT (SELECT COUNT(*) FROM sales.customers); END");
    fails(s, ann, "CALL as_owner()", denied);
    s.ok("CREATE ROLE readers");
    s.ok("GRANT readers TO ann");
    s.ok("GRANT EXECUTE ON PROCEDURE as_owner TO readers");
    CHECK(lines(by(s, ann, "CALL as_owner()")) == "200");
    // Text from outside stays text.
    prints(s, "DECLARE x TEXT := 'a'' OR 1 = 1 --'; PRINT (SELECT COUNT(*) FROM sales.customers WHERE name = :x); DECLARE n BIGINT; EXECUTE IMMEDIATE 'SELECT COUNT(*) FROM sales.customers WHERE name = ?' INTO n USING x; PRINT n;", "0|0");
    same(s, "SELECT COUNT(*) FROM sales.customers", "200");
}

DatabaseConfig with_python() {
    DatabaseConfig config;
    config.python = UGARIT_TEST_PYTHON;
    config.python_processes = 2U;
    return config;
}

// Routines in Python on the sample data
void python(Fixture &) {
    Server s(with_python());
    s.load(kDbtestSql);
    CHECK(lines(s.ok("SHOW HEALTH")).find("python OK version=3") != std::string::npos);
    s.ok("CREATE FUNCTION net(price DECIMAL(12,2), rate DECIMAL(4,2) DEFAULT 19) RETURNS DECIMAL(12,2) LANGUAGE PYTHON AS $$\nreturn price / (1 + rate / 100)\n$$");
    same(s, "SELECT net(119, 19)", "100.00");
    same(s, "SELECT COUNT(*) FROM sales.products WHERE net(price, 0) = price", show(s.ok("SELECT COUNT(*) FROM sales.products WHERE price IS NOT NULL")[0][0]));
    same(s, "SELECT routine_type, security, language, language_version FROM information_schema.routines WHERE routine_name = 'net'", "FUNCTION INVOKER PYTHON v1");
    // Rows in both directions, called from a script
    s.ok("CREATE FUNCTION words(t TEXT) RETURNS TABLE (word TEXT, times BIGINT) LANGUAGE PYTHON AS $py$\n    from collections import Counter\n    # The most frequent ones first\n    return Counter(t.lower().split()).most_common()\n$py$");
    same(s, "SELECT word, times FROM words('a B b c B a') WHERE times > 1 ORDER BY times DESC", "b 3|a 2");
    s.ok("CREATE PROCEDURE middle(IN pay TABLE (salary DECIMAL(12,2)), OUT value DOUBLE, OUT people BIGINT) LANGUAGE PYTHON AS $$\nimport statistics\nnumbers = [row['salary'] for row in pay]\nvalue, people = float(statistics.median(numbers)), len(numbers)\nprint(people, 'people')\n$$");
    prints(s, "DECLARE pay TABLE (salary DECIMAL(12,2)); DECLARE v DOUBLE; DECLARE n BIGINT; pay = SELECT salary FROM hr.employees; CALL middle(:pay, :v, :n); PRINT v > 0; PRINT n = (SELECT COUNT(*) FROM hr.employees);",
           show(s.ok("SELECT COUNT(*) FROM hr.employees")[0][0]) + " people|TRUE|TRUE");
    // Errors reach handlers, with their line
    s.ok("CREATE FUNCTION bad(n BIGINT) RETURNS BIGINT LANGUAGE PYTHON AS\n$$\nif n > 1:\n    raise ValueError(f'{n} is too much')\nreturn n\n$$");
    fails(s, "SELECT bad(2)", invalid, "bad: ValueError: 2 is too much (line 4)");
    prints(s, "DECLARE CONTINUE HANDLER FOR SQLSTATE '38000' PRINT 'caught ' || ERROR_MESSAGE(); PRINT bad(5);", "caught ValueError: 5 is too much (line 4)");
    fails(s, "CREATE FUNCTION wrong() RETURNS BIGINT LANGUAGE PYTHON AS $$\nreturn (\n$$", invalid, "SyntaxError");
    fails(s, "CREATE FUNCTION wrong() RETURNS BIGINT LANGUAGE PYTHON AS $$ $$", invalid, "no Python");
    fails(s, "CREATE FUNCTION wrong() RETURNS BIGINT LANGUAGE PYTHON AS $$ return 1", invalid, "ends with $$");
    fails(s, "CREATE FUNCTION net(a BIGINT) RETURNS BIGINT LANGUAGE PYTHON AS $$ return a $$", UGARIT_ERR_ALREADY_EXISTS);
    s.ok("CREATE OR REPLACE FUNCTION bad(n BIGINT) RETURNS BIGINT LANGUAGE PYTHON AS 'return len(''abc'') + n'");
    same(s, "SELECT bad(1)", "4");
    // Triggers and jobs use them like any other.
    s.ok("CREATE ROW TABLE notes (id BIGINT PRIMARY KEY, t TEXT)");
    s.ok("CREATE FUNCTION tidy(t TEXT) RETURNS TEXT LANGUAGE PYTHON AS $$ return ' '.join(t.split()).capitalize() $$");
    s.ok("CREATE TRIGGER tidies BEFORE INSERT ON notes FOR EACH ROW LANGUAGE UGARITSCRIPT AS BEGIN NEW.t := tidy(NEW.t); END");
    s.ok("INSERT INTO notes VALUES (1, '  hello   WORLD ')");
    same(s, "SELECT t FROM notes", "Hello world");
    // Rights: only administrators create them, and others need EXECUTE.
    auto ann = user(s, "ann");
    fails(s, ann, "CREATE FUNCTION mine() RETURNS BIGINT LANGUAGE PYTHON AS $$ return 1 $$", denied);
    fails(s, ann, "DO BEGIN EXECUTE IMMEDIATE 'CREATE FUNCTION mine() RETURNS BIGINT LANGUAGE PYTHON AS $$ return 1 $$'; END", denied);
    fails(s, ann, "SELECT bad(1)", denied);
    s.ok("CREATE ROLE counters");
    s.ok("GRANT counters TO ann");
    s.ok("GRANT EXECUTE ON FUNCTION bad TO counters");
    CHECK(lines(by(s, ann, "SELECT bad(1)")) == "4");
    // An endless loop ends at the time limit.
    s.ok("CREATE FUNCTION forever() RETURNS BIGINT LANGUAGE PYTHON AS $$ while True: pass $$");
    s.cfg.statement_timeout = std::chrono::milliseconds(300);
    s.restart(false);
    const auto start = std::chrono::steady_clock::now();
    fails(s, "SELECT forever()", UGARIT_ERR_LIMIT_EXCEEDED, "time limit");
    CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(10));
    s.cfg.statement_timeout = {};
    // Switched off they stay, and say why they do not run.
    s.cfg.python.clear();
    s.restart(false);
    fails(s, "SELECT bad(1)", invalid, "switched off");
    fails(s, "CREATE FUNCTION wrong() RETURNS BIGINT LANGUAGE PYTHON AS $$ return 1 $$", invalid, "switched off");
    s.cfg.python = "/no/python";
    s.restart(false);
    CHECK(lines(s.ok("SHOW HEALTH")).find("python FAILED") != std::string::npos);
    s.cfg.python = UGARIT_TEST_PYTHON;
    s.restart(false);
    same(s, "SELECT bad(1)", "4");
}

// Every example of the guide runs, and gives what the guide says.
void guide(Fixture &) {
    std::ifstream file(UGARITSCRIPT_DIR "/docs/language.md");
    CHECK(file.good());
    Server s(with_python());
    s.load(kDbtestSql);
    std::string line, statement, last, wanted, kind;
    std::size_t examples = 0, compared = 0;
    const auto run = [&] {
        if (!statement.empty()) last = lines(s.ok(statement));
        statement.clear();
    };
    while (std::getline(file, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.starts_with("```")) {
            if (kind == "sql") {
                run();
                ++examples;
            } else if (kind == "text") {
                if (last != wanted) std::cerr << "got:    " << last << "\nwanted: " << wanted << "\n";
                CHECK(last == wanted);
                ++compared;
            }
            kind = kind.empty() ? line.substr(3) : "";
            wanted.clear();
        } else if (kind == "sql") {
            // An empty line is between two statements, but not inside of BEGIN and END.
            if (line.empty() && !ugarit::script::needs_more(statement)) run();
            else statement += (statement.empty() ? "" : "\n") + line;
        } else if (kind == "text") {
            wanted += (wanted.empty() ? "" : "|") + line;
        }
    }
    CHECK(examples > 15U && compared > 15U);
    for (const auto &row : s.ok("RUN TESTS")) CHECK(row[1] == sql::Value{std::string("PASSED")});
}

// What a script names and does not find, when it is created and later
void names(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    CHECK(s.ok("CHECK ROUTINES").empty()); // Those of the sample database are right.
    same(s, "CREATE PROCEDURE p(a BIGINT) LANGUAGE UGARITSCRIPT AS BEGIN\n"
            "UPDATE sales.product SET stock = 1;\n"
            "UPDATE sales.products SET stocks = 1 WHERE id = :a;\n"
            "SELECT p.nam FROM sales.products p JOIN sales.customers c ON c.id = p.id;\n"
            "INSERT INTO sales.products (id, nam) VALUES (1, 'x');\n"
            "CALL nobody(1);\n"
            "PRINT nothing(1);\n"
            "PRINT (SELECT nothing(id) FROM sales.products LIMIT 1);\n"
            "FOR r AS SELECT id FROM sales.products LIMIT 1 DO PRINT r.name; END FOR;\n"
            "END",
         "WARNING: p, line 2: Table not found: sales.product|WARNING: p, line 3: Unknown column stocks of sales.products|WARNING: p, line 4: Unknown column p.nam|"
         "WARNING: p, line 5: Unknown column nam of sales.products|WARNING: p, line 6: Procedure does not exist: nobody|WARNING: p, line 7: Unknown function nothing|"
         "WARNING: p, line 8: Unknown function nothing|WARNING: p, line 9: r has no column name");
    CHECK(s.ok("CHECK PROCEDURE p").size() == 8U);
    // Right ones, also with what they make themselves
    same(s, "CREATE PROCEDURE fine(a BIGINT, OUT b BIGINT) LANGUAGE UGARITSCRIPT AS BEGIN "
            "CREATE TABLE work (id BIGINT PRIMARY KEY, n BIGINT); INSERT INTO work SELECT id, stock FROM sales.products; "
            "t = SELECT p.id, p.name AS product, COUNT(*) AS n FROM sales.products p LEFT JOIN sales.customers c ON c.id = p.id GROUP BY p.id, p.name; "
            "u = SELECT product, SUM(n) AS total FROM :t GROUP BY product ORDER BY total DESC LIMIT :a; SELECT COUNT(*) INTO b FROM :u; "
            "UPDATE sales.products SET stock = stock + (SELECT COUNT(*) FROM :t x WHERE x.id = products.id) WHERE id IN (SELECT id FROM :t); "
            "DELETE FROM work WHERE n > (SELECT AVG(n) FROM work); "
            "MERGE INTO sales.products p USING (SELECT id, stock FROM sales.products) q ON p.id = q.id WHEN MATCHED AND q.stock > 5 THEN UPDATE SET stock = q.stock; "
            "INSERT INTO sales.products (id, name, category, price, stock) SELECT id, name, category, price, stock FROM sales.products WHERE id = 1 ON CONFLICT (id) DO UPDATE SET stock = excluded.stock; "
            "WITH w AS (SELECT id FROM sales.customers) SELECT COUNT(*) INTO b FROM w; FOR r AS SELECT table_name FROM information_schema.tables DO PRINT r.table_name; END FOR; "
            "IF a > 1 THEN CALL fine(a - 1, b); END IF; DROP TABLE work; END", "");
    (void)s.ok("CALL fine(1)"); // It really runs.
    same(s, "CREATE PROCEDURE joins() LANGUAGE UGARITSCRIPT AS BEGIN "
            "MERGE INTO sales.products p USING sales.customers q ON p.id = q.id WHEN MATCHED THEN UPDATE SET stock = q.stocks WHEN NOT MATCHED THEN INSERT (id, x) VALUES (q.id, 1); "
            "INSERT INTO sales.products (id) VALUES (1) ON CONFLICT (id) DO UPDATE SET stock = excluded.what; DELETE FROM sales.products WHERE wrong = 1; END",
         "WARNING: joins, line 1: Unknown column x of sales.products|WARNING: joins, line 1: Unknown column excluded.what|WARNING: joins, line 1: Unknown column wrong");
    // A package, a function that calls itself, and triggers
    same(s, "CREATE PACKAGE k AS BEGIN\nPROCEDURE a() BEGIN CALL b(1); CALL k.b(); PRINT f(2); PRINT (SELECT k.f(1)); END;\nPROCEDURE b(n BIGINT) BEGIN DELETE FROM nowhere; END;\n"
            "FUNCTION f(n BIGINT) RETURNS BIGINT BEGIN RETURN n; END;\nEND",
         "WARNING: k.a, line 2: Procedure k.b needs a value for its parameter n|WARNING: k.b, line 3: Table not found: nowhere");
    same(s, "CREATE FUNCTION fac(n BIGINT) RETURNS BIGINT LANGUAGE UGARITSCRIPT AS BEGIN IF n < 2 THEN RETURN 1; END IF; RETURN n * (SELECT fac(:n - 1)); END", "");
    same(s, "CREATE TRIGGER tr AFTER INSERT ON sales.products FOR EACH ROW BEGIN INSERT INTO log VALUES (NEW.id); END", "WARNING: tr, line 1: Table not found: log");
    same(s, "CREATE TRIGGER made AFTER CREATE ON DATABASE BEGIN INSERT INTO logs VALUES (EVENT.object_name); END", "WARNING: made, line 1: Table not found: logs");
    s.ok("DROP TRIGGER made ON DATABASE");
    s.ok("DROP PROCEDURE p");
    s.ok("DROP PROCEDURE joins");
    same(s, "CHECK ROUTINES", "k.a 2 Procedure k.b needs a value for its parameter n|k.b 3 Table not found: nowhere|tr 1 Table not found: log");
    s.ok("CREATE TABLE log (id BIGINT)");
    s.ok("CREATE TABLE nowhere (id BIGINT)");
    same(s, "CHECK ROUTINES", "k.a 2 Procedure k.b needs a value for its parameter n");
    same(s, "CHECK PACKAGE k", "k.a 2 Procedure k.b needs a value for its parameter n");
    // What was right can become wrong.
    s.ok("ALTER TABLE log RENAME COLUMN id TO number");
    s.ok("CREATE PROCEDURE reads() LANGUAGE UGARITSCRIPT AS BEGIN SELECT number FROM log; END");
    s.ok("DROP TRIGGER tr ON sales.products");
    s.ok("DROP TABLE log");
    same(s, "CHECK PROCEDURE reads", "reads 1 Table not found: log");
    fails(s, "CHECK PROCEDURE nobody", UGARIT_ERR_NOT_FOUND);
    auto ann = user(s, "ann");
    fails(s, ann, "CHECK ROUTINES", denied);
}

// DEBUG START and the commands behind it
void debugger(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    s.ok("CREATE FUNCTION twice(n BIGINT) RETURNS BIGINT LANGUAGE UGARITSCRIPT AS BEGIN\nRETURN n * 2;\nEND");
    s.ok("CREATE PROCEDURE work(a BIGINT, OUT total BIGINT) LANGUAGE UGARITSCRIPT AS BEGIN\n"
         "total := 0;\n"                                        // 2
         "FOR i IN 1..a DO\n"                                   // 3
         "  total := total + twice(i);\n"                       // 4
         "END FOR;\n"
         "UPDATE sales.products SET stock = :total WHERE id = 1;\n" // 6
         "PRINT 'done';\n"                                      // 7
         "END");
    const auto stock = show(s.ok("SELECT stock FROM sales.products WHERE id = 1")[0][0]);
    fails(s, "DEBUG STEP", invalid, "debugs no script");
    same(s, "DEBUG BREAK AT 5 IN work", "1 work 6");
    same(s, "DEBUG BREAK AT 4 IN work WHEN i = 3", "2 work 4");
    same(s, "DEBUG BREAK LIST", "1 work 6 NULL|2 work 4 i = 3");
    fails(s, "DEBUG BREAK AT 20 IN work", UGARIT_ERR_NOT_FOUND, "no statement");
    fails(s, "DEBUG BREAK AT 1 IN nobody", UGARIT_ERR_NOT_FOUND);
    fails(s, "DEBUG BREAK AT 1", invalid, "Say in which routine");

    same(s, "DEBUG START CALL work(4)", "STOPPED work 2 := total := 0;|VARIABLE NULL NULL a 4|VARIABLE NULL NULL total NULL");
    fails(s, "DEBUG START CALL work(1)", invalid, "already debugs");
    same(s, "DEBUG CONTINUE", "STOPPED work 4 := total := total + twice(i);|VARIABLE NULL NULL a 4|VARIABLE NULL NULL i 3|VARIABLE NULL NULL total 6");
    same(s, "DEBUG STEP", "STOPPED twice 2 RETURN RETURN n * 2;|CALLED BY work 4 NULL NULL|VARIABLE NULL NULL n 3");
    same(s, "DEBUG STEP OUT", "STOPPED work 4 := total := total + twice(i);|VARIABLE NULL NULL a 4|VARIABLE NULL NULL i 4|VARIABLE NULL NULL total 12");
    same(s, "DEBUG PRINT total + 1", "13");
    same(s, "DEBUG PRINT (SELECT COUNT(*) FROM sales.products WHERE id <= :i)", "4");
    fails(s, "DEBUG PRINT nobody", UGARIT_ERR_NOT_FOUND, "nobody");
    s.ok("DEBUG SET total := 500");
    same(s, "DEBUG PRINT total", "500");
    s.ok("DEBUG STEP OVER");
    same(s, "DEBUG STEP", "STOPPED work 7 PRINT PRINT 'done';|VARIABLE NULL NULL a 4|VARIABLE NULL NULL total 508");
    // The script stands still behind its UPDATE. It sees the change, and nobody else does or has to wait.
    same(s, "DEBUG PRINT (SELECT stock FROM sales.products WHERE id = 1)", "508");
    same(s, "SELECT stock FROM sales.products WHERE id = 1", stock);
    s.ok("CREATE TABLE meanwhile (id BIGINT)");
    auto ann = user(s, "ann");
    fails(s, "UPDATE sales.products SET stock = 1 WHERE id = 1", UGARIT_ERR_WRITE_BUSY);
    CHECK(lines(s.ok("DEBUG SHOW")).starts_with("STOPPED work 7"));
    same(s, "DEBUG CONTINUE", "FINISHED NULL NULL NULL NULL|PRINT NULL NULL NULL done|RESULT NULL 1 total 508");
    same(s, "SELECT stock FROM sales.products WHERE id = 1", "508");
    fails(s, "DEBUG SHOW", invalid, "debugs no script");

    // DEBUG END takes the changes back, and no handler can keep them.
    s.ok("DEBUG BREAK DROP ALL");
    CHECK(s.ok("DEBUG BREAK LIST").empty());
    s.ok("DEBUG START DO BEGIN\nDECLARE EXIT HANDLER FOR SQLEXCEPTION PRINT 'kept';\nUPDATE sales.products SET stock = 9 WHERE id = 1;\nPRINT 'b';\nEND");
    CHECK(lines(s.ok("DEBUG STEP")).starts_with("STOPPED DO 4 PRINT"));
    same(s, "DEBUG BREAK AT 4", "3 DO 4");
    CHECK(lines(s.ok("DEBUG END")).starts_with("ENDED"));
    same(s, "SELECT stock FROM sales.products WHERE id = 1", "508");
    // An error of the script is the error of the command that led to it.
    s.ok("DEBUG START DO BEGIN DECLARE x BIGINT := 1; x := x / 0; END");
    s.ok("DEBUG STEP");
    fails(s, "DEBUG STEP", invalid, "ivision by zero");
    fails(s, "DEBUG STEP", invalid, "debugs no script");
    fails(s, "DEBUG START CALL nobody()", UGARIT_ERR_NOT_FOUND);
    fails(s, "DEBUG START DO BEGIN x := 1; END", UGARIT_ERR_NOT_FOUND, "Unknown variable");
    // COMMIT between two stops, and numbers of sequences
    s.ok("CREATE SEQUENCE numbers");
    s.ok("DEBUG START DO BEGIN UPDATE sales.products SET stock = 11 WHERE id = 1; COMMIT; DECLARE n BIGINT := (SELECT nextval('numbers')); UPDATE sales.products SET stock = 12 WHERE id = 1; PRINT 1; END");
    for (int i = 0; i < 4; ++i) s.ok("DEBUG STEP");
    s.ok("DEBUG END");
    same(s, "SELECT stock FROM sales.products WHERE id = 1", "11");
    same(s, "SELECT currval('numbers')", "1");
    // Where a query or a trigger runs the script, it does not stop.
    s.ok("DEBUG BREAK AT 2 IN twice");
    s.ok("DEBUG START DO BEGIN DECLARE n BIGINT := (SELECT twice(4)); PRINT n; END");
    CHECK(lines(s.ok("DEBUG CONTINUE")).starts_with("FINISHED"));
    s.ok("DEBUG BREAK DROP ALL");
    s.ok("BEGIN");
    fails(s, "DEBUG START CALL work(1)", invalid, "inside a transaction");
    s.ok("ROLLBACK");

    // Rights: no look into code that runs with the rights of others
    s.ok("CREATE PROCEDURE secret() LANGUAGE UGARITSCRIPT SQL SECURITY DEFINER AS BEGIN\nDECLARE hidden BIGINT := 42;\nPRINT 'ran';\nEND");
    fails(s, ann, "DEBUG START CALL secret()", denied);
    fails(s, ann, "DEBUG BREAK AT 2 IN secret", UGARIT_ERR_NOT_FOUND);
    s.ok("CREATE ROLE callers");
    s.ok("GRANT EXECUTE ON PROCEDURE secret TO callers");
    s.ok("GRANT callers TO ann");
    CHECK(lines(by(s, ann, "DEBUG START CALL secret()")) == "FINISHED NULL NULL NULL NULL|PRINT NULL NULL NULL ran");
    CHECK(lines(by(s, ann, "DEBUG CALL secret()")).find("hidden") == std::string::npos);
    CHECK(lines(by(s, ann, "DEBUG START DO BEGIN CALL secret(); PRINT 1; END")).starts_with("STOPPED DO 1 CALL"));
    CHECK(lines(by(s, ann, "DEBUG STEP")).starts_with("STOPPED DO 1 PRINT"));
    fails(s, ann, "DEBUG PRINT (SELECT COUNT(*) FROM hr.employees)", denied);
    CHECK(lines(s.ok("DEBUG START CALL secret()")).starts_with("STOPPED secret 2"));
    // Sessions and the database end while scripts stand still.
    ann = SqlSession{};
    CHECK(s.db->close().ok());
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"language", language}, {"errors", errors}, {"routines", routines}, {"triggers", triggers}, {"packages", packages}, {"tools", tools}, {"jobs", jobs}, {"rights", rights}, {"guide", guide}, {"commits", commits}, {"ddl", ddl}, {"python", python}, {"names", names}, {"debugger", debugger}});
}
