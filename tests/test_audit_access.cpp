// Regression tests for the audit findings on access control, the audit log and
// transactions.
#include "audit_fixture.hpp"
#include "rest_user.hpp"

#include <algorithm>
#include <filesystem>
#include <vector>

namespace {

using Rows = std::vector<std::vector<sql::Value>>;

struct User {
    Fixture &f;
    SqlSession session;
    // With UGARIT_TEST_REST all statements of the user pass through the REST interface.
    std::optional<rest_test::RestUser> rest;

    User(Fixture &fixture, const std::string &name) : f(fixture) {
        sql::QueryResult result;
        CHECK(f.db.execute_sql(f.admin, "CREATE USER " + name, result, "UserPass-2026!").ok());
        f.ok("CREATE ROLE r_" + name);
        f.ok("GRANT r_" + name + " TO " + name);
        login(name);
    }

    void login(const std::string &name) {
        CHECK(f.db.authenticate(name, "UserPass-2026!", session).ok());
        if (std::getenv("UGARIT_TEST_REST") == nullptr) return;
        rest.emplace(f.db);
        CHECK(rest->login(name, "UserPass-2026!"));
    }

    fw::Status run(const std::string &statement, sql::QueryResult &result) {
        return rest ? rest->run(statement, result) : f.db.execute_sql(session, statement, result);
    }
    Rows ok(const std::string &statement) {
        sql::QueryResult result;
        const auto status = run(statement, result);
        if (!status.ok()) {
            std::cerr << "SQL failed for the user: " << statement << "\n  -> " << status.format() << '\n';
            std::_Exit(EXIT_FAILURE);
        }
        return result.rows;
    }
    void denied(const std::string &statement) {
        sql::QueryResult result;
        const auto status = run(statement, result);
        if (status.code != UGARIT_ERR_PERMISSION_DENIED) {
            std::cerr << "Expected a refusal for: " << statement << "\n  -> " << status.format() << '\n';
            std::_Exit(EXIT_FAILURE);
        }
    }
};

std::string text(const sql::Value &value) {
    if (const auto *s = std::get_if<std::string>(&value)) return *s;
    if (const auto *i = std::get_if<std::int64_t>(&value)) return std::to_string(*i);
    return "?";
}

// H1
void recursive_name(Fixture &f) {
    f.ok("CREATE TABLE secret (id BIGINT PRIMARY KEY, v TEXT)");
    f.ok("CREATE TABLE mine (id BIGINT PRIMARY KEY)");
    f.ok("INSERT INTO secret VALUES (1, 'x')");
    f.ok("INSERT INTO mine VALUES (1)");
    User u(f, "alice");
    f.ok("GRANT SELECT ON mine TO r_alice");
    u.denied("WITH RECURSIVE secret AS (SELECT * FROM secret) SELECT * FROM secret");
    u.denied("WITH RECURSIVE secret AS (SELECT * FROM secret UNION SELECT * FROM secret) SELECT * FROM secret");
    u.denied("SELECT * FROM mine WHERE id IN (WITH RECURSIVE secret AS (SELECT id FROM secret) SELECT id FROM secret)");
    CHECK(u.ok("WITH RECURSIVE t (n) AS (SELECT id FROM mine UNION ALL SELECT n + 1 FROM t WHERE n < 3) "
               "SELECT n FROM t").size() == 3U);
}

// N7, decision Q2: each role reads columns with labels up to its own level.
void labels(Fixture &f) {
    for (const std::string kind : {"row", "column"}) {
        const auto t = "t_" + kind, o = "o_" + kind, v = "v_" + kind, m = "m_" + kind;
        const auto each = [&](std::string sql) {
            for (std::size_t at; (at = sql.find('#')) != std::string::npos;) sql.replace(at, 1, kind);
            return sql;
        };
        f.ok("CREATE " + kind + " TABLE " + t + " (id BIGINT PRIMARY KEY, name TEXT, salary BIGINT, ssn TEXT, CHECK (id < salary))");
        f.ok("CREATE UNIQUE INDEX i_" + kind + " ON " + t + " (ssn)");
        f.ok("CREATE " + kind + " TABLE " + o + " (id BIGINT PRIMARY KEY, name TEXT, ssn TEXT, FOREIGN KEY (ssn) REFERENCES " + t + " (ssn))");
        f.ok("INSERT INTO " + t + " VALUES (1, 'a', 100, 'x'), (2, 'b', 200, 'y')");
        f.ok("INSERT INTO " + o + " VALUES (1, 'a', 'x')");
        f.ok("LABEL ON COLUMN " + t + ".salary IS 'Confidential'");
        f.ok("LABEL ON COLUMN " + t + ".ssn IS 'secret'");
        f.ok("CREATE VIEW " + v + " AS SELECT id, salary FROM " + t);
        f.ok("CREATE MATERIALIZED VIEW " + m + " AS SELECT id, salary + 1 AS s FROM " + t);
        f.ok("ANALYZE TABLE " + t);
        User low(f, "low_" + kind), middle(f, "middle_" + kind), split(f, "split_" + kind);
        f.ok("LABEL ON ROLE r_middle_" + kind + " IS 'confidential'");
        for (const std::string role : {"low_", "middle_", "split_"}) {
            f.ok("GRANT SELECT, INSERT, UPDATE, DELETE ON " + t + " TO r_" + role + kind);
            f.ok("GRANT SELECT, INSERT, UPDATE ON " + o + " TO r_" + role + kind);
            f.ok("GRANT SELECT ON " + m + " TO r_" + role + kind);
        }
        // A level without rights on the table, beside rights without the level, are not both.
        f.ok("CREATE ROLE high_" + kind);
        f.ok("LABEL ON ROLE high_" + kind + " IS 'secret'");
        f.ok("GRANT high_" + kind + " TO split_" + kind);
        const std::vector<std::string> secrets{
            "SELECT salary FROM t_#", "SELECT * FROM t_#", "SELECT t_#.* FROM t_#", "SELECT id, (SELECT salary) FROM t_#", "SELECT id, (SELECT x.salary) FROM t_# x",
            "SELECT id FROM t_# WHERE salary = 100", "SELECT id FROM t_# WHERE EXISTS (SELECT 1 FROM o_# WHERE salary > 150)", "SELECT id FROM t_# ORDER BY salary",
            "SELECT COUNT(*) FROM t_# GROUP BY salary", "SELECT name FROM t_# GROUP BY name HAVING SUM(salary) > 100", "SELECT SUM(salary) FROM t_#",
            "SELECT id, ROW_NUMBER() OVER (ORDER BY salary) FROM t_#", "SELECT CASE WHEN salary > 1 THEN 1 ELSE 0 END FROM t_#",
            "SELECT o_#.id FROM o_# JOIN t_# ON t_#.salary = o_#.id", "SELECT x FROM (SELECT salary AS x FROM t_#) d", "WITH c AS (SELECT salary FROM t_#) SELECT * FROM c",
            "SELECT id FROM t_# UNION SELECT salary FROM t_#", "SELECT * FROM v_#", "SELECT s FROM m_#", "EXPLAIN SELECT salary FROM t_#", "COPY (SELECT salary FROM t_#) TO STDOUT",
            "UPDATE t_# SET name = 'z' WHERE salary = 100", "UPDATE t_# SET id = salary WHERE id = 1", "DELETE FROM t_# WHERE salary = 100", "INSERT INTO o_# (id) SELECT salary FROM t_#"};
        for (const auto &query : secrets) {
            low.denied(each(query));
            split.denied(each(query));
        }
        for (const std::string query : {"SELECT ssn FROM t_#", "SELECT * FROM t_#", "SELECT id FROM t_# WHERE ssn = 'x'"}) {
            low.denied(each(query));
            middle.denied(each(query));
            split.denied(each(query));
        }
        CHECK(text(middle.ok(each("SELECT SUM(salary) FROM t_#"))[0][0]) == "300");
        CHECK(middle.ok(each("SELECT * FROM v_#")).size() == 2U && middle.ok(each("SELECT s FROM m_#")).size() == 2U);
        CHECK(low.ok(each("SELECT id, name FROM t_# WHERE id > 0 ORDER BY name")).size() == 2U);
        CHECK(text(low.ok(each("SELECT COUNT(*) FROM t_#"))[0][0]) == "2");
        CHECK(f.ok(each("SELECT * FROM t_#")).rows.size() == 2U); // An administrator reads everything.
        // Errors of keys, CHECK and foreign keys would tell a value.
        low.denied(each("UPDATE t_# SET id = 150 WHERE id = 1"));
        low.denied(each("UPDATE t_# SET ssn = 'y' WHERE id = 1"));
        middle.denied(each("INSERT INTO t_# (id, ssn) VALUES (9, 'y')"));
        middle.denied(each("INSERT INTO o_# VALUES (9, 'n', 'y')"));
        middle.denied(each("UPDATE o_# SET ssn = 'z' WHERE id = 1"));
        low.ok(each("UPDATE t_# SET name = 'c' WHERE id = 1"));
        low.ok(each("UPDATE o_# SET name = 'c' WHERE id = 1"));
        // The catalog has no numbers about hidden values.
        for (const std::string view : {"table_statistics", "column_storage"}) {
            const auto of = " FROM information_schema." + view + " WHERE table_name = '" + t + "' AND column_name = ";
            CHECK(low.ok("SELECT 1" + of + "'salary'").empty());
            CHECK(low.ok("SELECT 1" + of + "'ssn'").empty() && middle.ok("SELECT 1" + of + "'ssn'").empty());
            CHECK(low.ok("SELECT 1" + of + "'name'").size() == f.ok("SELECT 1" + of + "'name'").rows.size());
            CHECK(middle.ok("SELECT 1" + of + "'salary'").size() == f.ok("SELECT 1" + of + "'salary'").rows.size());
        }
        // Grants on columns and levels are both needed. Changes hold at once.
        User part(f, "part_" + kind);
        f.ok("GRANT SELECT (id, salary) ON " + t + " TO r_part_" + kind);
        part.denied(each("SELECT salary FROM t_#"));
        f.ok("LABEL ON ROLE r_part_" + kind + " IS 'secret'");
        CHECK(part.ok(each("SELECT salary FROM t_#")).size() == 2U);
        part.denied(each("SELECT name FROM t_#"));
        f.ok("LABEL ON ROLE r_part_" + kind + " IS NULL");
        part.denied(each("SELECT salary FROM t_#"));
        // A changed table keeps its labels, and a new column with an old name has none.
        f.ok("ALTER TABLE " + t + " ADD COLUMN extra BIGINT");
        low.denied(each("SELECT salary FROM t_#"));
        f.ok("LABEL ON COLUMN " + t + ".extra IS 'secret'");
        low.denied(each("SELECT extra FROM t_#"));
        f.ok("ALTER TABLE " + t + " DROP COLUMN extra");
        f.ok("ALTER TABLE " + t + " ADD COLUMN extra BIGINT");
        CHECK(low.ok(each("SELECT extra FROM t_#")).size() == 2U);
        f.ok("REFRESH MATERIALIZED VIEW " + m);
        low.denied(each("SELECT s FROM m_#"));
        f.ok("LABEL ON COLUMN " + t + ".salary IS NULL");
        CHECK(low.ok(each("SELECT salary FROM t_#")).size() == 2U);
        // A role that is dropped takes its level along.
        f.ok("DROP ROLE high_" + kind);
        f.ok("CREATE ROLE high_" + kind);
        f.ok("GRANT SELECT ON " + t + " TO high_" + kind);
        f.ok("GRANT high_" + kind + " TO split_" + kind);
        split.denied(each("SELECT ssn FROM t_#"));
        CHECK(f.number("SELECT COUNT(*) FROM information_schema.roles WHERE role_name = 'r_middle_" + kind + "' AND sensitivity_label = 'confidential'") == 1);
        CHECK(f.number("SELECT COUNT(*) FROM information_schema.columns WHERE table_name = '" + t + "' AND sensitivity_label = 'secret'") == 1);
        low.denied("SELECT * FROM information_schema.roles");
        low.denied("LABEL ON ROLE r_low_" + kind + " IS 'secret'");
        low.denied("LABEL ON COLUMN " + t + ".ssn IS NULL");
    }
    // A detached partition is as secret as before.
    f.ok("CREATE TABLE p (id BIGINT PRIMARY KEY, s TEXT) PARTITION BY RANGE (id)");
    f.ok("ALTER TABLE p ADD PARTITION p1 VALUES FROM (0) TO (10)");
    f.ok("INSERT INTO p VALUES (1, 'x')");
    f.ok("LABEL ON COLUMN p.s IS 'secret'");
    f.ok("ALTER TABLE p DETACH PARTITION p1");
    User u(f, "alice");
    f.ok("GRANT SELECT ON p1 TO r_alice");
    u.denied("SELECT s FROM p1");
    CHECK(u.ok("SELECT id FROM p1").size() == 1U);
    f.refused("LABEL ON COLUMN p.s IS 'PII'");
    f.refused("LABEL ON COLUMN p.nothing IS 'secret'");
    f.refused("LABEL ON ROLE nobody IS 'secret'");
}

// H2
void column_grants(Fixture &f) {
    f.ok("CREATE TABLE t (id BIGINT PRIMARY KEY, name TEXT, salary BIGINT)");
    f.ok("CREATE TABLE o (id BIGINT PRIMARY KEY, name TEXT)");
    f.ok("INSERT INTO t VALUES (1, 'a', 100), (2, 'b', 200)");
    f.ok("INSERT INTO o VALUES (1, 'a')");
    f.ok("CREATE VIEW all_t AS SELECT id, salary FROM t");
    f.ok("CREATE VIEW some_t AS SELECT id FROM t");
    User u(f, "alice");
    f.ok("GRANT SELECT (id, name) ON t TO r_alice");
    f.ok("GRANT SELECT ON o TO r_alice");
    for (const std::string query : {
             "SELECT salary FROM t",
             "SELECT * FROM t",
             "SELECT t.* FROM t",
             "SELECT id, (SELECT salary) FROM t",
             "SELECT id, (SELECT t.salary) FROM t",
             "SELECT id, (SELECT x.salary) FROM t x",
             "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM o WHERE salary > 150)",
             "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM o WHERE t.salary > 150)",
             "SELECT id FROM t WHERE salary IN (SELECT 100)",
             "SELECT id FROM t WHERE 100 IN (SELECT salary)",
             "SELECT id FROM t WHERE id IN (SELECT o.id FROM o WHERE t.salary = 100)",
             "SELECT id FROM t ORDER BY salary",
             "SELECT COUNT(*) FROM t GROUP BY salary",
             "SELECT name, COUNT(*) FROM t GROUP BY name HAVING SUM(salary) > 100",
             "SELECT SUM(salary) FROM t",
             "SELECT id, ROW_NUMBER() OVER (ORDER BY salary) FROM t",
             "SELECT CASE WHEN salary > 1 THEN 1 ELSE 0 END FROM t",
             "SELECT t.id FROM t JOIN o ON t.salary = o.id",
             "SELECT t.salary FROM t JOIN o ON t.id = o.id",
             "SELECT o.id FROM o JOIN t ON t.id = o.id WHERE salary > 1",
             "SELECT x FROM (SELECT salary AS x FROM t) d",
             "WITH c AS (SELECT salary FROM t) SELECT * FROM c",
             "SELECT id FROM t UNION SELECT salary FROM t",
             "SELECT * FROM all_t",
             "EXPLAIN SELECT salary FROM t"}) {
        u.denied(query);
    }
    CHECK(u.ok("SELECT id, name FROM t").size() == 2U);
    CHECK(u.ok("SELECT x.id FROM t x WHERE x.name = 'a'").size() == 1U);
    CHECK(u.ok("SELECT t.name, o.name FROM t JOIN o ON t.id = o.id").size() == 1U);
    CHECK(u.ok("SELECT id FROM t WHERE EXISTS (SELECT 1 FROM o WHERE o.id = t.id)").size() == 1U);
    CHECK(u.ok("SELECT id, (SELECT name FROM o WHERE o.id = t.id) FROM t").size() == 2U);
    CHECK(text(u.ok("SELECT COUNT(*) FROM t")[0][0]) == "2");
    CHECK(u.ok("SELECT * FROM some_t").size() == 2U);

    // Reading a column to change another one
    f.ok("GRANT UPDATE ON t TO r_alice");
    u.denied("UPDATE t SET name = 'z' WHERE salary = 100");
    u.denied("UPDATE t SET id = salary");
    u.denied("UPDATE t SET id = id + salary WHERE id = 1");
    u.denied("UPDATE t SET name = (SELECT MAX(name) FROM o WHERE t.salary = 100)");
    u.ok("UPDATE t SET name = 'z' WHERE id = 1");
    u.ok("UPDATE t SET salary = 5");
    CHECK(f.number("SELECT COUNT(*) FROM t WHERE salary = 5") == 2);
}

// H3
void row_policies(Fixture &f) {
    for (const std::string kind : {"ROW", "COLUMN"}) {
        const std::string t = "doc_" + kind;
        f.ok("CREATE " + kind + " TABLE " + t + " (id BIGINT PRIMARY KEY, owner TEXT, note TEXT)");
        f.ok("INSERT INTO " + t + " VALUES (1, 'alice', 'a'), (2, 'bob', 'b'), (3, 'bob', 'c')");
    }
    User a(f, "alice"), c(f, "carol");
    for (const std::string kind : {"ROW", "COLUMN"}) {
        const std::string t = "doc_" + kind;
        for (const std::string role : {"r_alice", "r_carol"}) {
            f.ok("GRANT SELECT, INSERT, UPDATE, DELETE ON " + t + " TO " + role);
        }
        CHECK(c.ok("SELECT id FROM " + t).size() == 3U); // No policies: every row
        f.ok("CREATE POLICY own ON " + t + " FOR SELECT TO r_alice USING (owner = CURRENT_USER)");
        CHECK(a.ok("SELECT id FROM " + t).size() == 1U);
        // A role that no policy names sees nothing.
        CHECK(c.ok("SELECT id FROM " + t).empty());
        CHECK(c.ok("SELECT id FROM " + t + " WHERE id = 1").empty());
        CHECK(text(c.ok("SELECT COUNT(*) FROM " + t)[0][0]) == "0");
        // A name chosen by the query cannot stand in for a table of the policy.
        CHECK(a.ok("WITH " + t + "2 AS (SELECT 1) SELECT id FROM " + t).size() == 1U);

        a.ok("UPDATE " + t + " SET note = 'changed'");
        a.ok("UPDATE " + t + " SET note = 'changed' WHERE id = 2");
        a.ok("UPDATE " + t + " SET note = 'changed' WHERE id >= 2");
        c.ok("UPDATE " + t + " SET note = 'changed'");
        CHECK(f.number("SELECT COUNT(*) FROM " + t + " WHERE note = 'changed'") == 1);
        a.denied("UPDATE " + t + " SET owner = 'bob'"); // Would hide the row from its writer
        a.ok("DELETE FROM " + t + " WHERE id = 3");
        c.ok("DELETE FROM " + t);
        CHECK(f.number("SELECT COUNT(*) FROM " + t) == 3);
        a.ok("DELETE FROM " + t);
        CHECK(f.number("SELECT COUNT(*) FROM " + t) == 2);

        f.ok("CREATE POLICY everyone ON " + t + " FOR SELECT TO r_carol USING (TRUE)");
        CHECK(c.ok("SELECT id FROM " + t).size() == 2U);
    }
    f.ok("CREATE TABLE members (who TEXT)");
    f.ok("CREATE TABLE plan (id BIGINT PRIMARY KEY)");
    f.ok("INSERT INTO plan VALUES (1)");
    f.ok("GRANT SELECT ON plan TO r_alice");
    f.ok("CREATE POLICY listed ON plan FOR SELECT USING (EXISTS (SELECT 1 FROM members WHERE who = CURRENT_USER))");
    CHECK(a.ok("SELECT id FROM plan").empty());
    CHECK(a.ok("WITH members AS (SELECT 'alice' AS who) SELECT id FROM plan").empty());
    f.ok("CREATE VIEW plans AS SELECT id FROM plan WHERE EXISTS (SELECT 1 FROM members WHERE who = 'x')");
    f.ok("INSERT INTO members VALUES ('alice')");
    f.ok("GRANT SELECT ON members TO r_alice");
    CHECK(a.ok("SELECT id FROM plan").size() == 1U);
    // Nor for a table that a view reads
    CHECK(a.ok("WITH members AS (SELECT 'x' AS who) SELECT id FROM plans").empty());
}

// H4
void masking(Fixture &f) {
    User u(f, "alice");
    for (const std::string kind : {"ROW", "COLUMN"}) {
        const std::string t = "p_" + kind;
        f.ok("CREATE " + kind + " TABLE " + t + " (id BIGINT PRIMARY KEY, ssn TEXT, note TEXT)");
        f.ok("INSERT INTO " + t + " VALUES (1, '111', 'n')");
        f.ok("GRANT SELECT, UPDATE, DELETE ON " + t + " TO r_alice");
        f.ok("CREATE MASKING POLICY m ON " + t + " (ssn) AS '***'");
        u.denied("UPDATE " + t + " SET note = ssn");
        u.denied("UPDATE " + t + " SET note = 'x' || ssn WHERE id = 1");
        u.ok("UPDATE " + t + " SET note = (SELECT ssn FROM " + t + ")");
        CHECK(text(u.ok("SELECT note FROM " + t)[0][0]) == "***");
        // Nor can the value be guessed.
        u.ok("UPDATE " + t + " SET note = 'found' WHERE ssn = '111'");
        u.ok("UPDATE " + t + " SET note = 'found' WHERE ssn LIKE '1%'");
        u.ok("DELETE FROM " + t + " WHERE ssn = '111'");
        CHECK(text(u.ok("SELECT note FROM " + t)[0][0]) == "***");
        u.ok("UPDATE " + t + " SET note = 'y' WHERE id = 1");
        CHECK(text(f.ok("SELECT ssn FROM " + t).rows[0][0]) == "111"); // Still the real value
        u.ok("UPDATE " + t + " SET ssn = '222' WHERE id = 1");
        CHECK(text(f.ok("SELECT ssn FROM " + t).rows[0][0]) == "222");
        // An index does not answer for the stored value either.
        f.ok("CREATE INDEX i_" + t + " ON " + t + " (ssn)");
        CHECK(u.ok("SELECT id FROM " + t + " WHERE ssn = '222' AND id > 0").empty());
        CHECK(u.ok("SELECT id FROM " + t + " WHERE ssn = '***' AND id > 0").size() == 1U);
    }
}

// H5, M8
void role_and_column_grants(Fixture &f) {
    f.ok("CREATE TABLE t (id BIGINT PRIMARY KEY, a TEXT, b TEXT)");
    f.ok("INSERT INTO t VALUES (1, 'a', 'b')");
    f.ok("CREATE SEQUENCE s");
    User u(f, "alice");
    f.ok("GRANT SELECT (id, a) ON t TO r_alice");
    f.ok("ALTER TABLE t ADD COLUMN c TEXT");
    CHECK(u.ok("SELECT id, a FROM t").size() == 1U);
    u.denied("SELECT c FROM t");
    f.ok("ALTER TABLE t DROP COLUMN a");
    CHECK(u.ok("SELECT id FROM t").size() == 1U);
    f.ok("ALTER TABLE t ADD COLUMN a TEXT");
    u.denied("SELECT a FROM t"); // A new column with an old name

    f.ok("CREATE MASKING POLICY m ON t (b) AS '***' EXEMPT r_alice");
    f.ok("DROP ROLE r_alice");
    f.ok("CREATE ROLE r_alice");
    f.ok("GRANT r_alice TO alice");
    u.denied("SELECT id FROM t");
    f.ok("GRANT SELECT ON t TO r_alice");
    CHECK(text(u.ok("SELECT b FROM t")[0][0]) == "***");
}

// H6
void audit_log(Fixture &f) {
    for (const std::string t : {"watched", "other", "third"}) {
        f.ok("CREATE TABLE " + t + " (id BIGINT PRIMARY KEY)");
        f.ok("INSERT INTO " + t + " VALUES (1)");
    }
    f.ok("CREATE VIEW peek AS SELECT id FROM watched");
    f.ok("CREATE FUNCTION look() RETURNS BIGINT LANGUAGE UGARITSCRIPT AS BEGIN DECLARE n BIGINT; "
         "SELECT COUNT(*) INTO n FROM watched; RETURN n; END");
    f.ok("CREATE AUDIT POLICY w ON watched");
    const auto events = [&](const std::string &filter) {
        return f.number("SELECT COUNT(*) FROM information_schema.audit_log WHERE target = 'watched' AND " + filter);
    };
    std::int64_t total = events("TRUE");
    const auto logged = [&](const std::string &statement, const std::string &action) {
        const auto before = events("action = '" + action + "'");
        f.ok(statement);
        const auto after = events("action = '" + action + "'");
        if (after != before + 1) {
            std::cerr << "Logged " << after - before << " times as " << action << ": " << statement << '\n';
            std::_Exit(EXIT_FAILURE);
        }
        total = events("TRUE");
    };
    logged("SELECT id FROM watched", "SELECT");
    logged("SELECT o.id FROM other o JOIN watched w ON o.id = w.id", "SELECT");
    logged("SELECT id FROM other WHERE id IN (SELECT id FROM watched)", "SELECT");
    logged("SELECT (SELECT MAX(id) FROM watched)", "SELECT");
    logged("WITH c AS (SELECT id FROM watched) SELECT * FROM c", "SELECT");
    logged("WITH RECURSIVE watched AS (SELECT id FROM watched) SELECT id FROM watched", "SELECT");
    logged("SELECT id FROM peek", "SELECT");
    logged("SELECT id FROM other UNION SELECT id FROM watched", "SELECT");
    logged("INSERT INTO third SELECT id + 10 FROM watched", "SELECT");
    logged("INSERT INTO watched VALUES (2)", "INSERT");
    logged("UPDATE watched SET id = 3 WHERE id = 2", "UPDATE");
    logged("DELETE FROM watched WHERE id = 3", "DELETE");
    logged("ALTER TABLE watched ADD COLUMN extra BIGINT", "ALTER_TABLE");
    logged("SELECT look()", "SELECT");
    const auto csv = (std::filesystem::temp_directory_path() / "ugarit_audit_copy.csv").string();
    logged("COPY watched TO '" + csv + "'", "COPY_TO");
    f.ok("DELETE FROM watched");
    logged("COPY watched FROM '" + csv + "'", "COPY_FROM");
    std::filesystem::remove(csv);

    f.ok("SELECT id FROM other");
    CHECK(events("TRUE") == total);

    // Work that is rolled back
    f.ok("BEGIN");
    f.ok("SELECT id FROM watched");
    f.ok("SAVEPOINT s");
    f.ok("DELETE FROM watched");
    f.ok("ROLLBACK TO SAVEPOINT s");
    f.ok("ROLLBACK");
    CHECK(events("TRUE") == total + 2);

    // Refusals, also inside a transaction
    User u(f, "alice");
    u.denied("SELECT id FROM watched");
    u.denied("SELECT id FROM peek");
    u.ok("BEGIN");
    u.denied("SELECT id FROM watched");
    u.ok("ROLLBACK");
    CHECK(events("username = 'alice' AND status = 'DENY'") == 3);

    // Two open transactions do not collide in the log.
    f.ok("GRANT SELECT ON watched TO r_alice");
    f.ok("BEGIN");
    u.ok("BEGIN");
    f.ok("SELECT id FROM watched");
    u.ok("SELECT id FROM watched");
    f.ok("COMMIT");
    u.ok("COMMIT");

    f.ok("DROP AUDIT POLICY w");
    CHECK(f.number("SELECT COUNT(*) FROM information_schema.audit_log WHERE action = 'DROP_AUDIT_POLICY'") == 1);
    CHECK(f.number("SELECT COUNT(DISTINCT seq) FROM information_schema.audit_log") ==
          f.number("SELECT COUNT(*) FROM information_schema.audit_log"));
    total = events("TRUE");
    f.ok("SELECT id FROM watched");
    CHECK(events("TRUE") == total);
}

// M1, M2
void savepoints(Fixture &f) {
    f.ok("CREATE TABLE t (id BIGINT PRIMARY KEY, v BIGINT)");
    f.ok("CREATE COLUMN TABLE c (id BIGINT PRIMARY KEY, v BIGINT)");
    f.ok("INSERT INTO t VALUES (1, 1), (2, 2)");
    f.ok("INSERT INTO c VALUES (1, 1), (2, 2)");
    f.ok("CREATE TABLE seen (id BIGINT PRIMARY KEY)");
    f.ok("CREATE SEQUENCE s");
    User u(f, "bob");
    f.ok("GRANT SELECT, INSERT ON seen TO r_bob");

    f.ok("BEGIN");
    f.ok("INSERT INTO t VALUES (3, 3)");
    f.ok("UPDATE t SET v = 10 WHERE id = 1");
    f.ok("SAVEPOINT a");
    CHECK(f.number("SELECT nextval('s')") == 1);
    f.ok("UPDATE t SET v = 11 WHERE id = 1");
    f.ok("DELETE FROM t WHERE id = 2");
    f.ok("DELETE FROM t WHERE id = 3");
    f.ok("INSERT INTO t VALUES (4, 4)");
    f.ok("UPDATE c SET v = v + 1");
    f.ok("DELETE FROM c WHERE id = 1");
    f.ok("CREATE TABLE made (id BIGINT)");
    f.ok("ALTER TABLE t ADD COLUMN w BIGINT");
    f.ok("SAVEPOINT b");
    f.ok("DROP TABLE t");
    u.ok("INSERT INTO seen VALUES (1)"); // Another session commits meanwhile
    f.ok("ROLLBACK TO SAVEPOINT b");
    f.ok("ROLLBACK TO SAVEPOINT a");
    CHECK(f.number("SELECT COUNT(*) FROM seen") == 0); // The snapshot has not moved
    CHECK(f.number("SELECT COUNT(*) FROM t") == 3);
    CHECK(f.number("SELECT v FROM t WHERE id = 1") == 10);
    CHECK(f.number("SELECT SUM(id) FROM t") == 6);
    CHECK(f.number("SELECT SUM(v) FROM c") == 3);
    f.ok("CREATE TABLE made (id BIGINT)");
    CHECK(f.number("SELECT nextval('s')") == 2);
    // An error leaves the savepoint usable, more than once.
    sql::QueryResult ignored;
    for (int i = 0; i < 2; ++i) {
        CHECK(!f.db.execute_sql(f.admin, "INSERT INTO t VALUES (7, 7), (1, 1)", ignored).ok());
        CHECK(!f.db.execute_sql(f.admin, "SELECT 1", ignored).ok());
        f.ok("ROLLBACK TO SAVEPOINT a");
        CHECK(f.number("SELECT COUNT(*) FROM t") == 3);
    }
    f.ok("COMMIT");
    CHECK(f.number("SELECT COUNT(*) FROM seen") == 1);
    CHECK(f.number("SELECT COUNT(*) FROM t") == 3);
    CHECK(f.number("SELECT SUM(v) FROM t") == 15);
    CHECK(f.number("SELECT SUM(v) FROM c") == 3);
    f.refused("SELECT COUNT(*) FROM made");
    f.ok("UPDATE t SET v = 1 WHERE id = 2");

    // Numbers are never handed out twice.
    f.ok("BEGIN");
    CHECK(f.number("SELECT nextval('s')") == 3);
    CHECK(text(f.ok("SELECT currval('s')").rows[0][0]) == "3");
    f.ok("GRANT USAGE ON SEQUENCE s TO r_bob");
    f.ok("ROLLBACK");
    CHECK(f.number("SELECT nextval('s')") == 4);
    f.ok("GRANT USAGE ON SEQUENCE s TO r_bob");
    f.ok("BEGIN");
    u.ok("BEGIN");
    CHECK(f.number("SELECT nextval('s')") == 5);
    CHECK(text(u.ok("SELECT nextval('s')")[0][0]) == "6");
    CHECK(f.number("SELECT currval('s')") == 5);
    f.ok("COMMIT");
    u.ok("COMMIT");
    f.ok("DROP SEQUENCE s");
    f.ok("CREATE SEQUENCE s START WITH 100");
    CHECK(f.number("SELECT nextval('s')") == 100);
    f.ok("BEGIN");
    f.ok("CREATE SEQUENCE fresh");
    CHECK(f.number("SELECT nextval('fresh')") == 1);
    CHECK(f.number("SELECT nextval('fresh')") == 2);
    f.ok("COMMIT");
    CHECK(f.number("SELECT nextval('fresh')") == 3);

    // VACUUM is refused, and the transaction goes on.
    f.ok("BEGIN");
    f.ok("INSERT INTO t VALUES (60, 60)");
    CHECK(!f.db.execute_sql(f.admin, "VACUUM", ignored).ok());
    f.ok("INSERT INTO t VALUES (61, 61)");
    f.ok("COMMIT");
    CHECK(f.number("SELECT COUNT(*) FROM t WHERE id >= 60") == 2);
    f.ok("VACUUM");
}

// M3
void catalog_visibility(Fixture &f) {
    f.ok("CREATE TABLE hidden (id BIGINT PRIMARY KEY, CHECK (id > 0))");
    f.ok("CREATE TABLE shown (id BIGINT PRIMARY KEY, v BIGINT)");
    f.ok("CREATE INDEX hidden_id ON hidden (id)");
    f.ok("CREATE INDEX shown_v ON shown (v)");
    f.ok("CREATE UNIQUE INDEX shown_both ON shown (v, id)");
    f.ok("CREATE TABLE child (a BIGINT, b BIGINT REFERENCES hidden (id) ON DELETE CASCADE, PRIMARY KEY (b, a))");
    f.ok("CREATE VIEW v_hidden AS SELECT id FROM hidden");
    f.ok("CREATE VIEW v_shown AS SELECT id FROM shown");
    f.ok("CREATE SEQUENCE s");
    f.ok("CREATE PROCEDURE p() LANGUAGE UGARITSCRIPT AS BEGIN RETURN; END");
    f.ok("CREATE FUNCTION take() RETURNS BIGINT LANGUAGE UGARITSCRIPT SQL SECURITY DEFINER AS BEGIN "
         "DECLARE n BIGINT; SELECT nextval('s') INTO n; RETURN n; END");
    f.ok("CREATE TRIGGER trg BEFORE INSERT ON hidden FOR EACH ROW AS BEGIN RETURN; END");
    f.ok("ANALYZE hidden");
    User u(f, "alice");
    const auto shown = [&](const std::string &from, const std::string &column) {
        std::vector<std::string> names;
        for (const auto &row : u.ok("SELECT " + column + " FROM information_schema." + from)) names.push_back(text(row[0]));
        std::sort(names.begin(), names.end());
        return names;
    };
    const std::vector<std::string> none, both{"shown", "v_shown"};
    CHECK(shown("tables", "table_name") == none);
    f.ok("GRANT SELECT (id) ON shown TO r_alice");
    CHECK(shown("tables", "table_name") == both);
    CHECK(u.ok("SHOW TABLES").size() == 2U);
    CHECK(shown("views", "table_name") == std::vector<std::string>{"v_shown"});
    CHECK(shown("columns", "column_name") == (std::vector<std::string>{"id", "v"}));
    CHECK(shown("table_constraints", "table_name") == std::vector<std::string>{"shown"});
    CHECK(shown("indexes", "index_name") == (std::vector<std::string>{"shown_both", "shown_both", "shown_v"}));
    CHECK(shown("key_column_usage", "column_name") == std::vector<std::string>{"id"});
    CHECK(f.number("SELECT COUNT(*) FROM information_schema.indexes WHERE index_name = 'shown_both' AND is_unique = TRUE "
                   "AND ((column_name = 'v' AND ordinal_position = 1) OR (column_name = 'id' AND ordinal_position = 2))") == 2);
    f.ok("GRANT SELECT ON child TO r_alice");
    // The foreign key names a table that the user may not see.
    CHECK(shown("key_column_usage", "column_name") == (std::vector<std::string>{"a", "b", "id"}));
    CHECK(f.number("SELECT COUNT(*) FROM information_schema.key_column_usage WHERE table_name = 'child' AND column_name = 'b' "
                   "AND constraint_type = 'FOREIGN KEY' AND referenced_table_name = 'hidden' AND referenced_column_name = 'id' "
                   "AND delete_rule = 'CASCADE'") == 1);
    f.ok("REVOKE SELECT ON child FROM r_alice");
    CHECK(shown("triggers", "trigger_name") == none);
    CHECK(shown("table_statistics", "table_name") == none);
    CHECK(shown("object_dependencies", "object_name") == std::vector<std::string>{"v_shown"});
    CHECK(shown("routines", "routine_name") == none);
    CHECK(shown("sequences", "sequence_name") == none);
    for (const std::string name : {"slow_queries", "metrics", "health", "components", "object_usage", "audit_log"}) {
        u.denied("SELECT * FROM information_schema." + name);
        f.ok("SELECT * FROM information_schema." + name);
    }
    u.denied("SHOW HEALTH");
    f.ok("SHOW HEALTH");

    u.denied("SELECT nextval('s')");
    u.denied("SELECT currval('s')");
    f.ok("GRANT USAGE ON SEQUENCE s TO r_alice");
    CHECK(text(u.ok("SELECT nextval('s')")[0][0]) == "1");
    CHECK(shown("sequences", "sequence_name") == std::vector<std::string>{"s"});
    f.ok("REVOKE USAGE ON SEQUENCE s FROM r_alice");
    u.denied("SELECT nextval('s')");
    f.ok("GRANT EXECUTE ON FUNCTION take TO r_alice");
    CHECK(text(u.ok("SELECT take()")[0][0]) == "2"); // With the rights of its definer
    CHECK(shown("routines", "routine_name") == std::vector<std::string>{"take"});

    // A trigger may number the rows of a table the user can write.
    f.ok("CREATE TABLE numbered (id BIGINT PRIMARY KEY)");
    f.ok("CREATE TABLE log (n BIGINT)");
    f.ok("CREATE TRIGGER num AFTER INSERT ON numbered FOR EACH ROW AS BEGIN "
         "INSERT INTO log SELECT nextval('s'); END");
    f.ok("GRANT INSERT, SELECT ON numbered TO r_alice");
    u.ok("INSERT INTO numbered VALUES (1)");
    CHECK(f.number("SELECT n FROM log") == 3);

    // Dropping a sequence drops its grants.
    f.ok("GRANT USAGE ON SEQUENCE s TO r_alice");
    f.ok("DROP SEQUENCE s");
    f.ok("CREATE SEQUENCE s");
    u.denied("SELECT nextval('s')");
}

} // namespace

void verifier_users(Fixture &f) {
    // Verifiers of "app-password-2026", made with Python's hashlib.
    const std::string first = "SCRAM-SHA-256$100000:AQIDBAUGBwgJCgsMDQ4PEA==$YpncEmBtLormd5CJWbkcx5Y3gmfiDN5yPuOvXrLUKhE=:eG0TkrfYDyYXyHirTaeCKzCUvZvybNUaGbLsazK4Ukk=";
    const std::string second = "SCRAM-SHA-256$100000:AgMEBQYHCAkKCwwNDg8QEQ==$Zv74iG4wMeEkciF0cKL+IpeNJhMMeMoBifWvFHcilBs=:IQyp/HAO1GIyu2cGHhJcGnPFXWpFy7Kf3+uiUND5xsA=";
    f.ok("CREATE USER app VERIFIER '" + first + "'");
    SqlSession session;
    CHECK(f.db.authenticate("app", "app-password-2026", session).ok());
    CHECK(!f.db.authenticate("app", "app-password-2027", session).ok());
    CHECK(f.db.authenticate("app", "app-password-2026", session).ok());
    sql::QueryResult result;
    CHECK(!f.db.execute_sql(session, "CREATE USER other VERIFIER '" + first + "'", result).ok());
    CHECK(!f.db.execute_sql(session, "ALTER USER app VERIFIER '" + second + "'", result).ok());

    // The same salt would keep old sessions of the account alive.
    f.refused("ALTER USER app VERIFIER '" + first + "'");
    f.ok("ALTER USER app VERIFIER '" + second + "'");
    CHECK(!f.db.execute_sql(session, "SELECT 1", result).ok());
    CHECK(f.db.authenticate("app", "app-password-2026", session).ok());

    f.ok("CREATE USER boss AS ADMIN VERIFIER '" + first + "'");
    CHECK(f.db.authenticate("boss", "app-password-2026", session).ok());
    CHECK(f.db.execute_sql(session, "CREATE USER third VERIFIER '" + first + "'", result).ok());

    for (const std::string &wrong : {std::string("x"), std::string("SCRAM-SHA-256$"), first.substr(0, first.size() - 1U),
                                    first + "A", "SCRAM-SHA-256$1000" + first.substr(20U),
                                    "SCRAM-SHA-256$9000000" + first.substr(20U), "SCRAM-SHA-256$+100000" + first.substr(20U)}) {
        f.refused("CREATE USER wrong VERIFIER '" + wrong + "'");
    }
    f.refused("CREATE USER wrong");
    f.refused("CREATE USER wrong VERIFIER ''");
    f.refused("CREATE USER app VERIFIER '" + first + "'");
    CHECK(!f.db.execute_sql(f.admin, "CREATE USER wrong VERIFIER '" + first + "'", result, "a-password-too").ok());
}

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"recursive_name", recursive_name},
                                 {"column_grants", column_grants},
                                 {"labels", labels},
                                 {"row_policies", row_policies},
                                 {"masking", masking},
                                 {"role_and_column_grants", role_and_column_grants},
                                 {"audit_log", audit_log},
                                 {"savepoints", savepoints},
                                 {"catalog_visibility", catalog_visibility},
                                 {"verifier_users", verifier_users}});
}
