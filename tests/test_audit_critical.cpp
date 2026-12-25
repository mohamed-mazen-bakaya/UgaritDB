// Regression tests for the critical findings of the 1.0.0 audit.
#include "audit_fixture.hpp"
#include "../src/cpp/recursion_guard.hpp"

namespace {

std::string repeated(std::string_view first, std::string_view next, std::size_t count) {
    std::string out(first);
    for (std::size_t i = 1; i < count; ++i) out += next;
    return out;
}

void null_cascade(Fixture &f) {
    for (const std::string kind : {"ROW", "COLUMN"}) {
        const std::string p = "p_" + kind, c = "c_" + kind;
        f.ok("CREATE " + kind + " TABLE " + p + " (id BIGINT PRIMARY KEY, code BIGINT)");
        f.ok("CREATE " + kind + " TABLE " + c + " (id BIGINT PRIMARY KEY, pcode BIGINT, "
             "FOREIGN KEY (pcode) REFERENCES " + p + " (code) ON DELETE CASCADE)");
        f.ok("INSERT INTO " + p + " VALUES (1, NULL), (2, 20), (3, 30)");
        f.ok("INSERT INTO " + c + " VALUES (1, NULL), (2, NULL), (3, 20), (4, 30)");
        f.ok("DELETE FROM " + p + " WHERE id = 1");
        CHECK(f.number("SELECT COUNT(*) FROM " + c) == 4);
        f.ok("DELETE FROM " + p + " WHERE id = 2");
        CHECK(f.number("SELECT COUNT(*) FROM " + c) == 3);
        CHECK(f.number("SELECT COUNT(*) FROM " + c + " WHERE pcode IS NULL") == 2);
        f.ok("DELETE FROM " + p);
        CHECK(f.number("SELECT COUNT(*) FROM " + c) == 2);

        // RESTRICT: a NULL parent value blocks nothing.
        const std::string rp = "rp_" + kind, rc = "rc_" + kind;
        f.ok("CREATE " + kind + " TABLE " + rp + " (id BIGINT PRIMARY KEY, code BIGINT)");
        f.ok("CREATE " + kind + " TABLE " + rc + " (id BIGINT PRIMARY KEY, pcode BIGINT, "
             "FOREIGN KEY (pcode) REFERENCES " + rp + " (code))");
        f.ok("INSERT INTO " + rp + " VALUES (1, NULL), (2, 20)");
        f.ok("INSERT INTO " + rc + " VALUES (1, NULL), (2, 20)");
        f.ok("DELETE FROM " + rp + " WHERE id = 1");
        f.refused("DELETE FROM " + rp + " WHERE id = 2");
    }

    // One NULL part is enough for a composite reference to refer to nothing.
    f.ok("CREATE ROW TABLE p2 (id BIGINT PRIMARY KEY, a BIGINT, b BIGINT)");
    f.ok("CREATE ROW TABLE c2 (id BIGINT PRIMARY KEY, a BIGINT, b BIGINT, "
         "FOREIGN KEY (a, b) REFERENCES p2 (a, b) ON DELETE CASCADE)");
    f.ok("INSERT INTO p2 VALUES (1, 7, NULL), (2, 7, 8)");
    f.ok("INSERT INTO c2 VALUES (1, 7, NULL), (2, 7, 8)");
    f.ok("DELETE FROM p2 WHERE id = 1");
    CHECK(f.number("SELECT COUNT(*) FROM c2") == 2);
    f.ok("DELETE FROM p2 WHERE id = 2");
    CHECK(f.number("SELECT id FROM c2") == 1);
}

void drop_dependencies(Fixture &f) {
    f.ok("CREATE TABLE a (id BIGINT PRIMARY KEY)");
    f.ok("CREATE TABLE b (id BIGINT PRIMARY KEY, a BIGINT, note TEXT)");
    f.ok("CREATE VIEW unrelated AS SELECT id, a, 'a' AS tag FROM b WHERE note = 'a'");
    f.ok("CREATE VIEW cte_only AS WITH a AS (SELECT id FROM b) SELECT id FROM a");
    f.ok("CREATE VIEW direct AS SELECT id FROM a");
    f.ok("CREATE VIEW nested AS SELECT id FROM b WHERE id IN (SELECT id FROM a)");
    f.ok("CREATE VIEW joined AS SELECT b.id FROM b JOIN a ON a.id = b.a");
    f.ok("CREATE VIEW on_top AS SELECT id FROM direct");

    std::size_t listed = 0;
    for (const auto &row : f.ok("SELECT object_name, depends_on_table FROM "
                                "information_schema.object_dependencies").rows) {
        if (std::get<std::string>(row[1]) != "a") continue;
        const auto &name = std::get<std::string>(row[0]);
        CHECK(name == "direct" || name == "nested" || name == "joined");
        ++listed;
    }
    CHECK(listed == 3U);

    f.refused("DROP TABLE a");
    CHECK(f.has_view("direct"));
    f.ok("DROP TABLE a CASCADE");
    CHECK(f.has_view("unrelated"));
    CHECK(f.has_view("cte_only"));
    CHECK(!f.has_view("direct"));
    CHECK(!f.has_view("nested"));
    CHECK(!f.has_view("joined"));
    CHECK(!f.has_view("on_top"));
    f.ok("SELECT * FROM unrelated");
    f.ok("SELECT * FROM cte_only");

    // An unrelated table can be dropped without CASCADE.
    f.ok("CREATE TABLE no (id BIGINT PRIMARY KEY)");
    f.ok("DROP TABLE no");

    f.ok("CREATE MATERIALIZED VIEW s AS SELECT id FROM b");
    f.ok("CREATE VIEW monthly AS SELECT id, note AS sales FROM b");
    f.ok("DROP MATERIALIZED VIEW s");
    CHECK(f.has_view("monthly"));

    // A view that really reads the materialized view is not removed silently.
    f.ok("CREATE MATERIALIZED VIEW s AS SELECT id FROM b");
    f.ok("CREATE VIEW reads_s AS SELECT id FROM s");
    f.refused("DROP MATERIALIZED VIEW s");
    CHECK(f.has_view("reads_s"));
    f.ok("CREATE OR REPLACE MATERIALIZED VIEW s AS SELECT id FROM b WHERE id > 0");
    CHECK(f.has_view("reads_s"));
    f.ok("SELECT * FROM reads_s");
    f.ok("DROP MATERIALIZED VIEW s CASCADE");
    CHECK(!f.has_view("reads_s"));
    CHECK(f.has_view("monthly"));
}

void bigint_overflow(Fixture &f) {
    const std::string low = "(-9223372036854775807 - 1)";
    f.refused("SELECT " + low + " / -1");
    f.refused("SELECT " + low + " % -1");
    f.refused("SELECT mod(" + low + ", -1)");
    f.refused("SELECT abs(" + low + ")");
    f.refused("SELECT -(" + low + ")");
    f.refused("SELECT 9223372036854775807 + 1");
    f.refused("SELECT " + low + " - 1");
    f.refused("SELECT 9223372036854775807 * 2");
    f.refused("SELECT " + low + " * -1");
    f.refused("SELECT -1 * " + low);
    f.refused("SELECT CAST(1e30 AS BIGINT)");
    CHECK(f.number("SELECT " + low + " / 1") == INT64_MIN);
    CHECK(f.number("SELECT 9223372036854775806 + 1") == INT64_MAX);
    CHECK(f.number("SELECT 4611686018427387904 * -2") == INT64_MIN);
    CHECK(f.number("SELECT -3037000499 * 3037000499") == -9223372030926249001);

    for (const std::string kind : {"ROW", "COLUMN"}) {
        const std::string t = "n_" + kind;
        f.ok("CREATE " + kind + " TABLE " + t + " (id BIGINT PRIMARY KEY, v BIGINT, d BIGINT)");
        f.ok("INSERT INTO " + t + " VALUES (1, -9223372036854775808, -1)");
        for (const char *expr : {"v / d", "v % d", "mod(v, d)", "abs(v)", "-v", "v * d", "v + d", "v - 1"}) {
            f.refused("SELECT " + std::string(expr) + " FROM " + t);
            f.refused("SELECT id FROM " + t + " WHERE " + expr + " > 0");
            f.refused("UPDATE " + t + " SET v = " + expr + " WHERE id = 1");
        }
        CHECK(f.number("SELECT v FROM " + t) == INT64_MIN);

        const std::string s = "s_" + kind;
        f.ok("CREATE " + kind + " TABLE " + s + " (id BIGINT PRIMARY KEY, v BIGINT)");
        f.ok("INSERT INTO " + s + " VALUES (1, 9223372036854775807), (2, 1), (3, -1)");
        // The total fits even though a partial total does not.
        CHECK(f.number("SELECT SUM(v) FROM " + s) == INT64_MAX);
        f.ok("SELECT AVG(v) FROM " + s);
        f.refused("SELECT SUM(v) FROM " + s + " WHERE id < 3");
        f.refused("SELECT SUM(v) OVER (ORDER BY id) FROM " + s);
        f.ok("SELECT SUM(v) OVER () FROM " + s);
    }

    f.ok("CREATE FUNCTION calc(a BIGINT, b BIGINT, op BIGINT) RETURNS BIGINT LANGUAGE UGARITSCRIPT AS BEGIN "
         "IF :op = 1 THEN RETURN :a / :b; END IF; "
         "IF :op = 2 THEN RETURN :a % :b; END IF; "
         "IF :op = 3 THEN RETURN mod(:a, :b); END IF; "
         "IF :op = 4 THEN RETURN :a * :b; END IF; "
         "IF :op = 5 THEN RETURN :a + :b; END IF; "
         "RETURN :a - 1; END");
    for (const char *op : {"1", "2", "3", "4", "5", "6"}) {
        f.refused("SELECT calc(" + low + ", -1, " + op + ")");
    }
    CHECK(f.number("SELECT calc(-7, 2, 1)") == -3);
}

void prepared_recursion(Fixture &f) {
    f.refused("PREPARE p AS EXECUTE p");
    f.refused("PREPARE p AS /* comment */ execute p;");
    f.refused("PREPARE p AS PREPARE p AS SELECT 1");
    f.ok("PREPARE a AS SELECT $1");
    f.refused("PREPARE b AS EXECUTE a (1)");
    CHECK(f.number("EXECUTE a (41)") == 41);
    CHECK(f.number("EXECUTE a (42)") == 42);
}

void deep_expression(Fixture &f) {
    constexpr std::size_t huge = 200000U;
    constexpr std::size_t tall = ugarit::dbms::max_expression_height - 1U; // Terms that still fit
    constexpr std::size_t most = ugarit::dbms::max_expression_height * 7U / 10U;
    f.refused("SELECT " + repeated("1", "+1", huge));
    f.refused("SELECT " + repeated("1", "*1", huge));
    f.refused("SELECT " + repeated("'a'", "||'a'", huge));
    f.refused("SELECT 1 WHERE " + repeated("1", " AND 1", huge / 2));
    f.ok("CREATE TABLE t (id BIGINT PRIMARY KEY, v TEXT)");
    f.ok("INSERT INTO t VALUES (1, 'x')");
    f.refused("SELECT id FROM t WHERE " + repeated("id=1", " AND id=1", huge / 2));
    f.refused("SELECT id FROM t WHERE " + repeated("id=1", " OR id=2", huge / 2));
    f.refused("DELETE FROM t WHERE " + repeated("id=1", " OR id=2", huge / 2));
    f.refused("UPDATE t SET id = " + repeated("id", "+1", huge));
    f.refused("SELECT " + std::string(huge, '(') + "1" + std::string(huge, ')'));
    f.refused("SELECT " + repeated("- ", "- ", huge) + "1");
    f.refused("SELECT id FROM t WHERE " + repeated("NOT ", "NOT ", huge) + "TRUE");
    CHECK(f.number("SELECT COUNT(*) FROM t") == 1);

    // Everyday long statements still run, also at the limit and in a subquery.
    CHECK(f.number("SELECT " + repeated("1", "+1", tall)) == static_cast<std::int64_t>(tall));
    CHECK(f.number("SELECT " + repeated("id", "+1", tall) + " FROM t") == static_cast<std::int64_t>(tall));
    f.ok("SELECT id FROM t WHERE " + repeated("id=1", " OR id=2", most));
    f.ok("SELECT id FROM t WHERE id IN (SELECT id FROM t WHERE " + repeated("id=1", " OR id=2", most) + ")");
    f.ok("SELECT id FROM t WHERE id IN (" + repeated("1", ",2", huge / 4) + ")");
    f.refused("SELECT " + repeated("1", "+1", most) + " + (SELECT " + repeated("1", "+1", most) + ")" +
              repeated("+1", "+1", most));

    // A long UNION is a list, not a tree.
    CHECK(f.ok(repeated("SELECT 1", " UNION SELECT 1", 5000)).rows.size() == 1U);
    CHECK(f.ok(repeated("SELECT 1", " UNION ALL SELECT 1", 5000)).rows.size() == 5000U);

    // Correlated subqueries and views add up at run time.
    std::string chain = "SELECT id FROM t WHERE " + repeated("id=2", " OR id=2", most) + " OR id=1";
    f.ok("CREATE VIEW deep0 AS " + chain);
    for (int i = 1; i < 8; ++i) {
        f.ok("CREATE VIEW deep" + std::to_string(i) + " AS SELECT id FROM t WHERE EXISTS (SELECT id FROM deep" +
             std::to_string(i - 1) + ") OR " + repeated("id=2", " OR id=2", most));
    }
    sql::QueryResult ignored;
    (void)f.db.execute_sql(f.admin, "SELECT id FROM deep7", ignored);
    CHECK(f.ok("SELECT 1").rows.size() == 1U);

    const auto body = [&](const std::string &expr) {
        return "CREATE OR REPLACE FUNCTION g(x BIGINT) RETURNS BIGINT LANGUAGE UGARITSCRIPT AS BEGIN RETURN " +
               expr + "; END";
    };
    sql::QueryResult result;
    for (const auto &expr : {repeated("1", "+1", huge), std::string(huge, '(') + "1" + std::string(huge, ')'),
                             repeated("- ", "- ", huge) + "1", repeated("NOT ", "NOT ", huge) + "TRUE"}) {
        f.ok(body(expr));
        f.refused("SELECT g(1)");
    }
    f.ok(body(repeated("1", "+1", tall)));
    CHECK(f.number("SELECT g(1)") == static_cast<std::int64_t>(tall));
}

void runaway_recursion(Fixture &f) {
    f.ok("CREATE TABLE t (id BIGINT PRIMARY KEY)");
    f.ok("INSERT INTO t VALUES (1)");
    // A function that reaches itself through a SQL statement.
    f.ok("CREATE FUNCTION loop_sql(x BIGINT) RETURNS BIGINT LANGUAGE UGARITSCRIPT AS BEGIN "
         "DECLARE r BIGINT; SELECT loop_sql(:x) INTO r FROM t; RETURN :r; END");
    f.refused("SELECT loop_sql(1)");
    // A trigger that fires itself.
    f.ok("CREATE TABLE grow (id BIGINT PRIMARY KEY)");
    f.ok("CREATE TRIGGER again AFTER INSERT ON grow FOR EACH ROW AS BEGIN "
         "INSERT INTO grow SELECT MAX(id) + 1 FROM grow; END");
    f.refused("INSERT INTO grow VALUES (1)");
    CHECK(f.number("SELECT COUNT(*) FROM grow") == 0);
    // A view replaced by one that reads itself.
    f.ok("CREATE VIEW v AS SELECT id FROM t");
    sql::QueryResult result;
    if (f.db.execute_sql(f.admin, "CREATE OR REPLACE VIEW v AS SELECT id FROM v", result).ok()) {
        f.refused("SELECT id FROM v");
        f.refused("SELECT id FROM t WHERE id IN (SELECT id FROM v)");
        f.ok("DROP VIEW v");
    }
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"null_cascade", null_cascade},
                                 {"drop_dependencies", drop_dependencies},
                                 {"bigint_overflow", bigint_overflow},
                                 {"prepared_recursion", prepared_recursion},
                                 {"deep_expression", deep_expression},
                                 {"runaway_recursion", runaway_recursion}});
}
