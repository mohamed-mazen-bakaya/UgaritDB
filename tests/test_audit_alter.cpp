// ALTER TABLE: other names, other types, and constraints that come and go
#include "audit_server.hpp"
#include "dbtest_sql.hpp"

namespace {

using sql::Value;

std::string lines(const Rows &rows) {
    std::string out;
    for (const auto &row : rows) {
        for (const auto &value : row) out += show(value) + " ";
        out += "\n";
    }
    return out;
}

void same(Server &s, const std::string &query, const std::string &wanted) {
    const auto got = lines(s.ok(query));
    if (got != wanted) std::cerr << query << "\n" << got << "instead of\n" << wanted;
    CHECK(got == wanted);
}

constexpr auto invalid = UGARIT_ERR_INVALID_ARG;
const std::vector<std::string> kinds{"ROW", "COLUMN"};

void rename_table(Fixture &) {
    for (const auto &kind : kinds) {
        Server s;
        s.ok("CREATE SCHEMA app");
        s.ok("CREATE " + kind + " TABLE app.t (id BIGINT PRIMARY KEY, n BIGINT CHECK (n > 0), w TEXT, up BIGINT REFERENCES app.t(id)) PARTITION BY HASH (id) PARTITIONS 3");
        s.ok("CREATE TABLE child (id BIGINT, t_id BIGINT REFERENCES app.t(id) ON DELETE CASCADE)");
        s.ok("CREATE INDEX t_n ON app.t (n)");
        s.ok("CREATE UNIQUE INDEX t_nw ON app.t (n, w)");
        s.ok("INSERT INTO app.t VALUES (1, 10, 'a', NULL), (2, 20, 'b', 1), (3, 30, NULL, 1)");
        s.ok("INSERT INTO child VALUES (1, 2)");
        s.ok("CREATE TABLE log (id BIGINT)");
        s.ok("CREATE TRIGGER tr AFTER INSERT ON app.t FOR EACH ROW LANGUAGE UGARITSCRIPT AS BEGIN INSERT INTO log VALUES (NEW.id); END;");
        {
            sql::QueryResult made;
            CHECK(s.db->execute_sql(s.admin, "CREATE USER reader", made, "ReaderPass-2026!").ok());
        }
        s.ok("CREATE ROLE readers");
        s.ok("GRANT readers TO reader");
        s.ok("GRANT SELECT ON app.t TO readers");
        s.ok("CREATE VIEW v AS SELECT id FROM app.t");
        s.refused("ALTER TABLE app.t RENAME TO u", invalid);
        s.ok("DROP VIEW v");
        s.refused("ALTER TABLE app.t RENAME TO x.u", invalid);
        s.ok("CREATE TABLE app.other (id BIGINT)");
        s.refused("ALTER TABLE app.t RENAME TO other", UGARIT_ERR_ALREADY_EXISTS);
        s.refused("ALTER TABLE app.none RENAME TO u", UGARIT_ERR_NOT_FOUND);
        s.ok("ALTER TABLE app.t RENAME TO u");
        s.refused("SELECT * FROM app.t", UGARIT_ERR_NOT_FOUND);
        same(s, "SELECT * FROM app.u ORDER BY id", "1 10 a NULL \n2 20 b 1 \n3 30 NULL 1 \n");
        same(s, "SELECT id FROM app.u WHERE n = 20", "2 \n");
        s.ok("INSERT INTO app.u VALUES (4, 40, 'd', 3)");
        same(s, "SELECT * FROM log", "4 \n");
        s.refused("INSERT INTO app.u VALUES (5, 50, 'd', 99)", invalid);
        s.refused("INSERT INTO app.u VALUES (5, -1, 'd', 1)", invalid);
        s.refused("INSERT INTO app.u VALUES (5, 40, 'd', 1)", UGARIT_ERR_ALREADY_EXISTS);
        s.refused("INSERT INTO child VALUES (2, 99)", invalid);
        SqlSession reader;
        sql::QueryResult out;
        CHECK(s.db->authenticate("reader", "ReaderPass-2026!", reader).ok());
        CHECK(s.db->execute_sql(reader, "SELECT count(*) FROM app.u", out).ok() && out.rows == Rows{{std::int64_t{4}}});
        s.good("app.u");
        s.ok("DELETE FROM app.u WHERE id = 2");
        same(s, "SELECT count(*) FROM child", "0 \n");
        s.restart(false);
        same(s, "SELECT id FROM app.u ORDER BY id", "1 \n3 \n4 \n");
        // The old name is free again.
        s.ok("CREATE TABLE app.t (id BIGINT)");
        same(s, "SELECT count(*) FROM app.t", "0 \n");
        s.good("app.u");
    }
}

void rename_column(Fixture &) {
    for (const auto &kind : kinds) {
        Server s;
        s.ok("CREATE " + kind + " TABLE t (id BIGINT PRIMARY KEY, day BIGINT NOT NULL CHECK (day > 0 AND \"day\" < 100), w TEXT DEFAULT 'none', CHECK (day <> id), CHECK (length(w) < 9)) PARTITION BY RANGE (day)");
        s.ok("CREATE TABLE t_1 PARTITION OF t FOR VALUES FROM (0) TO (50)");
        s.ok("CREATE TABLE t_2 PARTITION OF t FOR VALUES FROM (50) TO (200)");
        s.ok("CREATE TABLE child (id BIGINT, t_id BIGINT REFERENCES t(id))");
        s.ok("CREATE INDEX by_day ON t (day)");
        s.ok("CREATE INDEX by_both ON t (w, day)");
        s.ok("INSERT INTO t VALUES (1, 10, 'x'), (2, 60, 'y')");
        s.ok("CREATE ROLE clerk");
        s.ok("GRANT SELECT (id, day) ON t TO clerk");
        s.ok("CREATE VIEW v AS SELECT w FROM t");
        s.refused("ALTER TABLE t RENAME w TO word", invalid);
        s.refused("ALTER TABLE t RENAME COLUMN day TO w", UGARIT_ERR_ALREADY_EXISTS);
        s.refused("ALTER TABLE t RENAME COLUMN none TO x", UGARIT_ERR_NOT_FOUND);
        s.ok("ALTER TABLE t RENAME COLUMN day TO \"The Day\"");
        s.ok("ALTER TABLE t RENAME id TO number");
        s.refused("SELECT day FROM t", UGARIT_ERR_NOT_FOUND);
        same(s, "SELECT * FROM t ORDER BY number", "1 10 x \n2 60 y \n");
        same(s, "SELECT number FROM t WHERE \"The Day\" = 60", "2 \n");
        same(s, "SELECT * FROM v ORDER BY 1", "x \ny \n");
        s.refused("INSERT INTO t VALUES (3, 100, 'z')", invalid);
        s.refused("INSERT INTO t VALUES (3, 3, 'z')", invalid);
        s.ok("INSERT INTO t VALUES (3, 30, 'z')");
        s.ok("INSERT INTO child VALUES (1, 3)");
        s.refused("INSERT INTO child VALUES (1, 4)", invalid);
        same(s, "SELECT count(*) FROM information_schema.partitions WHERE table_name = 't'", "2 \n");
        s.good("t");
        s.restart(true);
        s.refused("ALTER TABLE t DROP PARTITION t_1", invalid); // The child needs a row of it.
        s.ok("DELETE FROM child");
        s.ok("ALTER TABLE t DROP PARTITION t_1");
        same(s, "SELECT number FROM t", "2 \n");
    }
}

void types(Fixture &) {
    for (const auto &kind : kinds) {
        Server s;
        s.ok("CREATE " + kind + " TABLE t (id BIGINT PRIMARY KEY, a TEXT, b BIGINT DEFAULT 5, c DOUBLE NOT NULL, d TIMESTAMP, e TEXT)");
        s.ok("CREATE INDEX t_b ON t (b)");
        s.ok("INSERT INTO t VALUES (1, '12', 7, 1.25, '2026-05-01 10:00:00', '{\"a\": 1}'), (2, NULL, NULL, 2.499, NULL, NULL), (3, '-3', 9, 0, '2026-05-02 00:00:00', '[]')");
        s.ok("ALTER TABLE t ALTER COLUMN a TYPE BIGINT");
        s.ok("ALTER TABLE t ALTER b SET DATA TYPE TEXT");
        s.ok("ALTER TABLE t ALTER COLUMN c TYPE DECIMAL(8,2)");
        s.ok("ALTER TABLE t ALTER COLUMN d TYPE DATE");
        s.ok("ALTER TABLE t ALTER COLUMN e TYPE JSON");
        same(s, "SELECT * FROM t ORDER BY id", "1 12 7 1.25 2026-05-01 {\"a\":1} \n2 NULL NULL 2.50 NULL NULL \n3 -3 9 0.00 2026-05-02 [] \n");
        same(s, "SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 't' ORDER BY ordinal_position", "id BIGINT \na BIGINT \nb TEXT \nc DECIMAL(8,2) \nd DATE \ne JSON \n");
        s.ok("INSERT INTO t (id, a, c) VALUES (4, 4, '4.00')");
        same(s, "SELECT b, a + 1 FROM t WHERE id = 4", "5 5 \n");
        same(s, "SELECT id FROM t WHERE b = '9'", "3 \n");
        s.ok("ALTER TABLE t ALTER COLUMN a TYPE TEXT USING concat('no ', a, ' of ', id)");
        same(s, "SELECT a FROM t WHERE id = 1", "no 12 of 1 \n");
        s.refused("ALTER TABLE t ALTER COLUMN a TYPE BIGINT", invalid);
        s.refused("ALTER TABLE t ALTER COLUMN id TYPE TEXT", invalid);
        s.refused("ALTER TABLE t ALTER COLUMN c TYPE BIGINT USING NULL", invalid);
        s.refused("ALTER TABLE t ALTER COLUMN none TYPE BIGINT", UGARIT_ERR_NOT_FOUND);
        s.ok("ALTER TABLE t ADD CHECK (length(a) > 5)");
        s.refused("ALTER TABLE t ALTER COLUMN a TYPE TEXT USING 'x'", invalid);
        same(s, "SELECT a FROM t WHERE id = 1", "no 12 of 1 \n");
        s.good("t");
        s.restart(true);
        same(s, "SELECT count(*), sum(c) FROM t", "4 7.75 \n");
    }
}

void rules(Fixture &) {
    for (const auto &kind : kinds) {
        Server s;
        s.ok("CREATE " + kind + " TABLE p (id BIGINT PRIMARY KEY, n BIGINT)");
        s.ok("CREATE " + kind + " TABLE t (id BIGINT, n BIGINT, w TEXT, CONSTRAINT small CHECK (n < 100))");
        s.ok("INSERT INTO p VALUES (1, 1), (2, 2)");
        s.ok("INSERT INTO t VALUES (1, 1, 'a'), (2, 2, NULL), (3, 2, 'c')");
        s.ok("ALTER TABLE t ALTER COLUMN w SET DEFAULT 'new'");
        s.ok("INSERT INTO t (id, n) VALUES (4, 1)");
        s.ok("ALTER TABLE t ALTER COLUMN w DROP DEFAULT");
        s.ok("INSERT INTO t (id, n) VALUES (5, 1)");
        same(s, "SELECT w FROM t WHERE id > 3 ORDER BY id", "new \nNULL \n");
        s.refused("ALTER TABLE t ALTER COLUMN n SET DEFAULT 'text'", invalid);
        s.refused("ALTER TABLE t ALTER COLUMN w SET NOT NULL", invalid);
        s.ok("UPDATE t SET w = 'x' WHERE w IS NULL");
        s.ok("ALTER TABLE t ALTER COLUMN w SET NOT NULL");
        s.refused("INSERT INTO t (id, n) VALUES (6, 1)", invalid);
        s.ok("ALTER TABLE t ALTER COLUMN w DROP NOT NULL");
        s.ok("INSERT INTO t (id, n) VALUES (6, 1)");

        s.refused("INSERT INTO t VALUES (7, 100, 'x')", invalid);
        s.refused("ALTER TABLE t ADD CONSTRAINT small CHECK (n > 0)", UGARIT_ERR_ALREADY_EXISTS);
        s.refused("ALTER TABLE t ADD CONSTRAINT more CHECK (n > 1)", invalid);
        s.refused("ALTER TABLE t ADD CHECK (none > 1)", UGARIT_ERR_NOT_FOUND);
        s.ok("ALTER TABLE t ADD CONSTRAINT more CHECK (n > 0)");
        s.refused("INSERT INTO t VALUES (7, 0, 'x')", invalid);
        s.ok("ALTER TABLE t RENAME CONSTRAINT more TO positive");
        same(s, "SELECT constraint_name, detail FROM information_schema.table_constraints WHERE table_name = 't' ORDER BY 1", "positive n > 0 \nsmall n < 100 \n");
        s.ok("ALTER TABLE t DROP CONSTRAINT positive");
        s.ok("ALTER TABLE t DROP CONSTRAINT small");
        s.refused("ALTER TABLE t DROP CONSTRAINT small", UGARIT_ERR_NOT_FOUND);
        s.ok("ALTER TABLE t DROP CONSTRAINT IF EXISTS small");
        s.ok("INSERT INTO t VALUES (7, 100, 'x')");

        s.refused("ALTER TABLE t ADD CONSTRAINT parent FOREIGN KEY (n) REFERENCES p (id)", invalid);
        s.ok("DELETE FROM t WHERE id = 7");
        s.refused("ALTER TABLE t ADD FOREIGN KEY (w) REFERENCES p", invalid);
        s.ok("ALTER TABLE t ADD CONSTRAINT parent FOREIGN KEY (n) REFERENCES p ON DELETE CASCADE");
        s.refused("INSERT INTO t VALUES (7, 3, 'x')", invalid);
        s.refused("ALTER TABLE t ALTER COLUMN n TYPE TEXT", invalid);
        s.ok("DELETE FROM p WHERE id = 2");
        same(s, "SELECT count(*) FROM t", "4 \n");
        s.ok("ALTER TABLE t DROP CONSTRAINT parent");
        s.ok("INSERT INTO t VALUES (7, 3, 'x')");

        s.refused("ALTER TABLE t ADD CONSTRAINT one UNIQUE (n)", UGARIT_ERR_ALREADY_EXISTS);
        s.ok("ALTER TABLE t ADD CONSTRAINT one UNIQUE (n, id)");
        s.refused("INSERT INTO t VALUES (7, 3, 'y')", UGARIT_ERR_ALREADY_EXISTS);
        s.ok("ALTER TABLE t DROP CONSTRAINT one");
        s.ok("INSERT INTO t VALUES (7, 3, 'y')");

        s.refused("ALTER TABLE t ADD PRIMARY KEY (id)", invalid);
        s.ok("DELETE FROM t WHERE w = 'y'");
        s.ok("ALTER TABLE t ADD PRIMARY KEY (id)");
        s.refused("ALTER TABLE t ADD PRIMARY KEY (n)", invalid);
        s.refused("INSERT INTO t VALUES (7, 3, 'z')", UGARIT_ERR_ALREADY_EXISTS);
        s.refused("INSERT INTO t VALUES (NULL, 3, 'z')", invalid);
        s.refused("ALTER TABLE t ALTER COLUMN id DROP NOT NULL", invalid);
        s.ok("CREATE TABLE child (t_id BIGINT REFERENCES t)");
        s.refused("INSERT INTO child VALUES (99)", invalid);
        s.good("t");
        s.restart(false);
        s.refused("INSERT INTO t VALUES (7, 3, 'z')", UGARIT_ERR_ALREADY_EXISTS);
    }
    // In a transaction, everything or nothing changes.
    Server s;
    s.ok("CREATE TABLE t (id BIGINT PRIMARY KEY, n BIGINT)");
    s.ok("INSERT INTO t VALUES (1, 1)");
    s.ok("BEGIN");
    s.ok("ALTER TABLE t RENAME TO u");
    s.ok("ALTER TABLE u RENAME n TO m");
    s.ok("INSERT INTO u VALUES (2, 2)");
    s.ok("ROLLBACK");
    same(s, "SELECT id, n FROM t", "1 1 \n");
}

void dbtest(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    const auto before = lines(s.ok("SELECT * FROM sales.languages ORDER BY code"));
    s.ok("ALTER TABLE sales.languages RENAME TO tongues");
    s.ok("ALTER TABLE sales.tongues RENAME COLUMN own_name TO endonym");
    s.ok("ALTER TABLE sales.tongues ALTER COLUMN place TYPE DECIMAL(4,1)");
    s.ok("ALTER TABLE sales.tongues ALTER COLUMN place TYPE BIGINT");
    CHECK(lines(s.ok("SELECT * FROM sales.tongues ORDER BY code")) == before);
    s.refused("INSERT INTO sales.product_names VALUES (1, 'xx', 'x')", invalid);
    s.good("sales.tongues");
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"rename_table", rename_table}, {"rename_column", rename_column}, {"types", types}, {"rules", rules}, {"dbtest", dbtest}});
}
