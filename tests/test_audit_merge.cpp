// INSERT ... ON CONFLICT and MERGE: change the rows that are there and add the others
#include "audit_server.hpp"
#include "dbtest_sql.hpp"

#include <map>
#include <random>
#include <thread>

namespace {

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

void changes(Server &s, const std::string &statement, std::size_t count) {
    sql::QueryResult result;
    const auto status = s.run(statement, result);
    if (!status.ok() || result.affected_rows != count) std::cerr << statement.substr(0U, 300U) << "\n  -> " << status.format() << " " << result.affected_rows << " rows\n";
    CHECK(status.ok() && result.affected_rows == count);
}

constexpr auto invalid = UGARIT_ERR_INVALID_ARG;
constexpr auto denied = UGARIT_ERR_PERMISSION_DENIED;
const std::vector<std::string> kinds{"ROW", "COLUMN"};

SqlSession user(Server &s, const std::string &name, const std::string &role) {
    sql::QueryResult made;
    CHECK(s.db->execute_sql(s.admin, "CREATE USER " + name, made, "ReaderPass-2026!").ok());
    s.ok("GRANT " + role + " TO " + name);
    SqlSession session;
    CHECK(s.db->authenticate(name, "ReaderPass-2026!", session).ok());
    return session;
}

ugarit_status_t code(Server &s, SqlSession &session, const std::string &statement) {
    sql::QueryResult result;
    const auto status = s.db->execute_sql(session, statement, result);
    if (!status.ok()) std::cerr << statement << "\n  -> " << status.format() << "\n";
    return status.code;
}

void conflict(Fixture &) {
    for (const auto &kind : kinds) {
        Server s;
        s.ok("CREATE " + kind + " TABLE t (id BIGINT PRIMARY KEY, code TEXT, a BIGINT, b BIGINT, n BIGINT NOT NULL DEFAULT 7, price DECIMAL(10,2))");
        s.ok("CREATE UNIQUE INDEX t_code ON t (code)");
        s.ok("CREATE UNIQUE INDEX t_ab ON t (a, b)");
        s.ok("INSERT INTO t VALUES (1, 'one', 1, 1, 10, '1.50'), (2, 'two', 1, 2, 20, '2.50')");
        // Without columns every key counts, and NULL is never equal
        changes(s, "INSERT INTO t (id, code, a, b) VALUES (1, 'x', 9, 9), (3, 'two', 8, 8), (4, 'four', 1, 2), (5, NULL, 1, NULL), (6, NULL, 1, NULL) ON CONFLICT DO NOTHING", 2);
        same(s, "SELECT * FROM t ORDER BY id", "1 one 1 1 10 1.50 \n2 two 1 2 20 2.50 \n5 NULL 1 NULL 7 NULL \n6 NULL 1 NULL 7 NULL \n");
        // Of two new rows with the same key the first one stays
        changes(s, "INSERT INTO t (id, code) VALUES (7, 'first'), (7, 'second') ON CONFLICT (id) DO NOTHING", 1);
        same(s, "SELECT code FROM t WHERE id = 7", "first \n");
        s.refused("INSERT INTO t (id, code) VALUES (8, 'a'), (8, 'b') ON CONFLICT (id) DO UPDATE SET code = excluded.code", invalid);
        // The named key counts, and the others give their error
        s.refused("INSERT INTO t (id, code) VALUES (9, 'one') ON CONFLICT (id) DO NOTHING", UGARIT_ERR_ALREADY_EXISTS);
        changes(s, "INSERT INTO t (id, n, price) VALUES (1, 5, '9.99'), (9, 1, '0.10') ON CONFLICT (id) DO UPDATE SET n = t.n + excluded.n, price = excluded.price", 2);
        same(s, "SELECT id, code, n, price FROM t WHERE id IN (1, 9) ORDER BY id", "1 one 15 9.99 \n9 NULL 1 0.10 \n");
        changes(s, "INSERT INTO t (id, a, b, n) VALUES (50, 1, 2, 3) ON CONFLICT (b, a) DO UPDATE SET n = excluded.n WHERE t.n > excluded.n", 1);
        changes(s, "INSERT INTO t (id, a, b, n) VALUES (50, 1, 2, 3) ON CONFLICT (a, b) DO UPDATE SET n = excluded.n WHERE t.n > excluded.n", 0);
        same(s, "SELECT id, n FROM t WHERE a = 1 AND b = 2", "2 3 \n");
        // The defaults are part of the new row
        changes(s, "INSERT INTO t (id) VALUES (2) ON CONFLICT (id) DO UPDATE SET n = excluded.n, code = 'zwei'", 1);
        same(s, "SELECT code, n FROM t WHERE id = 2", "zwei 7 \n");
        // Of a query, which can read the same table
        changes(s, "INSERT INTO t (id, n) SELECT id + 1, n FROM t WHERE id IN (1, 9) ON CONFLICT (id) DO UPDATE SET n = excluded.n * 100", 2);
        same(s, "SELECT id, n FROM t WHERE id IN (2, 10) ORDER BY id", "2 1500 \n10 1 \n");
        // Another key
        changes(s, "INSERT INTO t (id) VALUES (10) ON CONFLICT (id) DO UPDATE SET id = 11", 1);
        same(s, "SELECT id FROM t WHERE id >= 10", "11 \n");
        s.refused("INSERT INTO t (id) VALUES (1) ON CONFLICT (n) DO NOTHING", invalid);
        s.refused("INSERT INTO t (id) VALUES (1) ON CONFLICT (a) DO NOTHING", invalid);
        s.refused("INSERT INTO t (id) VALUES (1) ON CONFLICT DO UPDATE SET n = 1", invalid);
        s.refused("INSERT INTO t (id) VALUES (1) ON CONFLICT (id) DO UPDATE SET n = 1, n = 2", invalid);
        s.refused("INSERT INTO t (id) VALUES (1) ON CONFLICT (id) DO UPDATE SET nothing = 1", UGARIT_ERR_NOT_FOUND);
        s.refused("INSERT INTO t (id, n) VALUES (1) ON CONFLICT (id) DO NOTHING", invalid);
        s.good("t");
        // Many rows are found with one reading of the table
        s.ok("CREATE " + kind + " TABLE many (id BIGINT PRIMARY KEY, n BIGINT)");
        std::string values;
        for (int i = 0; i < 1000; ++i) values += (i == 0 ? "(" : ", (") + std::to_string(i) + ", 1)";
        changes(s, "INSERT INTO many VALUES " + values + " ON CONFLICT (id) DO NOTHING", 1000);
        changes(s, "INSERT INTO many VALUES " + values + ", (1000, 1) ON CONFLICT (id) DO UPDATE SET n = many.n + excluded.n", 1001);
        same(s, "SELECT COUNT(*), SUM(n) FROM many", "1001 2001 \n");
        s.good("many");
        s.restart(false);
        same(s, "SELECT COUNT(*), SUM(n) FROM many", "1001 2001 \n");
        // In a schema: the bare name is the row that is there
        s.ok("CREATE SCHEMA app");
        s.ok("CREATE " + kind + " TABLE app.k (id TEXT PRIMARY KEY, n BIGINT)");
        s.ok("INSERT INTO app.k VALUES ('a', 1)");
        s.ok("INSERT INTO app.k VALUES ('a', 1) ON CONFLICT (id) DO UPDATE SET n = k.n + 1");
        same(s, "SELECT * FROM app.k", "a 2 \n");
        // A table without a key takes every row
        s.ok("CREATE " + kind + " TABLE plain (n BIGINT)");
        changes(s, "INSERT INTO plain VALUES (1), (1) ON CONFLICT DO NOTHING", 2);
    }
}

void merge(Fixture &) {
    for (const auto &kind : kinds) {
        Server s;
        s.ok("CREATE " + kind + " TABLE t (id BIGINT PRIMARY KEY, name TEXT, n BIGINT DEFAULT 7, day DATE)");
        s.ok("CREATE TABLE src (id BIGINT, name TEXT, n BIGINT, op TEXT)");
        s.ok("INSERT INTO t VALUES (1, 'a', 1, '2026-01-01'), (2, 'b', 2, NULL), (3, 'c', 3, NULL), (4, 'd', 4, NULL)");
        s.ok("INSERT INTO src VALUES (1, 'A', 10, 'u'), (2, NULL, NULL, 'd'), (3, 'C', 30, '-'), (5, 'E', 50, 'u'), (6, 'F', 60, 'x'), (NULL, 'G', 70, 'x')");
        const std::string statement = "MERGE INTO t AS p USING src AS q ON p.id = q.id WHEN MATCHED AND q.op = 'd' THEN DELETE "
                                      "WHEN MATCHED AND q.op = 'u' THEN UPDATE SET name = q.name, n = p.n + q.n WHEN NOT MATCHED AND q.op = 'u' THEN INSERT (id, name) VALUES (q.id, lower(q.name)) "
                                      "WHEN NOT MATCHED BY TARGET AND q.id IS NOT NULL THEN INSERT VALUES (q.id, q.name, q.n * 2, '2026-02-03')";
        changes(s, statement, 4);
        same(s, "SELECT * FROM t ORDER BY id", "1 A 11 2026-01-01 \n3 c 3 NULL \n4 d 4 NULL \n5 e 7 NULL \n6 F 120 2026-02-03 \n");
        s.good("t");
        // The first WHEN that fits decides
        changes(s, "MERGE INTO t USING src ON t.id = src.id WHEN MATCHED THEN DO NOTHING WHEN MATCHED THEN DELETE", 0);
        // A query, and names without a table where only one side has them
        changes(s, "MERGE INTO t USING (SELECT id AS k, COUNT(*) AS times FROM src GROUP BY id) AS q ON id = k WHEN MATCHED THEN UPDATE SET n = times", 4);
        same(s, "SELECT id, n FROM t ORDER BY id", "1 1 \n3 1 \n4 4 \n5 1 \n6 1 \n");
        s.refused("MERGE INTO t USING src ON id = src.id WHEN MATCHED THEN DELETE", invalid);
        s.refused("MERGE INTO t USING t ON t.id = t.id WHEN MATCHED THEN DELETE", invalid);
        s.refused("MERGE INTO t USING src ON t.id = src.id WHEN NOT MATCHED THEN INSERT (id) VALUES (t.id)", UGARIT_ERR_NOT_FOUND);
        s.refused("MERGE INTO t USING src ON t.id = src.id WHEN NOT MATCHED THEN INSERT (id) VALUES (1, 2)", invalid);
        for (const std::string wrong : {"MERGE INTO t USING src ON t.id = src.id", "MERGE INTO t USING src ON t.id = src.id WHEN MATCHED THEN INSERT VALUES (1)", "MERGE t USING src ON t.id = src.id WHEN MATCHED THEN DELETE",
                                        "MERGE INTO t USING src ON t.id = src.id WHEN NOT MATCHED THEN DELETE"}) {
            s.refused(wrong, invalid);
        }
        // Any condition finds the rows
        changes(s, "MERGE INTO t USING (SELECT 3 AS low, 4 AS high) AS r ON t.id >= r.low AND t.id <= r.high WHEN MATCHED THEN DELETE", 2);
        // The same table, and a key that a deleted row leaves
        changes(s, "MERGE INTO t USING t AS o ON t.id = o.id + 1 WHEN MATCHED THEN UPDATE SET name = o.name", 1);
        same(s, "SELECT id, name FROM t ORDER BY id", "1 A \n5 e \n6 e \n");
        changes(s, "MERGE INTO t USING (SELECT 1 AS id UNION ALL SELECT 77) AS q ON t.id = q.id WHEN MATCHED THEN DELETE WHEN NOT MATCHED THEN INSERT (id, name) VALUES (1, 'new')", 2);
        same(s, "SELECT name FROM t WHERE id = 1", "new \n");
        // In a transaction
        s.ok("BEGIN");
        s.ok("MERGE INTO t USING src ON t.id = src.id WHEN MATCHED THEN DELETE");
        s.ok("ROLLBACK");
        same(s, "SELECT COUNT(*) FROM t", "3 \n");
        s.good("t");
        // In a routine: with its variables, and next to a variable with the name merge
        s.ok("CREATE PROCEDURE fold (IN p_n BIGINT) LANGUAGE UGARITSCRIPT AS BEGIN DECLARE merge BIGINT := 1; merge := merge + 1; rows = SELECT id, n FROM src WHERE op = 'u'; "
             "MERGE INTO t USING :rows AS q ON t.id = q.id WHEN MATCHED THEN UPDATE SET n = :p_n + :merge; INSERT INTO t (id) VALUES (:p_n) ON CONFLICT (id) DO UPDATE SET n = -1; END;");
        s.ok("CALL fold(6)");
        same(s, "SELECT id, n FROM t ORDER BY id", "1 8 \n5 8 \n6 -1 \n");
        // A condition between different types
        s.ok("CREATE TABLE texts (id TEXT, d DOUBLE)");
        s.ok("INSERT INTO texts VALUES ('5', 6.0)");
        changes(s, "MERGE INTO t USING texts ON t.id = texts.d WHEN MATCHED THEN UPDATE SET name = 'six'", 1);
        same(s, "SELECT name FROM t WHERE id = 6", "six \n");
    }
}

// Every rule of the table holds, and after an error nothing is changed.
void rules(Fixture &) {
    for (const auto &kind : kinds) {
        Server s;
        s.ok("CREATE " + kind + " TABLE parent (id BIGINT PRIMARY KEY, n BIGINT CHECK (n > 0))");
        s.ok("CREATE " + kind + " TABLE child (id BIGINT PRIMARY KEY, parent_id BIGINT REFERENCES parent(id) ON DELETE CASCADE, w TEXT NOT NULL)");
        s.ok("CREATE TABLE log (what TEXT, id BIGINT)");
        s.ok("INSERT INTO parent VALUES (1, 1), (2, 2)");
        s.ok("INSERT INTO child VALUES (1, 1, 'a'), (2, 2, 'b')");
        s.ok("CREATE TRIGGER i AFTER INSERT ON child FOR EACH ROW LANGUAGE UGARITSCRIPT AS BEGIN INSERT INTO log VALUES ('insert', NEW.id); END;");
        s.ok("CREATE TRIGGER u AFTER UPDATE ON child FOR EACH ROW LANGUAGE UGARITSCRIPT AS BEGIN INSERT INTO log VALUES ('update', NEW.id); END;");
        s.ok("CREATE TRIGGER d AFTER DELETE ON child FOR EACH ROW LANGUAGE UGARITSCRIPT AS BEGIN INSERT INTO log VALUES ('delete', OLD.id); END;");
        const auto before = lines(s.ok("SELECT * FROM child ORDER BY id")) + lines(s.ok("SELECT * FROM parent ORDER BY id"));
        const std::string into = "INSERT INTO child VALUES (1, 1, 'z'), (3, ", end = ") ON CONFLICT (id) DO UPDATE SET w = excluded.w";
        s.refused(into + "9, 'c'" + end, invalid);
        s.refused(into + "1, NULL" + end, invalid);
        s.refused("INSERT INTO child VALUES (1, 1, 'z'), (3, 1, 'c') ON CONFLICT (id) DO UPDATE SET parent_id = 9", invalid);
        s.refused("INSERT INTO child VALUES (1, 1, 'z'), (3, 1, 'c') ON CONFLICT (id) DO UPDATE SET w = NULL", invalid);
        s.refused("INSERT INTO parent VALUES (1, 5), (7, 0) ON CONFLICT (id) DO UPDATE SET n = excluded.n", invalid);
        s.refused("MERGE INTO parent USING (SELECT 1 AS id UNION ALL SELECT 1) AS q ON parent.id = q.id WHEN MATCHED THEN UPDATE SET n = 5", invalid);
        s.refused("MERGE INTO parent USING (SELECT 1 AS id UNION ALL SELECT 1) AS q ON parent.id = q.id WHEN MATCHED THEN DELETE", invalid);
        s.refused("MERGE INTO parent USING (SELECT 8 AS id UNION ALL SELECT 8) AS q ON parent.id = q.id WHEN NOT MATCHED THEN INSERT VALUES (q.id, 1)", UGARIT_ERR_ALREADY_EXISTS);
        CHECK(lines(s.ok("SELECT * FROM child ORDER BY id")) + lines(s.ok("SELECT * FROM parent ORDER BY id")) == before);
        same(s, "SELECT COUNT(*) FROM log", "0 \n");
        s.ok(into + "2, 'c'" + end);
        s.ok("MERGE INTO parent USING (SELECT 2 AS id) AS q ON parent.id = q.id WHEN MATCHED THEN DELETE");
        same(s, "SELECT * FROM log ORDER BY what, id", "delete 2 \ndelete 3 \ninsert 3 \nupdate 1 \n");
        s.good("child");
        s.good("parent");
        s.ok("CREATE VIEW v AS SELECT * FROM parent");
        s.refused("INSERT INTO v VALUES (1, 1) ON CONFLICT DO NOTHING", UGARIT_ERR_NOT_FOUND);
        changes(s, "MERGE INTO child USING v ON child.parent_id = v.id WHEN MATCHED THEN UPDATE SET w = 'view'", 1);
        // Partitions
        s.ok("CREATE " + kind + " TABLE parts (id BIGINT PRIMARY KEY, n BIGINT) PARTITION BY HASH (id) PARTITIONS 4");
        s.ok("INSERT INTO parts VALUES (1, 1), (2, 2), (3, 3)");
        s.ok("INSERT INTO parts VALUES (2, 9), (4, 4) ON CONFLICT (id) DO UPDATE SET n = excluded.n, id = parts.id + 10");
        same(s, "SELECT * FROM parts ORDER BY id", "1 1 \n3 3 \n4 4 \n12 9 \n");
        s.good("parts");
    }
}

void rights(Fixture &) {
    for (const auto &kind : kinds) {
        Server s;
        s.ok("CREATE " + kind + " TABLE t (id BIGINT PRIMARY KEY, owner TEXT, n BIGINT, secret TEXT)");
        s.ok("CREATE TABLE src (id BIGINT, n BIGINT)");
        s.ok("INSERT INTO t VALUES (1, 'worker', 1, 'x'), (2, 'other', 2, 'y')");
        s.ok("INSERT INTO src VALUES (1, 10), (3, 30)");
        s.ok("CREATE ROLE r");
        auto worker = user(s, "worker", "r");
        const std::string nothing = "INSERT INTO t (id, owner) VALUES (1, 'worker') ON CONFLICT (id) DO NOTHING";
        const std::string upsert = "INSERT INTO t (id, owner, n) VALUES (1, 'worker', 5) ON CONFLICT (id) DO UPDATE SET n = excluded.n";
        const std::string merged = "MERGE INTO t USING src ON t.id = src.id WHEN MATCHED THEN UPDATE SET n = src.n";
        const std::string hidden = "MERGE INTO t USING src ON t.id = src.id AND t.secret = 'x' WHEN MATCHED THEN UPDATE SET n = 0";
        s.ok("GRANT UPDATE ON t TO r");
        s.ok("GRANT SELECT ON src TO r");
        CHECK(code(s, worker, merged) == denied);
        s.ok("GRANT SELECT (id, owner, n) ON t TO r");
        CHECK(code(s, worker, merged) == UGARIT_OK);
        CHECK(code(s, worker, hidden) == denied);
        CHECK(code(s, worker, "MERGE INTO t USING src ON t.id = src.id WHEN MATCHED THEN UPDATE SET owner = t.secret") == denied);
        CHECK(code(s, worker, "MERGE INTO t USING src ON t.id = src.id WHEN MATCHED THEN DELETE") == denied);
        CHECK(code(s, worker, "MERGE INTO t USING src ON t.id = src.id WHEN NOT MATCHED THEN INSERT (id) VALUES (src.id)") == denied);
        s.ok("REVOKE SELECT ON src FROM r");
        CHECK(code(s, worker, merged) == denied); // The source
        s.ok("GRANT SELECT ON src TO r");
        s.ok("REVOKE UPDATE ON t FROM r");
        // Like each INSERT into a table with a key, it needs SELECT.
        s.ok("GRANT INSERT ON t TO r");
        CHECK(code(s, worker, nothing) == denied);
        s.ok("GRANT SELECT ON t TO r");
        CHECK(code(s, worker, nothing) == UGARIT_OK);
        CHECK(code(s, worker, upsert) == denied);
        s.ok("GRANT UPDATE ON t TO r");
        CHECK(code(s, worker, upsert) == UGARIT_OK);
        // Row policies: the row of another user is neither read nor changed.
        s.ok("CREATE POLICY own ON t FOR SELECT TO r USING (owner = CURRENT_USER)");
        CHECK(code(s, worker, "INSERT INTO t (id, owner) VALUES (2, 'worker') ON CONFLICT (id) DO UPDATE SET n = 0") == denied);
        CHECK(code(s, worker, "INSERT INTO t (id, owner) VALUES (1, 'worker') ON CONFLICT (id) DO UPDATE SET owner = 'other'") == denied);
        CHECK(code(s, worker, "MERGE INTO t USING src ON t.id >= src.id WHEN MATCHED AND src.id = 1 THEN UPDATE SET n = 77") == UGARIT_OK);
        same(s, "SELECT id, owner, n FROM t ORDER BY id", "1 worker 77 \n2 other 2 \n");
        // Masks: a condition sees the mask, and SET cannot copy it.
        s.ok("CREATE MASKING POLICY m ON t (secret) AS '***'");
        CHECK(code(s, worker, "INSERT INTO t (id, owner) VALUES (1, 'worker') ON CONFLICT (id) DO UPDATE SET n = 1 WHERE t.secret = 'x'") == UGARIT_OK);
        CHECK(code(s, worker, "MERGE INTO t USING src ON t.id = src.id WHEN MATCHED THEN UPDATE SET owner = t.secret") == denied);
        same(s, "SELECT id, owner, n, secret FROM t ORDER BY id", "1 worker 77 x \n2 other 2 y \n");
        same(s, "SELECT COUNT(*) FROM t WHERE id = 3", "0 \n");
    }
}

// Two sessions with the same new key: one row
void sessions(Fixture &) {
    for (const auto &kind : kinds) {
        Server s;
        s.ok("CREATE " + kind + " TABLE t (id BIGINT PRIMARY KEY, n BIGINT)");
        constexpr int rounds = 40;
        std::vector<std::thread> threads;
        for (int t = 0; t < 4; ++t) {
            threads.emplace_back([&s, t] {
                SqlSession session;
                CHECK(s.db->authenticate(kUser, kPassword, session).ok());
                for (int i = 0; i < rounds; ++i) {
                    const auto id = std::to_string(i);
                    const auto statement = t % 2 == 0 ? "INSERT INTO t VALUES (" + id + ", 1) ON CONFLICT (id) DO UPDATE SET n = t.n + 1"
                                                      : "MERGE INTO t USING (SELECT " + id + " AS id) AS q ON t.id = q.id WHEN MATCHED THEN UPDATE SET n = t.n + 1 WHEN NOT MATCHED THEN INSERT VALUES (q.id, 1)";
                    sql::QueryResult result;
                    auto status = s.db->execute_sql(session, statement, result);
                    // Like UPDATE, it can lose against another session and is then sent again.
                    while (status.code == UGARIT_ERR_WRITE_BUSY || status.code == UGARIT_ERR_STALE_SNAPSHOT || (t % 2 == 1 && status.code == UGARIT_ERR_ALREADY_EXISTS)) status = s.db->execute_sql(session, statement, result);
                    if (!status.ok()) std::cerr << status.format() << "\n";
                    CHECK(status.ok());
                }
            });
        }
        for (auto &thread : threads) thread.join();
        same(s, "SELECT COUNT(*), MIN(n), MAX(n) FROM t", "40 4 4 \n");
        s.good("t");
    }
}

// Random rows: the same result as from single statements
void same_as_single(Fixture &) {
    std::mt19937 random(20261229);
    const auto pick = [&](int count) { return static_cast<int>(random() % static_cast<unsigned>(count)); };
    for (const auto &kind : kinds) {
        Server s;
        s.ok("CREATE " + kind + " TABLE t (a BIGINT, b TEXT, n BIGINT, PRIMARY KEY (a, b))");
        std::map<std::pair<int, std::string>, int> wanted;
        for (int round = 0; round < 60; ++round) {
            std::map<std::pair<int, std::string>, int> fresh;
            const int count = round % 6 == 5 ? 150 : 1 + pick(20);
            for (int i = 0; i < count; ++i) fresh[{pick(30), std::string(1, static_cast<char>('a' + pick(8)))}] = pick(100);
            std::string values;
            for (const auto &[key, n] : fresh) values += (values.empty() ? "(" : ", (") + std::to_string(key.first) + ", '" + key.second + "', " + std::to_string(n) + ")";
            const int way = pick(3);
            if (way == 0) {
                s.ok("INSERT INTO t VALUES " + values + " ON CONFLICT (a, b) DO UPDATE SET n = t.n + excluded.n WHERE excluded.n > 20");
                for (const auto &[key, n] : fresh) {
                    const auto [place, added] = wanted.try_emplace(key, n);
                    if (!added && n > 20) place->second += n;
                }
            } else if (way == 1) {
                s.ok("INSERT INTO t VALUES " + values + " ON CONFLICT DO NOTHING");
                for (const auto &[key, n] : fresh) wanted.try_emplace(key, n);
            } else {
                s.ok("CREATE TABLE src (a BIGINT, b TEXT, n BIGINT)");
                s.ok("INSERT INTO src VALUES " + values);
                s.ok("MERGE INTO t USING src ON t.a = src.a AND t.b = src.b WHEN MATCHED AND src.n < 40 THEN DELETE WHEN MATCHED THEN UPDATE SET n = src.n WHEN NOT MATCHED AND src.n > 10 THEN INSERT VALUES (src.a, src.b, src.n)");
                s.ok("DROP TABLE src");
                for (const auto &[key, n] : fresh) {
                    const auto place = wanted.find(key);
                    if (place != wanted.end() && n < 40) wanted.erase(place);
                    else if (place != wanted.end()) place->second = n;
                    else if (n > 10) wanted.emplace(key, n);
                }
            }
            std::string text;
            for (const auto &[key, n] : wanted) text += std::to_string(key.first) + " " + key.second + " " + std::to_string(n) + " \n";
            same(s, "SELECT * FROM t ORDER BY a, b", text);
        }
        s.good("t");
    }
}

void dbtest(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    // 250 customers, of whom 200 are there
    const auto there = s.ok("SELECT COUNT(*) FROM sales.customers")[0][0];
    s.ok("CREATE TABLE incoming (id BIGINT, name TEXT, email TEXT, country TEXT, city TEXT, created_at TIMESTAMP)");
    s.ok("INSERT INTO incoming SELECT id, name, 'new@' || id, country, city, created_at FROM sales.customers ORDER BY id LIMIT 200");
    s.ok("INSERT INTO incoming SELECT id + 100000, name, 'old@' || id, country, city, created_at FROM sales.customers ORDER BY id LIMIT 50");
    const std::string upsert = "INSERT INTO sales.customers SELECT * FROM incoming ON CONFLICT (id) DO UPDATE SET email = excluded.email, city = excluded.city WHERE customers.email IS NULL OR customers.email <> excluded.email";
    changes(s, upsert, 250);
    changes(s, upsert, 0);
    same(s, "SELECT COUNT(*) FROM sales.customers", std::to_string(std::get<std::int64_t>(there) + 50) + " \n");
    same(s, "SELECT COUNT(*) FROM sales.customers WHERE email LIKE 'new@%'", "200 \n");
    // The email of another employee, which is a unique index
    const std::string hire = "INSERT INTO hr.employees SELECT 9001, 'Same Mail', email, department_id, NULL, '2026-01-01', '100.00', TRUE FROM hr.employees WHERE id = 1 ";
    s.refused(hire, UGARIT_ERR_ALREADY_EXISTS);
    changes(s, hire + "ON CONFLICT DO NOTHING", 0);
    changes(s, hire + "ON CONFLICT (email) DO NOTHING", 0);
    // Prices and stock: the trigger writes each new stock
    s.ok("CREATE TABLE prices (id BIGINT, price DECIMAL(10,2), stock BIGINT)");
    s.ok("INSERT INTO prices VALUES (1, '19.99', 100001), (2, '5.00', 100002), (9001, '3.50', 5)");
    const auto logged = std::get<std::int64_t>(s.ok("SELECT COUNT(*) FROM sales.stock_changes")[0][0]);
    const std::string merge = "MERGE INTO sales.products AS p USING prices AS n ON p.id = n.id WHEN MATCHED THEN UPDATE SET price = n.price, stock = n.stock "
                              "WHEN NOT MATCHED THEN INSERT (id, name, category, price, stock) VALUES (n.id, 'Product ' || n.id, 'New', n.price, n.stock)";
    changes(s, merge, 3);
    same(s, "SELECT id, price, stock FROM sales.products WHERE id IN (1, 2, 9001) ORDER BY id", "1 19.99 100001 \n2 5.00 100002 \n9001 3.50 5 \n");
    same(s, "SELECT COUNT(*) FROM sales.stock_changes", std::to_string(logged + 2) + " \n");
    // Errors change nothing
    const auto before = lines(s.ok("SELECT * FROM sales.products ORDER BY id"));
    s.ok("UPDATE prices SET price = '1.00'");
    s.ok("INSERT INTO prices VALUES (1, '2.00', 1)");
    s.refused(merge, invalid);
    s.ok("DELETE FROM prices WHERE id = 1");
    s.ok("INSERT INTO prices VALUES (3, '0.00', 1)");
    s.refused(merge, invalid);
    CHECK(lines(s.ok("SELECT * FROM sales.products ORDER BY id")) == before);
    s.refused("INSERT INTO sales.orders VALUES (900001, 777777, 1, '2026-01-01', 'new') ON CONFLICT (id) DO NOTHING", invalid);
    // A column table with a key of two columns
    s.ok("CREATE TABLE parts (order_id BIGINT, line BIGINT, product_id BIGINT, quantity BIGINT, unit_price DECIMAL(10,2))");
    s.ok("INSERT INTO parts SELECT * FROM sales.order_items WHERE order_id <= 20");
    s.ok("UPDATE parts SET quantity = quantity + 1");
    const auto wanted = lines(s.ok("SELECT * FROM parts ORDER BY order_id, line"));
    s.ok("DELETE FROM sales.order_items WHERE order_id <= 5");
    s.ok("MERGE INTO sales.order_items AS i USING parts AS n ON i.order_id = n.order_id AND i.line = n.line WHEN MATCHED THEN UPDATE SET quantity = n.quantity "
         "WHEN NOT MATCHED THEN INSERT VALUES (n.order_id, n.line, n.product_id, n.quantity, n.unit_price)");
    same(s, "SELECT * FROM sales.order_items WHERE order_id <= 20 ORDER BY order_id, line", wanted);
    for (const std::string table : {"sales.customers", "hr.employees", "sales.products", "sales.order_items"}) s.good(table);
    // The role that only reads
    auto reader = user(s, "reader", "dbtest_reader");
    CHECK(code(s, reader, "INSERT INTO sales.customers (id, name, country, city, created_at) VALUES (1, 'x', 'x', 'x', '2026-01-01 00:00:00') ON CONFLICT DO NOTHING") == denied);
    CHECK(code(s, reader, "MERGE INTO sales.customers USING sales.products ON customers.id = products.id WHEN MATCHED THEN DELETE") == denied);
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"conflict", conflict}, {"merge", merge}, {"rules", rules}, {"rights", rights}, {"sessions", sessions}, {"same_as_single", same_as_single}, {"dbtest", dbtest}});
}
