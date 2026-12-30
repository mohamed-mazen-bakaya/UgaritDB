// Regression tests for the audit findings where 1.0.0 stored or returned wrong data.
#include "audit_fixture.hpp"

#include <chrono>
#include <cstdio>
#include <vector>

namespace {

const std::vector<std::string> kinds{"ROW", "COLUMN"};

void unique_keys(Fixture &f) {
    for (const auto &kind : kinds) {
        const std::string t = "k_" + kind;
        f.ok("CREATE " + kind + " TABLE " + t + " (a BIGINT, b BIGINT, v BIGINT, PRIMARY KEY (a, b))");
        f.ok("INSERT INTO " + t + " VALUES (1, 1, 5)");
        f.refused("INSERT INTO " + t + " VALUES (1, 1, 5)"); // The same row again
        f.refused("INSERT INTO " + t + " VALUES (1, 1, 6)");
        f.refused("INSERT INTO " + t + " VALUES (2, 2, 7), (2, 2, 7)");
        CHECK(f.number("SELECT COUNT(*) FROM " + t) == 1);
        f.ok("INSERT INTO " + t + " VALUES (1, 2, 5)");
        f.ok("UPDATE " + t + " SET v = 9 WHERE b = 1");
        f.ok("UPDATE " + t + " SET v = v + 1");
        f.refused("UPDATE " + t + " SET b = 1 WHERE b = 2");
        f.refused("UPDATE " + t + " SET b = 7"); // Both rows would become (1, 7)

        // The key survives a rebuild of the table, and no row collides with itself.
        f.ok("ALTER TABLE " + t + " ADD COLUMN extra BIGINT");
        f.ok("UPDATE " + t + " SET v = 11 WHERE b = 1");
        f.ok("UPDATE " + t + " SET b = 1 WHERE b = 1");
        f.refused("INSERT INTO " + t + " VALUES (1, 1, 5, 5)");
        f.refused("UPDATE " + t + " SET b = 1 WHERE b = 2");
        f.ok("ALTER TABLE " + t + " DROP COLUMN v");
        f.refused("INSERT INTO " + t + " VALUES (1, 1, 5)");
        f.ok("DELETE FROM " + t + " WHERE b = 1");
        f.ok("INSERT INTO " + t + " VALUES (1, 1, 5)");
        CHECK(f.number("SELECT COUNT(*) FROM " + t) == 2);

        // Values are compared as stored: 1.5 and 1.50 are one DECIMAL(10, 2).
        const std::string d = "d_" + kind;
        f.ok("CREATE " + kind + " TABLE " + d + " (p DECIMAL(10, 2), q BIGINT, PRIMARY KEY (p, q))");
        f.ok("INSERT INTO " + d + " VALUES ('1.5', 1)");
        f.refused("INSERT INTO " + d + " VALUES ('1.50', 1)");
        f.ok("DELETE FROM " + d);
        f.ok("INSERT INTO " + d + " VALUES ('1.50', 1)");

        const std::string u = "u_" + kind;
        f.ok("CREATE " + kind + " TABLE " + u + " (id BIGINT PRIMARY KEY, a BIGINT, b TEXT)");
        f.ok("INSERT INTO " + u + " VALUES (1, 1, 'x')");
        f.ok("CREATE UNIQUE INDEX " + u + "_ab ON " + u + " (a, b)");
        f.ok("UPDATE " + u + " SET a = a WHERE id = 1");
        f.ok("INSERT INTO " + u + " VALUES (2, NULL, 'x'), (3, NULL, 'x'), (4, 4, 'x')");
        f.refused("INSERT INTO " + u + " VALUES (5, 1, 'x')");
        f.refused("UPDATE " + u + " SET a = 1 WHERE id = 4");
        f.ok("ALTER TABLE " + u + " ADD COLUMN extra BIGINT");
        f.ok("UPDATE " + u + " SET extra = 1 WHERE id = 1");
        f.refused("UPDATE " + u + " SET a = 1 WHERE id = 4");
        CHECK(f.db.convert_table_storage(kind == "ROW" ? "u_row" : "u_column", kind == "ROW" ? ugarit::dbms::TableStorageKind::Column
                                                        : ugarit::dbms::TableStorageKind::Row).ok());
        f.ok("UPDATE " + u + " SET extra = 2 WHERE id = 1");
        f.refused("INSERT INTO " + u + " VALUES (5, 1, 'x', 0)");
    }

    // A BEFORE trigger that stores the same key first
    f.ok("CREATE TABLE trg (a BIGINT, b BIGINT, PRIMARY KEY (a, b))");
    f.ok("CREATE TRIGGER first BEFORE INSERT ON trg FOR EACH ROW AS BEGIN "
         "IF :new.a = 1 THEN INSERT INTO trg VALUES (2, 2); END IF; END");
    f.ok("INSERT INTO trg VALUES (1, 1)");
    f.refused("INSERT INTO trg VALUES (1, 3)");
}

// The state 1.0.0 leaves after ALTER TABLE: no key entries at all.
void keys_from_1_0_0(Fixture &f) {
    for (const auto &kind : kinds) {
        const std::string t = "old_" + kind;
        f.ok("CREATE " + kind + " TABLE " + t + " (a BIGINT, b BIGINT, v BIGINT, PRIMARY KEY (a, b))");
        f.ok("INSERT INTO " + t + " VALUES (1, 1, 1), (2, 2, 2), (3, 3, 3)");
        fw::MvccTransaction tx;
        CHECK(f.db.begin_transaction(tx).ok());
        fw::TableSchema schema;
        CHECK(f.db.catalog()->get_table(tx, kind == "ROW" ? "old_row" : "old_column", &schema).ok());
        std::vector<fw::MvccRow> entries;
        CHECK(f.db.store()->scan_prefix(tx, "__midx/" + std::to_string(schema.table_id) + "/", &entries).ok());
        CHECK(entries.size() == 4U);
        for (const auto &entry : entries) CHECK(f.db.store()->del(tx, entry.key).ok());
        CHECK(f.db.commit_transaction(tx).ok());

        f.refused("INSERT INTO " + t + " VALUES (2, 2, 9)");
        f.refused("UPDATE " + t + " SET a = 3, b = 3 WHERE a = 1");
        f.ok("UPDATE " + t + " SET v = 5 WHERE a = 1");
        f.ok("INSERT INTO " + t + " VALUES (4, 4, 4)");
        f.refused("INSERT INTO " + t + " VALUES (4, 4, 4)");

        // Entries written by 1.0.0 name the row by its values, not by its ID.
        CHECK(f.db.begin_transaction(tx).ok());
        CHECK(f.db.store()->scan_prefix(tx, "__midx/" + std::to_string(schema.table_id) + "/__pk/", &entries).ok());
        CHECK(entries.size() == 4U);
        for (const auto &entry : entries) CHECK(f.db.store()->put(tx, entry.key, {'o', 'l', 'd'}).ok());
        CHECK(f.db.commit_transaction(tx).ok());
        f.ok("UPDATE " + t + " SET v = 6");
        f.refused("INSERT INTO " + t + " VALUES (4, 4, 4)");
        f.ok("DELETE FROM " + t + " WHERE a = 4");
        f.ok("INSERT INTO " + t + " VALUES (4, 4, 4)");
    }
}

void orphans(Fixture &f) {
    for (const auto &kind : kinds) {
        const std::string p = "p_" + kind, c = "c_" + kind;
        f.ok("CREATE " + kind + " TABLE " + p + " (id BIGINT PRIMARY KEY, code BIGINT, note TEXT)");
        f.ok("CREATE " + kind + " TABLE " + c + " (id BIGINT PRIMARY KEY, pcode BIGINT, "
             "FOREIGN KEY (pcode) REFERENCES " + p + " (code))");
        f.ok("INSERT INTO " + p + " VALUES (1, 10, 'a'), (2, 20, 'b'), (3, NULL, 'c')");
        f.ok("INSERT INTO " + c + " VALUES (1, 10), (2, NULL)");
        f.refused("UPDATE " + p + " SET code = 11 WHERE id = 1");
        f.refused("UPDATE " + p + " SET code = code + 1");
        f.refused("UPDATE " + p + " SET code = NULL WHERE id = 1");
        f.refused("INSERT INTO " + c + " VALUES (3, 99)");
        f.refused("UPDATE " + c + " SET pcode = 99 WHERE id = 1");
        // Changes that no child depends on
        f.ok("UPDATE " + p + " SET note = 'z'");
        f.ok("UPDATE " + p + " SET code = 10 WHERE id = 1");
        f.ok("UPDATE " + p + " SET code = 21 WHERE id = 2");
        f.ok("UPDATE " + p + " SET code = 30 WHERE id = 3");
        f.ok("UPDATE " + p + " SET id = 100 WHERE id = 1");
        f.ok("UPDATE " + c + " SET pcode = 21 WHERE id = 1");
        CHECK(f.number("SELECT COUNT(*) FROM " + c + " WHERE pcode = 21") == 1);

        // A child insert against a parent delete or change, in either order
        for (const std::string &change : {"DELETE FROM " + p + " WHERE code = 30",
                                         "UPDATE " + p + " SET code = 31 WHERE code = 30"}) {
            for (const bool child_first : {true, false}) {
                fw::MvccTransaction child, parent;
                CHECK(f.db.begin_transaction(child).ok());
                CHECK(f.db.begin_transaction(parent).ok());
                const std::string insert = "INSERT INTO " + c + " VALUES (50, 30)";
                sql::QueryResult result;
                bool both = f.db.execute_dml(child_first ? child : parent, child_first ? insert : change, result).ok();
                CHECK(both);
                if (child_first) CHECK(f.db.commit_transaction(child).ok());
                both = f.db.execute_dml(child_first ? parent : child, child_first ? change : insert, result).ok();
                CHECK(!both);
                f.db.abort_transaction(parent);
                f.db.abort_transaction(child);
                CHECK(f.number("SELECT COUNT(*) FROM " + c + " WHERE pcode = 30") == (child_first ? 1 : 0));
                CHECK(f.number("SELECT COUNT(*) FROM " + p + " WHERE code = 30") == 1);
                f.ok("DELETE FROM " + c + " WHERE id = 50");
            }
        }
        // Children of one parent do not block each other.
        fw::MvccTransaction one, two;
        sql::QueryResult result;
        CHECK(f.db.begin_transaction(one).ok());
        CHECK(f.db.begin_transaction(two).ok());
        CHECK(f.db.execute_dml(one, "INSERT INTO " + c + " VALUES (60, 30)", result).ok());
        CHECK(f.db.execute_dml(two, "INSERT INTO " + c + " VALUES (61, 30)", result).ok());
        CHECK(f.db.commit_transaction(one).ok());
        CHECK(f.db.commit_transaction(two).ok());
    }
}

// A foreign key finds its row through the primary key or an index.
void foreign_key_reads(Fixture &f) {
    for (const auto &kind : kinds) {
        const std::string p = "fp_" + kind, c = "fc_" + kind;
        f.ok("CREATE " + kind + " TABLE " + p + " (id BIGINT PRIMARY KEY, code TEXT, a BIGINT NOT NULL, b BIGINT NOT NULL, plain BIGINT)");
        f.ok("CREATE UNIQUE INDEX " + p + "_code ON " + p + " (code)");
        f.ok("CREATE UNIQUE INDEX " + p + "_ab ON " + p + " (a, b)");
        f.ok("INSERT INTO " + p + " VALUES (1, 'x', 1, 1, 7), (2, 'x/y', 1, 2, 8), (3, 'z', 2, 1, 9)");
        const std::vector<std::pair<std::string, std::string>> keys{
            {"id BIGINT, FOREIGN KEY (id)", "id"}, {"code TEXT, FOREIGN KEY (code)", "code"},
            {"a BIGINT, b BIGINT, FOREIGN KEY (a, b)", "a, b"}, {"b BIGINT, a BIGINT, FOREIGN KEY (b, a)", "b, a"},
            {"plain BIGINT, FOREIGN KEY (plain)", "plain"}};
        for (std::size_t i = 0; i < keys.size(); ++i) {
            f.ok("CREATE " + kind + " TABLE " + c + std::to_string(i) + " (" + keys[i].first + " REFERENCES " + p + " (" + keys[i].second + "))");
        }
        const auto insert = [&](int table, const std::string &values) {
            return "INSERT INTO " + c + std::to_string(table) + " VALUES (" + values + ")";
        };
        f.ok(insert(0, "1"));
        f.refused(insert(0, "4"));
        f.ok(insert(1, "'x/y'"));
        f.refused(insert(1, "'x/'"));
        f.refused(insert(1, "'y'"));
        f.ok(insert(2, "1, 2"));
        f.refused(insert(2, "2, 2"));
        f.ok(insert(3, "2, 1"));
        f.refused(insert(3, "3, 1"));
        f.ok(insert(4, "7"));
        f.refused(insert(4, "6"));
        // The old values of a changed or deleted row are gone, the new ones are there.
        f.ok("UPDATE " + p + " SET id = 30, code = 'w', a = 5 WHERE id = 3");
        f.refused(insert(0, "3"));
        f.refused(insert(1, "'z'"));
        f.refused(insert(2, "2, 1"));
        f.ok(insert(0, "30"));
        f.ok(insert(1, "'w'"));
        f.ok(insert(2, "5, 1"));
        f.ok("INSERT INTO " + p + " VALUES (40, 'v', 9, 9, 1)");
        f.ok("DELETE FROM " + p + " WHERE id = 40");
        f.refused(insert(0, "40"));
        f.refused(insert(1, "'v'"));
        f.refused(insert(2, "9, 9"));
        // Rows of the same transaction, also of the same statement
        f.ok("BEGIN");
        f.ok("INSERT INTO " + p + " VALUES (50, 'u', 8, 8, 1)");
        f.ok(insert(0, "50"));
        f.ok("COMMIT");
        f.ok("CREATE " + kind + " TABLE tree_" + kind + " (id BIGINT PRIMARY KEY)");
        f.ok("ALTER TABLE tree_" + kind + " ADD COLUMN up BIGINT REFERENCES tree_" + kind + " (id)");
        f.ok("INSERT INTO tree_" + kind + " VALUES (1, NULL), (2, 1), (3, 2)");
        f.refused("INSERT INTO tree_" + kind + " VALUES (4, 5), (5, 1)");
    }
}

// 1.0.0 read the whole parent table for every new row.
void foreign_key_speed(Fixture &f) {
    constexpr int rows = 10000, batch = 500;
    const auto fill = [&](const std::string &table, const std::string &tail) {
        const auto start = std::chrono::steady_clock::now();
        for (int first = 1; first <= rows; first += batch) {
            std::string statement = "INSERT INTO " + table + " VALUES ";
            for (int id = first; id < first + batch; ++id) {
                const auto n = std::to_string(id);
                statement += (id == first ? "(" : ", (") + n + ", " + n + tail + ")";
            }
            f.ok(statement);
        }
        return std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    };
    for (const auto &kind : kinds) {
        f.ok("CREATE " + kind + " TABLE parent_" + kind + " (id BIGINT PRIMARY KEY, code BIGINT)");
        f.ok("CREATE UNIQUE INDEX code_" + kind + " ON parent_" + kind + " (code)");
        fill("parent_" + kind, "");
        // CHECK keeps both tables on the way of a table with constraints.
        f.ok("CREATE TABLE free_" + kind + " (id BIGINT PRIMARY KEY, p BIGINT, q BIGINT CHECK (q > 0))");
        f.ok("CREATE TABLE child_" + kind + " (id BIGINT PRIMARY KEY, p BIGINT REFERENCES parent_" + kind +
             " (id), q BIGINT CHECK (q > 0) REFERENCES parent_" + kind + " (code))");
        const auto without = fill("free_" + kind, ", 1");
        const auto with = fill("child_" + kind, ", 1");
        std::cout << kind << ": " << without << " s without foreign keys, " << with << " s with two\n";
        CHECK(with < 3.0 * without + 0.5); // 2 is the target, the rest is for a busy computer
    }
}

void shifting_keys(Fixture &f) {
    for (const auto &kind : kinds) {
        const std::string t = "s_" + kind;
        f.ok("CREATE " + kind + " TABLE " + t + " (id BIGINT PRIMARY KEY, u BIGINT, a BIGINT, b BIGINT)");
        f.ok("CREATE UNIQUE INDEX " + t + "_u ON " + t + " (u)");
        f.ok("CREATE UNIQUE INDEX " + t + "_ab ON " + t + " (a, b)");
        f.ok("CREATE INDEX " + t + "_b ON " + t + " (b)");
        f.ok("INSERT INTO " + t + " VALUES (1, 1, 1, 1), (2, 2, 1, 2), (3, 3, 1, 3)");
        CHECK(f.ok("UPDATE " + t + " SET id = id + 1").affected_rows == 3U);
        CHECK(f.ok("UPDATE " + t + " SET id = id - 1, u = u + 1, b = b + 1").affected_rows == 3U);
        CHECK(f.ok("UPDATE " + t + " SET u = 6 - u").affected_rows == 3U); // 2, 3, 4 becomes 4, 3, 2
        CHECK(f.number("SELECT id FROM " + t + " WHERE u = 4") == 1);
        CHECK(f.number("SELECT id FROM " + t + " WHERE b = 4") == 3);
        CHECK(f.number("SELECT SUM(id) FROM " + t) == 6);
        f.refused("UPDATE " + t + " SET id = 5");
        f.refused("UPDATE " + t + " SET id = id + 1 WHERE id < 3");
        f.refused("UPDATE " + t + " SET u = 3 WHERE id <> 2");
        CHECK(f.number("SELECT COUNT(*) FROM " + t) == 3);
        f.ok("INSERT INTO " + t + " VALUES (4, 1, 1, 1)");

        // Expressions see the table as it was before the statement.
        f.ok("UPDATE " + t + " SET a = (SELECT SUM(a) FROM " + t + ")");
        CHECK(f.number("SELECT SUM(a) FROM " + t) == 16);

        // Triggers fire once per row, also when the rows go together.
        f.ok("CREATE TABLE log_" + kind + " (n BIGINT, was BIGINT)");
        f.ok("CREATE TRIGGER moved_" + kind + " AFTER UPDATE ON " + t + " FOR EACH ROW AS BEGIN "
             "INSERT INTO log_" + kind + " VALUES (:new.id, :old.id); END");
        f.ok("UPDATE " + t + " SET id = id + 1");
        CHECK(f.number("SELECT COUNT(*) FROM log_" + kind + " WHERE n = was + 1") == 4);
        CHECK(f.number("SELECT COUNT(*) FROM " + t + " WHERE id > 1") == 4);
        CHECK(f.ok("DELETE FROM " + t + " WHERE id > 3").affected_rows == 2U);
    }
}

void parameters(Fixture &f) {
    f.ok("PREPARE echo AS SELECT $1");
    for (const double value : {0.0000001, -0.0000001, 1e300, 0.1, 2.0, 123456789.123456789, 5e-324, -0.5}) {
        char text[64];
        std::snprintf(text, sizeof text, "%.17g", value);
        std::string literal = text;
        if (literal.find_first_of(".e") == std::string::npos) literal += ".0";
        const auto result = f.ok("EXECUTE echo (" + literal + ")");
        CHECK(std::holds_alternative<double>(result.rows[0][0]));
        CHECK(std::get<double>(result.rows[0][0]) == value);
    }
    CHECK(f.number("EXECUTE echo (-9223372036854775808)") == INT64_MIN);
    f.ok("PREPARE minus AS SELECT 5 -$1");
    CHECK(f.number("EXECUTE minus (-3)") == 8);
    f.ok("CREATE TABLE d (v DOUBLE)");
    f.ok("PREPARE put AS INSERT INTO d VALUES ($1)");
    f.ok("EXECUTE put (0.0000001)");
    CHECK(f.number("SELECT COUNT(*) FROM d WHERE v = 0.0000001") == 1);
    // A quote in a comment or a name does not turn texts and SQL around.
    f.ok("CREATE TABLE s (\"it's\" TEXT)");
    f.ok("INSERT INTO s VALUES ('a'), ('b')");
    f.ok("PREPARE find AS SELECT \"it's\" FROM s /* it's $9 */ WHERE \"it's\" = $1 -- don't $9\n AND '$9' = '$9'");
    CHECK(f.ok("EXECUTE find ('a')").rows.size() == 1U);
    CHECK(f.ok("EXECUTE find ('x'' OR 1 = 1 --')").rows.empty());
    CHECK(f.ok("EXECUTE find (' OR 1 = 1 --')").rows.empty());
}

void mixed_type_joins(Fixture &f) {
    f.ok("CREATE TABLE i (n BIGINT)");
    f.ok("CREATE TABLE d (x DOUBLE)");
    f.ok("CREATE TABLE m (p DECIMAL(10, 2))");
    f.ok("CREATE TABLE q (p DECIMAL(12, 4))");
    f.ok("CREATE TABLE s (v TEXT)");
    f.ok("INSERT INTO i VALUES (1), (2), (3), (NULL), (9007199254740993)");
    f.ok("INSERT INTO d VALUES (1.0), (2.5), (3.0), (3.0), (NULL)");
    f.ok("INSERT INTO m VALUES ('1.00'), ('2.50')");
    f.ok("INSERT INTO q VALUES ('1.0000'), ('2.5000')");
    f.ok("INSERT INTO s VALUES ('1'), ('x')");
    const auto same = [&](const std::string &a, const std::string &b, const std::string &on, std::int64_t rows) {
        CHECK(f.number("SELECT COUNT(*) FROM " + a + " CROSS JOIN " + b + " WHERE " + on) == rows);
        CHECK(f.number("SELECT COUNT(*) FROM " + a + " JOIN " + b + " ON " + on) == rows);
        CHECK(f.number("SELECT COUNT(*) FROM " + b + " JOIN " + a + " ON " + on) == rows);
    };
    same("i", "d", "i.n = d.x", 3);
    same("d", "m", "d.x = m.p", 2);
    same("i", "m", "i.n = m.p", 1);
    same("m", "q", "m.p = q.p", 2);
    f.refused("SELECT * FROM i JOIN s ON i.n = s.v");
    CHECK(f.number("SELECT COUNT(*) FROM i LEFT JOIN d ON i.n = d.x") == 6);
    CHECK(f.number("SELECT COUNT(*) FROM i FULL JOIN d ON i.n = d.x") == 8);
    // A computed column can hold DOUBLE although it is declared TEXT.
    CHECK(f.number("SELECT COUNT(*) FROM (SELECT coalesce(NULL, 2.5) AS h) a JOIN d ON a.h = d.x") == 1);
}

void recursive_queries(Fixture &f) {
    const auto count_to = [](const std::string &n, const std::string &all) {
        return "WITH RECURSIVE t (n) AS (SELECT 1 UNION " + all + " SELECT n + 1 FROM t WHERE n < " + n +
               ") SELECT COUNT(*) FROM t";
    };
    CHECK(f.number(count_to("5000", "ALL")) == 5000);
    CHECK(f.number(count_to("5000", "")) == 5000);
    f.refused("WITH RECURSIVE t (n) AS (SELECT 1 UNION ALL SELECT n FROM t) SELECT COUNT(*) FROM t");
    f.refused("WITH RECURSIVE t (n) AS (SELECT 1 UNION ALL SELECT a.n FROM t a CROSS JOIN "
              "(SELECT 1 UNION ALL SELECT 2) b) SELECT COUNT(*) FROM t");
    CHECK(f.number("WITH RECURSIVE t (n) AS (SELECT 1 UNION SELECT 3 - n FROM t) SELECT COUNT(*) FROM t") == 2);
    f.refused("WITH RECURSIVE t (n) AS (SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT n + 1 FROM t WHERE n < 5) "
              "SELECT COUNT(*) FROM t");
}

std::string text(Fixture &f, const std::string &query) {
    const auto result = f.ok(query);
    CHECK(result.rows.size() == 1U && std::holds_alternative<std::string>(result.rows[0][0]));
    return std::get<std::string>(result.rows[0][0]);
}

void decimal_sums(Fixture &f) {
    f.ok("CREATE TABLE pay (id BIGINT PRIMARY KEY, amount DECIMAL(10, 2), hours BIGINT)");
    f.ok("INSERT INTO pay VALUES (1, '0.10', 1), (2, '0.20', 2), (3, '10.00', 3), (4, '9.00', 1), (5, NULL, 1)");
    const auto column = [&](const std::string &expression) {
        std::string all;
        for (const auto &row : f.ok("SELECT id, " + expression + " AS v FROM pay ORDER BY id").rows) {
            const auto *value = std::get_if<std::string>(&row[1]);
            const auto *number = std::get_if<std::int64_t>(&row[1]);
            all += (value ? *value : number ? std::to_string(*number) : "?") + " ";
        }
        return all;
    };
    CHECK(column("SUM(amount) OVER (ORDER BY id)") == "0.10 0.30 10.30 19.30 19.30 ");
    CHECK(column("SUM(amount) OVER ()") == "19.30 19.30 19.30 19.30 19.30 ");
    CHECK(column("MAX(amount) OVER ()") == "10.00 10.00 10.00 10.00 10.00 ");
    CHECK(column("MIN(amount) OVER (ORDER BY id DESC)") == "0.10 0.20 9.00 9.00 ? ");
    CHECK(column("SUM(amount * hours) OVER (PARTITION BY hours)") == "9.10 0.40 30.00 9.10 9.10 ");
    CHECK(column("SUM(hours) OVER (ORDER BY id)") == "1 3 6 7 8 ");
    CHECK(column("COUNT(amount) OVER ()") == "4 4 4 4 4 ");
    CHECK(column("COUNT(*) OVER (ORDER BY id)") == "1 2 3 4 5 ");
    f.ok("DELETE FROM pay WHERE id = 5");
    CHECK(column("RANK() OVER (ORDER BY amount)") == "1 2 4 3 ");
    CHECK(text(f, "SELECT SUM(amount * hours) FROM pay") == "39.50");
    CHECK(column("LAG(amount) OVER (ORDER BY amount)") == "? 0.10 9.00 0.20 ");
    CHECK(text(f, "SELECT MAX(amount) FROM pay") == "10.00");
}

void lag_and_lead(Fixture &f) {
    f.ok("CREATE TABLE s (id BIGINT PRIMARY KEY, team TEXT, n BIGINT)");
    f.ok("INSERT INTO s VALUES (1, 'a', 10), (2, 'a', 20), (3, 'b', 30), (4, 'a', NULL), (5, 'b', 50)");
    const auto column = [&](const std::string &expression) {
        std::string all;
        for (const auto &row : f.ok("SELECT id, " + expression + " AS v FROM s ORDER BY id").rows) {
            const auto *number = std::get_if<std::int64_t>(&row[1]);
            all += (number ? std::to_string(*number) : "-") + " ";
        }
        return all;
    };
    CHECK(column("LAG(n) OVER (ORDER BY id)") == "- 10 20 30 - ");
    CHECK(column("LEAD(n) OVER (ORDER BY id)") == "20 30 - 50 - ");
    CHECK(column("LAG(n, 2) OVER (ORDER BY id)") == "- - 10 20 30 ");
    CHECK(column("LAG(n, 0) OVER (ORDER BY id)") == "10 20 30 - 50 ");
    CHECK(column("LEAD(n, 1, -1) OVER (PARTITION BY team ORDER BY id)") == "20 - 50 -1 -1 ");
    CHECK(column("LAG(n, 1, id * 100) OVER (PARTITION BY team ORDER BY id DESC)") == "20 - 50 400 500 ");
    CHECK(column("LEAD(n, 9000000000) OVER (ORDER BY id)") == "- - - - - ");
    CHECK(column("n - LAG(n) OVER (ORDER BY id)") == "- 10 10 - - ");
    f.refused("SELECT LAG(n, -1) OVER (ORDER BY id) FROM s");
    f.refused("SELECT LAG(n, 'x') OVER (ORDER BY id) FROM s");
    f.refused("SELECT LAG() OVER (ORDER BY id) FROM s");
    f.refused("SELECT LAG(n, 1, 2, 3) OVER (ORDER BY id) FROM s");
    f.refused("SELECT LAG(n) FROM s");
}

// The example of the Architecture document.
void region_totals(Fixture &f) {
    f.ok("CREATE TABLE sales (id BIGINT PRIMARY KEY, region VARCHAR, amount BIGINT)");
    f.ok("INSERT INTO sales VALUES (1, 'north', 10), (2, 'south', 5), (3, 'north', 32)");
    f.ok("CREATE PROCEDURE calc_region_totals (\n"
         "    IN p_region VARCHAR,\n"
         "    OUT o_totals TABLE (region VARCHAR, total BIGINT)\n"
         ")\n"
         "LANGUAGE UGARITSCRIPT\n"
         "SQL SECURITY INVOKER\n"
         "AS\n"
         "BEGIN\n"
         "    lt_filtered = SELECT region, amount FROM sales WHERE region = :p_region;\n"
         "    o_totals = SELECT region, CAST(SUM(amount) AS BIGINT) AS total\n"
         "               FROM :lt_filtered GROUP BY region;\n"
         "END;");
    const auto result = f.ok("CALL calc_region_totals('north')");
    CHECK(result.rows.size() == 1U && result.columns.size() == 2U && result.columns[1].name == "total");
    CHECK(std::get<std::string>(result.rows[0][0]) == "north" && std::get<std::int64_t>(result.rows[0][1]) == 42);
    CHECK(f.ok("CALL calc_region_totals('west')").rows.empty());

    // Table variables take part in joins, subqueries and inserts.
    f.ok("CREATE TABLE totals (region VARCHAR PRIMARY KEY, total BIGINT)");
    f.ok("CREATE PROCEDURE fill (OUT o TABLE (region VARCHAR, amount BIGINT)) LANGUAGE UGARITSCRIPT AS BEGIN "
         "t = SELECT region, SUM(amount) AS total FROM sales GROUP BY region; "
         "INSERT INTO totals SELECT region, total FROM :t; "
         "t = SELECT region, total + 1 AS total FROM :t WHERE total > (SELECT MIN(total) FROM :t); "
         "o = SELECT s.region, s.amount FROM sales s JOIN :t ON t.region = s.region ORDER BY s.amount DESC LIMIT 5; END");
    const auto rows = f.ok("CALL fill()").rows;
    CHECK(rows.size() == 2U && std::get<std::int64_t>(rows[0][1]) == 32 && std::get<std::int64_t>(rows[1][1]) == 10);
    CHECK(f.number("SELECT total FROM totals WHERE region = 'north'") == 42);
    f.refused("CREATE PROCEDURE wrong () LANGUAGE UGARITSCRIPT AS BEGIN DECLARE n BIGINT := 1; n = SELECT id FROM sales; END");
    f.ok("CREATE PROCEDURE change () LANGUAGE UGARITSCRIPT AS BEGIN t = SELECT id FROM sales; "
         "DELETE FROM sales WHERE id IN (SELECT id FROM :t); END");
    f.ok("CALL change()");
    CHECK(f.number("SELECT COUNT(*) FROM sales") == 0);
}

std::string plan(Fixture &f, const std::string &query) {
    std::string steps;
    for (const auto &row : f.ok("EXPLAIN " + query).rows) {
        steps += std::get<std::string>(row[1]) + ":" + std::get<std::string>(row[2]) + ";";
    }
    return steps;
}

// Queries read indexes, and find the same rows as without them.
void index_reads(Fixture &f) {
    f.ok("CREATE ROW TABLE o (a BIGINT, b VARCHAR, c BIGINT, d BIGINT NOT NULL, e BOOLEAN, PRIMARY KEY (a, b))");
    f.ok("CREATE INDEX o_cd ON o (c, d)");
    f.ok("CREATE INDEX o_dc ON o (d, c)");
    f.ok("CREATE UNIQUE INDEX o_acd ON o (a, c, d)");
    f.ok("CREATE INDEX o_c ON o (c)");
    f.ok("CREATE ROW TABLE p (id BIGINT PRIMARY KEY, c BIGINT, name VARCHAR)");
    f.ok("CREATE TABLE q (id BIGINT PRIMARY KEY, c BIGINT, name VARCHAR)");
    std::uint32_t state = 7;
    const auto random = [&](std::uint32_t limit) {
        state = state * 1664525U + 1013904223U;
        return static_cast<std::int64_t>((state >> 8U) % limit);
    };
    const auto number = [&](std::uint32_t limit) { return std::to_string(random(limit)); };
    for (int i = 0; i < 60; ++i) {
        const auto row = "(" + std::to_string(i) + ", " + number(5) + ", 'n" + number(4) + "')";
        f.ok("INSERT INTO p VALUES " + row);
        f.ok("INSERT INTO q VALUES " + row);
    }
    const auto same = [&](const std::string &query, std::size_t least) {
        // An index cannot serve a comparison with an expression.
        std::string unindexed;
        bool quoted = false;
        for (std::size_t i = 0; i < query.size(); ++i) {
            if (query[i] == '\'') quoted = !quoted;
            if (!quoted && query.compare(i, 7, " WHERE ") == 0) {
                unindexed += " WHERE 1 = CASE WHEN ";
                i += 6;
                continue;
            }
            if (!quoted && query.compare(i, 7, " ORDER ") == 0) unindexed += " THEN 1 ELSE 0 END";
            unindexed += query[i];
        }
        CHECK(plan(f, unindexed).find("INDEX_LOOKUP") == std::string::npos);
        CHECK(plan(f, unindexed).find("FILTER_PUSHED") == std::string::npos);
        const auto rows = f.ok(query).rows;
        if (rows != f.ok(unindexed).rows || rows.size() < least) {
            std::cerr << "Different rows: " << query << " -> " << rows.size() << '\n';
            CHECK(false);
        }
    };
    for (int round = 0; round < 300; ++round) {
        std::string change;
        switch (random(6)) {
        case 0: change = "UPDATE o SET c = " + number(6) + " WHERE a = " + number(12); break;
        case 1: change = "UPDATE o SET d = d + 1 WHERE b = 'k" + number(4) + "'"; break;
        case 2: change = "DELETE FROM o WHERE c = " + number(6) + " AND d = " + number(4); break;
        case 3: change = "UPDATE o SET c = NULL WHERE a = " + number(12); break;
        default:
            change = "INSERT INTO o VALUES (" + number(12) + ", 'k" + number(4) + "', " +
                     (random(5) == 0 ? "NULL" : number(6)) + ", " + number(4) + ", " + (random(2) ? "TRUE" : "FALSE") + ")";
        }
        sql::QueryResult ignored;
        (void)f.db.execute_sql(f.admin, change, ignored); // Duplicate keys are refused
        if (round % 10 != 9) continue;
        const std::string order = " ORDER BY a, b";
        same("SELECT * FROM o WHERE a = " + number(12) + " AND b = 'k" + number(4) + "'" + order, 0);
        same("SELECT * FROM o WHERE a = " + number(12) + order, 0);
        same("SELECT * FROM o WHERE c = " + number(6) + " AND d = " + number(4) + order, 0);
        same("SELECT * FROM o WHERE d = " + number(4) + " AND e" + order, 0);
        same("SELECT * FROM o WHERE d = " + number(4) + " AND 2 <= a AND b <> 'k1'" + order, 0);
        same("SELECT * FROM o WHERE a = " + number(12) + " AND d = 1 AND c = " + number(6) + order, 0);
        for (const std::string join : {"JOIN", "LEFT JOIN", "RIGHT JOIN", "FULL JOIN"}) {
            for (const std::string table : {"p", "q"}) {
                same("SELECT o.a, o.b, x.id FROM o " + join + " " + table + " x ON x.c = o.c WHERE x.id = " + number(60) +
                         " AND x.name >= 'n1' ORDER BY x.id, o.a, o.b", 0);
                same("SELECT o.a, o.b, x.id FROM o " + join + " " + table + " x ON x.c = o.c WHERE o.d = " + number(4) +
                         " ORDER BY x.id, o.a, o.b", 0);
            }
        }
        if (round == 149) f.ok("ALTER TABLE o ADD COLUMN extra BIGINT");
        if (round == 199) f.ok("ALTER TABLE o DROP COLUMN extra");
    }
    f.ok("DELETE FROM o");
    f.ok("INSERT INTO o VALUES (1, 'x', NULL, 5, TRUE), (1, 'y', 3, 5, TRUE), (2, 'x', 3, 6, FALSE)");
    same("SELECT * FROM o WHERE d = 5 ORDER BY a, b", 2); // o_dc leaves the row with NULL out
    same("SELECT * FROM o WHERE c = 3 ORDER BY a, b", 2);

    const auto uses = [&](const std::string &query, const std::string &step) {
        const auto steps = plan(f, query);
        if (steps.find(step) == std::string::npos) {
            std::cerr << query << " -> " << steps << '\n';
            CHECK(false);
        }
    };
    uses("SELECT * FROM o WHERE a = 1 AND b = 'x'", "SCAN_ROW:o;INDEX_LOOKUP:PRIMARY KEY (a, b);");
    uses("SELECT * FROM o WHERE a = 1 AND e", "INDEX_LOOKUP:PRIMARY KEY (a);FILTER_PUSHED:2 ");
    uses("SELECT * FROM o WHERE d = 5 AND c = 3", "INDEX_LOOKUP:o_cd (c, d);");
    uses("SELECT * FROM p WHERE id = 5 AND c > 1", "INDEX_LOOKUP:PRIMARY KEY (id);FILTER_PUSHED:2 ");
    uses("SELECT * FROM o JOIN p ON p.c = o.c WHERE p.id = 5", "INDEX_LOOKUP:PRIMARY KEY (id);");
    CHECK(plan(f, "SELECT * FROM o WHERE d = 5 AND e").find("INDEX_LOOKUP") == std::string::npos);
    uses("SELECT * FROM q WHERE id = 5 AND c > 1", "SCAN_COLUMN:q;INDEX_LOOKUP:PRIMARY KEY (id);FILTER_PUSHED:2 ");
}

void schemas(Fixture &f) {
    f.refused("CREATE TABLE sales.orders (id BIGINT PRIMARY KEY)");
    f.ok("CREATE SCHEMA sales");
    f.ok("CREATE SCHEMA hr");
    f.refused("CREATE SCHEMA \"a.b\"");
    f.ok("CREATE TABLE orders (id BIGINT PRIMARY KEY, note TEXT)");
    f.ok("INSERT INTO public.orders VALUES (1, 'public')");
    for (const std::string kind : {"ROW", "COLUMN"}) {
        const auto t = "sales.o_" + kind;
        const auto alias = "o_" + kind;
        f.ok("CREATE " + kind + " TABLE " + t + " (id BIGINT PRIMARY KEY, order_id BIGINT REFERENCES orders (id), n BIGINT)");
        f.ok("INSERT INTO " + t + " (id, order_id, n) VALUES (1, 1, 10), (2, 1, 20)");
        f.refused("INSERT INTO " + t + " VALUES (3, 9, 1)");
        f.refused("SELECT * FROM " + alias);
        f.ok("CREATE INDEX i ON " + t + " (n, id)");
        f.ok("UPDATE " + t + " SET n = n + 1 WHERE " + alias + ".id = 1 AND " + t + ".n = 10");
        CHECK(f.number("SELECT " + alias + ".n FROM " + t + " WHERE " + t + ".id = 1") == 11);
        CHECK(f.number("SELECT COUNT(*) FROM " + t + " JOIN public.orders ON orders.id = " + alias + ".order_id") == 2);
        CHECK(f.ok("SELECT " + t + ".*, x.* FROM " + t + " JOIN orders x ON x.id = " + alias + ".order_id").columns.size() == 5U);
        f.ok("ALTER TABLE " + t + " ADD COLUMN extra BIGINT");
        f.ok("ANALYZE TABLE " + t);
        f.ok("LABEL ON COLUMN " + t + ".n IS 'public'");
        f.ok("DELETE FROM " + t + " WHERE id = 2");
        f.ok("CREATE VIEW hr.v_" + kind + " AS SELECT id, n FROM " + t);
        CHECK(f.number("SELECT n FROM hr.v_" + kind + " WHERE id = 1") == 11);
        f.refused("DROP TABLE " + t); // The view needs it
    }
    f.ok("CREATE MATERIALIZED VIEW hr.m AS SELECT id, n FROM sales.o_row");
    f.ok("REFRESH MATERIALIZED VIEW hr.m");
    CHECK(f.number("SELECT n FROM hr.m") == 11);
    f.refused("CREATE VIEW nowhere.v AS SELECT 1 AS a");
    f.refused("CREATE MATERIALIZED VIEW nowhere.v AS SELECT 1 AS a");
    CHECK(f.ok("SELECT * FROM orders").rows.size() == 1U);

    sql::QueryResult result;
    CHECK(f.db.execute_sql(f.admin, "CREATE USER alice", result, "AlicePass-2026!").ok());
    f.ok("CREATE ROLE reader");
    f.ok("GRANT reader TO alice");
    f.ok("GRANT SELECT ON sales.o_row TO reader");
    SqlSession alice;
    CHECK(f.db.authenticate("alice", "AlicePass-2026!", alice).ok());
    CHECK(f.db.execute_sql(alice, "SELECT n FROM sales.o_row", result).ok() && result.rows.size() == 1U);
    CHECK(f.db.execute_sql(alice, "SELECT n FROM sales.o_column", result).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(f.db.execute_sql(alice, "SELECT note FROM orders", result).code == UGARIT_ERR_PERMISSION_DENIED);

    f.refused("DROP SCHEMA sales");
    f.refused("DROP SCHEMA hr");
    f.ok("DROP VIEW hr.v_row");
    f.ok("DROP VIEW hr.v_column");
    f.refused("DROP SCHEMA hr");
    f.ok("DROP MATERIALIZED VIEW hr.m");
    f.ok("DROP SCHEMA hr");
    f.ok("DROP TABLE sales.o_row");
    f.ok("DROP TABLE sales.o_column");
    f.ok("DROP SCHEMA sales");
    f.refused("CREATE TABLE sales.orders (id BIGINT PRIMARY KEY)");
}

void correlated_aliases(Fixture &f) {
    for (const std::string kind : {"ROW", "COLUMN"}) {
        const auto n = "n_" + kind;
        f.ok("CREATE " + kind + " TABLE " + n + " (id BIGINT PRIMARY KEY, v BIGINT)");
        f.ok("INSERT INTO " + n + " VALUES (1, 10), (2, 20), (3, 30)");
        const auto with = [&](std::string text) {
            for (auto at = text.find('$'); at != std::string::npos; at = text.find('$')) text.replace(at, 1U, n);
            return text;
        };
        // The alias of the outer table comes before the hidden name of the inner one.
        CHECK(f.number(with("SELECT COUNT(*) FROM $ WHERE (SELECT COUNT(*) FROM $ b WHERE b.id > $.id) > 1")) == 1);
        CHECK(f.number(with("SELECT SUM(id) FROM $ WHERE EXISTS (SELECT 1 FROM $ b WHERE b.id = $.id + 1)")) == 3);
        CHECK(f.number(with("SELECT SUM(id) FROM $ WHERE (SELECT COUNT(*) FROM $ b JOIN $ c ON b.id < c.id WHERE b.id > $.id) = 1")) == 1);
        CHECK(f.number(with("SELECT SUM(id) FROM $ WHERE id IN (SELECT b.id FROM $ b WHERE EXISTS (SELECT 1 FROM $ c WHERE c.id = b.id AND c.id < $.id + 1 AND $.id > 1))")) == 5);
        CHECK(f.number(with("SELECT SUM((SELECT MAX(b.v) FROM $ b WHERE b.id < $.id)) FROM $")) == 30);
        // The name of a table with an alias still works where nothing else has it.
        CHECK(f.number(with("SELECT SUM($.id) FROM $ b WHERE $.id > 1")) == 5);
        // An inner column comes before an outer one of the same name.
        CHECK(f.number(with("SELECT COUNT(*) FROM $ a WHERE EXISTS (SELECT 1 FROM $ b WHERE b.id = 2 AND EXISTS (SELECT id FROM (SELECT 2 AS x) d WHERE x = id))")) == 3);
        f.ok(with("UPDATE $ SET v = v + 1 WHERE (SELECT COUNT(*) FROM $ b WHERE b.id > $.id) > 1"));
        CHECK(f.number(with("SELECT SUM(v) FROM $")) == 61);
        f.ok(with("UPDATE $ SET id = id + 10 WHERE (SELECT COUNT(*) FROM $ b JOIN $ c ON b.id < c.id WHERE b.id > $.id) = 1"));
        CHECK(f.number(with("SELECT SUM(id) FROM $")) == 16);
        f.ok(with("DELETE FROM $ WHERE EXISTS (SELECT 1 FROM $ b WHERE b.id > $.id + 5)"));
        CHECK(f.number(with("SELECT SUM(id) FROM $")) == 11);
    }
    // Reading a column through an outer alias needs the right to that column.
    f.ok("CREATE TABLE pay (id BIGINT PRIMARY KEY, salary BIGINT)");
    f.ok("INSERT INTO pay VALUES (1, 500)");
    f.ok("CREATE TABLE open_table (id BIGINT PRIMARY KEY, salary BIGINT)");
    f.ok("INSERT INTO open_table VALUES (1, 1)");
    sql::QueryResult result;
    CHECK(f.db.execute_sql(f.admin, "CREATE USER reader", result, "ReaderPass-2026!").ok());
    f.ok("CREATE ROLE r");
    f.ok("GRANT r TO reader");
    f.ok("GRANT SELECT (id) ON pay TO r");
    f.ok("GRANT SELECT ON open_table TO r");
    SqlSession reader;
    CHECK(f.db.authenticate("reader", "ReaderPass-2026!", reader).ok());
    CHECK(f.db.execute_sql(reader, "SELECT id FROM pay open_table", result).ok());
    CHECK(!f.db.execute_sql(reader, "SELECT (SELECT open_table.salary FROM open_table b) FROM pay open_table", result).ok());
    CHECK(f.db.execute_sql(reader, "SELECT (SELECT b.salary FROM open_table b) FROM pay open_table", result).ok());
}

void unique_index(Fixture &f) {
    SqlSession other;
    CHECK(f.db.authenticate("operator", "OperatorPass-2026!", other).ok());
    sql::QueryResult result;
    int slashes = 0;
    int shared = 0;
    for (const std::string kind : {"ROW", "COLUMN"}) {
        const auto t = "u_" + kind;
        f.ok("CREATE " + kind + " TABLE " + t + " (id VARCHAR PRIMARY KEY, e VARCHAR)");
        f.ok("CREATE UNIQUE INDEX i ON " + t + " (e)");
        // A slash in a value is only a character.
        for (const std::string row : {"('1', 'a/b')", "('2', 'a')", "('b/1', 'c')", "('3', 'c/b')", "('4', '')", "('5', '/')"}) {
            if (!f.db.execute_sql(f.admin, "INSERT INTO " + t + " VALUES " + row, result).ok()) ++slashes;
        }
        f.refused("INSERT INTO " + t + " VALUES ('9', 'a/b')");
        f.ok("UPDATE " + t + " SET e = 'd/e' WHERE id = '1'");
        f.ok("INSERT INTO " + t + " VALUES ('6', 'a/b')");
        f.refused("INSERT INTO " + t + " VALUES ('9', 'd/e')");
        f.ok("DELETE FROM " + t + " WHERE id = '6'");
        f.ok("INSERT INTO " + t + " VALUES ('7', 'a/b')");

        // Two sessions store the same value at the same time.
        for (const std::string &change : {"INSERT INTO " + t + " VALUES ('NEW', 'same')", "UPDATE " + t + " SET e = 'same2' WHERE id = 'OLD'",
                                         "UPDATE " + t + " SET e = 'sam' || 'e3' WHERE id = 'OLD'"}) {
            const auto run = [&](SqlSession &session, const std::string &fresh, const std::string &old) {
                auto statement = change;
                for (const auto &[name, value] : {std::pair<std::string, std::string>{"NEW", fresh}, {"OLD", old}}) {
                    if (const auto at = statement.find(name); at != std::string::npos) statement.replace(at, 3U, value);
                }
                return f.db.execute_sql(session, statement, result).ok();
            };
            f.ok("BEGIN");
            CHECK(f.db.execute_sql(other, "BEGIN", result).ok());
            const bool first = run(f.admin, "x1", "1");
            const bool second = run(other, "x2", "2");
            (void)f.db.execute_sql(f.admin, "COMMIT", result);
            (void)f.db.execute_sql(other, "COMMIT", result);
            CHECK(first || second);
        }
        // One session has finished when the other one, with an older view, writes.
        CHECK(f.db.execute_sql(other, "BEGIN", result).ok());
        CHECK(f.db.execute_sql(other, "SELECT * FROM " + t, result).ok());
        f.ok("INSERT INTO " + t + " VALUES ('y1', 'late')");
        (void)f.db.execute_sql(other, "INSERT INTO " + t + " VALUES ('y2', 'late')", result);
        (void)f.db.execute_sql(other, "COMMIT", result);
        for (const std::string value : {"same", "same2", "same3", "late"}) {
            const auto rows = f.number("SELECT COUNT(*) FROM " + t + " WHERE e = '" + value + "'");
            CHECK(rows >= 1 || value == "same2"); // The next statement replaced it
            if (rows > 1) ++shared;
        }
    }
    std::cout << slashes << " refused by mistake, " << shared << " values stored twice\n";
    CHECK(slashes == 0 && shared == 0);
}

void json_text(Fixture &f) {
    CHECK(text(f, "SELECT json_extract('{\"a\":\"caf\\u00e9 \\\"x\\\"\"}', '$.a')") == "caf\xC3\xA9 \"x\"");
    CHECK(text(f, "SELECT json_extract('[\"\\ud83d\\ude00\\u20AC\"]', '$[0]')") == "\xF0\x9F\x98\x80\xE2\x82\xAC");
    CHECK(text(f, "SELECT json_extract('[\"\\ud83dx\"]', '$[0]')") == "\xEF\xBF\xBDx");
    CHECK(text(f, "SELECT json_keys('{\"a\\\"b\":1,\"c\\n\":2}')") == "[\"a\\\"b\",\"c\\u000a\"]");
    for (const char *wrong : {"\"\\u12\"", "\"\\u12g4\"", "\"\\u-123\"", "\"\\ud83d\\u12\"", "01"}) {
        CHECK(!std::get<bool>(f.ok("SELECT json_valid('" + std::string(wrong) + "')").rows[0][0]));
    }
    CHECK(std::get<bool>(f.ok("SELECT json_valid('[0, -0.5, 123456789012345678901]')").rows[0][0]));
}

void version(Fixture &f) {
    CHECK(text(f, "SELECT version()") == "UgaritDB v1");
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"unique_keys", unique_keys},
                                 {"keys_from_1_0_0", keys_from_1_0_0},
                                 {"orphans", orphans},
                                 {"shifting_keys", shifting_keys},
                                 {"foreign_key_reads", foreign_key_reads},
                                 {"foreign_key_speed", foreign_key_speed},
                                 {"parameters", parameters},
                                 {"mixed_type_joins", mixed_type_joins},
                                 {"recursive_queries", recursive_queries},
                                 {"decimal_sums", decimal_sums},
                                 {"json_text", json_text},
                                 {"lag_and_lead", lag_and_lead},
                                 {"index_reads", index_reads},
                                 {"schemas", schemas},
                                 {"unique_index", unique_index},
                                 {"correlated_aliases", correlated_aliases},
                                 {"region_totals", region_totals},
                                 {"version", version}});
}
