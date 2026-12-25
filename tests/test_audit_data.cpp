// Regression tests for the audit findings where 1.0.0 stored or returned wrong data.
#include "audit_fixture.hpp"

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

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"unique_keys", unique_keys},
                                 {"keys_from_1_0_0", keys_from_1_0_0},
                                 {"orphans", orphans},
                                 {"shifting_keys", shifting_keys},
                                 {"parameters", parameters},
                                 {"mixed_type_joins", mixed_type_joins},
                                 {"recursive_queries", recursive_queries}});
}
