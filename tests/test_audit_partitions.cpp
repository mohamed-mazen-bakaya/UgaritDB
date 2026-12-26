// Partitions with their own storage: the same results as a table without partitions, fewer rows
// read, and removing one leaves the others as they are
#include "audit_fixture.hpp"

#include <algorithm>
#include <array>
#include <random>
#include <set>

namespace {

using sql::Value;

std::vector<std::vector<Value>> sorted(sql::QueryResult result) {
    std::sort(result.rows.begin(), result.rows.end());
    return std::move(result.rows);
}

std::int64_t rows_read(Fixture &f, const std::string &query, std::string *pruned = nullptr) {
    const auto plan = f.ok("EXPLAIN ANALYZE " + query);
    std::size_t column = 0;
    while (plan.columns[column].name != "rows_read") ++column;
    std::int64_t out = 0;
    for (const auto &row : plan.rows) {
        if (const auto *n = std::get_if<std::int64_t>(&row[column])) out += *n;
        if (pruned != nullptr && std::get<std::string>(row[1]) == "PARTITION_PRUNE") *pruned = std::get<std::string>(row[2]);
    }
    return out;
}

std::set<std::string> keys(Fixture &f, const std::string &prefix) {
    fw::MvccTransaction tx;
    std::vector<fw::MvccRow> rows;
    CHECK(f.db.begin_transaction(tx).ok() && f.db.store()->scan_prefix(tx, prefix, &rows).ok());
    f.db.abort_transaction(tx);
    std::set<std::string> out;
    for (const auto &row : rows) out.insert(row.key);
    return out;
}

// The same random statements on a table with partitions and on one without give the same results.
void same_as_plain(Fixture &f, unsigned seed) {
    std::mt19937_64 random(seed);
    const auto below = [&](std::uint64_t n) { return random() % n; };
    const bool columnar = seed % 2U == 1U, hash = seed > 2U, text_key = seed == 2U, keyless = seed == 4U;
    for (const char *table : {"p", "r"}) {
        f.ok(std::string("CREATE ") + (columnar ? "COLUMN" : "ROW") + " TABLE " + table + " (id " + (text_key ? "TEXT" : "INTEGER") +
             (keyless ? " NOT NULL" : " PRIMARY KEY") + ", a INTEGER" + (hash ? "" : " NOT NULL") + ", t TEXT, u INTEGER)" +
             (*table == 'r' ? "" : hash ? " PARTITION BY HASH (a) PARTITIONS 5" : " PARTITION BY RANGE (a)"));
        f.ok(std::string("CREATE INDEX i ON ") + table + " (t)");
        f.ok(std::string("CREATE INDEX j ON ") + table + " (a, t)");
        f.ok(std::string("CREATE UNIQUE INDEX k ON ") + table + " (u)");
    }
    if (!hash) {
        f.ok("CREATE TABLE p1 PARTITION OF p FOR VALUES FROM (MINVALUE) TO (10)");
        f.ok("ALTER TABLE p ADD PARTITION p2 VALUES FROM (10) TO (30)");
        f.ok("ALTER TABLE p ADD PARTITION p3 VALUES FROM (30) TO (MAXVALUE)");
    }
    const auto id = [&](std::uint64_t n) { return text_key ? "'k" + std::to_string(n) + "'" : std::to_string(n); };
    int refused = 0;
    const auto both = [&](const std::string &before, const std::string &after) {
        sql::QueryResult p, r;
        const auto parts = f.db.execute_sql(f.admin, before + "p" + after, p);
        const auto plain = f.db.execute_sql(f.admin, before + "r" + after, r);
        if (parts.code != plain.code || p.affected_rows != r.affected_rows) {
            std::cerr << before << "?" << after.substr(0, 200) << "\n" << parts.format() << "\n" << plain.format() << "\n";
        }
        CHECK(parts.code == plain.code && p.affected_rows == r.affected_rows);
        if (parts.ok()) return;
        if (++refused == 1) std::cout << parts.format() << "\n";
        CHECK(parts.code == UGARIT_ERR_ALREADY_EXISTS);
    };
    const auto condition = [&]() -> std::string {
        const auto op = std::array{"=", "<>", "<", "<=", ">", ">="}[below(6)];
        switch (below(6)) {
        case 0:
        case 1: return std::string("a ") + op + " " + std::to_string(below(50));
        case 2: return std::string("t ") + op + " 't" + std::to_string(below(8)) + "'";
        case 3: return "a BETWEEN " + std::to_string(below(25)) + " AND " + std::to_string(20 + below(25));
        case 4: return "u " + std::string(op) + " " + std::to_string(below(4000));
        default: return "id " + std::string(op) + " " + id(below(4000));
        }
    };
    std::uint64_t next = 0;
    int moved = 0;
    for (int step = 0; step < 40; ++step) {
        switch (step < 3 ? 0U : below(9)) {
        case 0:
        case 1: {
            std::string insert = " (id, a, t, u) VALUES ";
            for (std::uint64_t i = 0, count = step < 3 ? 600U : 1U + below(60); i < count; ++i, ++next) {
                insert += (i == 0U ? "(" : ",(") + id(next * 7919U % 4001U) + "," + (hash && below(9) == 0 ? "NULL" : std::to_string(below(50))) +
                          ",'t" + std::to_string(below(8)) + "'," + std::to_string(next) + ")";
            }
            both("INSERT INTO ", insert);
            break;
        }
        case 2: both("UPDATE ", " SET a = a + 7 WHERE " + condition() + " AND " + condition()); ++moved; break;
        case 3: both("UPDATE ", " SET a = " + std::to_string(below(50)) + " WHERE id = " + id(below(4000))); ++moved; break;
        case 4: both("UPDATE ", " SET t = 'u' WHERE " + condition()); break;
        case 5: both("DELETE FROM ", " WHERE a = " + std::to_string(below(50)) + " AND " + condition()); break;
        case 6:
            both("DELETE FROM ", " WHERE id = " + id(below(4000)));
            both("UPDATE ", " SET id = " + id(below(4000)) + ", a = " + std::to_string(below(50)) + " WHERE id = " + id(below(4000)));
            break;
        case 7: both("UPDATE ", " SET u = " + std::to_string(below(next)) + " WHERE id = " + id(below(4000))); break;
        default:
            f.ok("VACUUM");
            break;
        }
        for (int q = 0; q < 3; ++q) {
            const auto where = " WHERE " + condition() + (below(2) == 0 ? " AND " + condition() : "");
            if (sorted(f.ok("SELECT * FROM p" + where)) != sorted(f.ok("SELECT * FROM r" + where))) {
                std::cerr << "Different rows" << where << "\n";
                std::_Exit(EXIT_FAILURE);
            }
        }
        if (step % 10 != 9) continue;
        CHECK(sorted(f.ok("SELECT * FROM p")) == sorted(f.ok("SELECT * FROM r")));
        // In the order of the key, from the index and in a join
        CHECK(f.ok("SELECT u, id FROM p WHERE id > " + id(100) + " ORDER BY id, u LIMIT 50").rows ==
              f.ok("SELECT u, id FROM r WHERE id > " + id(100) + " ORDER BY id, u LIMIT 50").rows);
        CHECK(f.number("SELECT count(*) FROM p JOIN r ON p.id = r.id") == f.number("SELECT count(*) FROM r r1 JOIN r r2 ON r1.id = r2.id"));
        CHECK(f.number("SELECT count(*) FROM p p1 JOIN p p2 ON p1.id = p2.id") == f.number("SELECT count(*) FROM r r1 JOIN r r2 ON r1.id = r2.id"));
        if (step % 20 == 19) {
            both("ALTER TABLE ", columnar == (step % 40 == 19) ? " CONVERT TO ROW" : " CONVERT TO COLUMN");
            both("ALTER TABLE ", " ADD COLUMN x" + std::to_string(step) + " INTEGER DEFAULT 5");
        }
        if (step == 39) both("ALTER TABLE ", " DROP COLUMN x19");
        if (step == 39) both("INSERT INTO ", " (id, a) VALUES (" + id(5000) + ", 1)");
    }
    std::cerr << f.number("SELECT count(*) FROM p") << " rows, " << refused << " refused\n";
    CHECK(moved > 1 && f.number("SELECT count(*) FROM p") > 300);
}

void fill(Fixture &f, const std::string &table, int from, int to) {
    for (int i = from; i < to; i += 1500) {
        std::string insert = "INSERT INTO " + table + " VALUES ";
        for (int j = i; j < std::min(i + 1500, to); ++j) {
            insert += (j == i ? "(" : ",(") + std::to_string(j) + "," + std::to_string(j % 4) + ",'n" + std::to_string(j * 7919) + "')";
        }
        f.ok(insert);
    }
}

// Queries read only the partitions that can match, and removing one frees its space without touching the others.
void storage(Fixture &f) {
    for (const std::string kind : {"COLUMN", "ROW"}) {
        const std::string name = kind == "COLUMN" ? "c" : "r";
        f.ok("CREATE " + kind + " TABLE " + name + " (id INTEGER PRIMARY KEY, q INTEGER NOT NULL, note TEXT) PARTITION BY RANGE (q)");
        for (int q = 0; q < 4; ++q) {
            f.ok("CREATE TABLE " + name + std::to_string(q) + " PARTITION OF " + name + " FOR VALUES FROM (" + std::to_string(q) + ") TO (" + std::to_string(q + 1) + ")");
        }
        fill(f, name, 0, 12000);
        f.ok("VACUUM");
        std::string pruned;
        CHECK(rows_read(f, "SELECT * FROM " + name) == 12000);
        CHECK(rows_read(f, "SELECT * FROM " + name + " WHERE q = 2", &pruned) == 3000 && pruned == "RANGE 1 of 4 partitions: " + name + "2");
        CHECK(rows_read(f, "SELECT * FROM " + name + " WHERE q >= 1 AND q < 3", &pruned) == 6000);
        CHECK(pruned == "RANGE 2 of 4 partitions: " + name + "1, " + name + "2");
        CHECK(rows_read(f, "SELECT * FROM " + name + " WHERE q > 7", &pruned) == 0 && pruned == "RANGE 0 of 4 partitions");
        CHECK(rows_read(f, "SELECT * FROM (SELECT 3 AS n) s JOIN " + name + " x ON x.id = s.n WHERE x.q = 3", &pruned) <= 3001);

        // Rows of all partitions, or only of the changed one
        const std::string root = kind == "COLUMN" ? "__colmain/" : "__row/";
        const auto before = keys(f, root);
        const auto pages = f.db.store()->pages()->stats();
        f.ok("ALTER TABLE " + name + " DROP PARTITION " + name + "1");
        const auto after = keys(f, root);
        const auto part = [](const std::string &key, char number) { return key.find(std::string("/r/\0\0\0", 6U) + number) != std::string::npos; };
        std::size_t gone = 0, added = 0;
        for (const auto &key : before) {
            if (after.contains(key)) continue;
            ++gone;
            CHECK(kind == "COLUMN" || part(key, '\2'));
        }
        for (const auto &key : after) added += before.contains(key) ? 0U : 1U;
        CHECK(kind == "ROW" ? gone == 3000U && added == 0U : gone <= 5U && added == 1U); // A block of 4 parts and the list of blocks
        CHECK(f.number("SELECT count(*) FROM " + name) == 9000 && f.number("SELECT count(*) FROM " + name + " WHERE q = 1") == 0);
        f.ok("VACUUM");
        CHECK(f.db.store()->pages()->stats().file_pages < pages.file_pages);
        f.refused("INSERT INTO " + name + " VALUES (1, 1, 'x')");
        f.ok("INSERT INTO " + name + " VALUES (1, 2, 'the key is free again')");
        f.refused("INSERT INTO " + name + " VALUES (1, 3, 'x')");
        f.ok("DROP TABLE " + name);
        f.ok("VACUUM");
        CHECK(keys(f, root).empty() && keys(f, "__partkey/").empty() && keys(f, "__colexist/").empty());
    }
    f.ok("CREATE TABLE h (id INTEGER PRIMARY KEY, q INTEGER, note TEXT) PARTITION BY HASH (id) PARTITIONS 8");
    fill(f, "h", 0, 6000);
    for (int i = 0; i < 2; ++i) {
        std::string pruned;
        const auto one = rows_read(f, "SELECT * FROM h WHERE id = 77 AND id = 77 AND note <> ''", &pruned);
        CHECK(one <= 1000 && f.ok("SELECT * FROM h WHERE id = 77").rows.size() == 1U);
        f.ok("VACUUM h");
    }
    CHECK(f.number("SELECT max(block_count) FROM information_schema.column_storage") == 8);
    f.refused("ALTER TABLE h DROP PARTITION h_h1");
}

// Removing, detaching and adding partitions of tables with keys and indexes
void changes(Fixture &f) {
    for (const std::string kind : {"COLUMN", "ROW"}) {
        f.ok("CREATE " + kind + " TABLE t (id INTEGER PRIMARY KEY, d DATE NOT NULL, a INTEGER, b TEXT, amount DECIMAL(8,2) CHECK (amount > 0)) PARTITION BY RANGE (d)");
        f.ok("CREATE INDEX ia ON t (a)");
        f.ok("CREATE UNIQUE INDEX iab ON t (a, b)");
        // Rows from before the first partition move into the partitions that get them.
        f.ok("INSERT INTO t VALUES (1, '2024-05-01', 1, 'x', '1.50'), (2, '2025-05-01', 2, 'x', '2.50'), (3, '2026-05-01', 3, 'x', '3.50')");
        f.ok("ALTER TABLE t ADD PARTITION y2025 VALUES FROM ('2025-01-01') TO ('2026-01-01')");
        CHECK(f.number("SELECT count(*) FROM t") == 3 && f.number("SELECT id FROM t WHERE d = '2025-05-01'") == 2);
        f.refused("INSERT INTO t VALUES (4, '2026-06-01', 4, 'x', '4.50')");
        f.ok("ALTER TABLE t ADD PARTITION y2026 FOR VALUES FROM ('2026-01-01') TO (MAXVALUE)");
        f.ok("ALTER TABLE t ADD PARTITION old FOR VALUES FROM (MINVALUE) TO ('2025-01-01')");
        f.ok("UPDATE t SET a = 30 WHERE id = 3");
        f.ok("INSERT INTO t VALUES (4, '2026-06-01', 4, 'x', '4.50'), (5, '2020-06-01', 5, 'x', '5.50')");
        CHECK(f.number("SELECT count(*) FROM t") == 5 && f.number("SELECT id FROM t WHERE a = 30") == 3 && f.number("SELECT a FROM t WHERE id = 5") == 5);
        CHECK(f.ok("SELECT * FROM t WHERE d < '2025-01-01'").rows.size() == 2U);
        f.refused("INSERT INTO t VALUES (6, '2025-06-01', 4, 'x', '4.50')"); // a, b of another partition
        f.refused("UPDATE t SET id = 1 WHERE id = 4");                      // Of another partition

        f.ok("ALTER TABLE t DETACH PARTITION y2026");
        CHECK(f.number("SELECT count(*) FROM t") == 3 && f.number("SELECT count(*) FROM y2026") == 2);
        CHECK(f.ok("SELECT * FROM t WHERE a = 4").rows.empty() && f.number("SELECT id FROM y2026 WHERE a = 4 AND b = 'x'") == 4);
        CHECK(f.number("SELECT a FROM y2026 WHERE id = 3") == 30);
        f.refused("INSERT INTO y2026 VALUES (3, '2026-06-01', 9, 'x', '4.50')");
        f.refused("INSERT INTO y2026 VALUES (9, '2026-06-01', 4, 'x', '4.50')");
        f.refused("INSERT INTO y2026 VALUES (9, '2026-06-01', 9, 'x', '-4.50')");
        f.refused("INSERT INTO t VALUES (3, '2026-06-01', 9, 'x', '4.50')");
        f.ok("INSERT INTO y2026 VALUES (9, '1990-06-01', 9, 'x', '4.50')"); // A table without partitions
        f.ok("INSERT INTO t VALUES (3, '2025-06-01', 4, 'x', '4.50')");     // Its keys are free.

        f.ok("BEGIN");
        f.ok("ALTER TABLE t DROP PARTITION old");
        CHECK(f.number("SELECT count(*) FROM t") == 2);
        f.ok("ROLLBACK");
        CHECK(f.number("SELECT count(*) FROM t") == 4 && f.number("SELECT id FROM t WHERE a = 5") == 5);
        f.ok("ALTER TABLE t DROP PARTITION old");
        CHECK(f.number("SELECT count(*) FROM t") == 2 && f.ok("SELECT * FROM t WHERE a = 5").rows.empty());

        // A transaction that writes and one that removes the partition do not both succeed.
        SqlSession other;
        CHECK(f.db.authenticate("operator", "OperatorPass-2026!", other).ok());
        sql::QueryResult result;
        f.ok("BEGIN");
        f.ok("INSERT INTO t VALUES (50, '2025-07-01', 50, 'x', '4.50')");
        const auto removed = f.db.execute_sql(other, "ALTER TABLE t DROP PARTITION y2025", result);
        const auto stored = f.db.execute_sql(f.admin, "COMMIT", result);
        CHECK(removed.ok() != stored.ok());
        CHECK(f.number("SELECT count(*) FROM t") == (stored.ok() ? 3 : 0));
        if (stored.ok()) f.ok("ALTER TABLE t DROP PARTITION y2025");
        f.ok("VACUUM"); // Also removes what the changes of the table left
        CHECK(f.number("SELECT count(*) FROM t") == 0 && keys(f, "__partkey/").empty());
        f.ok("INSERT INTO t VALUES (1, '1999-01-01', 1, 'x', '1.00')");

        // A new start keeps all of it.
        f.admin = {};
        other = {};
        CHECK(f.db.close().ok());
        DatabaseConfig cfg;
        cfg.data_dir = "/audit";
        cfg.filesystem = &f.fs;
        cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
        CHECK(f.db.open(cfg).ok() && f.db.authenticate("operator", "OperatorPass-2026!", f.admin).ok());
        CHECK(f.number("SELECT count(*) FROM y2026") == 3 && f.number("SELECT count(*) FROM t") == 1);
        f.ok("DROP TABLE t");
        f.ok("DROP TABLE y2026");
    }
}

void rules(Fixture &f) {
    f.ok("CREATE TABLE t (id INTEGER PRIMARY KEY, n INTEGER, m DECIMAL(8,2)) PARTITION BY RANGE (n)");
    f.ok("ALTER TABLE t ADD PARTITION a VALUES FROM (0) TO (10)");
    f.refused("ALTER TABLE t ADD PARTITION a VALUES FROM (10) TO (20)");
    f.refused("ALTER TABLE t ADD PARTITION b VALUES FROM (9) TO (20)");
    f.refused("ALTER TABLE t ADD PARTITION b VALUES FROM (-5) TO (1)");
    f.refused("ALTER TABLE t ADD PARTITION b VALUES FROM (2) TO (3)");
    f.refused("ALTER TABLE t ADD PARTITION b VALUES FROM (MINVALUE) TO (MAXVALUE)");
    f.refused("ALTER TABLE t ADD PARTITION b VALUES FROM (20) TO (20)");
    f.refused("ALTER TABLE t ADD PARTITION b VALUES FROM ('x') TO ('y')");
    f.refused("ALTER TABLE t ADD PARTITION b VALUES FROM (NULL) TO (20)");
    f.ok("ALTER TABLE t ADD PARTITION b VALUES FROM (10) TO (20)");
    f.refused("INSERT INTO t VALUES (1, NULL, NULL)");
    f.refused("INSERT INTO t VALUES (1, 20, NULL)");
    f.ok("INSERT INTO t VALUES (1, 0, NULL), (2, 19, '9.10')");
    f.refused("UPDATE t SET n = 25 WHERE id = 1");
    f.refused("UPDATE t SET n = n + 25");
    f.refused("ALTER TABLE t DROP COLUMN n");
    f.refused("ALTER TABLE t DROP PARTITION c");
    f.refused("ALTER TABLE t DETACH PARTITION c");
    CHECK(f.number("SELECT count(*) FROM information_schema.partitions WHERE table_name = 't'") == 2);
    // A partition with rows that others refer to stays.
    f.ok("CREATE TABLE k (id INTEGER PRIMARY KEY, t INTEGER REFERENCES t(id) ON DELETE CASCADE)");
    f.ok("INSERT INTO k VALUES (1, 2)");
    f.refused("INSERT INTO k VALUES (2, 3)");
    f.refused("ALTER TABLE t DROP PARTITION b");
    f.refused("ALTER TABLE t DETACH PARTITION b");
    f.ok("ALTER TABLE t DROP PARTITION a");
    f.ok("DELETE FROM t WHERE id = 2");
    CHECK(f.number("SELECT count(*) FROM k") == 0);
    // Decimal bounds compare as numbers.
    f.ok("CREATE TABLE d (id INTEGER, m DECIMAL(8,2)) PARTITION BY RANGE (m)");
    f.ok("ALTER TABLE d ADD PARTITION low VALUES FROM ('0') TO ('9.5')");
    f.ok("ALTER TABLE d ADD PARTITION high VALUES FROM ('9.5') TO ('100')");
    f.ok("INSERT INTO d VALUES (1, '9.10'), (2, '10.00'), (3, '9.50')");
    f.refused("INSERT INTO d VALUES (4, '100')");
    CHECK(f.number("SELECT count(*) FROM d WHERE m > 9") == 3);
    f.ok("ALTER TABLE d DROP PARTITION low");
    CHECK(f.number("SELECT count(*) FROM d") == 2);
    f.ok("CREATE TABLE e (id INTEGER, n INTEGER) PARTITION BY RANGE (n)");
    f.ok("ALTER TABLE e ADD COLUMN partition INTEGER"); // Still a name for a column
    f.ok("ALTER TABLE e DROP COLUMN partition");
}

// Partitions of a database from before storage format 2 get their own storage with VACUUM.
void older_tables(Fixture &) {
    fw::FaultFileSystem fs;
    DatabaseConfig cfg;
    cfg.data_dir = "/old";
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    cfg.storage_format = 1U;
    CHECK(Database::init_fresh(cfg).ok());
    Database db;
    CHECK(db.open(cfg).ok());
    CHECK(db.bootstrap_admin("operator", "OperatorPass-2026!").ok());
    SqlSession admin;
    CHECK(db.authenticate("operator", "OperatorPass-2026!", admin).ok());
    const auto run = [&](std::string_view statement, bool expected = true) {
        sql::QueryResult result;
        const auto status = db.execute_sql(admin, statement, result);
        if (status.ok() != expected) std::cerr << statement << "\n -> " << status.format() << "\n";
        CHECK(status.ok() == expected);
        std::sort(result.rows.begin(), result.rows.end());
        return result.rows;
    };
    for (const std::string kind : {"COLUMN", "ROW"}) {
        run("CREATE " + kind + " TABLE " + kind + "s (id INTEGER PRIMARY KEY, n INTEGER, v TEXT) PARTITION BY RANGE (n)");
        run("CREATE INDEX i ON " + kind + "s (v)");
        run("INSERT INTO " + kind + "s VALUES (9, 99, 'before the first partition')");
        run("CREATE TABLE a PARTITION OF " + kind + "s FOR VALUES FROM (0) TO (10)");
        run("CREATE TABLE b PARTITION OF " + kind + "s FOR VALUES FROM (10) TO (20)");
        run("INSERT INTO " + kind + "s VALUES (1, 1, 'one'), (2, 12, 'two'), (3, 3, 'three')");
        run("INSERT INTO " + kind + "s VALUES (1, 12, 'one')", false);
        run("UPDATE " + kind + "s SET n = 4 WHERE id = 2");
        run("UPDATE " + kind + "s SET n = 12 WHERE id = 2");
    }
    const auto before = run("SELECT * FROM COLUMNs");
    CHECK(before.size() == 4U && run("SELECT * FROM ROWs") == before);
    CHECK(db.convert_storage().ok());
    for (const std::string table : {"COLUMNs", "ROWs"}) {
        CHECK(run("SELECT * FROM " + table) == before && run("SELECT * FROM " + table + " WHERE n = 12").size() == 1U);
        run("ALTER TABLE " + table + " DROP PARTITION a", false);
        run("VACUUM " + table);
        CHECK(run("SELECT * FROM " + table) == before && run("SELECT * FROM " + table + " WHERE v = 'two'").size() == 1U);
        run("UPDATE " + table + " SET v = 'changed' WHERE id = 9"); // In no partition
        run("INSERT INTO " + table + " VALUES (1, 12, 'one')", false);
        run("ALTER TABLE " + table + " DROP PARTITION a");
        CHECK(run("SELECT * FROM " + table).size() == 2U && run("SELECT * FROM " + table + " WHERE id = 1").empty());
    }
    admin = {};
    CHECK(db.close().ok());
}

} // namespace

int main(int argc, char **argv) {
    std::map<std::string, std::function<void(Fixture &)>> cases{
        {"storage", storage}, {"changes", changes}, {"rules", rules}, {"older_tables", older_tables}};
    for (unsigned seed = 1; seed <= 4U; ++seed) cases["same_as_plain_" + std::to_string(seed)] = [seed](Fixture &f) { same_as_plain(f, seed); };
    return run_case(argc, argv, cases);
}
