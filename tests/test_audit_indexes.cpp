// Hash, bitmap and full-text indexes, REINDEX and CHECK: the same results as without
// an index, also in the same transaction, after a crash and while others write
#include "audit_fixture.hpp"
#include "dbtest_sql.hpp"
#include "../src/cpp/statement_context.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <memory>
#include <random>
#include <set>
#include <thread>

namespace {

using sql::Value;
using Rows = std::vector<std::vector<Value>>;

constexpr const char *kUser = "operator";
constexpr const char *kPassword = "OperatorPass-2026!";

std::string show(const Value &value) {
    if (const auto *text = std::get_if<std::string>(&value)) return *text;
    if (const auto *number = std::get_if<std::int64_t>(&value)) return std::to_string(*number);
    return "NULL";
}

struct Server {
    fw::FaultFileSystem fs;
    DatabaseConfig cfg;
    std::unique_ptr<Database> db;
    SqlSession admin;

    Server() {
        cfg.data_dir = "/indexes";
        cfg.filesystem = &fs;
        cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
        CHECK(Database::init_fresh(cfg).ok());
        db = std::make_unique<Database>();
        CHECK(db->open(cfg).ok() && db->bootstrap_admin(kUser, kPassword).ok());
        CHECK(db->authenticate(kUser, kPassword, admin).ok());
    }
    fw::Status run(std::string_view statement, sql::QueryResult &out) { return db->execute_sql(admin, statement, out); }
    Rows ok(std::string_view statement) {
        sql::QueryResult result;
        const auto status = run(statement, result);
        if (!status.ok()) std::cerr << statement.substr(0, 200) << "\n  -> " << status.format() << '\n';
        CHECK(status.ok());
        return std::move(result.rows);
    }
    Rows sorted(std::string_view statement) {
        auto rows = ok(statement);
        std::sort(rows.begin(), rows.end());
        return rows;
    }
    void refused(std::string_view statement, ugarit_status_t code) {
        sql::QueryResult result;
        const auto status = run(statement, result);
        if (status.code != code) std::cerr << statement.substr(0, 200) << "\n  -> " << status.format() << '\n';
        CHECK(status.code == code);
    }
    std::string plan(const std::string &query) {
        std::string out;
        for (const auto &row : ok("EXPLAIN " + query)) {
            for (const auto &value : row) {
                if (const auto *text = std::get_if<std::string>(&value)) out += *text + " ";
            }
            out += "\n";
        }
        return out;
    }
    void uses(const std::string &query, const std::string &what) {
        const auto text = plan(query);
        if (text.find(what) == std::string::npos) std::cerr << query << "\n" << text;
        CHECK(text.find(what) != std::string::npos);
    }
    // Every index has exactly the entries of the rows.
    void good(const std::string &table) {
        for (const auto &row : ok("CHECK TABLE " + table)) {
            if (row[2] == Value{std::string("OK")}) continue;
            for (const auto &value : row) std::cerr << show(value) << " ";
            std::cerr << "\n";
            CHECK(false);
        }
    }
    void restart(bool clean) {
        if (clean) CHECK(db->close().ok());
        admin = {};
        db.reset();
        if (!clean) fs.simulate_power_loss();
        db = std::make_unique<Database>();
        CHECK(db->open(cfg).ok() && db->authenticate(kUser, kPassword, admin).ok());
    }
};

// Names in German, French and Arabic, as people type them
void dbtest(Fixture &) {
    Server s;
    std::string_view script = kDbtestSql;
    while (!script.empty()) {
        const auto end = script.find('\n');
        const auto line = script.substr(0, end);
        script.remove_prefix(end == std::string_view::npos ? script.size() : end + 1U);
        if (!line.empty() && !line.starts_with("--")) s.ok(line);
    }
    const std::vector<std::pair<std::string, std::string>> searches{
        {"strasse", "Straßen"}, {"Söhne", "Straßen"}, {"soehne", "Straßen"}, {"cafe etoile", "Café"}, {"CAFÉ", "Café"},
        {"النور", "شركة"}, {"\"شركة النور\"", "شركة"}, {"harbor OR nordlicht", "Blue|Nordlicht"}, {"olive -golden", "none"}, {"phoe*", "Phoenix"}};
    const auto check = [&](const std::string &where) {
        for (const auto &[text, starts] : searches) {
            Rows expected;
            for (const auto &row : s.sorted("SELECT name FROM sales.customers")) {
                const auto &name = std::get<std::string>(row[0]);
                for (std::size_t at = 0; at <= starts.size();) {
                    const auto end = std::min(starts.find('|', at), starts.size());
                    if (name.starts_with(starts.substr(at, end - at))) expected.push_back(row);
                    at = end + 1U;
                }
            }
            const auto query = "SELECT name FROM sales.customers WHERE text_match(name, '" + text + "'" + where + ")";
            const auto found = s.sorted(query);
            if (found != expected) std::cerr << query << ": " << found.size() << " instead of " << expected.size() << "\n";
            CHECK(found == expected);
        }
    };
    check(", 'german'");
    s.ok("CREATE INDEX names ON sales.customers USING FULLTEXT (name) LANGUAGE german");
    s.ok("ANALYZE TABLE sales.customers");
    check("");
    check(", 'german'");
    s.uses("SELECT id FROM sales.customers WHERE text_match(name, 'cafe')", "FULLTEXT_LOOKUP");
    CHECK(s.ok("SELECT id FROM hr.employees WHERE text_match(name, 'jurgen')").size() == 6U);
    CHECK(s.ok("SELECT id FROM hr.employees WHERE text_match(name, 'mueller', 'german')").size() == 10U);
    s.ok("INSERT INTO sales.customers VALUES (900, 'Das kleine Café an der Straße', NULL, 'Germany', 'Berlin', '2026-01-01 00:00:00')");
    CHECK(s.ok("SELECT id FROM sales.customers WHERE text_match(name, 'cafe strassen')") == Rows{{std::int64_t{900}}});
    const auto best = s.ok("SELECT id, text_rank(name, 'cafe') FROM sales.customers WHERE text_match(name, 'cafe') ORDER BY text_rank(name, 'cafe') DESC, id");
    CHECK(best.size() == 18U && std::get<double>(best.front()[1]) > std::get<double>(best.back()[1]) && best.back()[0] == Value{std::int64_t{900}});
    s.good("sales.customers");
    CHECK(s.db->close().ok());
}

std::string random_text(std::mt19937_64 &random) {
    static const std::vector<std::string> words{"storm", "sea", "ships", "ship", "Hafen", "Häfen", "café", "cafes", "بحر", "البحر", "wind", "x1"};
    std::string out;
    for (auto n = random() % 6U; n > 0U; --n) out += (out.empty() ? "" : " ") + words[random() % words.size()];
    return out;
}

// The same random statements on a table with all kinds of indexes and on one without
void same_as_plain(unsigned seed) {
    Server s;
    std::mt19937_64 random(seed);
    const auto below = [&](std::uint64_t n) { return random() % n; };
    const std::string kind = seed % 2U == 1U ? "COLUMN" : "ROW", language = seed < 3U ? "english" : "german";
    const auto partitions = seed == 4U ? " PARTITION BY HASH (id) PARTITIONS 3" : "";
    for (const char *table : {"p", "r"}) {
        s.ok("CREATE " + kind + " TABLE " + table + " (id INTEGER PRIMARY KEY, a INTEGER, b TEXT, c BOOLEAN, h TEXT, t TEXT)" + (*table == 'p' ? partitions : ""));
    }
    const auto row = [&](std::uint64_t id) {
        return "(" + std::to_string(id) + ", " + (below(10) == 0U ? "NULL" : std::to_string(below(6))) + ", 'b" + std::to_string(below(4)) + "', " +
               (below(2) == 0U ? "true" : "false") + ", " + (below(10) == 0U ? "NULL" : "'h" + std::to_string(below(300)) + "'") + ", '" + random_text(random) + "')";
    };
    const auto both = [&](const std::string &before, const std::string &after) {
        s.ok(before + "p" + after);
        s.ok(before + "r" + after);
    };
    std::uint64_t next = 0;
    const auto insert = [&](std::uint64_t n) {
        std::string values;
        for (std::uint64_t i = 0; i < n; ++i) values += (i == 0U ? " VALUES " : ", ") + row(next++);
        both("INSERT INTO ", values);
    };
    for (int i = 0; i < 5; ++i) insert(500);
    s.ok("CREATE INDEX a ON p USING BITMAP (a)");
    s.ok("CREATE INDEX b ON p USING BITMAP (b)");
    s.ok("CREATE INDEX c ON p USING BITMAP (c)");
    s.ok("CREATE INDEX h ON p USING HASH (h)");
    s.ok("CREATE INDEX two ON p USING HASH (a, b)");
    s.ok("CREATE INDEX t ON p USING FULLTEXT (t) LANGUAGE " + language);
    s.ok("CREATE INDEX plain ON p (h, a)");
    s.good("p");
    s.ok("ANALYZE TABLE p");
    s.uses("SELECT id FROM p WHERE h = 'h7'", "INDEX_LOOKUP");
    s.uses("SELECT id FROM p WHERE a = 2 AND b = 'b1' AND c = true", "BITMAP_LOOKUP");
    s.uses("SELECT id FROM p WHERE text_match(t, 'storm \"sea ships\"')", "FULLTEXT_LOOKUP");
    const auto condition = [&](const auto &self, int depth) -> std::string {
        switch (below(depth > 0 ? 9U : 6U)) {
        case 0: return "a = " + std::to_string(below(7));
        case 1: return "b = 'b" + std::to_string(below(5)) + "'";
        case 2: return below(2) == 0U ? "c = true" : "c = false";
        case 3: return "h = 'h" + std::to_string(below(300)) + "'";
        case 4: return "a IN (" + std::to_string(below(7)) + ", " + std::to_string(below(7)) + ")";
        case 5: {
            static const std::vector<std::string> queries{"storm", "ship", "sea wind", "\"sea storm\"", "hafen OR cafe", "sea -storm", "sto*", "بحر", "x1 ship"};
            return "text_match(t, '" + queries[below(queries.size())] + "', '" + language + "')";
        }
        case 6: return "id < " + std::to_string(below(next + 1U));
        default: return "(" + self(self, depth - 1) + (below(2) == 0U ? " AND " : " OR ") + self(self, depth - 1) + ")";
        }
    };
    const auto compare = [&](int times) {
        for (int i = 0; i < times; ++i) {
            const auto where = " WHERE " + condition(condition, 3);
            const auto p = s.sorted("SELECT * FROM p" + where), r = s.sorted("SELECT * FROM r" + where);
            if (p != r) std::cerr << where << ": " << p.size() << " and " << r.size() << "\n" << s.plan("SELECT * FROM p" + where);
            CHECK(p == r);
        }
    };
    compare(100);
    for (int step = 0; step < 60; ++step) {
        switch (below(6)) {
        case 0: insert(1U + below(40)); break;
        case 1: both("DELETE FROM ", " WHERE id % 37 = " + std::to_string(below(37))); break;
        case 2: both("UPDATE ", " SET a = " + std::to_string(below(6)) + ", t = '" + random_text(random) + "' WHERE id % 41 = " + std::to_string(below(41))); break;
        case 3: both("UPDATE ", " SET h = 'h" + std::to_string(below(300)) + "', c = NULL WHERE " + condition(condition, 1) + " AND id % 5 = 0"); break;
        case 4: both("UPDATE ", " SET b = 'b9' WHERE id = " + std::to_string(below(next))); break;
        default: both("DELETE FROM ", " WHERE id = " + std::to_string(below(next)));
        }
        compare(6);
        if (step == 15) s.ok("REINDEX TABLE p");
        if (step == 25) s.restart(false);
        if (step == 30) s.ok("REINDEX INDEX b ON p");
        if (step == 40) s.ok("VACUUM p");
        if (step == 50) s.restart(true);
        if (step % 10 == 0) s.good("p");
    }
    s.good("p");
    for (const auto &index : s.ok("CHECK TABLE p")) std::cout << show(index[0]) << " " << show(index[3]) << "\n";
    CHECK(s.db->close().ok());
}

// Rows come and go in the searches of their own transaction, and a rollback takes them back.
void transactions(Fixture &) {
    Server s;
    for (const std::string kind : {"ROW", "COLUMN"}) {
        const std::string t = kind == "ROW" ? "rows_t" : "columns_t";
        s.ok("CREATE " + kind + " TABLE " + t + " (id INTEGER PRIMARY KEY, h TEXT, b INTEGER, t TEXT)");
        std::string insert = "INSERT INTO " + t + " VALUES ";
        for (int i = 0; i < 3000; ++i) insert += (i == 0 ? "(" : ", (") + std::to_string(i) + ", 'h" + std::to_string(i) + "', " + std::to_string(i % 1000) + ", 'word" + std::to_string(i) + "')";
        s.ok(insert);
        s.ok("CREATE INDEX h ON " + t + " USING HASH (h)");
        s.ok("CREATE INDEX b ON " + t + " USING BITMAP (b)");
        s.ok("CREATE INDEX t ON " + t + " USING FULLTEXT (t)");
        s.ok("ANALYZE TABLE " + t);
        const std::vector<std::string> finds{"h = 'new'", "b = 5000", "text_match(t, 'fresh')"};
        s.uses("SELECT id FROM " + t + " WHERE " + finds[0], "INDEX_LOOKUP");
        s.uses("SELECT id FROM " + t + " WHERE " + finds[1], "BITMAP_LOOKUP");
        s.uses("SELECT id FROM " + t + " WHERE " + finds[2], "FULLTEXT_LOOKUP");
        for (const bool keep : {false, true}) {
            SqlSession session;
            CHECK(s.db->authenticate(kUser, kPassword, session).ok());
            const auto run = [&](const std::string &statement) {
                sql::QueryResult result;
                const auto status = s.db->execute_sql(session, statement, result);
                if (!status.ok()) std::cerr << statement << "\n" << status.format() << "\n";
                CHECK(status.ok());
                return result.rows.size();
            };
            run("BEGIN");
            const auto all = [&](std::size_t rows) {
                for (const auto &find : finds) CHECK(run("SELECT id FROM " + t + " WHERE " + find) == rows);
            };
            all(0);
            run("INSERT INTO " + t + " VALUES (9000, 'new', 5000, 'a fresh word')");
            all(1);
            run("UPDATE " + t + " SET h = 'new', b = 5000, t = 'fresh' WHERE id = 7");
            all(2);
            for (const auto &find : finds) CHECK(s.ok("SELECT id FROM " + t + " WHERE " + find).empty()); // Others do not see them.
            CHECK(run("SELECT id FROM " + t + " WHERE h = 'h7'") == 0U && run("SELECT id FROM " + t + " WHERE text_match(t, 'word7')") == 0U);
            run("DELETE FROM " + t + " WHERE id = 9000");
            all(1);
            run(keep ? "COMMIT" : "ROLLBACK");
            for (const auto &find : finds) CHECK(s.ok("SELECT id FROM " + t + " WHERE " + find).size() == (keep ? 1U : 0U));
        }
        s.restart(false);
        for (const auto &find : finds) CHECK(s.ok("SELECT id FROM " + t + " WHERE " + find).size() == 1U);
        s.good(t);
    }
    CHECK(s.db->close().ok());
}

// Writers go on while the indexes are built again, and nothing of theirs is lost.
void reindex(Fixture &) {
    Server s;
    for (const std::string kind : {"ROW", "COLUMN"}) {
        const std::string t = kind == "ROW" ? "rows_t" : "columns_t";
        s.ok("CREATE " + kind + " TABLE " + t + " (id INTEGER PRIMARY KEY, h TEXT, b INTEGER, t TEXT, u INTEGER)");
        for (int part = 0; part < 4; ++part) {
            std::string insert = "INSERT INTO " + t + " VALUES ";
            for (int i = part * 2500; i < (part + 1) * 2500; ++i) {
                insert += (i % 2500 == 0 ? "(" : ", (") + std::to_string(i) + ", 'h" + std::to_string(i) + "', " + std::to_string(i % 10) + ", 'word" + std::to_string(i % 100) + "', " + std::to_string(i) + ")";
            }
            s.ok(insert);
        }
        s.ok("CREATE INDEX h ON " + t + " USING HASH (h)");
        s.ok("CREATE INDEX b ON " + t + " USING BITMAP (b)");
        s.ok("CREATE INDEX t ON " + t + " USING FULLTEXT (t)");
        s.ok("CREATE INDEX hb ON " + t + " (h, b)");
        s.ok("CREATE UNIQUE INDEX u ON " + t + " (u)");
        std::atomic<bool> stop{false};
        std::atomic<int> writes{0}, during{0};
        std::atomic<bool> building{false};
        std::vector<std::thread> threads;
        for (int n = 0; n < 2; ++n) {
            threads.emplace_back([&, n] {
                SqlSession session;
                CHECK(s.db->authenticate(kUser, kPassword, session).ok());
                std::mt19937_64 random(static_cast<unsigned>(n) + 1U);
                sql::QueryResult result;
                for (int i = 0; !stop; ++i) {
                    const auto id = std::to_string(random() % 5000U * 2U + static_cast<unsigned>(n));
                    const auto value = std::to_string(random() % 10U);
                    std::string statement;
                    if (i % 5 == 0) statement = "DELETE FROM " + t + " WHERE id = " + id;
                    else if (i % 5 == 1) statement = "INSERT INTO " + t + " VALUES (" + std::to_string(20000 + i * 2 + n) + ", 'h" + value + "', " + value + ", 'new word" + value + "', " + std::to_string(20000 + i * 2 + n) + ")";
                    else statement = "UPDATE " + t + " SET h = 'x" + value + "', b = " + value + ", t = 'changed word" + value + "' WHERE id = " + id;
                    const auto status = s.db->execute_sql(session, statement, result);
                    if (status.ok()) {
                        ++writes;
                        if (building) ++during;
                    } else {
                        if (status.code != UGARIT_ERR_WRITE_BUSY && status.code != UGARIT_ERR_STALE_SNAPSHOT) std::cerr << statement << "\n" << status.format() << "\n";
                        CHECK(status.code == UGARIT_ERR_WRITE_BUSY || status.code == UGARIT_ERR_STALE_SNAPSHOT);
                    }
                }
            });
        }
        const auto rebuild = [&](const std::string &statement) {
            building = true;
            s.ok(statement);
            building = false;
            s.good(t);
        };
        rebuild("REINDEX TABLE " + t);
        rebuild("REINDEX INDEX b ON " + t);
        rebuild("REINDEX INDEX u ON " + t);
        stop = true;
        for (auto &thread : threads) thread.join();
        std::cout << t << ": " << writes << " writes, " << during << " during REINDEX\n";
        CHECK(during > 5);
        s.good(t);
        CHECK(s.sorted("SELECT id FROM " + t + " WHERE h = 'x3'") == s.sorted("SELECT id FROM " + t + " WHERE concat(h, '') = 'x3'"));
        s.refused("REINDEX INDEX none ON " + t, UGARIT_ERR_NOT_FOUND);
        s.refused("INSERT INTO " + t + " SELECT 50000, 'x', 1, 'x', max(u) FROM " + t, UGARIT_ERR_ALREADY_EXISTS);
    }
    CHECK(s.db->close().ok());
}

struct StopAfter final : ugarit::dbms::CancelRequest {
    int left;
    explicit StopAfter(int n) : left(n) {}
    bool cancelled() override { return --left < 0; }
};

// A REINDEX that a user or a power loss stops leaves the old indexes in use.
void reindex_stopped(Fixture &) {
    Server s;
    s.ok("CREATE TABLE t (id INTEGER PRIMARY KEY, h TEXT, b INTEGER)");
    std::string insert = "INSERT INTO t VALUES ";
    for (int i = 0; i < 4000; ++i) insert += (i == 0 ? "(" : ", (") + std::to_string(i) + ", 'h" + std::to_string(i) + "', " + std::to_string(i % 10) + ")";
    s.ok(insert);
    s.ok("CREATE INDEX h ON t USING HASH (h)");
    s.ok("CREATE INDEX b ON t USING BITMAP (b)");
    int stopped = 0;
    for (int after = 0; after < 40; ++after) {
        StopAfter request(after);
        sql::QueryResult result;
        fw::Status status;
        {
            const ugarit::dbms::CancelRequestScope scope(request);
            status = s.run("REINDEX TABLE t", result);
        }
        if (status.ok()) break;
        ++stopped;
        s.ok("UPDATE t SET h = 'n" + std::to_string(after) + "' WHERE id = " + std::to_string(after));
        CHECK(s.ok("SELECT id FROM t WHERE h = 'n" + std::to_string(after) + "'").size() == 1U);
    }
    std::cout << stopped << " times stopped\n";
    CHECK(stopped > 1);
    s.good("t");
    s.ok("REINDEX TABLE t");
    // What is left in the storage after a power loss in the middle
    std::atomic<bool> done{false};
    std::thread worker([&] {
        SqlSession session;
        sql::QueryResult result;
        CHECK(s.db->authenticate(kUser, kPassword, session).ok());
        while (!done) (void)s.db->execute_sql(session, "REINDEX TABLE t", result);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    s.fs.simulate_power_loss();
    done = true;
    worker.join();
    s.restart(false);
    s.good("t");
    s.ok("INSERT INTO t VALUES (9000, 'after', 3)");
    CHECK(s.ok("SELECT id FROM t WHERE h = 'after'").size() == 1U && s.ok("SELECT id FROM t WHERE b = 3").size() == 401U);
    s.ok("REINDEX TABLE t");
    s.good("t");
    CHECK(s.db->close().ok());
}

// CHECK finds what does not fit, a restart does not build indexes again, and REINDEX does.
void damaged(Fixture &) {
    Server s;
    for (const std::string kind : {"ROW", "COLUMN"}) {
        const std::string t = kind == "ROW" ? "rows_t" : "columns_t";
        s.ok("CREATE " + kind + " TABLE " + t + " (id INTEGER PRIMARY KEY, h TEXT, b INTEGER, t TEXT, p INTEGER)");
        s.ok("INSERT INTO " + t + " VALUES (1, 'one', 1, 'first word', 1), (2, 'two', 1, 'second word', 2), (3, 'three', 2, 'third', 3)");
        s.ok("CREATE INDEX h ON " + t + " USING HASH (h)");
        s.ok("CREATE INDEX b ON " + t + " USING BITMAP (b)");
        s.ok("CREATE INDEX t ON " + t + " USING FULLTEXT (t)");
        s.ok("CREATE INDEX hb ON " + t + " (h, b)");
        s.ok("CREATE INDEX p ON " + t + " (p)");
        s.good(t);
        const auto names = s.ok("CHECK TABLE " + t);
        CHECK(names.size() == 5U || names.size() == 6U);
        // Removes one entry of each index that has its own keys.
        const auto schema = [&] {
            fw::MvccTransaction tx;
            fw::TableSchema out;
            CHECK(s.db->begin_transaction(tx).ok() && s.db->catalog()->get_table(tx, t, &out).ok());
            s.db->abort_transaction(tx);
            return out;
        }();
        const auto id = std::to_string(schema.table_id);
        fw::MvccTransaction tx;
        CHECK(s.db->begin_transaction(tx).ok());
        std::vector<fw::MvccRow> rows;
        CHECK(s.db->store()->scan_prefix(tx, "__midx/" + id + "/", &rows).ok());
        std::set<std::string> seen;
        for (const auto &row : rows) {
            const auto root = row.key.substr(0, row.key.find('/', ("__midx/" + id + "/").size() + 1U) + 1U);
            if (row.key == root || !seen.insert(root).second) continue;
            CHECK(s.db->store()->del(tx, row.key).ok());
        }
        CHECK(seen.size() >= 4U && s.db->commit_transaction(tx).ok());
        const auto damaged = [&] {
            std::size_t n = 0;
            for (const auto &row : s.ok("CHECK TABLE " + t)) n += row[2] == Value{std::string("DAMAGED")} ? 1U : 0U;
            return n;
        };
        CHECK(damaged() == 4U);
        s.restart(true);
        CHECK(damaged() == 4U);
        CHECK(s.ok("CHECK INDEX p ON " + t)[0][2] == Value{std::string("OK")});
        s.ok("REINDEX INDEX hb ON " + t);
        CHECK(damaged() == 3U);
        s.ok("REINDEX TABLE " + t);
        s.good(t);
        CHECK(s.ok("SELECT id FROM " + t + " WHERE h = 'two'").size() == 1U && s.ok("SELECT id FROM " + t + " WHERE b = 1").size() == 2U);
    }
    // Only administrators, and not inside a transaction
    SqlSession reader;
    sql::QueryResult result;
    CHECK(s.db->execute_sql(s.admin, "CREATE USER reader", result, "ReaderPass-2026!").ok());
    CHECK(s.db->authenticate("reader", "ReaderPass-2026!", reader).ok());
    CHECK(s.db->execute_sql(reader, "CHECK TABLE rows_t", result).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(s.db->execute_sql(reader, "REINDEX TABLE rows_t", result).code == UGARIT_ERR_PERMISSION_DENIED);
    s.ok("BEGIN");
    CHECK(!s.db->execute_sql(s.admin, "REINDEX TABLE rows_t", result).ok());
    s.ok("ROLLBACK");
    reader = {};
    CHECK(s.db->close().ok());
}

// Changes of the table keep the kinds of its indexes.
void definitions(Fixture &) {
    Server s;
    for (const std::string kind : {"ROW", "COLUMN"}) {
        const std::string t = kind == "ROW" ? "rows_t" : "columns_t";
        s.ok("CREATE " + kind + " TABLE " + t + " (id INTEGER PRIMARY KEY, h TEXT, b INTEGER, t TEXT, d DECIMAL(8,2))");
        s.ok("INSERT INTO " + t + " VALUES (1, 'one', 1, 'the ships', '1.50'), (2, 'two', 1, 'a ship', '2.50'), (3, NULL, NULL, NULL, NULL)");
        s.ok("CREATE INDEX h ON " + t + " USING HASH (h)");
        s.ok("CREATE INDEX b ON " + t + " (b) USING BITMAP");
        s.ok("CREATE INDEX t ON " + t + " USING FULLTEXT (t) LANGUAGE english");
        s.ok("CREATE INDEX d ON " + t + " USING BITMAP (d)");
        const auto check = [&](const std::string &when) {
            const auto indexes = s.sorted("SELECT index_name, index_type, language FROM information_schema.indexes WHERE table_name = '" + t + "' AND index_name IN ('h', 'b', 't', 'd')");
            const Rows expected{{std::string("b"), std::string("BITMAP"), std::monostate{}}, {std::string("d"), std::string("BITMAP"), std::monostate{}},
                                {std::string("h"), std::string("HASH"), std::monostate{}}, {std::string("t"), std::string("FULLTEXT"), std::string("english")}};
            if (indexes != expected) std::cerr << t << " " << when << "\n";
            CHECK(indexes == expected);
            s.good(t);
            CHECK(s.ok("SELECT id FROM " + t + " WHERE text_match(t, 'ship')").size() == 2U); // In the language of the index
            CHECK(s.ok("SELECT id FROM " + t + " WHERE d = '2.50'").size() == 1U);
        };
        check("new");
        s.ok("ALTER TABLE " + t + " ADD COLUMN e INTEGER");
        check("with a column more");
        s.ok("ALTER TABLE " + t + " DROP COLUMN e");
        check("with a column less");
        s.ok("ALTER TABLE " + t + " CONVERT TO " + (kind == "ROW" ? "COLUMN" : "ROW"));
        check("converted");
        s.refused("CREATE INDEX h ON " + t + " USING HASH (b)", UGARIT_ERR_ALREADY_EXISTS);
        s.refused("CREATE INDEX x ON " + t + " USING FULLTEXT (b)", UGARIT_ERR_INVALID_ARG);
        s.refused("CREATE INDEX x ON " + t + " USING FULLTEXT (h) LANGUAGE klingon", UGARIT_ERR_INVALID_ARG);
        s.refused("CREATE INDEX x ON " + t + " USING BITMAP (b, h)", UGARIT_ERR_INVALID_ARG);
        s.refused("CREATE UNIQUE INDEX x ON " + t + " USING HASH (b)", UGARIT_ERR_INVALID_ARG);
        s.refused("SELECT text_match(t, 'x', 'klingon') FROM " + t, UGARIT_ERR_INVALID_ARG);
        CHECK((s.ok("SELECT text_match(t, 'ship'), text_match(NULL, 'ship') FROM " + t + " WHERE id = 3") == Rows{{std::monostate{}, std::monostate{}}}));
        s.ok("DROP INDEX b ON " + t);
        s.ok("DROP INDEX d ON " + t);
        s.good(t);
        s.ok("CREATE INDEX b ON " + t + " USING BITMAP (b)");
        CHECK(s.ok("SELECT id FROM " + t + " WHERE b = 1").size() == 2U);
        s.ok("DROP TABLE " + t);
    }
    CHECK(s.db->close().ok());
}

} // namespace

int main(int argc, char **argv) {
    std::map<std::string, std::function<void(Fixture &)>> cases{
        {"dbtest", dbtest}, {"transactions", transactions}, {"reindex", reindex}, {"reindex_stopped", reindex_stopped}, {"damaged", damaged}, {"definitions", definitions}};
    for (unsigned seed = 1; seed <= 4U; ++seed) cases["same_as_plain_" + std::to_string(seed)] = [seed](Fixture &) { same_as_plain(seed); };
    return run_case(argc, argv, cases);
}
