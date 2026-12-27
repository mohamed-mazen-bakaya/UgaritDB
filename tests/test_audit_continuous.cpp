// Materialized views that keep themselves up to date: always the same as their query, whatever changes the table
#include "audit_server.hpp"
#include "dbtest_sql.hpp"

#include <atomic>
#include <chrono>
#include <random>
#include <sstream>
#include <thread>

namespace {

struct View {
    std::string name, query;
};

void same(Server &s, const View &view, bool refresh = true) {
    if (refresh) s.ok("REFRESH MATERIALIZED VIEW " + view.name);
    const auto is = s.sorted("SELECT * FROM " + view.name), wanted = s.sorted(view.query);
    if (is != wanted) {
        std::cerr << view.name << " has " << is.size() << " rows and not " << wanted.size() << ": " << view.query << "\n";
        for (std::size_t r = 0; r < std::max(is.size(), wanted.size()); ++r) {
            if (r < is.size() && r < wanted.size() && is[r] == wanted[r]) continue;
            for (const auto *rows : {&is, &wanted}) {
                for (std::size_t c = 0; r < rows->size() && c < (*rows)[r].size(); ++c) std::cerr << show((*rows)[r][c]) << " | ";
                std::cerr << "\n";
            }
            break;
        }
    }
    CHECK(is == wanted);
}

std::vector<View> views(const std::string &table) {
    return {
        {"v_all", "SELECT COUNT(*) AS n, COUNT(big) AS bigs, SUM(big) AS s, MIN(big) AS low, MAX(word) AS high, AVG(price) AS mean FROM " + table},
        {"v_one", "SELECT kind, COUNT(*) AS n, SUM(price) AS total, AVG(price) AS mean, MIN(price) AS low, MAX(price) AS high FROM " + table + " GROUP BY kind"},
        {"v_real", "SELECT kind, yes, SUM(part) AS total, AVG(part) AS mean, MIN(part) AS low, MAX(part) AS high, AVG(big) AS big FROM " + table + " GROUP BY kind, yes"},
        {"v_where", "SELECT word, MAX(big) AS high, MIN(moment) AS first FROM " + table + " WHERE yes AND kind IN (1, 2, 3) GROUP BY word"},
        {"v_having", "SELECT upper(word) AS w, SUM(big + 1) / COUNT(*) AS x, CASE WHEN COUNT(*) > 3 THEN 'many' ELSE 'few' END AS size FROM " + table +
                         " GROUP BY upper(word) HAVING COUNT(*) > 1 AND SUM(big) IS NOT NULL"},
        {"v_name", "SELECT mod(id, 7) AS piece, SUM(CASE WHEN yes THEN big ELSE part END) AS mixed FROM " + table + " GROUP BY piece"},
        {"v_keys", "SELECT kind, word FROM " + table + " AS a WHERE a.kind = 2 GROUP BY a.kind, word"},
    };
}

std::string some_value(std::mt19937 &random, const std::string &column) {
    const auto pick = [&](std::uint32_t count) { return random() % count; };
    if (pick(7) == 0) return "NULL";
    if (column == "kind") return std::to_string(pick(5));
    if (column == "yes") return pick(2) == 0 ? "TRUE" : "FALSE";
    if (column == "word") return "'w" + std::to_string(pick(6)) + "'";
    if (column == "big") return std::to_string(static_cast<std::int64_t>(pick(2000)) - 1000);
    if (column == "price") return "'" + std::to_string(pick(500)) + "." + std::to_string(pick(100) + 100).substr(1) + "'";
    if (column == "part") return std::to_string(static_cast<double>(pick(1000)) / 7.0 - 50.0) + (pick(9) == 0 ? "e15" : "");
    return "'2026-01-" + std::to_string(pick(28) + 101).substr(1) + " 10:00:00'";
}

constexpr const char *kColumns = "(id BIGINT PRIMARY KEY, kind BIGINT, yes BOOLEAN, word TEXT, big BIGINT, price DECIMAL(12,2), part DOUBLE, moment TIMESTAMP)";
const std::vector<std::string> kNames{"kind", "yes", "word", "big", "price", "part", "moment"};

// One change of rows between first and last
std::string change(std::mt19937 &random, const std::string &table, std::int64_t first, std::int64_t &last) {
    const auto some = [&] { return std::to_string(first + static_cast<std::int64_t>(random() % static_cast<std::uint64_t>(last - first + 1))); };
    switch (random() % 6U) {
    case 0: return "DELETE FROM " + table + " WHERE id = " + some();
    case 1: return "DELETE FROM " + table + " WHERE id >= " + std::to_string(first) + " AND id <= " + std::to_string(last) + " AND kind = " + std::to_string(random() % 5U) + " AND big > " + std::to_string(random() % 900U);
    case 2:
    case 3: {
        const auto &column = kNames[random() % kNames.size()];
        return "UPDATE " + table + " SET " + column + " = " + some_value(random, column) + " WHERE id >= " + some() + " AND id <= " + some();
    }
    default: {
        std::string rows;
        for (std::uint32_t i = 0; i < 1U + random() % 20U; ++i) {
            rows += (i == 0U ? "(" : ", (") + std::to_string(++last);
            for (const auto &column : kNames) rows += ", " + some_value(random, column);
            rows += ")";
        }
        return "INSERT INTO " + table + " (id, kind, yes, word, big, price, part, moment) VALUES " + rows;
    }
    }
}

void random_changes(const std::string &kind, unsigned seed) {
    Server s;
    s.ok("CREATE " + kind + " TABLE t " + kColumns);
    s.ok("CREATE INDEX by_kind ON t (kind)");
    std::mt19937 random(seed);
    std::int64_t last = 1;
    const auto all = views("t");
    for (std::size_t v = 0; v < all.size(); ++v) {
        // Some views begin with rows.
        s.ok("CREATE MATERIALIZED VIEW " + all[v].name + " CONTINUOUS AS " + all[v].query);
        same(s, all[v], false);
        for (int i = 0; i < 4; ++i) s.ok(change(random, "t", 1, last));
    }
    s.ok("CREATE INDEX high_of_v ON v_one (n)");
    s.ok("CREATE MATERIALIZED VIEW v_of_view CONTINUOUS AS SELECT n, COUNT(*) AS times FROM v_one GROUP BY n");
    for (int round = 0; round < 40; ++round) {
        const bool together = random() % 3U == 0U;
        if (together) s.ok("BEGIN");
        for (std::uint32_t i = 0; i < 1U + random() % 5U; ++i) {
            if (together && random() % 4U == 0U) {
                s.ok("SAVEPOINT here");
                auto ignored = last;
                s.ok(change(random, "t", 1, ignored));
                s.ok("ROLLBACK TO SAVEPOINT here");
            }
            s.ok(change(random, "t", 1, last));
        }
        if (together) s.ok(random() % 4U == 0U ? "ROLLBACK" : "COMMIT");
        for (const auto &view : all) {
            if (random() % 3U != 0U) same(s, view);
        }
        same(s, {"v_of_view", "SELECT n, COUNT(*) FROM v_one GROUP BY n"});
        if (round % 10 == 9) s.restart(round % 20 == 9);
        if (round == 15) s.ok("ALTER TABLE t CONVERT TO " + std::string(kind == "ROW" ? "COLUMN" : "ROW"));
        if (round == 25) s.ok("ALTER TABLE t ADD COLUMN more BIGINT DEFAULT 5");
        if (round == 30) s.ok("VACUUM t");
    }
    s.good("v_one");
    CHECK(s.ok("SELECT * FROM v_one WHERE n = (SELECT MAX(n) FROM v_one)") == s.ok("SELECT * FROM v_one WHERE n + 0 = (SELECT MAX(n) FROM v_one)"));
    s.ok("DELETE FROM t");
    for (const auto &view : all) same(s, view);
    CHECK(s.ok("SELECT * FROM v_one").empty() && s.ok("SELECT * FROM v_all").size() == 1U);
}
void same_rows(Fixture &) { random_changes("ROW", 1U); }
void same_columns(Fixture &) { random_changes("COLUMN", 2U); }

void wait_for(Server &s, const std::function<bool()> &good) {
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    while (!good()) {
        if (std::chrono::steady_clock::now() > until) {
            for (const auto &row : s.ok("SELECT * FROM information_schema.continuous_views")) std::cerr << show(row[0]) << " " << show(row[2]) << " " << show(row[3]) << "\n";
        }
        CHECK(std::chrono::steady_clock::now() < until);
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
}

// The database brings views up to date by itself while several sessions write. A reader never sees half a transaction.
void worker(Fixture &) {
    Server s;
    s.cfg.automatic_views = true;
    s.cfg.view_interval = std::chrono::milliseconds(5);
    s.restart(true);
    s.ok(std::string("CREATE COLUMN TABLE t ") + kColumns);
    s.ok("CREATE ROW TABLE accounts (id BIGINT PRIMARY KEY, owner BIGINT, amount BIGINT)");
    s.ok("INSERT INTO accounts SELECT i, mod(i, 10), 100 FROM GENERATE_SERIES(1, 50) AS g (i)");
    const auto all = views("t");
    for (const auto &view : all) s.ok("CREATE MATERIALIZED VIEW " + view.name + " CONTINUOUS AS " + view.query);
    const View sums{"v_sum", "SELECT owner, SUM(amount) AS amount FROM accounts GROUP BY owner"};
    s.ok("CREATE MATERIALIZED VIEW v_sum CONTINUOUS AS " + sums.query);
    const auto up_to_date = [&] { return s.ok("SELECT * FROM information_schema.continuous_views WHERE NOT up_to_date").empty(); };
    for (int round = 0; round < 2; ++round) {
        std::vector<SqlSession> sessions(3);
        for (auto &session : sessions) CHECK(s.db->authenticate(kUser, kPassword, session).ok());
        std::atomic<int> working{3};
        std::vector<std::thread> writers;
        for (std::size_t w = 0; w < sessions.size(); ++w) {
            writers.emplace_back([&, w] {
                std::mt19937 random(static_cast<unsigned>(w) + 10U * static_cast<unsigned>(round));
                const auto first = static_cast<std::int64_t>(w + 3U * static_cast<unsigned>(round)) * 10000 + 1;
                auto last = first;
                const auto run = [&](const std::string &statement) {
                    sql::QueryResult result;
                    const auto status = s.db->execute_sql(sessions[w], statement, result);
                    const bool busy = status.code == UGARIT_ERR_WRITE_BUSY || status.code == UGARIT_ERR_STALE_SNAPSHOT;
                    if (!status.ok() && !busy) std::cerr << statement << "\n -> " << status.format() << "\n";
                    CHECK(status.ok() || busy);
                    return status.ok();
                };
                for (int i = 0; i < 40; ++i) {
                    (void)run(change(random, "t", first, last));
                    CHECK(run("BEGIN"));
                    const auto from = std::to_string(1U + random() % 50U), to = std::to_string(1U + random() % 50U);
                    const bool good = run("UPDATE accounts SET amount = amount - 7 WHERE id = " + from) && run("UPDATE accounts SET amount = amount + 7 WHERE id = " + to);
                    (void)run(good ? "COMMIT" : "ROLLBACK");
                }
                --working;
            });
        }
        while (working.load() != 0) CHECK(show(s.ok("SELECT SUM(amount) FROM v_sum")[0][0]) == "5000");
        for (auto &writer : writers) writer.join();
        if (round == 0) {
            sessions.clear();
            s.restart(false); // While the views may be behind
        }
        wait_for(s, up_to_date);
        for (const auto &view : all) same(s, view, false);
        same(s, sums, false);
    }

    // A view that cannot have its value says so, and goes on when the value is gone.
    s.ok("CREATE TABLE n (k BIGINT, v BIGINT)");
    s.ok("CREATE MATERIALIZED VIEW total CONTINUOUS AS SELECT k, SUM(v) AS s FROM n GROUP BY k");
    s.ok("INSERT INTO n VALUES (1, 9223372036854775807), (2, 5)");
    wait_for(s, up_to_date);
    s.ok("INSERT INTO n VALUES (1, 1)");
    const auto failed = [&] { return s.ok("SELECT * FROM information_schema.continuous_views WHERE last_error IS NOT NULL").size() == 1U; };
    wait_for(s, failed);
    const auto health = s.ok("SHOW HEALTH");
    CHECK(std::any_of(health.begin(), health.end(), [](const auto &row) { return show(row[0]) == "continuous_views" && show(row[1]) == "FAILED"; }));
    s.ok("DELETE FROM n WHERE v = 1");
    wait_for(s, [&] { return up_to_date() && !failed(); });
    same(s, {"total", "SELECT k, SUM(v) FROM n GROUP BY k"}, false);
    s.ok("DROP MATERIALIZED VIEW total");
    s.ok("INSERT INTO n VALUES (3, 3)");
}

// Values that are hard to take back
void numbers(Fixture &) {
    Server s;
    s.ok("CREATE TABLE t (k BIGINT, d DOUBLE, big BIGINT)");
    const View view{"v", "SELECT k, SUM(d) AS s, AVG(d) AS a, MIN(d) AS low, MAX(d) AS high, SUM(big) AS b FROM t GROUP BY k"};
    s.ok("CREATE MATERIALIZED VIEW v CONTINUOUS AS " + view.query);
    s.ok("INSERT INTO t VALUES (1, 1e308, 9223372036854775807), (1, 0.1, -5), (1, 1e-300, 0), (2, 3.5, 1)");
    same(s, view);
    s.ok("INSERT INTO t VALUES (1, 1e308, -9223372036854775807)"); // Together larger than a DOUBLE
    same(s, view);
    s.ok("DELETE FROM t WHERE d = 1e308 AND big < 0");
    same(s, view);
    s.ok("DELETE FROM t WHERE d = 1e308");
    same(s, view);
    CHECK(show(s.ok("SELECT s FROM v WHERE k = 1")[0][0]) == show(sql::Value{0.1}));
    s.ok("INSERT INTO t VALUES (3, 0.1, 1), (3, 0.2, 1), (3, 0.3, 1), (3, 1e16, 1)");
    same(s, view);
    s.ok("DELETE FROM t WHERE d = 1e16");
    same(s, view);
    // The same value more than once
    s.ok("INSERT INTO t VALUES (3, 0.3, 1)");
    same(s, view);
    s.ok("DELETE FROM t WHERE d = 0.3 LIMIT 1");
    same(s, view);
    s.ok("UPDATE t SET k = 2 WHERE k = 3");
    same(s, view);
    CHECK(s.ok("SELECT * FROM v").size() == 2U);
}

void rules(Fixture &) {
    Server s;
    s.ok("CREATE TABLE t (id BIGINT, k BIGINT, word TEXT, secret TEXT)");
    s.ok("CREATE TABLE other (id BIGINT)");
    s.ok("CREATE VIEW plain AS SELECT * FROM t");
    s.ok("CREATE FUNCTION twice(x BIGINT) RETURNS BIGINT LANGUAGE UGARITSCRIPT AS BEGIN RETURN x * 2; END");
    const std::string create = "CREATE MATERIALIZED VIEW v CONTINUOUS AS ";
    for (const char *query : {
             "SELECT id FROM t", "SELECT * FROM t", "SELECT id, COUNT(*) FROM t GROUP BY k", "SELECT COUNT(DISTINCT k) FROM t", "SELECT DISTINCT k FROM t GROUP BY k",
             "SELECT k, COUNT(*) FROM t GROUP BY k ORDER BY k", "SELECT k, COUNT(*) FROM t GROUP BY k LIMIT 3", "SELECT COUNT(*) FROM t JOIN other ON t.id = other.id",
             "SELECT COUNT(*) FROM (SELECT * FROM t) x", "SELECT COUNT(*) FROM t WHERE id IN (SELECT id FROM other)", "SELECT COUNT(*) FROM t UNION SELECT 1",
             "SELECT COUNT(*) FROM t WHERE word < current_timestamp", "SELECT SUM(twice(k)) FROM t", "SELECT COUNT(*) FROM plain", "SELECT COUNT(*) FROM information_schema.tables",
             "SELECT COUNT(*) FROM GENERATE_SERIES(1, 5)", "SELECT k, SUM(COUNT(*)) OVER () FROM t GROUP BY k", "WITH x AS (SELECT 1) SELECT COUNT(*) FROM t",
             "SELECT k, COUNT(*) FROM t GROUP BY k HAVING MAX(id) > id"}) {
        sql::QueryResult result;
        const auto status = s.run(create + query, result);
        if (status.ok()) std::cerr << query << "\n";
        CHECK(!status.ok() && status.code == UGARIT_ERR_INVALID_ARG);
    }
    CHECK(s.ok("SELECT * FROM information_schema.continuous_views").empty());
    s.ok("LABEL ON COLUMN t.secret IS 'secret'");
    const View view{"v", "SELECT k, COUNT(*) AS n, MAX(word) AS high FROM t GROUP BY k"};
    s.ok(create + view.query);
    s.refused(create + view.query, UGARIT_ERR_ALREADY_EXISTS);
    s.ok("INSERT INTO t VALUES (1, 1, 'a', 'x'), (2, 1, 'b', 'y'), (3, 2, 'c', 'z')");
    same(s, view);
    CHECK(s.ok("SELECT view_name, table_name, up_to_date, last_error FROM information_schema.continuous_views") == (Rows{{std::string("v"), std::string("t"), true, sql::Value{}}}));

    // Nothing else changes its rows, or what its query means.
    for (const char *statement : {"INSERT INTO v VALUES (1, 1, 'x')", "UPDATE v SET n = 5", "DELETE FROM v", "ALTER TABLE v ADD COLUMN x BIGINT", "ALTER TABLE v DROP COLUMN n", "ALTER TABLE v CONVERT TO COLUMN",
                                  "ALTER TABLE t DROP COLUMN word", "ALTER TABLE t DROP COLUMN id", "ALTER TABLE t ADD COLUMN n BIGINT", "DROP TABLE t"}) s.refused(statement, UGARIT_ERR_INVALID_ARG);
    s.ok("ALTER TABLE t ADD COLUMN x BIGINT");
    s.ok("INSERT INTO t VALUES (4, 2, 'd', 'z', 5)");
    same(s, view);

    // REFRESH sees the committed rows of others. Behind its own changes a transaction cannot.
    s.ok("BEGIN");
    s.ok("INSERT INTO t (id, k, word) VALUES (5, 1, 'zz')");
    s.ok("REFRESH MATERIALIZED VIEW v");
    CHECK(s.ok("SELECT high FROM v WHERE k = 1") == (Rows{{std::string("b")}}));
    s.ok("COMMIT");
    same(s, view);
    s.ok("DELETE FROM t WHERE id = 5");
    s.ok("BEGIN");
    s.ok("INSERT INTO t (id, k, word) VALUES (6, 1, 'yy')");
    s.refused("REFRESH MATERIALIZED VIEW v", UGARIT_ERR_INVALID_ARG);
    s.ok("ROLLBACK");
    same(s, view);

    // A view of the same transaction as its rows
    s.ok("BEGIN");
    s.ok("INSERT INTO t (id, k, word) VALUES (7, 7, 'a')");
    s.ok("CREATE MATERIALIZED VIEW late CONTINUOUS AS SELECT k, COUNT(*) AS n FROM t GROUP BY k");
    s.ok("INSERT INTO t (id, k, word) VALUES (8, 7, 'a')");
    s.ok("COMMIT");
    same(s, {"late", "SELECT k, COUNT(*) FROM t GROUP BY k"});

    // Readers of the view need no right on the table, and labels go with the values.
    sql::QueryResult result;
    CHECK(s.db->execute_sql(s.admin, "CREATE USER ann", result, "AnnPassword-2026!").ok());
    s.ok("CREATE ROLE clerk");
    s.ok("GRANT clerk TO ann");
    s.ok("CREATE MATERIALIZED VIEW hidden CONTINUOUS AS SELECT secret, COUNT(*) AS c FROM t GROUP BY secret");
    s.ok("GRANT SELECT ON v TO clerk");
    s.ok("GRANT SELECT ON hidden TO clerk");
    s.ok("REFRESH MATERIALIZED VIEW v");
    SqlSession ann;
    CHECK(s.db->authenticate("ann", "AnnPassword-2026!", ann).ok());
    CHECK(s.db->execute_sql(ann, "SELECT * FROM v", result).ok() && result.rows.size() == 3U);
    CHECK(s.db->execute_sql(ann, "SELECT * FROM hidden", result).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(s.db->execute_sql(ann, "SELECT * FROM t", result).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(s.db->execute_sql(ann, "SELECT * FROM information_schema.continuous_views", result).ok() && result.rows.empty());
    CHECK(s.db->execute_sql(ann, "REFRESH MATERIALIZED VIEW v", result).code == UGARIT_ERR_PERMISSION_DENIED);

    // A stream can follow the view, too.
    s.ok("CREATE STREAM of_view ON v");
    s.ok("DELETE FROM t WHERE k = 2");
    s.ok("REFRESH MATERIALIZED VIEW v");
    CHECK(s.ok("SELECT operation FROM STREAM_CHANGES(of_view)") == (Rows{{std::string("DELETE")}}));
    s.ok("DROP STREAM of_view");

    s.ok("CREATE OR REPLACE MATERIALIZED VIEW v CONTINUOUS AS SELECT COUNT(*) AS c FROM t");
    same(s, {"v", "SELECT COUNT(*) FROM t"});
    s.ok("CREATE OR REPLACE MATERIALIZED VIEW v AS SELECT COUNT(*) AS c FROM t"); // A usual one again
    s.ok("INSERT INTO t (id) VALUES (100)");
    CHECK(s.ok("SELECT * FROM information_schema.continuous_views").size() == 2U);
    s.ok("DROP MATERIALIZED VIEW late");
    s.ok("DROP TABLE t CASCADE");
    CHECK(s.ok("SELECT * FROM information_schema.continuous_views").empty());
    s.refused("SELECT * FROM hidden", UGARIT_ERR_NOT_FOUND);
}

void dbtest(Fixture &) {
    Server s;
    std::istringstream script(kDbtestSql);
    std::vector<View> all;
    for (std::string line; std::getline(script, line);) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ';')) line.pop_back();
        if (line.empty() || line.starts_with("--")) continue;
        s.ok(line);
        const auto add = [&](const std::string &name, const std::string &query) {
            s.ok("CREATE MATERIALIZED VIEW " + name + " CONTINUOUS AS " + query);
            all.push_back({name, query});
        };
        if (line.starts_with("CREATE ROW TABLE sales.customers ")) add("sales.by_country", "SELECT country, COUNT(*) AS n, MIN(created_at) AS first FROM sales.customers GROUP BY country");
        if (line.starts_with("CREATE ROW TABLE sales.orders ")) add("sales.by_status", "SELECT status, COUNT(*) AS n, MAX(id) AS newest FROM sales.orders GROUP BY status");
        if (line.starts_with("CREATE COLUMN TABLE sales.order_items ")) add("sales.by_product", "SELECT product_id, SUM(quantity) AS pieces, SUM(quantity * unit_price) AS value FROM sales.order_items GROUP BY product_id HAVING SUM(quantity) > 5");
    }
    CHECK(all.size() == 3U);
    for (const auto &view : all) same(s, view);
    s.ok("DELETE FROM sales.orders WHERE mod(id, 20) = 0"); // The items go with their orders.
    s.ok("UPDATE sales.order_items SET quantity = quantity + 1 WHERE product_id < 20");
    for (const auto &view : all) same(s, view);
    CHECK(!s.ok("SELECT * FROM sales.by_product").empty());
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"same_rows", same_rows}, {"same_columns", same_columns}, {"worker", worker}, {"numbers", numbers}, {"rules", rules}, {"dbtest", dbtest}});
}
