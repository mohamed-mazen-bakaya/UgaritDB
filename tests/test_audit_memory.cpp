// Queries that need more memory than they may use go to temporary files, and give the same
// results as with enough memory.
#include "audit_fixture.hpp"

#include <algorithm>
#include <atomic>
#include <thread>

namespace {

using sql::Value;
using Rows = std::vector<std::vector<Value>>;

DatabaseConfig small(std::size_t statement, std::size_t all = 0U) {
    DatabaseConfig cfg;
    cfg.max_statement_memory_bytes = statement;
    cfg.statements_memory_bytes = all;
    cfg.temp_dir = "/temp";
    return cfg;
}

Rows sorted(Rows rows) {
    std::sort(rows.begin(), rows.end());
    return rows;
}

// a: 6000 rows with 1500 keys, some of them NULL. b: 5000 rows, half of them without a partner in a.
// skewed: 3000 rows with only two keys.
void fill(Fixture &f, std::size_t width = 0U) {
    f.ok("CREATE TABLE a (id BIGINT PRIMARY KEY, k BIGINT, t TEXT, x DOUBLE)");
    f.ok("CREATE ROW TABLE b (id BIGINT PRIMARY KEY, k BIGINT, t TEXT, d DECIMAL(10,2))");
    f.ok("CREATE TABLE skewed (id BIGINT PRIMARY KEY, k BIGINT, t TEXT)");
    const auto load = [&](const std::string &table, int count, const auto &row) {
        for (int i = 0; i < count; i += 1000) {
            std::string insert = "INSERT INTO " + table + " VALUES ";
            for (int j = i; j < std::min(i + 1000, count); ++j) insert += (j == i ? "(" : ",(") + row(j) + ")";
            f.ok(insert);
        }
    };
    const auto n = [](int i) { return std::to_string(i); };
    const auto text = [&](int i) { return "'text " + n(i) + std::string(width, '.') + "'"; };
    load("a", 6000, [&](int i) {
        return n(i) + "," + (i % 11 == 0 ? "NULL" : n(i * 7 % 1500)) + "," + text(i * 31 % 4000) + "," + n(i % 97) + ".5";
    });
    load("b", 5000, [&](int i) {
        return n(i) + "," + (i % 13 == 0 ? "NULL" : n(i * 3 % 3000)) + "," + text(i * 17 % 6000) + ",'" + n(i % 200) + "." + n(10 + i % 90) + "'";
    });
    load("skewed", 3000, [&](int i) { return n(i) + "," + n(i % 2) + ",'skewed " + n(i) + "'"; });
}

const std::vector<std::string> queries = {
    // Joins of each kind, by numbers and texts, with other conditions, and without a key
    "SELECT a.id, b.id, left(a.t, 9), left(b.t, 9) FROM a JOIN b ON a.k = b.k",
    "SELECT a.id, b.id, b.d FROM a LEFT JOIN b ON a.t = b.t",
    "SELECT a.id, b.id, left(b.t, 9) FROM a RIGHT JOIN b ON a.k = b.k AND a.x < 30",
    "SELECT a.id, b.id, left(a.t, 9) FROM a FULL JOIN b ON a.t = b.t AND a.id > b.id",
    "SELECT a.id, s.id FROM a LEFT JOIN skewed s ON a.k = s.k",
    "SELECT count(*), sum(a.id), sum(b.id) FROM a JOIN b ON a.id < b.id AND b.id < a.id + 3 WHERE a.id < 30",
    "SELECT a.id, b.id FROM (SELECT id FROM a WHERE id < 60) a FULL JOIN b ON a.id > b.id AND a.id < 40 AND b.id > 20",
    "SELECT a.id, b.id, s.t FROM a JOIN b ON a.k = b.k JOIN skewed s ON s.id = b.id",
    "SELECT a.id, d.k, d.n FROM a JOIN (SELECT k, count(*) AS n FROM b GROUP BY k) d ON d.k = a.k",
    // Groups
    "SELECT left(t, 9), count(*), sum(k), min(x), max(id), avg(x) FROM a GROUP BY t",
    "SELECT id, count(*), left(max(t), 9) FROM a GROUP BY id HAVING count(*) = 1",
    "SELECT left(t, 9), count(DISTINCT k), sum(d), max(d) FROM b GROUP BY t",
    "SELECT count(*), sum(k), avg(x), min(t), max(t) FROM a",
    // Duplicates
    "SELECT left(t, 9), k FROM (SELECT DISTINCT t, k FROM a) q",
    "SELECT left(t, 9) FROM (SELECT t FROM a UNION SELECT t FROM b) q",
    "SELECT id, left(t, 9) FROM (SELECT id, t FROM a UNION ALL SELECT id, t FROM b UNION SELECT k, t FROM b UNION ALL SELECT id, t FROM skewed) q",
    "SELECT k FROM a UNION SELECT x FROM a",
    // Windows
    "SELECT id, row_number() OVER (PARTITION BY k ORDER BY id), sum(id) OVER (PARTITION BY k ORDER BY id) FROM a",
    // Common table expressions and subqueries
    "WITH c AS (SELECT id, t, k FROM a) SELECT x.id, y.id FROM c x JOIN c y ON x.t = y.t",
    "SELECT id, left(t, 9) FROM a WHERE k IN (SELECT k FROM b WHERE id < 2000) AND t NOT IN (SELECT t FROM b WHERE id > 3000)",
    "WITH RECURSIVE r (n, t) AS (SELECT 1, 'one row' UNION ALL SELECT n + 1, 'one row' FROM r WHERE n < 3000) SELECT count(*), sum(n), max(t) FROM r",
};

const std::vector<std::string> ordered = {
    "SELECT left(t, 9), id, x FROM a ORDER BY t, id DESC",
    "SELECT k, id FROM a ORDER BY k DESC NULLS LAST, t, id",
    "SELECT d, id FROM b ORDER BY d DESC, id",
    "SELECT id, k FROM b ORDER BY k", // Rows with the same key keep their order.
    "SELECT t, id FROM a ORDER BY t, id LIMIT 100 OFFSET 3000",
    "SELECT t, id FROM a ORDER BY t DESC, id LIMIT 7",
    "SELECT DISTINCT t FROM a ORDER BY t",
    "SELECT t, count(*) FROM b GROUP BY t ORDER BY count(*) DESC, t",
    "SELECT left(t, 9), id FROM (SELECT t, id FROM a UNION ALL SELECT t, id FROM b ORDER BY 1, 2 LIMIT 50000) q",
    "SELECT a.id, b.id FROM a JOIN b ON a.k = b.k ORDER BY a.id, b.id LIMIT 500",
    "SELECT id, t FROM a ORDER BY id LIMIT 50 OFFSET 5000",
    "SELECT id FROM a LIMIT 5000 OFFSET 990",
};

void same_results(Fixture &plain, std::size_t part) {
    // The result is in memory as a whole, so most queries give less of the texts than they use.
    Fixture tight(small(4U * 1024U * 1024U));
    fill(plain, 300U);
    fill(tight, 300U);
    const auto check = [&](const std::string &query, bool in_order) {
        auto expected = plain.ok(query).rows;
        auto found = tight.ok(query).rows;
        const auto stats = tight.db.stats();
        if (stats.temp_bytes != 0U) std::cerr << "Files are left: " << query << "\n";
        CHECK(stats.temp_bytes == 0U);
        if (in_order ? expected != found : sorted(std::move(expected)) != sorted(std::move(found))) {
            std::cerr << "Other rows: " << query << "\n  " << plain.ok(query).rows.size() << " and " << tight.ok(query).rows.size() << "\n";
            std::_Exit(EXIT_FAILURE);
        }
    };
    // Two cases divide the queries, so that they can run at the same time.
    for (std::size_t i = part; i < queries.size(); i += 2U) check(queries[i], false);
    for (std::size_t i = part; i < ordered.size(); i += 2U) check(ordered[i], true);
    CHECK(plain.db.stats().temp_bytes_written == 0U);
    CHECK(tight.db.stats().temp_bytes_written > 10U * 1024U * 1024U);
    CHECK(tight.db.close().ok());
}

// Every operator that can use the disk does it.
void uses_disk(Fixture &) {
    Fixture f(small(600U * 1024U));
    fill(f);
    for (const std::string query : {
             "SELECT count(*) FROM (SELECT a.id, b.t FROM a JOIN b ON a.t = b.t) q",
             "SELECT count(*) FROM (SELECT t, count(*) FROM a GROUP BY t) q",
             "SELECT count(*) FROM (SELECT DISTINCT t, id FROM a) q",
             "SELECT max(n) FROM (SELECT row_number() OVER (PARTITION BY k ORDER BY id) AS n FROM a) q",
             "SELECT max(id) FROM (SELECT id FROM a ORDER BY t LIMIT 100000 OFFSET 5) q",
         }) {
        const auto before = f.db.stats().temp_bytes_written;
        CHECK(f.ok(query).rows.size() == 1U);
        if (f.db.stats().temp_bytes_written == before) std::cerr << "Not on disk: " << query << "\n";
        CHECK(f.db.stats().temp_bytes_written > before);
    }
    // Two keys only, so that no division makes the parts small.
    CHECK(f.number("SELECT sum(s.id) FROM skewed s JOIN skewed q ON s.k = q.k AND s.id = q.id + 2 WHERE s.id < 200") == 19899);
    // Without rows to keep, nothing is written.
    const auto before = f.db.stats().temp_bytes_written;
    CHECK(f.number("SELECT count(*) FROM a x CROSS JOIN skewed y WHERE x.id < 100 AND y.id < 1000") == 100000);
    f.ok("SELECT id FROM a ORDER BY t LIMIT 5");
    CHECK(f.db.stats().temp_bytes_written == before);
    CHECK(f.db.close().ok());
}

// The files hold no text of the tables, are gone after each statement, and have a limit.
void files(Fixture &) {
    auto cfg = small(400U * 1024U);
    cfg.max_temp_bytes = 3U * 1024U * 1024U;
    Fixture f(cfg);
    fill(f);
    f.ok("CREATE FUNCTION look (IN n BIGINT) RETURNS BIGINT LANGUAGE UGARITSCRIPT AS BEGIN RETURN n; END");
    std::atomic<bool> stop = false;
    std::atomic<int> seen = 0;
    std::thread reader([&] {
        while (!stop) {
            std::vector<std::string> names;
            if (!f.fs.list_dir("/temp", &names).ok()) continue;
            for (const auto &name : names) {
                std::unique_ptr<fw::FileHandle> file;
                std::uint64_t size = 0;
                if (!f.fs.open("/temp/" + name, {}, &file).ok() || !file->file_size(&size).ok()) continue;
                std::string data(size, '\0');
                std::size_t count = 0;
                if (!file->pread(0U, data.data(), data.size(), &count).ok() || count == 0U) continue;
                CHECK(data.find("text ") == std::string::npos && data.find("skewed") == std::string::npos);
                ++seen;
            }
        }
    });
    for (int i = 0; i < 5 || (seen == 0 && i < 100); ++i) f.ok("SELECT max(id) FROM (SELECT id, t FROM a ORDER BY t LIMIT 100000 OFFSET 5) q");
    stop = true;
    reader.join();
    CHECK(seen > 0);
    std::vector<std::string> names;
    CHECK(f.fs.list_dir("/temp", &names).ok() && names.empty());

    sql::QueryResult out;
    auto status = f.db.execute_sql(f.admin, "SELECT max(q.t) FROM (SELECT a.t || s.t AS t FROM a JOIN skewed s ON a.k > s.id ORDER BY 1 LIMIT 10000000 OFFSET 1) q", out);
    CHECK(status.code == UGARIT_ERR_LIMIT_EXCEEDED && status.format().find("temporary files") != std::string::npos);
    CHECK(f.db.stats().temp_bytes == 0U && f.db.stats().statement_memory == 0U);
    // One group, one window and one row have to fit in memory.
    status = f.db.execute_sql(f.admin, "SELECT count(DISTINCT t || id) FROM a", out);
    CHECK(status.code == UGARIT_ERR_LIMIT_EXCEEDED);
    status = f.db.execute_sql(f.admin, "SELECT sum(id) OVER (ORDER BY id) FROM a", out);
    CHECK(status.code == UGARIT_ERR_LIMIT_EXCEEDED);
    CHECK(f.number("SELECT count(*) FROM a") == 6000);
    CHECK(f.db.close().ok());
}

// Many large queries at once stay under the common limit and all of them finish.
void many_at_once(Fixture &) {
    // One query alone needs more, so each of them uses files, however few run at the same moment.
    constexpr std::size_t limit = 32U * 1024U * 1024U;
    Fixture f(small(0U, limit));
    fill(f);
    const std::string query = "SELECT count(*), max(q.t) FROM (SELECT a.id, b.id AS i, a.t || b.t || s.t AS t FROM a JOIN b ON a.k = b.k "
                              "JOIN skewed s ON s.id = b.id CROSS JOIN (SELECT id FROM b WHERE id < 5) m ORDER BY 3 DESC LIMIT 10000000 OFFSET 1) q";
    const auto expected = f.ok(query).rows;
    const auto alone = f.db.stats().temp_bytes_written;
    std::cerr << alone / 1024U << " KiB written by one query\n";
    CHECK(alone > 0U);
    std::atomic<int> running = 0;
    std::atomic<std::uint64_t> most = 0;
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t) {
        ++running;
        threads.emplace_back([&] {
            SqlSession session;
            CHECK(f.db.authenticate("operator", "OperatorPass-2026!", session).ok());
            for (int i = 0; i < 2; ++i) {
                sql::QueryResult out;
                const auto status = f.db.execute_sql(session, query, out);
                if (!status.ok()) std::cerr << status.format() << "\n";
                CHECK(status.ok() && out.rows == expected);
            }
            --running;
        });
    }
    while (running > 0) {
        most = std::max<std::uint64_t>(most, f.db.stats().statement_memory);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    for (auto &thread : threads) thread.join();
    std::cerr << most / 1024U << " KiB at most, " << f.db.stats().temp_bytes_written / 1024U << " KiB written\n";
    CHECK(most <= limit && most > 0U && f.db.stats().temp_bytes_written > alone);
    CHECK(f.db.stats().statement_memory == 0U && f.db.stats().temp_bytes == 0U);
    CHECK(f.db.close().ok());
}

// A subquery that does not depend on the row runs once. One that does, or that calls a function, runs each time.
void subqueries(Fixture &f) {
    f.ok("CREATE TABLE t (id BIGINT PRIMARY KEY, k BIGINT)");
    f.ok("CREATE TABLE log (id BIGINT PRIMARY KEY)");
    f.ok("CREATE SEQUENCE s");
    std::string insert = "INSERT INTO t VALUES (0, NULL)";
    for (int i = 1; i < 3000; ++i) insert += ",(" + std::to_string(i) + "," + std::to_string(i % 10) + ")";
    f.ok(insert);
    // 9 million comparisons if it ran for each row.
    CHECK(f.number("SELECT count(*) FROM t WHERE id > (SELECT avg(id) FROM t)") == 1500);
    CHECK(f.number("SELECT count(*) FROM t WHERE id IN (SELECT id + 1 FROM t WHERE k = 3)") == 300);
    CHECK(f.number("SELECT count(*) FROM t WHERE id NOT IN (SELECT k FROM t)") == 0);
    CHECK(f.number("SELECT count(*) FROM t WHERE id NOT IN (SELECT k FROM t WHERE k > 5)") == 2996);
    CHECK(f.number("SELECT count(*) FROM t WHERE EXISTS (SELECT 1 FROM t WHERE k = 11)") == 0);
    CHECK(f.number("SELECT count(*) FROM t a WHERE a.id < 50 AND EXISTS (SELECT 1 FROM t b WHERE b.k = a.id)") == 10);
    CHECK(f.number("SELECT count(*) FROM t a WHERE a.id < 50 AND a.id = (SELECT max(b.k) FROM t b WHERE b.id <= a.id)") == 9);
    // The inner one of two depends on the outermost row only.
    CHECK(f.number("SELECT sum((SELECT count(*) FROM t b WHERE b.id < 20 AND b.k IN (SELECT c.k FROM t c WHERE c.id = a.id))) FROM t a "
                   "WHERE a.id < 15") == 27);
    CHECK(f.number("SELECT count(DISTINCT (SELECT nextval('s'))) FROM t WHERE id < 20") == 20);
    f.ok("CREATE FUNCTION note (IN n BIGINT) RETURNS BIGINT LANGUAGE UGARITSCRIPT AS BEGIN DECLARE c BIGINT := 0; "
         "INSERT INTO log VALUES (:n); SELECT count(*) INTO c FROM log; RETURN c; END");
    CHECK(f.number("SELECT max(note(id)) FROM t WHERE id < 5") == 5);
    // The query does not see the rows that it adds while it runs.
    CHECK(f.number("SELECT count(note(id + 100)) FROM log") == 5);
    CHECK(f.number("SELECT count(*) FROM t WHERE id < 10 AND note(id + 1000) = (SELECT count(*) FROM log)") == 10);
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {
        {"same_results_1", [](Fixture &f) { same_results(f, 0U); }},
        {"same_results_2", [](Fixture &f) { same_results(f, 1U); }},
        {"uses_disk", uses_disk},
        {"files", files},
        {"many_at_once", many_at_once},
        {"subqueries", subqueries},
    });
}
