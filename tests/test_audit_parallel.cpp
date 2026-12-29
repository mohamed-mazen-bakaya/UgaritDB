// Queries on several threads give the same rows as on one, also with little memory, and
// they can be stopped. Small queries stay on one thread.
#include "audit_fixture.hpp"
#include "../src/cpp/batch.hpp"
#include "ugarit/framework/scheduler.hpp"
#include "../src/cpp/statement_context.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <memory>
#include <random>
#include <thread>

namespace {

using sql::Value;
using Rows = std::vector<std::vector<Value>>;
using Clock = std::chrono::steady_clock;

constexpr const char *kUser = "operator";
constexpr const char *kPassword = "OperatorPass-2026!";

struct Server {
    fw::FaultFileSystem fs;
    DatabaseConfig cfg;
    Database db;
    SqlSession many, one; // Threads

    explicit Server(std::size_t memory = 0U, std::size_t least = 1U) {
        cfg.data_dir = "/parallel";
        cfg.filesystem = &fs;
        cfg.temp_dir = memory == 0U ? "" : "/parallel-temp";
        cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
        cfg.query_threads = 4U;
        cfg.parallel_min_rows = least;
        cfg.max_statement_memory_bytes = memory;
        CHECK(Database::init_fresh(cfg).ok() && db.open(cfg).ok() && db.bootstrap_admin(kUser, kPassword).ok());
        CHECK(db.authenticate(kUser, kPassword, many).ok() && db.authenticate(kUser, kPassword, one).ok());
        (void)run(one, "SET parallel_workers = 1");
    }
    ~Server() {
        many = {};
        one = {};
        CHECK(db.close().ok());
    }
    fw::Status run(const SqlSession &session, std::string_view statement, sql::QueryResult *out = nullptr) {
        sql::QueryResult result;
        const auto status = db.execute_sql(session, statement, result);
        if (out != nullptr) *out = std::move(result);
        return status;
    }
    Rows ok(const SqlSession &session, std::string_view statement) {
        sql::QueryResult result;
        const auto status = run(session, statement, &result);
        if (!status.ok()) std::cerr << statement.substr(0, 300) << "\n  -> " << status.format() << '\n';
        CHECK(status.ok());
        return std::move(result.rows);
    }
    void fill(const std::string &table, int rows, unsigned seed) {
        std::mt19937_64 random(seed);
        for (int from = 0; from < rows; from += 1000) {
            std::string insert = "INSERT INTO " + table + " VALUES ";
            for (int i = from; i < std::min(rows, from + 1000); ++i) {
                const auto n = random();
                insert += (i == from ? "(" : ", (") + std::to_string(i) + ", " + (n % 11U == 0U ? "NULL" : std::to_string(n % 97U)) + ", 't" +
                          std::to_string(n % 1000U) + "', " + std::to_string(static_cast<double>(n % 100000U) / 7.0) + ", '" + std::to_string(n % 500U) + "." +
                          (n % 2U == 0U ? "5" : "50") + "')";
            }
            (void)ok(one, insert);
        }
    }
};

const std::vector<std::string> kQueries{
    "SELECT * FROM a",
    "SELECT id, v * 2, upper(t) FROM a WHERE v > 40 AND t LIKE 't1%'",
    "SELECT count(*), count(v), sum(v), avg(v), min(t), max(t), sum(d), avg(d), min(d), max(d), sum(m), avg(m), min(m), max(m) FROM a",
    "SELECT v, count(*), sum(d), min(m), max(m), avg(v) FROM a GROUP BY v",
    "SELECT t, count(DISTINCT v), sum(id) FROM a WHERE id % 3 = 0 GROUP BY t HAVING count(*) > 2",
    "SELECT v, sum(DISTINCT id % 10) FROM a GROUP BY v",
    "SELECT id, count(*) FROM a GROUP BY id",
    "SELECT * FROM a ORDER BY v DESC, t",
    "SELECT t, d FROM a ORDER BY t LIMIT 50 OFFSET 7",
    "SELECT DISTINCT v, m FROM a",
    "SELECT DISTINCT t FROM a ORDER BY t DESC",
    "SELECT a.id, b.t FROM a JOIN b ON a.v = b.id",
    "SELECT a.id, b.t, c.m FROM a JOIN b ON a.v = b.id LEFT JOIN c ON b.v = c.id AND c.d > 1000",
    "SELECT a.id, b.id FROM (SELECT * FROM a WHERE id < 700) a RIGHT JOIN b ON a.id = b.id * 7",
    "SELECT a.id, b.id FROM (SELECT * FROM a WHERE id < 700) a FULL JOIN b ON a.id = b.id + 100 AND a.v > 10",
    "SELECT a.id, b.id, b.v FROM a FULL JOIN b ON a.v = b.id AND a.d > 5000",
    "SELECT b.v, count(*), sum(a.d) FROM b JOIN a ON b.id = a.id GROUP BY b.v ORDER BY 2 DESC, 1",
    "SELECT count(*) FROM b CROSS JOIN c WHERE b.v < c.v",
    "SELECT id, row_number() OVER (PARTITION BY v ORDER BY d, id) FROM a WHERE v < 20",
    "SELECT q.v, q.n FROM (SELECT v, count(*) AS n FROM a GROUP BY v) q JOIN b ON q.v = b.id ORDER BY q.n, q.v",
    "WITH w AS (SELECT id, v, d FROM a WHERE d > 100) SELECT x.id, y.d FROM w x JOIN w y ON x.id = y.v ORDER BY y.d, x.id LIMIT 200",
    "SELECT v FROM a WHERE v > 90 UNION SELECT id FROM b WHERE id < 5",
    "SELECT id FROM a WHERE v = (SELECT max(v) FROM b)",
    "SELECT id FROM a LIMIT 10",
    "SELECT sum(1 / (id + 1)) FROM a",
    "SELECT v + 1, v - id, v * id, v / 7, v % 7, -v, +v, v / 7.5, d * 2 - v, d / 3, d % 10, m + 1, m - v, m * m, m / 3, m + '0.25' FROM a",
    "SELECT v = 5, v <> 5, v < 5, v <= 5, v > 5, v >= 5, d < v, d >= v * 100, m = 7, m < '20.5', m >= v, t = 't5', t > 't7', NOT (v < 50) FROM a",
    "SELECT v IS NULL, v IS NOT NULL, v < 50 AND d > 50, v < 50 OR d > 50, v BETWEEN 3 AND 60, d NOT BETWEEN v AND 9000, v IN (1, 2, NULL), v NOT IN (1, 2, 3), t IN ('t1', 't2') FROM a",
    "SELECT CASE WHEN v < 10 THEN 'low' WHEN v < 50 THEN t END, CASE WHEN v <> 0 THEN 100 / v ELSE 0 END, CASE WHEN v > 5 THEN 1 ELSE 0.5 END, CASE v WHEN 1 THEN 2 END FROM a",
    "SELECT id FROM a WHERE v <> 0 AND 100 / v > 3",
    "SELECT id FROM a WHERE v = 0 OR 100 / v > 3 ORDER BY v * d, id DESC LIMIT 100",
    "SELECT CAST(v AS DOUBLE), CASE WHEN d < 1e9 THEN CAST(d AS BIGINT) END, CAST(v AS TEXT) || t, t NOT LIKE '%9', coalesce(v, -1) FROM a",
    "SELECT v % 5, t LIKE '%5', count(*), min(t), max(d), sum(v * 2), avg(m), count(DISTINCT t) FROM a GROUP BY v % 5, t LIKE '%5'",
    "SELECT d, count(*) FROM a WHERE id < 3000 GROUP BY d",
    "SELECT m, sum(v) FROM a GROUP BY m ORDER BY m",
    "SELECT v * 1.0 AS w, count(*) FROM a GROUP BY v * 1.0 ORDER BY w",
    "SELECT sum(v), min(v), max(id), avg(d), sum(m * 2), count(t) FROM a WHERE v > 1000",
    "SELECT sum(v), min(v), max(id), avg(d), sum(m * 2), count(t) FROM a WHERE id > 100 AND d < 9000",
    "SELECT a.t, b.t, c.id FROM a JOIN b ON a.t = b.t LEFT JOIN c ON c.v = a.v AND c.id < a.id",
    "SELECT a.id, b.id FROM a JOIN b ON a.v = b.d OR a.v = b.id WHERE a.id < 300",
    "SELECT a.id, c.id FROM a LEFT JOIN c ON a.v < c.v AND c.id < 5 WHERE a.id < 500",
    "SELECT v, text_match(t, 't1*'), length(t) FROM a WHERE v IS NOT NULL AND (v < 3 OR v BETWEEN 50 AND 52 OR v IN (70, 71))"};

void check_same(const std::string &query, const char *how, const Rows &found, const Rows &expected) {
    if (found != expected) {
        std::cerr << how << ", " << query << ": " << found.size() << " and " << expected.size() << " rows\n";
        for (std::size_t i = 0; i < std::min(found.size(), expected.size()); ++i) {
            for (std::size_t c = 0; c < found[i].size(); ++c) {
                if (found[i][c] != expected[i][c]) {
                    std::cerr << "row " << i << " column " << c << ": ";
                    for (const auto *side : {&found, &expected}) std::visit([](const auto &value) {
                        if constexpr (!std::is_same_v<std::decay_t<decltype(value)>, std::monostate>) std::cerr << value << " ";
                        else std::cerr << "NULL ";
                    }, (*side)[i][c]);
                    std::cerr << "\n";
                    CHECK(false);
                }
            }
        }
        CHECK(false);
    }
}

// One thread that goes row by row, and all other ways
void compare(Server &s) {
    namespace batches = ugarit::dbms::batches;
    for (const auto &query : kQueries) {
        batches::set_enabled(false);
        const auto expected = s.ok(s.one, query);
        batches::set_enabled(true);
        check_same(query, "batches", s.ok(s.one, query), expected);
        batches::set_avx2(false);
        check_same(query, "batches without AVX2", s.ok(s.one, query), expected);
        batches::set_avx2(true);
        check_same(query, "batches in threads", s.ok(s.many, query), expected);
    }
}

void tables(Server &s, const std::string &kind, int rows) {
    for (const char *table : {"a", "b", "c"}) {
        s.ok(s.one, "CREATE " + kind + " TABLE " + table + " (id INTEGER PRIMARY KEY, v INTEGER, t TEXT, d DOUBLE, m DECIMAL(10,2))");
    }
    s.fill("a", rows, 1U);
    s.fill("b", 200, 2U);
    s.fill("c", 150, 3U);
}

void same_rows(const std::string &kind) {
    Server s;
    tables(s, kind, 6000);
    compare(s);
    s.ok(s.one, "VACUUM a");
    s.ok(s.one, "UPDATE a SET v = 5, t = 'changed' WHERE id % 50 = 3");
    s.ok(s.one, "DELETE FROM a WHERE id % 70 = 9 OR id > 5990");
    s.ok(s.one, "INSERT INTO a VALUES (-5, 1, 'first', 1.5, '1.5'), (30000, 1, 'last', 1e300, '1.50')");
    compare(s);
    for (const char *table : {"a", "b", "c"}) s.ok(s.one, std::string("ANALYZE TABLE ") + table);
    compare(s);
}

void partitions(Fixture &) {
    Server s;
    s.ok(s.one, "CREATE TABLE a (id INTEGER PRIMARY KEY, v INTEGER, t TEXT, d DOUBLE, m DECIMAL(10,2)) PARTITION BY HASH (id) PARTITIONS 5");
    s.ok(s.one, "CREATE ROW TABLE b (id INTEGER PRIMARY KEY, v INTEGER, t TEXT, d DOUBLE, m DECIMAL(10,2)) PARTITION BY HASH (v) PARTITIONS 3");
    s.ok(s.one, "CREATE TABLE c (id INTEGER PRIMARY KEY, v INTEGER, t TEXT, d DOUBLE, m DECIMAL(10,2))");
    s.fill("a", 5000, 4U);
    s.fill("b", 2000, 5U);
    s.fill("c", 100, 6U);
    compare(s);
    s.ok(s.one, "VACUUM a");
    s.ok(s.one, "UPDATE a SET d = d + 1 WHERE id % 9 = 1");
    compare(s);
}

// Groups, sorts and joins that do not fit in memory go to the disk from several threads.
void little_memory(Fixture &) {
    Server s(3U * 1024U * 1024U);
    tables(s, "COLUMN", 20000);
    for (const char *query : {"SELECT id, count(*), max(t) FROM a GROUP BY id ORDER BY id", "SELECT id, t, d FROM a ORDER BY d, id",
                              "SELECT count(*), sum(x.d) FROM a x JOIN a y ON x.id = y.id", "SELECT t, sum(d) FROM a GROUP BY t ORDER BY t"}) {
        CHECK(s.ok(s.many, query) == s.ok(s.one, query));
    }
    CHECK(s.db.stats().temp_bytes_written > 0U && s.db.stats().temp_bytes == 0U);
}

struct StopAfter final : ugarit::dbms::CancelRequest {
    std::atomic<int> left;
    explicit StopAfter(int n) : left(n) {}
    bool cancelled() override { return --left < 0; }
};

void stops(Fixture &) {
    Server s;
    tables(s, "ROW", 20000);
    const std::string slow = "SELECT count(*) FROM a x CROSS JOIN a y WHERE x.d < y.d";
    for (const int after : {0, 1, 3, 10, 30}) {
        StopAfter request(after);
        const ugarit::dbms::CancelRequestScope scope(request);
        const auto start = Clock::now();
        const auto status = s.run(s.many, slow);
        CHECK(status.code == UGARIT_ERR_LIMIT_EXCEEDED && status.detail == ugarit::framework::StatusDetail::CANCELLED);
        CHECK(Clock::now() - start < std::chrono::seconds(20));
    }
    // An error of one thread ends the others, and is the one that the client gets.
    const auto status = s.run(s.many, "SELECT 1 / (id - 15000) FROM a");
    CHECK(status.code == UGARIT_ERR_INVALID_ARG);
    CHECK(s.ok(s.many, "SELECT count(*) FROM a")[0][0] == Value{std::int64_t{20000}});
}

void settings(Fixture &) {
    Server s(0U, 5000U);
    tables(s, "COLUMN", 20000);
    CHECK(s.ok(s.many, "SHOW parallel_workers")[0][0] == Value{std::int64_t{4}} && s.ok(s.one, "SHOW parallel_workers")[0][0] == Value{std::int64_t{1}});
    const auto parallel = [&](const SqlSession &session, const std::string &query) {
        for (const auto &row : s.ok(session, "EXPLAIN " + query)) {
            if (row[1] == Value{std::string("PARALLEL")}) return true;
        }
        return false;
    };
    for (const char *table : {"a", "b", "c"}) s.ok(s.one, std::string("ANALYZE TABLE ") + table);
    CHECK(parallel(s.many, "SELECT sum(d) FROM a") && !parallel(s.one, "SELECT sum(d) FROM a"));
    CHECK(!parallel(s.many, "SELECT sum(d) FROM b") && !parallel(s.many, "SELECT d FROM a WHERE id = 5") && !parallel(s.many, "SELECT d FROM a LIMIT 5"));
    s.ok(s.many, "SET parallel_workers = 2");
    CHECK(s.ok(s.many, "SHOW parallel_workers")[0][0] == Value{std::int64_t{2}} && parallel(s.many, "SELECT sum(d) FROM a"));
    s.ok(s.many, "SET parallel_workers TO DEFAULT");
    CHECK(s.ok(s.many, "SHOW parallel_workers")[0][0] == Value{std::int64_t{4}});
    CHECK(!s.run(s.many, "SET parallel_workers = 0").ok());
    CHECK(s.ok(s.many, "EXPLAIN ANALYZE SELECT count(*) FROM a WHERE v = 5").size() > 2U);
}

// While a long job runs, short ones get their turn.
void scheduler(Fixture &) {
    ugarit::framework::Scheduler shared(2U);
    std::atomic<bool> stop{false};
    std::atomic<int> pieces{0};
    std::thread large([&] {
        shared.run(3U, [&](std::size_t) {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
            ++pieces;
            return !stop;
        }, [] {});
    });
    while (pieces < 10) std::this_thread::yield();
    int helped = 0;
    for (int i = 0; i < 50; ++i) {
        std::atomic<int> left{12}, mine{0}, others{0};
        shared.run(3U, [&](std::size_t worker) {
            if (--left < 0) return false;
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
            ++(worker == 0U ? mine : others);
            return true;
        }, [] {});
        CHECK(mine + others == 12);
        helped += others > 0 ? 1 : 0;
    }
    std::cout << helped << " of 50 short jobs got a thread of the scheduler\n";
    CHECK(helped > 40);
    stop = true;
    large.join();

    // Many jobs at once
    std::vector<std::thread> threads;
    std::atomic<std::uint64_t> sum{0};
    for (int t = 0; t < 8; ++t) {
        threads.emplace_back([&] {
            for (int job = 0; job < 200; ++job) {
                std::atomic<std::uint64_t> next{0};
                std::vector<std::uint64_t> lanes(4U);
                shared.run(4U, [&](std::size_t worker) {
                    const auto n = next++;
                    if (n >= 50U) return false;
                    lanes[worker] += n;
                    return true;
                }, [] {});
                for (const auto lane : lanes) sum += lane;
            }
        });
    }
    for (auto &thread : threads) thread.join();
    CHECK(sum == 8U * 200U * 1225U);
}

// Queries of many sessions at once, while others write
void many_sessions(Fixture &) {
    Server s;
    tables(s, "COLUMN", 10000);
    std::atomic<bool> stop{false};
    std::vector<std::thread> threads;
    std::atomic<int> done{0};
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&, t] {
            SqlSession session;
            CHECK(s.db.authenticate(kUser, kPassword, session).ok());
            for (int i = 0; !stop; ++i) {
                sql::QueryResult result;
                if (t == 0) {
                    const auto status = s.db.execute_sql(session, "UPDATE a SET v = v + 1 WHERE id = " + std::to_string(i % 10000), result);
                    CHECK(status.ok() || status.code == UGARIT_ERR_WRITE_BUSY || status.code == UGARIT_ERR_STALE_SNAPSHOT);
                    continue;
                }
                CHECK(s.db.execute_sql(session, "SELECT count(*), count(DISTINCT id), sum(id) FROM a", result).ok());
                CHECK(result.rows[0][0] == Value{std::int64_t{10000}} && result.rows[0][1] == result.rows[0][0] && result.rows[0][2] == Value{std::int64_t{49995000}});
                ++done;
            }
        });
    }
    for (int i = 0; i < 1200 && (i < 60 || done <= 5); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
    stop = true;
    for (auto &thread : threads) thread.join();
    std::cout << done << " queries\n";
    CHECK(done > 5);
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"rows", [](Fixture &) { same_rows("ROW"); }}, {"columns", [](Fixture &) { same_rows("COLUMN"); }},
                                 {"partitions", partitions}, {"little_memory", little_memory}, {"stops", stops}, {"settings", settings},
                                 {"scheduler", scheduler}, {"many_sessions", many_sessions}});
}
