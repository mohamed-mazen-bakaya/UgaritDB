// Statements can wait for the locks of other sessions, and sessions that wait
// for each other get an error.
#include "audit_fixture.hpp"
#include "dbtest_sql.hpp"

#include <atomic>
#include <chrono>
#include <sstream>
#include <thread>

namespace {

using Detail = fw::StatusDetail;
using Rows = std::vector<std::vector<sql::Value>>;

struct Client {
    Database &db;
    SqlSession session;

    explicit Client(Fixture &f, const char *user = "operator", const char *password = "OperatorPass-2026!") : db(f.db) {
        CHECK(db.authenticate(user, password, session).ok());
    }
    fw::Status run(std::string_view statement, sql::QueryResult &result) { return db.execute_sql(session, statement, result); }
    fw::Status run(std::string_view statement) {
        sql::QueryResult result;
        return run(statement, result);
    }
    Rows ok(std::string_view statement) {
        sql::QueryResult result;
        const auto status = run(statement, result);
        if (!status.ok()) {
            std::cerr << "SQL failed: " << statement << "\n  -> " << status.format() << '\n';
            std::_Exit(EXIT_FAILURE);
        }
        return result.rows;
    }
    // Fails at once, and in a transaction ends it.
    void busy(std::string_view statement) {
        const auto start = std::chrono::steady_clock::now();
        const auto status = run(statement);
        if (status.code != UGARIT_ERR_WRITE_BUSY) {
            std::cerr << "Expected a lock conflict: " << statement << "\n  -> " << status.format() << '\n';
            std::_Exit(EXIT_FAILURE);
        }
        CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(5));
    }
};

void await_waiting(Fixture &f, std::int64_t count) {
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (f.number("SELECT COUNT(*) FROM information_schema.locks WHERE is_granted = FALSE") != count) {
        CHECK(std::chrono::steady_clock::now() < end);
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
}

// Runs change for a table of each kind.
void both_kinds(Fixture &f, const std::function<void(const std::string &)> &change) {
    for (const std::string kind : {"row", "column"}) {
        const auto table = "t_" + kind;
        f.ok("CREATE " + kind + " TABLE " + table + " (id BIGINT PRIMARY KEY, v BIGINT, name TEXT)");
        f.ok("INSERT INTO " + table + " VALUES (1, 10, 'a'), (2, 20, 'b'), (3, 30, 'c')");
        change(table);
    }
}

// Two sessions change the same row one after the other, without an error.
void waiting(Fixture &f) {
    both_kinds(f, [&](const std::string &t) {
        Client a(f), b(f), c(f);
        const auto add = "UPDATE " + t + " SET v = v + 1 WHERE id = 1";
        a.ok("BEGIN");
        a.ok(add);
        b.busy(add); // Without a timeout an error comes at once.
        CHECK(b.ok("SHOW lock_timeout")[0][0] == sql::Value{std::string("0")});
        b.ok("SET lock_timeout = '20s'");
        CHECK(b.ok("SHOW lock_timeout")[0][0] == sql::Value{std::string("20000ms")});
        c.ok("SET lock_timeout TO 20000");
        c.ok("BEGIN");
        std::thread one([&] { b.ok(add); });
        std::thread two([&] { c.ok(add); });
        await_waiting(f, 2);
        CHECK(f.number("SELECT v FROM " + t + " WHERE id = 1") == 10); // Readers do not wait.
        a.ok("COMMIT");
        // Of the two that waited, one holds the row until its transaction ends.
        two.join();
        c.ok("COMMIT");
        one.join();
        CHECK(f.number("SELECT v FROM " + t + " WHERE id = 1") == 13);

        // The holder gives up its change.
        a.ok("BEGIN");
        a.ok("DELETE FROM " + t + " WHERE id = 1");
        std::thread three([&] { b.ok(add); });
        await_waiting(f, 1);
        a.ok("ROLLBACK");
        three.join();
        CHECK(f.number("SELECT v FROM " + t + " WHERE id = 1") == 14);

        // The time ends, and nothing of the statement stays.
        a.ok("BEGIN");
        a.ok("UPDATE " + t + " SET v = 0 WHERE id = 3");
        b.ok("SET lock_timeout = 50");
        auto status = b.run("UPDATE " + t + " SET v = 99");
        CHECK(status.code == UGARIT_ERR_WRITE_BUSY && status.detail == Detail::LOCK_TIMEOUT);
        CHECK(f.number("SELECT COUNT(*) FROM " + t + " WHERE v = 99") == 0);
        b.ok("UPDATE " + t + " SET v = 21 WHERE id = 2"); // Its other locks are free again.
        a.ok("ROLLBACK");
        b.ok("RESET lock_timeout");
        CHECK(b.ok("SHOW lock_timeout")[0][0] == sql::Value{std::string("0")});

        // A second statement of a transaction keeps its snapshot, so it cannot
        // overwrite what it does not see.
        b.ok("SET lock_timeout = '20s'");
        b.ok("BEGIN");
        CHECK(b.ok("SELECT v FROM " + t + " WHERE id = 1")[0][0] == sql::Value{std::int64_t{14}});
        a.ok("BEGIN");
        a.ok(add);
        std::thread four([&] {
            CHECK(b.run(add).code == UGARIT_ERR_STALE_SNAPSHOT);
            b.ok("ROLLBACK");
        });
        await_waiting(f, 1);
        a.ok("COMMIT");
        four.join();

        // The same new key: the second session sees the row of the first.
        a.ok("BEGIN");
        a.ok("INSERT INTO " + t + " VALUES (7, 1, 'x')");
        std::thread five([&] { CHECK(b.run("INSERT INTO " + t + " VALUES (7, 2, 'y')").code == UGARIT_ERR_ALREADY_EXISTS); });
        await_waiting(f, 1);
        a.ok("COMMIT");
        five.join();

        // Changes of the table wait for its writers.
        a.ok("BEGIN");
        a.ok(add);
        std::thread six([&] { b.ok("ALTER TABLE " + t + " ADD COLUMN extra BIGINT"); });
        await_waiting(f, 1);
        a.ok("COMMIT");
        six.join();
        CHECK(f.number("SELECT COUNT(*) FROM " + t + " WHERE extra IS NULL") == 4);
        CHECK(f.number("SELECT COUNT(*) FROM information_schema.locks") == 0);
    });
    f.refused("SET lock_timeout = '5 hours'");
    f.refused("SET lock_timeout = -1");
    f.refused("SET lock_timeout = '99999999min'");
}

void deadlock(Fixture &f) {
    both_kinds(f, [&](const std::string &t) {
        Client a(f), b(f);
        for (auto *client : {&a, &b}) {
            client->ok("SET lock_timeout = '20s'");
            client->ok("BEGIN");
        }
        a.ok("SELECT * FROM " + t + " WHERE id = 1 FOR UPDATE");
        b.ok("SELECT * FROM " + t + " WHERE id = 2 FOR UPDATE");
        std::thread waiter([&] {
            a.ok("UPDATE " + t + " SET v = v + 100 WHERE id = 2");
            a.ok("COMMIT");
        });
        await_waiting(f, 1);
        const auto status = b.run("UPDATE " + t + " SET v = v + 100 WHERE id = 1");
        CHECK(status.code == UGARIT_ERR_WRITE_BUSY && status.detail == Detail::DEADLOCK);
        CHECK(!b.run("SELECT 1").ok()); // The transaction has failed.
        b.ok("ROLLBACK");
        waiter.join();
        CHECK(f.number("SELECT v FROM " + t + " WHERE id = 2") == 120);
        CHECK(f.number("SELECT v FROM " + t + " WHERE id = 1") == 10);

        // After ROLLBACK TO SAVEPOINT the other one can go on.
        a.ok("BEGIN");
        b.ok("BEGIN");
        a.ok("UPDATE " + t + " SET v = 1 WHERE id = 1");
        b.ok("SAVEPOINT s");
        b.ok("UPDATE " + t + " SET v = 2 WHERE id = 2");
        std::thread again([&] {
            a.ok("UPDATE " + t + " SET v = 1 WHERE id = 2");
            a.ok("COMMIT");
        });
        await_waiting(f, 1);
        CHECK(b.run("UPDATE " + t + " SET v = 2 WHERE id = 1").detail == Detail::DEADLOCK);
        b.ok("ROLLBACK TO SAVEPOINT s");
        again.join();
        b.ok("UPDATE " + t + " SET v = 3 WHERE id = 3");
        b.ok("COMMIT");
        CHECK(f.number("SELECT SUM(v) FROM " + t) == 5);
    });
}

void for_update(Fixture &f) {
    both_kinds(f, [&](const std::string &t) {
        Client a(f), b(f);
        a.ok("BEGIN");
        // Only the rows of the result, and nothing extra in it.
        CHECK((a.ok("SELECT * FROM " + t + " ORDER BY v DESC LIMIT 1 FOR UPDATE") == Rows{{std::int64_t{3}, std::int64_t{30}, std::string("c")}}));
        CHECK((a.ok("SELECT x.name FROM " + t + " x WHERE v < 15 FOR UPDATE OF x NOWAIT") == Rows{{std::string("a")}}));
        b.busy("UPDATE " + t + " SET v = 0 WHERE id = 3");
        b.busy("DELETE FROM " + t + " WHERE id = 1");
        b.busy("SELECT id FROM " + t + " FOR UPDATE");
        b.busy("SELECT id FROM " + t + " WHERE id = 1 FOR SHARE NOWAIT");
        b.ok("UPDATE " + t + " SET v = 21 WHERE id = 2");
        const auto status = b.run("SELECT id FROM " + t + " WHERE id = 1 FOR UPDATE WAIT 1");
        CHECK(status.detail == Detail::LOCK_TIMEOUT);
        a.ok("COMMIT");

        // Many can share a row that nobody changes.
        a.ok("BEGIN");
        b.ok("BEGIN");
        a.ok("SELECT id FROM " + t + " FOR SHARE");
        b.ok("SELECT id FROM " + t + " FOR SHARE");
        f.refused("UPDATE " + t + " SET v = 0 WHERE id = 1");
        a.ok("ROLLBACK");
        b.ok("UPDATE " + t + " SET v = 11 WHERE id = 1");
        b.ok("COMMIT");

        // A row that changed while the statement waited is read again.
        a.ok("BEGIN");
        a.ok("UPDATE " + t + " SET v = 500 WHERE id = 1");
        std::thread waiter([&] {
            b.ok("BEGIN");
            CHECK(b.ok("SELECT v FROM " + t + " WHERE id = 1 FOR UPDATE WAIT 20")[0][0] == sql::Value{std::int64_t{500}});
            b.ok("UPDATE " + t + " SET v = 501 WHERE id = 1");
            b.ok("COMMIT");
        });
        await_waiting(f, 1);
        a.ok("COMMIT");
        waiter.join();
        CHECK(f.number("SELECT v FROM " + t + " WHERE id = 1") == 501);

        // Rows of joined tables
        f.ok("CREATE ROW TABLE p_" + t + " (id BIGINT PRIMARY KEY, t_id BIGINT)");
        f.ok("INSERT INTO p_" + t + " VALUES (1, 1), (2, 2), (3, 9)");
        a.ok("BEGIN");
        CHECK((a.ok("SELECT p.*, t.name FROM p_" + t + " p LEFT JOIN " + t + " t ON t.id = p.t_id WHERE p.id > 1 ORDER BY p.id FOR UPDATE") ==
               Rows{{std::int64_t{2}, std::int64_t{2}, std::string("b")}, {std::int64_t{3}, std::int64_t{9}, std::monostate{}}}));
        b.busy("DELETE FROM p_" + t + " WHERE id = 3");
        b.busy("DELETE FROM " + t + " WHERE id = 2");
        b.ok("UPDATE " + t + " SET v = 1 WHERE id = 3");
        a.ok("ROLLBACK");
        a.ok("BEGIN");
        CHECK(a.ok("SELECT * FROM " + t + " t JOIN p_" + t + " p ON t.id = p.t_id FOR UPDATE OF p")[0].size() == 5U);
        b.ok("UPDATE " + t + " SET v = 2 WHERE id = 2");
        b.busy("UPDATE p_" + t + " SET t_id = 1 WHERE id = 2");
        a.ok("ROLLBACK");

        for (const std::string &end : {"SELECT DISTINCT v FROM " + t + " FOR UPDATE", "SELECT COUNT(*) FROM " + t + " FOR UPDATE",
                                      "SELECT v FROM " + t + " GROUP BY v FOR UPDATE", "SELECT v FROM " + t + " FOR UPDATE OF nothing",
                                      "SELECT v FROM " + t + " UNION SELECT v FROM " + t + " FOR UPDATE", std::string("SELECT 1 FOR UPDATE"),
                                      "SELECT * FROM (SELECT v FROM " + t + ") d FOR UPDATE", "SELECT * FROM (SELECT v FROM " + t + " FOR UPDATE) d",
                                      std::string("SELECT table_name FROM information_schema.tables FOR UPDATE")}) {
            f.refused(end);
        }
    });
}

void lock_table(Fixture &f) {
    both_kinds(f, [&](const std::string &t) {
        Client a(f), b(f);
        f.refused("LOCK TABLE " + t);
        a.ok("BEGIN");
        b.ok("INSERT INTO " + t + " VALUES (4, 40, 'd')");
        a.ok("LOCK TABLE " + t + " IN EXCLUSIVE MODE NOWAIT"); // The first statement sees the new row.
        CHECK(a.ok("SELECT id FROM " + t).size() == 4U);
        b.busy("INSERT INTO " + t + " VALUES (5, 50, 'e')");
        b.busy("SELECT id FROM " + t + " FOR SHARE");
        CHECK(b.ok("SELECT id FROM " + t).size() == 4U);
        a.ok("INSERT INTO " + t + " VALUES (5, 50, 'e')");
        a.ok("COMMIT");

        a.ok("BEGIN");
        b.ok("BEGIN");
        a.ok("LOCK TABLE " + t + " IN SHARE MODE");
        b.ok("LOCK " + t + " IN SHARE MODE");
        f.refused("UPDATE " + t + " SET v = 0 WHERE id = 1");
        b.ok("COMMIT");
        a.ok("UPDATE " + t + " SET v = 0 WHERE id = 1");
        const auto table_lock = f.ok("SELECT username, lock_mode, is_granted, waiting_ms FROM information_schema.locks WHERE lock_target = 'TABLE' AND table_name = '" +
                                     t + "' ORDER BY lock_mode");
        CHECK((table_lock.rows == Rows{{std::string("operator"), std::string("ROWS"), true, std::monostate{}},
                                       {std::string("operator"), std::string("SHARE"), true, std::monostate{}}}));
        CHECK(f.number("SELECT lock_count FROM information_schema.locks WHERE lock_target = 'ROW' AND table_name = '" + t + "'") == 1);
        a.ok("COMMIT");
        a.ok("BEGIN");
        CHECK(!a.run("LOCK TABLE nothing").ok());
        a.ok("ROLLBACK");
    });
}

void rights(Fixture &f) {
    f.ok("CREATE TABLE t (id BIGINT PRIMARY KEY, v BIGINT)");
    f.ok("INSERT INTO t VALUES (1, 1)");
    f.ok("CREATE ROLE reader");
    f.ok("CREATE ROLE writer");
    f.ok("GRANT SELECT ON t TO reader");
    f.ok("GRANT SELECT, UPDATE ON t TO writer");
    sql::QueryResult result;
    CHECK(f.db.execute_sql(f.admin, "CREATE USER rita", result, "ReaderPass-2026!").ok());
    CHECK(f.db.execute_sql(f.admin, "CREATE USER wim", result, "WriterPass-2026!").ok());
    f.ok("GRANT reader TO rita");
    f.ok("GRANT writer TO wim");
    f.ok("CREATE AUDIT POLICY p ON t");
    Client rita(f, "rita", "ReaderPass-2026!"), wim(f, "wim", "WriterPass-2026!");
    const auto denied = [&](std::string_view statement) { CHECK(rita.run(statement).code == UGARIT_ERR_PERMISSION_DENIED); };
    denied("SELECT id FROM t FOR UPDATE");
    denied("SELECT id FROM t FOR SHARE");
    denied("SELECT * FROM information_schema.locks");
    rita.ok("BEGIN");
    denied("LOCK TABLE t");
    rita.ok("ROLLBACK");
    rita.ok("BEGIN");
    rita.ok("LOCK TABLE t IN SHARE MODE");
    rita.ok("ROLLBACK");
    wim.ok("BEGIN");
    wim.ok("SELECT id FROM t FOR UPDATE");
    wim.ok("LOCK TABLE t");
    wim.ok("ROLLBACK");
    CHECK(f.number("SELECT COUNT(*) FROM information_schema.audit_log WHERE username = 'wim' AND action = 'LOCK' AND target = 't'") == 2);
    CHECK(f.number("SELECT COUNT(*) FROM information_schema.audit_log WHERE action = 'UPDATE'") == 0);
}

// A waiting statement ends at its time limit and does not hold up others.
void stops(Fixture &f) {
    f.ok("CREATE TABLE t (id BIGINT PRIMARY KEY)");
    f.ok("INSERT INTO t VALUES (1)");
    CHECK(f.db.close().ok());
    DatabaseConfig cfg;
    cfg.data_dir = "/audit";
    cfg.filesystem = &f.fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    cfg.statement_timeout = std::chrono::milliseconds(700);
    CHECK(f.db.open(cfg).ok());
    CHECK(f.db.authenticate("operator", "OperatorPass-2026!", f.admin).ok());
    Client a(f), b(f);
    a.ok("BEGIN");
    a.ok("DELETE FROM t");
    b.ok("SET lock_timeout = '10min'");
    CHECK(b.run("DELETE FROM t").code == UGARIT_ERR_LIMIT_EXCEEDED);
    std::thread waiter([&] { CHECK(b.run("DELETE FROM t").code == UGARIT_ERR_LIMIT_EXCEEDED); });
    await_waiting(f, 1);
    CHECK(f.db.close().code == UGARIT_ERR_WRITE_BUSY); // Transactions are open.
    f.ok("CREATE TABLE other (id BIGINT)");             // The waiting statement holds no lock on the database.
    waiter.join();
    a.ok("ROLLBACK");
    CHECK(f.db.close().ok());
    CHECK(!b.run("SELECT 1").ok());
    cfg.statement_timeout = {};
    CHECK(f.db.open(cfg).ok());
    CHECK(f.db.authenticate("operator", "OperatorPass-2026!", f.admin).ok());
    CHECK(f.number("SELECT COUNT(*) FROM t") == 1);
}

// Many sessions sell the same products of DBTEST in any order. No sale is lost.
// Work that needs the whole database gets its turn while eight threads never stop asking.
void closing(Fixture &f) {
    f.ok("CREATE ROW TABLE t (id BIGINT PRIMARY KEY)");
    f.ok("INSERT INTO t (id) VALUES (1), (2), (3)");
    std::atomic<int> answers{0};
    std::vector<SqlSession> sessions(8);
    for (auto &session : sessions) CHECK(f.db.authenticate("operator", "OperatorPass-2026!", session).ok());
    std::vector<std::jthread> readers;
    for (auto &session : sessions) {
        readers.emplace_back([&f, &answers, &session] {
            sql::QueryResult result;
            while (f.db.execute_sql(session, "SELECT COUNT(*) FROM t", result).ok()) ++answers;
        });
    }
    while (answers < 100) std::this_thread::yield();
    const auto begin = std::chrono::steady_clock::now();
    fw::OrphanSweepResult swept;
    CHECK(f.db.sweep_orphans(0U, &swept).ok());
    CHECK(f.db.convert_table_storage("t", ugarit::dbms::TableStorageKind::Column).ok());
    CHECK(f.db.close().ok());
    CHECK(std::chrono::steady_clock::now() - begin < std::chrono::seconds(30));
    readers.clear(); // Each of them gets an error from the closed database.
}

// ALTER TABLE as a statement gets its turn too, while eight threads never stop reading DBTEST.
void busy(Fixture &f) {
    std::istringstream script(kDbtestSql);
    for (std::string line; std::getline(script, line);) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ';')) line.pop_back();
        if (!line.empty() && !line.starts_with("--")) f.ok(line);
    }
    std::atomic<int> answers{0};
    std::vector<SqlSession> sessions(8);
    for (auto &session : sessions) CHECK(f.db.authenticate("operator", "OperatorPass-2026!", session).ok());
    std::vector<std::jthread> readers;
    for (auto &session : sessions) {
        readers.emplace_back([&f, &answers, &session](std::stop_token stop) {
            sql::QueryResult result;
            while (!stop.stop_requested()) {
                CHECK(f.db.execute_sql(session, "SELECT COUNT(*) FROM sales.products a, sales.products b", result).ok());
                ++answers;
            }
        });
    }
    while (answers < 100) std::this_thread::yield();
    const auto begin = std::chrono::steady_clock::now();
    for (int i = 0; i < 5; ++i) {
        f.ok("ALTER TABLE sales.products ADD COLUMN extra BIGINT");
        f.ok("ALTER TABLE sales.products DROP COLUMN extra");
    }
    const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - begin);
    std::cout << "10 changes took " << took.count() << " ms\n";
    CHECK(took < std::chrono::seconds(30));
}

void stress(Fixture &f) {
    std::istringstream script(kDbtestSql);
    for (std::string line; std::getline(script, line);) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ';')) line.pop_back();
        if (!line.empty() && !line.starts_with("--")) f.ok(line);
    }
    f.ok("CREATE ROW TABLE stock (product_id BIGINT PRIMARY KEY, sold BIGINT)");
    f.ok("INSERT INTO stock SELECT id, 0 FROM sales.products");
    const auto products = f.number("SELECT COUNT(*) FROM stock");
    CHECK(products > 2);
    const auto first = f.number("SELECT MIN(product_id) FROM stock");
    std::vector<std::thread> threads;
    std::atomic<int> deadlocks = 0;
    constexpr int sessions = 6, rounds = 25;
    for (int s = 0; s < sessions; ++s) {
        threads.emplace_back([&, s] {
            Client client(f);
            client.ok("SET lock_timeout = '60s'");
            unsigned seed = static_cast<unsigned>(s) * 7919U + 3U;
            const auto product = [&] {
                seed = seed * 1103515245U + 12345U;
                return std::to_string(first + (seed >> 16U) % 3U);
            };
            for (int round = 0; round < rounds;) {
                client.ok("BEGIN");
                const auto one = product(), two = product();
                // The first statement takes both rows, so the snapshot is new enough for the second.
                auto status = client.run("SELECT sold FROM stock WHERE product_id = " + one + " OR product_id = " + two + " FOR UPDATE");
                if (status.ok()) status = client.run("UPDATE stock SET sold = sold + 1 WHERE product_id = " + one);
                if (status.ok()) status = client.run("UPDATE stock SET sold = sold + 1 WHERE product_id = " + two);
                if (!status.ok()) {
                    if (status.detail != Detail::DEADLOCK) std::cerr << status.format() << '\n';
                    CHECK(status.detail == Detail::DEADLOCK);
                    ++deadlocks;
                    client.ok("ROLLBACK");
                    continue;
                }
                client.ok("COMMIT");
                client.ok("UPDATE stock SET sold = sold + 1 WHERE product_id = " + two);
                ++round;
            }
        });
    }
    for (auto &thread : threads) thread.join();
    CHECK(f.number("SELECT SUM(sold) FROM stock") == sessions * rounds * 3);
    CHECK(f.number("SELECT COUNT(*) FROM information_schema.locks") == 0);
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"waiting", waiting}, {"deadlock", deadlock}, {"for_update", for_update}, {"lock_table", lock_table},
                                 {"rights", rights}, {"stops", stops}, {"stress", stress}, {"closing", closing}, {"busy", busy}});
}
