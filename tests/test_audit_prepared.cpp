// Transactions that another program ends: PREPARE TRANSACTION, COMMIT PREPARED and ROLLBACK PREPARED

#include "audit_server.hpp"
#define kPassword kClusterPassword
#include "audit_cluster.hpp"
#undef kPassword

namespace {

constexpr auto invalid = UGARIT_ERR_INVALID_ARG;
const std::string kCount = "SELECT COUNT(*) FROM t";
Rows one(std::int64_t n) { return {{n}}; }
Rows names(const std::vector<std::string> &all) {
    Rows out;
    for (const auto &name : all) out.push_back({name});
    return out;
}
const std::string kNames = "SELECT transaction_name FROM information_schema.prepared_transactions ORDER BY transaction_name";

struct User {
    Server &server;
    SqlSession session;
    User(Server &s, std::string_view name, std::string_view password) : server(s) { CHECK(s.db->authenticate(name, password, session).ok()); }
    Rows ok(std::string_view statement) {
        sql::QueryResult result;
        const auto status = server.db->execute_sql(session, statement, result);
        if (!status.ok()) std::cerr << statement << "\n  -> " << status.format() << '\n';
        CHECK(status.ok());
        return std::move(result.rows);
    }
    void refused(std::string_view statement, ugarit_status_t code) {
        sql::QueryResult result;
        const auto status = server.db->execute_sql(session, statement, result);
        if (status.code != code) std::cerr << statement << "\n  -> " << status.format() << '\n';
        CHECK(status.code == code);
    }
};

void rules(Fixture &) {
    Server s;
    s.ok("CREATE TABLE t (id BIGINT PRIMARY KEY, v TEXT)");
    s.refused("PREPARE TRANSACTION 'a'", invalid); // None is open.
    s.refused("COMMIT PREPARED 'a'", UGARIT_ERR_NOT_FOUND);
    s.refused("PREPARE TRANSACTION a", invalid);
    s.ok("BEGIN");
    s.ok("INSERT INTO t VALUES (1, 'x')");
    s.ok("PREPARE TRANSACTION 'a''s / ä'");
    CHECK(s.ok(kCount) == one(0)); // The session goes on without it.
    CHECK(s.ok(kNames) == names({"a's / ä"}));
    CHECK(s.ok("SELECT username, changes > 0 FROM information_schema.prepared_transactions") == (Rows{{std::string(kUser), true}}));
    s.ok("BEGIN");
    s.refused("COMMIT PREPARED 'a''s / ä'", invalid);
    s.ok("ROLLBACK");
    s.ok("COMMIT PREPARED 'a''s / ä'");
    CHECK(s.ok(kCount) == one(1));
    CHECK(s.ok(kNames).empty());
    s.refused("COMMIT PREPARED 'a''s / ä'", UGARIT_ERR_NOT_FOUND);
    s.refused("ROLLBACK PREPARED 'a''s / ä'", UGARIT_ERR_NOT_FOUND);

    // A name is used once at a time. The second transaction is rolled back.
    s.ok("BEGIN");
    s.ok("INSERT INTO t VALUES (2, 'x')");
    s.ok("PREPARE TRANSACTION 'b'");
    s.ok("BEGIN");
    s.ok("INSERT INTO t VALUES (3, 'x')");
    s.refused("PREPARE TRANSACTION 'b'", UGARIT_ERR_ALREADY_EXISTS);
    s.refused("COMMIT", invalid);
    s.ok("INSERT INTO t VALUES (3, 'y')");
    s.ok("ROLLBACK PREPARED 'b'");
    CHECK(s.sorted("SELECT id, v FROM t") == (Rows{{std::int64_t{1}, std::string("x")}, {std::int64_t{3}, std::string("y")}}));
    s.ok("BEGIN");
    s.ok("DELETE FROM t WHERE id = 3");
    s.refused("PREPARE TRANSACTION ''", invalid);
    CHECK(s.ok(kCount) == one(2));
    // After a mistake there is nothing to prepare.
    s.ok("BEGIN");
    s.refused("SELECT * FROM none", UGARIT_ERR_NOT_FOUND);
    s.refused("PREPARE TRANSACTION 'c'", invalid);
    // Without changes, and with the word used as before
    s.ok("BEGIN");
    s.ok(kCount);
    s.ok("PREPARE TRANSACTION 'c'");
    s.ok("COMMIT PREPARED 'c'");
    s.ok("PREPARE transaction AS SELECT 1");
    CHECK(s.ok("EXECUTE transaction") == one(1));

    // Only its user and administrators end it.
    sql::QueryResult ignored;
    s.ok("CREATE ROLE writers");
    s.ok("GRANT SELECT ON t TO writers");
    s.ok("GRANT INSERT ON t TO writers");
    for (const std::string name : {"ann", "ben"}) {
        CHECK(s.db->execute_sql(s.admin, "CREATE USER " + name, ignored, "WriterPass-2026!").ok());
        s.ok("GRANT writers TO " + name);
    }
    User ann(s, "ann", "WriterPass-2026!"), ben(s, "ben", "WriterPass-2026!");
    for (const std::string id : {"10", "11"}) {
        ann.ok("BEGIN");
        ann.ok("INSERT INTO t VALUES (" + id + ", 'ann')");
        ann.ok("PREPARE TRANSACTION 'ann" + id + "'");
    }
    CHECK(ben.ok(kNames).empty() && ann.ok(kNames).size() == 2U);
    ben.refused("COMMIT PREPARED 'ann10'", UGARIT_ERR_PERMISSION_DENIED);
    ann.ok("COMMIT PREPARED 'ann10'");
    s.ok("COMMIT PREPARED 'ann11'");
    CHECK(s.ok(kCount) == one(4));
}

// Everything that a transaction can change, before and after the server has lost its power
void after_crash(Fixture &) {
    for (const bool clean : {false, true}) {
        Server s;
        s.load(kDbtestSql);
        s.ok("CREATE TABLE sales.notes (id BIGINT PRIMARY KEY, body TEXT)");
        s.ok("CREATE INDEX notes_text ON sales.notes USING FULLTEXT (body)");
        const std::string watched = "SELECT id, status FROM sales.orders WHERE id < 6 ORDER BY id";
        const auto old = s.ok(watched);
        for (const std::string name : {"keep", "drop"}) {
            const std::string id = name == "keep" ? "1" : "2";
            s.ok("BEGIN");
            s.ok("UPDATE sales.orders SET status = 'paid' WHERE id = " + id);
            s.ok("DELETE FROM sales.order_items WHERE order_id = " + id + "3");
            s.ok("UPDATE sales.products SET stock = stock + 1 WHERE id = " + id); // With a trigger
            s.ok("SAVEPOINT s");
            s.ok("DELETE FROM sales.orders WHERE id = " + id + "00");
            s.ok("ROLLBACK TO SAVEPOINT s");
            s.ok("INSERT INTO sales.notes VALUES (" + id + ", 'olive harbor')");
            s.ok("PREPARE TRANSACTION '" + name + "'");
        }
        CHECK(s.ok(watched) == old);
        s.restart(clean);
        CHECK(s.ok(kNames) == names({"drop", "keep"}));
        CHECK(s.ok(watched) == old);
        s.refused("UPDATE sales.orders SET status = 'new' WHERE id = 1", UGARIT_ERR_WRITE_BUSY); // The lock is there again.
        s.restart(clean);
        CHECK(s.db->checkpoint().ok());
        s.ok("COMMIT PREPARED 'keep'");
        s.ok("ROLLBACK PREPARED 'drop'");
        for (int round = 0; round < 2; ++round) {
            CHECK(s.ok(kNames).empty());
            CHECK(s.ok("SELECT status FROM sales.orders WHERE id = 1") == names({"paid"}));
            CHECK(s.ok("SELECT status FROM sales.orders WHERE id = 2")[0][0] == old[1][1]);
            CHECK(s.ok("SELECT COUNT(*) FROM sales.order_items WHERE order_id = 13") == one(0));
            CHECK(s.ok("SELECT COUNT(*) FROM sales.order_items WHERE order_id = 23") != one(0));
            CHECK(s.ok("SELECT product_id FROM sales.stock_changes") == one(1));
            CHECK(s.ok("SELECT COUNT(*) FROM sales.orders WHERE id IN (100, 200)") == one(2));
            CHECK(s.ok("SELECT id FROM sales.notes WHERE TEXT_MATCH(body, 'olive')") == one(1));
            for (const std::string table : {"sales.orders", "sales.order_items", "sales.products", "sales.notes"}) s.good(table);
            s.restart(false);
        }
        s.ok("UPDATE sales.orders SET status = 'new' WHERE id = 1");
        s.ok("UPDATE sales.orders SET status = 'new' WHERE id = 2");
    }
}

void locks(Fixture &) {
    Server s;
    s.ok("CREATE TABLE p (id BIGINT PRIMARY KEY)");
    s.ok("CREATE TABLE t (id BIGINT PRIMARY KEY, p BIGINT REFERENCES p(id))");
    s.ok("CREATE TABLE w (id BIGINT PRIMARY KEY)");
    s.ok("INSERT INTO p VALUES (1), (2)");
    s.ok("BEGIN");
    s.ok("INSERT INTO t VALUES (1, 1)"); // Holds the row of p.
    s.ok("SELECT * FROM p WHERE id = 2 FOR UPDATE");
    s.ok("LOCK TABLE w IN SHARE MODE");
    s.ok("PREPARE TRANSACTION 'a'");
    for (int round = 0; round < 2; ++round) {
        s.refused("DELETE FROM p WHERE id = 1", UGARIT_ERR_WRITE_BUSY);
        s.refused("DELETE FROM p WHERE id = 2", UGARIT_ERR_WRITE_BUSY);
        s.refused("INSERT INTO w VALUES (1)", UGARIT_ERR_WRITE_BUSY);
        s.refused("INSERT INTO t VALUES (1, NULL)", UGARIT_ERR_WRITE_BUSY);
        s.refused("DROP TABLE t", UGARIT_ERR_WRITE_BUSY);
        s.ok("INSERT INTO t VALUES (" + std::to_string(round + 5) + ", 1)");
        s.restart(round == 0);
    }
    // Another session waits for its end.
    std::jthread waits([&] {
        User other(s, kUser, kPassword);
        other.ok("SET lock_timeout = '20s'");
        other.ok("INSERT INTO w VALUES (1)");
    });
    std::this_thread::sleep_for(200ms);
    s.ok("COMMIT PREPARED 'a'");
    waits.join();
    s.refused("DELETE FROM p WHERE id = 1", invalid);
    s.ok("DELETE FROM p WHERE id = 2");
    CHECK(s.ok("SELECT COUNT(*) FROM t") == one(3));
    s.ok("DROP TABLE t");
}

// The changes for a stream get their place at the end, also from a server that was started again.
void streams(Fixture &) {
    Server s;
    s.ok("CREATE TABLE t (id BIGINT PRIMARY KEY)");
    s.ok("CREATE STREAM changes ON t");
    s.ok("CREATE MATERIALIZED VIEW counted CONTINUOUS AS SELECT mod(id, 100) AS k, COUNT(*) AS n FROM t GROUP BY mod(id, 100)");
    for (int round = 0; round < 3; ++round) {
        const auto id = std::to_string(round);
        s.ok("BEGIN");
        s.ok("INSERT INTO t VALUES (" + id + ")");
        s.ok("SAVEPOINT s");
        s.ok("INSERT INTO t VALUES (" + id + " + 50)");
        s.ok("ROLLBACK TO SAVEPOINT s");
        s.ok("PREPARE TRANSACTION 'a'");
        s.ok("INSERT INTO t VALUES (" + std::to_string(round + 100) + ")");
        if (round > 0) s.restart(round == 1);
        s.ok("COMMIT PREPARED 'a'");
    }
    CHECK(s.ok(kCount) == one(6));
    Rows ids;
    for (const auto &row : s.ok("SELECT * FROM STREAM_CHANGES(changes, NULL, 100)")) {
        if (std::get<std::string>(row[4]) == "INSERT") ids.push_back({row[6]});
    }
    Rows wanted;
    for (const std::string id : {"100", "0", "101", "1", "102", "2"}) wanted.push_back({"{\"id\":" + id + "}"});
    if (ids != wanted) for (const auto &row : ids) std::cerr << show(row[0]) << "\n";
    CHECK(ids == wanted);
    s.ok("REFRESH MATERIALIZED VIEW counted");
    CHECK(s.sorted("SELECT k, n FROM counted") == (Rows{{std::int64_t{0}, std::int64_t{2}}, {std::int64_t{1}, std::int64_t{2}}, {std::int64_t{2}, std::int64_t{2}}}));
}

// The next main server has the prepared transactions and their locks.
void cluster(Fixture &) {
    Servers s(3);
    s.ok(0, "CREATE TABLE t (id BIGINT PRIMARY KEY, v BIGINT)");
    s.ok(0, "INSERT INTO t VALUES (1, 0), (2, 0)");
    for (const std::string id : {"1", "2"}) {
        s.ok(0, "BEGIN");
        s.ok(0, "UPDATE t SET v = 1 WHERE id = " + id);
        s.ok(0, "PREPARE TRANSACTION 'p" + id + "'");
    }
    s.refused(1, "COMMIT PREPARED 'p1'", UGARIT_ERR_READ_ONLY);
    s.kill(0);
    const auto next = s.main();
    s.refused(next, "UPDATE t SET v = 2 WHERE id = 1", UGARIT_ERR_WRITE_BUSY);
    CHECK(s.ok(next, kNames).size() == 2U);
    s.ok(next, "COMMIT PREPARED 'p1'");
    s.start(0);
    s.all_ready();
    // The role goes back: this server forgets the locks, and another has them.
    s.command({"promote", "a"});
    s.until("a is the main server", [&] { return s.main() == 0U; });
    s.refused(0, "UPDATE t SET v = 2 WHERE id = 2", UGARIT_ERR_WRITE_BUSY);
    s.ok(0, "ROLLBACK PREPARED 'p2'");
    s.ok(0, "UPDATE t SET v = 2 WHERE id = 2");
    CHECK(s.ok(0, "SELECT v FROM t ORDER BY id") == (Rows{{std::int64_t{1}}, {std::int64_t{2}}}));
    s.command({"promote", "b"});
    s.until("b is the main server", [&] { return s.main() == 1U; });
    s.ok(1, "UPDATE t SET v = 3 WHERE id = 2");
    s.all_there();
    s.all_same();
}

// Two databases and a program that stops anywhere: both have the change, or none.
void stress(Fixture &) {
    Server a, b;
    std::mt19937_64 random(43);
    std::set<int> decided; // What the program has decided to commit
    for (Server *s : {&a, &b}) s->ok("CREATE TABLE t (id BIGINT PRIMARY KEY)");
    const auto restart = [&] {
        if (random() % 6U == 0U) (random() % 2U == 0U ? a : b).restart(random() % 2U == 0U);
    };
    const auto recover = [&] {
        for (Server *s : {&a, &b}) {
            for (const auto &row : s->ok(kNames)) {
                const auto &name = std::get<std::string>(row[0]);
                s->ok((decided.contains(std::stoi(name)) ? "COMMIT PREPARED '" : "ROLLBACK PREPARED '") + name + "'");
            }
        }
    };
    for (int i = 0; i < 150; ++i) {
        const auto name = std::to_string(i);
        const auto stops = random() % 8U;
        for (std::size_t n = 0; n < 2U && stops != n; ++n) {
            auto &s = n == 0U ? a : b;
            s.ok("BEGIN");
            s.ok("INSERT INTO t VALUES (" + name + ")");
            s.ok("PREPARE TRANSACTION '" + name + "'");
            restart();
        }
        if (stops > 2U) decided.insert(i);
        if (stops > 3U) a.ok("COMMIT PREPARED '" + name + "'");
        restart();
        if (stops > 4U) b.ok("COMMIT PREPARED '" + name + "'");
        if (random() % 5U == 0U) recover();
    }
    recover();
    Rows wanted;
    for (const int id : decided) wanted.push_back({std::int64_t{id}});
    CHECK(a.sorted("SELECT id FROM t") == wanted && b.sorted("SELECT id FROM t") == wanted);
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"rules", rules}, {"after_crash", after_crash}, {"locks", locks}, {"streams", streams}, {"cluster", cluster}, {"stress", stress}});
}
