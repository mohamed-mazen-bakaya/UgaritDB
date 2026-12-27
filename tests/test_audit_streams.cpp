// Streams of changes: clients that stop and go on, crashes, rights, old records, and what else changes rows
#include "audit_server.hpp"
#include "dbtest_sql.hpp"

#include <atomic>
#include <chrono>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <sstream>
#include <thread>

namespace {

using Copy = std::map<std::string, std::multiset<std::string>>; // The rows of each table as JSON

std::string quoted(const std::string &text) { return "\"" + text + "\""; }

std::string json(const std::vector<std::string> &names, const std::vector<sql::Value> &row) {
    std::string out = "{";
    for (std::size_t c = 0; c < row.size(); ++c) {
        out += (c == 0U ? "" : ",") + quoted(names[c]) + ":";
        if (std::holds_alternative<std::monostate>(row[c])) out += "null";
        else out += std::holds_alternative<std::string>(row[c]) ? quoted(show(row[c])) : show(row[c]);
    }
    return out + "}";
}

std::multiset<std::string> rows_of(Server &s, const std::string &table) {
    sql::QueryResult result;
    CHECK(s.run("SELECT * FROM " + table, result).ok());
    std::vector<std::string> names;
    for (const auto &column : result.columns) names.push_back(column.name);
    std::multiset<std::string> out;
    for (const auto &row : result.rows) out.insert(json(names, row));
    return out;
}

std::string text(const sql::Value &value) { return std::get<std::string>(value); }

// A program that keeps a copy of the tables. What it has not saved is gone when it stops.
struct Client {
    std::string stream;
    Copy copy, saved_copy;
    std::optional<std::string> position, saved;
    std::set<std::string> seen; // Positions since the beginning
    std::int64_t commit = 0;

    void save() {
        saved = position;
        saved_copy = copy;
    }
    void stops() {
        position = saved;
        copy = saved_copy;
        commit = 0;
    }
    std::size_t read(const std::function<fw::Status(const std::string &, sql::QueryResult &)> &run, std::size_t most) {
        sql::QueryResult result;
        const auto status = run("SELECT * FROM STREAM_CHANGES(" + stream + ", " + (position ? "'" + *position + "'" : "NULL") + ", " + std::to_string(most) + ")", result);
        if (!status.ok()) std::cerr << status.format() << "\n";
        CHECK(status.ok() && result.rows.size() <= most);
        for (const auto &row : result.rows) {
            position = text(row[0]);
            const auto now = std::get<std::int64_t>(row[1]);
            CHECK(now >= commit); // In the order of the commits
            commit = now;
            seen.insert(*position);
            auto &table = copy[text(row[3])];
            const auto operation = text(row[4]);
            CHECK((operation == "INSERT") == std::holds_alternative<std::monostate>(row[5]));
            CHECK((operation == "DELETE") == std::holds_alternative<std::monostate>(row[6]));
            if (operation != "INSERT") {
                const auto old = table.find(text(row[5]));
                if (old == table.end()) std::cerr << operation << " of an unknown row of " << text(row[3]) << ": " << text(row[5]) << "\n";
                CHECK(old != table.end());
                table.erase(old);
            }
            if (operation != "DELETE") table.insert(text(row[6]));
        }
        return result.rows.size();
    }
};

void same(Server &s, Client &client, const std::vector<std::string> &tables) {
    while (client.read([&](const auto &query, auto &out) { return s.run(query, out); }, 1000U) != 0U) {}
    for (const auto &table : tables) {
        const auto now = rows_of(s, table);
        if (client.copy[table] != now) std::cerr << table << ": " << client.copy[table].size() << " rows in the copy, " << now.size() << " in the table\n";
        CHECK(client.copy[table] == now);
    }
}

// Several sessions change tables, also in transactions that are rolled back, while the client reads, stops and
// goes on. The database stops too.
void reconnect(Server &s, const std::string &create, const std::vector<std::string> &tables, unsigned seed) {
    for (const auto &table : tables) s.ok(create + " " + table + " (id BIGINT PRIMARY KEY, n BIGINT, word TEXT, yes BOOLEAN)");
    s.ok("INSERT INTO " + tables[0] + " VALUES (1000000, 1, 'before', TRUE)");
    std::string names;
    for (const auto &table : tables) names += (names.empty() ? "" : ", ") + table;
    s.ok("CREATE STREAM changes ON " + names);
    Client client{"changes", {}, {}, {}, {}, {}, 0};
    client.copy[tables[0]] = rows_of(s, tables[0]);
    client.save();
    std::int64_t next_id = 1;
    std::atomic<std::uint64_t> changed{0};
    for (int round = 0; round < 3; ++round) {
        std::vector<SqlSession> sessions(3);
        for (auto &session : sessions) CHECK(s.db->authenticate(kUser, kPassword, session).ok());
        std::atomic<int> working{3};
        std::vector<std::thread> writers;
        for (std::size_t w = 0; w < sessions.size(); ++w) {
            writers.emplace_back([&, w, first = next_id + static_cast<std::int64_t>(w) * 100000] {
                std::mt19937 random(seed + static_cast<unsigned>(round) * 10U + static_cast<unsigned>(w));
                const auto pick = [&](std::int64_t count) { return static_cast<std::int64_t>(random() % static_cast<std::uint64_t>(count)); };
                std::int64_t id = first;
                const auto run = [&](const std::string &statement) {
                    sql::QueryResult result;
                    const auto status = s.db->execute_sql(sessions[w], statement, result);
                    const bool busy = status.code == UGARIT_ERR_WRITE_BUSY || status.code == UGARIT_ERR_STALE_SNAPSHOT || status.code == UGARIT_ERR_ALREADY_EXISTS;
                    if (!status.ok() && !busy) std::cerr << statement << "\n -> " << status.format() << "\n";
                    CHECK(status.ok() || busy);
                    if (status.ok()) changed += result.affected_rows;
                    return status.ok();
                };
                const auto change = [&] {
                    const auto &table = tables[static_cast<std::size_t>(pick(static_cast<std::int64_t>(tables.size())))];
                    const auto some = std::to_string(first + pick(id - first + 1));
                    switch (pick(6)) {
                    case 0: return run("DELETE FROM " + table + " WHERE id = " + some);
                    case 1: return run("UPDATE " + table + " SET n = n + 1, word = 'w" + some + "' WHERE id = " + some);
                    case 2: return run("UPDATE " + table + " SET yes = NOT yes WHERE n = " + std::to_string(pick(20)) + " AND id < " + some + " AND id >= " + std::to_string(first));
                    case 3: {
                        std::string rows;
                        for (int i = 0; i < 5; ++i) rows += (i == 0 ? "" : ", ") + ("(" + std::to_string(++id) + ", " + std::to_string(pick(20)) + ", NULL, FALSE)");
                        return run("INSERT INTO " + table + " VALUES " + rows);
                    }
                    default: return run("INSERT INTO " + table + " (id, n) VALUES (" + std::to_string(++id) + ", " + std::to_string(pick(20)) + ")");
                    }
                };
                for (int i = 0; i < 60; ++i) {
                    if (pick(3) != 0) {
                        (void)change();
                        continue;
                    }
                    CHECK(run("BEGIN"));
                    bool good = change();
                    if (good && pick(2) == 0) {
                        good = run("SAVEPOINT here") && change();
                        if (good && pick(2) == 0) good = run("ROLLBACK TO SAVEPOINT here") && change();
                    }
                    (void)run(good && pick(4) != 0 ? "COMMIT" : "ROLLBACK");
                }
                --working;
            });
        }
        std::mt19937 random(seed + 77U);
        while (working.load() != 0) {
            (void)client.read([&](const auto &query, auto &out) { return s.run(query, out); }, 1U + random() % 40U);
            if (random() % 4U == 0U) client.save();
            if (random() % 6U == 0U) client.stops();
        }
        for (auto &writer : writers) writer.join();
        next_id += 1000000;
        if (round != 1) same(s, client, tables);
        client.save();
        if (round < 2) {
            sessions.clear();
            s.restart(round == 1);
            client.stops();
        }
    }
    same(s, client, tables);
    CHECK(changed.load() > 300U);
    // Another client gets the same from the beginning.
    Client late{"changes", {}, {}, {}, {}, {}, 0};
    late.copy[tables[0]].insert(R"({"id":1000000,"n":1,"word":"before","yes":true})");
    same(s, late, tables);
    CHECK(late.seen == client.seen);
    s.good(tables[0]);
}

void reconnect_rows(Fixture &) {
    Server s;
    reconnect(s, "CREATE ROW TABLE", {"a", "b"}, 1U);
}
void reconnect_columns(Fixture &) {
    Server s;
    reconnect(s, "CREATE COLUMN TABLE", {"a", "b"}, 2U);
}

// Rows that go with others: cascades, triggers, partitions, and tables that get another shape
void others(Fixture &) {
    Server s;
    for (const std::string kind : {"row", "column"}) {
        const auto p = "parent_" + kind, c = "child_" + kind, l = "log_" + kind;
        s.ok("CREATE " + kind + " TABLE " + p + " (id BIGINT PRIMARY KEY, boss BIGINT REFERENCES " + p + " (id) ON DELETE CASCADE)");
        s.ok("CREATE " + kind + " TABLE " + c + " (id BIGINT PRIMARY KEY, parent BIGINT REFERENCES " + p + " (id) ON DELETE CASCADE, word TEXT DEFAULT 'none')");
        s.ok("CREATE " + kind + " TABLE " + l + " (id BIGINT, what TEXT)");
        s.ok("CREATE TRIGGER t_" + kind + " AFTER DELETE ON " + c + " FOR EACH ROW BEGIN INSERT INTO " + l + " VALUES (OLD.id, 'gone'); END");
        s.ok("CREATE STREAM all_" + kind + " ON " + p + ", " + c + ", " + l);
        s.ok("INSERT INTO " + p + " VALUES (1, NULL), (2, 1), (3, 2), (4, NULL)");
        s.ok("INSERT INTO " + c + " (id, parent) VALUES (10, 1), (11, 2), (12, 3), (13, 4)");
        s.ok("INSERT INTO " + c + " SELECT id + 100, parent, 'copy' FROM " + c);
        s.ok("UPDATE " + c + " SET id = id + 1 WHERE id > 100"); // Each takes the key that another gives up.
        s.ok("DELETE FROM " + p + " WHERE id = 1");
        Client client{"all_" + kind, {}, {}, {}, {}, {}, 0};
        same(s, client, {p, c, l});
        CHECK(client.copy[c].size() == 2U && client.copy[l].size() == 6U && client.copy[p].size() == 1U);

        // Another storage and new columns are no changes. Later changes have the new columns.
        s.ok("ALTER TABLE " + c + " CONVERT TO " + (kind == "row" ? "COLUMN" : "ROW"));
        s.ok("ALTER TABLE " + c + " ADD COLUMN extra BIGINT");
        const auto position = client.position;
        same(s, client, {p, l});
        CHECK(client.position == position);
        s.ok("UPDATE " + c + " SET extra = 7 WHERE id = 13");
        const auto rows = s.ok("SELECT old_row, new_row FROM STREAM_CHANGES(all_" + kind + ", '" + *position + "')");
        CHECK(rows.size() == 1U && text(rows[0][0]) == R"({"id":13,"parent":4,"word":"none","extra":null})" && text(rows[0][1]) == R"({"id":13,"parent":4,"word":"none","extra":7})");
    }

    s.ok("CREATE TABLE parts (id BIGINT, day DATE) PARTITION BY RANGE (day)");
    s.ok("CREATE TABLE parts_old PARTITION OF parts FOR VALUES FROM ('2020-01-01') TO ('2021-01-01')");
    s.ok("CREATE TABLE parts_mid PARTITION OF parts FOR VALUES FROM ('2021-01-01') TO ('2022-01-01')");
    s.ok("CREATE TABLE parts_new PARTITION OF parts FOR VALUES FROM ('2022-01-01') TO ('2100-01-01')");
    s.ok("CREATE STREAM of_parts ON parts");
    s.ok("INSERT INTO parts VALUES (1, '2020-05-05'), (2, '2021-05-05'), (3, '2022-05-05'), (4, '2020-06-06')");
    s.ok("UPDATE parts SET day = '2022-07-07' WHERE id = 4"); // Into another partition
    s.ok("VACUUM parts");
    Client client{"of_parts", {}, {}, {}, {}, {}, 0};
    same(s, client, {"parts"});
    s.ok("ALTER TABLE parts DROP PARTITION parts_old");
    s.ok("ALTER TABLE parts DETACH PARTITION parts_mid");
    same(s, client, {"parts"});
    CHECK(client.copy["parts"].size() == 2U && client.seen.size() == 7U);
}

void rules(Fixture &) {
    Server s;
    s.ok("CREATE TABLE a (id BIGINT, price DECIMAL(10,2), part DOUBLE, moment TIMESTAMP, bytes BLOB, word TEXT)");
    s.ok("CREATE TABLE b (id BIGINT)");
    s.ok("CREATE VIEW v AS SELECT id FROM a");
    s.refused("CREATE STREAM s ON v", UGARIT_ERR_NOT_FOUND);
    s.refused("CREATE STREAM s ON a, a", UGARIT_ERR_INVALID_ARG);
    s.refused("CREATE STREAM s ON a KEEP '-1 day'", UGARIT_ERR_INVALID_ARG);
    s.refused("CREATE STREAM s ON a KEEP 'long'", UGARIT_ERR_INVALID_ARG);
    s.refused("SELECT * FROM STREAM_CHANGES(s)", UGARIT_ERR_NOT_FOUND);
    s.refused("DROP STREAM s", UGARIT_ERR_NOT_FOUND);
    s.ok("CREATE STREAM s ON a, b");
    s.refused("CREATE STREAM s ON b", UGARIT_ERR_ALREADY_EXISTS);
    const auto last = [&] { return show(s.ok("SELECT last_change_id FROM information_schema.streams WHERE stream_name = 's'")[0][0]); };
    const auto start = last();
    CHECK(s.ok("SELECT * FROM STREAM_CHANGES(s)").empty() && s.ok("SELECT * FROM STREAM_CHANGES(s, '" + start + "')").empty());

    s.ok("INSERT INTO a VALUES (1, '2.5', 0.1, '2026-05-01 12:00:00', X'00ff10', 'say \"hi\"')");
    CHECK(show(s.ok("SELECT new_row FROM STREAM_CHANGES(s)")[0][0]) ==
          R"({"id":1,"price":"2.50","part":0.1,"moment":"2026-05-01 12:00:00","bytes":"AP8Q","word":"say \"hi\""})");
    CHECK(show(s.ok("SELECT JSON_EXTRACT(c.new_row, '$.word') FROM STREAM_CHANGES(s, '" + start + "') AS c WHERE c.operation = 'INSERT'")[0][0]) == "say \"hi\"");
    CHECK(show(s.ok("SELECT changed_at >= '2026-01-01' FROM STREAM_CHANGES(s)")[0][0]) == "true");
    // A transaction does not see its own changes there, and one that is rolled back leaves none.
    s.ok("BEGIN");
    s.ok("INSERT INTO b VALUES (1)");
    CHECK(s.ok("SELECT * FROM STREAM_CHANGES(s)").size() == 1U);
    s.ok("ROLLBACK");
    CHECK(s.ok("SELECT * FROM STREAM_CHANGES(s)").size() == 1U);
    s.ok("INSERT INTO b VALUES (1), (2), (3)");
    const auto end = last();
    CHECK(end == show(s.ok("SELECT change_id FROM STREAM_CHANGES(s)").back()[0]));
    CHECK(s.ok("SELECT * FROM STREAM_CHANGES(s, '" + start + "', 2)").size() == 2U && s.ok("SELECT * FROM STREAM_CHANGES(s, '" + end + "')").empty());
    CHECK(s.ok("SELECT * FROM STREAM_CHANGES(s) LIMIT 3").size() == 3U);

    // Only positions of this stream
    s.ok("CREATE STREAM other ON b");
    for (const char *bad : {"''", "'1'", "'x.y.z'", "'1.2.zz'", "'99999999999999999999999.1.1'", "'1.99999999999.1'", "7"}) s.refused("SELECT * FROM STREAM_CHANGES(s, " + std::string(bad) + ")", UGARIT_ERR_INVALID_ARG);
    s.refused("SELECT * FROM STREAM_CHANGES(s, '1.0.1')", UGARIT_ERR_NOT_FOUND);
    s.refused("SELECT * FROM STREAM_CHANGES(other, '" + start + "')", UGARIT_ERR_NOT_FOUND);
    s.refused("SELECT * FROM STREAM_CHANGES(s, NULL, 0)", UGARIT_ERR_INVALID_ARG);

    // A role needs USAGE on the stream, and SELECT on whole tables without policies.
    sql::QueryResult result;
    CHECK(s.db->execute_sql(s.admin, "CREATE USER ann", result, "AnnPassword-2026!").ok());
    s.ok("CREATE ROLE clerk");
    s.ok("GRANT clerk TO ann");
    SqlSession ann;
    CHECK(s.db->authenticate("ann", "AnnPassword-2026!", ann).ok());
    const auto denied = [&](const std::string &statement) {
        const auto status = s.db->execute_sql(ann, statement, result);
        if (status.code != UGARIT_ERR_PERMISSION_DENIED) std::cerr << statement << "\n -> " << status.format() << "\n";
        CHECK(status.code == UGARIT_ERR_PERMISSION_DENIED);
    };
    const std::string all = "SELECT * FROM STREAM_CHANGES(s)";
    const auto allowed = [&] {
        const auto status = s.db->execute_sql(ann, all, result);
        if (!status.ok()) std::cerr << status.format() << "\n";
        CHECK(status.ok() && !result.rows.empty());
    };
    denied(all);
    denied("SELECT * FROM STREAM_CHANGES(unknown)");
    denied("CREATE STREAM mine ON a");
    denied("DROP STREAM s");
    s.ok("GRANT SELECT ON a TO clerk");
    s.ok("GRANT SELECT ON b TO clerk");
    denied(all);
    CHECK(s.db->execute_sql(ann, "SELECT * FROM information_schema.streams", result).ok() && result.rows.empty());
    s.ok("GRANT USAGE ON STREAM s TO clerk");
    allowed();
    CHECK(s.db->execute_sql(ann, "SELECT * FROM information_schema.streams", result).ok() && result.rows.size() == 1U);
    s.ok("CREATE VIEW through AS SELECT new_row FROM STREAM_CHANGES(s)");
    CHECK(s.db->execute_sql(ann, "SELECT * FROM through", result).ok());
    s.ok("REVOKE SELECT ON a FROM clerk");
    denied(all);
    denied("SELECT * FROM through");
    denied("SELECT id FROM b WHERE EXISTS (SELECT 1 FROM STREAM_CHANGES(s))");
    s.ok("GRANT SELECT (id, word) ON a TO clerk");
    denied(all);
    s.ok("GRANT SELECT ON a TO clerk");
    allowed();
    s.ok("LABEL ON COLUMN a.word IS 'secret'");
    denied(all);
    s.refused("ALTER TABLE a DROP COLUMN word", UGARIT_ERR_INVALID_ARG);
    s.ok("LABEL ON ROLE clerk IS 'secret'");
    allowed();
    s.ok("CREATE POLICY mine ON b FOR SELECT TO clerk USING (id = 1)");
    denied(all);
    s.ok("DROP POLICY mine ON b");
    allowed();
    s.ok("REVOKE USAGE ON STREAM s FROM clerk");
    denied(all);
    s.ok("GRANT USAGE ON STREAM s TO clerk");
    s.ok("DROP ROLE clerk");
    s.ok("CREATE ROLE clerk");
    s.ok("GRANT clerk TO ann");
    s.ok("GRANT SELECT ON b TO clerk");
    denied(all);

    // What an open transaction has changed cannot be missing.
    SqlSession second;
    CHECK(s.db->authenticate(kUser, kPassword, second).ok());
    CHECK(s.db->execute_sql(second, "BEGIN", result).ok() && s.db->execute_sql(second, "INSERT INTO b VALUES (50)", result).ok());
    s.ok("SET lock_timeout = 100");
    s.refused("CREATE STREAM early ON b", UGARIT_ERR_WRITE_BUSY);
    CHECK(s.db->execute_sql(second, "COMMIT", result).ok());

    // A table that goes takes its changes with it, also when another one gets its name.
    s.refused("DROP TABLE a", UGARIT_ERR_INVALID_ARG);
    s.ok("DROP TABLE a CASCADE");
    s.ok("CREATE TABLE a (secret TEXT)");
    s.ok("INSERT INTO a VALUES ('x')");
    CHECK(s.ok(all).size() == 4U);
    CHECK(show(s.ok("SELECT table_names FROM information_schema.streams WHERE stream_name = 's'")[0][0]) == "b");
    s.ok("DROP STREAM other");
    s.ok("DROP TABLE b CASCADE");
    CHECK(s.ok("SELECT * FROM information_schema.streams").empty());
    s.ok("CREATE TABLE b (id BIGINT)");
    s.ok("CREATE STREAM s ON b");
    CHECK(s.ok(all).empty());
    s.refused("SELECT * FROM STREAM_CHANGES(s, '" + start + "')", UGARIT_ERR_NOT_FOUND);
    s.ok("DROP STREAM s");
    // The records are removed later.
    std::size_t batches = 1;
    while (batches != 0U) CHECK(s.db->reclaim_dropped_tables(100U, &batches).ok());
}

// Records that are older than the stream keeps them. A client that waited too long gets an error and not a gap.
void keep(Fixture &) {
    Server s;
    s.cfg.automatic_retention = true;
    s.cfg.retention_interval = std::chrono::milliseconds(100);
    s.restart(true);
    s.ok("CREATE TABLE t (id BIGINT)");
    s.ok("CREATE STREAM short ON t KEEP '1 second'");
    s.ok("CREATE STREAM long ON t");
    s.ok("INSERT INTO t VALUES (1)");
    const auto first = show(s.ok("SELECT change_id FROM STREAM_CHANGES(short)")[0][0]);
    for (int i = 2; i < 3000; i += 500) s.ok("INSERT INTO t SELECT * FROM GENERATE_SERIES(" + std::to_string(i) + ", " + std::to_string(i + 499) + ")");
    const auto last = show(s.ok("SELECT last_change_id FROM information_schema.streams WHERE stream_name = 'short'")[0][0]);
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    while (s.ok("SELECT change_id FROM STREAM_CHANGES(short)").size() > 1U) {
        CHECK(std::chrono::steady_clock::now() < until);
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    s.refused("SELECT * FROM STREAM_CHANGES(short, '" + first + "')", UGARIT_ERR_NOT_FOUND);
    // Who had read everything goes on without an error.
    CHECK(s.ok("SELECT * FROM STREAM_CHANGES(short, '" + last + "')").empty());
    s.ok("INSERT INTO t VALUES (-1)");
    CHECK(s.ok("SELECT * FROM STREAM_CHANGES(short, '" + last + "')").size() == 1U);
    CHECK(s.ok("SELECT * FROM STREAM_CHANGES(long)").size() == 3002U);
}

void dbtest(Fixture &) {
    Server s;
    std::istringstream script(kDbtestSql);
    std::vector<std::string> later;
    Client client{"all_changes", {}, {}, {}, {}, {}, 0};
    for (std::string line; std::getline(script, line);) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ';')) line.pop_back();
        if (line.empty() || line.starts_with("--")) continue;
        if (line.starts_with("INSERT")) later.push_back(line);
        else s.ok(line);
    }
    s.ok("CREATE STREAM all_changes ON hr.employees, sales.customers, sales.orders, sales.order_items");
    for (const auto &line : later) s.ok(line);
    const auto counts = [&] {
        for (const std::string table : {"hr.employees", "sales.customers", "sales.orders", "sales.order_items"}) {
            const auto stream = s.ok("SELECT SUM(CASE operation WHEN 'INSERT' THEN 1 WHEN 'DELETE' THEN -1 ELSE 0 END) FROM STREAM_CHANGES(all_changes) WHERE table_name = '" + table + "'");
            CHECK(stream == s.ok("SELECT COUNT(*) FROM " + table));
        }
    };
    counts();
    s.ok("DELETE FROM sales.order_items WHERE order_id IN (SELECT id FROM sales.orders WHERE id < 50)");
    counts();
    // The newest state of each customer in the stream is the one in the table.
    s.ok("UPDATE sales.customers SET name = UPPER(name) WHERE id <= 20");
    CHECK(s.sorted("SELECT JSON_EXTRACT(new_row, '$.name') FROM (SELECT new_row, ROW_NUMBER() OVER (PARTITION BY JSON_EXTRACT(new_row, '$.id') "
                   "ORDER BY commit_number DESC) AS n FROM STREAM_CHANGES(all_changes) WHERE table_name = 'sales.customers') x WHERE n = 1") ==
          s.sorted("SELECT name FROM sales.customers"));
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"reconnect_rows", reconnect_rows}, {"reconnect_columns", reconnect_columns}, {"others", others}, {"rules", rules}, {"keep", keep}, {"dbtest", dbtest}});
}
