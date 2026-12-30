// Several servers with the same data: they stay the same, whatever stops, and no confirmed row is lost
#include "audit_cluster.hpp"

namespace {

void join(Fixture &) {
    Servers s(3, {}, true);
    s.ok(0, "CREATE TABLE t (id BIGINT PRIMARY KEY, word TEXT)");
    s.ok(0, "CREATE SEQUENCE numbers");
    s.ok(0, "INSERT INTO t (id, word) VALUES (1, 'one'), (2, 'two')");
    // An empty server waits until the cluster names it.
    s.start(1);
    CHECK(!s.nodes[1]->db->takes_changes());
    CHECK(s.nodes[1]->db->cluster_servers().at(0).state.starts_with("waits"));
    s.add(1);
    s.all_ready();
    s.all_same();
    s.start(2);
    s.add(2);
    s.all_ready();
    CHECK(s.main() == 0U);
    for (std::size_t i = 0; i < 3U; ++i) {
        CHECK(s.ok(i, "SELECT word FROM t ORDER BY id").size() == 2U);
        const auto list = s.nodes[i]->db->cluster_servers();
        CHECK(list.size() == 3U && list[0].role == "main" && list[1].role == "standby" && list[2].votes);
        CHECK(list[1].client_address == "client-b:5432");
    }
    for (std::size_t i = 0; i < 3U; ++i) {
        const auto rows = s.ok(i, "SELECT server_name, role, client_address, votes, state FROM information_schema.cluster_servers ORDER BY server_name");
        CHECK(rows.size() == 3U && std::get<std::string>(rows[0][1]) == "main" && std::get<std::string>(rows[2][2]) == "client-c:5432" && std::get<bool>(rows[1][3]));
        CHECK(s.ok(i, "SELECT status FROM information_schema.health WHERE component = 'cluster' AND status = 'OK'").size() == 1U);
    }
    // What needs the main server says where it is.
    for (const auto *statement : {"INSERT INTO t (id, word) VALUES (3, 'x')", "CREATE TABLE u (id BIGINT)", "SELECT NEXTVAL('numbers')", "DROP TABLE t",
                                  "SELECT * FROM t FOR UPDATE", "CREATE USER ann"}) {
        CHECK(s.refused(1, statement, UGARIT_ERR_READ_ONLY).find("a at client-a:5432") != std::string::npos);
    }
    // A plan that a standby has stored does not outlive a change of the table.
    CHECK(s.ok(1, "SELECT * FROM t WHERE id = 1").at(0).size() == 2U);
    s.ok(0, "ALTER TABLE t ADD COLUMN more BIGINT");
    s.all_same();
    CHECK(s.ok(1, "SELECT * FROM t WHERE id = 1").at(0).size() == 3U);
    s.ok(0, "DROP TABLE t");
    s.all_same();
    s.refused(1, "SELECT * FROM t WHERE id = 1", UGARIT_ERR_NOT_FOUND);
    // Audited reads need the log of the main server.
    s.ok(0, "CREATE TABLE secret (id BIGINT)");
    s.ok(0, "CREATE AUDIT POLICY watch ON secret");
    s.all_same();
    s.refused(2, "SELECT * FROM secret", UGARIT_ERR_READ_ONLY);
    s.ok(2, "SELECT 1");
    s.ok(0, "SELECT * FROM secret");
    // One server leaves, and the others go on.
    s.command({"remove", "c"});
    CHECK(s.nodes[0]->db->cluster_servers().size() == 2U);
    s.ok(0, "INSERT INTO secret (id) VALUES (1)");
    std::string answer;
    CHECK(s.nodes[1]->db->cluster_command({"remove", "nobody"}, answer).code == UGARIT_ERR_NOT_FOUND); // Goes to the main server
}

void rules(Fixture &) {
    Servers s(2, {}, true);
    // A server with data of its own cannot join, and one of a cluster cannot be opened alone.
    auto cfg = s.nodes[1]->cfg;
    auto alone = cfg;
    alone.cluster.reset();
    {
        Database db;
        CHECK(db.open(alone).ok());
        CHECK(db.bootstrap_admin("operator", kPassword).ok());
        CHECK(db.close().ok());
        CHECK(db.open(cfg).code == UGARIT_ERR_INVALID_ARG);
    }
    s.stop(0);
    auto first = s.nodes[0]->cfg;
    first.cluster.reset();
    {
        Database db;
        CHECK(db.open(first).code == UGARIT_ERR_INVALID_ARG);
        CHECK(!Database::create_cluster(s.nodes[0]->cfg).ok());
        first.leave_cluster = true;
        CHECK(db.open(first).ok());
        SqlSession admin;
        CHECK(db.authenticate("operator", kPassword, admin).ok());
        sql::QueryResult result;
        CHECK(db.execute_sql(admin, "CREATE TABLE t (id BIGINT)", result).ok());
        CHECK(db.close().ok());
        CHECK(db.open(s.nodes[0]->cfg).code == UGARIT_ERR_INVALID_ARG);
    }
    // It can begin a new cluster.
    Servers::good(Database::create_cluster(s.nodes[0]->cfg));
    s.start(0);
    CHECK(s.main() == 0U);
    s.ok(0, "INSERT INTO t (id) VALUES (1)");
    std::string answer;
    auto &db = *s.nodes[0]->db;
    CHECK(db.cluster_command({"add", "a", "127.0.0.1:1", "vote"}, answer).code == UGARIT_ERR_ALREADY_EXISTS);
    CHECK(db.cluster_command({"add", "b c", "127.0.0.1:1", "vote"}, answer).code == UGARIT_ERR_INVALID_ARG);
    CHECK(db.cluster_command({"add", "b", "127.0.0.1", "vote"}, answer).code == UGARIT_ERR_INVALID_ARG);
    CHECK(db.cluster_command({"remove", "a"}, answer).code == UGARIT_ERR_INVALID_ARG);
    CHECK(db.cluster_command({"promote", "x"}, answer).code == UGARIT_ERR_NOT_FOUND);
    CHECK(db.cluster_command({"sing"}, answer).code == UGARIT_ERR_INVALID_ARG);
    // A server with another key is not let in.
    {
        std::ofstream key(s.folder / "other", std::ios::binary);
        for (int i = 0; i < 32; ++i) key.put(static_cast<char>(i));
    }
    std::filesystem::permissions(s.folder / "other", std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
    cfg.cluster->key_file = (s.folder / "other").string();
    cfg.data_dir = "/other";
    CHECK(Database::init_fresh(cfg).ok());
    Database stranger;
    CHECK(stranger.open(cfg).ok());
    s.add(1);
    std::this_thread::sleep_for(2s);
    CHECK(stranger.stats().committed_ts == 0U);
    const auto list = db.cluster_servers();
    CHECK(list.size() == 2U && !list[1].votes && list[1].state.find("key") != std::string::npos);
    s.ok(0, "INSERT INTO t (id) VALUES (2)"); // Nobody waits for it.
}

struct Load {
    explicit Load(Servers &servers, int count = 4) : s(servers) {
        // A busy computer can stop the main server for longer than the short election time of the tests.
        sql::QueryResult result;
        fw::Status status;
        s.until("the table is created", [&] {
            status = s.run(s.main(), "CREATE ROW TABLE load (id BIGINT PRIMARY KEY, word TEXT)", result);
            return status.code != UGARIT_ERR_READ_ONLY;
        });
        s.good(status);
        for (int t = 0; t < count; ++t) threads.emplace_back([this, t](std::stop_token stop) { run(t, stop); });
    }
    void run(int t, std::stop_token stop) {
        std::int64_t id = t;
        SqlSession session;
        Database *of = nullptr;
        while (!stop.stop_requested()) {
            const std::shared_lock lock(mu);
            Database *db = nullptr;
            for (auto &node : s.nodes) {
                if (node->db && node->db->takes_changes()) db = node->db.get();
            }
            if (db == nullptr) {
                std::this_thread::sleep_for(5ms);
                continue;
            }
            if (db != of && !db->authenticate("operator", kPassword, session).ok()) continue;
            of = db;
            id += 1000;
            sql::QueryResult result;
            const auto status = db->execute_sql(session, "INSERT INTO load (id, word) VALUES (" + std::to_string(id) + ", 'some words')", result);
            if (status.ok()) {
                const std::lock_guard saved(saved_mu);
                confirmed.insert(id);
            } else {
                of = nullptr;
                ++failed;
                const bool known = status.code == UGARIT_ERR_READ_ONLY || status.code == UGARIT_ERR_STALE_SNAPSHOT || status.code == UGARIT_ERR_POISONED || status.code == UGARIT_ERR_IO || status.code == UGARIT_ERR_PERMISSION_DENIED || status.code == UGARIT_ERR_INVALID_ARG;
                if (!known) std::cerr << "Insert: " << status.format() << '\n';
                CHECK(known);
            }
        }
    }
    std::size_t count() {
        const std::lock_guard saved(saved_mu);
        return confirmed.size();
    }
    void more(std::size_t rows) {
        const auto from = count();
        // The thread checker saves less than 100 rows in a second.
        s.until("more rows", [&] { return count() >= from + rows; }, std::chrono::seconds(30U + rows / 20U));
    }
    void check() {
        threads.clear();
        s.all_same();
        std::set<std::int64_t> found;
        for (const auto &row : s.ok(s.main(), "SELECT id FROM load")) found.insert(std::get<std::int64_t>(row[0]));
        std::size_t lost = 0;
        for (const auto id : confirmed) lost += found.contains(id) ? 0U : 1U;
        if (lost != 0U) std::cerr << lost << " of " << confirmed.size() << " confirmed rows are lost\n";
        CHECK(lost == 0U);
    }

    Servers &s;
    FairMutex mu; // Exclusive: a server is stopped or started.
    std::mutex saved_mu;
    std::set<std::int64_t> confirmed;
    std::atomic<std::size_t> failed{0};
    std::vector<std::jthread> threads;
};

void lost_main(Fixture &) {
    Servers s(3);
    Load load(s);
    load.more(200);
    const auto old = s.main();
    s.separate(old);
    s.until("another main server", [&] {
        for (std::size_t i = 0; i < 3U; ++i) {
            if (i != old && s.nodes[i]->db->takes_changes()) return true;
        }
        return false;
    });
    CHECK(!s.nodes[old]->db->takes_changes()); // The old one stopped before.
    s.refused(old, "INSERT INTO load (id) VALUES (-1)", UGARIT_ERR_READ_ONLY);
    load.more(200);
    s.separate(old, false);
    s.all_ready();
    load.more(200);
    load.check();
}

// With small limits the server needs a copy of all data, and else the log is enough.
void away(bool copy) {
    Servers s(3, [&](DatabaseConfig &cfg) {
        cfg.wal_config.wal_segment_size_bytes = 1U << 20U;
        if (copy) {
            cfg.cluster->keep_log_bytes = 0;
            cfg.cluster->memory_log_bytes = 100000;
        }
    });
    Load load(s);
    load.more(100);
    {
        const std::unique_lock lock(load.mu);
        s.stop(2);
    }
    load.more(copy ? 3000 : 500);
    if (copy) {
        auto &db = *s.nodes[s.main()]->db;
        CHECK(db.checkpoint().ok() && db.checkpoint().ok());
    }
    s.ok(s.main(), "CREATE TABLE later (id BIGINT)");
    {
        const std::unique_lock lock(load.mu);
        s.start(2);
    }
    load.more(200);
    s.all_ready();
    load.check();
    CHECK(s.ok(2, "SELECT * FROM later").empty());
}

// The main server gives another one a vote and is cut off from it before that one hears of it. They
// need each other to elect a main server again.
void new_vote(Fixture &) {
    std::atomic<bool> cuts{false}, hears_nothing{false};
    Servers *all = nullptr;
    Servers s(2, [&](DatabaseConfig &cfg) {
        if (cfg.cluster->name != "b") return;
        cfg.cluster->reaches = [&](const std::string &) {
            if (cuts && !hears_nothing) {
                for (const auto &server : all->nodes[0]->db->cluster_servers()) hears_nothing = hears_nothing || (server.name == "b" && server.votes);
            }
            return !hears_nothing;
        };
    }, true);
    all = &s;
    s.start(1);
    cuts = true;
    s.add(1);
    s.until("a has given b a vote", [&] { return hears_nothing.load(); });
    s.until("a gives up", [&] { return !s.nodes[0]->db->takes_changes(); });
    const auto list = s.nodes[1]->db->cluster_servers();
    const bool knows = std::any_of(list.begin(), list.end(), [](const auto &server) { return server.name == "b" && server.votes; });
    std::cout << (knows ? "b knows of its vote\n" : "b does not know of its vote\n");
    cuts = false;
    hears_nothing = false;
    s.all_ready();
    s.ok(s.main(), "CREATE TABLE t (id BIGINT)");
}

void promote(Fixture &) {
    Servers s(3);
    Load load(s);
    load.more(100);
    for (const std::string name : {"b", "c", "a"}) {
        s.command({"promote", name});
        CHECK(s.nodes[s.main()]->name == name);
        load.more(100);
    }
    // A main server that is closed gives its role away first.
    const auto old = s.main();
    {
        const std::unique_lock lock(load.mu);
        const auto begin = std::chrono::steady_clock::now();
        s.stop(old);
        CHECK(s.main() != old);
        CHECK(std::chrono::steady_clock::now() - begin < 5s);
    }
    load.more(100);
    {
        const std::unique_lock lock(load.mu);
        s.start(old);
    }
    s.all_ready();
    load.check();
}

void majority(Fixture &) {
    Servers s(3);
    s.ok(0, "CREATE TABLE t (id BIGINT)");
    s.kill(1);
    s.ok(0, "INSERT INTO t (id) VALUES (1)");
    s.kill(2);
    s.until("the main server gives up", [&] { return !s.nodes[0]->db->takes_changes(); });
    CHECK(s.refused(0, "INSERT INTO t (id) VALUES (2)", UGARIT_ERR_READ_ONLY).find("there is none") != std::string::npos);
    CHECK(s.ok(0, "SELECT * FROM t").size() == 1U); // Reading goes on.
    s.start(1);
    CHECK(s.ok(s.main(), "SELECT * FROM t").size() == 1U);
    s.start(2);
    s.all_ready();
    s.all_same();
    s.ok(s.main(), "INSERT INTO t (id) VALUES (3)");
    s.all_same();
}

// Changes the data of one server behind the back of the others.
void spoil(Servers &s, std::size_t i) {
    auto &node = *s.nodes[i];
    s.stop(i);
    std::unique_ptr<fw::FileHandle> file;
    std::uint64_t size = 0;
    CHECK(node.fs->open("/data/cluster.state", fw::OpenOptions{.read = true}, &file).ok() && file->file_size(&size).ok());
    std::vector<std::uint8_t> state(static_cast<std::size_t>(size));
    std::size_t got = 0;
    CHECK(file->pread(0U, state.data(), state.size(), &got).ok() && file->close().ok());
    auto alone = node.cfg;
    alone.cluster.reset();
    alone.leave_cluster = true;
    Database db;
    CHECK(db.open(alone).ok());
    // The same commit with another row
    std::uint64_t index = 0;
    auto rows = Servers::content(db, index);
    rows["zz/damage"] = {1U, 2U};
    auto next = rows.begin();
    fw::PageCheckpoint copy;
    Servers::good(db.store()->write_copy([&](fw::PageStore::Change *change, bool *end) {
        *end = next == rows.end();
        if (*end) return fw::Status::Ok();
        *change = {next->first, std::make_shared<const std::vector<std::uint8_t>>(next->second)};
        ++next;
        return fw::Status::Ok();
    }, &copy));
    const auto term = db.store()->term_at(index);
    CHECK(term.has_value());
    Servers::good(db.store()->place_copy(index, *term, &copy));
    fw::CheckpointMeta meta{};
    Servers::good(fw::CheckpointStore::create_checkpoint(*node.fs, "/data", copy.wal_lsn, copy.encode(), &meta, db.wal()));
    db.store()->install_copy(copy);
    CHECK(db.close().ok());
    CHECK(node.fs->open("/data/cluster.state", fw::OpenOptions{.read = true, .write = true, .create = true}, &file).ok());
    CHECK(file->pwrite(0U, state.data(), state.size()).ok() && file->fsync().ok() && file->close().ok());
    s.start(i);
}

void check(Fixture &) {
    Servers s(3);
    s.ok(0, "CREATE TABLE t (id BIGINT)");
    s.ok(0, "INSERT INTO t (id) VALUES (1)");
    s.ok(0, "INSERT INTO t (id) VALUES (2)");
    std::string answer;
    s.command({"check"}, &answer);
    std::set<std::string> sums;
    std::istringstream lines(answer);
    for (std::string name, sum; lines >> name >> sum;) sums.insert(sum);
    CHECK(sums.size() == 1U && sums.begin()->size() == 64U);

    spoil(s, 1);
    s.ok(0, "INSERT INTO t (id) VALUES (3)");
    s.ok(0, "INSERT INTO t (id) VALUES (4)");
    s.command({"check"}, &answer);
    CHECK(answer.find("b different") != std::string::npos);
    s.all_ready();
    s.all_same();
    // Of the main server
    s.stop(2);
    s.stop(1);
    spoil(s, 0);
    s.start(1);
    s.start(2);
    const auto main = s.main();
    if (main != 0U) s.command({"promote", "a"});
    s.all_ready();
    s.command({"check"}, &answer);
    s.until("another main server", [&] { return s.main() != 0U; });
    s.until("the right data are everywhere", [&] {
        std::uint64_t index = 0;
        s.command({"check"}, &answer);
        return !Servers::content(*s.nodes[0]->db, index).contains("zz/damage");
    });
    s.all_ready();
    s.all_same();
}

void dbtest(Fixture &) {
    // The changes go to server a, which stays the main server on a busy computer too.
    Servers s(3, [](DatabaseConfig &cfg) { cfg.cluster->election_time = 3s; });
    std::istringstream script(kDbtestSql);
    std::size_t statements = 0;
    for (std::string line; std::getline(script, line);) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ';')) line.pop_back();
        if (line.empty() || line.starts_with("--")) continue;
        s.ok(0, line);
        if (++statements != 40U) continue;
        s.command({"promote", "b"});
        s.command({"promote", "a"});
        s.until("a is the main server", [&] { return s.main() == 0U; });
    }
    s.all_same();
    const auto text = [](const std::vector<std::vector<sql::Value>> &rows) {
        std::string out;
        for (const auto &row : rows) {
            for (const auto &cell : row) out += show_cell(cell) + "|";
            out += "\n";
        }
        return out;
    };
    std::size_t rows = 0;
    for (const auto &table : s.ok(0, "SELECT table_name FROM information_schema.tables WHERE table_type LIKE '%TABLE%' ORDER BY table_name")) {
        const auto name = std::get<std::string>(table[0]);
        if (name.starts_with("information_schema")) continue;
        const auto wanted = s.ok(0, "SELECT * FROM " + name);
        rows += wanted.size();
        for (std::size_t i = 1; i < 3U; ++i) CHECK(text(s.ok(i, "SELECT * FROM " + name)) == text(wanted));
    }
    CHECK(rows > 100U);
    const std::string query = "SELECT c.country, COUNT(*) AS n, SUM(i.quantity * i.unit_price) AS value FROM sales.customers c JOIN sales.orders o ON o.customer_id = c.id "
                              "JOIN sales.order_items i ON i.order_id = o.id GROUP BY c.country ORDER BY c.country";
    const auto wanted = text(s.ok(0, query));
    for (std::size_t i = 1; i < 3U; ++i) CHECK(text(s.ok(i, query)) == wanted);
}

// Anything can stop at any time.
void stress(std::uint32_t seed) {
    std::mt19937 random(seed);
    Servers s(3, [&](DatabaseConfig &cfg) {
        cfg.wal_config.wal_segment_size_bytes = 1U << 20U;
        cfg.cluster->election_time = 400ms;
        if (seed % 2U == 0U) cfg.cluster->keep_log_bytes = cfg.cluster->memory_log_bytes = 50000;
    });
    Load load(s, 3);
    std::jthread two([&](std::stop_token stop) {
        while (!stop.stop_requested()) {
            const std::shared_lock lock(load.mu);
            std::size_t mains = 0;
            for (auto &node : s.nodes) mains += node->db && node->db->takes_changes() ? 1U : 0U;
            // They were not asked at the same moment, so ask again.
            if (mains > 1U) {
                mains = 0;
                for (auto &node : s.nodes) mains += node->db && node->db->takes_changes() ? 1U : 0U;
            }
            CHECK(mains <= 1U);
            std::this_thread::sleep_for(1ms);
        }
    });
    for (int round = 0; round < 12; ++round) {
        const auto i = random() % 3U;
        switch (random() % 5U) {
        case 0:
        case 1: {
            const bool hard = random() % 2U == 0U;
            {
                const std::unique_lock lock(load.mu);
                if (hard) s.kill(i);
                else s.stop(i);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(random() % 1500U));
            const std::unique_lock lock(load.mu);
            s.start(i);
            break;
        }
        case 2:
            s.separate(i);
            std::this_thread::sleep_for(std::chrono::milliseconds(random() % 2500U));
            s.separate(i, false);
            break;
        case 3: {
            const std::shared_lock lock(load.mu);
            std::string ignored;
            (void)s.nodes[i]->db->cluster_command({"promote", s.nodes[random() % 3U]->name}, ignored);
            break;
        }
        default: {
            const std::shared_lock lock(load.mu);
            (void)s.nodes[i]->db->checkpoint();
            break;
        }
        }
        load.more(random() % 100U);
    }
    two = {};
    s.all_ready();
    load.check();
    std::cout << load.count() << " rows confirmed, " << load.failed << " failed\n";
}

std::int64_t shared(Servers &s, std::size_t i) { return static_cast<std::int64_t>(s.nodes[i]->db->monitor().snapshot().shared_queries); }

// Whole queries run on other servers too, and nobody can see a difference.
void share(Fixture &) {
    Servers s(3, [](DatabaseConfig &cfg) { cfg.cluster->share_from = 1U; });
    s.ok(0, "CREATE SCHEMA sales");
    s.ok(0, "CREATE TABLE sales.t (id BIGINT PRIMARY KEY, name TEXT, price DECIMAL(10,2), day DATE, data BLOB)");
    s.ok(0, "INSERT INTO sales.t WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5000) SELECT i, concat('name ', i), concat(mod(i, 90), '.50'), '2026-01-02', X'00FF' FROM n");
    s.ok(0, "CREATE VIEW sales.v AS SELECT mod(id, 7) AS k, COUNT(*) AS n FROM sales.t GROUP BY mod(id, 7)");
    s.ok(0, "CREATE SEQUENCE numbers");
    s.ok(0, "CREATE TABLE marks (id BIGINT)");
    s.ok(0, "CREATE FUNCTION mark (IN x BIGINT) RETURNS BIGINT LANGUAGE UGARITSCRIPT AS BEGIN INSERT INTO marks VALUES (:x); RETURN x; END");
    s.all_there();

    // The types come back as they were, also in a schema of the session.
    s.ok(0, "SET search_path TO sales");
    sql::QueryResult first, next;
    const std::string all = "SELECT * FROM t ORDER BY id";
    const auto before = shared(s, 0);
    Servers::good(s.run(0, all, first));
    for (int i = 0; i < 11; ++i) {
        Servers::good(s.run(0, all, next));
        CHECK(next.rows == first.rows && next.kinds.size() == first.kinds.size());
        for (std::size_t c = 0; c < first.columns.size(); ++c) CHECK(next.columns[c].name == first.columns[c].name && next.columns[c].type == first.columns[c].type);
        for (std::size_t c = 0; c < first.kinds.size(); ++c) CHECK(next.kinds[c].type == first.kinds[c].type && next.kinds[c].scale == first.kinds[c].scale);
    }
    CHECK(shared(s, 0) - before >= 6);
    s.ok(0, "SET search_path TO public");

    // Each query sees what was committed before it, wherever it runs.
    for (int i = 0; i < 60; ++i) {
        s.ok(0, "UPDATE sales.t SET name = 'round " + std::to_string(i) + "' WHERE id = 7");
        CHECK(std::get<std::string>(s.ok(0, "SELECT name FROM sales.t WHERE id = 7")[0][0]) == "round " + std::to_string(i));
        CHECK(std::get<std::int64_t>(s.ok(0, "SELECT SUM(n) FROM sales.v")[0][0]) == 5000);
    }
    // These stay: they change something, or are about this server or this transaction.
    const auto stays = [&](const std::string &query) {
        const auto count = shared(s, 0);
        for (int i = 0; i < 4; ++i) s.ok(0, query);
        CHECK(shared(s, 0) == count);
    };
    stays("SELECT NEXTVAL('numbers') FROM sales.t WHERE id = 1");
    stays("SELECT mark(id) FROM sales.t WHERE id = 1");
    CHECK(std::get<std::int64_t>(s.ok(0, "SELECT NEXTVAL('numbers')")[0][0]) == 5);
    stays("SELECT * FROM information_schema.cluster_servers");
    s.ok(0, "BEGIN");
    s.ok(0, "INSERT INTO marks VALUES (100)");
    stays("SELECT * FROM marks WHERE id = 100");
    s.ok(0, "COMMIT");
    CHECK(std::get<std::int64_t>(s.ok(0, "SELECT COUNT(*) FROM marks")[0][0]) == 5);

    // Rights and row policies of the user
    s.ok(0, "CREATE ROLE readers");
    sql::QueryResult ignored;
    Servers::good(s.nodes[0]->db->execute_sql(s.nodes[0]->admin, "CREATE USER ann", ignored, "ReaderPass-2026!"));
    s.ok(0, "GRANT readers TO ann");
    s.ok(0, "GRANT SELECT ON sales.t TO readers");
    s.ok(0, "CREATE POLICY few ON sales.t TO readers USING (id <= 10)");
    SqlSession ann;
    Servers::good(s.nodes[0]->db->authenticate("ann", "ReaderPass-2026!", ann));
    const auto count = shared(s, 0);
    for (int i = 0; i < 12; ++i) {
        Servers::good(s.nodes[0]->db->execute_sql(ann, "SELECT COUNT(*) FROM sales.t", ignored));
        CHECK(std::get<std::int64_t>(ignored.rows[0][0]) == 10);
        CHECK(s.nodes[0]->db->execute_sql(ann, "SELECT COUNT(*) FROM marks", ignored).code == UGARIT_ERR_PERMISSION_DENIED);
    }
    CHECK(shared(s, 0) > count);

    // A mistake is reported as always, and a standby shares too.
    for (int i = 0; i < 6; ++i) s.refused(0, "SELECT 1 / (id - 7) FROM sales.t", UGARIT_ERR_INVALID_ARG);
    s.all_there();
    for (int i = 0; i < 12; ++i) CHECK(std::get<std::int64_t>(s.ok(1, "SELECT COUNT(*) FROM sales.t")[0][0]) == 5000);
    CHECK(shared(s, 1) > 0);

    // Servers come and go while many ask.
    std::atomic<bool> stop{false};
    std::vector<std::jthread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&] {
            SqlSession session;
            Servers::good(s.nodes[0]->db->authenticate("operator", kPassword, session));
            while (!stop) {
                sql::QueryResult result;
                Servers::good(s.nodes[0]->db->execute_sql(session, "SELECT COUNT(*), SUM(id) FROM sales.t", result));
                CHECK(std::get<std::int64_t>(result.rows[0][0]) == 5000);
            }
        });
    }
    for (int round = 0; round < 3; ++round) {
        std::this_thread::sleep_for(300ms);
        s.kill(2);
        std::this_thread::sleep_for(300ms);
        s.start(2);
    }
    stop = true;
}

// What a standby server reads counts too, and every server shows the same.
void uses(Fixture &) {
    Servers s(3, [](DatabaseConfig &cfg) {
        cfg.automatic_use_log = true;
        cfg.use_interval = 20ms;
    });
    const auto main = s.main(), standby = (main + 1U) % 3U;
    s.ok(main, "CREATE TABLE t (id BIGINT PRIMARY KEY)");
    s.ok(main, "CREATE TABLE unused (id BIGINT PRIMARY KEY)");
    s.ok(main, "INSERT INTO t VALUES (1)");
    s.until("the standby server has the row", [&] {
        sql::QueryResult result;
        return s.run(standby, "SELECT id FROM t", result).ok() && result.rows.size() == 1U;
    });
    const std::string query = "SELECT object_name FROM information_schema.object_usage WHERE last_read IS NOT NULL AND known_since IS NOT NULL ORDER BY object_name";
    for (std::size_t i = 0; i < 3U; ++i) {
        s.until("server " + std::to_string(i) + " knows the use", [&] { return s.ok(i, query) == std::vector<std::vector<sql::Value>>{{std::string("t")}}; });
    }
    s.all_same();
}

} // namespace

int main(int argc, char **argv) {
    if (argc == 3 && std::string_view(argv[1]) == "stress") {
        stress(static_cast<std::uint32_t>(std::stoul(argv[2])));
        return 0;
    }
    return run_case(argc, argv, {{"join", join}, {"rules", rules}, {"lost_main", lost_main}, {"promote", promote}, {"majority", majority}, {"check", check}, {"dbtest", dbtest}, {"uses", uses},
                                 {"share", share}, {"new_vote", new_vote}, {"away", [](Fixture &) { away(false); }}, {"away_copy", [](Fixture &) { away(true); }},
                                 {"stress_1", [](Fixture &) { stress(1); }}, {"stress_2", [](Fixture &) { stress(2); }}});
}
