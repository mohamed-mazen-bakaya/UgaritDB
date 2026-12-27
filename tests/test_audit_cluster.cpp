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
    if (copy) CHECK(s.nodes[0]->db->checkpoint().ok() && s.nodes[0]->db->checkpoint().ok());
    s.ok(0, "CREATE TABLE later (id BIGINT)");
    {
        const std::unique_lock lock(load.mu);
        s.start(2);
    }
    load.more(200);
    s.all_ready();
    load.check();
    CHECK(s.ok(2, "SELECT * FROM later").empty());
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
        if (++statements == 40U) s.command({"promote", "b"}), s.command({"promote", "a"});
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

} // namespace

int main(int argc, char **argv) {
    if (argc == 3 && std::string_view(argv[1]) == "stress") {
        stress(static_cast<std::uint32_t>(std::stoul(argv[2])));
        return 0;
    }
    return run_case(argc, argv, {{"join", join}, {"rules", rules}, {"lost_main", lost_main}, {"promote", promote}, {"majority", majority}, {"check", check}, {"dbtest", dbtest},
                                 {"away", [](Fixture &) { away(false); }}, {"away_copy", [](Fixture &) { away(true); }},
                                 {"stress_1", [](Fixture &) { stress(1); }}, {"stress_2", [](Fixture &) { stress(2); }}});
}
