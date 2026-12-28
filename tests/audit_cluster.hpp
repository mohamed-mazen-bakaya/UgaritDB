// Several servers with the same data, in one process. Their connections are real ones and can be cut.
#pragma once

#include "audit_fixture.hpp"
#include "dbtest_sql.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <random>
#include <set>
#include <shared_mutex>
#include <sstream>
#include <thread>

using namespace std::chrono_literals;

// A new election starts when the main server is silent for this long. Programs with a checker are many times slower.
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define UGARIT_SLOW_TEST 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define UGARIT_SLOW_TEST 1
#endif
#endif
#ifdef UGARIT_SLOW_TEST
inline constexpr std::chrono::milliseconds kElectionTime = 3s;
#else
inline constexpr std::chrono::milliseconds kElectionTime = 600ms;
#endif

inline const std::string kPassword = "OperatorPass-2026!";

inline std::string show_cell(const sql::Value &v) {
    return std::visit([](const auto &x) -> std::string {
        using T = std::decay_t<decltype(x)>;
        if constexpr (std::is_same_v<T, std::string>) return "'" + x + "'";
        else if constexpr (std::is_arithmetic_v<T>) return std::to_string(x);
        else if constexpr (std::is_same_v<T, std::monostate>) return "NULL";
        else return "?";
    }, v);
}

// Readers wait behind a writer. A std::shared_mutex can let new readers in forever, and does so on Linux.
struct FairMutex {
    void lock() { gate.lock(); mu.lock(); }
    void unlock() { mu.unlock(); gate.unlock(); }
    void lock_shared() { { const std::lock_guard wait(gate); } mu.lock_shared(); }
    void unlock_shared() { mu.unlock_shared(); }
    std::mutex gate;
    std::shared_mutex mu;
};

struct Servers {
    struct Node {
        std::string name;
        std::unique_ptr<fw::FaultFileSystem> fs = std::make_unique<fw::FaultFileSystem>();
        std::unique_ptr<Database> db;
        DatabaseConfig cfg;
        SqlSession admin;
    };

    explicit Servers(std::size_t count, const std::function<void(DatabaseConfig &)> &change = {}, bool only_first = false) {
        static std::atomic<int> number{0};
        std::random_device random;
        folder = std::filesystem::temp_directory_path() / ("ugarit-cluster-" + std::to_string(random()) + "-" + std::to_string(number++));
        std::filesystem::create_directories(folder);
        {
            std::ofstream key(folder / "key", std::ios::binary);
            for (int i = 0; i < 32; ++i) key.put(static_cast<char>(random() & 0xFFU));
        }
        std::filesystem::permissions(folder / "key", std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
        port = 20000 + static_cast<int>(random() % 30000U);
        for (std::size_t i = 0; i < count; ++i) {
            auto node = std::make_unique<Node>();
            node->name = std::string(1, static_cast<char>('a' + i));
            auto &cfg = node->cfg;
            cfg.data_dir = "/data";
            cfg.filesystem = node->fs.get();
            cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
            cfg.cluster.emplace();
            cfg.cluster->name = node->name;
            cfg.cluster->listen = cfg.cluster->address = address(i);
            cfg.cluster->client_address = "client-" + node->name + ":5432";
            cfg.cluster->key_file = (folder / "key").string();
            cfg.cluster->election_time = kElectionTime;
            cfg.cluster->check_interval = 0ms;
            cfg.cluster->reaches = [this, own = node->name](const std::string &other) {
                const std::lock_guard lock(cut_mu);
                return !cut.contains({std::min(own, other), std::max(own, other)});
            };
            if (change) change(cfg);
            CHECK(Database::init_fresh(cfg).ok());
            nodes.push_back(std::move(node));
        }
        auto &first = *nodes[0];
        auto alone = first.cfg;
        alone.cluster.reset();
        Database db;
        CHECK(db.open(alone).ok());
        CHECK(db.bootstrap_admin("operator", kPassword).ok());
        CHECK(db.close().ok());
        good(Database::create_cluster(first.cfg));
        start(0);
        until("the first server can be written to", [&] { return first.db->takes_changes(); });
        if (only_first) return;
        for (std::size_t i = 1; i < count; ++i) {
            start(i);
            add(i);
        }
        all_ready();
    }

    ~Servers() {
        for (auto &node : nodes) node->db.reset();
        std::error_code ignored;
        std::filesystem::remove_all(folder, ignored);
    }

    [[nodiscard]] std::string address(std::size_t i) const { return "127.0.0.1:" + std::to_string(port + static_cast<int>(i)); }

    static void good(const fw::Status &status) {
        if (status.ok()) return;
        std::cerr << "Failed: " << status.format() << '\n';
        std::_Exit(EXIT_FAILURE);
    }

    void start(std::size_t i) {
        auto &node = *nodes[i];
        node.db = std::make_unique<Database>();
        for (int tries = 0;; ++tries) {
            const auto status = node.db->open(node.cfg);
            if (status.ok()) break;
            if (status.code != UGARIT_ERR_IO || tries > 50) good(status);
            std::this_thread::sleep_for(100ms); // The port may still be closing.
        }
    }
    void stop(std::size_t i) {
        until("server " + nodes[i]->name + " closes", [&] { return nodes[i]->db->close().ok(); });
        nodes[i]->db.reset();
    }
    // As if the power had failed
    void kill(std::size_t i) {
        auto &node = *nodes[i];
        for (const auto op : {fw::FaultOp::PWRITE, fw::FaultOp::FSYNC, fw::FaultOp::ATOMIC_REPLACE}) node.fs->inject_fault(op, 1U, UGARIT_ERR_IO, true);
        node.db.reset();
        node.fs->clear_faults();
        node.fs->simulate_power_loss();
    }

    void command(const std::vector<std::string> &words, std::string *answer = nullptr) {
        std::string text;
        fw::Status status;
        const auto until = std::chrono::steady_clock::now() + 20s;
        do {
            status = nodes[main()]->db->cluster_command(words, text);
            if (status.ok()) break;
            std::this_thread::sleep_for(50ms);
        } while (std::chrono::steady_clock::now() < until && (status.code == UGARIT_ERR_WRITE_BUSY || status.code == UGARIT_ERR_READ_ONLY || status.code == UGARIT_ERR_IO));
        good(status);
        if (answer != nullptr) *answer = text;
    }
    void add(std::size_t i, bool vote = true) { command({"add", nodes[i]->name, address(i), vote ? "vote" : "no-vote"}); }

    void until(const std::string &what, const std::function<bool()> &done, std::chrono::seconds limit = 30s) {
        const auto end = std::chrono::steady_clock::now() + limit;
        while (!done()) {
            if (std::chrono::steady_clock::now() > end) {
                std::cerr << "Not in time: " << what << '\n';
                print();
                std::_Exit(EXIT_FAILURE);
            }
            std::this_thread::sleep_for(5ms);
        }
    }
    void print() {
        for (auto &node : nodes) {
            if (!node->db) continue;
            std::cerr << node->name << " at " << node->db->stats().committed_ts << (node->db->takes_changes() ? " main" : "") << ":\n";
            for (const auto &s : node->db->cluster_servers()) {
                std::cerr << "    " << s.name << " " << s.role << " '" << s.state << "' votes=" << s.votes << " applied=" << s.applied_index << " delay=" << s.delay_ms << '\n';
            }
            for (const auto &row : node->db->health().rows) {
                if (std::get<std::string>(row[0]) == "cluster") std::cerr << "    health: " << std::get<std::string>(row[2]) << '\n';
            }
            const auto stats = node->db->stats();
            std::cerr << "    " << stats.active_snapshots << " snapshots, " << stats.total_versions << " versions in memory, log " << stats.applied_wal_lsn << ", checkpoint " << stats.checkpoint_lsn << '\n';
            SqlSession session;
            sql::QueryResult result;
            if (!node->db->authenticate("operator", kPassword, session).ok() || !node->db->execute_sql(session, "SELECT * FROM information_schema.cluster_partitions", result).ok()) continue;
            for (const auto &row : result.rows) {
                std::cerr << "    ";
                for (const auto &value : row) std::cerr << show_cell(value) << " ";
                std::cerr << '\n';
            }
        }
    }

    // The server that can be written to
    std::size_t main() {
        std::size_t found = nodes.size();
        until("there is a main server", [&] {
            for (std::size_t i = 0; i < nodes.size(); ++i) {
                if (nodes[i]->db && nodes[i]->db->takes_changes()) found = i;
            }
            return found < nodes.size();
        });
        return found;
    }
    void all_ready() {
        until("all servers are ready", [&] {
            for (const auto &node : nodes) {
                if (!node->db) continue;
                const auto list = node->db->cluster_servers();
                std::size_t mains = 0;
                for (const auto &s : list) {
                    mains += s.role == "main" ? 1U : 0U;
                    const bool runs = std::any_of(nodes.begin(), nodes.end(), [&](const auto &n) { return n->name == s.name && n->db; });
                    if (runs && s.state != "ready") return false;
                }
                if (mains != 1U) return false;
            }
            return true;
        });
    }

    fw::Status run(std::size_t i, std::string_view statement, sql::QueryResult &result) {
        auto &node = *nodes[i];
        auto status = node.db->execute_sql(node.admin, statement, result);
        if (status.ok() || status.code != UGARIT_ERR_PERMISSION_DENIED) return status;
        good(node.db->authenticate("operator", kPassword, node.admin));
        return node.db->execute_sql(node.admin, statement, result);
    }
    std::vector<std::vector<sql::Value>> ok(std::size_t i, std::string_view statement) {
        sql::QueryResult result;
        const auto status = run(i, statement, result);
        if (!status.ok()) {
            std::cerr << nodes[i]->name << ": " << statement.substr(0, 200) << "\n  -> " << status.format() << '\n';
            print();
            std::_Exit(EXIT_FAILURE);
        }
        return result.rows;
    }
    std::string refused(std::size_t i, std::string_view statement, ugarit_status_t code) {
        sql::QueryResult result;
        const auto status = run(i, statement, result);
        if (status.code != code) {
            std::cerr << nodes[i]->name << ": expected " << code << " for " << statement.substr(0, 200) << "\n  -> " << status.format() << '\n';
            std::_Exit(EXIT_FAILURE);
        }
        return status.message;
    }

    // Everything that the store has
    static std::map<std::string, std::vector<std::uint8_t>> content(Database &db, std::uint64_t &index) {
        std::vector<fw::MvccRow> rows;
        for (int tries = 0;; ++tries) {
            fw::MvccTransaction tx;
            good(db.store()->begin(&tx));
            index = tx.snapshot_ts();
            rows.clear();
            const auto status = db.store()->scan_prefix(tx, "", &rows);
            db.store()->abort(tx);
            if (status.ok()) break;
            if (status.code != UGARIT_ERR_STALE_SNAPSHOT || tries > 20) good(status); // The server may just get a new copy.
        }
        std::map<std::string, std::vector<std::uint8_t>> out;
        for (auto &row : rows) out[row.key] = std::move(row.value);
        return out;
    }
    // Until every server has what the main server has committed. The others are a moment behind.
    void all_there() {
        const auto newest = nodes[main()]->db->stats().committed_ts;
        until("all servers have the newest changes", [&] {
            return std::all_of(nodes.begin(), nodes.end(), [&](const auto &node) { return !node->db || node->db->stats().committed_ts >= newest; });
        });
    }
    void all_same() {
        std::uint64_t index = 0;
        std::map<std::string, std::vector<std::uint8_t>> rows;
        until("all servers have the same rows", [&] {
            rows = content(*nodes[main()]->db, index);
            for (auto &node : nodes) {
                std::uint64_t other = 0;
                if (!node->db) continue;
                const auto theirs = content(*node->db, other);
                if (other != index) return false;
                if (theirs != rows) {
                    std::cerr << node->name << " has other rows at " << index << '\n';
                    std::_Exit(EXIT_FAILURE);
                }
            }
            return true;
        });
    }

    void separate(std::size_t i, bool on = true) {
        const std::lock_guard lock(cut_mu);
        for (const auto &node : nodes) {
            if (node->name == nodes[i]->name) continue;
            const std::pair<std::string, std::string> pair{std::min(node->name, nodes[i]->name), std::max(node->name, nodes[i]->name)};
            if (on) cut.insert(pair);
            else cut.erase(pair);
        }
    }

    std::filesystem::path folder;
    int port = 0;
    std::mutex cut_mu;
    std::set<std::pair<std::string, std::string>> cut;
    std::vector<std::unique_ptr<Node>> nodes;
};
