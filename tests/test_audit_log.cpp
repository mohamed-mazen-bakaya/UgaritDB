// Regression tests for the size of the log: checkpoints without a command (audit
// H9), old log files, the size limit, and the proof for the last batch.
#include "audit_fixture.hpp"

#include <atomic>
#include <chrono>
#include <thread>

namespace {

using namespace std::chrono_literals;

DatabaseConfig log_config() {
    DatabaseConfig config;
    config.wal_config.wal_segment_size_bytes = 16U * 1024U;
    config.automatic_checkpoints = true;
    config.checkpoint_log_bytes = 64U * 1024U;
    config.checkpoint_interval = 1h;
    return config;
}

std::uint64_t log_on_disk(Fixture &f, std::size_t *files = nullptr) {
    std::vector<std::string> names;
    CHECK(f.fs.list_dir("/audit", &names).ok());
    std::uint64_t total = 0;
    std::size_t count = 0;
    for (const auto &name : names) {
        if (!name.starts_with("wal-")) continue;
        std::unique_ptr<fw::FileHandle> file;
        std::uint64_t size = 0;
        // The database can delete a file between the two calls.
        if (!f.fs.open("/audit/" + name, fw::OpenOptions{.read = true}, &file).ok()) continue;
        CHECK(file->file_size(&size).ok());
        total += size;
        ++count;
    }
    if (files != nullptr) *files = count;
    return total;
}

template <class Condition>
bool eventually(Condition condition, std::chrono::milliseconds limit = 15s) {
    const auto end = std::chrono::steady_clock::now() + limit;
    while (!condition()) {
        if (std::chrono::steady_clock::now() > end) return false;
        std::this_thread::sleep_for(20ms);
    }
    return true;
}

void insert(Fixture &f, int from, int to) {
    for (int id = from; id < to; ++id) {
        f.ok("INSERT INTO t VALUES (" + std::to_string(id) + ", '" + std::string(1000, 'x') + "')");
    }
}

void reopen(Fixture &f, const DatabaseConfig &like) {
    CHECK(f.db.close().ok());
    auto config = like;
    config.data_dir = "/audit";
    config.filesystem = &f.fs;
    config.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    const auto status = f.db.open(config);
    if (!status.ok()) std::cerr << status.format() << '\n';
    CHECK(status.ok());
    CHECK(f.db.authenticate("operator", "OperatorPass-2026!", f.admin).ok());
}

void checkpoint_by_size() {
    const auto config = log_config();
    Fixture f(config);
    f.ok("CREATE ROW TABLE t (id BIGINT PRIMARY KEY, body TEXT)");
    // One session reads and one writes the whole time.
    std::atomic<bool> stop{false};
    std::thread reader([&] {
        while (!stop) f.ok("SELECT count(*) FROM t WHERE body LIKE '%y%'");
    });
    int rows = 0;
    CHECK(eventually([&] {
        insert(f, rows, rows + 20);
        rows += 20;
        return f.db.stats().automatic_checkpoints >= 2U;
    }, 60s));
    stop = true;
    reader.join();
    CHECK(f.db.stats().checkpoint_status == UGARIT_OK);
    CHECK(f.db.stats().checkpoint_lsn > 0U);
    CHECK(eventually([&] { return f.db.stats().log_bytes < config.checkpoint_log_bytes; }));
    std::size_t files = 0;
    const auto size = log_on_disk(f, &files);
    if (files > 6U || size > 6U * 16U * 1024U) std::cerr << files << " files, " << size << " bytes\n";
    CHECK(files <= 6U && size <= 6U * 16U * 1024U);

    for (int round = 0; round < 3; ++round) {
        reopen(f, config);
        CHECK(f.number("SELECT count(*) FROM t") == rows);
        insert(f, rows, rows + 1);
        ++rows;
        CHECK(f.db.checkpoint().ok());
        CHECK(log_on_disk(f) <= 6U * 16U * 1024U);
    }
    CHECK(f.db.close().ok());
}

void checkpoint_by_time() {
    auto config = log_config();
    config.checkpoint_interval = 300ms;
    Fixture f(config);
    f.ok("CREATE ROW TABLE t (id BIGINT PRIMARY KEY, body TEXT)");
    insert(f, 0, 3);
    CHECK(eventually([&] {
        const auto stats = f.db.stats();
        return stats.automatic_checkpoints >= 1U && stats.checkpoint_lsn == stats.last_lsn;
    }));
    // Nothing new, so no further checkpoint.
    const auto count = f.db.stats().automatic_checkpoints;
    std::this_thread::sleep_for(1500ms);
    CHECK(f.db.stats().automatic_checkpoints == count);
    insert(f, 3, 4);
    CHECK(eventually([&] { return f.db.stats().automatic_checkpoints > count; }));

    // A long transaction does not stop checkpoints, and still commits.
    f.ok("BEGIN");
    insert(f, 4, 5);
    SqlSession other;
    CHECK(f.db.authenticate("operator", "OperatorPass-2026!", other).ok());
    const auto before = f.db.stats().automatic_checkpoints;
    sql::QueryResult result;
    CHECK(f.db.execute_sql(other, "INSERT INTO t VALUES (100, 'other')", result).ok());
    CHECK(eventually([&] { return f.db.stats().automatic_checkpoints > before; }));
    f.ok("COMMIT");
    reopen(f, config);
    CHECK(f.number("SELECT count(*) FROM t") == 6);
    CHECK(f.db.close().ok());
}

void log_limit() {
    auto config = log_config();
    config.automatic_checkpoints = false;
    config.automatic_reclamation = true;
    config.checkpoint_interval = 100ms;
    config.max_log_bytes = 64U * 1024U;
    Fixture f(config);
    f.ok("CREATE ROW TABLE t (id BIGINT PRIMARY KEY, body TEXT)");
    fw::Status status;
    int rows = 0;
    for (; rows < 20000 && status.ok(); ++rows) {
        sql::QueryResult result;
        status = f.db.execute_sql(f.admin, "INSERT INTO t VALUES (" + std::to_string(rows) + ", '" + std::string(1000, 'x') + "')", result);
    }
    CHECK(status.code == UGARIT_ERR_LIMIT_EXCEEDED);
    --rows;
    CHECK(f.number("SELECT count(*) FROM t") == rows);
    CHECK(f.db.stats().automatic_checkpoints == 0U);
    CHECK(f.db.checkpoint().ok());
    insert(f, rows, rows + 5);
    reopen(f, config);
    CHECK(f.number("SELECT count(*) FROM t") == rows + 5);
    CHECK(f.db.close().ok());
}

void idle_proof() {
    auto config = log_config();
    config.wal_config.wal_segment_size_bytes = 1024U * 1024U;
    config.wal_config.durability_mode = fw::DurabilityMode::RELAXED_SINGLE_FSYNC;
    config.wal_config.idle_attestation_timeout_ms = 1200U;
    Fixture f(config);
    f.ok("CREATE ROW TABLE t (id BIGINT PRIMARY KEY, body TEXT)");
    insert(f, 0, 3);
    const auto size = log_on_disk(f);
    CHECK(eventually([&] { return log_on_disk(f) == size + 40U; }));
    std::this_thread::sleep_for(3s);
    CHECK(log_on_disk(f) == size + 40U);
    reopen(f, config);
    CHECK(f.number("SELECT count(*) FROM t") == 3);
    CHECK(f.db.close().ok());
}

} // namespace

int main(int argc, char **argv) {
    const std::map<std::string, void (*)()> cases{
        {"checkpoint_by_size", checkpoint_by_size},
        {"checkpoint_by_time", checkpoint_by_time},
        {"log_limit", log_limit},
        {"idle_proof", idle_proof},
    };
    const auto it = cases.find(argc == 2 ? argv[1] : "");
    if (it == cases.end()) return EXIT_FAILURE;
    it->second();
    std::cout << it->first << " PASSED\n";
    return EXIT_SUCCESS;
}
