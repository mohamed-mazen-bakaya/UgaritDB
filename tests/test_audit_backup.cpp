// Backups while other sessions write, the archive of the log, and restores to a point in time.
#include "audit_fixture.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <memory>
#include <thread>

namespace {

using namespace std::chrono_literals;

std::shared_ptr<fw::KeyProvider> keys() {
    static const auto provider = std::make_shared<fw::PassphraseKeyProvider>("Backup-Passphrase-2026!", fw::UGARIT_PBKDF2_MIN_ITERATIONS);
    return provider;
}

DatabaseConfig backup_config(bool archive) {
    DatabaseConfig config;
    config.wal_config.wal_segment_size_bytes = 16U * 1024U;
    config.automatic_checkpoints = true;
    config.checkpoint_log_bytes = 48U * 1024U;
    config.checkpoint_interval = 1h;
    config.backup_keys = keys();
    if (archive) config.archive_dir = "/archive";
    config.archive_interval = 200ms;
    return config;
}

template <class Condition>
bool eventually(Condition condition) {
    const auto end = std::chrono::steady_clock::now() + 15s;
    while (!condition()) {
        if (std::chrono::steady_clock::now() > end) return false;
        std::this_thread::sleep_for(20ms);
    }
    return true;
}

std::uint64_t now_us() {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}

fw::RestoreOptions options(bool archive, std::optional<std::uint64_t> time = {}) {
    fw::RestoreOptions out;
    out.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    out.now_epoch_s = now_us() / 1000000U;
    if (archive) out.archive_dir = "/archive";
    out.target_time_us = time;
    return out;
}

// Restores into a new folder and opens the result.
struct Restored {
    Database db;
    SqlSession admin;
    Restored(Fixture &f, const std::string &backup, const std::string &folder, const fw::RestoreOptions &how) {
        fw::RestoreResult result{};
        auto status = Database::restore_from_backup(&f.fs, backup, folder, keys().get(), how, &result);
        if (!status.ok()) std::cerr << status.format() << '\n';
        CHECK(status.ok());
        DatabaseConfig config;
        config.data_dir = folder;
        config.filesystem = &f.fs;
        config.keystore_protection = fw::KeyStoreProtection::FILE_0600;
        status = db.open(config);
        if (!status.ok()) std::cerr << status.format() << '\n';
        CHECK(status.ok());
        CHECK(db.authenticate("operator", "OperatorPass-2026!", admin).ok());
    }
    ~Restored() { CHECK(db.close().ok()); }
    std::int64_t number(const std::string &query) {
        sql::QueryResult result;
        const auto status = db.execute_sql(admin, query, result);
        if (!status.ok()) std::cerr << status.format() << '\n';
        CHECK(status.ok() && result.rows.size() == 1U);
        return std::get<std::int64_t>(result.rows[0][0]);
    }
};

void online() {
    Fixture f(backup_config(false));
    f.ok("CREATE ROW TABLE t (id BIGINT PRIMARY KEY, writer BIGINT, body TEXT)");
    constexpr std::size_t writers = 3U;
    std::array<std::atomic<std::int64_t>, writers> confirmed{};
    std::atomic<bool> stop{false};
    std::vector<std::thread> threads;
    for (std::size_t w = 0; w < writers; ++w) {
        threads.emplace_back([&, w] {
            const std::string body(500, 'x');
            for (std::int64_t n = 1; !stop; ++n) {
                sql::QueryResult result;
                const auto id = static_cast<std::int64_t>(w) * 1000000 + n;
                const auto status = f.db.execute_sql(f.admin, "INSERT INTO t VALUES (" + std::to_string(id) + ", " + std::to_string(w) + ", '" + body + "')", result);
                CHECK(status.ok());
                confirmed[w] = n;
            }
        });
    }
    std::vector<std::array<std::int64_t, writers>> before;
    for (int round = 0; round < 5; ++round) {
        std::this_thread::sleep_for(300ms);
        auto &counts = before.emplace_back();
        for (std::size_t w = 0; w < writers; ++w) counts[w] = confirmed[w];
        const auto result = f.ok("BACKUP DATABASE TO '/backup" + std::to_string(round) + "'");
        CHECK(result.rows.size() == 1U && std::get<std::string>(result.rows[0][0]) == "/backup" + std::to_string(round));
    }
    // The other sessions wrote during the backups, and checkpoints went on between them.
    for (std::size_t w = 0; w < writers; ++w) CHECK(confirmed[w] > before.front()[w]);
    CHECK(eventually([&] { return f.db.stats().automatic_checkpoints > 0U; }));
    stop = true;
    for (auto &thread : threads) thread.join();
    for (std::size_t round = 0; round < before.size(); ++round) {
        Restored copy(f, "/backup" + std::to_string(round), "/copy" + std::to_string(round), options(false));
        for (std::size_t w = 0; w < writers; ++w) {
            const auto where = " FROM t WHERE writer = " + std::to_string(w);
            const auto count = copy.number("SELECT COUNT(*)" + where);
            CHECK(count >= before[round][w]);
            CHECK(count == 0 || copy.number("SELECT MAX(id)" + where) == static_cast<std::int64_t>(w) * 1000000 + count); // Without gaps
        }
    }
}

void archive() {
    auto config = backup_config(true);
    Fixture f(config);
    f.ok("CREATE ROW TABLE t (id BIGINT PRIMARY KEY, body TEXT)");
    const auto insert = [&](int from, int to) {
        for (int id = from; id < to; ++id) f.ok("INSERT INTO t VALUES (" + std::to_string(id) + ", '" + std::string(1000, 'x') + "')");
    };
    insert(0, 20);
    f.ok("BACKUP DATABASE TO '/backup'");
    std::this_thread::sleep_for(1100ms); // Times during the second of the backup are refused.
    insert(20, 220); // Enough for checkpoints, which remove log files
    CHECK(eventually([&] { return f.db.stats().automatic_checkpoints > 0U; }));
    CHECK(f.db.rotate_wal_key().ok());
    insert(220, 230);
    std::this_thread::sleep_for(5ms);
    const auto good = now_us();
    std::this_thread::sleep_for(5ms);
    f.ok("DROP TABLE t");
    f.ok("CREATE TABLE after_it (id BIGINT)");

    // The archive follows without a command, also when little is written.
    CHECK(eventually([&] { return f.db.stats().archived_lsn >= f.db.stats().last_lsn; }));
    CHECK(f.db.stats().archive_status == UGARIT_OK);
    bool shown = false;
    for (const auto &row : f.ok("SHOW HEALTH").rows) shown = shown || (std::get<std::string>(row[0]) == "log_archive" && std::get<std::string>(row[1]) == "OK");
    CHECK(shown);
    {
        Restored copy(f, "/backup", "/before_drop", options(true, good));
        CHECK(copy.number("SELECT COUNT(*) FROM t") == 230);
    }
    {
        Restored copy(f, "/backup", "/newest", options(true));
        CHECK(copy.number("SELECT COUNT(*) FROM after_it") == 0);
    }
    {
        Restored copy(f, "/backup", "/backup_only", options(false));
        CHECK(copy.number("SELECT COUNT(*) FROM t") == 20);
    }
    // The manifest does not grow with every file of the log.
    CHECK(f.db.checkpoint().ok());
    CHECK(f.db.wal()->manifest().sealed_segments.size() <= 2U);

    // Closing archives the rest.
    f.ok("INSERT INTO after_it VALUES (7)");
    CHECK(f.db.close().ok());
    Restored copy(f, "/backup", "/closed", options(true));
    CHECK(copy.number("SELECT id FROM after_it") == 7);
}

void archive_away() {
    auto config = backup_config(true);
    config.automatic_checkpoints = false; // The test calls them.
    Fixture f(config);
    f.ok("CREATE ROW TABLE t (id BIGINT PRIMARY KEY)");
    CHECK(eventually([&] { return f.db.stats().archived_lsn >= f.db.stats().last_lsn; }));
    // Another database in the place of the next file stands for an archive that refuses files.
    const auto manifest = f.db.wal()->manifest();
    const auto next = manifest.sealed_segments.back().seg_num + 1U;
    const auto file = fw::BackupStore::archive_folder("/archive", manifest.db_uuid) + "/" +
                      fw::WalEngine::format_segment_filename(manifest.generation_id, next);
    std::unique_ptr<fw::FileHandle> handle;
    CHECK(f.fs.open(file, fw::OpenOptions{.read = true, .write = true, .create = true}, &handle).ok() && handle->close().ok());
    f.ok("INSERT INTO t VALUES (1)");
    CHECK(eventually([&] { return f.db.stats().archive_status != UGARIT_OK; }));
    // The log file stays until it is copied, and counts for the size of the log.
    const auto kept = "/audit/" + fw::WalEngine::format_segment_filename(manifest.generation_id, next);
    CHECK(f.db.checkpoint().ok());
    f.ok("INSERT INTO t VALUES (2)");
    CHECK(f.db.wal()->seal_active_segment().ok());
    CHECK(f.db.checkpoint().ok());
    bool present = false;
    CHECK(f.fs.exists(kept, &present).ok() && present);
    CHECK(f.db.stats().log_bytes > 0U);
    CHECK(f.fs.remove_file(file).ok());
    CHECK(eventually([&] { return f.db.stats().archive_status == UGARIT_OK && f.db.stats().archived_lsn >= f.db.stats().last_lsn; }));
    CHECK(f.db.checkpoint().ok());
    CHECK(f.fs.exists(kept, &present).ok() && !present);
}

void rights() {
    Fixture f(backup_config(false));
    f.ok("CREATE TABLE t (id BIGINT)");
    f.refused("BACKUP DATABASE TO ''");
    f.refused("BACKUP DATABASE TO 'relative'");
    f.refused("BACKUP DATABASE TO '/audit/backup'"); // In the data folder
    f.refused("BACKUP DATABASE '/backup'");
    f.ok("BEGIN");
    f.refused("BACKUP DATABASE TO '/backup'");
    f.ok("ROLLBACK");
    f.ok("CREATE AUDIT POLICY p ON t");
    SqlSession user;
    sql::QueryResult result;
    CHECK(f.db.execute_sql(f.admin, "CREATE USER reader", result, "ReaderPass-2026!").ok());
    CHECK(f.db.authenticate("reader", "ReaderPass-2026!", user).ok());
    CHECK(f.db.execute_sql(user, "BACKUP DATABASE TO '/stolen'", result).code == UGARIT_ERR_PERMISSION_DENIED);
    bool present = true;
    CHECK(f.fs.exists("/stolen", &present).ok() && !present);
    f.ok("BACKUP DATABASE TO '/backup'");
    CHECK(f.number("SELECT COUNT(*) FROM information_schema.audit_log WHERE action = 'BACKUP_DATABASE'") == 2);
    f.ok("BACKUP DATABASE TO '/backup'"); // Again into the same folder
    { Restored copy(f, "/backup", "/copy", options(false)); }
    // Without a key
    CHECK(f.db.close().ok());
    DatabaseConfig config;
    config.data_dir = "/audit";
    config.filesystem = &f.fs;
    config.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    config.archive_dir = "/archive";
    CHECK(!f.db.open(config).ok());
    config.archive_dir.clear();
    CHECK(f.db.open(config).ok());
    CHECK(f.db.authenticate("operator", "OperatorPass-2026!", f.admin).ok());
    f.refused("BACKUP DATABASE TO '/backup'");
    CHECK(f.db.close().ok());
}

} // namespace

int main(int argc, char **argv) {
    const std::map<std::string, void (*)()> cases{{"online", online}, {"archive", archive}, {"archive_away", archive_away}, {"rights", rights}};
    const auto it = cases.find(argc == 2 ? argv[1] : "");
    if (it == cases.end()) return EXIT_FAILURE;
    it->second();
    std::cout << it->first << " PASSED\n";
    return EXIT_SUCCESS;
}
