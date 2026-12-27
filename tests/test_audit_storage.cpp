// The storage format with pages: conversion, encryption, a small cache, VACUUM and checkpoints during work
#include "audit_fixture.hpp"

#include "dbtest_sql.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <thread>

namespace {

using Rows = std::vector<std::vector<sql::Value>>;

constexpr const char *kUser = "operator";
constexpr const char *kPassword = "OperatorPass-2026!";

std::vector<std::string> dbtest_statements() {
    std::vector<std::string> out;
    std::string_view script = kDbtestSql;
    while (!script.empty()) {
        const auto end = script.find('\n');
        auto line = script.substr(0, end);
        script.remove_prefix(end == std::string_view::npos ? script.size() : end + 1U);
        if (line.empty() || line.starts_with("--")) continue;
        out.emplace_back(line);
    }
    return out;
}

DatabaseConfig config(fw::FaultFileSystem &fs) {
    DatabaseConfig cfg;
    cfg.data_dir = "/other";
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    return cfg;
}

struct Server {
    DatabaseConfig cfg;
    std::unique_ptr<Database> db;
    SqlSession admin;

    Server(DatabaseConfig config, bool fresh) : cfg(std::move(config)) {
        if (fresh) CHECK(Database::init_fresh(cfg).ok());
        start(fresh);
    }
    void start(bool fresh = false) {
        db = std::make_unique<Database>();
        const auto status = db->open(cfg);
        if (!status.ok()) std::cerr << status.format() << '\n';
        CHECK(status.ok());
        if (fresh) CHECK(db->bootstrap_admin(kUser, kPassword).ok());
        CHECK(db->authenticate(kUser, kPassword, admin).ok());
    }
    sql::QueryResult ok(std::string_view statement) {
        sql::QueryResult result;
        const auto status = db->execute_sql(admin, statement, result);
        if (!status.ok()) std::cerr << statement.substr(0, 200) << "\n  -> " << status.format() << '\n';
        CHECK(status.ok());
        return result;
    }
    void restart(bool clean = true) {
        if (clean) CHECK(db->close().ok());
        admin = {};
        db.reset();
        if (!clean) static_cast<fw::FaultFileSystem *>(cfg.filesystem)->simulate_power_loss();
        start();
    }
};

// Every table of DBTEST, and some queries over them
Rows all_rows(Server &server) {
    Rows out;
    for (const auto &table : server.ok("SELECT table_name FROM information_schema.tables ORDER BY table_name").rows) {
        const auto name = std::get<std::string>(table[0]);
        if (name.starts_with("information_schema") || name.starts_with("pg_")) continue;
        auto rows = server.ok("SELECT * FROM " + name).rows;
        std::sort(rows.begin(), rows.end());
        out.push_back({name, static_cast<std::int64_t>(rows.size())});
        out.insert(out.end(), rows.begin(), rows.end());
    }
    CHECK(out.size() > 100U);
    return out;
}

bool file_has(fw::FileSystem &fs, const std::string &path, std::string_view text) {
    std::unique_ptr<fw::FileHandle> file;
    CHECK(fs.open(path, {}, &file).ok());
    std::uint64_t size = 0;
    CHECK(file->file_size(&size).ok());
    std::vector<std::uint8_t> all(size);
    CHECK(file->pread(0U, all.data(), all.size()).ok());
    return std::search(all.begin(), all.end(), text.begin(), text.end()) != all.end();
}

bool folder_has(fw::FileSystem &fs, const std::string &folder, std::string_view text) {
    std::vector<std::string> names;
    CHECK(fs.list_dir(folder, &names).ok());
    CHECK(names.size() >= 4U);
    return std::any_of(names.begin(), names.end(), [&](const auto &name) { return file_has(fs, folder + "/" + name, text); });
}

// A database of an older version opens as before, and after the conversion has the same
// rows, on pages. Its text is then in no file of the database.
void convert(Fixture &) {
    fw::FaultFileSystem fs;
    auto cfg = config(fs);
    cfg.storage_format = 1U;
    Server server(cfg, true);
    CHECK(server.db->stats().storage_format == 1U);
    for (const auto &statement : dbtest_statements()) server.ok(statement);
    server.ok("CREATE TABLE marks (id INTEGER PRIMARY KEY, t TEXT)");
    server.ok("INSERT INTO marks VALUES (1, 'Unmistakable words')");
    const auto before = all_rows(server);
    CHECK(server.db->checkpoint().ok());
    server.ok("INSERT INTO marks VALUES (2, 'More unmistakable words')");
    CHECK(folder_has(fs, "/other", "Unmistakable words"));
    server.cfg.storage_format = 2U; // Only counts for a new database.
    server.restart();
    CHECK(server.db->stats().storage_format == 1U);

    sql::QueryResult ignored;
    CHECK(server.db->execute_sql(server.admin, "BEGIN", ignored).ok());
    CHECK(server.db->convert_storage().code == UGARIT_ERR_WRITE_BUSY);
    CHECK(server.db->execute_sql(server.admin, "ROLLBACK", ignored).ok());
    CHECK(server.db->convert_storage().ok());
    CHECK(server.db->convert_storage().ok()); // Again: nothing to do
    CHECK(server.db->stats().storage_format == 2U && server.db->stats().version_bytes == 0U);
    CHECK(!folder_has(fs, "/other", "nmistakable words"));
    server.ok("DELETE FROM marks WHERE id = 2");
    CHECK(all_rows(server) == before);
    server.restart(false);
    CHECK(server.db->stats().storage_format == 2U);
    CHECK(all_rows(server) == before);
    server.restart();
    CHECK(all_rows(server) == before);
}

// Power fails at some moment of the conversion. The database still has all rows, in the old
// or in the new format, and the conversion can run again.
void convert_stopped(Fixture &) {
    std::size_t old_format = 0, new_format = 0;
    for (std::uint32_t at = 1; at <= 60U; ++at) {
        fw::FaultFileSystem fs;
        auto cfg = config(fs);
        cfg.storage_format = 1U;
        Server server(cfg, true);
        server.ok("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
        server.ok("INSERT INTO t VALUES (1, 'one'), (2, 'two')");
        if (at % 2U == 0U) CHECK(server.db->checkpoint().ok());
        server.ok("INSERT INTO t VALUES (3, 'three')");
        const auto op = at % 3U == 0U ? fw::FaultOp::FSYNC : at % 3U == 1U ? fw::FaultOp::PWRITE : fw::FaultOp::ATOMIC_REPLACE;
        fs.inject_fault(op, 1U + at / 6U);
        const bool done = server.db->convert_storage().ok();
        fs.clear_faults();
        if (at % 5U == 0U && !done) CHECK(server.db->is_poisoned() || server.db->convert_storage().ok()); // Without a restart
        server.restart(false);
        ++(server.db->stats().storage_format == 1U ? old_format : new_format);
        CHECK(server.ok("SELECT id FROM t").rows.size() == 3U);
        CHECK(server.db->convert_storage().ok());
        server.ok("INSERT INTO t VALUES (4, 'four')");
        server.restart(false);
        CHECK(server.db->stats().storage_format == 2U && server.ok("SELECT id FROM t").rows.size() == 4U);
    }
    CHECK(old_format > 5U && new_format > 5U);
}

// DBTEST and a table larger than the cache answer all queries with little memory.
void small_cache(Fixture &) {
    fw::FaultFileSystem fs;
    auto cfg = config(fs);
    cfg.page_cache_bytes = 1U << 20U;
    Server server(cfg, true);
    for (const auto &statement : dbtest_statements()) server.ok(statement);
    server.ok("CREATE TABLE big (id INTEGER PRIMARY KEY, a INTEGER, t TEXT)");
    server.ok("CREATE INDEX big_a ON big (a)");
    constexpr int kRows = 20000;
    for (int i = 0; i < kRows; i += 1000) {
        std::string insert = "INSERT INTO big VALUES ";
        for (int j = i; j < i + 1000; ++j) {
            insert += (j == i ? "(" : ",(") + std::to_string(j) + "," + std::to_string(j % 97) + ",'";
            for (unsigned k = 0; k < 12U; ++k) insert += std::to_string((static_cast<unsigned>(j) * 2654435761U + k * 40503U) % 1000003U);
            insert += "')";
        }
        server.ok(insert);
    }
    const auto before = all_rows(server);
    CHECK(server.db->checkpoint().ok());
    for (int round = 0; round < 2; ++round) {
        const auto stats = server.db->stats();
        CHECK(stats.version_bytes == 0U && stats.total_versions == 0U);
        CHECK(stats.pages.file_pages * fw::PAGE_BYTES > cfg.page_cache_bytes);
        CHECK(all_rows(server) == before);
        CHECK(std::get<std::int64_t>(server.ok("SELECT count(*) FROM big WHERE a = 5").rows[0][0]) == 207);
        CHECK(std::get<std::int64_t>(server.ok("SELECT sum(id) FROM big").rows[0][0]) == std::int64_t{kRows} * (kRows - 1) / 2);
        CHECK(server.ok("SELECT t FROM big WHERE id = 19999").rows.size() == 1U);
        CHECK(server.db->stats().pages.cache_bytes <= cfg.page_cache_bytes);
        CHECK(server.db->stats().pages.cache_misses > 0U);
        server.restart(round == 1);
    }
}

// Rows that are gone give their space back to the disk, while others go on working.
void vacuum(Fixture &f) {
    f.ok("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    f.ok("CREATE COLUMN TABLE c (id INTEGER PRIMARY KEY, v TEXT)");
    for (int i = 0; i < 10; ++i) {
        for (const char *table : {"t", "c"}) {
            std::string insert = std::string("INSERT INTO ") + table + " VALUES ";
            for (int j = 0; j < 500; ++j) {
                const auto id = i * 500 + j;
                insert += (j == 0 ? "(" : ",(") + std::to_string(id) + ",'";
                for (unsigned k = 0; k < 20U; ++k) insert += std::to_string((static_cast<unsigned>(id) * 2654435761U + k * 40503U) % 1000003U);
                insert += "')";
            }
            f.ok(insert);
        }
    }
    CHECK(f.db.checkpoint().ok());
    f.ok("DELETE FROM t WHERE id >= 10");
    std::atomic<bool> stop{false};
    std::atomic<int> reads{0};
    std::thread reader([&] {
        SqlSession session;
        CHECK(f.db.authenticate(kUser, kPassword, session).ok());
        while (!stop) {
            sql::QueryResult result;
            CHECK(f.db.execute_sql(session, "SELECT count(*) FROM t", result).ok());
            CHECK(std::get<std::int64_t>(result.rows[0][0]) == 10);
            ++reads;
        }
    });
    const auto all = f.ok("VACUUM");
    const auto first = f.ok("VACUUM t");
    f.ok("VACUUM c");
    stop = true;
    reader.join();
    CHECK(reads > 0);
    const auto before = std::get<std::int64_t>(all.rows[0][0]), after = std::get<std::int64_t>(all.rows[0][1]);
    std::cout << "VACUUM: " << before << " -> " << after << " bytes, then " << std::get<std::int64_t>(first.rows[0][1]) << "\n";
    CHECK(after < before * 3 / 4);
    CHECK(f.number("SELECT count(*) FROM c") == 5000 && f.number("SELECT count(*) FROM t") == 10);
    f.ok("DROP TABLE c");
    f.ok("VACUUM");
    CHECK(f.db.stats().pages.file_pages * fw::PAGE_BYTES < static_cast<std::uint64_t>(before) / 10U);
    f.refused("VACUUM missing");
    f.refused("VACUUM t t");
    f.ok("BEGIN");
    f.refused("VACUUM");
    f.ok("ROLLBACK");
}

// Without a VACUUM, changes move into the blocks of column tables and free space goes back to the disk.
void by_itself(Fixture &) {
    fw::FaultFileSystem fs;
    DatabaseConfig cfg;
    cfg.data_dir = "/auto";
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    cfg.automatic_vacuum = true;
    cfg.vacuum_interval = std::chrono::milliseconds(20);
    cfg.vacuum_free_bytes = 256U * 1024U;
    Database db;
    SqlSession session, other;
    CHECK(Database::init_fresh(cfg).ok() && db.open(cfg).ok() && db.bootstrap_admin(kUser, kPassword).ok());
    CHECK(db.authenticate(kUser, kPassword, session).ok() && db.authenticate(kUser, kPassword, other).ok());
    const auto run = [&](SqlSession &who, const std::string &statement) {
        sql::QueryResult result;
        const auto status = db.execute_sql(who, statement, result);
        if (!status.ok()) std::cerr << statement.substr(0, 100) << ": " << status.format() << "\n";
        CHECK(status.ok());
        return result;
    };
    const auto wait = [&](const char *what, const auto &reached) {
        for (int i = 0; i < 1500; ++i) {
            if (reached()) return;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        const auto now = db.stats();
        std::cerr << "No " << what << ": " << now.automatic_merges << " merges, " << now.automatic_shrinks << " shrinks, " << now.pages.free_pages << " of "
                  << now.pages.file_pages << " pages free, status " << now.vacuum_status << "\n";
        CHECK(reached());
    };
    run(session, "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    run(session, "CREATE TABLE few (id INTEGER PRIMARY KEY)");
    run(session, "INSERT INTO few VALUES (1), (2)");
    // An open transaction with changes in the table is not disturbed.
    run(other, "BEGIN");
    run(other, "INSERT INTO t VALUES (-1, 'open')");
    for (int i = 0; i < 12; ++i) {
        std::string insert = "INSERT INTO t VALUES ";
        for (int j = 0; j < 500; ++j) {
            const auto id = i * 500 + j;
            insert += (j == 0 ? "(" : ",(") + std::to_string(id) + ",'";
            for (unsigned k = 0; k < 20U; ++k) insert += std::to_string((static_cast<unsigned>(id) * 2654435761U + k * 40503U) % 1000003U);
            insert += "')";
        }
        run(session, insert);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    CHECK(db.stats().automatic_merges == 0U);
    run(other, "UPDATE t SET v = 'mine' WHERE id = -1");
    run(other, "COMMIT");
    wait("first merge", [&] { return db.stats().automatic_merges == 1U; });
    CHECK(std::get<std::int64_t>(run(session, "SELECT max(row_count) FROM information_schema.column_storage WHERE table_name = 't'").rows[0][0]) == 6001);
    CHECK(run(session, "SELECT row_count FROM information_schema.column_storage WHERE table_name = 'few' AND row_count > 0").rows.empty());
    CHECK(db.checkpoint().ok());
    const auto before = db.stats().pages.file_pages;
    run(session, "DELETE FROM t WHERE id >= 10");
    wait("second merge", [&] { return db.stats().automatic_merges == 2U; });
    CHECK(db.checkpoint().ok());
    run(session, "INSERT INTO few VALUES (3)");
    wait("shrink", [&] { return db.stats().automatic_shrinks > 0U; });
    const auto after = db.stats();
    std::cout << before << " -> " << after.pages.file_pages << " pages\n";
    CHECK(after.pages.file_pages < before / 3U && after.vacuum_status == UGARIT_OK);
    CHECK(std::get<std::int64_t>(run(session, "SELECT count(*) FROM t").rows[0][0]) == 11);
    CHECK(db.close().ok());
}

// Wraps keys with a key of its own, like a device. It can be switched off.
class Device : public fw::KeyProvider {
public:
    bool on = true;
    std::atomic<int> uses{0};
    std::string_view provider_name() const noexcept override { return "test"; }
    fw::Status wrap_key(const std::string &id, const std::vector<std::uint8_t> &plain, std::vector<std::uint8_t> *out) override {
        ++uses;
        if (!on) return fw::Status::Error(UGARIT_ERR_KEY_MISMATCH, fw::StatusDetail::KEK_UNAVAILABLE, "No device");
        *out = plain;
        for (auto &byte : *out) byte ^= static_cast<std::uint8_t>(0x5AU + id.size());
        return fw::Status::Ok();
    }
    fw::Status unwrap_key(const std::string &id, const std::vector<std::uint8_t> &wrapped, std::vector<std::uint8_t> *out) override {
        return wrap_key(id, wrapped, out);
    }
};

std::vector<std::uint8_t> read_file(fw::FileSystem &fs, const std::string &path) {
    std::unique_ptr<fw::FileHandle> file;
    std::uint64_t size = 0;
    CHECK(fs.open(path, {}, &file).ok() && file->file_size(&size).ok());
    std::vector<std::uint8_t> out(size);
    CHECK(file->pread(0U, out.data(), out.size()).ok());
    return out;
}

// All data gets a new key while sessions read and write. The old key is gone after that,
// and the archive of the log still leads from an old backup to the newest change.
void new_key(Fixture &) {
    fw::FaultFileSystem fs;
    auto cfg = config(fs);
    const auto device = std::make_shared<Device>();
    cfg.backup_keys = device;
    cfg.archive_dir = "/archive";
    Server server(cfg, true);
    for (const auto &statement : dbtest_statements()) server.ok(statement);
    server.ok("CREATE TABLE steps (id INTEGER PRIMARY KEY)");
    server.ok("CREATE TABLE big (id INTEGER PRIMARY KEY, t TEXT)");
    for (int i = 0; i < 20; ++i) server.ok("INSERT INTO big VALUES (" + std::to_string(i) + ", repeat('" + std::to_string(i) + "', 20000))");
    server.ok("BACKUP DATABASE TO '/backup'");
    // Holds the state from before, on pages with the old key.
    CHECK(server.db->checkpoint().ok());
    SqlSession old;
    CHECK(server.db->authenticate(kUser, kPassword, old).ok());
    sql::QueryResult result;
    CHECK(server.db->execute_sql(old, "BEGIN", result).ok() && server.db->execute_sql(old, "SELECT count(*) FROM steps", result).ok());
    std::atomic<bool> stop{false};
    std::atomic<int> written{0};
    std::thread writer([&] {
        SqlSession session;
        CHECK(server.db->authenticate(kUser, kPassword, session).ok());
        while (!stop) {
            sql::QueryResult out;
            const auto status = server.db->execute_sql(session, "INSERT INTO steps VALUES (" + std::to_string(written) + ")", out);
            if (!status.ok()) std::cerr << status.format() << "\n";
            CHECK(status.ok());
            ++written;
        }
    });
    const auto before = read_file(fs, "/other/keystore.dat");
    for (int round = 0; round < 3; ++round) {
        const auto done = server.ok("ALTER DATABASE CHANGE KEY");
        CHECK(std::get<std::int64_t>(done.rows[0][0]) == round + 2 && std::get<bool>(done.rows[0][1]));
    }
    stop = true;
    writer.join();
    CHECK(server.db->execute_sql(old, "SELECT count(*) FROM steps", result).ok() && std::get<std::int64_t>(result.rows[0][0]) == 0);
    CHECK(server.db->execute_sql(old, "SELECT count(*) FROM big WHERE length(t) >= 20000", result).ok() && std::get<std::int64_t>(result.rows[0][0]) == 20);
    CHECK(server.db->execute_sql(old, "ALTER DATABASE CHANGE KEY", result).code == UGARIT_ERR_INVALID_ARG); // Inside a transaction
    CHECK(server.db->execute_sql(old, "ROLLBACK", result).ok());
    CHECK(server.db->execute_sql(server.admin, "CREATE USER plain", result, "plain password 1").ok());
    SqlSession plain;
    CHECK(server.db->authenticate("plain", "plain password 1", plain).ok());
    CHECK(server.db->execute_sql(plain, "ALTER DATABASE CHANGE KEY", result).code == UGARIT_ERR_PERMISSION_DENIED);
    server.ok("DROP USER plain");
    old = plain = {};
    const auto rows = all_rows(server);
    server.restart(false);
    CHECK(all_rows(server) == rows);
    CHECK(server.ok("SELECT id FROM steps").rows.size() == static_cast<std::size_t>(written.load()));
    server.restart();
    CHECK(all_rows(server) == rows && server.ok("SELECT id FROM steps").rows.size() == static_cast<std::size_t>(written.load()));
    CHECK(server.db->close().ok());

    // The old key store has a key that nothing uses any more.
    const auto now = read_file(fs, "/other/keystore.dat");
    CHECK(now.size() == before.size());
    CHECK(std::search(now.begin(), now.end(), before.end() - 32, before.end()) == now.end());

    fw::RestoreOptions options;
    options.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    options.archive_dir = "/archive";
    const auto status = fw::BackupStore::restore(fs, "/backup", "/restored", device.get(), options, nullptr);
    if (!status.ok()) std::cerr << status.format() << "\n";
    CHECK(status.ok());
    auto again = config(fs);
    again.data_dir = "/restored";
    Server restored(again, false);
    CHECK(all_rows(restored) == rows && restored.ok("SELECT id FROM steps").rows.size() == static_cast<std::size_t>(written.load()));
}

// Power fails at some moment of the change of the key.
void new_key_stopped(std::uint32_t part) {
    std::size_t stopped = 0, finished = 0;
    for (std::uint32_t at = 1; at <= 90U; ++at) {
        if (at / 6U % 2U != part) continue;
        fw::FaultFileSystem fs;
        Server server(config(fs), true);
        server.ok("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
        server.ok("INSERT INTO t VALUES (1, 'one'), (2, 'two')");
        if (at % 2U == 0U) CHECK(server.db->checkpoint().ok());
        server.ok("INSERT INTO t VALUES (3, 'three')");
        const auto op = at % 3U == 0U ? fw::FaultOp::FSYNC : at % 3U == 1U ? fw::FaultOp::PWRITE : fw::FaultOp::ATOMIC_REPLACE;
        fs.inject_fault(op, 1U + at / 6U);
        const bool done = server.db->change_key().ok();
        fs.clear_faults();
        ++(done ? finished : stopped);
        server.restart(false);
        CHECK(server.ok("SELECT id FROM t").rows.size() == 3U);
        bool deleted = false;
        CHECK(server.db->change_key(nullptr, &deleted).ok() && deleted);
        server.ok("INSERT INTO t VALUES (4, 'four')");
        server.restart(false);
        CHECK(server.ok("SELECT id FROM t").rows.size() == 4U);
    }
    std::cout << stopped << " stopped, " << finished << " finished\n";
    CHECK(stopped > 10U && finished > 2U);
}

// A device protects the key store of a new database and of one that exists.
void protected_keys(Fixture &) {
    for (const bool from_start : {true, false}) {
        fw::FaultFileSystem fs;
        const auto device = std::make_shared<Device>();
        auto cfg = config(fs);
        if (from_start) cfg.keystore_protector = device;
        Server server(cfg, true);
        server.ok("CREATE TABLE t (id INTEGER PRIMARY KEY)");
        server.cfg.keystore_protector = device;
        server.restart();
        server.ok("INSERT INTO t VALUES (1)");
        CHECK(device->uses > 0);
        server.ok("ALTER DATABASE CHANGE KEY");
        server.restart(false);
        CHECK(server.ok("SELECT id FROM t").rows.size() == 1U);
        CHECK(server.db->close().ok());
        Database other;
        CHECK(other.open(config(fs)).detail == fw::StatusDetail::KEK_UNAVAILABLE);
        device->on = false;
        CHECK(other.open(server.cfg).detail == fw::StatusDetail::KEK_UNAVAILABLE);
        device->on = true;
        server.start();
        CHECK(server.db->protect_keystore(nullptr, {}).ok() && server.db->close().ok());
        CHECK(other.open(config(fs)).ok() && other.close().ok());
    }
}

// Checkpoints that start because of the memory for changes, while sessions write and read
void in_use(Fixture &) {
    fw::FaultFileSystem fs;
    auto cfg = config(fs);
    cfg.automatic_checkpoints = true;
    cfg.checkpoint_memory_bytes = 60000U;
    cfg.page_cache_bytes = 500000U;
    Server server(cfg, true);
    server.ok("CREATE TABLE t (id INTEGER PRIMARY KEY, v INTEGER, pad TEXT)");
    std::string insert = "INSERT INTO t VALUES ";
    for (int i = 0; i < 200; ++i) insert += (i == 0 ? "(" : ",(") + std::to_string(i) + ",100,'" + std::string(500, 'x') + "')";
    server.ok(insert);
    std::atomic<bool> stop{false};
    std::atomic<int> moved{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 3; ++t) {
        threads.emplace_back([&, t] {
            SqlSession session;
            CHECK(server.db->authenticate(kUser, kPassword, session).ok());
            sql::QueryResult result;
            for (int i = t; !stop; i += 7) {
                if (t == 2) {
                    CHECK(server.db->execute_sql(session, "SELECT sum(v), count(*) FROM t", result).ok());
                    CHECK(std::get<std::int64_t>(result.rows[0][0]) == 20000 && std::get<std::int64_t>(result.rows[0][1]) == 200);
                    continue;
                }
                const auto from = std::to_string(i % 200), to = std::to_string((i * 3 + 1) % 200);
                if (from == to) continue;
                const auto st = server.db->execute_sql(session, "UPDATE t SET v = v + CASE WHEN id = " + from + " THEN -1 ELSE 1 END WHERE id IN (" +
                                                                    from + "," + to + ")", result);
                if (st.ok()) ++moved;
                else CHECK(st.code == UGARIT_ERR_WRITE_BUSY || st.code == UGARIT_ERR_STALE_SNAPSHOT);
            }
        });
    }
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (server.db->stats().automatic_checkpoints < 5U && std::chrono::steady_clock::now() < end) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    stop = true;
    for (auto &thread : threads) thread.join();
    std::cout << moved << " changes, " << server.db->stats().automatic_checkpoints << " checkpoints\n";
    CHECK(server.db->stats().automatic_checkpoints >= 5U && server.db->stats().checkpoint_status == UGARIT_OK);
    server.restart(false);
    CHECK(std::get<std::int64_t>(server.ok("SELECT sum(v) FROM t").rows[0][0]) == 20000);
}

// More than a batch of the log holds, also with a rollback and a stop in the middle
void large_transaction(Fixture &f) {
    f.ok("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    f.ok("INSERT INTO t VALUES (-1, 'before')");
    const auto fill = [&] {
        for (int i = 0; i < 30; ++i) {
            std::string insert = "INSERT INTO t VALUES ";
            for (int j = 0; j < 10; ++j) insert += (j == 0 ? "(" : ",(") + std::to_string(i * 10 + j) + ",'" + std::string(100000U, 'v') + "')";
            f.ok(insert);
        }
    };
    f.ok("BEGIN");
    fill();
    f.ok("ROLLBACK");
    CHECK(f.number("SELECT count(*) FROM t") == 1);
    f.ok("BEGIN");
    fill();
    f.fs.inject_fault(fw::FaultOp::PWRITE, 3U); // In the second batch
    sql::QueryResult result;
    CHECK(!f.db.execute_sql(f.admin, "COMMIT", result).ok());
    f.fs.clear_faults();
    DatabaseConfig cfg;
    cfg.data_dir = "/audit";
    cfg.filesystem = &f.fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    f.admin = {};
    (void)f.db.close();
    f.fs.simulate_power_loss();
    CHECK(f.db.open(cfg).ok());
    CHECK(f.db.authenticate(kUser, kPassword, f.admin).ok());
    CHECK(f.number("SELECT count(*) FROM t") == 1);
    f.ok("BEGIN");
    fill();
    f.ok("COMMIT");
    CHECK(f.number("SELECT count(*) FROM t") == 301);
}

// A damaged page is named, never read as data, and stops a backup.
void damaged_page(Fixture &) {
    fw::FaultFileSystem fs;
    auto cfg = config(fs);
    Server server(cfg, true);
    for (const auto &statement : dbtest_statements()) server.ok(statement);
    CHECK(server.db->checkpoint().ok());
    CHECK(server.db->close().ok());
    std::unique_ptr<fw::FileHandle> file;
    CHECK(fs.open("/other/pages-1.dat", {.read = true, .write = true}, &file).ok());
    std::uint64_t size = 0;
    CHECK(file->file_size(&size).ok());
    std::size_t found = 0;
    for (std::uint64_t page = 1; page < size / fw::PAGE_BYTES; page += 7U) {
        std::uint8_t byte = 0;
        const auto at = page * fw::PAGE_BYTES + 100U;
        CHECK(file->pread(at, &byte, 1U).ok());
        byte ^= 4U;
        CHECK(file->pwrite(at, &byte, 1U).ok());
        Database db;
        fw::PassphraseKeyProvider key("a passphrase for the test", fw::UGARIT_PBKDF2_MIN_ITERATIONS);
        const auto opened = db.open(cfg);
        const auto backup = opened.ok() ? db.create_backup("/copy", &key, "kek", {}, nullptr) : opened;
        if (!backup.ok()) {
            CHECK(backup.code == UGARIT_ERR_CORRUPTION && backup.message.find("Page ") != std::string::npos);
            ++found;
        }
        if (opened.ok()) CHECK(db.close().ok());
        byte ^= 4U;
        CHECK(file->pwrite(at, &byte, 1U).ok());
    }
    CHECK(found > 5U);
    server.start();
    CHECK(all_rows(server).size() > 100U);
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"convert", convert}, {"convert_stopped", convert_stopped}, {"small_cache", small_cache},
                                 {"vacuum", vacuum}, {"by_itself", by_itself}, {"new_key", new_key}, {"new_key_stopped_1", [](Fixture &) { new_key_stopped(0U); }}, {"new_key_stopped_2", [](Fixture &) { new_key_stopped(1U); }}, {"protected_keys", protected_keys}, {"in_use", in_use}, {"large_transaction", large_transaction},
                                 {"damaged_page", damaged_page}});
}
