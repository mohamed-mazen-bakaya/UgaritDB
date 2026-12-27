// N7: alerts when the health of the database gets worse, and one when it is good again
#include "audit_fixture.hpp"
#include "ugarit/dbms/alerts.hpp"

#include <chrono>
#include <filesystem>
#include <memory>
#include <mutex>
#include <thread>

namespace {

using namespace std::chrono_literals;
using ugarit::dbms::AlertChannel;
using ugarit::dbms::AlertConfig;
using ugarit::dbms::AlertManager;
using ugarit::dbms::AlertMessage;

// A receiver that remembers
struct Inbox {
    std::mutex mutex;
    std::vector<AlertMessage> got;
    int failures = 0; // So many messages are refused first.

    AlertChannel channel(const std::string &name = "inbox") {
        return {name, [this](const AlertMessage &message) {
                    const std::lock_guard lock(mutex);
                    if (failures > 0) {
                        --failures;
                        return fw::Status::Error(UGARIT_ERR_IO, fw::StatusDetail::NONE, "no");
                    }
                    got.push_back(message);
                    return fw::Status::Ok();
                }};
    }
    std::size_t size() {
        const std::lock_guard lock(mutex);
        return got.size();
    }
    // These messages and, after some time, no others
    void expect(const std::vector<std::pair<std::string, bool>> &wanted) {
        for (int i = 0; i < 500 && size() < wanted.size(); ++i) std::this_thread::sleep_for(20ms);
        std::this_thread::sleep_for(400ms);
        const std::lock_guard lock(mutex);
        for (const auto &one : got) std::cout << (one.over ? "over  " : "alert ") << one.name << ": " << one.text << '\n';
        CHECK(got.size() == wanted.size());
        for (std::size_t i = 0; i < wanted.size(); ++i) CHECK((got[i].name == wanted[i].first && got[i].over == wanted[i].second && !got[i].text.empty() && got[i].time > 0));
        got.clear();
    }
};

struct StateFile {
    std::filesystem::path path = std::filesystem::temp_directory_path() / ("ugarit-alerts-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    ~StateFile() {
        std::error_code ignored;
        std::filesystem::remove(path, ignored);
    }
};

AlertConfig quick(std::vector<AlertChannel> channels) {
    AlertConfig config;
    config.channels = std::move(channels);
    config.data_dir = ".";
    config.interval = 20ms;
    config.calm = 100ms;
    config.retry = 20ms;
    return config;
}

DatabaseConfig database(Fixture &f) {
    DatabaseConfig config;
    config.data_dir = "/audit";
    config.filesystem = &f.fs;
    config.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    return config;
}

std::shared_ptr<fw::KeyProvider> backup_keys() {
    return std::make_shared<fw::PassphraseKeyProvider>("Backup-Passphrase-2026!", fw::UGARIT_PBKDF2_MIN_ITERATIONS);
}

void full_disk(Fixture &f) {
    Inbox inbox;
    StateFile state;
    auto config = quick({inbox.channel()});
    config.state_file = state.path.string();
    AlertManager alerts;
    CHECK(alerts.start(f.db, config).ok());
    f.ok("CREATE TABLE t (id BIGINT PRIMARY KEY, body TEXT)");
    inbox.expect({});
    f.fs.inject_fault(fw::FaultOp::PWRITE, 1, UGARIT_ERR_IO, true); // What a full disk answers
    sql::QueryResult result;
    for (int i = 0; i < 3; ++i) (void)f.db.execute_sql(f.admin, "INSERT INTO t VALUES (" + std::to_string(i) + ", '" + std::string(100000, 'x') + "')", result);
    CHECK(f.db.stats().is_poisoned);
    CHECK(!f.db.checkpoint().ok());
    // The log, the storage and the checkpoint have the same reason.
    inbox.expect({{"storage", false}});
    alerts.stop();
    // The database starts again, and with room on the disk the alert is over.
    (void)f.db.close();
    f.fs.clear_faults();
    CHECK(f.db.open(database(f)).ok());
    CHECK(alerts.start(f.db, config).ok());
    inbox.expect({{"storage", true}});
    alerts.stop();
}

void full_log(Fixture &f) {
    CHECK(f.db.close().ok());
    auto small = database(f);
    small.automatic_checkpoints = false;
    small.automatic_reclamation = true;
    small.wal_config.wal_segment_size_bytes = 16U * 1024U;
    small.checkpoint_interval = 100ms;
    small.max_log_bytes = 64U * 1024U;
    CHECK(f.db.open(small).ok());
    CHECK(f.db.authenticate("operator", "OperatorPass-2026!", f.admin).ok());
    Inbox inbox;
    AlertManager alerts;
    CHECK(alerts.start(f.db, quick({inbox.channel()})).ok());
    f.ok("CREATE ROW TABLE t (id BIGINT PRIMARY KEY, body TEXT)");
    fw::Status status;
    sql::QueryResult result;
    for (int i = 0; i < 2000 && status.ok(); ++i) status = f.db.execute_sql(f.admin, "INSERT INTO t VALUES (" + std::to_string(i) + ", '" + std::string(5000, 'x') + "')", result);
    CHECK(status.code == UGARIT_ERR_LIMIT_EXCEEDED);
    inbox.expect({{"storage", false}});
    CHECK(f.db.checkpoint().ok());
    inbox.expect({{"storage", true}});
    alerts.stop();
}

void failed_backup(Fixture &f) {
    Inbox inbox;
    AlertManager alerts;
    CHECK(alerts.start(f.db, quick({inbox.channel()})).ok());
    sql::QueryResult result;
    for (int i = 0; i < 3; ++i) CHECK(!f.db.execute_sql(f.admin, "BACKUP DATABASE TO '/backup'", result).ok()); // Without a key
    inbox.expect({{"backup", false}});
    const auto keys = backup_keys();
    CHECK(!f.db.create_backup("/audit/inside", keys.get(), "backup", {}, nullptr).ok());
    inbox.expect({});
    fw::BackupManifest manifest;
    CHECK(f.db.create_backup("/backup", keys.get(), "backup", {}, &manifest).ok());
    inbox.expect({{"backup", true}});
    // Whoever may not make backups causes no alert.
    CHECK(f.db.execute_sql(f.admin, "CREATE USER app", result, "UserPass-2026!").ok());
    SqlSession app;
    CHECK(f.db.authenticate("app", "UserPass-2026!", app).ok());
    CHECK(!f.db.execute_sql(app, "BACKUP DATABASE TO '/other'", result).ok());
    inbox.expect({});
    alerts.stop();
}

void restart(Fixture &f) {
    Inbox first, second;
    second.failures = 1'000'000;
    StateFile state;
    auto config = quick({first.channel("first"), second.channel("second")});
    config.state_file = state.path.string();
    sql::QueryResult result;
    CHECK(!f.db.execute_sql(f.admin, "BACKUP DATABASE TO '/backup'", result).ok());
    {
        AlertManager alerts;
        CHECK(alerts.start(f.db, config).ok());
        CHECK(!alerts.start(f.db, config).ok());
        first.expect({{"backup", false}});
    }
    // Who knows it already hears nothing again. The other gets it now, and the end comes after it.
    second.failures = 3;
    {
        AlertManager alerts;
        CHECK(alerts.start(f.db, config).ok());
        second.expect({{"backup", false}});
        first.expect({});
    }
    const auto size = std::filesystem::file_size(state.path);
    CHECK(f.db.close().ok());
    CHECK(f.db.open(database(f)).ok());
    {
        // Nobody knows now how the last backup ended, so it is not over.
        AlertManager alerts;
        CHECK(alerts.start(f.db, config).ok());
        first.expect({});
        const auto keys = backup_keys();
        fw::BackupManifest manifest;
        CHECK(f.db.create_backup("/backup", keys.get(), "backup", {}, &manifest).ok());
        first.expect({{"backup", true}});
        second.expect({{"backup", true}});
    }
    CHECK(std::filesystem::file_size(state.path) == size);
    {
        AlertManager alerts;
        CHECK(alerts.start(f.db, config).ok());
        first.expect({});
    }
}

void rules(Fixture &f) {
    Inbox inbox;
    AlertManager alerts;
    for (const char *wrong : {"", "disk_free_mb", "disk_free_mb = 3", "disk_free_mb < x", "disk_free_mb < 1 for", "disk_free_mb < 1 for x", "disk_free_mb < 1 for -1",
                              "unknown < 1", "disk_free_mb < nan", "disk_free_mb < 1 2"}) {
        auto config = quick({inbox.channel()});
        config.rules = {wrong};
        const auto status = alerts.start(f.db, config);
        CHECK(status.code == UGARIT_ERR_INVALID_ARG);
    }
    auto config = quick({inbox.channel()});
    config.rules = {"errors_total>=3", "disk_free_mb > 0 for 1000", "errors_total_per_minute > 4", "pages.cache_hit_percent < 0", "disk_free_mb < 1"};
    CHECK(alerts.start(f.db, config).ok());
    for (int i = 0; i < 2; ++i) f.refused("SELECT nothing FROM nowhere");
    inbox.expect({});
    f.refused("SELECT nothing FROM nowhere");
    inbox.expect({{"errors_total >= 3", false}});
    for (int i = 0; i < 2; ++i) f.refused("SELECT nothing FROM nowhere");
    inbox.expect({{"errors_total_per_minute > 4", false}});
    alerts.stop();
}

void channels(Fixture &) {
    AlertChannel out;
    for (const char *url : {"", "ftp://x", "http://example.com/x", "https://", "https://a b/", "https://user@host/", "https://host:0/", "https://host:99999/", "https://host:x/", "https://[::1/",
                            "https://host/\r\nX: 1"}) {
        CHECK(!ugarit::dbms::web_channel(url, "", out).ok());
    }
    for (const char *url : {"https://example.com", "https://example.com:8443/a?b=c", "https://[::1]:1/", "http://localhost:80/", "http://127.0.0.1/x"}) {
        CHECK(ugarit::dbms::web_channel(url, "", out).ok());
    }
    const auto mail = [&](const std::string &server, const std::string &from, const std::string &to) { return ugarit::dbms::mail_channel({server, "", "", from, to, ""}, out).ok(); };
    CHECK(mail("smtps://mail.example.com", "db@example.com", "a@example.com, b@example.com"));
    CHECK(mail("smtp://mail.example.com:587", "db@example.com", "a@example.com"));
    CHECK(!mail("mail.example.com", "db@example.com", "a@example.com"));
    CHECK(!mail("smtps://mail.example.com/x", "db@example.com", "a@example.com"));
    CHECK(!mail("smtps://mail.example.com", "", "a@example.com"));
    CHECK(!mail("smtps://mail.example.com", "db@example.com", ""));
    CHECK(!mail("smtps://mail.example.com", "db@example.com", "a@example.com>\r\nRCPT TO:<b@example.com"));
    CHECK(!mail("smtps://mail.example.com", "db@example.com", "a@example.com,"));
    // Nobody listens at this port, and the answer comes soon.
    CHECK(ugarit::dbms::web_channel("http://127.0.0.1:1/", "", out).ok());
    const auto start = std::chrono::steady_clock::now();
    CHECK(!AlertManager::test({out}).ok());
    CHECK(std::chrono::steady_clock::now() - start < 15s);
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"full_disk", full_disk}, {"full_log", full_log}, {"failed_backup", failed_backup}, {"restart", restart}, {"rules", rules}, {"channels", channels}});
}
