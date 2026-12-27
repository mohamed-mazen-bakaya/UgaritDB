#pragma once

// Messages when the health of a database gets worse, and when it is good again

#include "ugarit/dbms/database.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms {

struct AlertMessage {
    std::string name;     // Of the cause: storage, backup, ..., or the text of a rule
    bool over = false;    // It is good again.
    std::string text;     // For people
    std::string host;
    std::int64_t time = 0; // In seconds since 1970: when it began, or ended
};

struct AlertChannel {
    std::string name;
    std::function<framework::Status(const AlertMessage &)> send;
};

// Posts JSON to an https address. Plain http is only for this computer.
// ca_file: certificates to trust instead of those of the system
[[nodiscard]] framework::Status web_channel(const std::string &url, const std::string &ca_file, AlertChannel &out);

struct MailAccount {
    std::string server; // smtps://host:465, or smtp://host:587 which must offer STARTTLS except on this computer
    std::string user, password; // Without a user there is no login.
    std::string from;
    std::string to;     // Addresses with commas between them
    std::string ca_file;
};
[[nodiscard]] framework::Status mail_channel(const MailAccount &account, AlertChannel &out);

// syslog, or the event log of Windows
[[nodiscard]] AlertChannel system_log_channel();

struct AlertConfig {
    // Every part of SHOW HEALTH that is not OK is an alert. Rules add their own, such as
    // "disk_free_mb < 1024", "errors_total_per_minute > 100" or "pages.cache_hit_percent < 50 for 600".
    std::vector<std::string> rules;
    std::vector<AlertChannel> channels;
    std::string data_dir;   // For disk_free_mb
    // Remembers what is wrong and who knows it, so that a restart sends nothing twice. Its size
    // stays the same, because it also has to work when the disk is full.
    std::string state_file;
    std::chrono::milliseconds interval{5000};
    std::chrono::milliseconds calm{30000}; // So long it must be good before the alert is over.
    std::chrono::milliseconds retry{5000}; // After a channel failed. Doubles up to 64 times as long.
};

class AlertManager {
public:
    AlertManager();
    ~AlertManager();
    AlertManager(const AlertManager &) = delete;
    AlertManager &operator=(const AlertManager &) = delete;

    // The database must stay open until stop.
    [[nodiscard]] framework::Status start(const Database &db, AlertConfig config);
    void stop();

    // One message to each channel, to try the configuration
    [[nodiscard]] static framework::Status test(const std::vector<AlertChannel> &channels);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace ugarit::dbms
