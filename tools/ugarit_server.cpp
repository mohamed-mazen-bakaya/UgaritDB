#include "ugarit/dbms/alerts.hpp"
#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/tls_server.hpp"
#include "ugarit/framework/config_file.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/secret_file.hpp"

#include "keystore_options.hpp"

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#include <aclapi.h>
#include <filesystem>
#else
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace fw = ugarit::framework;
using fw::installed_memory;
using fw::parse_u32;
using fw::read_password_file;
using fw::SecretString;
using ugarit::dbms::ClientCertificateMode;
using ugarit::dbms::Database;
using ugarit::dbms::DatabaseConfig;
using ugarit::dbms::SqlSession;
using ugarit::dbms::TlsServer;
using ugarit::dbms::TlsServerConfig;

namespace {

std::atomic<bool> g_stop_requested{false};

void handle_signal(int) {
    g_stop_requested.store(true, std::memory_order_relaxed);
}

#ifdef _WIN32
BOOL WINAPI handle_console_ctrl(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT || ctrl_type == CTRL_CLOSE_EVENT) {
        g_stop_requested.store(true, std::memory_order_relaxed);
        return TRUE;
    }
    return FALSE;
}
#endif

struct ServerOptions {
    std::string data_dir;
    std::string listen_addr = "127.0.0.1";
    std::string cert_file;
    std::string key_file;
    std::string client_ca;
    std::string admin_user;
    std::string dpapi_pw_file;
    std::string pw_file;
    std::string service_name = "UgaritDBMS";
    bool admin_pw_stdin = false;
    bool exit_on_eof = false;
    bool windows_service = false;
    std::uint32_t port = 0;
    std::uint32_t workers = 8;
    std::uint32_t rest_port = 0;   // 0 = no REST interface
    std::uint32_t max_clients = 0; // 0 = as many as the edition allows
    std::uint32_t shared_sessions = 0;
    std::uint32_t queue_cap = 16;
    std::uint32_t statement_timeout_s = 300;
    std::uint32_t statement_memory_mb = 1024;
    std::uint32_t memory_mb = 0; // 0 = a quarter of the installed memory
    std::uint32_t query_threads = 0; // 0 = one for each processor
    std::uint32_t temp_mb = 0;   // 0 = a quarter of the free disk space
    std::string temp_dir;
    std::vector<std::string> foreign_sources;
    std::string foreign_dir;
    bool onnx_models = false;
    std::string model_dir;
    std::string python;
    std::uint32_t python_memory_mb = 512U;
    std::uint32_t python_processes = 4U;
    std::string security_list;
    std::vector<std::string> accepted_problems;
    std::string cluster_name, cluster_listen, cluster_address, cluster_client_address, cluster_key_file;
    std::uint32_t cluster_keep_log_mb = 256;
    std::uint32_t cluster_check_hours = 24; // 0 = only on command
    bool cluster_share_queries = true;
    std::uint32_t cluster_share_from = 0; // 0 = the number of processors
    KeystoreOptions keystore;
    std::string backup_key_file;
    std::string backup_key_id = "backup";
    bool compress_backups = true;
    std::string archive_dir;
    std::uint32_t archive_interval_s = 60;
    std::string alert_url, alert_smtp, alert_from, alert_to, alert_user, alert_password_file, alert_ca;
    std::vector<std::string> alert_rules;
    bool alert_system_log = false;
    bool test_alerts = false;
    std::uint32_t alert_calm_s = 30;
    fw::KeyStoreProtection ks_mode = fw::KeyStoreProtection::AUTO;
    ClientCertificateMode cert_mode = ClientCertificateMode::none;
};

constexpr std::uint32_t least_memory_mb = 64;

// One amount for the whole server: half for the rows of statements, three eighths for pages
// of the database and one eighth for changes that a checkpoint has not written yet.
void share_memory(const ServerOptions &opts, DatabaseConfig &cfg) {
    constexpr std::uint64_t mib = 1024U * 1024U;
    std::uint64_t bytes = opts.memory_mb * mib;
    if (bytes == 0U) bytes = std::max<std::uint64_t>(installed_memory() / 4U, 512U * mib);
    bytes = std::min<std::uint64_t>(bytes, SIZE_MAX / 2U);
    cfg.statements_memory_bytes = static_cast<std::size_t>(bytes / 2U);
    cfg.page_cache_bytes = static_cast<std::size_t>(bytes / 8U * 3U);
    cfg.checkpoint_memory_bytes = static_cast<std::size_t>(bytes / 8U);
}

bool parse_protection(std::string_view s, fw::KeyStoreProtection &out) {
    if (s == "auto") { out = fw::KeyStoreProtection::AUTO; return true; }
    if (s == "dpapi") { out = fw::KeyStoreProtection::DPAPI_USER; return true; }
    if (s == "file0600") { out = fw::KeyStoreProtection::FILE_0600; return true; }
    return false;
}

bool parse_client_cert_mode(std::string_view s, ClientCertificateMode &out) {
    if (s == "none") { out = ClientCertificateMode::none; return true; }
    if (s == "optional") { out = ClientCertificateMode::optional; return true; }
    if (s == "required") { out = ClientCertificateMode::required; return true; }
    return false;
}

void add_names(std::string_view rest, std::vector<std::string> &out) {
    while (!rest.empty()) {
        const auto comma = std::min(rest.find(','), rest.size());
        if (const auto one = fw::trimmed(rest.substr(0, comma)); !one.empty()) out.emplace_back(one);
        rest.remove_prefix(std::min(comma + 1U, rest.size()));
    }
}

bool load_config_file(const std::string &path, ServerOptions &opts) {
    std::vector<fw::Setting> settings;
    if (const auto read = fw::read_config_file(path, settings); !read.ok()) {
        std::cerr << "ERROR: " << read.message << '\n';
        return false;
    }
    for (const auto &[key, val, line_no] : settings) {
        if (key == "data_dir") opts.data_dir = std::string(val);
        else if (key == "listen") opts.listen_addr = std::string(val);
        else if (key == "cert") opts.cert_file = std::string(val);
        else if (key == "key") opts.key_file = std::string(val);
        else if (key == "client_ca") opts.client_ca = std::string(val);
        else if (key == "admin_user") opts.admin_user = std::string(val);
        else if (key == "admin_password_dpapi_file") opts.dpapi_pw_file = std::string(val);
        else if (key == "admin_password_file") opts.pw_file = std::string(val);
        else if (key == "service_name") opts.service_name = std::string(val);
        else if (key == "backup_key_file") opts.backup_key_file = std::string(val);
        else if (key == "keystore_key_file") opts.keystore.key_file = std::string(val);
        else if (key == "keystore_pkcs11_uri") opts.keystore.pkcs11_uri = std::string(val);
        else if (key == "keystore_pkcs11_module_sha256") opts.keystore.pkcs11_module_sha256 = std::string(val);
        else if (key == "backup_key_id") opts.backup_key_id = std::string(val);
        else if (key == "backup_compression") {
            if (val != "zstd" && val != "off") {
                std::cerr << "ERROR: backup_compression is zstd or off\n";
                return false;
            }
            opts.compress_backups = val == "zstd";
        }
        else if (key == "archive_dir") opts.archive_dir = std::string(val);
        else if (key == "model_dir") opts.model_dir = std::string(val);
        else if (key == "python") opts.python = std::string(val);
        else if (key == "foreign_dir") opts.foreign_dir = std::string(val);
        else if (key == "foreign_sources") add_names(val, opts.foreign_sources);
        else if (key == "security_list") opts.security_list = std::string(val);
        else if (key == "security_accept") add_names(val, opts.accepted_problems);
        else if (key == "alert_url") opts.alert_url = std::string(val);
        else if (key == "alert_smtp") opts.alert_smtp = std::string(val);
        else if (key == "alert_from") opts.alert_from = std::string(val);
        else if (key == "alert_to") opts.alert_to = std::string(val);
        else if (key == "alert_user") opts.alert_user = std::string(val);
        else if (key == "alert_password_file") opts.alert_password_file = std::string(val);
        else if (key == "alert_ca") opts.alert_ca = std::string(val);
        else if (key == "alert_rule") opts.alert_rules.emplace_back(val);
        else if (key == "onnx_models") {
            if (val != "yes" && val != "no") {
                std::cerr << "ERROR: onnx_models in config line " << line_no << " must be yes or no\n";
                return false;
            }
            opts.onnx_models = val == "yes";
        }
        else if (key == "alert_system_log") {
            if (val != "yes" && val != "no") {
                std::cerr << "ERROR: alert_system_log in config line " << line_no << " must be yes or no\n";
                return false;
            }
            opts.alert_system_log = val == "yes";
        } else if (key == "alert_calm_seconds") {
            if (!parse_u32(val, opts.alert_calm_s)) {
                std::cerr << "ERROR: invalid alert_calm_seconds in config line " << line_no << '\n';
                return false;
            }
        }
        else if (key == "cluster_name") opts.cluster_name = std::string(val);
        else if (key == "cluster_listen") opts.cluster_listen = std::string(val);
        else if (key == "cluster_address") opts.cluster_address = std::string(val);
        else if (key == "cluster_client_address") opts.cluster_client_address = std::string(val);
        else if (key == "cluster_key_file") opts.cluster_key_file = std::string(val);
        else if (key == "cluster_keep_log_mb") {
            if (!parse_u32(val, opts.cluster_keep_log_mb)) {
                std::cerr << "ERROR: invalid cluster_keep_log_mb in config line " << line_no << '\n';
                return false;
            }
        }
        else if (key == "cluster_share_queries") {
            opts.cluster_share_queries = val != "off";
            opts.cluster_share_from = 0;
            if (val != "off" && val != "auto" && (!parse_u32(val, opts.cluster_share_from) || opts.cluster_share_from == 0U)) {
                std::cerr << "ERROR: cluster_share_queries is auto, off or a number from 1 on, in config line " << line_no << '\n';
                return false;
            }
        }
        else if (key == "cluster_check_hours") {
            if (!parse_u32(val, opts.cluster_check_hours) || opts.cluster_check_hours > 24U * 366U) {
                std::cerr << "ERROR: invalid cluster_check_hours in config line " << line_no << '\n';
                return false;
            }
        }
        else if (key == "archive_interval_seconds") {
            if (!parse_u32(val, opts.archive_interval_s) || opts.archive_interval_s == 0U) {
                std::cerr << "ERROR: invalid archive_interval_seconds in config line " << line_no << '\n';
                return false;
            }
        }
        else if (key == "port") {
            if (!parse_u32(val, opts.port) || opts.port > UINT16_MAX) {
                std::cerr << "ERROR: invalid port in config line " << line_no << '\n';
                return false;
            }
        } else if (key == "workers") {
            if (!parse_u32(val, opts.workers)) {
                std::cerr << "ERROR: invalid workers in config line " << line_no << '\n';
                return false;
            }
        } else if (key == "rest_port") {
            if (!parse_u32(val, opts.rest_port) || opts.rest_port > UINT16_MAX) {
                std::cerr << "ERROR: invalid rest_port in config line " << line_no << '\n';
                return false;
            }
        } else if (key == "max_clients") {
            if (!parse_u32(val, opts.max_clients)) {
                std::cerr << "ERROR: invalid max_clients in config line " << line_no << '\n';
                return false;
            }
        } else if (key == "shared_sessions") {
            if (!parse_u32(val, opts.shared_sessions)) {
                std::cerr << "ERROR: invalid shared_sessions in config line " << line_no << '\n';
                return false;
            }
        } else if (key == "queue") {
            if (!parse_u32(val, opts.queue_cap)) {
                std::cerr << "ERROR: invalid queue in config line " << line_no << '\n';
                return false;
            }
        } else if (key == "statement_timeout_seconds") {
            if (!parse_u32(val, opts.statement_timeout_s)) {
                std::cerr << "ERROR: invalid statement_timeout_seconds in config line " << line_no << '\n';
                return false;
            }
        } else if (key == "statement_memory_mb") {
            if (!parse_u32(val, opts.statement_memory_mb)) {
                std::cerr << "ERROR: invalid statement_memory_mb in config line " << line_no << '\n';
                return false;
            }
        } else if (key == "memory_mb") {
            if (!parse_u32(val, opts.memory_mb) || (opts.memory_mb != 0U && opts.memory_mb < least_memory_mb)) {
                std::cerr << "ERROR: invalid memory_mb in config line " << line_no << " (0, or at least " << least_memory_mb << ")\n";
                return false;
            }
        } else if (key == "python_memory_mb") {
            if (!parse_u32(val, opts.python_memory_mb)) {
                std::cerr << "ERROR: invalid python_memory_mb in config line " << line_no << '\n';
                return false;
            }
        } else if (key == "python_processes") {
            if (!parse_u32(val, opts.python_processes) || opts.python_processes == 0U || opts.python_processes > 1024U) {
                std::cerr << "ERROR: invalid python_processes in config line " << line_no << '\n';
                return false;
            }
        } else if (key == "query_threads") {
            if (!parse_u32(val, opts.query_threads) || opts.query_threads > 1024U) {
                std::cerr << "ERROR: invalid query_threads in config line " << line_no << '\n';
                return false;
            }
        } else if (key == "temp_mb") {
            if (!parse_u32(val, opts.temp_mb)) {
                std::cerr << "ERROR: invalid temp_mb in config line " << line_no << '\n';
                return false;
            }
        } else if (key == "temp_dir") {
            opts.temp_dir = std::string(val);
        } else if (key == "keystore_mode") {
            if (!parse_protection(val, opts.ks_mode)) {
                std::cerr << "ERROR: invalid keystore_mode in config line " << line_no << '\n';
                return false;
            }
        } else if (key == "client_cert_mode") {
            if (!parse_client_cert_mode(val, opts.cert_mode)) {
                std::cerr << "ERROR: invalid client_cert_mode in config line " << line_no << '\n';
                return false;
            }
        } else {
            std::cerr << "ERROR: unknown config key '" << key << "' on line " << line_no << '\n';
            return false;
        }
    }
    return true;
}

int usage() {
    std::cerr
        << "Usage: ugarit-server [--config <path>] --data-dir <dir> --cert <pem> --key <pem> --admin-user <u> (--admin-password-stdin | --admin-password-file <path> | --admin-password-dpapi-file <path>) [options]\n"
        << "Options:\n"
        << "  --config <path>                 Load key=value settings file\n"
        << "  --listen <ip>                   IPv4/IPv6 listen address (default: 127.0.0.1)\n"
        << "  --port <n>                      TCP port (default: 0 = ephemeral)\n"
        << "  --client-ca <pem>               Optional CA for client certificates\n"
        << "  --client-cert-mode none|optional|required\n"
        << "  --rest-port <port>              Port of the REST interface, HTTPS with JSON (default: 0, off)\n"
        << "  --workers <n>                   Threads that run statements (default: 8)\n"
        << "  --max-clients <n>               Most logged-in clients (default: as many as the edition allows)\n"
        << "  --shared-sessions <n>           Sessions that clients share for each transaction (default: 0, one for each client)\n"
        << "  --queue <n>                     Most clients that log in or wait for a session (default: 16)\n"
        << "  --statement-timeout-seconds <n> Longest run of one statement (default: 300, 0 = no limit)\n"
        << "  --statement-memory-mb <n>       Most memory for the rows of one statement (default: 1024, 0 = no limit)\n"
        << "  --memory-mb <n>                 Memory for data, changes and statements together (default: a quarter of the installed memory)\n"
        << "  --temp-dir <dir>                Encrypted temporary files of large statements (default: temp in the data folder)\n"
        << "  --query-threads <n>             Threads that large queries share (default: one for each processor)\n"
        << "  --temp-mb <n>                   Most space for them (default: a quarter of the free disk space)\n"
        << "  --backup-key-file <path>        Key for BACKUP DATABASE, from ugarit-admin backup create-key\n"
        << "  --archive-dir <dir>             Copy the log here, for restores to a point in time (needs a backup key)\n"
        << "  --keystore-mode auto|dpapi|file0600\n"
        << "  --keystore-key-file <path>      Encrypts the key store of the database with a key on another disk\n"
        << "  --keystore-pkcs11-uri <uri>     The same with a key in a PKCS#11 device: pkcs11:token=..;object=..?module-path=..&pin-source=file:..\n"
        << "  --keystore-pkcs11-module-sha256 <hex>  The SHA-256 of that module\n"
        << "  --admin-password-file <path>    Read mode-0600 owner-only admin password file (POSIX/systemd)\n"
        << "  --admin-password-dpapi-file <p> Read DPAPI-encrypted admin password file (Windows)\n"
        << "  --windows-service               Run as a Windows Service (requires DPAPI password file)\n"
        << "  --service-name <name>           Windows Service name (default: UgaritDBMS)\n"
        << "  --test-alerts                   Send one message to each receiver of alerts in the config file, and stop\n"
        << "  --exit-on-stdin-eof             Shut down cleanly when stdin closes\n";
    return 2;
}

fw::Status alert_channels(const ServerOptions &opts, std::vector<ugarit::dbms::AlertChannel> &out) {
    ugarit::dbms::AlertChannel channel;
    if (!opts.alert_url.empty()) {
        const auto st = ugarit::dbms::web_channel(opts.alert_url, opts.alert_ca, channel);
        if (!st.ok()) return st;
        out.push_back(channel);
    }
    if (!opts.alert_smtp.empty()) {
        SecretString password;
        if (!opts.alert_password_file.empty() && !read_password_file(opts.alert_password_file, password)) {
            return fw::Status::Error(UGARIT_ERR_IO, fw::StatusDetail::NONE, "alert_password_file cannot be read, or others can read it too");
        }
        const auto st = ugarit::dbms::mail_channel({opts.alert_smtp, opts.alert_user, password.value, opts.alert_from, opts.alert_to, opts.alert_ca}, channel);
        if (!st.ok()) return st;
        out.push_back(channel);
    }
    if (opts.alert_system_log) out.push_back(ugarit::dbms::system_log_channel());
    if (out.empty() && (!opts.alert_rules.empty() || opts.test_alerts)) {
        return fw::Status::Error(UGARIT_ERR_INVALID_ARG, fw::StatusDetail::NONE, "Alerts need alert_url, alert_smtp or alert_system_log");
    }
    return fw::Status::Ok();
}

int run_server(const ServerOptions &opts, const std::function<void(std::uint16_t)> &on_ready) {
    SecretString admin_pw;
    if (opts.admin_pw_stdin) {
        if (!std::getline(std::cin, admin_pw.value)) {
            std::cerr << "ERROR: failed to read admin password from stdin\n";
            return 2;
        }
        if (!admin_pw.value.empty() && admin_pw.value.back() == '\r') admin_pw.value.pop_back();
        if (admin_pw.value.empty()) {
            std::cerr << "ERROR: admin password must not be empty\n";
            return 2;
        }
    } else if (!opts.pw_file.empty()) {
#ifndef _WIN32
        if (!read_password_file(opts.pw_file, admin_pw)) {
            std::cerr << "ERROR: failed to read or verify mode-0600 admin password file\n";
            return 1;
        }
#else
        std::cerr << "ERROR: --admin-password-file is only supported on POSIX; use --admin-password-dpapi-file on Windows\n";
        return 2;
#endif
    } else {
#ifdef _WIN32
        if (!read_password_file(opts.dpapi_pw_file, admin_pw)) {
            std::cerr << "ERROR: failed to read or verify DPAPI admin password file\n";
            return 1;
        }
#else
        std::cerr << "ERROR: --admin-password-dpapi-file is only supported on Windows\n";
        return 2;
#endif
    }

    ugarit::dbms::AlertConfig alert_cfg;
    if (const auto ready = alert_channels(opts, alert_cfg.channels); !ready.ok()) {
        std::cerr << "ERROR: " << ready.message << '\n';
        return 2;
    }

    DatabaseConfig db_cfg;
    db_cfg.data_dir = opts.data_dir;
    db_cfg.keystore_protection = opts.ks_mode;
    db_cfg.statement_timeout = std::chrono::seconds(opts.statement_timeout_s);
    db_cfg.max_statement_memory_bytes = static_cast<std::size_t>(opts.statement_memory_mb) * 1024U * 1024U;
    share_memory(opts, db_cfg);
    if (!opts.keystore.provider(opts.data_dir, db_cfg.keystore_protector)) return 2;
    db_cfg.keystore_protector_id = KeystoreOptions::key_id;
    db_cfg.query_threads = opts.query_threads;
    db_cfg.temp_dir = opts.temp_dir;
    db_cfg.foreign_sources = opts.foreign_sources;
    db_cfg.foreign_dir = opts.foreign_dir;
    db_cfg.onnx_models = opts.onnx_models;
    db_cfg.model_dir = opts.model_dir;
    db_cfg.python = opts.python;
    db_cfg.python_memory_bytes = static_cast<std::size_t>(opts.python_memory_mb) * 1024U * 1024U;
    db_cfg.python_processes = opts.python_processes;
    db_cfg.security_list = opts.security_list;
    db_cfg.accepted_problems = opts.accepted_problems;
    db_cfg.max_temp_bytes = static_cast<std::uint64_t>(opts.temp_mb) * 1024U * 1024U;
    if (!opts.backup_key_file.empty()) {
        auto keys = std::make_shared<fw::KekFileKeyProvider>(opts.backup_key_file, opts.data_dir);
        // A key that cannot be read is noticed now and not when the backup is needed.
        std::vector<std::uint8_t> wrapped;
        const auto readable = keys->wrap_key(opts.backup_key_id, std::vector<std::uint8_t>(32U), &wrapped);
        if (!readable.ok()) {
            std::cerr << "ERROR: backup_key_file: " << readable.message << '\n';
            return 1;
        }
        db_cfg.backup_keys = std::move(keys);
        db_cfg.backup_key_id = opts.backup_key_id;
        db_cfg.compress_backups = opts.compress_backups;
    }
    db_cfg.archive_dir = opts.archive_dir;
    db_cfg.archive_interval = std::chrono::seconds(opts.archive_interval_s);
    if (!opts.cluster_name.empty()) {
        if (opts.cluster_listen.empty() || opts.cluster_key_file.empty()) {
            std::cerr << "ERROR: a cluster needs cluster_name, cluster_listen and cluster_key_file\n";
            return 2;
        }
        auto &cluster = db_cfg.cluster.emplace();
        cluster.name = opts.cluster_name;
        cluster.listen = opts.cluster_listen;
        cluster.address = opts.cluster_address.empty() ? opts.cluster_listen : opts.cluster_address;
        cluster.client_address = opts.cluster_client_address;
        cluster.key_file = opts.cluster_key_file;
        cluster.keep_log_bytes = static_cast<std::uint64_t>(opts.cluster_keep_log_mb) * 1024U * 1024U;
        cluster.check_interval = std::chrono::hours(opts.cluster_check_hours);
        cluster.share_queries = opts.cluster_share_queries;
        cluster.share_from = opts.cluster_share_from;
    }
    Database db;
    auto st = db.open(db_cfg);
    if (!st.ok()) {
        admin_pw.clear_now();
        std::cerr << "OPEN ERROR code=" << st.code << " message=" << st.message << '\n';
        return 1;
    }

    SqlSession admin_session;
    st = db.authenticate(opts.admin_user, admin_pw.value, admin_session);
    // A new server gets the users with the other data.
    bool waits = false;
    while (!st.ok() && db_cfg.cluster && !g_stop_requested.load(std::memory_order_relaxed)) {
        const auto list = db.cluster_servers();
        const bool complete = std::any_of(list.begin(), list.end(), [&](const auto &s) { return s.name == opts.cluster_name && s.state == "ready"; });
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        st = db.authenticate(opts.admin_user, admin_pw.value, admin_session);
        if (st.ok() || complete) break;
        if (!std::exchange(waits, true) && on_ready) on_ready(0U);
    }
    admin_pw.clear_now();
    if (!st.ok()) {
        std::cerr << "AUTH ERROR code=" << st.code << " message=" << st.message << '\n';
        (void)db.close();
        return 1;
    }

    TlsServerConfig srv_cfg;
    srv_cfg.certificate_file = opts.cert_file;
    srv_cfg.private_key_file = opts.key_file;
    srv_cfg.port = static_cast<std::uint16_t>(opts.port);
    srv_cfg.connection_workers = opts.workers;
    srv_cfg.max_clients = opts.max_clients;
    srv_cfg.shared_sessions = opts.shared_sessions;
    srv_cfg.queued_connections = opts.queue_cap;
    srv_cfg.client_certificates = opts.cert_mode;
    srv_cfg.client_ca_file = opts.client_ca;

    TlsServer server;
    st = server.start(db, admin_session, srv_cfg, opts.listen_addr);
    if (!st.ok()) {
        std::cerr << "SERVER ERROR code=" << st.code << " message=" << st.message << '\n';
        (void)db.close();
        return 1;
    }

    TlsServer rest_server;
    if (opts.rest_port != 0U) {
        auto rest_cfg = srv_cfg;
        rest_cfg.port = static_cast<std::uint16_t>(opts.rest_port);
        rest_cfg.shared_sessions = 0U;
        rest_cfg.rest = true;
        st = rest_server.start(db, admin_session, rest_cfg, opts.listen_addr);
        if (!st.ok()) {
            std::cerr << "SERVER ERROR of the REST interface code=" << st.code << " message=" << st.message << '\n';
            server.stop();
            (void)db.close();
            return 1;
        }
    }

    ugarit::dbms::AlertManager alerts;
    if (!alert_cfg.channels.empty()) {
        alert_cfg.rules = opts.alert_rules;
        alert_cfg.data_dir = opts.data_dir;
        alert_cfg.state_file = opts.data_dir + "/alerts.state";
        alert_cfg.calm = std::chrono::seconds(opts.alert_calm_s);
        st = alerts.start(db, std::move(alert_cfg));
        if (!st.ok()) {
            std::cerr << "ERROR: " << st.message << '\n';
            rest_server.stop();
            server.stop();
            (void)db.close();
            return 2;
        }
    }

    if (on_ready) {
        on_ready(server.port());
    }

    if (opts.exit_on_eof && !opts.windows_service) {
#ifdef _WIN32
        HANDLE h_in = GetStdHandle(STD_INPUT_HANDLE);
        const DWORD ftype = (h_in != INVALID_HANDLE_VALUE && h_in != nullptr) ? GetFileType(h_in) : FILE_TYPE_UNKNOWN;
        while (!g_stop_requested.load(std::memory_order_relaxed)) {
            if (ftype == FILE_TYPE_PIPE) {
                DWORD avail = 0;
                if (!PeekNamedPipe(h_in, nullptr, 0, nullptr, &avail, nullptr)) {
                    break;
                }
                if (avail > 0) {
                    char sink[256];
                    DWORD got = 0;
                    if (!ReadFile(h_in, sink, sizeof(sink), &got, nullptr) || got == 0) {
                        break;
                    }
                    continue;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
#else
        while (!g_stop_requested.load(std::memory_order_relaxed)) {
            pollfd pfd{STDIN_FILENO, POLLIN, 0};
            const int prc = ::poll(&pfd, 1, 50);
            if (prc > 0) {
                if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) {
                    break;
                }
                if (pfd.revents & POLLIN) {
                    char sink[256];
                    const ssize_t got = ::read(STDIN_FILENO, sink, sizeof(sink));
                    if (got == 0) {
                        break;
                    }
                }
            }
        }
#endif
    } else {
        while (!g_stop_requested.load(std::memory_order_relaxed)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }

    alerts.stop();
    rest_server.stop();
    server.stop();
    st = db.close();
    if (!st.ok()) {
        std::cerr << "CLOSE ERROR code=" << st.code << " message=" << st.message << '\n';
        return 1;
    }
    return 0;
}

#ifdef _WIN32
const ServerOptions *g_service_opts = nullptr;
SERVICE_STATUS_HANDLE g_svc_status_handle = nullptr;
SERVICE_STATUS g_svc_status{};

void set_service_state(DWORD state, DWORD exit_code, DWORD wait_hint_ms) noexcept {
    if (!g_svc_status_handle) return;
    g_svc_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svc_status.dwCurrentState = state;
    g_svc_status.dwWin32ExitCode = exit_code;
    g_svc_status.dwWaitHint = wait_hint_ms;
    g_svc_status.dwControlsAccepted = (state == SERVICE_RUNNING)
                                          ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
                                          : 0;
    SetServiceStatus(g_svc_status_handle, &g_svc_status);
}

DWORD WINAPI service_ctrl_handler(DWORD control, DWORD, LPVOID, LPVOID) noexcept {
    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        g_stop_requested.store(true, std::memory_order_relaxed);
        set_service_state(SERVICE_STOP_PENDING, NO_ERROR, 15000);
        return NO_ERROR;
    }
    if (control == SERVICE_CONTROL_INTERROGATE) {
        return NO_ERROR;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

void WINAPI service_main(DWORD, LPWSTR *) {
    if (!g_service_opts) return;
    const std::wstring wname(g_service_opts->service_name.begin(), g_service_opts->service_name.end());
    g_svc_status_handle = RegisterServiceCtrlHandlerExW(wname.c_str(), service_ctrl_handler, nullptr);
    if (!g_svc_status_handle) return;
    set_service_state(SERVICE_START_PENDING, NO_ERROR, 10000);
    const int rc = run_server(*g_service_opts, [](std::uint16_t) {
        set_service_state(SERVICE_RUNNING, NO_ERROR, 0);
    });
    set_service_state(SERVICE_STOPPED, rc == 0 ? NO_ERROR : ERROR_SERVICE_SPECIFIC_ERROR, 0);
}
#endif

} // namespace

int main(int argc, char **argv) {
    ServerOptions opts;
    std::string config_path;

    for (int i = 1; i < argc; ++i) {
        if (std::string_view(argv[i]) == "--config") {
            if (i + 1 >= argc) return usage();
            config_path = argv[++i];
        }
    }
    if (!config_path.empty() && !load_config_file(config_path, opts)) {
        return 2;
    }

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        auto need_val = [&](std::string &dst) -> bool {
            if (i + 1 >= argc) return false;
            dst = argv[++i];
            return true;
        };
        if (arg == "--config") { std::string ignored; if (!need_val(ignored)) return usage(); }
        else if (arg == "--data-dir") { if (!need_val(opts.data_dir)) return usage(); }
        else if (arg == "--listen") { if (!need_val(opts.listen_addr)) return usage(); }
        else if (arg == "--cert") { if (!need_val(opts.cert_file)) return usage(); }
        else if (arg == "--key") { if (!need_val(opts.key_file)) return usage(); }
        else if (arg == "--client-ca") { if (!need_val(opts.client_ca)) return usage(); }
        else if (arg == "--admin-user") { if (!need_val(opts.admin_user)) return usage(); }
        else if (arg == "--admin-password-file") { if (!need_val(opts.pw_file)) return usage(); }
        else if (arg == "--admin-password-dpapi-file") { if (!need_val(opts.dpapi_pw_file)) return usage(); }
        else if (arg == "--service-name") { if (!need_val(opts.service_name)) return usage(); }
        else if (arg == "--admin-password-stdin") { opts.admin_pw_stdin = true; }
        else if (arg == "--exit-on-stdin-eof") { opts.exit_on_eof = true; }
        else if (arg == "--test-alerts") { opts.test_alerts = true; }
        else if (arg == "--windows-service") { opts.windows_service = true; }
        else if (arg == "--port") {
            std::string tmp;
            if (!need_val(tmp) || !parse_u32(tmp, opts.port) || opts.port > UINT16_MAX) return usage();
        } else if (arg == "--rest-port") {
            std::string tmp;
            if (!need_val(tmp) || !parse_u32(tmp, opts.rest_port) || opts.rest_port > UINT16_MAX) return usage();
        } else if (arg == "--max-clients") {
            std::string tmp;
            if (!need_val(tmp) || !parse_u32(tmp, opts.max_clients)) return usage();
        } else if (arg == "--shared-sessions") {
            std::string tmp;
            if (!need_val(tmp) || !parse_u32(tmp, opts.shared_sessions)) return usage();
        } else if (arg == "--workers") {
            std::string tmp;
            if (!need_val(tmp) || !parse_u32(tmp, opts.workers)) return usage();
        } else if (arg == "--queue") {
            std::string tmp;
            if (!need_val(tmp) || !parse_u32(tmp, opts.queue_cap)) return usage();
        } else if (arg == "--statement-timeout-seconds") {
            std::string tmp;
            if (!need_val(tmp) || !parse_u32(tmp, opts.statement_timeout_s)) return usage();
        } else if (arg == "--statement-memory-mb") {
            std::string tmp;
            if (!need_val(tmp) || !parse_u32(tmp, opts.statement_memory_mb)) return usage();
        } else if (arg == "--memory-mb") {
            std::string tmp;
            if (!need_val(tmp) || !parse_u32(tmp, opts.memory_mb) || (opts.memory_mb != 0U && opts.memory_mb < least_memory_mb)) return usage();
        } else if (arg == "--query-threads") {
            std::string tmp;
            if (!need_val(tmp) || !parse_u32(tmp, opts.query_threads) || opts.query_threads > 1024U) return usage();
        } else if (arg == "--temp-mb") {
            std::string tmp;
            if (!need_val(tmp) || !parse_u32(tmp, opts.temp_mb)) return usage();
        } else if (arg == "--temp-dir") {
            if (!need_val(opts.temp_dir)) return usage();
        } else if (arg == "--keystore-key-file") {
            if (!need_val(opts.keystore.key_file)) return usage();
        } else if (arg == "--keystore-pkcs11-uri") {
            if (!need_val(opts.keystore.pkcs11_uri)) return usage();
        } else if (arg == "--keystore-pkcs11-module-sha256") {
            if (!need_val(opts.keystore.pkcs11_module_sha256)) return usage();
        } else if (arg == "--backup-key-file") {
            if (!need_val(opts.backup_key_file)) return usage();
        } else if (arg == "--archive-dir") {
            if (!need_val(opts.archive_dir)) return usage();
        } else if (arg == "--keystore-mode") {
            std::string tmp;
            if (!need_val(tmp) || !parse_protection(tmp, opts.ks_mode)) return usage();
        } else if (arg == "--client-cert-mode") {
            std::string tmp;
            if (!need_val(tmp) || !parse_client_cert_mode(tmp, opts.cert_mode)) return usage();
        } else {
            return usage();
        }
    }

    if (opts.test_alerts) {
        std::vector<ugarit::dbms::AlertChannel> channels;
        auto st = alert_channels(opts, channels);
        if (st.ok()) st = ugarit::dbms::AlertManager::test(channels);
        if (!st.ok()) {
            std::cerr << "ERROR: " << st.message << '\n';
            return 1;
        }
        std::cout << "Sent\n";
        return 0;
    }

    if (opts.data_dir.empty() || opts.cert_file.empty() || opts.key_file.empty() || opts.admin_user.empty()) {
        return usage();
    }
    const int pw_sources = (opts.admin_pw_stdin ? 1 : 0) +
                           (!opts.dpapi_pw_file.empty() ? 1 : 0) +
                           (!opts.pw_file.empty() ? 1 : 0);
    if (pw_sources != 1) {
        return usage();
    }
    const auto most = ugarit::dbms::TlsServer::session_limit();
    if (opts.workers == 0U || opts.workers > most || opts.max_clients > most || opts.shared_sessions > most || opts.queue_cap == 0U || opts.queue_cap > 256U) {
        return usage();
    }
    if (opts.cert_mode != ClientCertificateMode::none && opts.client_ca.empty()) {
        return usage();
    }
    if (opts.windows_service) {
        if (opts.dpapi_pw_file.empty() || opts.service_name.empty()) {
            std::cerr << "ERROR: --windows-service requires --admin-password-dpapi-file and --service-name\n";
            return 2;
        }
#ifdef _WIN32
        g_service_opts = &opts;
        std::wstring wname(opts.service_name.begin(), opts.service_name.end());
        SERVICE_TABLE_ENTRYW table[] = {
            {wname.data(), service_main},
            {nullptr, nullptr},
        };
        if (!StartServiceCtrlDispatcherW(table)) {
            std::cerr << "ERROR: StartServiceCtrlDispatcherW failed (err=" << GetLastError() << ")\n";
            return 1;
        }
        return 0;
#else
        std::cerr << "ERROR: --windows-service is only supported on Windows\n";
        return 2;
#endif
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);
#ifdef _WIN32
    SetConsoleCtrlHandler(handle_console_ctrl, TRUE);
#endif

    return run_server(opts, [](std::uint16_t bound_port) {
        if (bound_port == 0U) std::cout << "WAITING for the data of the cluster" << std::endl;
        else std::cout << "READY " << bound_port << std::endl;
    });
}
