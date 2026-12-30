#include "ugarit/libugarit.h"
#include "ugarit/framework/crypto_openssl.h"
#include "ugaritscript/script.hpp"

#include <atomic>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <optional>
#include <string>
#include <string_view>

namespace {

struct SecretString {
    std::string value;
    void clear_now() noexcept {
        if (!value.empty()) {
            ugarit_crypto_cleanse(value.data(), value.size());
            value.clear();
            value.shrink_to_fit();
        }
    }
    ~SecretString() { clear_now(); }
};

bool parse_u32(std::string_view s, std::uint32_t &out) {
    if (s.empty()) return false;
    std::uint64_t v = 0;
    for (char ch : s) {
        if (ch < '0' || ch > '9') return false;
        v = v * 10ULL + static_cast<std::uint64_t>(ch - '0');
        if (v > UINT32_MAX) return false;
    }
    out = static_cast<std::uint32_t>(v);
    return true;
}

int usage() {
    std::cerr
        << "Usage: ugarit-cli --port <port> --ca <pem> --user <name> (--password-stdin | env UGARIT_PASSWORD) [options]\n"
        << "Options:\n"
        << "  --host <addr>       Server IP/hostname (default: 127.0.0.1). Several servers of a cluster: db1,db2:5433,db3\n"
        << "  --target <which>    main (default for several servers), standby, prefer-standby or any\n"
        << "  --cert <pem>        Optional client mTLS certificate\n"
        << "  --key <pem>         Optional client mTLS private key\n"
        << "  --alpn <proto>      ALPN protocol (default: ugarit-dbms-v1)\n"
        << "  --timeout-ms <n>    I/O timeout in ms (default: 30000)\n"
        << "  --sql <stmt>        Execute one SQL statement and exit (otherwise read lines from stdin)\n"
        << "  --create-user <name> [--admin]  Create a database user, or an administrator, and exit\n"
        << "  --change-password <name>        Give a database user a new password and exit\n"
        << "Ctrl+C stops the running statement.\n"
        << "The password of the new user is the next line of stdin, or env UGARIT_NEW_PASSWORD.\n";
    return 2;
}

void print_result(const ugarit_result_t *res) {
    const std::size_t cols = ugarit_result_column_count(res);
    const std::size_t rows = ugarit_result_row_count(res);
    if (cols == 0U) {
        std::cout << "OK affected_rows=" << ugarit_result_affected_rows(res) << '\n';
        return;
    }
    for (std::size_t c = 0; c < cols; ++c) {
        if (c > 0U) std::cout << '\t';
        const char *name = ugarit_result_column_name(res, c);
        std::cout << (name ? name : "");
    }
    std::cout << '\n';
    for (std::size_t r = 0; r < rows; ++r) {
        for (std::size_t c = 0; c < cols; ++c) {
            if (c > 0U) std::cout << '\t';
            const std::uint8_t vt = ugarit_result_value_type(res, r, c);
            if (vt == UGARIT_VAL_NULL) {
                std::cout << "NULL";
            } else if (vt == UGARIT_VAL_BOOL) {
                int v = 0;
                (void)ugarit_result_get_bool(res, r, c, &v);
                std::cout << (v ? "true" : "false");
            } else if (vt == UGARIT_VAL_INT64) {
                std::int64_t v = 0;
                (void)ugarit_result_get_int64(res, r, c, &v);
                std::cout << v;
            } else if (vt == UGARIT_VAL_DOUBLE) {
                double v = 0.0;
                (void)ugarit_result_get_double(res, r, c, &v);
                std::cout << v;
            } else if (vt == UGARIT_VAL_TEXT) {
                const char *txt = nullptr;
                std::size_t len = 0;
                (void)ugarit_result_get_text(res, r, c, &txt, &len);
                if (ugarit_result_column_type(res, c) == UGARIT_COL_BLOB) {
                    constexpr char digits[] = "0123456789abcdef";
                    std::cout << "\\x";
                    for (std::size_t i = 0; i < len; ++i) {
                        const auto byte = static_cast<unsigned char>(txt[i]);
                        std::cout << digits[byte >> 4U] << digits[byte & 15U];
                    }
                } else {
                    std::cout.write(txt, static_cast<std::streamsize>(len));
                }
            }
        }
        std::cout << '\n';
    }
}

bool report(const ugarit_client_t *client, ugarit_status_t st) {
    if (st == UGARIT_OK) return true;
    std::uint32_t detail = 0;
    char msg[513]{};
    (void)ugarit_client_last_error(client, &detail, msg, sizeof(msg));
    std::cerr << "SQL ERROR code=" << st << " detail=" << detail << " message=" << msg << '\n';
    return false;
}

bool read_line(std::string &out) {
    if (!std::getline(std::cin, out)) return false;
    if (!out.empty() && out.back() == '\r') out.pop_back();
    return true;
}

// Ctrl+C stops the running statement. Without one it ends the program.
std::atomic<ugarit_client_t *> running{nullptr};

extern "C" void interrupted(int) {
    ugarit_client_t *client = running;
    if (!client) std::_Exit(130);
    (void)ugarit_client_cancel(client);
    (void)std::signal(SIGINT, interrupted); // Windows forgets it
}

bool execute_one(ugarit_client_t *client, const std::string &sql) {
    ugarit_result_t *res = nullptr;
    running = client;
    const auto status = ugarit_client_execute(client, sql.data(), sql.size(), &res);
    running = nullptr;
    if (!report(client, status)) return false;
    print_result(res);
    ugarit_result_free(res);
    return true;
}

} // namespace

int main(int argc, char **argv) {
    std::string host = "127.0.0.1";
    std::string ca_file;
    std::string cert_file;
    std::string key_file;
    std::string user;
    std::string alpn;
    std::string single_sql;
    bool has_single_sql = false;
    bool password_stdin = false;
    std::string create_user;
    std::string change_password;
    bool new_admin = false;
    std::uint32_t port = 0;
    std::optional<ugarit_target_t> target;
    std::uint32_t timeout_ms = 30000U;

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        auto need_val = [&](std::string &dst) -> bool {
            if (i + 1 >= argc) return false;
            dst = argv[++i];
            return true;
        };
        if (arg == "--host") { if (!need_val(host)) return usage(); }
        else if (arg == "--port") {
            std::string tmp;
            if (!need_val(tmp) || !parse_u32(tmp, port) || port == 0U || port > UINT16_MAX) return usage();
        } else if (arg == "--target") {
            std::string which;
            if (!need_val(which)) return usage();
            if (which == "main") target = UGARIT_TARGET_MAIN;
            else if (which == "standby") target = UGARIT_TARGET_STANDBY;
            else if (which == "prefer-standby") target = UGARIT_TARGET_PREFER_STANDBY;
            else if (which == "any") target = UGARIT_TARGET_ANY;
            else return usage();
        } else if (arg == "--ca") { if (!need_val(ca_file)) return usage(); }
        else if (arg == "--cert") { if (!need_val(cert_file)) return usage(); }
        else if (arg == "--key") { if (!need_val(key_file)) return usage(); }
        else if (arg == "--user") { if (!need_val(user)) return usage(); }
        else if (arg == "--alpn") { if (!need_val(alpn)) return usage(); }
        else if (arg == "--timeout-ms") {
            std::string tmp;
            if (!need_val(tmp) || !parse_u32(tmp, timeout_ms)) return usage();
        } else if (arg == "--sql") {
            if (!need_val(single_sql)) return usage();
            has_single_sql = true;
        } else if (arg == "--create-user") {
            if (!need_val(create_user) || create_user.empty()) return usage();
        } else if (arg == "--change-password") {
            if (!need_val(change_password) || change_password.empty()) return usage();
        } else if (arg == "--admin") {
            new_admin = true;
        } else if (arg == "--password-stdin") {
            password_stdin = true;
        } else {
            return usage();
        }
    }

    if (port == 0U || ca_file.empty() || user.empty()) return usage();
    if (cert_file.empty() != key_file.empty()) return usage();
    const bool sets_password = !create_user.empty() || !change_password.empty();
    if (has_single_sql + !create_user.empty() + !change_password.empty() > 1) return usage();
    if (new_admin && create_user.empty()) return usage();

    SecretString password;
    if (password_stdin) {
        if (!read_line(password.value)) {
            std::cerr << "ERROR: failed to read password from stdin\n";
            return 2;
        }
    } else if (const char *env_pw = std::getenv("UGARIT_PASSWORD")) {
        password.value = env_pw;
    } else {
        return usage();
    }

    SecretString new_password;
    if (sets_password) {
        if (const char *env_pw = std::getenv("UGARIT_NEW_PASSWORD")) {
            new_password.value = env_pw;
        } else if (!read_line(new_password.value)) {
            std::cerr << "ERROR: failed to read the new password from stdin\n";
            return 2;
        }
    }

    ugarit_connect_options_t opts{};
    opts.host = host.c_str();
    opts.port = static_cast<std::uint16_t>(port);
    opts.ca_file = ca_file.c_str();
    opts.client_cert_file = cert_file.empty() ? nullptr : cert_file.c_str();
    opts.client_key_file = key_file.empty() ? nullptr : key_file.c_str();
    opts.username = user.c_str();
    opts.password = password.value.c_str();
    opts.alpn_protocol = alpn.empty() ? nullptr : alpn.c_str();
    opts.io_timeout_ms = timeout_ms;

    ugarit_client_t *client = nullptr;
    const ugarit_status_t cst = target ? ugarit_client_connect_target(&opts, *target, &client) : ugarit_client_connect(&opts, &client);
    password.clear_now();
    if (cst != UGARIT_OK || !client) {
        std::cerr << "CONNECT ERROR code=" << cst << '\n';
        return 1;
    }

    (void)std::signal(SIGINT, interrupted);
    bool ok = true;
    if (sets_password) {
        ok = report(client, create_user.empty()
            ? ugarit_client_change_password(client, change_password.c_str(), new_password.value.c_str())
            : ugarit_client_create_user(client, create_user.c_str(), new_password.value.c_str(), new_admin ? 1 : 0));
        new_password.clear_now();
        if (ok) std::cout << "OK\n";
    } else if (has_single_sql) {
        ok = execute_one(client, single_sql);
    } else {
        std::string line;
        while (std::getline(std::cin, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty() || line.starts_with("--")) continue;
            // Procedures and the like can have several lines.
            for (std::string more; ugarit::script::needs_more(line) && std::getline(std::cin, more);) {
                if (!more.empty() && more.back() == '\r') more.pop_back();
                line += '\n' + more;
            }
            if (!execute_one(client, line)) {
                ok = false;
                break;
            }
        }
    }

    ugarit_client_close(client);
    return ok ? 0 : 1;
}
