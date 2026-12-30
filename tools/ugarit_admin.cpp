#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/backup_store.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/filesystem.hpp"
#include "ugarit/framework/json.hpp"
#include "ugarit/framework/keystore.hpp"

#include "dbtest_sql.hpp"
#include "governance.hpp"
#include "keystore_options.hpp"

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#include <aclapi.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace fw = ugarit::framework;
using ugarit::dbms::Database;
using ugarit::dbms::DatabaseConfig;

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

std::uint64_t now_epoch_s() {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
}

bool parse_protection(std::string_view s, fw::KeyStoreProtection &out) {
    if (s == "auto") {
        out = fw::KeyStoreProtection::AUTO;
        return true;
    }
    if (s == "dpapi") {
        out = fw::KeyStoreProtection::DPAPI_USER;
        return true;
    }
    if (s == "file0600") {
        out = fw::KeyStoreProtection::FILE_0600;
        return true;
    }
    return false;
}

bool parse_u64(std::string_view s, std::uint64_t &out) {
    if (s.empty()) return false;
    std::uint64_t v = 0;
    for (char ch : s) {
        if (ch < '0' || ch > '9') return false;
        const std::uint64_t d = static_cast<std::uint64_t>(ch - '0');
        if (v > (UINT64_MAX - d) / 10ULL) return false;
        v = v * 10ULL + d;
    }
    out = v;
    return true;
}

// 'YYYY-MM-DD HH:MM:SS[.ffffff]' in UTC, as microseconds since 1970
bool parse_time(std::string_view s, std::uint64_t &out) {
    if (s.ends_with('Z')) s.remove_suffix(1);
    if (s.size() < 19U || s[4] != '-' || s[7] != '-' || (s[10] != ' ' && s[10] != 'T') || s[13] != ':' || s[16] != ':') return false;
    std::uint64_t part[6] = {};
    const std::size_t at[6] = {0, 5, 8, 11, 14, 17};
    for (std::size_t i = 0; i < 6U; ++i) {
        if (!parse_u64(s.substr(at[i], i == 0U ? 4U : 2U), part[i])) return false;
    }
    std::uint64_t micros = 0;
    if (s.size() > 19U) {
        std::string digits(s.substr(20));
        if (s[19] != '.' || digits.empty() || digits.size() > 6U) return false;
        digits.resize(6U, '0');
        if (!parse_u64(digits, micros)) return false;
    }
    const std::chrono::year_month_day day{std::chrono::year(static_cast<int>(part[0])),
                                          std::chrono::month(static_cast<unsigned>(part[1])),
                                          std::chrono::day(static_cast<unsigned>(part[2]))};
    if (part[0] < 1970U || !day.ok() || part[3] > 23U || part[4] > 59U || part[5] > 59U) return false;
    const auto days = static_cast<std::uint64_t>(std::chrono::sys_days(day).time_since_epoch().count());
    out = (((days * 24U + part[3]) * 60U + part[4]) * 60U + part[5]) * 1000000U + micros;
    return true;
}

std::string time_text(std::uint64_t micros) {
    const auto days = std::chrono::sys_days(std::chrono::days(static_cast<int>(micros / 86400000000U)));
    const std::chrono::year_month_day day(days);
    const auto rest = micros % 86400000000U;
    char text[40];
    (void)std::snprintf(text, sizeof(text), "%04d-%02u-%02uT%02u:%02u:%02u.%06uZ", static_cast<int>(day.year()),
                        static_cast<unsigned>(day.month()), static_cast<unsigned>(day.day()),
                        static_cast<unsigned>(rest / 3600000000U), static_cast<unsigned>(rest / 60000000U % 60U),
                        static_cast<unsigned>(rest / 1000000U % 60U), static_cast<unsigned>(rest % 1000000U));
    return text;
}

int fail_status(const fw::Status &st) {
    std::cerr << "ERROR code=" << st.code
              << " detail=" << static_cast<int>(st.detail)
              << " message=" << st.message << '\n';
    return 1;
}

std::string uuid_hex(const ugarit_uuid_t &u) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string s;
    s.reserve(32U);
    for (std::uint8_t b : u.bytes) {
        s.push_back(kHex[(b >> 4U) & 0x0FU]);
        s.push_back(kHex[b & 0x0FU]);
    }
    return s;
}

bool read_password_stdin(std::string &out) {
    if (!std::getline(std::cin, out)) return false;
    if (!out.empty() && out.back() == '\r') out.pop_back();
    return !out.empty();
}

// Every line of the script is a statement, a comment or empty.
fw::Status load_dbtest(Database &db, const ugarit::dbms::SqlSession &session) {
    std::string_view script = kDbtestSql;
    while (!script.empty()) {
        const auto end = script.find('\n');
        std::string_view line = script.substr(0, end);
        script.remove_prefix(end == std::string_view::npos ? script.size() : end + 1U);
        if (line.ends_with('\r')) line.remove_suffix(1);
        if (line.empty() || line.starts_with("--")) continue;
        ugarit::dbms::sql::QueryResult result;
        const auto st = db.execute_sql(session, line, result);
        if (!st.ok()) {
            std::cerr << "DBTEST statement failed: " << line.substr(0, 100) << '\n';
            return st;
        }
    }
    return fw::Status::Ok();
}

int usage() {
    std::cerr
        << "Usage: ugarit-admin <command> [options]\n"
        << "Commands:\n"
        << "  init --data-dir <dir> [--admin-user <u> --admin-password-stdin] [--keystore-mode auto|dpapi|file0600]\n"
        << "  create-dbtest --data-dir <new dir> --admin-user <u> --admin-password-stdin [--keystore-mode ...]\n"
        << "    (a new database with the sample data of DBTEST)\n"
        << "  create-user --data-dir <dir> --admin-user <u> --admin-password-stdin --user <name> [--admin] [--keystore-mode ...]\n"
        << "  change-password --data-dir <dir> --admin-user <u> --admin-password-stdin --user <name> [--keystore-mode ...]\n"
        << "    (the server must be stopped; the new password is the second line of stdin)\n"
        << "  checkpoint --data-dir <dir> [--no-sweep] [--keystore-mode ...]\n"
        << "  convert --data-dir <dir> [--backup-dir <new dir>] [--kek-file <path> --kek-id <id>] [--keystore-mode ...]\n"
        << "    (moves a database of an older version to the storage format with pages, after a backup;\n"
        << "     without options the backup and its key get the name of the data folder with '-before-convert')\n"
        << "  rotate-wal-key --data-dir <dir> [--keystore-mode ...]\n"
        << "  change-key --data-dir <dir> [--keystore-mode ...]\n"
        << "    (writes all data again with a new key and deletes the old ones; SQL on a running server: ALTER DATABASE CHANGE KEY)\n"
        << "  unprotect-keystore --data-dir <dir> <what protects the key store now> [--keystore-mode ...]\n"
        << "  backup create --data-dir <dir> --backup-dir <dir> --kek-file <path> --kek-id <id> [--no-compression] [--keystore-mode ...]\n"
        << "  backup create-key --out <new file>   (the key that protects backups; keep a copy in a safe place)\n"
        << "  backup verify --backup-dir <dir> --kek-file <path>\n"
        << "  backup restore --backup-dir <dir> --data-dir <dir> --kek-file <path> [--archive-dir <dir>] [--to-time 'YYYY-MM-DD HH:MM:SS[.ffffff]' | --to-lsn N]\n"
        << "    [--discard-previous] [--grace-seconds N] [--max-quarantine-bytes N] [--keystore-mode ...]\n"
        << "    (with the log archive up to the newest change, or up to a moment in UTC or a log position)\n"
        << "  backup list-keks --backup-dir <dir>\n"
        << "  backup rewrap-kek --backup-dir <dir> --old-kek-file <path> --new-kek-file <path> --new-kek-id <id> [--archive-dir <dir>]\n"
        << "  cluster create-key --out <new file>   (the same key for all servers of a cluster)\n"
        << "  cluster create --data-dir <dir> --cluster-key-file <path> --name <name> --address <host:port> [--client-address <host:port>]\n"
        << "    (makes this database the first server of a cluster. The server must be stopped, and its data stay)\n"
        << "  cluster add --server <host:port> --cluster-key-file <path> --name <name> --address <host:port> [--no-vote]\n"
        << "    (another server, which begins with the empty database of init without a user. Without a vote it only gets the data)\n"
        << "  cluster promote --server <host:port> --cluster-key-file <path> --name <name>\n"
        << "  cluster remove --server <host:port> --cluster-key-file <path> --name <name> [--lose-rows]\n"
        << "    (a server with rows of divided tables gives them to the others first. --lose-rows: it never comes back)\n"
        << "  cluster status|check --server <host:port> --cluster-key-file <path>\n"
        << "    (--server is the cluster address of any server that runs. check compares the data of all servers)\n"
        << "  cluster leave --data-dir <dir>   (a stopped server goes on alone with its data)\n"
        << "  governance report [--json]            (what each data domain requires, and its level of maturity)\n"
        << "  governance check [--min-level N] [--domain <name>] [--run-quality]\n"
        << "    (the exit code is 1 when a domain is below level N, 3 without the option. --run-quality checks the quality rules first)\n"
        << "  governance export [--out <file>]      (domains, quality rules and guardrails as SQL)\n"
        << "  governance apply <file> [--dry-run]   (all of the file or nothing; --dry-run only shows the changes)\n"
        << "  unused [--days N] [--json]            (tables, views, indexes, routines and packages that nobody used for N days, 90 without the option)\n"
        << "    each with --data-dir <dir> --admin-user <u> --admin-password-stdin [--keystore-mode ...]   while the server is stopped, or\n"
        << "    --port <port> --ca <pem> --user <u> (--password-stdin | env UGARIT_PASSWORD) [--host <addr>] [--cert <pem> --key <pem>] [--timeout-ms <n>]\n"
        << "  components [--security-list <file>] [--accept <id>]... [--json]\n"
        << "    (the versions of UgaritDB and what is built into it. The exit code is 1 with an open security problem or a list that is no use)\n"
        << "  quarantine list --data-dir <dir>\n"
        << "  quarantine segment --data-dir <dir> --segment <name> [--grace-seconds N]\n"
        << "  quarantine purge --data-dir <dir> [--now-epoch N]\n"
        << "  recover --without-mac-key --i-understand-mac-bypass --data-dir <dir> [--grace-seconds N] [--keystore-mode ...]\n"
        << "  Commands with --keystore-mode also take what protects the key store, like the server:\n"
        << "    --keystore-key-file <path> | --keystore-pkcs11-uri <uri> --keystore-pkcs11-module-sha256 <hex>\n"
        << "  protect-secret --out <path>   (Windows DPAPI: read secret line from stdin, write owner-only blob)\n";
    return 2;
}

#ifdef _WIN32
bool apply_owner_only_dacl(const std::wstring &wpath) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    struct TokenGuard {
        HANDLE h;
        ~TokenGuard() { CloseHandle(h); }
    } tg{token};

    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    if (needed == 0) return false;
    std::vector<BYTE> tok_buf(needed);
    if (!GetTokenInformation(token, TokenUser, tok_buf.data(), needed, &needed)) return false;
    PSID user_sid = reinterpret_cast<TOKEN_USER *>(tok_buf.data())->User.Sid;

    DWORD sys_len = SECURITY_MAX_SID_SIZE;
    std::vector<BYTE> sys_buf(sys_len);
    PSID sys_sid = reinterpret_cast<PSID>(sys_buf.data());
    if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, sys_sid, &sys_len)) return false;

    DWORD adm_len = SECURITY_MAX_SID_SIZE;
    std::vector<BYTE> adm_buf(adm_len);
    PSID adm_sid = reinterpret_cast<PSID>(adm_buf.data());
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adm_sid, &adm_len)) return false;

    EXPLICIT_ACCESSW ea[3]{};
    PSID sids[3] = {user_sid, sys_sid, adm_sid};
    for (int i = 0; i < 3; ++i) {
        ea[i].grfAccessPermissions = GENERIC_ALL;
        ea[i].grfAccessMode = SET_ACCESS;
        ea[i].grfInheritance = NO_INHERITANCE;
        ea[i].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea[i].Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        ea[i].Trustee.ptstrName = reinterpret_cast<LPWSTR>(sids[i]);
    }
    PACL acl = nullptr;
    if (SetEntriesInAclW(3, ea, nullptr, &acl) != ERROR_SUCCESS || !acl) return false;
    struct AclGuard {
        PACL a;
        ~AclGuard() { LocalFree(a); }
    } ag{acl};

    return SetNamedSecurityInfoW(
               const_cast<LPWSTR>(wpath.c_str()),
               SE_FILE_OBJECT,
               DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
               nullptr, nullptr, acl, nullptr) == ERROR_SUCCESS;
}

bool write_dpapi_secret_file(const std::string &out_path, const std::string &secret_text) {
    DATA_BLOB in_blob{};
    in_blob.pbData = reinterpret_cast<BYTE *>(const_cast<char *>(secret_text.data()));
    in_blob.cbData = static_cast<DWORD>(secret_text.size());
    DATA_BLOB out_blob{};
    if (!CryptProtectData(&in_blob, L"UgaritDB Admin Secret", nullptr, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
        return false;
    }
    struct BlobGuard {
        DATA_BLOB &b;
        ~BlobGuard() {
            if (b.pbData) {
                ugarit_crypto_cleanse(b.pbData, b.cbData);
                LocalFree(b.pbData);
            }
        }
    } bg{out_blob};

    const auto dst = fw::path_of(out_path);
    const auto tmp = fw::path_of(out_path + ".tmp");
    const std::wstring wtmp = tmp.wstring();
    const std::wstring wdst = dst.wstring();

    HANDLE h = CreateFileW(wtmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const BOOL wok = WriteFile(h, out_blob.pbData, out_blob.cbData, &written, nullptr) &&
                     written == out_blob.cbData &&
                     FlushFileBuffers(h);
    CloseHandle(h);
    if (!wok || !apply_owner_only_dacl(wtmp)) {
        DeleteFileW(wtmp.c_str());
        return false;
    }
    if (!MoveFileExW(wtmp.c_str(), wdst.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(wtmp.c_str());
        return false;
    }
    return apply_owner_only_dacl(wdst);
}
#endif

// 32 random bytes in a new file that only its owner can read
bool write_key_file(const std::string &path) {
    std::array<std::uint8_t, 32> key{};
    if (ugarit_crypto_random_bytes(key.data(), key.size()) != UGARIT_OK) return false;
    bool good = false;
#ifdef _WIN32
    const std::wstring name = fw::path_of(path).wstring();
    const HANDLE file = CreateFileW(name.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        good = apply_owner_only_dacl(name) &&
               WriteFile(file, key.data(), static_cast<DWORD>(key.size()), &written, nullptr) && written == key.size() &&
               FlushFileBuffers(file);
        CloseHandle(file);
        if (!good) DeleteFileW(name.c_str());
    }
#else
    const int file = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (file >= 0) {
        good = ::write(file, key.data(), key.size()) == static_cast<ssize_t>(key.size()) && ::fsync(file) == 0;
        good = ::close(file) == 0 && good;
        if (!good) (void)::unlink(path.c_str());
    }
#endif
    ugarit_crypto_cleanse(key.data(), key.size());
    return good;
}

// Commands that ask a database over the network, or in its folder
bool governs(std::string_view command) { return command.starts_with("governance ") || command == "unused"; }

// 0: no problem is known. 1: there is one, or the list cannot be used.
int show_components(const std::string &list, const std::vector<std::string> &accepted, bool as_json) {
    const auto report = fw::ComponentCheck(list, accepted).run(ugarit::dbms::database_components());
    const auto text = [](const std::string &value) { return value.empty() ? std::string("null") : fw::json::quote(value); };
    if (as_json) std::cout << "{\"list_updated\": " << text(report.updated) << ", \"trouble\": " << text(report.trouble) << ", \"components\": [";
    const char *next = "\n  ";
    for (const auto &line : report.lines) {
        const auto problem = line.problem.value_or(fw::SecurityProblem{});
        if (as_json) {
            std::cout << next << "{\"name\": " << text(line.component.name) << ", \"version\": " << text(line.component.version) << ", \"status\": " << text(std::string(fw::to_text(line.state)))
                      << ", \"problem_id\": " << text(problem.id) << ", \"severity\": " << text(problem.severity) << ", \"fixed_in\": " << text(problem.fixed)
                      << ", \"summary\": " << text(problem.summary) << "}";
            next = ",\n  ";
            continue;
        }
        std::cout << line.component.name << '\t' << line.component.version << '\t' << fw::to_text(line.state);
        if (line.problem) std::cout << '\t' << problem.id << '\t' << problem.severity << "\tfixed in " << (problem.fixed.empty() ? "no version" : problem.fixed) << '\t' << problem.summary;
        std::cout << '\n';
    }
    if (as_json) std::cout << "\n]}\n";
    if (!report.trouble.empty()) std::cerr << "ERROR: " << report.trouble << '\n';
    return report.good() ? 0 : 1;
}

} // namespace

int main(int argc, char **argv) {
    if (argc < 2) return usage();
    std::string cmd = argv[1];
    int arg_start = 2;
    if ((cmd == "backup" || cmd == "quarantine" || cmd == "cluster" || cmd == "governance") && argc >= 3) {
        cmd += " ";
        cmd += argv[2];
        arg_start = 3;
    }

    std::string data_dir;
    KeystoreOptions keystore;
    std::shared_ptr<fw::KeyProvider> protector;
    std::string backup_dir;
    std::string archive_dir;
    std::string to_time;
    std::string to_lsn;
    std::string kek_file;
    std::string old_kek_file;
    std::string new_kek_file;
    std::string kek_id;
    std::string new_kek_id;
    std::string admin_user;
    std::string segment;
    std::string user;
    bool as_admin = false;
    std::string out_file;
    std::string server_address, cluster_key_file, server_name, address, client_address;
    bool no_vote = false, lose_rows = false;
    GovernanceOptions governance;
    std::string security_list;
    std::vector<std::string> accepted_problems;
    bool admin_pw_stdin = false;
    bool no_sweep = false;
    bool no_compression = false;
    bool discard_previous = false;
    bool without_mac_key = false;
    bool understand_mac_bypass = false;
    bool has_now_epoch = false;
    std::uint64_t now_epoch = 0;
    std::uint64_t grace_seconds = 72ULL * 3600ULL;
    std::uint64_t max_quarantine_bytes = 64ULL * 1024ULL * 1024ULL * 1024ULL;
    fw::KeyStoreProtection ks_mode = fw::KeyStoreProtection::AUTO;

    for (int i = arg_start; i < argc; ++i) {
        const std::string_view arg = argv[i];
        auto need_val = [&](std::string &dst) -> bool {
            if (i + 1 >= argc) return false;
            dst = argv[++i];
            return true;
        };
        if (arg == "--data-dir") { if (!need_val(data_dir)) return usage(); }
        else if (arg == "--keystore-key-file") { if (!need_val(keystore.key_file)) return usage(); }
        else if (arg == "--keystore-pkcs11-uri") { if (!need_val(keystore.pkcs11_uri)) return usage(); }
        else if (arg == "--keystore-pkcs11-module-sha256") { if (!need_val(keystore.pkcs11_module_sha256)) return usage(); }
        else if (arg == "--backup-dir") { if (!need_val(backup_dir)) return usage(); }
        else if (arg == "--archive-dir") { if (!need_val(archive_dir)) return usage(); }
        else if (arg == "--to-time") { if (!need_val(to_time)) return usage(); }
        else if (arg == "--to-lsn") { if (!need_val(to_lsn)) return usage(); }
        else if (arg == "--kek-file") { if (!need_val(kek_file)) return usage(); }
        else if (arg == "--old-kek-file") { if (!need_val(old_kek_file)) return usage(); }
        else if (arg == "--new-kek-file") { if (!need_val(new_kek_file)) return usage(); }
        else if (arg == "--kek-id") { if (!need_val(kek_id)) return usage(); }
        else if (arg == "--new-kek-id") { if (!need_val(new_kek_id)) return usage(); }
        else if (arg == "--admin-user") { if (!need_val(admin_user)) return usage(); }
        else if (arg == "--user") { if (!need_val(user)) return usage(); }
        else if (arg == "--admin") { as_admin = true; }
        else if (arg == "--server") { if (!need_val(server_address)) return usage(); }
        else if (arg == "--cluster-key-file") { if (!need_val(cluster_key_file)) return usage(); }
        else if (arg == "--name") { if (!need_val(server_name)) return usage(); }
        else if (arg == "--address") { if (!need_val(address)) return usage(); }
        else if (arg == "--client-address") { if (!need_val(client_address)) return usage(); }
        else if (arg == "--no-vote") { no_vote = true; }
        else if (arg == "--lose-rows") { lose_rows = true; }
        else if (arg == "--security-list") { if (!need_val(security_list)) return usage(); }
        else if (arg == "--accept") { if (!need_val(accepted_problems.emplace_back())) return usage(); }
        else if (arg == "--json" && cmd == "components") { governance.json = true; }
        else if (arg == "--segment") { if (!need_val(segment)) return usage(); }
        else if (arg == "--out") { if (!need_val(out_file)) return usage(); }
        else if (arg == "--admin-password-stdin" || (arg == "--password-stdin" && governs(cmd))) { admin_pw_stdin = true; }
        else if (arg == "--no-sweep") { no_sweep = true; }
        else if (arg == "--no-compression") { no_compression = true; }
        else if (arg == "--discard-previous") { discard_previous = true; }
        else if (arg == "--without-mac-key") { without_mac_key = true; }
        else if (arg == "--i-understand-mac-bypass") { understand_mac_bypass = true; }
        else if (arg == "--grace-seconds") {
            std::string tmp;
            if (!need_val(tmp) || !parse_u64(tmp, grace_seconds)) return usage();
        } else if (arg == "--max-quarantine-bytes") {
            std::string tmp;
            if (!need_val(tmp) || !parse_u64(tmp, max_quarantine_bytes)) return usage();
        } else if (arg == "--now-epoch") {
            std::string tmp;
            if (!need_val(tmp) || !parse_u64(tmp, now_epoch)) return usage();
            has_now_epoch = true;
        } else if (arg == "--keystore-mode") {
            std::string tmp;
            if (!need_val(tmp) || !parse_protection(tmp, ks_mode)) return usage();
        } else if (!governs(cmd) || !governance.take(i, argc, argv)) {
            return usage();
        }
    }

    if (cmd == "components") return show_components(security_list, accepted_problems, governance.json);
    if (!keystore.provider(data_dir, protector)) return 2;
    const std::uint64_t epoch = has_now_epoch ? now_epoch : now_epoch_s();

    if (cmd == "init" || cmd == "create-dbtest") {
        const bool dbtest = cmd == "create-dbtest";
        if (data_dir.empty() || (dbtest && admin_user.empty())) return usage();
        if (admin_pw_stdin && admin_user.empty()) return usage();
        SecretString pw;
        if (!admin_user.empty()) {
            if (!admin_pw_stdin) {
                std::cerr << "ERROR: --admin-user requires --admin-password-stdin\n";
                return 2;
            }
            if (!read_password_stdin(pw.value)) {
                std::cerr << "ERROR: failed to read admin password from stdin\n";
                return 2;
            }
        }
        DatabaseConfig cfg;
        cfg.data_dir = data_dir;
        cfg.keystore_protection = ks_mode;
        cfg.keystore_protector = protector;
        ugarit_uuid_t uuid{};
        auto st = Database::init_fresh(cfg, &uuid);
        if (!st.ok()) return fail_status(st);
        if (!admin_user.empty()) {
            Database db;
            st = db.open(cfg, nullptr, epoch);
            if (!st.ok()) return fail_status(st);
            st = db.bootstrap_admin(admin_user, pw.value);
            if (st.ok() && dbtest) {
                ugarit::dbms::SqlSession session;
                st = db.authenticate(admin_user, pw.value, session);
                if (st.ok()) st = load_dbtest(db, session);
            }
            pw.clear_now();
            if (!st.ok()) {
                (void)db.close();
                return fail_status(st);
            }
            st = db.close();
            if (!st.ok()) return fail_status(st);
        }
        std::cout << (dbtest ? "CREATE_DBTEST OK db_uuid=" : "INIT OK db_uuid=") << uuid_hex(uuid) << '\n';
        return 0;
    }

    if (governs(cmd)) {
        const auto action = cmd == "unused" ? cmd : cmd.substr(std::string_view("governance ").size());
        const bool over_network = governance.port != 0U;
        governance.out_file = out_file;
        if (!governance.fits(action) || over_network != data_dir.empty() || (over_network ? user : admin_user).empty()) return usage();
        SecretString password;
        if (const char *given = std::getenv("UGARIT_PASSWORD"); given != nullptr && over_network && !admin_pw_stdin) password.value = given;
        else if (!admin_pw_stdin) return usage();
        else if (!read_password_stdin(password.value)) {
            std::cerr << "ERROR: failed to read the password from stdin\n";
            return 2;
        }
        if (over_network) return run_governance(action, governance, user, password.value);
        DatabaseConfig cfg;
        cfg.data_dir = data_dir;
        cfg.keystore_protection = ks_mode;
        cfg.keystore_protector = protector;
        cfg.automatic_quality = false; // Only --run-quality
        cfg.automatic_use_log = false;
        return run_governance(action, governance, cfg, epoch, admin_user, password.value);
    }

    if (cmd == "create-user" || cmd == "change-password") {
        if (data_dir.empty() || admin_user.empty() || !admin_pw_stdin || user.empty()) return usage();
        SecretString admin_password;
        SecretString password;
        if (!read_password_stdin(admin_password.value) || !read_password_stdin(password.value)) {
            std::cerr << "ERROR: stdin must hold the administrator password and the new password, one on each line\n";
            return 2;
        }
        DatabaseConfig cfg;
        cfg.data_dir = data_dir;
        cfg.keystore_protection = ks_mode;
        cfg.keystore_protector = protector;
        Database db;
        auto st = db.open(cfg, nullptr, epoch);
        if (!st.ok()) return fail_status(st);
        {
            ugarit::dbms::SqlSession session;
            st = db.authenticate(admin_user, admin_password.value, session);
            std::string name;
            for (const char c : user) name.append(c == '"' ? 2U : 1U, c);
            const std::string statement = cmd == "create-user"
                ? "CREATE USER \"" + name + "\"" + (as_admin ? " AS ADMIN" : "")
                : "ALTER USER \"" + name + "\" PASSWORD";
            ugarit::dbms::sql::QueryResult result;
            if (st.ok()) st = db.execute_sql(session, statement, result, password.value);
        }
        const auto closed = db.close();
        if (!st.ok()) return fail_status(st);
        if (!closed.ok()) return fail_status(closed);
        std::cout << (cmd == "create-user" ? "CREATE_USER OK\n" : "CHANGE_PASSWORD OK\n");
        return 0;
    }

    if (cmd == "checkpoint") {
        if (data_dir.empty()) return usage();
        DatabaseConfig cfg;
        cfg.data_dir = data_dir;
        cfg.keystore_protection = ks_mode;
        cfg.keystore_protector = protector;
        Database db;
        auto st = db.open(cfg, nullptr, epoch);
        if (!st.ok()) return fail_status(st);
        ugarit::dbms::CheckpointResult ck{};
        st = db.checkpoint(&ck, epoch, !no_sweep);
        if (!st.ok()) {
            (void)db.close();
            return fail_status(st);
        }
        st = db.close();
        if (!st.ok()) return fail_status(st);
        std::cout << "CHECKPOINT OK lsn=" << ck.meta.checkpoint_lsn
                  << " noop=" << (ck.was_noop ? "true" : "false") << '\n';
        return 0;
    }

    if (cmd == "convert") {
        if (data_dir.empty() || kek_file.empty() != kek_id.empty()) return usage();
        while (data_dir.size() > 1U && (data_dir.back() == '/' || data_dir.back() == '\\')) data_dir.pop_back();
        DatabaseConfig cfg;
        cfg.data_dir = data_dir;
        cfg.keystore_protection = ks_mode;
        cfg.keystore_protector = protector;
        Database db;
        auto st = db.open(cfg, nullptr, epoch);
        if (!st.ok()) return fail_status(st);
        if (db.stats().storage_format == 2U) {
            st = db.close();
            if (!st.ok()) return fail_status(st);
            std::cout << "CONVERT OK already=true\n";
            return 0;
        }
        if (backup_dir.empty()) backup_dir = data_dir + "-before-convert";
        if (kek_file.empty()) {
            kek_file = data_dir + "-before-convert.key";
            kek_id = "convert";
            std::error_code failed;
            // The key of a conversion that was stopped is used again.
            if (!std::filesystem::exists(fw::path_of(kek_file), failed) && !write_key_file(kek_file)) {
                (void)db.close();
                std::cerr << "ERROR: cannot create the key file " << kek_file << '\n';
                return 1;
            }
        }
        fw::KekFileKeyProvider kek(kek_file, data_dir);
        fw::BackupManifest manifest{};
        st = db.create_backup(backup_dir, &kek, kek_id, fw::BackupOptions{.now_epoch_s = epoch}, &manifest);
        if (st.ok()) {
            std::cout << "BACKUP OK dir=" << backup_dir << " key=" << kek_file << '\n';
            st = db.convert_storage();
        }
        const auto closed = db.close();
        if (!st.ok()) return fail_status(st);
        if (!closed.ok()) return fail_status(closed);
        std::cout << "CONVERT OK\n";
        return 0;
    }

    if (cmd == "rotate-wal-key") {
        if (data_dir.empty()) return usage();
        DatabaseConfig cfg;
        cfg.data_dir = data_dir;
        cfg.keystore_protection = ks_mode;
        cfg.keystore_protector = protector;
        Database db;
        auto st = db.open(cfg, nullptr, epoch);
        if (!st.ok()) return fail_status(st);
        std::uint32_t new_id = 0;
        st = db.rotate_wal_key(&new_id);
        if (!st.ok()) {
            (void)db.close();
            return fail_status(st);
        }
        st = db.close();
        if (!st.ok()) return fail_status(st);
        std::cout << "ROTATE_WAL_KEY OK active_key_id=" << new_id << '\n';
        return 0;
    }

    if (cmd == "change-key" || cmd == "unprotect-keystore") {
        const bool change = cmd == "change-key";
        if (data_dir.empty() || (!change && !protector)) return usage();
        DatabaseConfig cfg;
        cfg.data_dir = data_dir;
        cfg.keystore_protection = ks_mode;
        cfg.keystore_protector = protector;
        Database db;
        auto st = db.open(cfg, nullptr, epoch);
        if (!st.ok()) return fail_status(st);
        std::uint32_t new_id = 0;
        bool deleted = false;
        st = change ? db.change_key(&new_id, &deleted) : db.protect_keystore(nullptr, {});
        const auto closed = db.close();
        if (!st.ok()) return fail_status(st);
        if (!closed.ok()) return fail_status(closed);
        if (change) std::cout << "CHANGE_KEY OK active_key_id=" << new_id << " old_keys_deleted=" << (deleted ? "true" : "false") << '\n';
        else std::cout << "UNPROTECT_KEYSTORE OK\n";
        return 0;
    }

    if (cmd == "backup create") {
        if (data_dir.empty() || backup_dir.empty() || kek_file.empty() || kek_id.empty()) return usage();
        DatabaseConfig cfg;
        cfg.data_dir = data_dir;
        cfg.keystore_protection = ks_mode;
        cfg.keystore_protector = protector;
        Database db;
        auto st = db.open(cfg, nullptr, epoch);
        if (!st.ok()) return fail_status(st);
        fw::KekFileKeyProvider kek(kek_file, data_dir);
        fw::BackupOptions opts{.now_epoch_s = epoch, .compress = !no_compression};
        fw::BackupManifest manifest{};
        st = db.create_backup(backup_dir, &kek, kek_id, opts, &manifest);
        if (!st.ok()) {
            (void)db.close();
            return fail_status(st);
        }
        st = db.close();
        if (!st.ok()) return fail_status(st);
        std::cout << "BACKUP OK generation_id=" << manifest.source_generation_id
                  << " checkpoint_lsn=" << manifest.checkpoint_lsn
                  << " last_durable_lsn=" << manifest.last_durable_lsn
                  << " segments=" << manifest.segments.size() << '\n';
        return 0;
    }

    if (cmd == "cluster create") {
        if (data_dir.empty() || cluster_key_file.empty() || server_name.empty() || address.empty()) return usage();
        DatabaseConfig cfg;
        cfg.data_dir = data_dir;
        cfg.keystore_protection = ks_mode;
        cfg.keystore_protector = protector;
        cfg.cluster.emplace();
        cfg.cluster->name = server_name;
        cfg.cluster->address = cfg.cluster->listen = address;
        cfg.cluster->client_address = client_address;
        cfg.cluster->key_file = cluster_key_file;
        const auto st = Database::create_cluster(cfg);
        if (!st.ok()) return fail_status(st);
        std::cout << "CLUSTER_CREATE OK\n";
        return 0;
    }

    if (cmd == "cluster leave") {
        if (data_dir.empty()) return usage();
        DatabaseConfig cfg;
        cfg.data_dir = data_dir;
        cfg.keystore_protection = ks_mode;
        cfg.keystore_protector = protector;
        cfg.leave_cluster = true;
        Database db;
        auto st = db.open(cfg, nullptr, epoch);
        if (st.ok()) st = db.close();
        if (!st.ok()) return fail_status(st);
        std::cout << "CLUSTER_LEAVE OK\n";
        return 0;
    }

    if (cmd == "cluster status" || cmd == "cluster check" || cmd == "cluster add" || cmd == "cluster remove" || cmd == "cluster promote") {
        const auto verb = cmd.substr(8);
        const bool named = verb == "add" || verb == "remove" || verb == "promote";
        if (server_address.empty() || cluster_key_file.empty() || named == server_name.empty() || (verb == "add") == address.empty()) return usage();
        std::vector<std::string> words{verb};
        if (named) words.push_back(server_name);
        if (verb == "add") words.insert(words.end(), {address, no_vote ? "no-vote" : "vote"});
        if (verb == "remove" && lose_rows) words.push_back("lose-rows");
        std::string answer;
        std::vector<ugarit::dbms::ClusterServer> servers;
        const auto st = Database::ask_cluster(server_address, cluster_key_file, words, answer, verb == "status" ? &servers : nullptr);
        if (!st.ok()) return fail_status(st);
        for (const auto &s : servers) {
            std::cout << "name=" << s.name << " role=" << s.role << " votes=" << (s.votes ? "yes" : "no") << " applied_index=" << s.applied_index
                      << " delay_ms=" << (s.delay_ms < 0 ? "unknown" : std::to_string(s.delay_ms)) << " cluster_address=" << s.address
                      << " client_address=" << (s.client_address.empty() ? "unknown" : s.client_address) << " state=" << s.state << '\n';
        }
        if (verb == "check") std::cout << answer;
        if (verb == "remove" && answer != "OK") std::cout << answer << '\n';
        if (named) std::cout << "CLUSTER_" << (verb == "add" ? "ADD" : verb == "remove" ? "REMOVE" : "PROMOTE") << " OK\n";
        return 0;
    }

    if (cmd == "backup create-key" || cmd == "cluster create-key") {
        if (out_file.empty()) return usage();
        if (!write_key_file(out_file)) {
            std::cerr << "ERROR: cannot create the new file " << out_file << '\n';
            return 1;
        }
        std::cout << "CREATE_KEY OK path=" << out_file << '\n';
        return 0;
    }

    if (cmd == "backup verify") {
        if (backup_dir.empty() || kek_file.empty()) return usage();
        fw::HostFileSystem fs;
        fw::KekFileKeyProvider kek(kek_file);
        fw::BackupManifest manifest{};
        const auto st = fw::BackupStore::verify(fs, backup_dir, &kek, &manifest);
        if (!st.ok()) return fail_status(st);
        std::cout << "VERIFY OK checkpoint_lsn=" << manifest.checkpoint_lsn << " last_lsn=" << manifest.last_durable_lsn
                  << " segments=" << manifest.segments.size() << " created=" << time_text(manifest.created_epoch_s * 1000000U) << '\n';
        return 0;
    }

    if (cmd == "backup restore") {
        if (data_dir.empty() || backup_dir.empty() || kek_file.empty()) return usage();
        fw::HostFileSystem fs;
        fw::KekFileKeyProvider kek(kek_file, data_dir);
        fw::RestoreOptions opts;
        opts.now_epoch_s = epoch;
        opts.quarantine_grace_seconds = grace_seconds;
        opts.max_quarantine_bytes = max_quarantine_bytes;
        opts.discard_previous = discard_previous;
        opts.keystore_protection = ks_mode;
        opts.archive_dir = archive_dir;
        std::uint64_t target = 0;
        if (!to_time.empty() && !to_lsn.empty()) return usage();
        if (!to_time.empty()) {
            if (!parse_time(to_time, target)) {
                std::cerr << "ERROR: --to-time needs a moment in UTC, such as '2026-12-31 23:59:59'\n";
                return 2;
            }
            opts.target_time_us = target;
        }
        if (!to_lsn.empty()) {
            if (!parse_u64(to_lsn, target)) return usage();
            opts.target_lsn = target;
        }
        fw::RestoreResult res{};
        auto st = Database::restore_from_backup(&fs, backup_dir, data_dir, &kek, opts, &res);
        if (!st.ok()) return fail_status(st);
        std::cout << "RESTORE OK new_generation_id=" << res.new_generation_id
                  << " checkpoint_lsn=" << res.checkpoint_lsn
                  << " restored_segments=" << res.restored_segments
                  << " quarantined_bytes=" << res.quarantined_bytes
                  << " last_lsn=" << res.last_lsn;
        if (res.last_commit_us != 0U) std::cout << " last_change=" << time_text(res.last_commit_us);
        std::cout << '\n';
        return 0;
    }

    if (cmd == "backup list-keks") {
        if (backup_dir.empty()) return usage();
        fw::HostFileSystem fs;
        std::vector<fw::KekSummary> keks;
        auto st = fw::BackupStore::list_keks(fs, backup_dir, &keks);
        if (!st.ok()) return fail_status(st);
        for (const auto &k : keks) {
            std::cout << "kek_id=" << k.kek_id << " keys=" << k.key_ids.size() << '\n';
        }
        return 0;
    }

    if (cmd == "backup rewrap-kek") {
        if (backup_dir.empty() || old_kek_file.empty() || new_kek_file.empty() || new_kek_id.empty()) return usage();
        fw::HostFileSystem fs;
        fw::KekFileKeyProvider old_kek(old_kek_file);
        fw::KekFileKeyProvider new_kek(new_kek_file);
        fw::Status st = fw::Status::Ok();
        if (!archive_dir.empty()) {
            // The backup is changed last, so that this can be repeated after a failure.
            fw::BackupManifest manifest{};
            st = fw::BackupStore::load_backup_manifest(fs, backup_dir, &manifest);
            if (st.ok()) {
                st = fw::BackupStore::rewrap_archive(fs, fw::BackupStore::archive_folder(archive_dir, manifest.db_uuid),
                                                     &old_kek, &new_kek, new_kek_id);
            }
            if (!st.ok()) return fail_status(st);
        }
        st = fw::BackupStore::rewrap_kek(fs, backup_dir, &old_kek, &new_kek, new_kek_id);
        if (!st.ok()) return fail_status(st);
        std::cout << "REWRAP_KEK OK new_kek_id=" << new_kek_id << '\n';
        return 0;
    }

    if (cmd == "quarantine list") {
        if (data_dir.empty()) return usage();
        fw::HostFileSystem fs;
        std::vector<fw::QuarantineEntry> entries;
        std::uint64_t total_bytes = 0;
        auto st = fw::BackupStore::list_quarantine(fs, data_dir, &entries, &total_bytes);
        if (!st.ok()) return fail_status(st);
        std::cout << "quarantine_entries=" << entries.size() << " total_bytes=" << total_bytes << '\n';
        for (const auto &e : entries) {
            std::cout << "  subdir=" << e.subdir_name
                      << " gen=" << e.generation_id
                      << " expires=" << e.expires_epoch_s
                      << " bytes=" << e.total_bytes << '\n';
        }
        return 0;
    }

    if (cmd == "quarantine segment") {
        if (data_dir.empty() || segment.empty()) return usage();
        fw::HostFileSystem fs;
        std::unique_ptr<fw::DirLock> dir_lock;
        auto st = fs.acquire_data_dir_lock(data_dir, &dir_lock);
        if (!st.ok()) return fail_status(st);
        std::string qpath;
        st = fw::BackupStore::quarantine_segment(fs, data_dir, segment, epoch, grace_seconds, &qpath);
        if (!st.ok()) return fail_status(st);
        std::cout << "QUARANTINE_SEGMENT OK path=" << qpath << '\n';
        return 0;
    }

    if (cmd == "quarantine purge") {
        if (data_dir.empty()) return usage();
        fw::HostFileSystem fs;
        std::unique_ptr<fw::DirLock> dir_lock;
        auto st = fs.acquire_data_dir_lock(data_dir, &dir_lock);
        if (!st.ok()) return fail_status(st);
        fw::PurgeResult res{};
        st = fw::BackupStore::purge_expired_quarantine(fs, data_dir, epoch, &res);
        if (!st.ok()) return fail_status(st);
        std::cout << "PURGE_QUARANTINE OK purged=" << res.purged_subdirs.size()
                  << " freed_bytes=" << res.freed_bytes << '\n';
        return 0;
    }

    if (cmd == "recover") {
        if (!without_mac_key || data_dir.empty()) return usage();
        if (!understand_mac_bypass) {
            std::cerr << "ERROR: recover --without-mac-key requires explicit --i-understand-mac-bypass confirmation\n";
            return 2;
        }
        fw::HostFileSystem fs;
        std::unique_ptr<fw::DirLock> dir_lock;
        auto st = fs.acquire_data_dir_lock(data_dir, &dir_lock);
        if (!st.ok()) return fail_status(st);
        fw::LocalKeyStore ks(&fs, data_dir, ks_mode);
        ks.set_protector(protector, KeystoreOptions::key_id);
        fw::EmergencyRecoveryResult er{};
        st = fw::BackupStore::recover_without_mac_key(fs, data_dir, &ks, epoch, grace_seconds, &er);
        if (!st.ok()) return fail_status(st);
        std::cout << "RECOVER OK generation_id=" << er.generation_id
                  << " recovered_through_lsn=" << er.recovered_through_lsn
                  << " new_key_id=" << er.new_key_id
                  << " records=" << er.records.size() << '\n';
        return 0;
    }

    if (cmd == "protect-secret") {
        if (out_file.empty()) return usage();
#ifdef _WIN32
        SecretString secret;
        if (!read_password_stdin(secret.value)) {
            std::cerr << "ERROR: failed to read secret from stdin\n";
            return 2;
        }
        const bool ok = write_dpapi_secret_file(out_file, secret.value);
        secret.clear_now();
        if (!ok) {
            std::cerr << "ERROR: failed to DPAPI-protect secret to " << out_file << '\n';
            return 1;
        }
        std::cout << "PROTECT_SECRET OK path=" << out_file << '\n';
        return 0;
#else
        std::cerr << "ERROR: protect-secret (DPAPI) is only supported on Windows\n";
        return 2;
#endif
    }

    return usage();
}
