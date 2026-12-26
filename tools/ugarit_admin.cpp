#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/backup_store.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/filesystem.hpp"
#include "ugarit/framework/keystore.hpp"

#include "dbtest_sql.hpp"

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#include <aclapi.h>
#include <filesystem>
#endif

#include <chrono>
#include <cstdint>
#include <cstdlib>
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
        << "  rotate-wal-key --data-dir <dir> [--keystore-mode ...]\n"
        << "  backup create --data-dir <dir> --backup-dir <dir> --kek-file <path> --kek-id <id> [--keystore-mode ...]\n"
        << "  backup restore --backup-dir <dir> --data-dir <dir> --kek-file <path> [--discard-previous] [--grace-seconds N] [--max-quarantine-bytes N] [--keystore-mode ...]\n"
        << "  backup list-keks --backup-dir <dir>\n"
        << "  backup rewrap-kek --backup-dir <dir> --old-kek-file <path> --new-kek-file <path> --new-kek-id <id>\n"
        << "  quarantine list --data-dir <dir>\n"
        << "  quarantine segment --data-dir <dir> --segment <name> [--grace-seconds N]\n"
        << "  quarantine purge --data-dir <dir> [--now-epoch N]\n"
        << "  recover --without-mac-key --i-understand-mac-bypass --data-dir <dir> [--grace-seconds N] [--keystore-mode ...]\n"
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

    const std::filesystem::path dst(out_path);
    const std::filesystem::path tmp(out_path + ".tmp");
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

} // namespace

int main(int argc, char **argv) {
    if (argc < 2) return usage();
    std::string cmd = argv[1];
    int arg_start = 2;
    if ((cmd == "backup" || cmd == "quarantine") && argc >= 3) {
        cmd += " ";
        cmd += argv[2];
        arg_start = 3;
    }

    std::string data_dir;
    std::string backup_dir;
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
    bool admin_pw_stdin = false;
    bool no_sweep = false;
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
        else if (arg == "--backup-dir") { if (!need_val(backup_dir)) return usage(); }
        else if (arg == "--kek-file") { if (!need_val(kek_file)) return usage(); }
        else if (arg == "--old-kek-file") { if (!need_val(old_kek_file)) return usage(); }
        else if (arg == "--new-kek-file") { if (!need_val(new_kek_file)) return usage(); }
        else if (arg == "--kek-id") { if (!need_val(kek_id)) return usage(); }
        else if (arg == "--new-kek-id") { if (!need_val(new_kek_id)) return usage(); }
        else if (arg == "--admin-user") { if (!need_val(admin_user)) return usage(); }
        else if (arg == "--user") { if (!need_val(user)) return usage(); }
        else if (arg == "--admin") { as_admin = true; }
        else if (arg == "--segment") { if (!need_val(segment)) return usage(); }
        else if (arg == "--out") { if (!need_val(out_file)) return usage(); }
        else if (arg == "--admin-password-stdin") { admin_pw_stdin = true; }
        else if (arg == "--no-sweep") { no_sweep = true; }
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
        } else {
            return usage();
        }
    }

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

    if (cmd == "rotate-wal-key") {
        if (data_dir.empty()) return usage();
        DatabaseConfig cfg;
        cfg.data_dir = data_dir;
        cfg.keystore_protection = ks_mode;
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

    if (cmd == "backup create") {
        if (data_dir.empty() || backup_dir.empty() || kek_file.empty() || kek_id.empty()) return usage();
        DatabaseConfig cfg;
        cfg.data_dir = data_dir;
        cfg.keystore_protection = ks_mode;
        Database db;
        auto st = db.open(cfg, nullptr, epoch);
        if (!st.ok()) return fail_status(st);
        fw::KekFileKeyProvider kek(kek_file, data_dir);
        fw::BackupOptions opts{epoch};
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
        fw::RestoreResult res{};
        auto st = Database::restore_from_backup(&fs, backup_dir, data_dir, &kek, opts, &res);
        if (!st.ok()) return fail_status(st);
        std::cout << "RESTORE OK new_generation_id=" << res.new_generation_id
                  << " checkpoint_lsn=" << res.checkpoint_lsn
                  << " restored_segments=" << res.restored_segments
                  << " quarantined_bytes=" << res.quarantined_bytes << '\n';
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
        auto st = fw::BackupStore::rewrap_kek(fs, backup_dir, &old_kek, &new_kek, new_kek_id);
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
