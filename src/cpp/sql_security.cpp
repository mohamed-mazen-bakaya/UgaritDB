#include "governance/governance.hpp"
#include "change_streams.hpp"
#include "ugarit/framework/cluster.hpp"
#include "ugarit/dbms/column_store.hpp"
#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/ugaritscript.hpp"
#include "ugarit/framework/auth.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "graphs.hpp"
#include "recursion_guard.hpp"
#include "text_functions.hpp"
#include "sql_access.hpp"
#include "sql_indexes.hpp"
#include "sql_partitions.hpp"
#include "sql_table_meta.hpp"
#include "password_rules.hpp"
#include "ugarit/framework/scram.hpp"
#include "ugarit/framework/scheduler.hpp"
#include "parameters.hpp"
#include "statement_context.hpp"
#include "ugarit/framework/checked_arithmetic.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>

namespace ugarit::dbms {
namespace {

using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;
using sql::TablePrivilege;
using Bytes = std::vector<std::uint8_t>;
using NameSet = std::unordered_set<std::string>;

constexpr std::string_view bootstrap_key = "__sys/auth/bootstrap";
constexpr std::string_view memberships_root = "__sys/auth/members/";
constexpr std::string_view grants_root = "__sys/auth/grants/";
constexpr std::string_view exec_grants_root = "__sys/auth/exec/";
constexpr std::string_view sequence_grants_root = "__sys/auth/sequences/";
constexpr std::string_view users_root = "__sys/auth/users/";
constexpr std::uint8_t format_version = 1;
constexpr std::uint8_t verifier_version = 2;
// Version 1 records predate an iteration field. This value is part of their format.
constexpr std::uint32_t legacy_verifier_iterations = 600000U;
constexpr std::size_t legacy_verifier_size = 82U;
constexpr std::uint8_t all_table_privileges = 15;

struct UserRecord : framework::scram::Verifier {
    bool admin = false;
    ~UserRecord() {
        ugarit_crypto_cleanse(stored_key.data(), stored_key.size());
        ugarit_crypto_cleanse(server_key.data(), server_key.size());
    }
};

struct VerifierBytes {
    Bytes data;
    ~VerifierBytes() { if (!data.empty()) ugarit_crypto_cleanse(data.data(), data.size()); }
};

Status error(ugarit_status_t code, std::string_view message) {
    return Status::Error(code, framework::StatusDetail::NONE, std::string(message));
}

bool valid_name(std::string_view name) {
    return !name.empty() && name.size() <= 128 &&
           name.find('/') == std::string_view::npos && name.find('\0') == std::string_view::npos;
}

std::string member_prefix(std::string_view user) {
    return std::string(memberships_root) + std::string(user) + "/";
}

std::string privilege_prefix(std::uint64_t table_id) {
    return std::string(grants_root) + std::to_string(table_id) + "/";
}

std::string user_key(std::string_view username) {
    return std::string(users_root) + std::string(username);
}

Status derive_verifier(std::string_view password, UserRecord &record) {
    return framework::scram::derive(password, record) ? Status::Ok() : error(UGARIT_ERR_IO, "Could not derive password verifier");
}

Status read_user(const MvccStore &store, const MvccTransaction &tx, std::string_view username,
                 UserRecord &record, bool &found) {
    VerifierBytes buffer;
    auto &data = buffer.data;
    auto status = store.get(tx, user_key(username), &found, &data);
    if (!status.ok() || !found) return status;
    const bool legacy = data.size() == legacy_verifier_size && data[0] == format_version;
    const bool current = data.size() == legacy_verifier_size + sizeof(std::uint32_t) &&
                         data[0] == verifier_version;
    if ((!legacy && !current) || data[1] > 1) {
        return error(UGARIT_ERR_CORRUPTION, "Invalid database user record");
    }
    record.iterations = legacy_verifier_iterations;
    if (current) {
        record.iterations = 0;
        for (auto byte = data.begin() + legacy_verifier_size; byte != data.end(); ++byte) {
            record.iterations = (record.iterations << 8U) | *byte;
        }
        if (record.iterations < framework::UGARIT_SCRAM_MIN_ITERATIONS ||
            record.iterations > framework::UGARIT_SCRAM_CLIENT_MAX_ITERATIONS) {
            return error(UGARIT_ERR_CORRUPTION, "Invalid database user verifier iteration count");
        }
    }
    record.admin = data[1] == 1;
    std::copy_n(data.begin() + 2, record.salt.size(), record.salt.begin());
    const auto stored = data.begin() + 2 + record.salt.size();
    std::copy_n(stored, record.stored_key.size(), record.stored_key.begin());
    std::copy_n(stored + record.stored_key.size(), record.server_key.size(), record.server_key.begin());
    return Status::Ok();
}

Status read_session_user(const MvccStore &store, const MvccTransaction &tx, std::string_view username,
                         const std::array<std::uint8_t, 16> &salt, UserRecord &record) {
    bool found = false;
    auto status = read_user(store, tx, username, record, found);
    if (!status.ok()) return status;
    // Every credential set receives a fresh salt. Do not let an old session
    // acquire the permissions of a reset or same-named replacement account.
    return found && record.salt == salt ? Status::Ok() :
        error(UGARIT_ERR_PERMISSION_DENIED, "Database session expired");
}

Status prepare_user(framework::PasswordDerivationQueue &queue, std::string_view username, std::string_view password, UserRecord &record) {
    if (!valid_name(username) || password.size() < min_password_bytes || password.size() > max_password_bytes) {
        return error(UGARIT_ERR_INVALID_ARG, "Provide a valid username and a password of 12 to 1024 bytes");
    }
    std::future<Status> result;
    auto status = queue.enqueue([password, &record] {
        if (ugarit_crypto_random_bytes(record.salt.data(), record.salt.size()) != UGARIT_OK)
            return error(UGARIT_ERR_IO, "Could not generate password salt");
        return derive_verifier(password, record);
    }, &result);
    return status.ok() ? result.get() : status;
}

Status write_user(MvccStore &store, MvccTransaction &tx, std::string_view username,
                  const UserRecord &record, bool admin) {
    VerifierBytes buffer;
    auto &data = buffer.data;
    data.reserve(legacy_verifier_size + sizeof(record.iterations));
    data.push_back(verifier_version);
    data.push_back(static_cast<std::uint8_t>(admin));
    data.insert(data.end(), record.salt.begin(), record.salt.end());
    data.insert(data.end(), record.stored_key.begin(), record.stored_key.end());
    data.insert(data.end(), record.server_key.begin(), record.server_key.end());
    for (const auto shift : {24U, 16U, 8U, 0U}) {
        data.push_back(static_cast<std::uint8_t>(record.iterations >> shift));
    }
    return store.put(tx, user_key(username), data);
}

Status create_user(MvccStore &store, MvccTransaction &tx, std::string_view username,
                   const UserRecord &record, bool admin) {
    UserRecord existing;
    bool found = false;
    auto status = read_user(store, tx, username, existing, found);
    if (!status.ok()) return status;
    if (found) return error(UGARIT_ERR_ALREADY_EXISTS, "Database user already exists");
    return write_user(store, tx, username, record, admin);
}

Status erase_catalog_entries(MvccStore &store, MvccTransaction &tx, std::string_view prefix,
                             std::string_view suffix = {}) {
    std::vector<framework::MvccRow> entries;
    auto status = store.scan_prefix(tx, prefix, &entries);
    if (!status.ok()) return status;
    for (const auto &entry : entries) {
        if (!entry.key.ends_with(suffix)) continue;
        status = store.del(tx, entry.key);
        if (!status.ok()) return status;
    }
    return Status::Ok();
}

Status drop_user(MvccStore &store, MvccTransaction &tx, std::string_view username) {
    if (!valid_name(username)) return error(UGARIT_ERR_INVALID_ARG, "Invalid username");
    UserRecord user;
    bool found = false;
    auto status = read_user(store, tx, username, user, found);
    if (!status.ok()) return status;
    if (!found) return error(UGARIT_ERR_NOT_FOUND, "Database user does not exist");
    if (user.admin) {
        std::string cursor;
        bool replacement = false;
        do {
            std::vector<framework::MvccRow> page;
            status = store.scan_prefix_page(tx, users_root, cursor, 32U, &page);
            if (!status.ok()) return status;
            if (page.empty()) break;
            cursor = page.back().key;
            std::string_view other_admin;
            for (auto &row : page) {
                const auto name = std::string_view(row.key).substr(users_root.size());
                if (name != username && row.value.size() >= 2 && row.value[1] == 1) {
                    other_admin = name;
                }
                ugarit_crypto_cleanse(row.value.data(), row.value.size());
            }
            if (!other_admin.empty()) {
                UserRecord other_user;
                bool exists = false;
                status = read_user(store, tx, other_admin, other_user, exists);
                if (!status.ok()) return status;
                replacement = exists && other_user.admin;
            }
        } while (!replacement);
        if (!replacement) return error(UGARIT_ERR_PERMISSION_DENIED, "The last administrator cannot be dropped");
    }
    status = erase_catalog_entries(store, tx, member_prefix(username));
    if (!status.ok()) return status;
    return store.del(tx, user_key(username));
}

Status read_marker(const MvccStore &store, const MvccTransaction &tx, std::string_view key,
                   bool &found) {
    Bytes data;
    auto status = store.get(tx, key, &found, &data);
    if (!status.ok()) return status;
    if (found && data != Bytes{format_version}) {
        return error(UGARIT_ERR_CORRUPTION, "Invalid security catalog marker");
    }
    return Status::Ok();
}

Status read_privileges(const MvccStore &store, const MvccTransaction &tx,
                       std::string_view key, std::uint8_t &privileges) {
    Bytes data;
    bool found = false;
    auto status = store.get(tx, key, &found, &data);
    if (!status.ok()) return status;
    if (found && (data.size() != 2 || data[0] != format_version ||
                  data[1] == 0 || data[1] > all_table_privileges)) {
        return error(UGARIT_ERR_CORRUPTION, "Invalid table privilege record");
    }
    privileges = found ? data[1] : 0;
    return Status::Ok();
}

Status create_role(MvccStore &store, MvccTransaction &tx, const std::string &role) {
    if (!valid_name(role)) return error(UGARIT_ERR_INVALID_ARG, "Invalid role name");
    const auto key = "__sys/auth/roles/" + role;
    bool found = false;
    auto status = read_marker(store, tx, key, found);
    if (!status.ok()) return status;
    if (found) return error(UGARIT_ERR_ALREADY_EXISTS, "Database role already exists");
    return store.put(tx, key, {format_version});
}

Status require_role(const MvccStore &store, const MvccTransaction &tx, const std::string &role) {
    if (!valid_name(role)) return error(UGARIT_ERR_INVALID_ARG, "Invalid role name");
    bool found = false;
    auto status = read_marker(store, tx, "__sys/auth/roles/" + role, found);
    if (!status.ok()) return status;
    return found ? Status::Ok() : error(UGARIT_ERR_NOT_FOUND, "Database role does not exist");
}

Status drop_role(MvccStore &store, MvccTransaction &tx, const std::string &role) {
    auto status = require_role(store, tx, role);
    if (status.ok()) status = governance::refuse_dropped_role(store, tx, role);
    if (!status.ok()) return status;
    const auto suffix = "/" + role;
    status = erase_catalog_entries(store, tx, memberships_root, suffix);
    if (!status.ok()) return status;
    status = erase_catalog_entries(store, tx, grants_root, suffix);
    if (!status.ok()) return status;
    status = erase_catalog_entries(store, tx, exec_grants_root, suffix);
    if (!status.ok()) return status;
    status = erase_catalog_entries(store, tx, sequence_grants_root, suffix);
    if (!status.ok()) return status;
    status = erase_catalog_entries(store, tx, foreign::grants_root, suffix);
    if (!status.ok()) return status;
    status = erase_catalog_entries(store, tx, models::grants_root, suffix);
    if (!status.ok()) return status;
    status = erase_catalog_entries(store, tx, streams::grants_root, suffix);
    if (!status.ok()) return status;
    status = erase_catalog_entries(store, tx, sql_meta::col_grants_root, suffix);
    if (!status.ok()) return status;
    status = store.del(tx, std::string(sql_meta::role_levels_root) + role);
    if (!status.ok()) return status;
    // A later role with this name must not inherit an exemption from masking.
    // Row policies stay: without them the table would be open to everyone.
    std::vector<framework::MvccRow> masks;
    status = store.scan_prefix(tx, sql_meta::masks_root, &masks);
    if (!status.ok()) return status;
    for (const auto &entry : masks) {
        sql_meta::StoredMaskingPolicy policy;
        status = sql_meta::decode_mask_policy(entry.value, {}, {}, policy);
        if (!status.ok()) return status;
        if (policy.exempt_role != role) continue;
        policy.exempt_role.clear();
        status = store.put(tx, entry.key, sql_meta::encode_mask_policy(policy));
        if (!status.ok()) return status;
    }
    return store.del(tx, "__sys/auth/roles/" + role);
}

Status change_membership(MvccStore &store, MvccTransaction &tx, const sql::ChangeMembership &change) {
    if (!valid_name(change.user.text)) return error(UGARIT_ERR_INVALID_ARG, "Invalid username");
    auto status = require_role(store, tx, change.role.text);
    if (!status.ok()) return status;
    UserRecord user;
    bool found = false;
    status = read_user(store, tx, change.user.text, user, found);
    if (!status.ok()) return status;
    if (!found) return error(UGARIT_ERR_NOT_FOUND, "Database user does not exist");
    const auto key = member_prefix(change.user.text) + change.role.text;
    status = read_marker(store, tx, key, found);
    if (!status.ok()) return status;
    if (change.revoke) return found ? store.del(tx, key) : Status::Ok();
    return found ? Status::Ok() : store.put(tx, key, {format_version});
}

Status change_privileges(MvccStore &store, MvccTransaction &tx, const framework::Catalog &catalog,
                         const sql::ChangeTablePrivileges &change) {
    auto status = require_role(store, tx, change.role.text);
    if (!status.ok()) return status;
    framework::TableSchema table;
    status = catalog.get_table(tx, change.table.text, &table);
    if (!status.ok()) return status;
    status = store.guard_key(tx, "__sys/tables/" + table.name);
    if (!status.ok()) return status;

    if (!change.columns.empty()) {
        for (const auto &cn : change.columns) {
            const bool exists = std::any_of(table.columns.begin(), table.columns.end(),
                                            [&](const auto &c) { return c.name == cn.text; });
            if (!exists) return error(UGARIT_ERR_NOT_FOUND, "Unknown column " + cn.text);
        }
        const std::string cg_key = sql_meta::col_grant_key(table.table_id, change.role.text);
        std::vector<std::string> granted;
        bool found = false;
        Bytes raw;
        status = store.get(tx, cg_key, &found, &raw);
        if (!status.ok()) return status;
        if (found) {
            status = sql_meta::decode_col_grants(raw, granted);
            if (!status.ok()) return status;
        }
        if (change.revoke) {
            for (const auto &cn : change.columns) {
                std::erase(granted, cn.text);
            }
        } else {
            for (const auto &cn : change.columns) {
                if (std::find(granted.begin(), granted.end(), cn.text) == granted.end()) {
                    granted.push_back(cn.text);
                }
            }
        }
        if (granted.empty()) return found ? store.del(tx, cg_key) : Status::Ok();
        return store.put(tx, cg_key, sql_meta::encode_col_grants(granted));
    }

    const auto key = privilege_prefix(table.table_id) + change.role.text;
    std::uint8_t previous = 0;
    status = read_privileges(store, tx, key, previous);
    if (!status.ok()) return status;
    const auto next = static_cast<std::uint8_t>(change.revoke ?
        previous & ~change.privileges : previous | change.privileges);
    if (next == previous) return Status::Ok();
    return next == 0 ? store.del(tx, key) : store.put(tx, key, {format_version, next});
}

std::string exec_grant_prefix(sql::RoutineKind kind, std::string_view routine_name) {
    return std::string(exec_grants_root) +
           (kind == sql::RoutineKind::Procedure ? "procedures/" : "functions/") +
           std::string(routine_name) + "/";
}

Status change_routine_privilege(MvccStore &store, MvccTransaction &tx,
                                const sql::ChangeRoutinePrivilege &change) {
    if (!valid_name(change.routine.text)) return error(UGARIT_ERR_INVALID_ARG, "Invalid routine name");
    auto status = require_role(store, tx, change.role.text);
    if (!status.ok()) return status;
    const std::string rkey = std::string(change.kind == sql::RoutineKind::Procedure ?
        "__sys/routines/procedures/" : "__sys/routines/functions/") + change.routine.text;
    bool routine_found = false;
    Bytes routine_bytes;
    status = store.get(tx, rkey, &routine_found, &routine_bytes);
    if (!status.ok()) return status;
    if (!routine_found) return error(UGARIT_ERR_NOT_FOUND, "Routine does not exist: " + change.routine.text);

    const std::string gkey = exec_grant_prefix(change.kind, change.routine.text) + change.role.text;
    bool found = false;
    status = read_marker(store, tx, gkey, found);
    if (!status.ok()) return status;
    if (change.revoke) return found ? store.del(tx, gkey) : Status::Ok();
    return found ? Status::Ok() : store.put(tx, gkey, {format_version});
}

std::string sequence_grant_key(std::string_view sequence, std::string_view role) {
    return std::string(sequence_grants_root) + std::string(sequence) + "/" + std::string(role);
}

Status change_sequence_privilege(MvccStore &store, MvccTransaction &tx, const sql::ChangeSequencePrivilege &change) {
    if (!valid_name(change.sequence.text)) return error(UGARIT_ERR_INVALID_ARG, "Invalid sequence name");
    auto status = require_role(store, tx, change.role.text);
    if (!status.ok()) return status;
    bool found = false;
    Bytes sequence;
    status = store.get(tx, sql_meta::sequence_key(change.sequence.text), &found, &sequence);
    if (!status.ok()) return status;
    if (!found) return error(UGARIT_ERR_NOT_FOUND, "Sequence not found: " + change.sequence.text);
    const auto key = sequence_grant_key(change.sequence.text, change.role.text);
    status = read_marker(store, tx, key, found);
    if (!status.ok()) return status;
    if (change.revoke) return found ? store.del(tx, key) : Status::Ok();
    return found ? Status::Ok() : store.put(tx, key, {format_version});
}

// The right USAGE on something that is there
Status change_usage(MvccStore &store, MvccTransaction &tx, std::string_view root, const std::string &name, const std::string &role, bool revoke) {
    auto status = require_role(store, tx, role);
    if (!status.ok()) return status;
    const auto key = std::string(root) + name + "/" + role;
    bool found = false;
    status = read_marker(store, tx, key, found);
    if (!status.ok()) return status;
    if (revoke) return found ? store.del(tx, key) : Status::Ok();
    return found ? Status::Ok() : store.put(tx, key, {format_version});
}

Status change_server_privilege(MvccStore &store, MvccTransaction &tx, const sql::ChangeServerPrivilege &change) {
    if (!valid_name(change.server.text)) return error(UGARIT_ERR_INVALID_ARG, "Invalid name of a foreign server");
    foreign::Server server;
    const auto status = foreign::load(store, tx, change.server.text, server);
    return status.ok() ? change_usage(store, tx, foreign::grants_root, change.server.text, change.role.text, change.revoke) : status;
}

Status change_model_privilege(MvccStore &store, MvccTransaction &tx, const sql::ChangeModelPrivilege &change) {
    if (!valid_name(change.model.text)) return error(UGARIT_ERR_INVALID_ARG, "Invalid name of a model");
    models::Entry entry;
    const auto status = models::load(store, tx, change.model.text, entry);
    return status.ok() ? change_usage(store, tx, models::grants_root, change.model.text, change.role.text, change.revoke) : status;
}

Status change_stream_privilege(MvccStore &store, MvccTransaction &tx, const sql::ChangeStreamPrivilege &change) {
    if (!valid_name(change.stream.text)) return error(UGARIT_ERR_INVALID_ARG, "Invalid name of a stream");
    streams::Stream stream;
    const auto status = streams::load(store, tx, change.stream.text, stream);
    return status.ok() ? change_usage(store, tx, streams::grants_root, change.stream.text, change.role.text, change.revoke) : status;
}

Status authorize_routine_execute(const MvccStore &store, const MvccTransaction &tx,
                                 std::string_view username, sql::RoutineKind kind,
                                 std::string_view routine_name) {
    const std::string gprefix = exec_grant_prefix(kind, routine_name);
    const std::string mprefix = member_prefix(username);
    std::string cursor;
    std::vector<framework::MvccRow> page;
    do {
        auto status = store.scan_prefix_page(tx, mprefix, cursor, 64U, &page);
        if (!status.ok()) return status;
        if (page.empty()) break;
        cursor = page.back().key;
        for (const auto &entry : page) {
            if (entry.value != Bytes{format_version}) {
                return error(UGARIT_ERR_CORRUPTION, "Invalid security membership record");
            }
            const auto role = std::string_view(entry.key).substr(mprefix.size());
            bool granted = false;
            status = read_marker(store, tx, gprefix + std::string(role), granted);
            if (!status.ok()) return status;
            if (granted) return Status::Ok();
        }
    } while (page.size() == 64U);
    return error(UGARIT_ERR_PERMISSION_DENIED, "Routine EXECUTE access denied");
}

struct RowAccess {
    std::string table;
    std::uint8_t mask = 0; // Zero for a view, whose own tables are listed too
    bool inserting = false;
    bool all_columns = false;
    std::vector<std::string> columns{}; // Read by a SELECT access
    bool locking = false; // By LOCK TABLE, FOR UPDATE or FOR SHARE
    std::vector<std::string> written{}; // By INSERT or UPDATE
    std::string stream{};               // That the changes of the table are read from
};

constexpr auto select_privilege = static_cast<std::uint8_t>(TablePrivilege::Select);

// Statements whose permissions depend on the tables and columns they use. All
// other statements need an administrator, or the rights of a routine.
bool reads_only(const sql::Statement &statement) {
    return std::holds_alternative<sql::Select>(statement) || std::holds_alternative<sql::Explain>(statement) ||
           std::holds_alternative<sql::ShowHealth>(statement) || std::holds_alternative<sql::ShowTables>(statement) ||
           std::holds_alternative<sql::TxControl>(statement) || std::holds_alternative<sql::LockTable>(statement);
}

// COPY ... TO STDOUT reads tables like a SELECT. The other forms reach files.
const sql::Select *copied_to_client(const sql::Statement &statement) {
    const auto *copy = std::get_if<sql::CopyTable>(&statement);
    return copy && !copy->from_file && copy->path.empty() ? copy->query.get() : nullptr;
}

bool is_data_statement(const sql::Statement &statement) {
    return std::holds_alternative<sql::Select>(statement) || std::holds_alternative<sql::Explain>(statement) ||
           std::holds_alternative<sql::Insert>(statement) || std::holds_alternative<sql::Merge>(statement) || std::holds_alternative<sql::Update>(statement) ||
           std::holds_alternative<sql::Delete>(statement) || std::holds_alternative<sql::LockTable>(statement) || copied_to_client(statement) != nullptr;
}

// Lists every table and column that a statement can reach, by the same scoping
// rules the engine resolves names with. Where a name could mean a column of an
// enclosing query, it counts for that query's table too.
class AccessCollector {
public:
    AccessCollector(const MvccStore &store, const MvccTransaction &tx, const framework::Catalog &catalog,
                    std::vector<RowAccess> &out, std::size_t depth = 0)
        : store_(store), tx_(tx), catalog_(catalog), out_(out), depth_(depth) {}

    Status statement(const sql::Statement &statement) {
        if (const auto *read = std::get_if<sql::Select>(&statement)) {
            const auto status = select(*read, {});
            if (!status.ok() || !read->locks) return status;
            // Who holds up the changes of others must be allowed to change something.
            const auto lock = [&](const sql::Name &table, const std::optional<sql::Name> &alias, bool derived) {
                const auto &of = read->locks->of;
                const auto &name = alias ? alias->text : table.text;
                if (derived || (!of.empty() && std::ranges::none_of(of, [&](const auto &item) { return item.text == name; }))) return;
                out_.push_back({table.text, static_cast<std::uint8_t>(TablePrivilege::Update), false, false, {}, true});
            };
            lock(read->table, read->table_alias, read->from_subquery != nullptr);
            for (const auto &join : read->joins) lock(join.table, join.alias, join.derived_subquery != nullptr);
            return status;
        }
        if (const auto *lock = std::get_if<sql::LockTable>(&statement)) {
            const auto needed = lock->exclusive ? TablePrivilege::Update : TablePrivilege::Select;
            for (const auto &table : lock->tables) out_.push_back({table.text, static_cast<std::uint8_t>(needed), false, true, {}, true});
            return Status::Ok();
        }
        if (const auto *copied = copied_to_client(statement)) return select(*copied, {});
        if (const auto *explain = std::get_if<sql::Explain>(&statement)) {
            return explain->select ? select(*explain->select, {}) : Status::Ok();
        }
        if (const auto *insert = std::get_if<sql::Insert>(&statement)) {
            out_.push_back({insert->table.text, static_cast<std::uint8_t>(TablePrivilege::Insert), true, insert->columns.empty()});
            for (const auto &column : insert->columns) out_.back().written.push_back(column.text);
            const auto status = insert->select_source ? select(*insert->select_source, {}) : Status::Ok();
            if (!status.ok() || !insert->on_conflict) return status;
            const auto &conflict = *insert->on_conflict;
            return change_or_add(insert->table, bare(insert->table), {{}, "excluded"}, conflict.columns, {conflict.where.get()},
                                 {{true, {}, conflict.update ? sql::MergeAction::Update : sql::MergeAction::Nothing, conflict.assignments, {}, {}}});
        }
        if (const auto *merge = std::get_if<sql::Merge>(&statement)) {
            const auto status = select(*merge->source, {});
            return status.ok() ? change_or_add(merge->table, merge->alias ? merge->alias->text : bare(merge->table), {{}, merge->source_name}, {}, {merge->on.get()}, merge->whens) : status;
        }
        if (const auto *update = std::get_if<sql::Update>(&statement)) {
            return change(update->table.text, TablePrivilege::Update, update->where, update->where_expr.get(),
                          &update->assignments);
        }
        if (const auto *remove = std::get_if<sql::Delete>(&statement)) {
            return change(remove->table.text, TablePrivilege::Delete, remove->where, remove->where_expr.get(), nullptr);
        }
        return Status::Ok();
    }

    Status select(const sql::Select &query, NameSet ctes) {
        for (const auto &cte : query.ctes) {
            if (cte.query && cte.recursive) {
                // The first term runs before the recursive name exists, so there
                // the name still means a stored table.
                sql::Select anchor = *cte.query;
                anchor.unions.clear();
                auto status = select(anchor, ctes);
                if (!status.ok()) return status;
                ctes.insert(cte.name.text);
                for (const auto &term : cte.query->unions) {
                    if (term.right) status = select(*term.right, ctes);
                    if (!status.ok()) return status;
                }
            } else if (cte.query) {
                const auto status = select(*cte.query, ctes);
                if (!status.ok()) return status;
            }
            ctes.insert(cte.name.text);
        }

        if (query.function) {
            for (const auto &edges : query.function->edges) {
                const auto status = select(*edges.query, {});
                if (!status.ok()) return status;
            }
            if (query.function->kind == sql::TableFunction::Kind::Changes) {
                const auto &name = query.function->stream;
                streams::Stream stream;
                const auto status = streams::load(store_, tx_, name, stream);
                if (!status.ok() && status.code != UGARIT_ERR_NOT_FOUND) return status;
                if (stream.tables.empty()) stream.tables.push_back({0U, name});
                for (const auto &table : stream.tables) out_.push_back({table.name, select_privilege, false, true, {}, false, {}, name});
            }
        }

        Scope scope;
        const auto add = [&](const sql::Name &table, const std::optional<sql::Name> &alias,
                             const sql::Select *derived) -> Status {
            if (derived && derived->graph) {
                sql::Select expanded;
                auto status = graphs::expand(store_, tx_, catalog_, *derived->graph, expanded);
                if (status.ok()) {
                    // Its conditions can use the query around it.
                    status = select(expanded, {});
                }
                scope.push_back({{}, alias ? alias->text : std::string{}});
                return status;
            }
            if (derived) {
                // The arguments of a function can read the tables before it.
                if (derived->function) scopes_.push_back(scope);
                const auto status = select(*derived, ctes);
                if (derived->function) {
                    scope = std::move(scopes_.back());
                    scopes_.pop_back();
                }
                scope.push_back({{}, alias ? alias->text : std::string{}});
                return status;
            }
            scope.push_back({table.text, alias ? alias->text : table.text});
            return ctes.contains(table.text) ? Status::Ok() : source(scope.back());
        };
        const bool old_join = query.joins.empty() && query.join.has_value();
        if (query.has_from) {
            auto status = add(query.table, query.table_alias, query.from_subquery.get());
            for (const auto &join : query.joins) {
                if (status.ok()) status = add(join.table, join.alias, join.derived_subquery.get());
            }
            if (status.ok() && old_join) {
                status = add(query.join->table, query.join->alias, query.join->derived_subquery.get());
            }
            if (!status.ok()) return status;
        }

        scopes_.push_back(std::move(scope));
        const auto status = clauses(query, ctes, old_join);
        scopes_.pop_back();
        if (!status.ok()) return status;
        for (const auto &term : query.unions) {
            if (!term.right) continue;
            const auto st = select(*term.right, ctes);
            if (!st.ok()) return st;
        }
        return Status::Ok();
    }

private:
    struct Source {
        std::string name;
        std::string alias;
        std::optional<std::size_t> access{}; // Set for a stored table
        std::vector<std::string> columns{};
    };
    using Scope = std::vector<Source>;

    Status source(Source &item) {
        if (item.name.starts_with("information_schema.")) {
            out_.push_back({item.name, select_privilege, false, true});
            return Status::Ok();
        }
        framework::TableSchema table;
        auto status = catalog_.get_table(tx_, item.name, &table);
        if (status.ok()) {
            for (auto &column : table.columns) item.columns.push_back(std::move(column.name));
            item.access = out_.size();
            out_.push_back({item.name, select_privilege});
            return status;
        }
        if (status.code != UGARIT_ERR_NOT_FOUND && status.code != UGARIT_ERR_INVALID_ARG) return status;
        bool found = false;
        Bytes data;
        status = store_.get(tx_, sql_meta::view_key(item.name), &found, &data);
        if (!status.ok()) return status;
        if (!found) {
            out_.push_back({item.name, select_privilege, false, true});
            return Status::Ok();
        }
        if (depth_ == max_view_nesting) {
            return error(UGARIT_ERR_LIMIT_EXCEEDED, "Views are nested too deeply");
        }
        out_.push_back({item.name, 0});
        sql_meta::StoredView view;
        status = sql_meta::decode_view(data, item.name, view);
        if (!status.ok()) return status;
        sql::Statement definition;
        status = sql::parse(view.select_sql, definition);
        if (!status.ok()) return status;
        const auto *query = std::get_if<sql::Select>(&definition);
        if (!query) return error(UGARIT_ERR_CORRUPTION, "Invalid view definition: " + item.name);
        // A view sees neither the names nor the rows of the query around it.
        return AccessCollector(store_, tx_, catalog_, out_, depth_ + 1U).select(*query, {});
    }

    static std::string bare(const sql::Name &table) { return table.text.substr(table.text.find('.') + 1U); }

    // What MERGE and ON CONFLICT do with their table. They always read it. The new rows come from a
    // query, whose own tables are already in the list.
    Status change_or_add(const sql::Name &table, const std::string &alias, Source fresh, const std::vector<sql::Name> &key,
                         std::vector<const sql::Expr *> read, const std::vector<sql::MergeWhen> &whens) {
        using Action = sql::MergeAction;
        for (const auto &[action, privilege] : {std::pair{Action::Insert, TablePrivilege::Insert}, std::pair{Action::Update, TablePrivilege::Update}, std::pair{Action::Delete, TablePrivilege::Delete}}) {
            if (std::ranges::none_of(whens, [&](const auto &when) { return when.action == action; })) continue;
            auto &access = out_.emplace_back(RowAccess{table.text, static_cast<std::uint8_t>(privilege)});
            access.inserting = action == Action::Insert;
            for (const auto &when : whens) {
                if (when.action != action) continue;
                for (const auto &assignment : when.assignments) access.written.push_back(assignment.column.text);
                for (const auto &name : when.columns) access.written.push_back(name.text);
            }
        }
        for (const auto &when : whens) {
            read.push_back(when.condition.get());
            for (const auto &assignment : when.assignments) read.push_back(assignment.expr.get());
            for (const auto &value : when.values) read.push_back(value.get());
        }
        Source target{table.text, alias};
        auto status = source(target);
        if (!status.ok()) return status;
        Scope scope;
        scope.push_back(std::move(target));
        scope.push_back(std::move(fresh));
        scopes_.push_back(std::move(scope));
        for (const auto &name : key) column(sql::Name{alias}, name.text);
        for (const auto *expr : read) {
            if (status.ok()) status = expression(expr, {});
        }
        scopes_.pop_back();
        return status;
    }

    Status change(const std::string &table, TablePrivilege privilege, const std::optional<sql::Predicate> &where,
                  const sql::Expr *where_expr, const std::vector<sql::Assignment> *assignments) {
        out_.push_back({table, static_cast<std::uint8_t>(privilege)});
        if (assignments) {
            for (const auto &assignment : *assignments) out_.back().written.push_back(assignment.column.text);
        }
        const auto reading = out_.size();
        Source target{table, table};
        auto status = source(target);
        if (!status.ok()) return status;
        scopes_.push_back({std::move(target)});
        if (where) column(where->qualifier, where->column.text);
        status = expression(where_expr, {});
        if (assignments) {
            for (const auto &assignment : *assignments) {
                if (status.ok()) status = expression(assignment.expr.get(), {});
            }
        }
        scopes_.pop_back();
        // A change that reads nothing needs no SELECT.
        auto &access = out_[reading];
        if (!where && !where_expr && !access.all_columns && access.columns.empty()) access.mask = 0;
        return status;
    }

    Status clauses(const sql::Select &query, const NameSet &ctes, bool old_join) {
        if (query.all_columns) star(std::nullopt);
        for (const auto &item : query.items) {
            if (item.is_star) {
                star(item.qualifier);
            } else if (!item.expr) {
                if (item.column.text != "*") column(item.qualifier, item.column.text);
                for (const auto &arg : item.func_args) {
                    if (arg.is_column) column(arg.qualifier, arg.column.text);
                }
            }
        }
        for (const auto &name : query.columns) column(std::nullopt, name.text);
        if (query.where) column(query.where->qualifier, query.where->column.text);
        for (const auto &item : query.group_by) column(item.qualifier, item.column.text);
        const auto equality = [&](const sql::JoinClause &join) {
            if (join.on_expr || join.kind == sql::JoinKind::Cross) return;
            column(join.left_qualifier, join.left_column.text);
            column(join.right_qualifier, join.right_column.text);
        };
        if (old_join) equality(*query.join);

        std::vector<const sql::Expr *> expressions{query.where_expr.get(), query.having_expr.get()};
        for (const auto &item : query.items) expressions.push_back(item.expr.get());
        for (const auto &key : query.group_by_exprs) expressions.push_back(key.get());
        for (const auto &key : query.order_by) expressions.push_back(key.expr.get());
        for (const auto &join : query.joins) {
            equality(join);
            expressions.push_back(join.on_expr.get());
        }
        for (const auto *expr : expressions) {
            const auto status = expression(expr, ctes);
            if (!status.ok()) return status;
        }
        return Status::Ok();
    }

    Status expression(const sql::Expr *expr, const NameSet &ctes) {
        if (!expr) return Status::Ok();
        if (expr->kind == sql::Expr::Kind::ColumnRef) column(expr->qualifier, expr->column.text);
        if (expr->subquery) {
            const auto status = select(*expr->subquery, ctes);
            if (!status.ok()) return status;
        }
        std::vector<const sql::Expr *> parts{expr->lhs.get(), expr->rhs.get(), expr->third.get()};
        for (const auto &arg : expr->args) parts.push_back(arg.get());
        for (const auto &branch : expr->when_clauses) {
            parts.push_back(branch.when_expr.get());
            parts.push_back(branch.then_expr.get());
        }
        if (expr->window) {
            for (const auto &key : expr->window->partition_by) parts.push_back(key.get());
            for (const auto &key : expr->window->order_by) parts.push_back(key.expr.get());
        }
        for (const auto *part : parts) {
            const auto status = expression(part, ctes);
            if (!status.ok()) return status;
        }
        return Status::Ok();
    }

    // A qualifier names an alias, or else the table behind one.
    template <typename Source>
    static bool names(const Scope &scope, const std::string &qualifier, const Source &item) {
        return qualifier == item.alias ||
               (qualifier == item.name &&
                std::ranges::none_of(scope, [&](const auto &other) { return other.alias == qualifier; }));
    }

    void star(const std::optional<sql::Name> &qualifier) {
        for (const auto &item : scopes_.back()) {
            if (qualifier && !names(scopes_.back(), qualifier->text, item)) continue;
            if (item.access) out_[*item.access].all_columns = true;
        }
    }

    void column(const std::optional<sql::Name> &qualifier, const std::string &name) {
        for (auto scope = scopes_.rbegin(); scope != scopes_.rend(); ++scope) {
            // An alias of a query around this one comes before the name of a table with another alias.
            const bool alias_outside = qualifier && std::any_of(std::next(scope), scopes_.rend(), [&](const auto &outer) {
                return std::ranges::any_of(outer, [&](const auto &item) { return item.alias == qualifier->text; });
            });
            bool found = false;
            for (const auto &item : *scope) {
                if (qualifier && !names(*scope, qualifier->text, item)) continue;
                if (alias_outside && item.alias != qualifier->text) continue;
                if (!item.access || std::ranges::find(item.columns, name) == item.columns.end()) continue;
                out_[*item.access].columns.push_back(name);
                found = true;
            }
            if (found) return;
        }
    }

    const MvccStore &store_;
    const MvccTransaction &tx_;
    const framework::Catalog &catalog_;
    std::vector<RowAccess> &out_;
    std::size_t depth_;
    std::vector<Scope> scopes_;
};

Status read_memberships(const MvccStore &store, const MvccTransaction &tx, std::string_view username,
                        std::vector<std::string> &roles) {
    const auto prefix = member_prefix(username);
    std::vector<framework::MvccRow> memberships;
    const auto status = store.scan_prefix(tx, prefix, &memberships);
    if (!status.ok()) return status;
    for (const auto &membership : memberships) {
        auto role = membership.key.substr(prefix.size());
        if (!valid_name(role) || membership.value != Bytes{format_version}) {
            return error(UGARIT_ERR_CORRUPTION, "Invalid role membership record");
        }
        roles.push_back(std::move(role));
    }
    return Status::Ok();
}

// What one role may do with a table
struct RoleGrant {
    std::uint8_t privileges = 0;
    NameSet columns;        // It may read these if it cannot read the whole table.
    std::uint8_t level = 0; // It reads columns with labels up to this one.

    bool reads(const std::string &column) const { return (privileges & select_privilege) != 0 || columns.contains(column); }
};

Status read_table_grants(const MvccStore &store, const MvccTransaction &tx, std::uint64_t table_id,
                         const std::vector<std::string> &roles, std::vector<RoleGrant> &out) {
    for (const auto &role : roles) {
        auto &grant = out.emplace_back();
        auto status = read_privileges(store, tx, privilege_prefix(table_id) + role, grant.privileges);
        if (!status.ok()) return status;
        bool found = false;
        Bytes data;
        status = store.get(tx, sql_meta::col_grant_key(table_id, role), &found, &data);
        if (!status.ok()) return status;
        if (found) {
            std::vector<std::string> granted;
            status = sql_meta::decode_col_grants(data, granted);
            if (!status.ok()) return status;
            grant.columns.insert(granted.begin(), granted.end());
        }
        data.clear();
        status = store.get(tx, std::string(sql_meta::role_levels_root) + role, &found, &data);
        if (!status.ok()) return status;
        if (found) grant.level = sql_meta::decode_label(data).value_or(0U);
    }
    return Status::Ok();
}

using Labels = std::map<std::string, std::uint8_t, std::less<>>;

// The columns that a CHECK compares
Status add_checked_columns(const MvccStore &store, const MvccTransaction &tx, const framework::Catalog &catalog, const std::string &check,
                           const std::string &table, std::vector<NameSet> &out) {
    sql::Statement parsed;
    auto status = sql::parse("SELECT " + check, parsed);
    if (!status.ok()) return status;
    const auto *condition = std::get_if<sql::Select>(&parsed);
    if (condition == nullptr || condition->items.empty()) return error(UGARIT_ERR_CORRUPTION, "Invalid CHECK of " + table);
    sql::Select query = *condition;
    query.table = {table};
    query.has_from = true;
    std::vector<RowAccess> accesses;
    status = AccessCollector(store, tx, catalog, accesses).select(query, {});
    auto &names = out.emplace_back();
    for (const auto &access : accesses) names.insert(access.columns.begin(), access.columns.end());
    return status;
}

// Reading needs one role that may read the column and has its level. An error about a key, a CHECK or
// a foreign key tells something about stored values, so a change that can cause one needs the level too.
Status authorize_labels(const MvccStore &store, const MvccTransaction &tx, const framework::Catalog &catalog, const framework::TableSchema &table,
                        const RowAccess &access, const std::vector<RoleGrant> &grants) {
    if (access.locking) return Status::Ok();
    const auto denied = [&](const std::string &name, const std::string &column, std::uint8_t level) {
        return error(UGARIT_ERR_PERMISSION_DENIED, "No role of this user reads " + name + "." + column + " with the label " + std::string(sql_meta::label_levels[level]));
    };
    const auto has_level = [&](std::uint8_t level) { return std::ranges::any_of(grants, [&](const auto &grant) { return grant.level >= level; }); };
    Labels labels;
    auto status = sql_meta::load_labels(store, tx, table.name, labels);
    if (!status.ok()) return status;
    if ((access.mask & select_privilege) != 0) {
        for (const auto &[column, level] : labels) {
            if (!access.all_columns && std::ranges::find(access.columns, column) == access.columns.end()) continue;
            if (std::ranges::none_of(grants, [&](const auto &grant) { return grant.level >= level && grant.reads(column); })) return denied(table.name, column, level);
        }
    }
    const bool whole_rows = access.inserting;
    if (!whole_rows && access.written.empty()) return Status::Ok();

    sql_meta::TableExtendedMeta meta;
    status = sql_meta::load_table_meta(store, tx, table.name, meta);
    if (!status.ok()) return status;
    const auto touched = [&](const auto &columns) {
        return whole_rows || std::ranges::any_of(access.written, [&](const auto &name) { return std::ranges::find(columns, name) != std::ranges::end(columns); });
    };
    if (!labels.empty()) {
        std::vector<NameSet> together; // Columns whose values one error compares
        for (const auto &column : table.columns) {
            if (column.primary_key) together.push_back({column.name});
        }
        const auto add = [&](const std::vector<std::string> &names) { together.emplace_back(names.begin(), names.end()); };
        add(meta.composite_pk);
        for (const auto &index : table.indexes) if (index.unique) add(index.column_names);
        for (const auto &index : meta.composite_indexes) if (index.unique) add(index.columns);
        if (!whole_rows) { // A new row has only values that its writer knows.
            auto checks = meta.table_checks;
            for (const auto &column : meta.columns) if (!column.check_sql.empty()) checks.push_back(column.check_sql);
            for (const auto &check : checks) {
                status = add_checked_columns(store, tx, catalog, check, table.name, together);
                if (!status.ok()) return status;
            }
        }
        for (const auto &names : together) {
            if (!touched(names)) continue;
            for (const auto &name : names) {
                const auto label = labels.find(name);
                if (label != labels.end() && !has_level(label->second)) return denied(table.name, name, label->second);
            }
        }
    }
    for (const auto &key : meta.foreign_keys) {
        if (!touched(key.columns)) continue;
        Labels parent;
        status = sql_meta::load_labels(store, tx, key.ref_table, parent);
        if (!status.ok()) return status;
        for (const auto &[column, level] : parent) {
            if (!has_level(level) && (key.ref_columns.empty() || std::ranges::find(key.ref_columns, column) != key.ref_columns.end())) return denied(key.ref_table, column, level);
        }
    }
    return Status::Ok();
}

Status authorize_rows(const MvccStore &store, const MvccTransaction &tx, const framework::Catalog &catalog,
                      const std::vector<std::string> &roles, const std::vector<RowAccess> &accesses) {
    static constexpr std::array<std::string_view, 7> monitoring{"governance_changes", "audit_log", "slow_queries", "metrics", "health", "locks", "roles"};
    constexpr std::string_view catalog_schema = "information_schema.";
    for (const auto &access : accesses) {
        if (access.mask == 0) continue;
        if (access.table.starts_with(catalog_schema)) {
            if (std::ranges::find(monitoring, std::string_view(access.table).substr(catalog_schema.size())) !=
                monitoring.end()) {
                return error(UGARIT_ERR_PERMISSION_DENIED, access.table + " requires administrator permission");
            }
            continue;
        }
        if (!access.stream.empty()) {
            bool usable = false, secured = false;
            for (const auto &role : roles) {
                const auto status = usable ? Status::Ok() : read_marker(store, tx, std::string(streams::grants_root) + access.stream + "/" + role, usable);
                if (!status.ok()) return status;
            }
            if (!usable) return error(UGARIT_ERR_PERMISSION_DENIED, "No role of this user has the right USAGE on the stream " + access.stream);
            const auto status = sql_meta::has_row_security(store, tx, access.table, secured);
            if (!status.ok()) return status;
            if (secured) return error(UGARIT_ERR_PERMISSION_DENIED, "Only administrators read the changes of " + access.table + ", because it has a row policy or a mask");
        }
        framework::TableSchema table;
        auto status = catalog.get_table(tx, access.table, &table);
        if (status.code == UGARIT_ERR_NOT_FOUND || status.code == UGARIT_ERR_INVALID_ARG) {
            return error(UGARIT_ERR_PERMISSION_DENIED, "Table access denied");
        }
        if (!status.ok()) return status;
        auto required = access.mask;
        if (access.inserting &&
            (std::ranges::any_of(table.columns, &framework::ColumnDef::primary_key) ||
             std::ranges::any_of(table.indexes, &framework::IndexDef::unique))) {
            // A uniqueness violation would disclose the existence of a row.
            required |= select_privilege;
        } else if (access.inserting) {
            sql_meta::TableExtendedMeta meta;
            status = sql_meta::load_table_meta(store, tx, table.name, meta);
            if (!status.ok()) return status;
            if (std::ranges::any_of(meta.composite_indexes, &sql_meta::CompositeIndexMeta::unique)) required |= select_privilege;
        }
        std::vector<RoleGrant> grants;
        status = read_table_grants(store, tx, table.table_id, roles, grants);
        if (!status.ok()) return status;
        std::uint8_t allowed = 0;
        NameSet columns;
        for (const auto &grant : grants) {
            allowed = static_cast<std::uint8_t>(allowed | grant.privileges);
            columns.insert(grant.columns.begin(), grant.columns.end());
        }
        const bool covered = required == select_privilege && !access.all_columns && !columns.empty() &&
                             std::ranges::all_of(access.columns, [&](const auto &name) { return columns.contains(name); });
        if ((allowed & required) != required && !covered) return error(UGARIT_ERR_PERMISSION_DENIED, "Table access denied");
        status = authorize_labels(store, tx, catalog, table, access, grants);
        std::string server;
        if (status.ok()) status = foreign::server_of(store, tx, table.name, server);
        if (!status.ok()) return status;
        bool usable = server.empty();
        for (const auto &role : roles) {
            if (!usable) status = read_marker(store, tx, std::string(foreign::grants_root) + server + "/" + role, usable);
            if (!status.ok()) return status;
        }
        if (!usable) return error(UGARIT_ERR_PERMISSION_DENIED, table.name + " needs the right USAGE on the foreign server " + server);
    }
    return Status::Ok();
}

Status authorize_rows(const MvccStore &store, const MvccTransaction &tx, const framework::Catalog &catalog,
                      std::string_view username, const std::vector<RowAccess> &accesses) {
    std::vector<std::string> roles;
    const auto status = read_memberships(store, tx, username, roles);
    return status.ok() ? authorize_rows(store, tx, catalog, roles, accesses) : status;
}

// One event for each object that a data statement reaches.
void add_events(const std::vector<RowAccess> &accesses, bool explain, std::vector<AuditEvent> &events) {
    std::string changed;
    for (const auto &access : accesses) {
        AuditEvent event{explain ? "EXPLAIN" : "SELECT", access.table};
        if (access.locking) {
            event.action = "LOCK";
        } else if ((access.mask & ~select_privilege) != 0) {
            changed = access.table;
            if (access.mask == static_cast<std::uint8_t>(TablePrivilege::Insert)) event.action = "INSERT";
            else if (access.mask == static_cast<std::uint8_t>(TablePrivilege::Update)) event.action = "UPDATE";
            else event.action = "DELETE";
        } else if (access.table == changed) {
            continue; // The event for the change stands for reading its own table.
        }
        if (std::ranges::find(events, event) == events.end()) events.push_back(std::move(event));
    }
}

AuditEvent describe(const sql::Statement &statement) {
    const auto on = [](std::string_view action, const std::string &target) {
        return AuditEvent{std::string(action), target};
    };
    return std::visit([&](const auto &s) -> AuditEvent {
        using S = std::decay_t<decltype(s)>;
        if constexpr (std::is_same_v<S, sql::CreateTable>) return on("CREATE_TABLE", s.table.text);
        else if constexpr (std::is_same_v<S, sql::DropTable>) return on("DROP_TABLE", s.table.text);
        else if constexpr (std::is_same_v<S, sql::AlterTableStorage> || std::is_same_v<S, sql::AlterTableAddColumn> ||
                           std::is_same_v<S, sql::AlterTableDropColumn> || std::is_same_v<S, sql::AlterTableChange>) return on("ALTER_TABLE", s.table.text);
        else if constexpr (std::is_same_v<S, sql::CreatePartition>) return on("CREATE_PARTITION", s.parent_table.text);
        else if constexpr (std::is_same_v<S, sql::AlterPartition>) return on(s.detach ? "DETACH_PARTITION" : "DROP_PARTITION", s.table.text);
        else if constexpr (std::is_same_v<S, sql::AlterRetention>) return on("SET_RETENTION", s.table.text);
        else if constexpr (std::is_same_v<S, sql::CreateQualityRule>) return on("CREATE_QUALITY_RULE", s.table.text);
        else if constexpr (std::is_same_v<S, sql::DropQualityRule>) return on("DROP_QUALITY_RULE", s.table.text);
        else if constexpr (std::is_same_v<S, sql::CheckQuality>) return on("CHECK_QUALITY", s.table ? s.table->text : std::string());
        else if constexpr (std::is_same_v<S, sql::DefineDomain>) return on(s.alter ? "ALTER_DATA_DOMAIN" : "CREATE_DATA_DOMAIN", s.name.text);
        else if constexpr (std::is_same_v<S, sql::DropDomain>) return on("DROP_DATA_DOMAIN", s.name.text);
        else if constexpr (std::is_same_v<S, sql::SetTableDomain>) return on("SET_DATA_DOMAIN", s.table.text);
        else if constexpr (std::is_same_v<S, sql::AlterCopies>) return on("SET_COPIES", s.table.text);
        else if constexpr (std::is_same_v<S, sql::CopyTable>) return on(s.from_file ? "COPY_FROM" : "COPY_TO", s.table.text);
        else if constexpr (std::is_same_v<S, sql::BackupDatabase>) return on("BACKUP_DATABASE", s.path);
        else if constexpr (std::is_same_v<S, sql::ChangeKey>) return on("CHANGE_KEY", std::string());
        else if constexpr (std::is_same_v<S, sql::VacuumStmt>) return on("VACUUM", s.table ? s.table->text : std::string());
        else if constexpr (std::is_same_v<S, sql::Reindex>) return on(s.only_check ? "CHECK_INDEXES" : "REINDEX", s.table.text);
        else if constexpr (std::is_same_v<S, sql::AnalyzeTable>) return on("ANALYZE", s.table.text);
        else if constexpr (std::is_same_v<S, sql::CreateIndex>) return on("CREATE_INDEX", s.table.text);
        else if constexpr (std::is_same_v<S, sql::DropIndex>) return on("DROP_INDEX", s.table.text);
        else if constexpr (std::is_same_v<S, sql::CreateView>) return on("CREATE_VIEW", s.name.text);
        else if constexpr (std::is_same_v<S, sql::DropView>) return on("DROP_VIEW", s.name.text);
        else if constexpr (std::is_same_v<S, sql::CreateGraph>) return on("CREATE_PROPERTY_GRAPH", s.name.text);
        else if constexpr (std::is_same_v<S, sql::DropGraph>) return on("DROP_PROPERTY_GRAPH", s.name.text);
        else if constexpr (std::is_same_v<S, sql::CreateServer>) return on("CREATE_SERVER", s.name.text);
        else if constexpr (std::is_same_v<S, sql::DropServer>) return on("DROP_SERVER", s.name.text);
        else if constexpr (std::is_same_v<S, sql::CreateForeignTable>) return on("CREATE_FOREIGN_TABLE", s.table.table.text);
        else if constexpr (std::is_same_v<S, sql::CreateStream>) return on("CREATE_STREAM", s.name.text);
        else if constexpr (std::is_same_v<S, sql::DropStream>) return on("DROP_STREAM", s.name.text);
        else if constexpr (std::is_same_v<S, sql::CreatePipe>) return on("CREATE_PIPE", s.name.text);
        else if constexpr (std::is_same_v<S, sql::AlterPipe>) return on("ALTER_PIPE", s.name.text);
        else if constexpr (std::is_same_v<S, sql::DropPipe>) return on("DROP_PIPE", s.name.text);
        else if constexpr (std::is_same_v<S, sql::CreateModel>) return on("CREATE_MODEL", s.name.text);
        else if constexpr (std::is_same_v<S, sql::DropModel>) return on("DROP_MODEL", s.name.text);
        else if constexpr (std::is_same_v<S, sql::ChangeModelPrivilege>) return on(s.revoke ? "REVOKE" : "GRANT", s.model.text);
        else if constexpr (std::is_same_v<S, sql::ChangeStreamPrivilege>) return on(s.revoke ? "REVOKE" : "GRANT", s.stream.text);
        else if constexpr (std::is_same_v<S, sql::ChangeServerPrivilege>) return on(s.revoke ? "REVOKE" : "GRANT", s.server.text);
        else if constexpr (std::is_same_v<S, sql::CreateMaterializedView>) return on("CREATE_MATERIALIZED_VIEW", s.name.text);
        else if constexpr (std::is_same_v<S, sql::RefreshMaterializedView>) return on("REFRESH_MATERIALIZED_VIEW", s.name.text);
        else if constexpr (std::is_same_v<S, sql::DropMaterializedView>) return on("DROP_MATERIALIZED_VIEW", s.name.text);
        else if constexpr (std::is_same_v<S, sql::CreateTrigger>) return on("CREATE_TRIGGER", s.table.text);
        else if constexpr (std::is_same_v<S, sql::DropTrigger>) return on("DROP_TRIGGER", s.table ? s.table->text : "");
        else if constexpr (std::is_same_v<S, sql::CreatePolicy>) return on("CREATE_POLICY", s.table.text);
        else if constexpr (std::is_same_v<S, sql::DropPolicy>) return on("DROP_POLICY", s.table.text);
        else if constexpr (std::is_same_v<S, sql::CreateMaskingPolicy>) return on("CREATE_MASKING_POLICY", s.table.text);
        else if constexpr (std::is_same_v<S, sql::DropMaskingPolicy>) return on("DROP_MASKING_POLICY", s.table.text);
        else if constexpr (std::is_same_v<S, sql::LabelColumn>) return on(s.on_role ? "LABEL_ROLE" : "LABEL_COLUMN", s.table.text);
        else if constexpr (std::is_same_v<S, sql::CreateAuditPolicy>) return on("CREATE_AUDIT_POLICY", s.table ? s.table->text : "");
        else if constexpr (std::is_same_v<S, sql::DropAuditPolicy>) return on("DROP_AUDIT_POLICY", s.name.text);
        else if constexpr (std::is_same_v<S, sql::ChangeTablePrivileges>) return on(s.revoke ? "REVOKE" : "GRANT", s.table.text);
        else if constexpr (std::is_same_v<S, sql::ChangeRoutinePrivilege>) return on(s.revoke ? "REVOKE" : "GRANT", s.routine.text);
        else if constexpr (std::is_same_v<S, sql::ChangeSequencePrivilege>) return on(s.revoke ? "REVOKE" : "GRANT", s.sequence.text);
        else if constexpr (std::is_same_v<S, sql::ChangeMembership>) return on(s.revoke ? "REVOKE_ROLE" : "GRANT_ROLE", s.role.text);
        else if constexpr (std::is_same_v<S, sql::CreateUser>) return on("CREATE_USER", s.user.text);
        else if constexpr (std::is_same_v<S, sql::AlterUserPassword>) return on("ALTER_USER", s.user.text);
        else if constexpr (std::is_same_v<S, sql::DropUser>) return on("DROP_USER", s.user.text);
        else if constexpr (std::is_same_v<S, sql::CreateRole>) return on("CREATE_ROLE", s.role.text);
        else if constexpr (std::is_same_v<S, sql::DropRole>) return on("DROP_ROLE", s.role.text);
        else if constexpr (std::is_same_v<S, sql::CallRoutine>) return on("CALL", s.routine.text);
        else return on("SQL", "");
    }, statement);
}

} // namespace

struct SessionTxState {
    std::mutex mu;
    bool active = false;
    bool failed = false;
    framework::MvccTransaction tx;
    bool fresh = false; // Nothing has used its snapshot yet
    std::vector<std::string> savepoints; // The names of the savepoints of tx, by their number
    std::vector<framework::prepared::Appended> appended;     // For PREPARE TRANSACTION
    std::vector<std::size_t> appended_before;     // How many of them there were at each savepoint
    std::chrono::milliseconds lock_timeout{0};
    std::optional<std::size_t> parallel_workers; // Else as many as the server allows
    std::unordered_map<std::string, std::string> prepared_statements;
    std::unordered_map<std::string, std::int64_t> sequence_values;
    std::vector<std::string> search_path{"public"};
};

bool SqlSession::in_transaction() const {
    if (!tx_state_) return false;
    const std::lock_guard lock(tx_state_->mu);
    return tx_state_->active;
}

void Database::discard_locked(MvccTransaction &tx) {
    if (!statement_context.keep_transaction) store_->abort(tx);
}

Status SqlAccess::visible_objects(Database &db, const MvccTransaction &tx, std::string_view username, Visible &out) {
    const auto &store = *db.store_;
    std::vector<std::string> roles;
    auto status = read_memberships(store, tx, username, roles);
    if (!status.ok()) return status;
    std::vector<framework::TableSchema> tables;
    status = db.catalog_->list_tables(tx, &tables);
    if (!status.ok()) return status;
    for (const auto &table : tables) {
        std::vector<RoleGrant> grants;
        status = read_table_grants(store, tx, table.table_id, roles, grants);
        if (!status.ok()) return status;
        if (std::ranges::any_of(grants, [](const auto &grant) { return grant.privileges != 0 || !grant.columns.empty(); })) out.tables.insert(table.name);
        Labels labels;
        status = sql_meta::load_labels(store, tx, table.name, labels);
        if (!status.ok()) return status;
        for (const auto &[column, level] : labels) {
            if (std::ranges::none_of(grants, [&](const auto &grant) { return grant.level >= level && grant.reads(column); })) out.hidden_columns.insert(table.name + '.' + column);
        }
    }
    constexpr std::string_view views_root = "__sys/views/";
    std::vector<framework::MvccRow> rows;
    status = store.scan_prefix(tx, views_root, &rows);
    if (!status.ok()) return status;
    for (const auto &row : rows) {
        // A view is visible to those who can read it.
        sql::Select select;
        select.table = {row.key.substr(views_root.size())};
        select.all_columns = true;
        std::vector<RowAccess> accesses;
        status = AccessCollector(store, tx, *db.catalog_, accesses).select(select, {});
        if (status.ok()) status = authorize_rows(store, tx, *db.catalog_, roles, accesses);
        if (status.ok()) out.tables.insert(select.table.text);
        else if (status.code == UGARIT_ERR_IO || status.code == UGARIT_ERR_CORRUPTION) return status;
    }
    // A graph is visible to those who can see all of its tables.
    rows.clear();
    status = store.scan_prefix(tx, std::string(graphs::root), &rows);
    for (const auto &row : rows) {
        sql::CreateGraph graph;
        const sql::Name name{row.key.substr(graphs::root.size()), 0};
        if (status.ok()) status = graphs::load(store, tx, name, graph);
        if (!status.ok()) return status;
        const auto seen = [&](const auto &element) { return out.tables.contains(element.table.text); };
        if (std::ranges::all_of(graph.vertices, seen) && std::ranges::all_of(graph.edges, seen)) out.graphs.insert(name.text);
    }
    const auto granted = [&](std::string_view root, std::size_t skip, NameSet &names) {
        std::vector<framework::MvccRow> grants;
        const auto st = store.scan_prefix(tx, root, &grants);
        for (const auto &grant : grants) {
            const auto role = grant.key.rfind('/');
            if (std::ranges::find(roles, grant.key.substr(role + 1U)) == roles.end()) continue;
            auto name = grant.key.substr(root.size(), role - root.size());
            names.insert(skip != 0U ? name.substr(name.find('/') + 1U) : name);
        }
        return st;
    };
    status = granted(exec_grants_root, 1U, out.routines);
    if (status.ok()) status = granted(sequence_grants_root, 0U, out.sequences);
    if (status.ok()) status = granted(streams::grants_root, 0U, out.streams);
    if (status.ok()) status = granted(models::grants_root, 0U, out.models);
    return status.ok() ? granted(foreign::grants_root, 0U, out.servers) : status;
}

// Decoding many values costs more than most queries, so the result is kept.
struct StatisticsCache {
    struct Entry {
        Bytes stored;
        std::shared_ptr<const sql_meta::StoredTableStats> decoded;
    };
    static constexpr std::size_t max_tables = 1024;
    std::mutex mu;
    std::unordered_map<std::string, Entry> tables;
};

std::shared_ptr<StatisticsCache> make_statistics_cache() { return std::make_shared<StatisticsCache>(); }

Status SqlAccess::table_statistics(Database &db, const MvccTransaction &tx, const std::string &table,
                                   std::shared_ptr<const sql_meta::StoredTableStats> &out) {
    out.reset();
    bool found = false;
    Bytes stored;
    auto status = db.store_->get(tx, sql_meta::stats_key(table), &found, &stored);
    if (!status.ok() || !found) return status;
    auto &cache = *db.statistics_;
    const std::lock_guard lock(cache.mu);
    // A transaction can see other statistics than the one before it.
    if (const auto it = cache.tables.find(table); it != cache.tables.end() && it->second.stored == stored) {
        out = it->second.decoded;
        return Status::Ok();
    }
    auto decoded = std::make_shared<sql_meta::StoredTableStats>();
    status = sql_meta::decode_table_stats(stored, *decoded);
    if (!status.ok()) return status;
    out = decoded;
    if (cache.tables.size() >= StatisticsCache::max_tables) cache.tables.clear();
    cache.tables[table] = {std::move(stored), std::move(decoded)};
    return Status::Ok();
}

Status SqlAccess::open_model(Database &db, const MvccTransaction &tx, const std::string &name, std::string_view username, bool admin,
                             models::Entry &entry, std::shared_ptr<const onnx::Model> &out) {
    const auto &store = *db.store_;
    auto status = models_allowed(db);
    if (status.ok() && !admin && statement_context.trigger_depth == 0U) {
        std::vector<std::string> roles;
        status = read_memberships(store, tx, username, roles);
        bool granted = false;
        for (const auto &role : roles) {
            if (status.ok() && !granted) status = read_marker(store, tx, std::string(models::grants_root) + name + "/" + role, granted);
        }
        if (status.ok() && !granted) return error(UGARIT_ERR_PERMISSION_DENIED, "No role of this user has the right USAGE on the model " + name);
    }
    if (status.ok()) status = models::load(store, tx, name, entry);
    return status.ok() ? models::open(store, tx, entry, *db.model_cache_, out) : status;
}

Status SqlAccess::sequence_value(Database &db, MvccTransaction &tx, const std::string &name, bool advance,
                                 std::string_view username, bool admin, std::int64_t &out) {
    auto &store = *db.store_;
    const auto key = sql_meta::sequence_key(name);
    bool found = false;
    Bytes own;
    auto status = store.get(tx, key, &found, &own);
    if (!status.ok()) return status;
    if (!admin && statement_context.trigger_depth == 0U) {
        std::vector<std::string> roles;
        status = read_memberships(store, tx, username, roles);
        if (!status.ok()) return status;
        bool granted = false;
        for (const auto &role : roles) {
            status = read_marker(store, tx, sequence_grant_key(name, role), granted);
            if (!status.ok()) return status;
            if (granted) break;
        }
        if (!granted) return error(UGARIT_ERR_PERMISSION_DENIED, "Sequence access denied");
    }
    if (!found) return error(UGARIT_ERR_NOT_FOUND, "Unknown sequence " + name);
    if (advance && !db.main_locked()) return db.standby_error_locked("NEXTVAL");

    auto *session = statement_context.sequence_values;
    if (!advance && session) {
        if (const auto last = session->find(name); last != session->end()) {
            out = last->second;
            return Status::Ok();
        }
    }

    std::lock_guard lock(db.sequence_mu_);
    MvccTransaction latest;
    status = store.begin(&latest);
    if (!status.ok()) return status;
    bool committed = false;
    Bytes current;
    status = store.get(latest, key, &committed, &current);
    store.abort(latest);
    if (!status.ok()) return status;

    sql_meta::StoredSequence record;
    status = sql_meta::decode_sequence(committed ? current : own, record);
    if (!status.ok()) return status;
    Database::LiveSequence created; // By this transaction, which alone can use it
    auto &live = committed ? db.sequences_[name] : created;
    if (!committed || live.stored != current) {
        live = {current, record.current_value, record.increment_by, record.initialized, false};
    }
    if (advance) {
        if (live.started && !framework::checked_add(live.value, live.increment, live.value)) {
            return error(UGARIT_ERR_LIMIT_EXCEEDED, "Sequence " + name + " is exhausted");
        }
        live.started = true;
        if (committed) {
            live.dirty = true;
            db.sequences_dirty_ = true;
        } else {
            record.current_value = live.value;
            record.initialized = true;
            status = store.put(tx, key, sql_meta::encode_sequence(record));
            if (!status.ok()) return status;
        }
        if (session) (*session)[name] = live.value;
    } else if (!live.started) {
        return error(UGARIT_ERR_INVALID_ARG, "CURRVAL called before NEXTVAL on " + name);
    }
    out = live.value;
    return Status::Ok();
}

Status Database::flush_sequences_locked() {
    if (!sequences_dirty_) return Status::Ok();
    std::lock_guard lock(sequence_mu_);
    MvccTransaction tx;
    auto status = store_->begin(&tx);
    if (!status.ok()) return status;
    std::vector<std::pair<LiveSequence *, Bytes>> written;
    for (auto entry = sequences_.begin(); entry != sequences_.end();) {
        auto &live = entry->second;
        if (!live.dirty) { ++entry; continue; }
        const auto key = sql_meta::sequence_key(entry->first);
        bool found = false;
        Bytes current;
        status = store_->get(tx, key, &found, &current);
        if (!status.ok()) return status;
        if (!found || current != live.stored) { // Dropped or created again meanwhile
            entry = sequences_.erase(entry);
            continue;
        }
        auto data = sql_meta::encode_sequence({entry->first, live.value, live.increment, true});
        status = store_->put(tx, key, data);
        if (!status.ok()) return status;
        written.emplace_back(&live, std::move(data));
        ++entry;
    }
    status = store_->commit(tx);
    if (!status.ok()) return status;
    for (auto &[live, data] : written) {
        live->stored = std::move(data);
        live->dirty = false;
    }
    sequences_dirty_ = false;
    return Status::Ok();
}

Status Database::bootstrap_admin(std::string_view username, std::string_view password) {
    std::unique_lock lock(lifecycle_mu_);
    if (!open_) return error(UGARIT_ERR_INVALID_ARG, "Database is not open");
    MvccTransaction tx;
    auto status = store_->begin(&tx);
    if (!status.ok()) return status;
    bool initialized = false;
    status = read_marker(*store_, tx, bootstrap_key, initialized);
    if (!status.ok()) return status;
    if (initialized) return error(UGARIT_ERR_ALREADY_EXISTS, "Database administrator already initialized");
    store_->abort(tx);
    const auto scope = session_scope_;
    const auto queue = provisioning_;
    lock.unlock();
    UserRecord record;
    status = prepare_user(*queue, username, password, record);
    if (!status.ok()) return status;
    lock.lock();
    if (session_scope_ != scope) return error(UGARIT_ERR_PERMISSION_DENIED, "Database changed during administrator setup");
    status = store_->begin(&tx);
    if (!status.ok()) return status;
    status = read_marker(*store_, tx, bootstrap_key, initialized);
    if (!status.ok()) return status;
    if (initialized) return error(UGARIT_ERR_ALREADY_EXISTS, "Database administrator already initialized");
    status = create_user(*store_, tx, username, record, true);
    if (!status.ok()) return status;
    status = store_->put(tx, bootstrap_key, {format_version});
    return status.ok() ? store_->commit(tx) : status;
}

Status Database::authenticate(std::string_view username, std::string_view password, SqlSession &out) {
    out = {};
    if (!valid_name(username) || password.empty() || password.size() > 1024) {
        return error(UGARIT_ERR_PERMISSION_DENIED, "Invalid credentials");
    }
    UserRecord record;
    bool found = false;
    std::shared_ptr<const int> scope;
    {
        std::shared_lock lock(lifecycle_mu_);
        if (!open_) return error(UGARIT_ERR_INVALID_ARG, "Database is not open");
        MvccTransaction tx;
        auto status = store_->begin(&tx);
        if (!status.ok()) return status;
        status = read_user(*store_, tx, username, record, found);
        if (!status.ok()) return status;
        scope = session_scope_;
    }

    // Unknown users also take the derivation path. Password verification
    // doesn't hold the database lifecycle lock during the expensive hash.
    UserRecord candidate;
    candidate.salt = record.salt;
    candidate.iterations = record.iterations;
    auto status = derive_verifier(password, candidate);
    if (!status.ok()) return status;
    const bool match = ugarit_crypto_ct_equal(record.stored_key.data(), candidate.stored_key.data(),
                                              candidate.stored_key.size()) == 1;
    if (!found || !match) return error(UGARIT_ERR_PERMISSION_DENIED, "Invalid credentials");

    std::shared_lock lock(lifecycle_mu_);
    if (scope != session_scope_) return error(UGARIT_ERR_PERMISSION_DENIED, "Database session expired");
    MvccTransaction tx;
    status = store_->begin(&tx);
    if (!status.ok()) return status;
    status = read_session_user(*store_, tx, username, record.salt, candidate);
    if (!status.ok()) return status;
    out.username_ = username;
    out.credential_salt_ = record.salt;
    out.database_scope_ = scope;
    out.tx_state_ = std::make_shared<SessionTxState>();
    return Status::Ok();
}

Status Database::authorize_listener(const SqlSession &session, std::array<std::uint8_t, 32> &secret) {
    std::shared_lock lock(lifecycle_mu_);
    if (!open_ || session.database_scope_.lock() != session_scope_) {
        return error(UGARIT_ERR_PERMISSION_DENIED, "A session from this database is required");
    }
    MvccTransaction tx;
    auto status = store_->begin(&tx);
    if (!status.ok()) return status;
    UserRecord user;
    status = read_session_user(*store_, tx, session.username_, session.credential_salt_, user);
    if (!status.ok()) return status;
    return user.admin ? ks_->get_fake_salt_secret(&secret) :
        error(UGARIT_ERR_PERMISSION_DENIED, "Database administrator permission required");
}

Status Database::load_scram_verifier(std::string_view username, framework::AuthUserRecord &verifier,
                                    SqlSession &pending) {
    pending = {};
    if (!valid_name(username)) return error(UGARIT_ERR_NOT_FOUND, "Database user does not exist");
    std::shared_lock lock(lifecycle_mu_);
    if (!open_) return error(UGARIT_ERR_PERMISSION_DENIED, "Database session required");
    MvccTransaction tx;
    auto status = store_->begin(&tx);
    if (!status.ok()) return status;
    UserRecord record;
    bool found = false;
    status = read_user(*store_, tx, username, record, found);
    if (!status.ok()) return status;
    if (!found) return error(UGARIT_ERR_NOT_FOUND, "Database user does not exist");
    verifier.username = username;
    verifier.salt = record.salt;
    verifier.iterations = record.iterations;
    verifier.stored_key = record.stored_key;
    verifier.server_key = record.server_key;
    pending.username_ = username;
    pending.credential_salt_ = record.salt;
    pending.database_scope_ = session_scope_;
    pending.tx_state_ = std::make_shared<SessionTxState>();
    return Status::Ok();
}

Status Database::validate_scram_session(const SqlSession &pending) {
    std::shared_lock lock(lifecycle_mu_);
    if (!open_ || pending.database_scope_.lock() != session_scope_) {
        return error(UGARIT_ERR_PERMISSION_DENIED, "Database session required");
    }
    MvccTransaction tx;
    auto status = store_->begin(&tx);
    if (!status.ok()) return status;
    UserRecord user;
    return read_session_user(*store_, tx, pending.username_, pending.credential_salt_, user);
}

Status Database::execute_sql(const SqlSession &session, std::string_view input,
                             sql::QueryResult &out, std::string_view new_user_password) {
    return execute_sql_bounded(session, input, out, new_user_password,
                               std::numeric_limits<std::size_t>::max());
}

Status Database::append_audit_events_locked(MvccTransaction &tx, std::string_view username,
                                            const std::vector<AuditEvent> &events, std::string_view status_str) {
    if (events.empty()) return Status::Ok();
    std::vector<framework::MvccRow> policies;
    auto st = store_->scan_prefix(tx, "__sys/gov/audit_policies/", &policies);
    if (!st.ok()) return st;
    NameSet watched;
    for (const auto &policy : policies) watched.emplace(policy.value.begin(), policy.value.end());

    const std::time_t now = std::time(nullptr);
    std::tm tm_utc{};
#if defined(_WIN32)
    gmtime_s(&tm_utc, &now);
#else
    gmtime_r(&now, &tm_utc);
#endif
    char tbuf[32]{};
    std::strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%S", &tm_utc);
    for (const auto &event : events) {
        if (event.target == "information_schema.audit_log") continue;
        // A backup reads every table, and nobody asked for a removal at this time.
        const bool always = event.action.ends_with("_AUDIT_POLICY") || event.action == "BACKUP_DATABASE" || event.action == "REMOVE_OLD_PARTITION";
        if (!always && !watched.contains("") && !watched.contains(event.target)) continue;
        if (!main_locked()) return standby_error_locked("What an audit policy watches");
        std::uint64_t seq = 0;
        {
            std::lock_guard lock(audit_mu_);
            const auto term = cluster_ ? cluster_->writable_term() : 0U;
            if (last_audit_seq_ == 0 || audit_term_ != term) {
                last_audit_seq_ = 0;
                audit_term_ = term;
                MvccTransaction latest;
                st = store_->begin(&latest);
                if (!st.ok()) return st;
                std::vector<framework::MvccRow> existing;
                st = store_->scan_prefix(latest, "__sys/gov/audit_log/", &existing);
                if (!st.ok()) return st;
                if (!existing.empty()) {
                    sql_meta::StoredAuditEntry last{};
                    st = sql_meta::decode_audit_entry(existing.back().value, last);
                    if (!st.ok()) return st;
                    last_audit_seq_ = last.seq;
                }
            }
            seq = ++last_audit_seq_;
        }
        char kbuf[64]{};
        std::snprintf(kbuf, sizeof(kbuf), "__sys/gov/audit_log/%016llu", static_cast<unsigned long long>(seq));
        st = store_->put(tx, kbuf, sql_meta::encode_audit_entry({seq, tbuf, std::string(username), event.action,
                                                                 event.target, std::string(status_str)}));
        if (!st.ok()) return st;
    }
    return Status::Ok();
}

Status Database::label_copy_locked(MvccTransaction &tx, const sql::Select &query, const std::string &copy, const std::vector<framework::ColumnDef> &columns) {
    std::vector<RowAccess> accesses;
    auto status = AccessCollector(*store_, tx, *catalog_, accesses).select(query, {});
    std::uint8_t highest = 0;
    for (const auto &access : accesses) {
        Labels labels;
        if (status.ok()) status = sql_meta::load_labels(*store_, tx, access.table, labels);
        for (const auto &[column, level] : labels) {
            if (access.all_columns || std::ranges::find(access.columns, column) != access.columns.end()) highest = std::max(highest, level);
        }
    }
    for (const auto &column : columns) {
        if (status.ok() && highest != 0U) status = store_->put(tx, sql_meta::label_key(copy, column.name), sql_meta::encode_label(highest));
    }
    return status;
}

Status Database::audit_script_statement_locked(const MvccTransaction &tx, const sql::Statement &statement) {
    if (!statement_context.audit) return Status::Ok();
    std::vector<RowAccess> accesses;
    const auto status = AccessCollector(*store_, tx, *catalog_, accesses).statement(statement);
    add_events(accesses, std::holds_alternative<sql::Explain>(statement), *statement_context.audit);
    return status;
}

Status Database::commit_audit_events_locked(std::string_view username, const std::vector<AuditEvent> &events,
                                            std::string_view status_str) {
    if (events.empty()) return Status::Ok();
    MvccTransaction tx;
    auto status = store_->begin(&tx);
    if (status.ok()) status = append_audit_events_locked(tx, username, events, status_str);
    return status.ok() ? store_->commit(tx) : status;
}

// Writes the schema in front of every table name that has none, as search_path
// says: the first schema that has the table, or for a new table the first schema
// that exists.
Status Database::apply_search_path_locked(const MvccTransaction &tx, const std::vector<std::string> &path,
                                          std::string_view input, sql::Statement &statement, std::string &rewritten) const {
    std::map<std::size_t, sql::BareTableName> names;
    sql::Statement parsed;
    auto status = sql::parse(input, parsed, &names);
    if (!status.ok() || names.empty()) return status;

    const auto has = [&](const std::string &key, bool &found) {
        std::vector<std::uint8_t> ignored;
        return store_->get(tx, key, &found, &ignored);
    };
    std::map<std::string, std::string, std::less<>> schemas; // Of each name, empty for public
    std::map<std::size_t, std::string> prefixes;
    for (const auto &[offset, table] : names) {
        if (!table.declared) continue;
        bool found = false;
        for (const auto &schema : path) {
            found = schema == "public";
            if (!found) status = has(sql_meta::schema_key(schema), found);
            if (!status.ok()) return status;
            if (!found) continue;
            schemas[table.text] = schema == "public" ? "" : schema;
            break;
        }
        if (!found) return error(UGARIT_ERR_INVALID_ARG, "No schema of search_path exists");
    }
    for (const auto &[offset, table] : names) {
        auto it = schemas.find(table.text);
        if (it == schemas.end()) {
            std::string chosen;
            bool found = false;
            for (const auto &schema : path) {
                const auto name = schema == "public" ? table.text : schema + "." + table.text;
                framework::TableSchema ignored;
                status = catalog_->get_table(tx, name, &ignored);
                found = status.ok();
                if (!found && status.code != UGARIT_ERR_NOT_FOUND) return status;
                for (const auto &key : {sql_meta::view_key(name), sql_meta::matview_key(name), graphs::key_of(name)}) {
                    if (found) break;
                    status = has(key, found);
                    if (!status.ok()) return status;
                }
                if (!found) continue;
                if (schema != "public") chosen = schema;
                break;
            }
            if (!found && std::find(path.begin(), path.end(), "public") == path.end()) {
                // Without a schema the name would mean the table in public.
                const auto first = std::find_if(path.begin(), path.end(), [](const auto &schema) { return !schema.empty(); });
                if (first == path.end()) return error(UGARIT_ERR_NOT_FOUND, "Table not found: " + table.text + " (search_path is empty)");
                chosen = *first;
            }
            it = schemas.emplace(table.text, std::move(chosen)).first;
        }
        if (it->second.empty()) continue;
        auto &prefix = prefixes[offset];
        prefix = "\"";
        for (const char c : it->second) prefix.append(c == '"' ? 2U : 1U, c);
        prefix += "\".";
    }
    if (prefixes.empty()) return Status::Ok();
    std::size_t done = 0;
    for (const auto &[offset, prefix] : prefixes) {
        rewritten += input.substr(done, offset - done);
        rewritten += prefix;
        done = offset;
    }
    rewritten += input.substr(done);
    return sql::parse(rewritten, statement);
}

Status Database::vacuum_statement(const SqlSession &session, const sql::VacuumStmt &vacuum, sql::QueryResult &out) {
    std::vector<std::string> merges; // Column tables with changes beside their segments
    std::vector<std::string> bitmaps; // Tables with rows that changed since their bitmap indexes were built
    std::vector<std::string> splits; // Tables whose partitions have no storage of their own yet
    std::uint64_t before = 0;
    const auto locked = [&](const std::function<Status(MvccTransaction &)> &work) -> Status {
        { const std::lock_guard gate(gate_); }
        const std::shared_lock lock(lifecycle_mu_);
        if (!open_ || session.database_scope_.lock() != session_scope_) {
            return error(UGARIT_ERR_PERMISSION_DENIED, "Database session required");
        }
        MvccTransaction tx;
        auto status = store_->begin(&tx);
        if (status.ok()) status = work(tx);
        if (tx.is_active()) store_->abort(tx);
        return status;
    };
    auto status = locked([&](MvccTransaction &tx) -> Status {
        UserRecord user;
        auto st = read_session_user(*store_, tx, session.username_, session.credential_salt_, user);
        if (!st.ok()) return st;
        if (!user.admin) return error(UGARIT_ERR_PERMISSION_DENIED, "Database administrator permission required");
        std::vector<framework::TableSchema> tables(1U);
        st = vacuum.table ? catalog_->get_table(tx, vacuum.table->text, &tables[0]) : catalog_->list_tables(tx, &tables);
        for (std::size_t i = 0; i < tables.size() && st.ok(); ++i) {
            TableStorageKind kind = TableStorageKind::Row;
            st = get_table_storage_kind_locked(tx, tables[i].name, kind);
            bool changed = false;
            if (st.ok() && kind == TableStorageKind::Column) st = ColumnStore(*store_, *catalog_).has_changes(tx, tables[i], changed);
            if (changed) merges.push_back(tables[i].name);
            sql_partitions::Partitioning partitions;
            if (st.ok() && store_->pages()) st = sql_partitions::load(*store_, tx, tables[i], partitions);
            if (partitions.meta && !partitions.split()) splits.push_back(tables[i].name);
            sql_meta::TableExtendedMeta meta;
            if (st.ok()) st = sql_meta::load_table_meta(*store_, tx, tables[i].name, meta);
            std::size_t changes = 0;
            for (const auto &index : meta.composite_indexes) {
                if (!st.ok() || changes != 0U || index.kind != sql::IndexKind::Bitmap) continue;
                st = sql_indexes::count_changes(*store_, tx, sql_indexes::root_of(tables[i].table_id, index), 1U, changes);
            }
            if (changes != 0U) bitmaps.push_back(tables[i].name);
        }
        if (const auto pages = store_->pages()) before = pages->stats().file_pages * framework::PAGE_BYTES;
        return st;
    });
    const auto first_bitmap = splits.size() + merges.size();
    for (std::size_t i = 0; i < first_bitmap + bitmaps.size() && status.ok(); ++i) {
        std::vector<std::string> names;
        status = i < splits.size() ? split_partitions(splits[i])
                 : i < first_bitmap ? merge_column_table(merges[i - splits.size()])
                                    : rebuild_indexes(bitmaps[i - first_bitmap], std::nullopt, true, names);
        // Without a name a table that is in use or gone waits for the next time.
        if (!vacuum.table && (status.code == UGARIT_ERR_WRITE_BUSY || status.code == UGARIT_ERR_STALE_SNAPSHOT ||
                              status.code == UGARIT_ERR_NOT_FOUND)) {
            status = Status::Ok();
        }
    }
    for (std::size_t done = 1U; done != 0U && status.ok();) status = reclaim_dropped_tables(16U, &done);
    if (status.ok()) status = shrink_storage();
    const auto logged = locked([&](MvccTransaction &tx) -> Status {
        if (const auto pages = store_->pages()) {
            for (const char *name : {"file_bytes_before", "file_bytes_after"}) out.columns.push_back({name, framework::ColumnType::INT64, false, false});
            out.rows.push_back({static_cast<std::int64_t>(before),
                                static_cast<std::int64_t>(pages->stats().file_pages * framework::PAGE_BYTES)});
        }
        std::vector<framework::MvccRow> policy;
        const auto st = store_->scan_prefix_page(tx, "__sys/gov/audit_policies/", {}, 1U, &policy);
        store_->abort(tx);
        if (!st.ok() || policy.empty()) return st;
        return commit_audit_events_locked(session.username_, {AuditEvent{"VACUUM", vacuum.table ? vacuum.table->text : std::string()}},
                                          status.ok() ? "ALLOW" : "DENY");
    });
    if (status.ok()) status = logged;
    if (status.ok()) monitor_.record_vacuum();
    else out = {};
    return status;
}

Status Database::run_as_admin(const SqlSession &session, const std::string &action, const std::string &object, const std::function<Status()> &work) {
    bool audited = false;
    const auto check = [&]() -> Status {
        { const std::lock_guard gate(gate_); }
        const std::shared_lock lock(lifecycle_mu_);
        if (!open_ || session.database_scope_.lock() != session_scope_) {
            return error(UGARIT_ERR_PERMISSION_DENIED, "Database session required");
        }
        MvccTransaction tx;
        auto status = store_->begin(&tx);
        std::vector<framework::MvccRow> policy;
        if (status.ok()) status = store_->scan_prefix_page(tx, "__sys/gov/audit_policies/", {}, 1U, &policy);
        audited = !policy.empty();
        UserRecord user;
        if (status.ok()) status = read_session_user(*store_, tx, session.username_, session.credential_salt_, user);
        if (tx.is_active()) store_->abort(tx);
        if (status.ok() && !user.admin) status = error(UGARIT_ERR_PERMISSION_DENIED, "Database administrator permission required");
        if (status.ok() && audited && !main_locked()) {
            audited = false;
            status = standby_error_locked("What an audit policy watches");
        }
        return status;
    };
    auto status = check();
    if (status.ok()) status = work();
    if (audited) {
        { const std::lock_guard gate(gate_); }
        const std::shared_lock lock(lifecycle_mu_);
        if (open_ && session.database_scope_.lock() == session_scope_) {
            const auto logged = commit_audit_events_locked(session.username_, {AuditEvent{action, object}}, status.ok() ? "ALLOW" : "DENY");
            if (status.ok()) status = logged;
        }
    }
    return status;
}

Status Database::change_key_statement(const SqlSession &session, sql::QueryResult &out) {
    std::uint32_t id = 0;
    bool deleted = false;
    const auto status = run_as_admin(session, "CHANGE_KEY", {}, [&] { return change_key(&id, &deleted); });
    if (!status.ok()) return status;
    out.columns.push_back({"key_id", framework::ColumnType::INT64, false, false});
    out.columns.push_back({"old_keys_deleted", framework::ColumnType::BOOL, false, false});
    out.rows.push_back({static_cast<std::int64_t>(id), deleted});
    return status;
}

Status Database::backup_statement(const SqlSession &session, const sql::BackupDatabase &backup, sql::QueryResult &out) {
    framework::BackupManifest manifest{};
    const auto status = run_as_admin(session, "BACKUP_DATABASE", backup.path, [&]() -> Status {
        std::shared_ptr<framework::KeyProvider> keys;
        std::string key_id;
        framework::BackupOptions options;
        {
            const std::shared_lock lock(lifecycle_mu_);
            options.compress = compress_backups_;
            keys = backup_keys_;
            key_id = backup_key_id_;
        }
        if (!keys) {
            return error(UGARIT_ERR_INVALID_ARG, "The server has no backup key. Create one with ugarit-admin backup create-key and "
                                                 "set backup_key_file in the configuration of the server");
        }
        if (!framework::path_of(backup.path).is_absolute() && !backup.path.starts_with('/')) {
            return error(UGARIT_ERR_INVALID_ARG, "Give the whole path of a folder on the server");
        }
        return create_backup(backup.path, keys.get(), key_id, options, &manifest);
    });
    // Also a backup that could not begin is one that is missing.
    if (!status.ok() && status.code != UGARIT_ERR_PERMISSION_DENIED) note_backup(status);
    if (!status.ok()) return status;
    std::uint64_t bytes = manifest.checkpoint_bytes + (manifest.pages_packed_bytes != 0U ? manifest.pages_packed_bytes : manifest.pages_bytes);
    for (const auto &segment : manifest.segments) bytes += segment.bytes;
    out.columns.push_back({"path", framework::ColumnType::TEXT, false, false});
    out.columns.push_back({"checkpoint_lsn", framework::ColumnType::INT64, false, false});
    out.columns.push_back({"last_lsn", framework::ColumnType::INT64, false, false});
    out.columns.push_back({"log_files", framework::ColumnType::INT64, false, false});
    out.columns.push_back({"bytes", framework::ColumnType::INT64, false, false});
    out.rows.push_back({backup.path, static_cast<std::int64_t>(manifest.checkpoint_lsn),
                        static_cast<std::int64_t>(manifest.last_durable_lsn),
                        static_cast<std::int64_t>(manifest.segments.size()), static_cast<std::int64_t>(bytes)});
    return Status::Ok();
}

Status Database::execute_sql_bounded(const SqlSession &session, std::string_view input, sql::QueryResult &out,
                                     std::string_view new_user_password, std::size_t result_budget) {
    const auto q_start = std::chrono::steady_clock::now();
    StatementLimits limits;
    limits.max_memory = max_statement_memory_bytes_;
    limits.budget = memory_budget_.get();
    limits.spill = spill_.get();
    limits.scheduler = scheduler_.get();
    limits.parallel_rows = parallel_min_rows_;
    if (statement_timeout_.count() > 0) limits.deadline = q_start + statement_timeout_;
    const StatementLimitsScope limits_scope(limits);
    auto record_and_return = [&](Status st) -> Status {
        const auto dur_us = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - q_start)
                .count());
        // A verifier is a secret, also in a statement that failed.
        auto secret = input.find(framework::scram::verifier_prefix);
        // So can be the options of a foreign server.
        constexpr std::string_view wrapper = "wrapper";
        const auto options = std::search(input.begin(), input.end(), wrapper.begin(), wrapper.end(), [](char a, char b) { return (a >= 'A' && a <= 'Z' ? a - 'A' + 'a' : a) == b; });
        if (options != input.end()) secret = std::min(secret, static_cast<std::size_t>(options - input.begin()));
        monitor_.record_query(session.username_, input.substr(0, secret), dur_us, st.ok());
        return st;
    };

    sql::Statement statement;
    auto status = sql::parse(input, statement);
    if (!status.ok()) return record_and_return(status);

    // Handle session-scoped PREPARE / EXECUTE / DEALLOCATE
    if (const auto *prep = std::get_if<sql::PrepareStmt>(&statement)) {
        SessionTxState *txs = session.tx_state_.get();
        if (!txs) return record_and_return(error(UGARIT_ERR_INVALID_ARG, "Session does not support PREPARE"));
        std::lock_guard<std::mutex> lk(txs->mu);
        txs->prepared_statements[prep->name.text] = prep->sql_template;
        out = {};
        return record_and_return(Status::Ok());
    }
    if (const auto *dealloc = std::get_if<sql::DeallocateStmt>(&statement)) {
        SessionTxState *txs = session.tx_state_.get();
        if (!txs) return record_and_return(error(UGARIT_ERR_INVALID_ARG, "Session does not support DEALLOCATE"));
        std::lock_guard<std::mutex> lk(txs->mu);
        if (txs->prepared_statements.erase(dealloc->name.text) == 0U) {
            return record_and_return(error(UGARIT_ERR_NOT_FOUND, "Unknown prepared statement: " + dealloc->name.text));
        }
        out = {};
        return record_and_return(Status::Ok());
    }
    if (const auto *path = std::get_if<sql::SetSearchPath>(&statement)) {
        SessionTxState *txs = session.tx_state_.get();
        if (!txs) return record_and_return(error(UGARIT_ERR_INVALID_ARG, "Session does not support SET"));
        std::lock_guard<std::mutex> lk(txs->mu);
        txs->search_path = path->schemas.empty() ? std::vector<std::string>{"public"} : path->schemas;
        out = {};
        return record_and_return(Status::Ok());
    }
    if (std::holds_alternative<sql::ShowSearchPath>(statement)) {
        std::string text = "public";
        if (SessionTxState *txs = session.tx_state_.get()) {
            std::lock_guard<std::mutex> lk(txs->mu);
            text.clear();
            for (const auto &schema : txs->search_path) {
                if (!text.empty()) text += ", ";
                const bool plain = !schema.empty() && !std::isdigit(static_cast<unsigned char>(schema[0])) &&
                                   std::all_of(schema.begin(), schema.end(), [](unsigned char c) {
                                       return std::islower(c) || std::isdigit(c) || c == '_';
                                   });
                if (!plain) text += '"';
                for (const char c : schema) text.append(c == '"' ? 2U : 1U, c);
                if (!plain) text += '"';
            }
        }
        out = {};
        out.columns.push_back({"search_path", framework::ColumnType::TEXT, false, false});
        out.rows.push_back({std::move(text)});
        return record_and_return(Status::Ok());
    }
    if (const auto *timeout = std::get_if<sql::SetLockTimeout>(&statement)) {
        SessionTxState *txs = session.tx_state_.get();
        if (!txs) return record_and_return(error(UGARIT_ERR_INVALID_ARG, "Session does not support SET"));
        std::lock_guard<std::mutex> lk(txs->mu);
        txs->lock_timeout = std::chrono::milliseconds(timeout->milliseconds);
        out = {};
        return record_and_return(Status::Ok());
    }
    if (std::holds_alternative<sql::ShowLockTimeout>(statement)) {
        std::int64_t milliseconds = 0;
        if (SessionTxState *txs = session.tx_state_.get()) {
            std::lock_guard<std::mutex> lk(txs->mu);
            milliseconds = txs->lock_timeout.count();
        }
        out = {};
        out.columns.push_back({"lock_timeout", framework::ColumnType::TEXT, false, false});
        out.rows.push_back({milliseconds == 0 ? std::string("0") : std::to_string(milliseconds) + "ms"});
        return record_and_return(Status::Ok());
    }
    if (const auto *workers = std::get_if<sql::SetParallelWorkers>(&statement)) {
        SessionTxState *txs = session.tx_state_.get();
        if (!txs) return record_and_return(error(UGARIT_ERR_INVALID_ARG, "Session does not support SET"));
        const std::lock_guard lk(txs->mu);
        txs->parallel_workers = workers->count;
        out = {};
        return record_and_return(Status::Ok());
    }
    if (std::holds_alternative<sql::ShowParallelWorkers>(statement)) {
        std::optional<std::size_t> count;
        if (SessionTxState *txs = session.tx_state_.get()) {
            const std::lock_guard lk(txs->mu);
            count = txs->parallel_workers;
        }
        const auto most = scheduler_->threads() + 1U;
        out = {};
        out.columns.push_back({"parallel_workers", framework::ColumnType::INT64, false, false});
        out.rows.push_back({static_cast<std::int64_t>(std::min(count.value_or(most), most))});
        return record_and_return(Status::Ok());
    }
    if (std::holds_alternative<sql::ShowServerRole>(statement)) {
        out = {};
        out.columns.push_back({"server_role", framework::ColumnType::TEXT, false, false});
        out.rows.push_back({std::string(takes_changes() ? "main" : "standby")});
        return record_and_return(Status::Ok());
    }
    if (const auto *exec = std::get_if<sql::ExecuteStmt>(&statement)) {
        SessionTxState *txs = session.tx_state_.get();
        if (!txs) return record_and_return(error(UGARIT_ERR_INVALID_ARG, "Session does not support EXECUTE"));
        std::string tmpl;
        {
            std::lock_guard<std::mutex> lk(txs->mu);
            auto it = txs->prepared_statements.find(exec->name.text);
            if (it == txs->prepared_statements.end()) {
                return record_and_return(error(UGARIT_ERR_NOT_FOUND, "Unknown prepared statement: " + exec->name.text));
            }
            tmpl = it->second;
        }
        std::string expanded;
        status = fill_parameters(tmpl, exec->params, expanded);
        if (!status.ok()) return record_and_return(status);
        // A template that runs another EXECUTE could run itself without end.
        sql::Statement target;
        status = sql::parse(expanded, target);
        if (!status.ok()) return record_and_return(status);
        if (std::holds_alternative<sql::PrepareStmt>(target) || std::holds_alternative<sql::ExecuteStmt>(target) ||
            std::holds_alternative<sql::DeallocateStmt>(target)) {
            return record_and_return(error(UGARIT_ERR_INVALID_ARG, "EXECUTE cannot run a prepared-statement command"));
        }
        return execute_sql_bounded(session, expanded, out, new_user_password, result_budget);
    }

    const auto *backup = std::get_if<sql::BackupDatabase>(&statement);
    const auto *vacuum = std::get_if<sql::VacuumStmt>(&statement);
    const auto *reindex = std::get_if<sql::Reindex>(&statement);
    const bool changes_key = std::holds_alternative<sql::ChangeKey>(statement);
    if (backup != nullptr || vacuum != nullptr || reindex != nullptr || changes_key) {
        if (SessionTxState *txs = session.tx_state_.get()) {
            const std::lock_guard<std::mutex> lk(txs->mu);
            if (txs->active) {
                return record_and_return(error(UGARIT_ERR_INVALID_ARG, std::string(backup != nullptr ? "BACKUP DATABASE" : changes_key ? "ALTER DATABASE" :
                                                                                       reindex == nullptr ? "VACUUM" : reindex->only_check ? "CHECK" : "REINDEX") +
                                                                           " cannot run inside a transaction"));
            }
        }
        out = {};
        if (changes_key) return record_and_return(change_key_statement(session, out));
        if (reindex != nullptr) return record_and_return(reindex_statement(session, *reindex, out));
        return record_and_return(backup != nullptr ? backup_statement(session, *backup, out) : vacuum_statement(session, *vacuum, out));
    }

    std::vector<std::string> search_path;
    std::string rewritten;
    std::chrono::milliseconds lock_wait{0};
    // Strict lock order: tx_state->mu BEFORE lifecycle_mu_.
    // On autocommit statements (no active transaction and not TxControl),
    // release tx_lock before acquiring lifecycle_mu_ so concurrent callers
    // sharing a session (e.g. CREATE USER provisioning) do not serialize or deadlock.
    std::unique_lock<std::mutex> tx_lock;
    SessionTxState *tx_state = session.tx_state_.get();
    if (tx_state) {
        tx_lock = std::unique_lock<std::mutex>(tx_state->mu);
        search_path = tx_state->search_path;
        lock_wait = tx_state->lock_timeout;
        const auto most = scheduler_->threads() + 1U;
        statement_limits.workers = std::min(tx_state->parallel_workers.value_or(most), most);
        const bool is_tx_ctrl = std::holds_alternative<sql::TxControl>(statement);
        if (!is_tx_ctrl && !tx_state->active) {
            tx_lock.unlock();
        }
    }

    const auto *copy_from = std::get_if<sql::CopyTable>(&statement);
    if (copy_from != nullptr && !copy_from->from_file) copy_from = nullptr;
    if (copy_from != nullptr && (copy_from->batch != 0U || copy_from->reject_table) && !copies_in_parts()) {
        const bool block = tx_state != nullptr && tx_state->active;
        if (tx_lock.owns_lock()) tx_lock.unlock();
        return record_and_return(copy_statement(session, input, *copy_from, search_path, block, block && tx_state->tx.is_active() ? &tx_state->tx : nullptr, out, result_budget));
    }

    { const std::lock_guard gate(gate_); }
    std::shared_lock read_lock(lifecycle_mu_);
    std::unique_lock write_lock(lifecycle_mu_, std::defer_lock);
    if (!open_ || session.database_scope_.lock() != session_scope_) {
        return error(UGARIT_ERR_PERMISSION_DENIED, "Database session required");
    }

    const auto end_transaction = [&] {
        if (tx_state->tx.is_active()) store_->abort(tx_state->tx);
        tx_state->active = false;
        tx_state->failed = false;
        tx_state->savepoints.clear();
        tx_state->appended.clear();
        tx_state->appended_before.clear();
    };

    bool audited = false;
    std::vector<AuditEvent> events;
    auto run_statement_in_tx = [&](MvccTransaction &tx, const sql::Statement &stmt,
                                   sql::QueryResult &result, bool allow_pw_provision) -> Status {
        const auto *create = std::get_if<sql::CreateUser>(&stmt);
        const auto *reset = std::get_if<sql::AlterUserPassword>(&stmt);
        const auto *account = create ? &create->user : (reset ? &reset->user : nullptr);
        if (!new_user_password.empty() && account == nullptr) {
            return error(UGARIT_ERR_INVALID_ARG, "A password may only accompany CREATE USER or ALTER USER");
        }
        if (account != nullptr && !allow_pw_provision) {
            return error(UGARIT_ERR_INVALID_ARG, "CREATE/ALTER USER cannot run inside a transaction block");
        }
        const bool show_health = std::holds_alternative<sql::ShowHealth>(stmt);
        const auto *quality = std::get_if<sql::CheckQuality>(&stmt);
        const bool is_data = is_data_statement(stmt) || quality != nullptr || copy_from != nullptr || show_health || std::holds_alternative<sql::ShowTables>(stmt);
        if (!is_data && read_lock.owns_lock()) {
            read_lock.unlock();
            lock_alone(write_lock);
            if (!open_ || session.database_scope_.lock() != session_scope_) {
                return error(UGARIT_ERR_PERMISSION_DENIED, "Database session required");
            }
        }

        UserRecord user;
        Status st = read_session_user(*store_, tx, session.username_, session.credential_salt_, user);
        if (!st.ok()) return st;
        if (audited && !is_data) events.push_back(describe(stmt));

        if (is_data) {
            if (show_health && !user.admin) {
                return error(UGARIT_ERR_PERMISSION_DENIED, "SHOW HEALTH requires administrator permission");
            }
            if (copy_from != nullptr && !user.admin) return error(UGARIT_ERR_PERMISSION_DENIED, "Database administrator permission required");
            std::vector<RowAccess> accesses;
            if (!user.admin || audited) st = AccessCollector(*store_, tx, *catalog_, accesses).statement(stmt);
            if (audited && accesses.empty()) events.push_back(describe(stmt));
            else if (audited) add_events(accesses, std::holds_alternative<sql::Explain>(stmt), events);
            if (!st.ok()) return st;
            if (!user.admin) {
                st = authorize_rows(*store_, tx, *catalog_, session.username_, accesses);
                if (!st.ok()) return st;
            }
            if (const auto *query = std::get_if<sql::Select>(&stmt); query != nullptr && !audited && !(tx_state && tx_state->active)) {
                bool done = false;
                st = share_query_locked(tx, *query, input, session.username_, user.admin, result_budget, result, done);
                if (!st.ok() || done) return st;
            }
            const Working working(running_);
            st = quality ? check_quality_locked(tx, *quality, session.username_, user.admin, result) :
                           execute_dml_locked(tx, stmt, result, result_budget, session.username_, user.admin, input);
        } else if (const auto *call = std::get_if<sql::CallRoutine>(&stmt)) {
            if (!user.admin) {
                st = authorize_routine_execute(*store_, tx, session.username_,
                                               sql::RoutineKind::Procedure, call->routine.text);
                if (!st.ok()) return st;
            }
            sql::RoutineSignature sig;
            st = get_routine_locked(tx, sql::RoutineKind::Procedure, call->routine.text, sig);
            if (!st.ok()) return st;
            std::vector<sql::Value> arg_vals;
            arg_vals.reserve(call->args.size());
            for (const auto &lit : call->args) arg_vals.push_back(lit.value);
            st = call_routine_as(tx, sql::RoutineKind::Procedure, sig.name.text, arg_vals,
                                 session.username_, user.admin, 0U, result, result_budget);
            if (!st.ok()) discard_locked(tx);
        } else if (governance::is_statement(stmt)) {
            st = execute_governance_locked(tx, stmt, input, session.username_, user.admin);
            if (!st.ok()) discard_locked(tx);
        } else if (!user.admin) {
            return error(UGARIT_ERR_PERMISSION_DENIED, "Database administrator permission required");
        } else if (account != nullptr) {
            UserRecord target;
            bool found = false;
            if (reset) {
                if (!valid_name(account->text)) return error(UGARIT_ERR_INVALID_ARG, "Invalid username");
                st = read_user(*store_, tx, account->text, target, found);
                if (!st.ok()) return st;
                if (!found) return error(UGARIT_ERR_NOT_FOUND, "Database user does not exist");
            }
            const auto scope = session_scope_;
            store_->abort(tx);
            const auto queue = provisioning_;
            write_lock.unlock();
            UserRecord record;
            const auto &verifier = create ? create->verifier : reset->verifier;
            if (verifier.empty()) {
                if (new_user_password.empty()) {
                    return error(UGARIT_ERR_INVALID_ARG, "Give a VERIFIER with the statement, or a password beside it. "
                                                         "ugarit-cli --create-user and --change-password do this");
                }
                st = prepare_user(*queue, account->text, new_user_password, record);
            } else if (!new_user_password.empty() || !valid_name(account->text) || !framework::scram::from_text(verifier, record)) {
                st = error(UGARIT_ERR_INVALID_ARG, "Provide a valid username and a verifier of the form "
                                                   "SCRAM-SHA-256$<iterations>:<salt>$<stored key>:<server key>");
            }
            if (!st.ok()) return st;
            lock_alone(write_lock);
            if (scope != session_scope_) return error(UGARIT_ERR_PERMISSION_DENIED, "Database session expired");
            st = store_->begin(&tx);
            if (!st.ok()) return st;
            st = read_session_user(*store_, tx, session.username_, session.credential_salt_, user);
            if (!st.ok()) return st;
            if (!user.admin) return error(UGARIT_ERR_PERMISSION_DENIED, "Database administrator permission required");
            if (reset) {
                UserRecord current;
                st = read_user(*store_, tx, account->text, current, found);
                if (!st.ok()) return st;
                if (!found || current.salt != target.salt) {
                    return error(UGARIT_ERR_STALE_SNAPSHOT, "Account changed during password derivation");
                }
                if (record.salt == current.salt) return error(UGARIT_ERR_IO, "New password salt matches the previous salt");
                st = write_user(*store_, tx, account->text, record, current.admin);
            } else {
                st = create_user(*store_, tx, account->text, record, create->admin);
            }
        } else if (const auto *drop = std::get_if<sql::DropUser>(&stmt)) {
            st = drop_user(*store_, tx, drop->user.text);
        } else if (const auto *role = std::get_if<sql::CreateRole>(&stmt)) {
            st = create_role(*store_, tx, role->role.text);
        } else if (const auto *drop = std::get_if<sql::DropRole>(&stmt)) {
            st = drop_role(*store_, tx, drop->role.text);
        } else if (const auto *change = std::get_if<sql::ChangeMembership>(&stmt)) {
            st = change_membership(*store_, tx, *change);
        } else if (const auto *grant = std::get_if<sql::ChangeTablePrivileges>(&stmt)) {
            st = change_privileges(*store_, tx, *catalog_, *grant);
        } else if (const auto *rgrant = std::get_if<sql::ChangeRoutinePrivilege>(&stmt)) {
            st = change_routine_privilege(*store_, tx, *rgrant);
        } else if (const auto *sgrant = std::get_if<sql::ChangeSequencePrivilege>(&stmt)) {
            st = change_sequence_privilege(*store_, tx, *sgrant);
        } else if (const auto *fgrant = std::get_if<sql::ChangeServerPrivilege>(&stmt)) {
            st = change_server_privilege(*store_, tx, *fgrant);
        } else if (const auto *tgrant = std::get_if<sql::ChangeStreamPrivilege>(&stmt)) {
            st = change_stream_privilege(*store_, tx, *tgrant);
        } else if (const auto *mgrant = std::get_if<sql::ChangeModelPrivilege>(&stmt)) {
            st = change_model_privilege(*store_, tx, *mgrant);
        } else if (const auto *cpipe = std::get_if<sql::CreatePipe>(&stmt)) {
            st = user.admin ? stage_create_pipe(tx, *cpipe, session.username_, user.admin) : error(UGARIT_ERR_PERMISSION_DENIED, "CREATE PIPE requires administrator permission");
        } else if (const auto *cmodel = std::get_if<sql::CreateModel>(&stmt)) {
            st = stage_create_model(tx, *cmodel, session.username_, user.admin, result_budget);
            if (!st.ok()) discard_locked(tx);
        } else if (const auto *copy = std::get_if<sql::CopyTable>(&stmt)) {
            st = execute_copy_locked(tx, *copy, result, result_budget, session.username_, user.admin);
            if (!st.ok()) discard_locked(tx);
        } else if (const auto *cmv = std::get_if<sql::CreateMaterializedView>(&stmt)) {
            st = stage_create_materialized_view(tx, *cmv, session.username_, user.admin, result_budget);
            if (st.ok()) schema_epoch_.fetch_add(1U, std::memory_order_release);
            else discard_locked(tx);
        } else if (const auto *rmv = std::get_if<sql::RefreshMaterializedView>(&stmt)) {
            st = stage_refresh_materialized_view(tx, *rmv, session.username_, user.admin, result_budget);
            if (!st.ok()) discard_locked(tx);
        } else if (auto *routine_sig = const_cast<sql::RoutineSignature *>(std::get_if<sql::RoutineSignature>(&stmt))) {
            routine_sig->definer = session.username_;
            st = execute_ddl_locked(tx, stmt);
        } else if (auto *trig_sig = const_cast<sql::CreateTrigger *>(std::get_if<sql::CreateTrigger>(&stmt))) {
            trig_sig->definer = session.username_;
            st = execute_ddl_locked(tx, stmt);
        } else {
            st = execute_guarded_ddl_locked(tx, stmt);
        }
        return st;
    };

    if (const auto *txc = std::get_if<sql::TxControl>(&statement)) {
        if (!tx_state) return error(UGARIT_ERR_INVALID_ARG, "Session does not support transactions");
        switch (txc->kind) {
        case sql::TxControlKind::Begin:
            if (tx_state->active) return error(UGARIT_ERR_INVALID_ARG, "Transaction already active");
            status = store_->begin(&tx_state->tx);
            if (!status.ok()) return status;
            tx_state->tx.set_owner(session.username_);
            tx_state->active = true;
            tx_state->fresh = true;
            out = {};
            return Status::Ok();
        case sql::TxControlKind::Commit:
            if (!tx_state->active) return record_and_return(error(UGARIT_ERR_INVALID_ARG, "No active transaction"));
            if (tx_state->failed) {
                end_transaction();
                monitor_.record_tx_rollback();
                return record_and_return(error(UGARIT_ERR_INVALID_ARG, "Transaction was aborted; rolled back"));
            }
            status = store_->commit(tx_state->tx);
            end_transaction();
            if (status.ok()) {
                out = {};
                monitor_.record_tx_commit();
            }
            return record_and_return(status);
        case sql::TxControlKind::Rollback:
            if (!tx_state->active) return record_and_return(error(UGARIT_ERR_INVALID_ARG, "No active transaction"));
            end_transaction();
            out = {};
            monitor_.record_tx_rollback();
            return record_and_return(Status::Ok());
        case sql::TxControlKind::Prepare:
            if (!tx_state->active) return record_and_return(error(UGARIT_ERR_INVALID_ARG, "No active transaction"));
            if (tx_state->failed) status = error(UGARIT_ERR_INVALID_ARG, "Transaction was aborted; rolled back");
            else if (cluster_ && !main_locked()) status = standby_error_locked("PREPARE TRANSACTION");
            else status = prepare_locked(tx_state->tx, txc->savepoint_name, session.username_, tx_state->appended);
            // Without success it is rolled back, and otherwise it does not belong to the session any more.
            end_transaction();
            if (status.ok()) out = {};
            return record_and_return(status);
        case sql::TxControlKind::CommitPrepared:
        case sql::TxControlKind::RollbackPrepared: {
            const bool commits = txc->kind == sql::TxControlKind::CommitPrepared;
            if (tx_state->active) return record_and_return(error(UGARIT_ERR_INVALID_ARG, "A prepared transaction cannot be ended inside another transaction"));
            if (cluster_ && !main_locked()) return record_and_return(standby_error_locked("The end of a prepared transaction"));
            MvccTransaction now;
            UserRecord user;
            status = store_->begin(&now);
            if (status.ok()) status = read_session_user(*store_, now, session.username_, session.credential_salt_, user);
            if (now.is_active()) store_->abort(now);
            if (status.ok()) status = finish_prepared_locked(txc->savepoint_name, session.username_, user.admin, commits);
            if (status.ok()) {
                out = {};
                commits ? monitor_.record_tx_commit() : monitor_.record_tx_rollback();
            }
            return record_and_return(status);
        }
        case sql::TxControlKind::Savepoint:
            if (!tx_state->active || tx_state->failed) {
                return error(UGARIT_ERR_INVALID_ARG, "SAVEPOINT requires an active healthy transaction");
            }
            if (std::size_t number = 0; !(status = store_->set_savepoint(tx_state->tx, &number)).ok()) return status;
            tx_state->savepoints.push_back(txc->savepoint_name);
            tx_state->appended_before.push_back(tx_state->appended.size());
            out = {};
            return Status::Ok();
        case sql::TxControlKind::Release: {
            if (!tx_state->active || tx_state->failed) {
                return error(UGARIT_ERR_INVALID_ARG, "RELEASE SAVEPOINT requires an active healthy transaction");
            }
            const auto it = std::find(tx_state->savepoints.rbegin(), tx_state->savepoints.rend(), txc->savepoint_name);
            if (it == tx_state->savepoints.rend()) {
                return error(UGARIT_ERR_NOT_FOUND, "Unknown savepoint: " + txc->savepoint_name);
            }
            tx_state->savepoints.erase(std::next(it).base(), tx_state->savepoints.end());
            tx_state->appended_before.resize(tx_state->savepoints.size());
            status = store_->release_savepoint(tx_state->tx, tx_state->savepoints.size());
            if (!status.ok()) return status;
            out = {};
            return Status::Ok();
        }
        case sql::TxControlKind::RollbackTo: {
            if (!tx_state->active) return error(UGARIT_ERR_INVALID_ARG, "No active transaction");
            const auto it = std::find(tx_state->savepoints.rbegin(), tx_state->savepoints.rend(), txc->savepoint_name);
            if (it == tx_state->savepoints.rend()) {
                return error(UGARIT_ERR_NOT_FOUND, "Unknown savepoint: " + txc->savepoint_name);
            }
            tx_state->savepoints.erase(it.base(), tx_state->savepoints.end());
            tx_state->appended_before.resize(tx_state->savepoints.size());
            tx_state->appended.resize(tx_state->appended_before.back());
            status = store_->rollback_to_savepoint(tx_state->tx, tx_state->savepoints.size() - 1U);
            tx_state->failed = !status.ok();
            if (!status.ok()) return status;
            schema_epoch_.fetch_add(1U, std::memory_order_release);
            out = {};
            return Status::Ok();
        }
        }
        return Status::Ok();
    }

    if (!search_path.empty() && (search_path.size() > 1U || search_path[0] != "public")) {
        MvccTransaction latest;
        const bool in_transaction = tx_state->active && tx_state->tx.is_active();
        if (!in_transaction) status = store_->begin(&latest);
        if (status.ok()) {
            status = apply_search_path_locked(in_transaction ? tx_state->tx : latest, search_path, input, statement, rewritten);
        }
        if (latest.is_active()) store_->abort(latest);
        if (!status.ok()) return record_and_return(status);
        if (!rewritten.empty()) input = rewritten;
    }

    if (cluster_ && !main_locked()) {
        const auto *select = std::get_if<sql::Select>(&statement);
        const bool locks = std::holds_alternative<sql::LockTable>(statement) || (select && select->locks);
        // A procedure may only read.
        const bool reads = reads_only(statement) || copied_to_client(statement) != nullptr || std::holds_alternative<sql::CallRoutine>(statement);
        if (locks || !reads) return record_and_return(standby_error_locked(locks ? "A lock" : "A change"));
    }
    if (cluster_ && !reads_only(statement)) {
        status = load_prepared_locked();
        if (!status.ok()) return record_and_return(status);
    }
    if (max_log_bytes_ != 0U && !reads_only(statement) && log_bytes_ > max_log_bytes_) {
        return record_and_return(error(UGARIT_ERR_LIMIT_EXCEEDED,
                                       "The log has reached its size limit, so nothing can be written until a checkpoint, or the copy to the log archive, succeeds"));
    }

    {
        MvccTransaction latest;
        std::vector<framework::MvccRow> policy;
        status = store_->begin(&latest);
        if (status.ok()) status = store_->scan_prefix_page(latest, "__sys/gov/audit_policies/", {}, 1U, &policy);
        if (!status.ok()) return record_and_return(status);
        audited = !policy.empty();
    }
    const bool in_block = tx_state && tx_state->active;
    const auto *query = std::get_if<sql::Select>(&statement);
    const auto *lock_table = std::get_if<sql::LockTable>(&statement);
    if (lock_table && !in_block) {
        return record_and_return(error(UGARIT_ERR_INVALID_ARG, "LOCK TABLE holds its locks until the transaction ends, so it needs BEGIN before it"));
    }
    const bool takes_locks = lock_table || (query && query->locks);
    if (query && query->locks && query->locks->wait_ms) lock_wait = std::chrono::milliseconds(*query->locks->wait_ms);
    if (lock_table && lock_table->wait_ms) lock_wait = std::chrono::milliseconds(*lock_table->wait_ms);
    // These end the transaction themselves.
    if (std::holds_alternative<sql::CreateUser>(statement) || std::holds_alternative<sql::AlterUserPassword>(statement)) lock_wait = {};
    // The balancer of the cluster also changes keys. No statement fails because of that.
    const bool balanced = cluster_ && cluster_->is_main() && !std::holds_alternative<sql::CreateUser>(statement) &&
                          !std::holds_alternative<sql::AlterUserPassword>(statement);
    const bool may_repeat = lock_wait.count() > 0 || takes_locks || balanced;
    const StatementContextScope context(
        {audited ? &events : nullptr, tx_state ? &tx_state->sequence_values : nullptr, in_block || may_repeat, 0U, nullptr, in_block ? &tx_state->appended : nullptr});

    // Runs the statement, and again after each lock that it had to wait for. It
    // waits without a lock on the database, so that the holder can go on. The locks
    // it got stay, so every round comes further. fresh says that nobody has seen the
    // snapshot yet: then a newer one is taken, and rows that the holder has changed
    // are no conflict.
    bool closed = false;
    const auto run = [&](MvccTransaction &tx, sql::QueryResult &result, bool provision, bool fresh) -> Status {
        if (!may_repeat) return run_statement_in_tx(tx, statement, result, provision);
        for (unsigned stale = 0, moved = 0;;) {
            std::size_t savepoint = 0;
            const auto places = balanced ? cluster_->place_changes() : 0U;
            const auto appended = in_block ? tx_state->appended.size() : 0U;
            auto st = store_->set_savepoint(tx, &savepoint);
            if (st.ok()) st = run_statement_in_tx(tx, statement, result, provision);
            if (!tx.is_active()) return st;
            const bool wait = st.code == UGARIT_ERR_WRITE_BUSY && tx.conflict() && lock_wait.count() > 0;
            // With lock_timeout 0 too, a conflict that can be one with the balancer is tried again.
            const bool pass = balanced && !wait && st.code == UGARIT_ERR_WRITE_BUSY && (places % 2U != 0U || cluster_->place_changes() != places) && ++moved < 100U;
            const bool renew = st.code == UGARIT_ERR_STALE_SNAPSHOT && fresh && ++stale < 100U;
            if (!wait && !renew && !pass) {
                const auto released = store_->release_savepoint(tx, savepoint);
                return st.ok() ? released : st;
            }
            st = store_->rollback_to_savepoint(tx, savepoint);
            if (in_block) tx_state->appended.resize(appended);
            if (st.ok()) st = store_->release_savepoint(tx, savepoint);
            if (!st.ok()) return st;
            if (wait || pass) {
                if (write_lock.owns_lock()) write_lock.unlock();
                if (read_lock.owns_lock()) read_lock.unlock();
                auto waited = Status::Ok();
                if (wait) {
                    waited = MvccStore::wait_for(tx, *tx.conflict(), std::chrono::steady_clock::now() + lock_wait,
                                                 [] { return statement_limits.check_now(); });
                }
                const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                for (;;) {
                    { const std::lock_guard gate(gate_); }
                    read_lock.lock();
                    closed = !open_ || session.database_scope_.lock() != session_scope_;
                    if (closed) return error(UGARIT_ERR_PERMISSION_DENIED, "Database session expired");
                    // The transaction of the balancer is a short one.
                    if (wait || cluster_->place_changes() % 2U == 0U || std::chrono::steady_clock::now() > end) break;
                    waited = statement_limits.check_now();
                    if (!waited.ok()) break;
                    read_lock.unlock();
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
                if (!waited.ok()) return waited;
            }
            if (fresh) st = store_->refresh(tx);
            if (!st.ok()) return st;
            events.clear();
            result = {};
            statement_limits.memory = 0U;
        }
    };

    if (in_block) {
        if (tx_state->failed) {
            return error(UGARIT_ERR_INVALID_ARG, "Current transaction is aborted; ROLLBACK or ROLLBACK TO SAVEPOINT required");
        }
        sql::QueryResult result;
        status = run(tx_state->tx, result, false, std::exchange(tx_state->fresh, false));
        if (closed) return record_and_return(status);
        // Logged at once, because the transaction may be rolled back.
        const auto logged = commit_audit_events_locked(session.username_, events, status.ok() ? "ALLOW" : "DENY");
        if (status.ok()) status = logged;
        if (status.ok()) status = flush_sequences_locked();
        if (!status.ok()) {
            tx_state->failed = true;
            // Without a savepoint nothing can use the writes again.
            if (tx_state->savepoints.empty()) store_->abort(tx_state->tx);
            return record_and_return(status);
        }
        out = std::move(result);
        return record_and_return(Status::Ok());
    }

    MvccTransaction tx;
    status = store_->begin(&tx);
    if (!status.ok()) return record_and_return(status);
    tx.set_owner(session.username_);
    sql::QueryResult result;
    status = run(tx, result, true, true);
    if (closed) return record_and_return(status);
    if (status.ok()) status = flush_sequences_locked();
    if (status.ok()) status = append_audit_events_locked(tx, session.username_, events, "ALLOW");
    if (status.ok()) status = store_->commit(tx);
    if (!status.ok()) {
        if (tx.is_active()) store_->abort(tx);
        (void)commit_audit_events_locked(session.username_, events, "DENY");
        return record_and_return(status);
    }
    if (status.ok()) {
        out = std::move(result);
        if (std::holds_alternative<sql::DropTable>(statement) ||
            std::holds_alternative<sql::DropIndex>(statement) ||
            std::holds_alternative<sql::AlterTableAddColumn>(statement) ||
            std::holds_alternative<sql::AlterTableDropColumn>(statement) ||
            std::holds_alternative<sql::AlterTableChange>(statement)) {
            (void)reclaim_dropped_tables_locked(1U, nullptr);
        }
    }
    return record_and_return(status);
}

Status Database::authorize_query_locked(const MvccTransaction &tx, std::string_view username, std::string_view query) const {
    sql::Statement statement;
    std::vector<RowAccess> accesses;
    auto status = sql::parse(query, statement);
    if (status.ok()) status = AccessCollector(*store_, tx, *catalog_, accesses).statement(statement);
    return status.ok() ? authorize_rows(*store_, tx, *catalog_, username, accesses) : status;
}

Status Database::authorize_routine_execute_locked(const MvccTransaction &tx,
                                                  std::string_view username,
                                                  sql::RoutineKind kind,
                                                  std::string_view routine_name) const {
    return authorize_routine_execute(*store_, tx, username, kind, routine_name);
}

Status Database::call_routine_as(MvccTransaction &tx,
                                 sql::RoutineKind kind,
                                 std::string_view name,
                                 const std::vector<sql::Value> &args,
                                 std::string_view caller_user,
                                 bool caller_is_admin,
                                 std::size_t depth,
                                 sql::QueryResult &out,
                                 std::size_t result_budget) {
    sql::RoutineSignature sig;
    auto status = get_routine_locked(tx, kind, name, sig);
    if (!status.ok()) return status;

    std::string eff_user(caller_user);
    bool eff_admin = caller_is_admin;
    if (sig.security == sql::RoutineSecurity::Definer && !sig.definer.empty()) {
        UserRecord definer_rec;
        bool def_found = false;
        status = read_user(*store_, tx, sig.definer, definer_rec, def_found);
        if (!status.ok()) return status;
        if (!def_found) return error(UGARIT_ERR_PERMISSION_DENIED, "Routine definer no longer exists");
        eff_user = sig.definer;
        eff_admin = definer_rec.admin;
    }

    ScriptContext ctx{*this, tx, eff_user, eff_admin, depth, 0U, ScriptLimits{}, nullptr, nullptr, nullptr};
    ctx.limits.max_result_bytes = result_budget;
    ctx.exec_sql = [&](std::string_view stmt_sql, const std::vector<sql::CteDef> &tables, sql::QueryResult &stmt_out) -> Status {
        sql::Statement parsed;
        auto st = sql::parse(stmt_sql, parsed);
        if (st.ok()) st = attach_table_variables(parsed, tables);
        if (!st.ok()) return st;
        if (!is_data_statement(parsed)) {
            return error(UGARIT_ERR_PERMISSION_DENIED, "Only SQL DML statements are permitted inside UgaritScript");
        }
        const MemoryScope memory;
        std::vector<RowAccess> stmt_accesses;
        if (!eff_admin || statement_context.audit) {
            st = AccessCollector(*store_, tx, *catalog_, stmt_accesses).statement(parsed);
            if (statement_context.audit) {
                add_events(stmt_accesses, std::holds_alternative<sql::Explain>(parsed), *statement_context.audit);
            }
            if (!st.ok()) return st;
        }
        if (!eff_admin) {
            st = authorize_rows(*store_, tx, *catalog_, eff_user, stmt_accesses);
            if (!st.ok()) return st;
        }
        return execute_dml_locked(tx, parsed, stmt_out, result_budget, eff_user, eff_admin);
    };
    ctx.call_nested = [&](sql::RoutineKind nkind, std::string_view nname,
                          const std::vector<sql::Value> &nargs, sql::QueryResult &nout,
                          std::size_t ndepth) -> Status {
        if (!eff_admin) {
            auto ast = authorize_routine_execute(*store_, tx, eff_user, nkind, nname);
            if (!ast.ok()) return ast;
        }
        return call_routine_as(tx, nkind, nname, nargs, eff_user, eff_admin, ndepth, nout, result_budget);
    };
    ctx.get_routine_sig = [&](sql::RoutineKind rkind, std::string_view rname, sql::RoutineSignature &out_sig) -> Status {
        return get_routine_locked(tx, rkind, rname, out_sig);
    };
    return execute_ugaritscript(ctx, sig, args, out);
}

} // namespace ugarit::dbms
