#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/ugaritscript.hpp"
#include "ugarit/framework/auth.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "sql_table_meta.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <unordered_set>
#include <utility>

namespace ugarit::dbms {
namespace {

using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;
using sql::TablePrivilege;
using Bytes = std::vector<std::uint8_t>;

constexpr std::string_view bootstrap_key = "__sys/auth/bootstrap";
constexpr std::string_view memberships_root = "__sys/auth/members/";
constexpr std::string_view grants_root = "__sys/auth/grants/";
constexpr std::string_view exec_grants_root = "__sys/auth/exec/";
constexpr std::string_view users_root = "__sys/auth/users/";
constexpr std::uint8_t format_version = 1;
constexpr std::uint8_t verifier_version = 2;
// Version 1 records predate an iteration field. This value is part of their format.
constexpr std::uint32_t legacy_verifier_iterations = 600000U;
constexpr std::size_t legacy_verifier_size = 82U;
constexpr std::uint8_t all_table_privileges = 15;

struct UserRecord {
    bool admin = false;
    std::uint32_t iterations = framework::UGARIT_SCRAM_DEFAULT_ITERATIONS;
    std::array<std::uint8_t, 16> salt{};
    std::array<std::uint8_t, 32> stored_key{};
    std::array<std::uint8_t, 32> server_key{};
    ~UserRecord() {
        ugarit_crypto_cleanse(stored_key.data(), stored_key.size());
        ugarit_crypto_cleanse(server_key.data(), server_key.size());
    }
};

struct VerifierBytes {
    Bytes data;
    ~VerifierBytes() { if (!data.empty()) ugarit_crypto_cleanse(data.data(), data.size()); }
};

struct PasswordDerivation {
    std::array<std::uint8_t, 32> salted{};
    std::array<std::uint8_t, 32> client_key{};
    ~PasswordDerivation() {
        ugarit_crypto_cleanse(salted.data(), salted.size());
        ugarit_crypto_cleanse(client_key.data(), client_key.size());
    }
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
    constexpr std::string_view client_label = "Client Key";
    constexpr std::string_view server_label = "Server Key";
    PasswordDerivation derived;
    if (ugarit_crypto_pbkdf2_hmac_sha256(password.data(), password.size(),
                                        record.salt.data(), record.salt.size(),
                                        record.iterations,
                                        derived.salted.data(), derived.salted.size()) != UGARIT_OK ||
        ugarit_crypto_hmac_sha256(derived.salted.data(), derived.salted.size(),
                                 reinterpret_cast<const std::uint8_t *>(client_label.data()),
                                 client_label.size(), derived.client_key.data()) != UGARIT_OK ||
        ugarit_crypto_sha256(derived.client_key.data(), derived.client_key.size(),
                             record.stored_key.data()) != UGARIT_OK ||
        ugarit_crypto_hmac_sha256(derived.salted.data(), derived.salted.size(),
                                 reinterpret_cast<const std::uint8_t *>(server_label.data()),
                                 server_label.size(), record.server_key.data()) != UGARIT_OK) {
        return error(UGARIT_ERR_IO, "Could not derive password verifier");
    }
    return Status::Ok();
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
    if (!valid_name(username) || password.size() < 12 || password.size() > 1024) {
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
    if (!status.ok()) return status;
    const auto suffix = "/" + role;
    status = erase_catalog_entries(store, tx, memberships_root, suffix);
    if (!status.ok()) return status;
    status = erase_catalog_entries(store, tx, grants_root, suffix);
    if (!status.ok()) return status;
    status = erase_catalog_entries(store, tx, exec_grants_root, suffix);
    if (!status.ok()) return status;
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
    const sql::Name *table = nullptr;
    std::uint8_t mask = 0;
    bool inserting = false;
    bool select_all = false;
    std::vector<std::string> select_columns{};
};

void collect_expr_columns(const sql::Expr *e, std::vector<std::string> &cols) {
    if (!e) return;
    if (e->kind == sql::Expr::Kind::ColumnRef) {
        cols.push_back(e->column.text);
        return;
    }
    collect_expr_columns(e->lhs.get(), cols);
    collect_expr_columns(e->rhs.get(), cols);
    collect_expr_columns(e->third.get(), cols);
    for (const auto &a : e->args) collect_expr_columns(a.get(), cols);
    for (const auto &cw : e->when_clauses) {
        collect_expr_columns(cw.when_expr.get(), cols);
        collect_expr_columns(cw.then_expr.get(), cols);
    }
    if (e->window) {
        for (const auto &pe : e->window->partition_by) collect_expr_columns(pe.get(), cols);
        for (const auto &ob : e->window->order_by) collect_expr_columns(ob.expr.get(), cols);
    }
}

void collect_select_accesses(const sql::Select &sel,
                             std::unordered_set<std::string> cte_names,
                             std::vector<RowAccess> &out);

void collect_expr_accesses(const sql::Expr *e,
                           const std::unordered_set<std::string> &cte_names,
                           std::vector<RowAccess> &out) {
    if (!e) return;
    if (e->subquery) collect_select_accesses(*e->subquery, cte_names, out);
    collect_expr_accesses(e->lhs.get(), cte_names, out);
    collect_expr_accesses(e->rhs.get(), cte_names, out);
    collect_expr_accesses(e->third.get(), cte_names, out);
    for (const auto &a : e->args) collect_expr_accesses(a.get(), cte_names, out);
    for (const auto &cw : e->when_clauses) {
        collect_expr_accesses(cw.when_expr.get(), cte_names, out);
        collect_expr_accesses(cw.then_expr.get(), cte_names, out);
    }
    if (e->window) {
        for (const auto &pe : e->window->partition_by) collect_expr_accesses(pe.get(), cte_names, out);
        for (const auto &ob : e->window->order_by) collect_expr_accesses(ob.expr.get(), cte_names, out);
    }
}

void collect_select_accesses(const sql::Select &sel,
                             std::unordered_set<std::string> cte_names,
                             std::vector<RowAccess> &out) {
    constexpr auto select_priv = static_cast<std::uint8_t>(TablePrivilege::Select);
    for (const auto &cte : sel.ctes) {
        if (cte.recursive) cte_names.insert(cte.name.text);
        if (cte.query) collect_select_accesses(*cte.query, cte_names, out);
        cte_names.insert(cte.name.text);
    }
    if (sel.has_from) {
        if (sel.from_subquery) {
            collect_select_accesses(*sel.from_subquery, cte_names, out);
        } else if (!cte_names.contains(sel.table.text)) {
            RowAccess ra{&sel.table, select_priv, false, false, {}};
            if (sel.joins.empty() && !sel.join.has_value()) {
                if (sel.all_columns || std::any_of(sel.items.begin(), sel.items.end(),
                                                   [](const auto &it) { return it.is_star; })) {
                    ra.select_all = true;
                } else {
                    for (const auto &it : sel.items) {
                        if (it.expr) collect_expr_columns(it.expr.get(), ra.select_columns);
                        else if (!it.column.text.empty()) ra.select_columns.push_back(it.column.text);
                    }
                    collect_expr_columns(sel.where_expr.get(), ra.select_columns);
                    for (const auto &ge : sel.group_by_exprs) collect_expr_columns(ge.get(), ra.select_columns);
                    collect_expr_columns(sel.having_expr.get(), ra.select_columns);
                    for (const auto &ob : sel.order_by) collect_expr_columns(ob.expr.get(), ra.select_columns);
                }
            } else {
                ra.select_all = true;
            }
            out.push_back(std::move(ra));
        }
        for (const auto &jc : sel.joins) {
            if (jc.derived_subquery) {
                collect_select_accesses(*jc.derived_subquery, cte_names, out);
            } else if (!cte_names.contains(jc.table.text)) {
                out.push_back({&jc.table, select_priv, false, true, {}});
            }
            collect_expr_accesses(jc.on_expr.get(), cte_names, out);
        }
        if (sel.joins.empty() && sel.join) {
            if (!cte_names.contains(sel.join->table.text)) {
                out.push_back({&sel.join->table, select_priv, false, true, {}});
            }
        }
    }
    collect_expr_accesses(sel.where_expr.get(), cte_names, out);
    collect_expr_accesses(sel.having_expr.get(), cte_names, out);
    for (const auto &it : sel.items) collect_expr_accesses(it.expr.get(), cte_names, out);
    for (const auto &ge : sel.group_by_exprs) collect_expr_accesses(ge.get(), cte_names, out);
    for (const auto &ob : sel.order_by) collect_expr_accesses(ob.expr.get(), cte_names, out);
    for (const auto &u : sel.unions) {
        if (u.right) collect_select_accesses(*u.right, cte_names, out);
    }
}

void collect_row_accesses(const sql::Statement &statement, std::vector<RowAccess> &out) {
    constexpr auto select_priv = static_cast<std::uint8_t>(TablePrivilege::Select);
    std::unordered_set<std::string> empty_ctes;
    if (const auto *read = std::get_if<sql::Select>(&statement)) {
        collect_select_accesses(*read, empty_ctes, out);
    } else if (const auto *explain = std::get_if<sql::Explain>(&statement)) {
        if (explain->select) collect_select_accesses(*explain->select, empty_ctes, out);
    } else if (const auto *insert = std::get_if<sql::Insert>(&statement)) {
        out.push_back({&insert->table, static_cast<std::uint8_t>(TablePrivilege::Insert), true, true, {}});
        if (insert->select_source) collect_select_accesses(*insert->select_source, empty_ctes, out);
    } else if (const auto *update = std::get_if<sql::Update>(&statement)) {
        const bool has_where = update->where.has_value() || update->where_expr != nullptr;
        out.push_back({&update->table,
                       static_cast<std::uint8_t>(static_cast<std::uint8_t>(TablePrivilege::Update) |
                                                 (has_where ? select_priv : 0)),
                       false, true, {}});
        for (const auto &a : update->assignments) collect_expr_accesses(a.expr.get(), empty_ctes, out);
        collect_expr_accesses(update->where_expr.get(), empty_ctes, out);
    } else if (const auto *remove = std::get_if<sql::Delete>(&statement)) {
        const bool has_where = remove->where.has_value() || remove->where_expr != nullptr;
        out.push_back({&remove->table,
                       static_cast<std::uint8_t>(static_cast<std::uint8_t>(TablePrivilege::Delete) |
                                                 (has_where ? select_priv : 0)),
                       false, true, {}});
        collect_expr_accesses(remove->where_expr.get(), empty_ctes, out);
    }
}

Status authorize_rows(const MvccStore &store, const MvccTransaction &tx, const framework::Catalog &catalog,
                      std::string_view username, const std::vector<RowAccess> &accesses,
                      std::size_t depth = 0) {
    if (depth > 8U) return error(UGARIT_ERR_PERMISSION_DENIED, "View authorization depth exceeded");
    const auto prefix = member_prefix(username);
    std::vector<framework::MvccRow> memberships;
    auto status = store.scan_prefix(tx, prefix, &memberships);
    if (!status.ok()) return status;

    for (const auto &access : accesses) {
        if (access.table == nullptr) continue;
        if (access.table->text == "information_schema.audit_log") {
            return error(UGARIT_ERR_PERMISSION_DENIED, "Audit log requires administrator permission");
        }
        if (access.table->text.starts_with("information_schema.")) continue;
        framework::TableSchema table;
        status = catalog.get_table(tx, access.table->text, &table);
        if (status.code == UGARIT_ERR_NOT_FOUND) {
            bool vfound = false;
            Bytes vbytes;
            auto vst = store.get(tx, sql_meta::view_key(access.table->text), &vfound, &vbytes);
            if (!vst.ok()) return vst;
            if (vfound) {
                sql_meta::StoredView sv;
                vst = sql_meta::decode_view(vbytes, access.table->text, sv);
                if (!vst.ok()) return vst;
                sql::Statement vstmt;
                vst = sql::parse(sv.select_sql, vstmt);
                if (!vst.ok()) return vst;
                std::vector<RowAccess> view_accesses;
                collect_select_accesses(std::get<sql::Select>(vstmt), {}, view_accesses);
                vst = authorize_rows(store, tx, catalog, username, view_accesses, depth + 1);
                if (!vst.ok()) return vst;
                continue;
            }
        }
        if (status.code == UGARIT_ERR_NOT_FOUND || status.code == UGARIT_ERR_INVALID_ARG) {
            return error(UGARIT_ERR_PERMISSION_DENIED, "Table access denied");
        }
        if (!status.ok()) return status;
        auto required = access.mask;
        if (access.inserting &&
            (std::ranges::any_of(table.columns, &framework::ColumnDef::primary_key) ||
             std::ranges::any_of(table.indexes, &framework::IndexDef::unique))) {
            // A uniqueness violation would disclose the existence of a row.
            required |= static_cast<std::uint8_t>(TablePrivilege::Select);
        }
        const auto grants = privilege_prefix(table.table_id);
        std::uint8_t allowed = 0;
        for (const auto &membership : memberships) {
            const auto role = std::string_view(membership.key).substr(prefix.size());
            if (!valid_name(role) || membership.value != Bytes{format_version}) {
                return error(UGARIT_ERR_CORRUPTION, "Invalid role membership record");
            }
            std::uint8_t mask = 0;
            status = read_privileges(store, tx, grants + std::string(role), mask);
            if (!status.ok()) return status;
            allowed = static_cast<std::uint8_t>(allowed | mask);
        }
        if ((allowed & required) != required) {
            if (required == static_cast<std::uint8_t>(TablePrivilege::Select) &&
                !access.select_all && !access.select_columns.empty()) {
                std::unordered_set<std::string> col_allowed;
                for (const auto &membership : memberships) {
                    const auto role = std::string_view(membership.key).substr(prefix.size());
                    bool cg_found = false;
                    Bytes cg_raw;
                    status = store.get(tx, sql_meta::col_grant_key(table.table_id, role), &cg_found, &cg_raw);
                    if (!status.ok()) return status;
                    if (cg_found) {
                        std::vector<std::string> cols;
                        status = sql_meta::decode_col_grants(cg_raw, cols);
                        if (!status.ok()) return status;
                        for (auto &c : cols) col_allowed.insert(std::move(c));
                    }
                }
                bool all_covered = !col_allowed.empty();
                for (const auto &sc : access.select_columns) {
                    if (!col_allowed.contains(sc)) { all_covered = false; break; }
                }
                if (all_covered) continue;
            }
            return error(UGARIT_ERR_PERMISSION_DENIED, "Table access denied");
        }
    }
    return Status::Ok();
}

} // namespace

struct SessionTxState {
    std::mutex mu;
    bool active = false;
    bool failed = false;
    framework::MvccTransaction tx;
    std::vector<std::string> tx_log;
    std::vector<std::pair<std::string, std::size_t>> savepoints;
    std::unordered_map<std::string, std::string> prepared_statements;
};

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

Status Database::append_audit_event_locked(MvccTransaction &tx,
                                             std::string_view username,
                                             std::string_view action,
                                             std::string_view target,
                                             std::string_view status_str) {
    std::vector<framework::MvccRow> policies;
    auto st = store_->scan_prefix(tx, "__sys/gov/audit_policies/", &policies);
    if (!st.ok() || policies.empty()) return st;
    bool matched = false;
    for (const auto &p : policies) {
        std::string ptbl(p.value.begin(), p.value.end());
        if (ptbl.empty() || ptbl == target) { matched = true; break; }
    }
    if (!matched) return Status::Ok();

    std::uint64_t next_seq = 1U;
    std::vector<framework::MvccRow> existing;
    st = store_->scan_prefix(tx, "__sys/gov/audit_log/", &existing);
    if (!st.ok()) return st;
    if (!existing.empty()) {
        sql_meta::StoredAuditEntry last{};
        if (sql_meta::decode_audit_entry(existing.back().value, last).ok()) {
            next_seq = last.seq + 1U;
        } else {
            next_seq = existing.size() + 1U;
        }
    }
    const std::time_t now = std::time(nullptr);
    std::tm tm_utc{};
#if defined(_WIN32)
    gmtime_s(&tm_utc, &now);
#else
    gmtime_r(&now, &tm_utc);
#endif
    char tbuf[32]{};
    std::strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%S", &tm_utc);
    char kbuf[64]{};
    std::snprintf(kbuf, sizeof(kbuf), "__sys/gov/audit_log/%016llu",
                  static_cast<unsigned long long>(next_seq));
    sql_meta::StoredAuditEntry entry{next_seq, tbuf, std::string(username),
                                     std::string(action), std::string(target), std::string(status_str)};
    return store_->put(tx, kbuf, sql_meta::encode_audit_entry(entry));
}

Status Database::execute_sql_bounded(const SqlSession &session, std::string_view input, sql::QueryResult &out,
                                     std::string_view new_user_password, std::size_t result_budget) {
    const auto q_start = std::chrono::steady_clock::now();
    auto record_and_return = [&](Status st) -> Status {
        const auto dur_us = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - q_start)
                .count());
        monitor_.record_query(session.username_, input, dur_us, st.ok());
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
        auto format_lit = [](const sql::Literal &lit) -> std::string {
            if (std::holds_alternative<std::monostate>(lit.value)) return "NULL";
            if (const auto *b = std::get_if<bool>(&lit.value)) return *b ? "TRUE" : "FALSE";
            // The space keeps a minus sign in the template and a negative value
            // from forming a comment.
            if (const auto *i = std::get_if<std::int64_t>(&lit.value)) return (*i < 0 ? " " : "") + std::to_string(*i);
            if (const auto *d = std::get_if<double>(&lit.value)) {
                // The shortest text that reads back as the same DOUBLE.
                std::array<char, 32> digits{};
                const auto end = std::to_chars(digits.data(), digits.data() + digits.size(), *d).ptr;
                std::string text(digits.data(), end);
                if (text.find_first_of(".e") == std::string::npos) text += ".0";
                return (std::signbit(*d) ? " " : "") + text;
            }
            const auto &s = std::get<std::string>(lit.value);
            std::string esc = "'";
            for (char c : s) {
                if (c == '\'') esc += "''";
                else esc.push_back(c);
            }
            esc.push_back('\'');
            return esc;
        };
        std::string expanded;
        bool in_sq = false;
        for (std::size_t i = 0; i < tmpl.size(); ++i) {
            char c = tmpl[i];
            if (c == '\'') {
                in_sq = !in_sq;
                expanded.push_back(c);
                continue;
            }
            if (!in_sq && c == '$' && i + 1 < tmpl.size() && tmpl[i + 1] >= '1' && tmpl[i + 1] <= '9') {
                std::size_t j = i + 1;
                std::size_t p_idx = 0;
                while (j < tmpl.size() && tmpl[j] >= '0' && tmpl[j] <= '9') {
                    p_idx = p_idx * 10U + static_cast<std::size_t>(tmpl[j] - '0');
                    ++j;
                }
                if (p_idx == 0 || p_idx > exec->params.size()) {
                    return record_and_return(error(UGARIT_ERR_INVALID_ARG, "Missing EXECUTE parameter $" + std::to_string(p_idx)));
                }
                expanded += format_lit(exec->params[p_idx - 1U]);
                i = j - 1U;
                continue;
            }
            expanded.push_back(c);
        }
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

    // Strict lock order: tx_state->mu BEFORE lifecycle_mu_.
    // On autocommit statements (no active transaction and not TxControl),
    // release tx_lock before acquiring lifecycle_mu_ so concurrent callers
    // sharing a session (e.g. CREATE USER provisioning) do not serialize or deadlock.
    std::unique_lock<std::mutex> tx_lock;
    SessionTxState *tx_state = session.tx_state_.get();
    if (tx_state) {
        tx_lock = std::unique_lock<std::mutex>(tx_state->mu);
        const bool is_tx_ctrl = std::holds_alternative<sql::TxControl>(statement);
        if (!is_tx_ctrl && !tx_state->active) {
            tx_lock.unlock();
        }
    }

    std::shared_lock read_lock(lifecycle_mu_);
    std::unique_lock write_lock(lifecycle_mu_, std::defer_lock);
    if (!open_ || session.database_scope_.lock() != session_scope_) {
        return error(UGARIT_ERR_PERMISSION_DENIED, "Database session required");
    }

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
        const bool is_read_query = std::holds_alternative<sql::Select>(stmt) ||
                                   std::holds_alternative<sql::Explain>(stmt) ||
                                   std::holds_alternative<sql::ShowTables>(stmt) ||
                                   std::holds_alternative<sql::ShowHealth>(stmt);
        std::vector<RowAccess> accesses;
        collect_row_accesses(stmt, accesses);
        if (accesses.empty() && !is_read_query && read_lock.owns_lock()) {
            read_lock.unlock();
            write_lock.lock();
            if (!open_ || session.database_scope_.lock() != session_scope_) {
                return error(UGARIT_ERR_PERMISSION_DENIED, "Database session required");
            }
        }

        UserRecord user;
        Status st = read_session_user(*store_, tx, session.username_, session.credential_salt_, user);
        if (!st.ok()) return st;

        if (!accesses.empty() || is_read_query) {
            if (!accesses.empty() && !user.admin) {
                st = authorize_rows(*store_, tx, *catalog_, session.username_, accesses);
                if (!st.ok()) return st;
            }
            st = execute_dml_locked(tx, stmt, result, result_budget, session.username_, user.admin, input);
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
            if (!st.ok()) store_->abort(tx);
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
            st = prepare_user(*queue, account->text, new_user_password, record);
            if (!st.ok()) return st;
            write_lock.lock();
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
        } else if (const auto *copy = std::get_if<sql::CopyTable>(&stmt)) {
            st = execute_copy_locked(tx, *copy, result, session.username_, user.admin);
            if (!st.ok()) store_->abort(tx);
        } else if (const auto *cmv = std::get_if<sql::CreateMaterializedView>(&stmt)) {
            st = stage_create_materialized_view(tx, *cmv, session.username_, user.admin, result_budget);
            if (st.ok()) schema_epoch_.fetch_add(1U, std::memory_order_release);
            else store_->abort(tx);
        } else if (const auto *rmv = std::get_if<sql::RefreshMaterializedView>(&stmt)) {
            st = stage_refresh_materialized_view(tx, *rmv, session.username_, user.admin, result_budget);
            if (!st.ok()) store_->abort(tx);
        } else if (std::holds_alternative<sql::VacuumStmt>(stmt)) {
            store_->abort(tx);
            st = reclaim_dropped_tables_locked(16U, nullptr);
            if (st.ok()) monitor_.record_vacuum();
            return st;
        } else if (auto *routine_sig = const_cast<sql::RoutineSignature *>(std::get_if<sql::RoutineSignature>(&stmt))) {
            routine_sig->definer = session.username_;
            st = execute_ddl_locked(tx, stmt);
        } else if (auto *trig_sig = const_cast<sql::CreateTrigger *>(std::get_if<sql::CreateTrigger>(&stmt))) {
            trig_sig->definer = session.username_;
            st = execute_ddl_locked(tx, stmt);
        } else {
            st = execute_ddl_locked(tx, stmt);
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
            tx_state->active = true;
            tx_state->failed = false;
            tx_state->tx_log.clear();
            tx_state->savepoints.clear();
            out = {};
            return Status::Ok();
        case sql::TxControlKind::Commit:
            if (!tx_state->active) return record_and_return(error(UGARIT_ERR_INVALID_ARG, "No active transaction"));
            if (tx_state->failed) {
                store_->abort(tx_state->tx);
                tx_state->active = false;
                tx_state->failed = false;
                tx_state->tx_log.clear();
                tx_state->savepoints.clear();
                monitor_.record_tx_rollback();
                return record_and_return(error(UGARIT_ERR_INVALID_ARG, "Transaction was aborted; rolled back"));
            }
            status = store_->commit(tx_state->tx);
            tx_state->active = false;
            tx_state->tx_log.clear();
            tx_state->savepoints.clear();
            if (status.ok()) {
                out = {};
                monitor_.record_tx_commit();
            }
            return record_and_return(status);
        case sql::TxControlKind::Rollback:
            if (!tx_state->active) return record_and_return(error(UGARIT_ERR_INVALID_ARG, "No active transaction"));
            store_->abort(tx_state->tx);
            tx_state->active = false;
            tx_state->failed = false;
            tx_state->tx_log.clear();
            tx_state->savepoints.clear();
            out = {};
            monitor_.record_tx_rollback();
            return record_and_return(Status::Ok());
        case sql::TxControlKind::Savepoint:
            if (!tx_state->active || tx_state->failed) {
                return error(UGARIT_ERR_INVALID_ARG, "SAVEPOINT requires an active healthy transaction");
            }
            tx_state->savepoints.emplace_back(txc->savepoint_name, tx_state->tx_log.size());
            out = {};
            return Status::Ok();
        case sql::TxControlKind::Release: {
            if (!tx_state->active || tx_state->failed) {
                return error(UGARIT_ERR_INVALID_ARG, "RELEASE SAVEPOINT requires an active healthy transaction");
            }
            auto it = std::find_if(tx_state->savepoints.rbegin(), tx_state->savepoints.rend(),
                                   [&](const auto &sp) { return sp.first == txc->savepoint_name; });
            if (it == tx_state->savepoints.rend()) {
                return error(UGARIT_ERR_NOT_FOUND, "Unknown savepoint: " + txc->savepoint_name);
            }
            tx_state->savepoints.erase(std::next(it).base(), tx_state->savepoints.end());
            out = {};
            return Status::Ok();
        }
        case sql::TxControlKind::RollbackTo: {
            if (!tx_state->active) return error(UGARIT_ERR_INVALID_ARG, "No active transaction");
            auto it = std::find_if(tx_state->savepoints.rbegin(), tx_state->savepoints.rend(),
                                   [&](const auto &sp) { return sp.first == txc->savepoint_name; });
            if (it == tx_state->savepoints.rend()) {
                return error(UGARIT_ERR_NOT_FOUND, "Unknown savepoint: " + txc->savepoint_name);
            }
            const std::size_t target_len = it->second;
            tx_state->savepoints.erase(it.base(), tx_state->savepoints.end());
            tx_state->tx_log.resize(target_len);
            store_->abort(tx_state->tx);
            status = store_->begin(&tx_state->tx);
            if (!status.ok()) {
                tx_state->active = false;
                return status;
            }
            tx_state->failed = false;
            for (const auto &replay_sql : tx_state->tx_log) {
                sql::Statement rstmt;
                status = sql::parse(replay_sql, rstmt);
                if (!status.ok()) { tx_state->failed = true; return status; }
                sql::QueryResult ignored;
                status = run_statement_in_tx(tx_state->tx, rstmt, ignored, false);
                if (!status.ok()) { tx_state->failed = true; return status; }
            }
            out = {};
            return Status::Ok();
        }
        }
        return Status::Ok();
    }

    auto audit_action_target = [&](const sql::Statement &stmt, std::string &act, std::string &tgt) {
        if (const auto *s = std::get_if<sql::Select>(&stmt)) { act = "SELECT"; tgt = s->table.text; }
        else if (const auto *i = std::get_if<sql::Insert>(&stmt)) { act = "INSERT"; tgt = i->table.text; }
        else if (const auto *u = std::get_if<sql::Update>(&stmt)) { act = "UPDATE"; tgt = u->table.text; }
        else if (const auto *d = std::get_if<sql::Delete>(&stmt)) { act = "DELETE"; tgt = d->table.text; }
        else if (const auto *c = std::get_if<sql::CreateTable>(&stmt)) { act = "CREATE_TABLE"; tgt = c->table.text; }
        else if (const auto *dr = std::get_if<sql::DropTable>(&stmt)) { act = "DROP_TABLE"; tgt = dr->table.text; }
        else { act = "SQL"; tgt = ""; }
    };

    if (tx_state && tx_state->active) {
        if (tx_state->failed) {
            return error(UGARIT_ERR_INVALID_ARG, "Current transaction is aborted; ROLLBACK or ROLLBACK TO SAVEPOINT required");
        }
        sql::QueryResult result;
        status = run_statement_in_tx(tx_state->tx, statement, result, false);
        if (!status.ok()) {
            tx_state->failed = true;
            return status;
        }
        const bool is_mutating = !std::holds_alternative<sql::Select>(statement) &&
                                 !std::holds_alternative<sql::Explain>(statement) &&
                                 !std::holds_alternative<sql::ShowTables>(statement) &&
                                 !std::holds_alternative<sql::ShowHealth>(statement);
        if (is_mutating) {
            tx_state->tx_log.emplace_back(input);
        }
        std::string act, tgt;
        audit_action_target(statement, act, tgt);
        if (tgt != "information_schema.audit_log") {
            (void)append_audit_event_locked(tx_state->tx, session.username_, act, tgt, "ALLOW");
        }
        out = std::move(result);
        return record_and_return(Status::Ok());
    }

    if (std::holds_alternative<sql::VacuumStmt>(statement)) {
        sql::QueryResult ignored;
        MvccTransaction vtx;
        status = store_->begin(&vtx);
        if (!status.ok()) return record_and_return(status);
        status = run_statement_in_tx(vtx, statement, ignored, true);
        if (vtx.is_active()) store_->abort(vtx);
        if (status.ok()) out = {};
        return record_and_return(status);
    }

    MvccTransaction tx;
    status = store_->begin(&tx);
    if (!status.ok()) return record_and_return(status);
    sql::QueryResult result;
    status = run_statement_in_tx(tx, statement, result, true);
    std::string act, tgt;
    audit_action_target(statement, act, tgt);
    if (!status.ok()) {
        if (tx.is_active()) store_->abort(tx);
        if (tgt != "information_schema.audit_log" &&
            !std::holds_alternative<sql::CreateAuditPolicy>(statement) &&
            !std::holds_alternative<sql::DropAuditPolicy>(statement)) {
            MvccTransaction atx;
            if (store_->begin(&atx).ok()) {
                if (append_audit_event_locked(atx, session.username_, act, tgt, "DENY").ok()) {
                    (void)store_->commit(atx);
                } else {
                    store_->abort(atx);
                }
            }
        }
        return record_and_return(status);
    }
    if (tgt != "information_schema.audit_log" &&
        !std::holds_alternative<sql::CreateAuditPolicy>(statement) &&
        !std::holds_alternative<sql::DropAuditPolicy>(statement)) {
        status = append_audit_event_locked(tx, session.username_, act, tgt, "ALLOW");
        if (!status.ok()) { store_->abort(tx); return record_and_return(status); }
    }
    status = store_->commit(tx);
    if (status.ok()) {
        out = std::move(result);
        if (std::holds_alternative<sql::DropTable>(statement) ||
            std::holds_alternative<sql::DropIndex>(statement) ||
            std::holds_alternative<sql::AlterTableAddColumn>(statement) ||
            std::holds_alternative<sql::AlterTableDropColumn>(statement)) {
            (void)reclaim_dropped_tables_locked(1U, nullptr);
        }
    }
    return record_and_return(status);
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
    ctx.exec_sql = [&](std::string_view stmt_sql, sql::QueryResult &stmt_out) -> Status {
        sql::Statement parsed;
        auto st = sql::parse(stmt_sql, parsed);
        if (!st.ok()) return st;
        const bool is_read = std::holds_alternative<sql::Select>(parsed) ||
                             std::holds_alternative<sql::Explain>(parsed);
        std::vector<RowAccess> stmt_accesses;
        collect_row_accesses(parsed, stmt_accesses);
        if (stmt_accesses.empty() && !is_read) {
            return error(UGARIT_ERR_PERMISSION_DENIED, "Only SQL DML statements are permitted inside UgaritScript");
        }
        if (!stmt_accesses.empty() && !eff_admin) {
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
