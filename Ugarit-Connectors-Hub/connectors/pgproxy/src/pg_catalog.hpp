#pragma once

#include "pg_wire.hpp"

#include <chrono>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

struct sqlite3;

namespace ugarit::connectors::pgproxy {

using PgRow = std::vector<std::optional<std::string>>;

struct PgResult {
    bool has_rows = false; // the statement returns rows, maybe none
    std::vector<PgColumnDesc> cols;
    std::vector<PgRow> rows;
    std::optional<std::vector<std::string>> copy; // the lines of COPY ... TO STDOUT
    std::string tag;
    std::string sqlstate; // filled when the statement failed
    std::string error;
};

// Runs a statement on the server.
PgResult run_upstream(ugarit_client_t *client, const std::string &sql);

// Whether the server only reads, because it is a standby of a cluster. That can change at any moment.
bool is_standby(ugarit_client_t *client);

// The items of an array such as {a,"b c"} or of a vector such as 1 2.
std::vector<std::string> pg_array_items(std::string_view s);

// The value of a PostgreSQL setting, for SHOW, current_setting and pg_settings.
std::optional<std::string> pg_setting(std::string_view name);

// The settings that tell whether the server is a standby.
bool is_role_setting(std::string_view name);

// The current search_path, and the one that set_config has asked for.
struct SearchPath {
    std::vector<std::string> schemas{"public"};
    std::optional<std::string> wanted;
    bool wanted_local = false;
};

// The system tables of PostgreSQL (pg_catalog and information_schema), filled from the
// information_schema of the server with the rights of the connected user. The queries of
// the clients are translated to the SQL of an SQLite database in memory and run there.
class PgCatalog {
public:
    PgCatalog(ugarit_client_t *client, std::string user, std::string db);
    ~PgCatalog();
    PgCatalog(const PgCatalog &) = delete;
    PgCatalog &operator=(const PgCatalog &) = delete;

    // True for queries on the system tables and functions of PostgreSQL.
    [[nodiscard]] static bool handles(std::string_view sql);
    PgResult query(std::string_view sql);
    void invalidate() noexcept { loaded_.reset(); }
    SearchPath &path() noexcept { return path_; }

private:
    bool open(std::string &error);
    bool load(std::string &error);

    ugarit_client_t *client_;
    std::string user_;
    std::string db_name_;
    SearchPath path_;
    sqlite3 *db_ = nullptr;
    std::optional<std::chrono::steady_clock::time_point> loaded_;
};

} // namespace ugarit::connectors::pgproxy
