#pragma once

#include "my_model.hpp"
#include "my_translate.hpp"

#include <chrono>
#include <set>

struct sqlite3;

namespace ugarit::connectors::mysqlproxy {

using Values = std::map<std::string, std::string>;

Result run_upstream(ugarit_client_t *client, const std::string &sql);
// The variables of MySQL, @@name, with the values that a session begins with
const Values &default_variables();
// Gives the columns of a result the names and descriptions of the SELECT.
void name_columns(Result &r, const std::vector<Item> &items);

// The tables of the server, and information_schema, SHOW and DESCRIBE as MySQL has them. The queries on them run in SQLite.
class Catalog {
public:
    Catalog(ugarit_client_t *client, std::string user) : client_(client), user_(std::move(user)) {}
    ~Catalog();
    Catalog(const Catalog &) = delete;
    Catalog &operator=(const Catalog &) = delete;

    // The tables as they were read last. Throws SqlError when they cannot be read.
    const Model &model();
    // After a change of the tables
    void invalidate() { read_ = false; }
    // Another session may have changed the tables since they were read.
    [[nodiscard]] bool old() const { return read_ && std::chrono::steady_clock::now() - read_at_ > std::chrono::seconds(1); }

    // True for a SELECT on the system tables of MySQL
    static bool handles(const Tokens &t, const std::string &database);
    Result query(const Statement &s, const Env &env);
    // SHOW and DESCRIBE. Empty when the server answers itself.
    std::optional<Result> show(const Statement &s, const Env &env);

    // The values of the session for SHOW VARIABLES and SHOW STATUS
    Values variables = default_variables();
    Values status;

private:
    void refresh();
    void open();
    void fill();
    void fill_variables();
    Result select(const std::string &sql);
    std::string create_table(const TableInfo &t) const;

    ugarit_client_t *client_;
    std::string user_;
    Model model_;
    std::map<std::string, std::int64_t> rows_;
    // Queries that the user may not run. A failed query would end an open transaction, so they run only once.
    std::set<std::string> refused_;
    bool read_ = false;
    bool filled_ = false;
    std::chrono::steady_clock::time_point read_at_;
    sqlite3 *db_ = nullptr;
};

} // namespace ugarit::connectors::mysqlproxy
