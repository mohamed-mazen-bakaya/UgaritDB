#pragma once

// What a user may reach, for the parts of the engine that do not authorize
// whole statements.

#include "foreign.hpp"
#include "ugarit/dbms/database.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_set>

namespace ugarit::dbms {

namespace sql_meta {
struct StoredTableStats;
}

struct SqlAccess {
    using NameSet = std::unordered_set<std::string>;

    struct Visible {
        NameSet tables; // Tables and views
        NameSet graphs;
        NameSet routines;
        NameSet sequences;
        NameSet servers; // Of foreign tables
        NameSet hidden_columns; // table.column, by their labels
    };

    // The objects on which the user holds any privilege.
    static framework::Status visible_objects(Database &db, const framework::MvccTransaction &tx,
                                             std::string_view username, Visible &out);

    // NEXTVAL when advance is set, otherwise CURRVAL.
    static framework::Status sequence_value(Database &db, framework::MvccTransaction &tx, const std::string &name,
                                            bool advance, std::string_view username, bool admin, std::int64_t &out);

    // What ANALYZE found in a table. Empty when it did not run.
    static framework::Status table_statistics(Database &db, const framework::MvccTransaction &tx, const std::string &table,
                                              std::shared_ptr<const sql_meta::StoredTableStats> &out);

    static foreign::Settings foreign_settings(const Database &db) { return {db.foreign_sources_, db.foreign_dir_}; }

    static sql::QueryResult health(const Database &db) { return db.health_locked(); }
};

} // namespace ugarit::dbms
