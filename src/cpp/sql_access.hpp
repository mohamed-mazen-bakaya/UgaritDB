#pragma once

// What a user may reach, for the parts of the engine that do not authorize
// whole statements.

#include "ugarit/dbms/database.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_set>

namespace ugarit::dbms {

struct SqlAccess {
    using NameSet = std::unordered_set<std::string>;

    struct Visible {
        NameSet tables; // Tables and views
        NameSet routines;
        NameSet sequences;
    };

    // The objects on which the user holds any privilege.
    static framework::Status visible_objects(Database &db, const framework::MvccTransaction &tx,
                                             std::string_view username, Visible &out);

    // NEXTVAL when advance is set, otherwise CURRVAL.
    static framework::Status sequence_value(Database &db, framework::MvccTransaction &tx, const std::string &name,
                                            bool advance, std::string_view username, bool admin, std::int64_t &out);

    static sql::QueryResult health(const Database &db) { return db.health_locked(); }
};

} // namespace ugarit::dbms
