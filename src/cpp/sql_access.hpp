#pragma once

// What a user may reach, for the parts of the engine that do not authorize
// whole statements.

#include "foreign.hpp"
#include "models.hpp"
#include "object_usage.hpp"
#include "sql_planner.hpp"
#include "sql_table_meta.hpp"
#include "statement_context.hpp"
#include "ugarit/dbms/database.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_set>

namespace ugarit::dbms {

struct SqlAccess {
    using NameSet = std::unordered_set<std::string>;

    struct Visible {
        NameSet tables; // Tables and views
        NameSet graphs;
        NameSet routines;
        NameSet sequences;
        NameSet servers; // Of foreign tables
        NameSet streams;
        NameSet models;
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

    static framework::Status models_allowed(const Database &db) {
        return db.onnx_models_ ? framework::Status::Ok()
                               : framework::Status::Error(UGARIT_ERR_PERMISSION_DENIED, framework::StatusDetail::NONE,
                                                          "Models are switched off. The configuration of the server switches them on with onnx_models");
    }
    // A model that this user may use
    static framework::Status open_model(Database &db, const framework::MvccTransaction &tx, const std::string &name, std::string_view username, bool admin,
                                        models::Entry &entry, std::shared_ptr<const onnx::Model> &out);

    // A FUNCTION in FROM
    static framework::Status call_table_function(Database &db, framework::MvccTransaction &tx, const std::string &name, const std::vector<sql::Value> &args,
                                                 std::string_view username, bool admin, sql::QueryResult &out) {
        const auto status = admin ? framework::Status::Ok() : db.authorize_routine_execute_locked(tx, username, sql::RoutineKind::Function, name);
        return status.ok() ? db.call_routine_as(tx, sql::RoutineKind::Function, name, args, username, admin, 0U, out, std::numeric_limits<std::size_t>::max()) : status;
    }

    // Why a continuous view could not be brought up to date, or empty
    static std::string view_error(const Database &db, const std::string &name) {
        const std::lock_guard lock(db.view_errors_mu_);
        const auto known = db.view_errors_.find(name);
        return known == db.view_errors_.end() ? std::string{} : known->second;
    }

    // Why a pipe does not go on, or why it left out a message, or empty
    static std::string pipe_error(const Database &db, const std::string &name) {
        const std::lock_guard lock(db.pipe_errors_mu_);
        const auto known = db.pipe_errors_.find(name);
        return known == db.pipe_errors_.end() ? std::string{} : known->second;
    }

    static framework::Status object_usage(const Database &db, const framework::MvccTransaction &tx, std::vector<ObjectUsage> &out);
    // An object is used by the statement that this thread runs. key: as in object_usage.hpp
    static void note_use(const Database &db, const std::string &key, bool changed = false) {
        if (statement_context.unnoticed || (statement_context.trace != nullptr && statement_context.trace->plan_only)) return;
        db.uses_.note(key, changed ? framework::UseLog::Kind::Write : framework::UseLog::Kind::Read);
    }

    static framework::ComponentReport components(const Database &db) { return db.component_check_->run(database_components()); }
    static sql::QueryResult health(const Database &db) { return db.health_locked(); }
    static std::vector<ClusterServer> cluster_servers(const Database &db);
    // Null without other servers
    static cluster::Cluster *cluster(const Database &db) { return db.cluster_.get(); }
    static const cluster::Places *places(const Database &db) { return db.places_.get(); }
    // Of divided tables: table, partition, server, and whether its rows are complete there
    static framework::Status cluster_partitions(Database &db, const framework::MvccTransaction &tx, std::vector<std::vector<sql::Value>> &out);
};

} // namespace ugarit::dbms
