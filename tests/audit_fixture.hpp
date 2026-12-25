// Shared by the regression tests for the 1.0.0 audit. Every case runs in a
// process of its own, because on 1.0.0 some of them stop the process.
#pragma once

#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql.hpp"

#include <cstdint>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace fw = ugarit::framework;
namespace sql = ugarit::dbms::sql;
using ugarit::dbms::Database;
using ugarit::dbms::DatabaseConfig;
using ugarit::dbms::SqlSession;

#define CHECK(condition)                                                                            \
    do {                                                                                            \
        if (!(condition)) {                                                                         \
            std::cerr << "audit check failed at line " << __LINE__ << ": " << #condition << '\n';   \
            std::_Exit(EXIT_FAILURE);                                                                \
        }                                                                                           \
    } while (false)

struct Fixture {
    fw::FaultFileSystem fs;
    Database db;
    SqlSession admin;

    explicit Fixture(DatabaseConfig cfg = {}) {
        cfg.data_dir = "/audit";
        cfg.filesystem = &fs;
        cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
        CHECK(Database::init_fresh(cfg).ok());
        CHECK(db.open(cfg).ok());
        CHECK(db.bootstrap_admin("operator", "OperatorPass-2026!").ok());
        CHECK(db.authenticate("operator", "OperatorPass-2026!", admin).ok());
    }

    sql::QueryResult ok(std::string_view statement) {
        sql::QueryResult result;
        const auto status = db.execute_sql(admin, statement, result);
        if (!status.ok()) {
            std::cerr << "SQL failed: " << statement.substr(0, 200) << "\n  -> " << status.format() << '\n';
            std::_Exit(EXIT_FAILURE);
        }
        return result;
    }

    void refused(std::string_view statement) {
        sql::QueryResult result;
        const auto status = db.execute_sql(admin, statement, result);
        if (status.ok()) {
            std::cerr << "Expected an error for: " << statement.substr(0, 200) << '\n';
            std::_Exit(EXIT_FAILURE);
        }
        // The engine still answers after the refusal.
        CHECK(ok("SELECT 1").rows.size() == 1U);
    }

    std::int64_t number(std::string_view query) {
        const auto result = ok(query);
        CHECK(result.rows.size() == 1U && std::holds_alternative<std::int64_t>(result.rows[0][0]));
        return std::get<std::int64_t>(result.rows[0][0]);
    }

    bool has_view(std::string_view name) {
        for (const auto &row : ok("SELECT table_name FROM information_schema.views").rows) {
            if (std::get<std::string>(row[0]) == name) return true;
        }
        return false;
    }
};

inline int run_case(int argc, char **argv, const std::map<std::string, std::function<void(Fixture &)>> &cases) {
    const auto it = cases.find(argc == 2 ? argv[1] : "");
    if (it == cases.end()) {
        std::cerr << "Unknown case\n";
        return EXIT_FAILURE;
    }
    Fixture f;
    it->second(f);
    CHECK(f.db.close().ok());
    std::cout << it->first << " PASSED\n";
    return EXIT_SUCCESS;
}
