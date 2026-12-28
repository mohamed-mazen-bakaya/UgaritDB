#pragma once

// A database in memory for the audit tests, with an administrator who is signed in
#include "audit_fixture.hpp"

#include <algorithm>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

using Rows = std::vector<std::vector<sql::Value>>;

inline constexpr const char *kUser = "operator";
inline constexpr const char *kPassword = "OperatorPass-2026!";

inline std::string show(const sql::Value &value) {
    if (const auto *text = std::get_if<std::string>(&value)) return *text;
    if (const auto *number = std::get_if<std::int64_t>(&value)) return std::to_string(*number);
    if (const auto *number = std::get_if<double>(&value)) return std::to_string(*number);
    if (const auto *yes = std::get_if<bool>(&value)) return *yes ? "true" : "false";
    return "NULL";
}

struct Server {
    fw::FaultFileSystem fs;
    DatabaseConfig cfg;
    std::unique_ptr<Database> db;
    SqlSession admin;

    explicit Server(DatabaseConfig with = {}) : cfg(std::move(with)) {
        cfg.data_dir = "/server";
        cfg.filesystem = &fs;
        cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
        CHECK(Database::init_fresh(cfg).ok());
        db = std::make_unique<Database>();
        CHECK(db->open(cfg).ok() && db->bootstrap_admin(kUser, kPassword).ok());
        CHECK(db->authenticate(kUser, kPassword, admin).ok());
    }
    fw::Status run(std::string_view statement, sql::QueryResult &out) { return db->execute_sql(admin, statement, out); }
    Rows ok(std::string_view statement) {
        sql::QueryResult result;
        const auto status = run(statement, result);
        if (!status.ok()) std::cerr << statement.substr(0, 200) << "\n  -> " << status.format() << '\n';
        CHECK(status.ok());
        return std::move(result.rows);
    }
    Rows sorted(std::string_view statement) {
        auto rows = ok(statement);
        std::sort(rows.begin(), rows.end());
        return rows;
    }
    void refused(std::string_view statement, ugarit_status_t code) {
        sql::QueryResult result;
        const auto status = run(statement, result);
        if (status.code != code) std::cerr << statement.substr(0, 200) << "\n  -> " << status.format() << '\n';
        CHECK(status.code == code);
    }
    std::string plan(const std::string &query) {
        std::string out;
        for (const auto &row : ok("EXPLAIN " + query)) {
            for (const auto &value : row) {
                if (const auto *text = std::get_if<std::string>(&value)) out += *text + " ";
            }
            out += "\n";
        }
        return out;
    }
    void uses(const std::string &query, const std::string &what) {
        const auto text = plan(query);
        if (text.find(what) == std::string::npos) std::cerr << query << "\n" << text;
        CHECK(text.find(what) != std::string::npos);
    }
    // Every index has exactly the entries of the rows.
    void good(const std::string &table) {
        for (const auto &row : ok("CHECK TABLE " + table)) {
            if (row[2] == sql::Value{std::string("OK")}) continue;
            for (const auto &value : row) std::cerr << show(value) << " ";
            std::cerr << "\n";
            CHECK(false);
        }
    }
    // The sample database, one statement in each line
    void load(std::string_view script) {
        while (!script.empty()) {
            const auto line = script.substr(0U, script.find('\n'));
            script.remove_prefix(std::min(line.size() + 1U, script.size()));
            if (!line.empty() && !line.starts_with("--")) (void)ok(line);
        }
    }
    void restart(bool clean) {
        if (clean) CHECK(db->close().ok());
        admin = {};
        db.reset();
        if (!clean) fs.simulate_power_loss();
        db = std::make_unique<Database>();
        CHECK(db->open(cfg).ok() && db->authenticate(kUser, kPassword, admin).ok());
    }
};
