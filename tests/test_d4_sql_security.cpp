#include "ugarit/dbms/database.hpp"
#include "ugarit/framework/auth.hpp"

#include <algorithm>
#include <array>
#include <barrier>
#include <cstdlib>
#include <iostream>
#include <thread>

namespace sql = ugarit::dbms::sql;
namespace fw = ugarit::framework;
using ugarit::dbms::Database;
using ugarit::dbms::DatabaseConfig;
using ugarit::dbms::SqlSession;

#define CHECK(condition)                                                        \
    do {                                                                        \
        if (!(condition)) {                                                     \
            std::cerr << "D4 check failed at line " << __LINE__                  \
                      << ": " << #condition << '\n';                             \
            std::exit(EXIT_FAILURE);                                            \
        }                                                                       \
    } while (false)

namespace {

constexpr std::string_view admin_password = "D4 test-only admin password";
constexpr std::string_view reader_password = "D4 test-only reader password";

void check_concurrent_bootstrap(const DatabaseConfig &cfg) {
    Database db;
    CHECK(Database::init_fresh(cfg).ok());
    CHECK(db.open(cfg).ok());
    std::array<fw::Status, 2> outcomes;
    {
        std::jthread first([&] { outcomes[0] = db.bootstrap_admin("first", admin_password); });
        std::jthread second([&] { outcomes[1] = db.bootstrap_admin("second", admin_password); });
    }
    CHECK(outcomes[0].ok() != outcomes[1].ok());
    CHECK((outcomes[0].ok() ? outcomes[1] : outcomes[0]).code == UGARIT_ERR_ALREADY_EXISTS);
    SqlSession admin;
    CHECK(db.authenticate(outcomes[0].ok() ? "first" : "second", admin_password, admin).ok());
    CHECK(db.close().ok());
}

void check_provisioning_capacity(DatabaseConfig cfg) {
    cfg.data_dir += "_capacity";
    cfg.provisioning_queue_capacity = 1;
    Database db;
    CHECK(Database::init_fresh(cfg).ok());
    CHECK(db.open(cfg).ok());
    CHECK(db.bootstrap_admin("operator", admin_password).ok());
    SqlSession admin;
    CHECK(db.authenticate("operator", admin_password, admin).ok());
    std::array<fw::Status, 12> outcomes;
    std::barrier start(static_cast<std::ptrdiff_t>(outcomes.size()));
    {
        std::vector<std::jthread> callers;
        for (std::size_t i = 0; i < outcomes.size(); ++i) {
            callers.emplace_back([&, i] {
                sql::QueryResult result;
                start.arrive_and_wait();
                outcomes[i] = db.execute_sql(admin, "CREATE USER user" + std::to_string(i), result, reader_password);
            });
        }
    }
    const auto full = std::find_if(outcomes.begin(), outcomes.end(), [](const auto &status) {
        return status.code == UGARIT_ERR_LIMIT_EXCEEDED;
    });
    CHECK(full != outcomes.end());
    CHECK(std::any_of(outcomes.begin(), outcomes.end(), [](const auto &status) { return status.ok(); }));
    CHECK(std::all_of(outcomes.begin(), outcomes.end(), [](const auto &status) {
        return status.ok() || status.code == UGARIT_ERR_LIMIT_EXCEEDED;
    }));
    sql::QueryResult result;
    const auto name = "user" + std::to_string(std::distance(outcomes.begin(), full));
    CHECK(db.execute_sql(admin, "CREATE USER " + name, result, reader_password).ok());
    CHECK(db.close().ok());
    CHECK(db.open(cfg).ok());
    SqlSession retried;
    CHECK(db.authenticate(name, reader_password, retried).ok());
}

void check_access(Database &db, const DatabaseConfig &cfg, SqlSession &reader) {
    CHECK(db.open(cfg).ok());
    sql::QueryResult result;
    SqlSession admin;
    CHECK(db.authenticate("operator", admin_password, admin).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(db.execute_sql(admin, "CREATE TABLE accounts (id BIGINT PRIMARY KEY)", result).code ==
          UGARIT_ERR_PERMISSION_DENIED);

    // A pre-D4 database can be upgraded without replacing its existing tables.
    fw::MvccTransaction tx;
    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_ddl(tx, "CREATE TABLE accounts (id BIGINT PRIMARY KEY, label TEXT)").ok());
    CHECK(db.execute_dml(tx, "INSERT INTO accounts VALUES (1, 'opening')", result).ok());
    CHECK(db.store()->commit(tx).ok());

    CHECK(db.bootstrap_admin("operator", "short").code == UGARIT_ERR_INVALID_ARG);
    CHECK(db.bootstrap_admin("operator", admin_password).ok());
    CHECK(db.bootstrap_admin("another", admin_password).code == UGARIT_ERR_ALREADY_EXISTS);
    CHECK(db.authenticate("operator", "not the password", admin).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(db.authenticate("operator", admin_password, admin).ok());
    CHECK(db.execute_sql(admin, "CREATE USER employee", result).code == UGARIT_ERR_INVALID_ARG);
    CHECK(db.execute_sql(admin, "CREATE USER employee", result, reader_password).ok());
    CHECK(db.execute_sql(admin, "CREATE USER employee", result, reader_password).code == UGARIT_ERR_ALREADY_EXISTS);
    CHECK(db.execute_sql(admin, "CREATE ROLE readers", result).ok());
    CHECK(db.execute_sql(admin, "CREATE ROLE editors", result).ok());
    CHECK(db.execute_sql(admin, "CREATE TABLE private_data (id BIGINT)", result).ok());
    CHECK(db.execute_sql(admin, "CREATE TABLE intake (label TEXT)", result).ok());
    CHECK(db.authenticate("employee", reader_password, reader).ok());

    CHECK(db.execute_sql(reader, "SELECT id FROM accounts", result).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(db.execute_sql(reader, "GRANT readers TO employee", result).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(db.execute_sql(reader, "CREATE USER new_user", result, reader_password).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(db.execute_sql(reader, "DROP TABLE accounts", result).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(db.execute_sql(admin, "GRANT missing TO employee", result).code == UGARIT_ERR_NOT_FOUND);
    CHECK(db.execute_sql(admin, "GRANT SELECT ON TABLE accounts TO readers", result).ok());
    CHECK(db.execute_sql(admin, "GRANT INSERT, UPDATE, DELETE ON accounts TO editors", result).ok());
    CHECK(db.execute_sql(admin, "GRANT INSERT ON intake TO editors", result).ok());
    CHECK(db.execute_sql(admin, "GRANT ROLE editors TO employee", result).ok());
    CHECK(db.execute_sql(reader, "INSERT INTO accounts VALUES (2, 'added')", result).code ==
          UGARIT_ERR_PERMISSION_DENIED);
    CHECK(db.execute_sql(reader, "INSERT INTO intake VALUES ('received')", result).ok());
    CHECK(db.execute_sql(admin, "CREATE UNIQUE INDEX intake_label ON intake(label)", result).ok());
    CHECK(db.execute_sql(reader, "INSERT INTO intake VALUES ('new')", result).code ==
          UGARIT_ERR_PERMISSION_DENIED);
    CHECK(db.execute_sql(reader, "UPDATE accounts SET label = 'denied' WHERE id = 1", result).code ==
          UGARIT_ERR_PERMISSION_DENIED);
    CHECK(db.execute_sql(admin, "GRANT readers TO employee", result).ok());
    CHECK(db.execute_sql(reader, "SELECT label FROM accounts", result).ok() && result.rows.size() == 1);
    CHECK(std::get<std::string>(result.rows[0][0]) == "opening");
    CHECK(db.execute_sql(reader, "INSERT INTO accounts VALUES (2, 'added')", result).ok());
    CHECK(db.execute_sql(reader, "UPDATE accounts SET label = 'edited' WHERE id = 2", result).ok());
    CHECK(result.affected_rows == 1);
    CHECK(db.execute_sql(reader, "DELETE FROM accounts WHERE id = 2", result).ok());
    CHECK(result.affected_rows == 1);
    CHECK(db.execute_sql(reader, "SELECT * FROM private_data", result).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(db.execute_sql(admin, "REVOKE INSERT ON accounts FROM editors", result).ok());
    CHECK(db.execute_sql(reader, "INSERT INTO accounts VALUES (3, 'revoked')", result).code ==
          UGARIT_ERR_PERMISSION_DENIED);

    CHECK(db.store()->begin(&tx).ok());
    bool found = false;
    std::vector<std::uint8_t> verifier;
    CHECK(db.store()->get(tx, "__sys/auth/users/employee", &found, &verifier).ok() && found);
    CHECK(verifier.size() == 86 && verifier.front() == 2);
    CHECK(std::search(verifier.begin(), verifier.end(), reader_password.begin(), reader_password.end()) == verifier.end());
    db.store()->abort(tx);

    Database other;
    auto other_cfg = cfg;
    other_cfg.data_dir += "_other";
    CHECK(Database::init_fresh(other_cfg).ok());
    CHECK(other.open(other_cfg).ok());
    CHECK(other.execute_sql(reader, "SELECT * FROM accounts", result).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(other.close().ok());

    CHECK(db.checkpoint().ok());
    CHECK(db.execute_sql(admin, "REVOKE editors FROM employee", result).ok());
}

void check_recovery(Database &db, const DatabaseConfig &cfg, SqlSession &reader) {
    CHECK(db.open(cfg).ok());
    sql::QueryResult result;
    SqlSession admin;
    CHECK(db.execute_sql(reader, "SELECT * FROM accounts", result).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(db.bootstrap_admin("another", admin_password).code == UGARIT_ERR_ALREADY_EXISTS);
    CHECK(db.authenticate("employee", reader_password, reader).ok());
    CHECK(db.execute_sql(reader, "SELECT * FROM accounts", result).ok() && result.rows.size() == 1);
    CHECK(db.execute_sql(reader, "DELETE FROM accounts", result).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(db.authenticate("operator", admin_password, admin).ok());
    fw::MvccTransaction tx;
    fw::TableSchema table;
    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.catalog()->get_table(tx, "accounts", &table).ok());
    db.store()->abort(tx);
    CHECK(db.execute_sql(admin, "DROP TABLE accounts", result).ok());
    CHECK(db.store()->begin(&tx).ok());
    std::vector<fw::MvccRow> grants;
    CHECK(db.store()->scan_prefix(tx, "__sys/auth/grants/" + std::to_string(table.table_id) + "/", &grants).ok());
    CHECK(grants.empty());
    db.store()->abort(tx);
    CHECK(db.execute_sql(admin, "CREATE TABLE accounts (id BIGINT PRIMARY KEY)", result).ok());
    CHECK(db.execute_sql(reader, "SELECT * FROM accounts", result).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(db.close().ok());
}

void check_account_lifecycle(fw::FaultFileSystem &fs, const DatabaseConfig &cfg) {
    constexpr std::string_view replacement_password = "D4 test-only replacement password";
    CHECK(Database::init_fresh(cfg).ok());
    sql::QueryResult result;
    SqlSession previous_reader;
    {
        Database db;
        SqlSession admin;
        CHECK(db.open(cfg).ok());
        CHECK(db.bootstrap_admin("operator", admin_password).ok());
        CHECK(db.authenticate("operator", admin_password, admin).ok());
        CHECK(db.execute_sql(admin, "CREATE TABLE books (id BIGINT)", result).ok());
        CHECK(db.execute_sql(admin, "INSERT INTO books VALUES (10)", result).ok());
        CHECK(db.execute_sql(admin, "CREATE USER employee", result, reader_password).ok());
        CHECK(db.execute_sql(admin, "CREATE ROLE readers", result).ok());
        CHECK(db.execute_sql(admin, "CREATE ROLE other_readers", result).ok());
        CHECK(db.execute_sql(admin, "GRANT SELECT ON books TO readers", result).ok());
        CHECK(db.execute_sql(admin, "GRANT readers TO employee", result).ok());
        CHECK(db.execute_sql(admin, "GRANT INSERT ON books TO other_readers", result).ok());
        CHECK(db.execute_sql(admin, "GRANT other_readers TO employee", result).ok());
        CHECK(db.authenticate("employee", reader_password, previous_reader).ok());
        CHECK(db.execute_sql(previous_reader, "ALTER USER employee PASSWORD", result, replacement_password).code ==
              UGARIT_ERR_PERMISSION_DENIED);
        CHECK(db.execute_sql(previous_reader, "DROP USER employee", result).code == UGARIT_ERR_PERMISSION_DENIED);
        CHECK(db.execute_sql(previous_reader, "DROP ROLE readers", result).code == UGARIT_ERR_PERMISSION_DENIED);
        CHECK(db.execute_sql(admin, "DROP USER operator", result).code == UGARIT_ERR_PERMISSION_DENIED);
        CHECK(db.execute_sql(admin, "ALTER USER absent PASSWORD", result, replacement_password).code == UGARIT_ERR_NOT_FOUND);
        CHECK(db.execute_sql(admin, "ALTER USER employee PASSWORD", result).code == UGARIT_ERR_INVALID_ARG);
        CHECK(db.checkpoint().ok());

        CHECK(db.execute_sql(admin, "ALTER USER employee PASSWORD", result, replacement_password).ok());
        CHECK(db.execute_sql(previous_reader, "SELECT id FROM books", result).code == UGARIT_ERR_PERMISSION_DENIED);
        SqlSession reader;
        CHECK(db.authenticate("employee", reader_password, reader).code == UGARIT_ERR_PERMISSION_DENIED);
        CHECK(db.authenticate("employee", replacement_password, reader).ok());
        CHECK(db.execute_sql(reader, "SELECT id FROM books", result).ok() && result.rows.size() == 1);
        CHECK(db.execute_sql(admin, "DROP ROLE readers", result).ok());
        CHECK(db.execute_sql(admin, "CREATE ROLE readers", result).ok());
        CHECK(db.execute_sql(reader, "SELECT id FROM books", result).code == UGARIT_ERR_PERMISSION_DENIED);
        CHECK(db.execute_sql(admin, "GRANT SELECT ON books TO readers", result).ok());
        CHECK(db.execute_sql(reader, "SELECT id FROM books", result).code == UGARIT_ERR_PERMISSION_DENIED);
        CHECK(db.execute_sql(admin, "GRANT readers TO employee", result).ok());
        CHECK(db.execute_sql(reader, "SELECT id FROM books", result).ok() && result.rows.size() == 1);
        CHECK(db.execute_sql(reader, "INSERT INTO books VALUES (11)", result).ok()); // Other role survives.

        CHECK(db.execute_sql(admin, "DROP USER employee", result).ok());
        CHECK(db.authenticate("employee", replacement_password, previous_reader).code == UGARIT_ERR_PERMISSION_DENIED);
        CHECK(db.execute_sql(admin, "CREATE USER employee", result, replacement_password).ok());
        SqlSession recreated;
        CHECK(db.authenticate("employee", replacement_password, recreated).ok());
        CHECK(db.execute_sql(recreated, "SELECT id FROM books", result).code == UGARIT_ERR_PERMISSION_DENIED);
        CHECK(db.execute_sql(recreated, "INSERT INTO books VALUES (12)", result).code == UGARIT_ERR_PERMISSION_DENIED);
        CHECK(db.execute_sql(admin, "GRANT readers TO employee", result).ok());
        CHECK(db.execute_sql(reader, "SELECT id FROM books", result).code == UGARIT_ERR_PERMISSION_DENIED);
        CHECK(db.execute_sql(recreated, "SELECT id FROM books", result).ok() && result.rows.size() == 2);

        CHECK(db.execute_sql(admin, "ALTER USER operator PASSWORD", result, replacement_password).ok());
        CHECK(db.execute_sql(admin, "CREATE ROLE denied", result).code == UGARIT_ERR_PERMISSION_DENIED);
    }

    fs.simulate_power_loss();
    Database reopened;
    CHECK(reopened.open(cfg).ok());
    SqlSession admin, reader;
    CHECK(reopened.bootstrap_admin("another", admin_password).code == UGARIT_ERR_ALREADY_EXISTS);
    CHECK(reopened.authenticate("operator", admin_password, admin).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(reopened.authenticate("operator", replacement_password, admin).ok());
    CHECK(reopened.authenticate("employee", replacement_password, reader).ok());
    CHECK(reopened.execute_sql(reader, "SELECT id FROM books", result).ok() && result.rows.size() == 2);
    CHECK(reopened.execute_sql(reader, "INSERT INTO books VALUES (12)", result).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(reopened.close().ok());
}

void check_administrator_rotation(DatabaseConfig cfg) {
    cfg.data_dir += "_rotation";
    CHECK(Database::init_fresh(cfg).ok());
    Database db;
    CHECK(db.open(cfg).ok());
    // Install a genuine v1 verifier derived at the historical cost. A future
    // release's default cost must not affect login for this record.
    fw::AuthUserStore verifiers;
    CHECK(verifiers.create_user("operator", std::string(admin_password), 600000U).ok());
    fw::AuthUserRecord original;
    CHECK(verifiers.get_user("operator", &original).ok());
    std::vector<std::uint8_t> bytes{1, 1};
    bytes.insert(bytes.end(), original.salt.begin(), original.salt.end());
    bytes.insert(bytes.end(), original.stored_key.begin(), original.stored_key.end());
    bytes.insert(bytes.end(), original.server_key.begin(), original.server_key.end());
    fw::MvccTransaction tx;
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.store()->put(tx, "__sys/auth/users/operator", bytes).ok());
    CHECK(db.store()->put(tx, "__sys/auth/bootstrap", std::vector<std::uint8_t>{1}).ok());
    CHECK(db.commit_transaction(tx).ok());

    SqlSession admin;
    sql::QueryResult result;
    CHECK(db.authenticate("operator", admin_password, admin).ok());
    CHECK(db.execute_sql(admin, "CREATE USER replacement AS ADMIN", result, reader_password).ok());
    CHECK(db.close().ok());
    CHECK(db.open(cfg).ok());
    SqlSession replacement;
    CHECK(db.authenticate("replacement", reader_password, replacement).ok());
    CHECK(db.execute_sql(replacement, "DROP USER operator", result).ok());
    CHECK(db.authenticate("operator", admin_password, admin).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(db.execute_sql(replacement, "DROP USER replacement", result).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(db.close().ok());
}

} // namespace

int main() {
    fw::FaultFileSystem fs;
    DatabaseConfig cfg;
    cfg.data_dir = "/d4_sql_security";
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    CHECK(Database::init_fresh(cfg).ok());
    SqlSession reader;
    {
        Database db;
        check_access(db, cfg, reader);
    }
    fs.simulate_power_loss();
    Database reopened;
    check_recovery(reopened, cfg, reader);
    auto concurrent_cfg = cfg;
    concurrent_cfg.data_dir += "_bootstrap";
    check_concurrent_bootstrap(concurrent_cfg);
    auto lifecycle_cfg = cfg;
    lifecycle_cfg.data_dir += "_lifecycle";
    check_account_lifecycle(fs, lifecycle_cfg);
    check_administrator_rotation(cfg);
    check_provisioning_capacity(cfg);
    std::cout << "D4 authentication, roles, table permissions and recovery checks passed\n";
}
