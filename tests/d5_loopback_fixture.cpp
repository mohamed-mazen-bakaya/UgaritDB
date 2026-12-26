#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/loopback_server.hpp"
#include "ugarit/framework/auth.hpp"

#include <iostream>

namespace fw = ugarit::framework;
namespace dbms = ugarit::dbms;

#define REQUIRE(condition)                                                      \
    do {                                                                       \
        if (!(condition)) {                                                    \
            std::cerr << "D5 loopback fixture failed at " << __LINE__ << '\n'; \
            return 1;                                                          \
        }                                                                      \
    } while (false)

int main(int argc, char **argv) {
    REQUIRE(argc == 3 || argc == 4 || argc == 5);
    fw::FaultFileSystem fs;
    dbms::DatabaseConfig database_config;
    database_config.data_dir = "/d5_loopback";
    database_config.filesystem = &fs;
    database_config.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    REQUIRE(dbms::Database::init_fresh(database_config).ok());
    dbms::Database db;
    REQUIRE(db.open(database_config).ok());

    dbms::LoopbackServer server;
    dbms::LoopbackServerConfig listener{argv[1], argv[2]};
    listener.connection_workers = 2;
    listener.max_clients = 2;
    listener.queued_connections = 1;
    listener.io_timeout = std::chrono::seconds(15);
    dbms::SqlSession admin;
    REQUIRE(server.start(db, admin, listener).code == UGARIT_ERR_PERMISSION_DENIED);
    REQUIRE(server.port() == 0);
    constexpr std::string_view admin_secret = "fixture-only server operator";
    constexpr std::string_view reader_secret = "fixture-only server reader";
    REQUIRE(db.bootstrap_admin("operator", admin_secret).ok());
    REQUIRE(db.authenticate("operator", admin_secret, admin).ok());

    dbms::sql::QueryResult result;
    REQUIRE(db.execute_sql(admin, "CREATE TABLE accounts (id BIGINT PRIMARY KEY)", result).ok());
    REQUIRE(db.execute_sql(admin, "INSERT INTO accounts VALUES (42)", result).ok());
    REQUIRE(db.execute_sql(admin, "CREATE TABLE statements (note TEXT)", result).ok());
    const std::string statement = "INSERT INTO statements VALUES ('" + std::string(600000, 'x') + "')";
    REQUIRE(db.execute_sql(admin, statement, result).ok());
    REQUIRE(db.execute_sql(admin, statement, result).ok());
    REQUIRE(db.execute_sql(admin, "CREATE ROLE readers", result).ok());
    // Load the employee as a legacy D4 verifier before exercising SCRAM and reset.
    fw::AuthUserStore credential_fixture;
    REQUIRE(credential_fixture.create_user("employee", std::string(reader_secret), 600000U).ok());
    fw::AuthUserRecord legacy;
    REQUIRE(credential_fixture.get_user("employee", &legacy).ok());
    std::vector<std::uint8_t> verifier{1, 0};
    verifier.insert(verifier.end(), legacy.salt.begin(), legacy.salt.end());
    verifier.insert(verifier.end(), legacy.stored_key.begin(), legacy.stored_key.end());
    verifier.insert(verifier.end(), legacy.server_key.begin(), legacy.server_key.end());
    fw::MvccTransaction tx;
    REQUIRE(db.begin_transaction(tx).ok());
    REQUIRE(db.store()->put(tx, "__sys/auth/users/employee", verifier).ok());
    REQUIRE(db.commit_transaction(tx).ok());
    REQUIRE(db.execute_sql(admin, "GRANT SELECT ON accounts TO readers", result).ok());
    REQUIRE(db.execute_sql(admin, "GRANT SELECT ON statements TO readers", result).ok());
    REQUIRE(db.execute_sql(admin, "GRANT readers TO employee", result).ok());
    dbms::SqlSession reader;
    REQUIRE(db.authenticate("employee", reader_secret, reader).ok());
    if (argc >= 4) {
        dbms::TlsServer deployment;
        REQUIRE(deployment.start(db, reader, listener, argv[3]).code == UGARIT_ERR_PERMISSION_DENIED);
        for (auto invalid : {"", "0.0.0.0", "224.1.1.1", "255.255.255.255", "localhost", "::", "ff02::1", "::ffff:127.0.0.1"}) {
            REQUIRE(deployment.start(db, admin, listener, invalid).code == UGARIT_ERR_INVALID_ARG);
            REQUIRE(deployment.port() == 0);
        }
        REQUIRE(deployment.start(db, admin, listener, argv[3]).ok());
        std::cout << deployment.port() << std::endl;
        std::string action;
        while (std::getline(std::cin, action)) {
            deployment.stop();
            REQUIRE(deployment.port() == 0);
            if (action == "stop") return 0;
            if (action == "optional" || action == "required") {
                REQUIRE(argc == 5);
                listener.client_ca_file = argv[4];
                listener.client_certificates = action == "required" ? dbms::ClientCertificateMode::required :
                                                                       dbms::ClientCertificateMode::optional;
            } else if (action == "timers") {
                listener.io_timeout = std::chrono::seconds(1);
                listener.idle_timeout = std::chrono::seconds(4);
            } else { REQUIRE(action == "restart"); }
            REQUIRE(deployment.start(db, admin, listener, argv[3]).ok());
            std::cout << deployment.port() << std::endl;
        }
        return 0;
    }
    listener.max_frame_payload_bytes = 1024U * 1024U;
    REQUIRE(server.start(db, reader, listener).code == UGARIT_ERR_PERMISSION_DENIED);
    REQUIRE(server.start(db, admin, {}).code == UGARIT_ERR_TLS);
    auto invalid_bounds = listener;
    invalid_bounds.connection_workers = 0;
    REQUIRE(server.start(db, admin, invalid_bounds).code == UGARIT_ERR_INVALID_ARG);
    REQUIRE(server.port() == 0);
    REQUIRE(server.start(db, admin, listener).ok());
    REQUIRE(server.port() != 0);
    {
        dbms::LoopbackServer duplicate;
        auto same_port = listener;
        same_port.port = server.port();
        REQUIRE(duplicate.start(db, admin, same_port).code == UGARIT_ERR_IO);
        REQUIRE(duplicate.port() == 0);
    }
    std::cout << server.port() << std::endl;

    std::string command;
    while (std::getline(std::cin, command)) {
        if (command == "revoke") {
            REQUIRE(db.execute_sql(admin, "REVOKE SELECT ON accounts FROM readers", result).ok());
            std::cout << "ok" << std::endl;
        } else if (command == "reset") {
            REQUIRE(db.execute_sql(admin, "ALTER USER employee PASSWORD", result,
                                   "fixture-only server reader reset").ok());
            std::cout << "ok" << std::endl;
        } else if (command == "restart") {
            server.stop();
            REQUIRE(server.start(db, admin, listener).ok());
            std::cout << server.port() << std::endl;
        } else if (command == "stop") {
            server.stop();
            REQUIRE(server.port() == 0);
            return 0;
        } else {
            return 1;
        }
    }
    return 0;
}
