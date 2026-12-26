// Creates DBTEST in the storage format of older versions, for the test of the conversion.
#include "ugarit/dbms/database.hpp"

#include "dbtest_sql.hpp"

#include <iostream>

int main(int argc, char **argv) {
    using namespace ugarit;
    if (argc != 2) return 2;
    std::string password;
    std::getline(std::cin, password);
    if (!password.empty() && password.back() == '\r') password.pop_back();
    dbms::DatabaseConfig cfg;
    cfg.data_dir = argv[1];
    cfg.keystore_protection = framework::KeyStoreProtection::FILE_0600;
    cfg.storage_format = 1U;
    dbms::Database db;
    dbms::SqlSession session;
    auto status = dbms::Database::init_fresh(cfg);
    if (status.ok()) status = db.open(cfg);
    if (status.ok()) status = db.bootstrap_admin("operator", password);
    if (status.ok()) status = db.authenticate("operator", password, session);
    std::string_view script = kDbtestSql;
    while (!script.empty() && status.ok()) {
        const auto end = script.find('\n');
        const auto line = script.substr(0, end);
        script.remove_prefix(end == std::string_view::npos ? script.size() : end + 1U);
        dbms::sql::QueryResult result;
        if (!line.empty() && !line.starts_with("--")) status = db.execute_sql(session, line, result);
    }
    if (status.ok() && db.stats().storage_format != 1U) return 3;
    if (status.ok()) status = db.close();
    if (!status.ok()) std::cerr << status.format() << '\n';
    return status.ok() ? 0 : 1;
}
