#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql.hpp"

#include <cstdlib>
#include <iostream>
#include <string>

namespace sql = ugarit::dbms::sql;
namespace fw = ugarit::framework;
using ugarit::dbms::Database;
using ugarit::dbms::DatabaseConfig;
using ugarit::dbms::SqlSession;

#define CHECK(condition)                                                        \
    do {                                                                        \
        if (!(condition)) {                                                     \
            std::cerr << "v1 Metadata/Monitor/Json/MatView check failed at line " \
                      << __LINE__ << ": " << #condition << '\n';                \
            std::exit(EXIT_FAILURE);                                            \
        }                                                                       \
    } while (false)

namespace {

sql::QueryResult exec_ok(Database &db, const SqlSession &sess, std::string_view stmt) {
    sql::QueryResult res;
    const auto st = db.execute_sql(sess, stmt, res);
    if (!st.ok()) {
        std::cerr << "SQL failed: " << stmt << "\n  -> " << st.format() << '\n';
        std::exit(EXIT_FAILURE);
    }
    return res;
}

void exec_err(Database &db, const SqlSession &sess, std::string_view stmt, ugarit_status_t code) {
    sql::QueryResult res;
    const auto st = db.execute_sql(sess, stmt, res);
    if (st.ok() || st.code != code) {
        std::cerr << "Expected error " << code << " for: " << stmt
                  << ", got: " << st.format() << '\n';
        std::exit(EXIT_FAILURE);
    }
}

void test_schemas_sequences_dependencies(Database &db, const SqlSession &admin) {
    exec_ok(db, admin, "CREATE SCHEMA analytics");
    auto rs = exec_ok(db, admin, "SELECT schema_name FROM information_schema.schemata ORDER BY schema_name ASC");
    bool has_analytics = false;
    for (const auto &r : rs.rows) {
        if (std::get<std::string>(r[0]) == "analytics") has_analytics = true;
    }
    CHECK(has_analytics);
    exec_ok(db, admin, "DROP SCHEMA analytics");

    exec_ok(db, admin, "CREATE SEQUENCE ord_seq START WITH 100 INCREMENT BY 5");
    auto s1 = exec_ok(db, admin, "SELECT NEXTVAL('ord_seq') AS v");
    CHECK(std::get<std::int64_t>(s1.rows[0][0]) == 100);
    auto s2 = exec_ok(db, admin, "SELECT NEXTVAL('ord_seq') AS v, CURRVAL('ord_seq') AS c");
    CHECK(std::get<std::int64_t>(s2.rows[0][0]) == 105);
    CHECK(std::get<std::int64_t>(s2.rows[0][1]) == 105);
    auto sq_info = exec_ok(db, admin, "SELECT sequence_name, current_value, increment_by FROM information_schema.sequences");
    CHECK(sq_info.rows.size() == 1U && std::get<std::int64_t>(sq_info.rows[0][1]) == 105);
    exec_ok(db, admin, "DROP SEQUENCE ord_seq");

    exec_ok(db, admin, "CREATE COLUMN TABLE base_t (id BIGINT PRIMARY KEY, val TEXT)");
    exec_ok(db, admin, "INSERT INTO base_t VALUES (1, 'a'), (2, 'b')");
    exec_ok(db, admin, "CREATE VIEW v_base AS SELECT id, val FROM base_t");
    auto deps = exec_ok(db, admin, "SELECT object_type, object_name, depends_on_table FROM information_schema.object_dependencies");
    CHECK(!deps.rows.empty());
    // Dependency Manager blocks bare DROP TABLE while VIEW exists
    exec_err(db, admin, "DROP TABLE base_t", UGARIT_ERR_INVALID_ARG);
    // CASCADE drops dependent view and table cleanly
    exec_ok(db, admin, "DROP TABLE base_t CASCADE");
}

void test_json_and_matviews(Database &db, const SqlSession &admin) {
    auto rj = exec_ok(db, admin,
        "SELECT JSON_VALID('{\"a\":{\"b\":[10,20]},\"k\":true}') AS ok, "
        "JSON_TYPE('{\"a\":1}') AS tp, "
        "JSON_EXTRACT('{\"a\":{\"b\":[10,20]}}', '$.a.b[1]') AS ex, "
        "JSON_ARRAY_LENGTH('[1,2,3]') AS alen, "
        "JSON_KEYS('{\"x\":1,\"y\":2}') AS ks");
    CHECK(std::get<bool>(rj.rows[0][0]) == true);
    CHECK(std::get<std::string>(rj.rows[0][1]) == "object");
    CHECK(std::get<std::int64_t>(rj.rows[0][2]) == 20);
    CHECK(std::get<std::int64_t>(rj.rows[0][3]) == 3);
    CHECK(std::get<std::string>(rj.rows[0][4]) == "[\"x\",\"y\"]");
    CHECK(std::get<bool>(exec_ok(db, admin, "SELECT JSON_VALID('{bad')").rows[0][0]) == false);

    exec_ok(db, admin, "CREATE COLUMN TABLE orders (id BIGINT PRIMARY KEY, amt BIGINT NOT NULL)");
    exec_ok(db, admin, "INSERT INTO orders VALUES (1, 50), (2, 75)");
    exec_ok(db, admin, "CREATE MATERIALIZED VIEW mv_totals AS SELECT COUNT(*) AS cnt, SUM(amt) AS total FROM orders");
    auto mv1 = exec_ok(db, admin, "SELECT cnt, total FROM mv_totals");
    CHECK(mv1.rows.size() == 1U && std::get<std::int64_t>(mv1.rows[0][0]) == 2 && std::get<std::int64_t>(mv1.rows[0][1]) == 125);

    exec_ok(db, admin, "INSERT INTO orders VALUES (3, 25)");
    exec_ok(db, admin, "REFRESH MATERIALIZED VIEW mv_totals");
    auto mv2 = exec_ok(db, admin, "SELECT cnt, total FROM mv_totals");
    CHECK(mv2.rows.size() == 1U && std::get<std::int64_t>(mv2.rows[0][0]) == 3 && std::get<std::int64_t>(mv2.rows[0][1]) == 150);
    exec_ok(db, admin, "DROP MATERIALIZED VIEW mv_totals");
}

void test_monitoring_vacuum_and_governor(Database &db, const SqlSession &admin) {
    exec_ok(db, admin, "ANALYZE TABLE orders");
    auto st_rows = exec_ok(db, admin, "SELECT table_name, row_count FROM information_schema.table_statistics WHERE table_name = 'orders'");
    CHECK(!st_rows.rows.empty() && std::get<std::int64_t>(st_rows.rows[0][1]) == 3);

    exec_ok(db, admin, "VACUUM");
    auto health = exec_ok(db, admin, "SHOW HEALTH");
    CHECK(health.rows.size() == 11U);

    auto h2 = exec_ok(db, admin, "SELECT component, status FROM information_schema.health");
    CHECK(h2.rows.size() == 11U);

    auto sq = exec_ok(db, admin, "SELECT sql_text FROM information_schema.slow_queries");
    CHECK(!sq.rows.empty()); // slow_query_threshold_ms = 0 logs all queries

    auto met = exec_ok(db, admin, "SELECT metric_name, metric_value FROM information_schema.metrics");
    CHECK(!met.rows.empty());
}

void test_resource_governor(fw::FaultFileSystem &fs) {
    DatabaseConfig cfg;
    cfg.data_dir = "/v1_resource_governor";
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    cfg.max_query_rows = 2U;
    CHECK(Database::init_fresh(cfg).ok());

    Database db;
    CHECK(db.open(cfg).ok());
    CHECK(db.bootstrap_admin("operator", "OperatorPass-2026!").ok());
    SqlSession admin;
    CHECK(db.authenticate("operator", "OperatorPass-2026!", admin).ok());
    exec_ok(db, admin, "CREATE COLUMN TABLE gov_t (id BIGINT PRIMARY KEY)");
    exec_ok(db, admin, "INSERT INTO gov_t VALUES (1), (2), (3)");
    exec_err(db, admin, "SELECT id FROM gov_t", UGARIT_ERR_LIMIT_EXCEEDED);
    CHECK(exec_ok(db, admin, "SELECT id FROM gov_t LIMIT 2").rows.size() == 2U);
    CHECK(db.close().ok());
}

} // namespace

int main() {
    fw::FaultFileSystem fs;
    DatabaseConfig cfg;
    cfg.data_dir = "/v1_metadata_monitor_json_matview";
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    cfg.slow_query_threshold_ms = 0U;
    CHECK(Database::init_fresh(cfg).ok());

    Database db;
    CHECK(db.open(cfg).ok());
    CHECK(db.bootstrap_admin("operator", "OperatorPass-2026!").ok());
    SqlSession admin;
    CHECK(db.authenticate("operator", "OperatorPass-2026!", admin).ok());

    test_schemas_sequences_dependencies(db, admin);
    test_json_and_matviews(db, admin);
    test_monitoring_vacuum_and_governor(db, admin);

    CHECK(db.close().ok());
    test_resource_governor(fs);
    std::cout << "v1_metadata_monitor_json_matview_test PASSED\n";
    return 0;
}
