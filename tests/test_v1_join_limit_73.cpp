#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql_parser.hpp"

#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace sql = ugarit::dbms::sql;
namespace fw = ugarit::framework;
using ugarit::dbms::Database;
using ugarit::dbms::DatabaseConfig;
using ugarit::dbms::SqlSession;

#define CHECK(condition)                                                        \
    do {                                                                        \
        if (!(condition)) {                                                     \
            std::cerr << "v1_join_limit_73 check failed at line "               \
                      << __LINE__ << ": " << #condition << '\n';                \
            std::exit(EXIT_FAILURE);                                            \
        }                                                                       \
    } while (false)

namespace {

sql::QueryResult exec_ok(Database &db, const SqlSession &sess, std::string_view stmt,
                         std::string_view new_pw = {}) {
    sql::QueryResult res;
    const auto st = db.execute_sql(sess, stmt, res, new_pw);
    if (!st.ok()) {
        std::cerr << "SQL failed: " << stmt.substr(0, 120) << "...\n  -> " << st.format() << '\n';
        std::exit(EXIT_FAILURE);
    }
    return res;
}

std::string build_join_sql(const std::string &prefix, int n_tables, const std::string &join_kw,
                           bool with_where_param = false) {
    std::string q = "SELECT t0.id AS id0, t" + std::to_string(n_tables - 1) + ".v AS vlast FROM " +
                    prefix + "0 t0";
    for (int i = 1; i < n_tables; ++i) {
        const std::string prev = "t" + std::to_string(i - 1);
        const std::string cur = "t" + std::to_string(i);
        q += " " + join_kw + " " + prefix + std::to_string(i) + " " + cur +
             " ON " + prev + ".id = " + cur + ".id";
    }
    if (with_where_param) {
        q += " WHERE t0.id >= $1";
    }
    q += " ORDER BY id0 ASC";
    return q;
}

void test_parser_73_and_74() {
    sql::Statement st_ok;
    const std::string q73 = build_join_sql("tbl_", 73, "INNER JOIN");
    CHECK(sql::parse(q73, st_ok).ok());
    CHECK(std::get<sql::Select>(st_ok).joins.size() == 72U);

    sql::Statement st_bad;
    const std::string q74 = build_join_sql("tbl_", 74, "INNER JOIN");
    const auto err = sql::parse(q74, st_bad);
    CHECK(!err.ok());
    CHECK(err.code == UGARIT_ERR_INVALID_ARG);
    CHECK(err.message.find("73") != std::string::npos);
}

void test_storage_kind_73_joins(Database &db, const SqlSession &admin,
                                 const std::string &prefix, const std::string &storage_kw,
                                 int rows_per_table) {
    for (int i = 0; i < 73; ++i) {
        const std::string tname = prefix + std::to_string(i);
        exec_ok(db, admin, "CREATE " + storage_kw + " TABLE " + tname + " (id BIGINT PRIMARY KEY, v BIGINT NOT NULL)");
        std::string ins = "INSERT INTO " + tname + " VALUES ";
        for (int r = 1; r <= rows_per_table; ++r) {
            if (r > 1) ins += ", ";
            ins += "(" + std::to_string(r) + ", " + std::to_string(r * 10 + i) + ")";
        }
        exec_ok(db, admin, ins);
    }

    // 73 tables INNER JOIN
    auto r_inner = exec_ok(db, admin, build_join_sql(prefix, 73, "INNER JOIN"));
    CHECK(r_inner.rows.size() == static_cast<std::size_t>(rows_per_table));
    for (int r = 0; r < rows_per_table; ++r) {
        CHECK(std::get<std::int64_t>(r_inner.rows[r][0]) == (r + 1));
        CHECK(std::get<std::int64_t>(r_inner.rows[r][1]) == ((r + 1) * 10 + 72));
    }

    // 73 tables LEFT JOIN (add extra row in t0 with no match in t1..t72)
    exec_ok(db, admin, "INSERT INTO " + prefix + "0 VALUES (999, 999)");
    auto r_left = exec_ok(db, admin, build_join_sql(prefix, 73, "LEFT JOIN"));
    CHECK(r_left.rows.size() == static_cast<std::size_t>(rows_per_table + 1));
    CHECK(std::get<std::int64_t>(r_left.rows.back()[0]) == 999);
    CHECK(std::holds_alternative<std::monostate>(r_left.rows.back()[1]));
}

void test_permissions_prepare_explain_73(Database &db, const SqlSession &admin, const std::string &prefix) {
    // Permission check: deny if user lacks SELECT on the 73rd table
    exec_ok(db, admin, "CREATE USER join_reader", "JoinReaderPass-2026!");
    exec_ok(db, admin, "CREATE ROLE join_role");
    exec_ok(db, admin, "GRANT join_role TO join_reader");
    for (int i = 0; i < 72; ++i) {
        exec_ok(db, admin, "GRANT SELECT ON " + prefix + std::to_string(i) + " TO join_role");
    }
    SqlSession reader;
    CHECK(db.authenticate("join_reader", "JoinReaderPass-2026!", reader).ok());
    sql::QueryResult denied_res;
    const auto st_denied = db.execute_sql(reader, build_join_sql(prefix, 73, "INNER JOIN"), denied_res);
    CHECK(st_denied.code == UGARIT_ERR_PERMISSION_DENIED);

    // Granting the 73rd table allows it
    exec_ok(db, admin, "GRANT SELECT ON " + prefix + "72 TO join_role");
    auto r_ok = exec_ok(db, reader, build_join_sql(prefix, 73, "INNER JOIN"));
    CHECK(r_ok.rows.size() == 3U);

    // PREPARE / EXECUTE / DEALLOCATE on 73-table query
    exec_ok(db, admin, "PREPARE p_join73 AS " + build_join_sql(prefix, 73, "INNER JOIN", true));
    auto r_prep = exec_ok(db, admin, "EXECUTE p_join73(2)");
    CHECK(r_prep.rows.size() == 2U);
    CHECK(std::get<std::int64_t>(r_prep.rows[0][0]) == 2);
    CHECK(std::get<std::int64_t>(r_prep.rows[1][0]) == 3);
    exec_ok(db, admin, "DEALLOCATE PREPARE p_join73");

    // EXPLAIN ANALYZE on 73-table query
    auto r_exp = exec_ok(db, admin, "EXPLAIN ANALYZE " + build_join_sql(prefix, 73, "INNER JOIN"));
    bool saw_actual_rows = false;
    bool saw_actual_us = false;
    for (const auto &row : r_exp.rows) {
        if (std::get<std::string>(row[1]) == "ACTUAL_ROWS") {
            CHECK(std::get<std::string>(row[2]) == "3");
            saw_actual_rows = true;
        }
        if (std::get<std::string>(row[1]) == "ACTUAL_TIME_US") {
            saw_actual_us = true;
        }
    }
    CHECK(saw_actual_rows && saw_actual_us);
}

} // namespace

int main() {
    test_parser_73_and_74();

    fw::FaultFileSystem fs;
    DatabaseConfig cfg;
    cfg.data_dir = "/v1_join_limit_73";
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    CHECK(Database::init_fresh(cfg).ok());

    Database db;
    CHECK(db.open(cfg).ok());
    CHECK(db.bootstrap_admin("operator", "OperatorPass-2026!").ok());
    SqlSession admin;
    CHECK(db.authenticate("operator", "OperatorPass-2026!", admin).ok());

    // 73 COLUMN tables with 3 rows per table
    test_storage_kind_73_joins(db, admin, "cj_", "COLUMN", 3);
    // 73 ROW tables with 3 rows per table
    test_storage_kind_73_joins(db, admin, "rj_", "ROW", 3);
    // Permissions, PREPARE/EXECUTE, EXPLAIN ANALYZE on 73 tables
    test_permissions_prepare_explain_73(db, admin, "cj_");

    // Clean rejection on 74 tables through execute_sql as well
    sql::QueryResult bad_res;
    const auto st74 = db.execute_sql(admin, build_join_sql("cj_", 74, "INNER JOIN"), bad_res);
    CHECK(st74.code == UGARIT_ERR_INVALID_ARG && st74.message.find("73") != std::string::npos);

    CHECK(db.close().ok());
    std::cout << "v1_join_limit_73_test PASSED\n";
    return 0;
}
