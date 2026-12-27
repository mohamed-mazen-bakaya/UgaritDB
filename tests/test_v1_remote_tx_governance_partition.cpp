#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql.hpp"
#include "ugarit/dbms/tls_server.hpp"
#include "ugarit/libugarit.h"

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
            std::cerr << "v1 RemoteTx/Gov/Partition check failed at line "      \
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
        std::cerr << "SQL failed: " << stmt << "\n  -> " << st.format() << '\n';
        std::exit(EXIT_FAILURE);
    }
    return res;
}

void exec_err(Database &db, const SqlSession &sess, std::string_view stmt, ugarit_status_t expected_code) {
    sql::QueryResult res;
    const auto st = db.execute_sql(sess, stmt, res);
    if (st.ok() || st.code != expected_code) {
        std::cerr << "Expected error " << expected_code << " for: " << stmt
                  << ", got: " << st.format() << '\n';
        std::exit(EXIT_FAILURE);
    }
}

void test_session_transactions_and_savepoints(Database &db, const SqlSession &admin) {
    exec_ok(db, admin, "CREATE COLUMN TABLE tx_items (id BIGINT PRIMARY KEY, val TEXT NOT NULL)");

    SqlSession s1, s2;
    CHECK(db.authenticate("operator", "OperatorPass-2026!", s1).ok());
    CHECK(db.authenticate("operator", "OperatorPass-2026!", s2).ok());

    // 1. BEGIN -> INSERT -> SAVEPOINT -> INSERT -> ROLLBACK TO SAVEPOINT -> COMMIT
    exec_ok(db, s1, "BEGIN");
    exec_ok(db, s1, "INSERT INTO tx_items VALUES (1, 'keep')");
    exec_ok(db, s1, "SAVEPOINT sp1");
    exec_ok(db, s1, "INSERT INTO tx_items VALUES (2, 'discard')");
    // Concurrent session s2 must NOT see uncommitted row 1
    CHECK(exec_ok(db, s2, "SELECT id FROM tx_items").rows.empty());
    exec_ok(db, s1, "ROLLBACK TO SAVEPOINT sp1");
    exec_ok(db, s1, "COMMIT");

    auto res = exec_ok(db, s2, "SELECT id, val FROM tx_items ORDER BY id ASC");
    CHECK(res.rows.size() == 1);
    CHECK(std::get<std::int64_t>(res.rows[0][0]) == 1);
    CHECK(std::get<std::string>(res.rows[0][1]) == "keep");

    // 2. Explicit ROLLBACK
    exec_ok(db, s1, "BEGIN");
    exec_ok(db, s1, "INSERT INTO tx_items VALUES (3, 'rolled_back')");
    exec_ok(db, s1, "ROLLBACK");
    CHECK(exec_ok(db, s2, "SELECT id FROM tx_items").rows.size() == 1);

    // 3. Auto-rollback on session destruction (simulating client disconnect)
    {
        SqlSession temp_sess;
        CHECK(db.authenticate("operator", "OperatorPass-2026!", temp_sess).ok());
        exec_ok(db, temp_sess, "BEGIN");
        exec_ok(db, temp_sess, "INSERT INTO tx_items VALUES (4, 'uncommitted_disconnect')");
    }
    CHECK(exec_ok(db, s2, "SELECT id FROM tx_items").rows.size() == 1);
}

void test_governance_rls_colgrant_masking_labels_audit(Database &db, const SqlSession &admin) {
    exec_ok(db, admin,
        "CREATE COLUMN TABLE hr_records ("
        "  id BIGINT PRIMARY KEY,"
        "  owner TEXT NOT NULL,"
        "  dept TEXT NOT NULL,"
        "  salary BIGINT NOT NULL,"
        "  ssn TEXT NOT NULL"
        ")");
    exec_ok(db, admin,
        "INSERT INTO hr_records VALUES (1, 'alice', 'eng', 120000, '111-11'), (2, 'bob', 'sales', 90000, '222-22')");

    exec_ok(db, admin, "CREATE USER alice", "AlicePass-2026!");
    exec_ok(db, admin, "CREATE USER auditor", "AuditorPass-2026!");
    exec_ok(db, admin, "CREATE ROLE emp_role");
    exec_ok(db, admin, "CREATE ROLE hr_exempt");
    exec_ok(db, admin, "GRANT emp_role TO alice");
    exec_ok(db, admin, "GRANT hr_exempt TO auditor");

    // Column-level grant on (id, owner, dept, ssn) — NOT salary
    exec_ok(db, admin, "GRANT SELECT (id, owner, dept, ssn) ON hr_records TO emp_role");
    exec_ok(db, admin, "GRANT SELECT ON hr_records TO hr_exempt");

    // RLS: non-admin only sees own rows
    exec_ok(db, admin, "CREATE POLICY p_owner ON hr_records FOR SELECT TO emp_role USING (owner = CURRENT_USER)");
    // A role that no policy names sees no rows, so the auditors need their own.
    exec_ok(db, admin, "CREATE POLICY p_all ON hr_records FOR SELECT TO hr_exempt USING (TRUE)");
    // Masking: ssn masked unless hr_exempt
    exec_ok(db, admin, "CREATE MASKING POLICY m_ssn ON hr_records (ssn) AS '***-**' EXEMPT hr_exempt");
    // Sensitivity label
    exec_ok(db, admin, "LABEL ON COLUMN hr_records.ssn IS 'confidential'");
    SqlSession before;
    CHECK(db.authenticate("alice", "AlicePass-2026!", before).ok());
    exec_err(db, before, "SELECT id, owner, ssn FROM hr_records", UGARIT_ERR_PERMISSION_DENIED);
    exec_ok(db, admin, "LABEL ON ROLE emp_role IS 'confidential'");
    exec_ok(db, admin, "LABEL ON ROLE hr_exempt IS 'secret'");
    // Audit policy
    exec_ok(db, admin, "CREATE AUDIT POLICY audit_hr ON hr_records");

    SqlSession alice, auditor;
    CHECK(db.authenticate("alice", "AlicePass-2026!", alice).ok());
    CHECK(db.authenticate("auditor", "AuditorPass-2026!", auditor).ok());

    // Alice allowed on granted columns, sees only her row (RLS) and masked SSN
    auto r_alice = exec_ok(db, alice, "SELECT id, owner, ssn FROM hr_records");
    CHECK(r_alice.rows.size() == 1);
    CHECK(std::get<std::string>(r_alice.rows[0][1]) == "alice");
    CHECK(std::get<std::string>(r_alice.rows[0][2]) == "***-**");

    // Alice denied on ungranted column salary and SELECT *
    exec_err(db, alice, "SELECT salary FROM hr_records", UGARIT_ERR_PERMISSION_DENIED);
    exec_err(db, alice, "SELECT * FROM hr_records", UGARIT_ERR_PERMISSION_DENIED);
    exec_err(db, alice, "SELECT seq FROM information_schema.audit_log", UGARIT_ERR_PERMISSION_DENIED);

    // Auditor (exempt role) sees unmasked SSN
    auto r_aud = exec_ok(db, auditor, "SELECT id, ssn FROM hr_records ORDER BY id ASC");
    CHECK(r_aud.rows.size() == 2);
    CHECK(std::get<std::string>(r_aud.rows[0][1]) == "111-11");

    // Sensitivity label visible in information_schema.columns
    auto r_lbl = exec_ok(db, alice,
        "SELECT sensitivity_label FROM information_schema.columns WHERE table_name = 'hr_records' AND column_name = 'ssn'");
    CHECK(r_lbl.rows.size() == 1 && std::get<std::string>(r_lbl.rows[0][0]) == "confidential");

    // Audit log recorded both ALLOW and DENY
    auto r_log = exec_ok(db, admin, "SELECT username, action, status FROM information_schema.audit_log ORDER BY seq ASC");
    bool saw_allow = false, saw_deny = false;
    for (const auto &r : r_log.rows) {
        if (std::get<std::string>(r[0]) == "alice" && std::get<std::string>(r[2]) == "ALLOW") saw_allow = true;
        if (std::get<std::string>(r[0]) == "alice" && std::get<std::string>(r[2]) == "DENY") saw_deny = true;
    }
    CHECK(saw_allow && saw_deny);
}

void test_partitioning(Database &db, const SqlSession &admin) {
    exec_ok(db, admin, "CREATE COLUMN TABLE events (id BIGINT PRIMARY KEY, yr BIGINT NOT NULL, msg TEXT) PARTITION BY RANGE (yr)");
    exec_ok(db, admin, "CREATE TABLE events_2025 PARTITION OF events FOR VALUES FROM (2025) TO (2026)");
    exec_ok(db, admin, "CREATE TABLE events_2026 PARTITION OF events FOR VALUES FROM (2026) TO (2027)");

    exec_ok(db, admin, "INSERT INTO events VALUES (1, 2025, 'e1'), (2, 2026, 'e2')");
    exec_err(db, admin, "INSERT INTO events VALUES (3, 2030, 'bad')", UGARIT_ERR_INVALID_ARG);

    auto rexp = exec_ok(db, admin, "EXPLAIN SELECT id FROM events WHERE yr = 2026");
    bool saw_prune = false;
    for (const auto &r : rexp.rows) {
        if (std::get<std::string>(r[1]) == "PARTITION_PRUNE") {
            CHECK(std::get<std::string>(r[2]).find("events_2026") != std::string::npos);
            CHECK(std::get<std::string>(r[2]).find("events_2025") == std::string::npos);
            saw_prune = true;
        }
    }
    CHECK(saw_prune);

    exec_ok(db, admin, "CREATE ROW TABLE logs_h (id BIGINT PRIMARY KEY, tenant BIGINT NOT NULL) PARTITION BY HASH (tenant) PARTITIONS 8");
    auto rexp_h = exec_ok(db, admin, "EXPLAIN SELECT id FROM logs_h WHERE tenant = 42");
    bool saw_hprune = false;
    for (const auto &r : rexp_h.rows) {
        if (std::get<std::string>(r[1]) == "PARTITION_PRUNE" &&
            std::get<std::string>(r[2]).find("HASH 1 of 8 partitions") != std::string::npos) {
            saw_hprune = true;
        }
    }
    CHECK(saw_hprune);

    auto rparts = exec_ok(db, admin, "SELECT partition_name, strategy FROM information_schema.partitions WHERE table_name = 'events'");
    CHECK(rparts.rows.size() == 2);
}

} // namespace

int main() {
    fw::FaultFileSystem fs;
    DatabaseConfig cfg;
    cfg.data_dir = "/v1_remote_tx_gov_part";
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    CHECK(Database::init_fresh(cfg).ok());

    Database db;
    CHECK(db.open(cfg).ok());
    CHECK(db.bootstrap_admin("operator", "OperatorPass-2026!").ok());
    SqlSession admin;
    CHECK(db.authenticate("operator", "OperatorPass-2026!", admin).ok());

    test_session_transactions_and_savepoints(db, admin);
    test_governance_rls_colgrant_masking_labels_audit(db, admin);
    test_partitioning(db, admin);

    CHECK(db.close().ok());
    std::cout << "v1_remote_tx_governance_partition_test PASSED\n";
    return 0;
}
