#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql.hpp"

#include <cstdint>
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
            std::cerr << "v1 SQL Query Engine check failed at line " << __LINE__ \
                      << ": " << #condition << '\n';                            \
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

void test_joins_and_expressions(Database &db, const SqlSession &admin) {
    exec_ok(db, admin, "CREATE COLUMN TABLE orgs (id BIGINT PRIMARY KEY, name TEXT NOT NULL)");
    exec_ok(db, admin, "CREATE ROW TABLE depts (id BIGINT PRIMARY KEY, org_id BIGINT NOT NULL, dname TEXT NOT NULL)");
    exec_ok(db, admin, "CREATE COLUMN TABLE emps (id BIGINT PRIMARY KEY, dept_id BIGINT, ename TEXT NOT NULL, salary BIGINT, active BOOLEAN)");
    exec_ok(db, admin, "CREATE ROW TABLE bonuses (emp_id BIGINT PRIMARY KEY, amount DOUBLE)");

    exec_ok(db, admin, "INSERT INTO orgs VALUES (1, 'Acme'), (2, 'Beta')");
    exec_ok(db, admin, "INSERT INTO depts VALUES (10, 1, 'Eng'), (20, 1, 'Sales'), (30, 2, 'Ops')");
    exec_ok(db, admin, "INSERT INTO emps VALUES (1, 10, 'Alice', 120, TRUE), (2, 10, 'Bob', 90, TRUE), (3, 20, 'Carol', 110, FALSE), (4, NULL, 'Dave', 80, TRUE)");
    exec_ok(db, admin, "INSERT INTO bonuses VALUES (1, 15.5), (5, 99.0)");

    // 4-table LEFT JOIN across mixed Column + Row tables
    auto r4 = exec_ok(db, admin,
        "SELECT o.name, d.dname, e.ename, b.amount "
        "FROM emps e "
        "LEFT JOIN depts d ON e.dept_id = d.id "
        "LEFT JOIN orgs o ON d.org_id = o.id "
        "LEFT JOIN bonuses b ON e.id = b.emp_id "
        "ORDER BY e.id ASC");
    CHECK(r4.rows.size() == 4);
    CHECK(std::get<std::string>(r4.rows[0][0]) == "Acme");
    CHECK(std::get<std::string>(r4.rows[0][1]) == "Eng");
    CHECK(std::get<double>(r4.rows[0][3]) == 15.5);
    CHECK(std::holds_alternative<std::monostate>(r4.rows[3][0])); // Dave has NULL dept

    // RIGHT JOIN & FULL OUTER JOIN
    auto rr = exec_ok(db, admin,
        "SELECT e.id, b.emp_id FROM emps e RIGHT JOIN bonuses b ON e.id = b.emp_id ORDER BY b.emp_id ASC");
    CHECK(rr.rows.size() == 2);
    CHECK(std::get<std::int64_t>(rr.rows[0][0]) == 1);
    CHECK(std::holds_alternative<std::monostate>(rr.rows[1][0]));
    CHECK(std::get<std::int64_t>(rr.rows[1][1]) == 5);

    auto rf = exec_ok(db, admin,
        "SELECT e.id, b.emp_id FROM emps e FULL OUTER JOIN bonuses b ON e.id = b.emp_id");
    CHECK(rf.rows.size() == 5);

    // CROSS JOIN
    auto rc = exec_ok(db, admin, "SELECT o.id, b.emp_id FROM orgs o CROSS JOIN bonuses b");
    CHECK(rc.rows.size() == 4);

    // General WHERE expressions: < <= > >= <> != AND OR NOT () LIKE BETWEEN IN CASE arithmetic || CAST
    auto rw = exec_ok(db, admin,
        "SELECT id, UPPER(ename) || ':' || CAST(salary + 10 AS TEXT) AS tag, "
        "CASE WHEN salary >= 110 THEN 'high' ELSE 'std' END AS tier "
        "FROM emps "
        "WHERE (salary BETWEEN 90 AND 120) AND ename NOT LIKE 'B%' AND active <> FALSE AND id IN (1, 2, 3) "
        "ORDER BY salary DESC");
    CHECK(rw.rows.size() == 1);
    CHECK(std::get<std::int64_t>(rw.rows[0][0]) == 1);
    CHECK(std::get<std::string>(rw.rows[0][1]) == "ALICE:130");
    CHECK(std::get<std::string>(rw.rows[0][2]) == "high");

    // 3-valued NULL semantics in WHERE / IN / NOT IN
    auto rn = exec_ok(db, admin, "SELECT id FROM emps WHERE dept_id NOT IN (10, NULL)");
    CHECK(rn.rows.empty());
    auto rn2 = exec_ok(db, admin, "SELECT id FROM emps WHERE dept_id IS NULL OR NOT (dept_id = 10)");
    CHECK(rn2.rows.size() == 2); // id 3 (dept 20) and id 4 (NULL)

    // ORDER BY NULLS FIRST / NULLS LAST & ordinal
    auto ro = exec_ok(db, admin, "SELECT id, dept_id FROM emps ORDER BY dept_id ASC NULLS FIRST, id DESC");
    CHECK(std::get<std::int64_t>(ro.rows[0][0]) == 4);
    auto ro2 = exec_ok(db, admin, "SELECT id, salary FROM emps ORDER BY 2 DESC LIMIT 2 OFFSET 1");
    CHECK(ro2.rows.size() == 2);
    CHECK(std::get<std::int64_t>(ro2.rows[0][0]) == 3);

    // DISTINCT & UNION / UNION ALL
    auto rdist = exec_ok(db, admin, "SELECT DISTINCT dept_id FROM emps WHERE dept_id IS NOT NULL ORDER BY dept_id ASC");
    CHECK(rdist.rows.size() == 2);
    auto ru = exec_ok(db, admin,
        "SELECT id FROM orgs UNION SELECT id FROM depts ORDER BY id ASC");
    CHECK(ru.rows.size() == 5);
    auto rua = exec_ok(db, admin,
        "SELECT id FROM orgs UNION ALL SELECT id FROM orgs");
    CHECK(rua.rows.size() == 4);
}

void test_group_having_windows_cte_subquery(Database &db, const SqlSession &admin) {
    // GROUP BY + HAVING + COUNT(DISTINCT ...) + expression aggregate
    auto rg = exec_ok(db, admin,
        "SELECT dept_id, COUNT(*) AS cnt, COUNT(DISTINCT salary) AS dsal, SUM(salary * 2) AS doubled "
        "FROM emps WHERE dept_id IS NOT NULL "
        "GROUP BY dept_id HAVING SUM(salary) >= 150 ORDER BY dept_id ASC");
    CHECK(rg.rows.size() == 1);
    CHECK(std::get<std::int64_t>(rg.rows[0][0]) == 10);
    CHECK(std::get<std::int64_t>(rg.rows[0][1]) == 2);
    CHECK(std::get<std::int64_t>(rg.rows[0][3]) == 420);

    // Window functions: ROW_NUMBER, RANK, DENSE_RANK, running SUM, partition AVG
    auto rwin = exec_ok(db, admin,
        "SELECT id, dept_id, salary, "
        "ROW_NUMBER() OVER (PARTITION BY dept_id ORDER BY salary DESC) AS rn, "
        "RANK() OVER (ORDER BY salary DESC) AS rnk, "
        "DENSE_RANK() OVER (ORDER BY salary DESC) AS drnk, "
        "SUM(salary) OVER (PARTITION BY dept_id ORDER BY id ASC) AS run_sum, "
        "AVG(salary) OVER (PARTITION BY dept_id) AS part_avg "
        "FROM emps WHERE dept_id = 10 ORDER BY id ASC");
    CHECK(rwin.rows.size() == 2);
    CHECK(std::get<std::int64_t>(rwin.rows[0][3]) == 1); // Alice rn=1
    CHECK(std::get<std::int64_t>(rwin.rows[0][6]) == 120);
    CHECK(std::get<std::int64_t>(rwin.rows[1][3]) == 2); // Bob rn=2
    CHECK(std::get<std::int64_t>(rwin.rows[1][6]) == 210);
    CHECK(std::get<double>(rwin.rows[0][7]) == 105.0);

    // CTEs: non-recursive + WITH RECURSIVE
    auto rcte = exec_ok(db, admin,
        "WITH high_emps AS (SELECT id, ename, salary FROM emps WHERE salary >= 100) "
        "SELECT ename FROM high_emps ORDER BY salary DESC");
    CHECK(rcte.rows.size() == 2);
    CHECK(std::get<std::string>(rcte.rows[0][0]) == "Alice");

    auto rrec = exec_ok(db, admin,
        "WITH RECURSIVE cnt(n) AS ("
        "  SELECT 1 "
        "  UNION ALL "
        "  SELECT n + 1 FROM cnt WHERE n < 5"
        ") SELECT n FROM cnt ORDER BY n ASC");
    CHECK(rrec.rows.size() == 5);

    // Qualified ORDER BY after GROUP BY (across JOIN + alias + DISTINCT + aggregate)
    auto rgo_asc = exec_ok(db, admin,
        "SELECT d.dname, COUNT(*) AS cnt, SUM(e.salary) AS total "
        "FROM emps e INNER JOIN depts d ON e.dept_id = d.id "
        "GROUP BY d.dname ORDER BY d.dname ASC");
    CHECK(rgo_asc.rows.size() == 2);
    CHECK(std::get<std::string>(rgo_asc.rows[0][0]) == "Eng");
    CHECK(std::get<std::int64_t>(rgo_asc.rows[0][1]) == 2);
    CHECK(std::get<std::int64_t>(rgo_asc.rows[0][2]) == 210);
    CHECK(std::get<std::string>(rgo_asc.rows[1][0]) == "Sales");

    auto rgo_desc = exec_ok(db, admin,
        "SELECT d.dname AS dept_name, COUNT(*) AS cnt "
        "FROM emps e INNER JOIN depts d ON e.dept_id = d.id "
        "GROUP BY d.dname ORDER BY d.dname DESC");
    CHECK(rgo_desc.rows.size() == 2);
    CHECK(std::get<std::string>(rgo_desc.rows[0][0]) == "Sales");
    CHECK(std::get<std::string>(rgo_desc.rows[1][0]) == "Eng");

    auto rgo_agg = exec_ok(db, admin,
        "SELECT d.dname AS dept_name, SUM(e.salary) AS total "
        "FROM emps e INNER JOIN depts d ON e.dept_id = d.id "
        "GROUP BY d.dname ORDER BY SUM(e.salary) ASC");
    CHECK(rgo_agg.rows.size() == 2);
    CHECK(std::get<std::string>(rgo_agg.rows[0][0]) == "Sales");
    CHECK(std::get<std::string>(rgo_agg.rows[1][0]) == "Eng");

    auto rgo_dist = exec_ok(db, admin,
        "SELECT DISTINCT d.dname "
        "FROM emps e INNER JOIN depts d ON e.dept_id = d.id "
        "GROUP BY d.dname ORDER BY d.dname ASC");
    CHECK(rgo_dist.rows.size() == 2);
    CHECK(std::get<std::string>(rgo_dist.rows[0][0]) == "Eng");
    CHECK(std::get<std::string>(rgo_dist.rows[1][0]) == "Sales");
    CHECK(std::get<std::int64_t>(rrec.rows[4][0]) == 5);

    // Subqueries: derived table, IN (SELECT ...), correlated EXISTS, scalar (SELECT ...)
    auto rsub = exec_ok(db, admin,
        "SELECT d.id, d.dname, (SELECT COUNT(*) FROM emps e WHERE e.dept_id = d.id) AS emp_cnt "
        "FROM (SELECT id, dname FROM depts WHERE org_id = 1) d "
        "WHERE EXISTS (SELECT 1 FROM emps e2 WHERE e2.dept_id = d.id AND e2.salary > 100) "
        "AND d.id IN (SELECT dept_id FROM emps WHERE dept_id IS NOT NULL) "
        "ORDER BY d.id ASC");
    CHECK(rsub.rows.size() == 2);
    CHECK(std::get<std::int64_t>(rsub.rows[0][2]) == 2);
    CHECK(std::get<std::int64_t>(rsub.rows[1][2]) == 1);

    // EXPLAIN SELECT
    auto rexp = exec_ok(db, admin,
        "EXPLAIN SELECT e.ename, o.name FROM emps e INNER JOIN depts d ON e.dept_id = d.id "
        "INNER JOIN orgs o ON d.org_id = o.id WHERE e.salary > 100 ORDER BY e.id");
    CHECK(rexp.columns.size() == 4);
    CHECK(rexp.rows.size() >= 4);
    CHECK(std::get<std::string>(rexp.rows[0][1]) == "SCAN_COLUMN");
}

void test_dml_mutations_and_rbac(Database &db, const SqlSession &admin) {
    // INSERT INTO ... SELECT ...
    exec_ok(db, admin, "CREATE COLUMN TABLE archive_emps (id BIGINT PRIMARY KEY, ename TEXT NOT NULL, salary BIGINT)");
    auto rins = exec_ok(db, admin,
        "INSERT INTO archive_emps (id, ename, salary) SELECT id, ename, salary + 10 FROM emps WHERE salary >= 100");
    CHECK(rins.affected_rows == 2);

    // Expression UPDATE on Column table
    auto rupd_col = exec_ok(db, admin,
        "UPDATE archive_emps SET salary = salary + 5, ename = UPPER(ename) WHERE salary >= 120");
    CHECK(rupd_col.affected_rows == 2);
    auto rcheck = exec_ok(db, admin, "SELECT id, ename, salary FROM archive_emps ORDER BY id ASC");
    CHECK(std::get<std::string>(rcheck.rows[0][1]) == "ALICE");
    CHECK(std::get<std::int64_t>(rcheck.rows[0][2]) == 135);

    // Expression DELETE on Column table
    auto rdel_col = exec_ok(db, admin, "DELETE FROM archive_emps WHERE salary < 130 LIMIT 1");
    CHECK(rdel_col.affected_rows == 1);

    // Expression UPDATE & DELETE on Row table
    auto rupd_row = exec_ok(db, admin, "UPDATE depts SET dname = dname || '_v1' WHERE id >= 20");
    CHECK(rupd_row.affected_rows == 2);
    auto rdel_row = exec_ok(db, admin, "DELETE FROM depts WHERE id > 25");
    CHECK(rdel_row.affected_rows == 1);

    // RBAC enforcement across joins, CTEs, subqueries, UNION, INSERT...SELECT, EXPLAIN
    exec_ok(db, admin, "CREATE USER analyst", "AnalystPass-2026!");
    exec_ok(db, admin, "CREATE ROLE reader");
    exec_ok(db, admin, "GRANT reader TO analyst");
    exec_ok(db, admin, "GRANT SELECT ON emps TO reader");
    exec_ok(db, admin, "GRANT SELECT ON depts TO reader");

    SqlSession analyst;
    CHECK(db.authenticate("analyst", "AnalystPass-2026!", analyst).ok());

    // Allowed: 2-table join on emps + depts
    CHECK(exec_ok(db, analyst, "SELECT e.ename, d.dname FROM emps e JOIN depts d ON e.dept_id = d.id").rows.size() > 0);
    // Denied: 3rd table orgs in join / subquery / UNION / CTE / EXPLAIN / INSERT...SELECT
    exec_err(db, analyst, "SELECT e.ename FROM emps e JOIN depts d ON e.dept_id = d.id JOIN orgs o ON d.org_id = o.id",
             UGARIT_ERR_PERMISSION_DENIED);
    exec_err(db, analyst, "SELECT ename FROM emps WHERE EXISTS (SELECT 1 FROM orgs)",
             UGARIT_ERR_PERMISSION_DENIED);
    exec_err(db, analyst, "SELECT id FROM emps UNION SELECT id FROM orgs",
             UGARIT_ERR_PERMISSION_DENIED);
    exec_err(db, analyst, "WITH c AS (SELECT id FROM orgs) SELECT id FROM c",
             UGARIT_ERR_PERMISSION_DENIED);
    exec_err(db, analyst, "EXPLAIN SELECT id FROM orgs",
             UGARIT_ERR_PERMISSION_DENIED);
    exec_err(db, analyst, "INSERT INTO archive_emps SELECT id, ename, salary FROM emps",
             UGARIT_ERR_PERMISSION_DENIED);

    // Anti-existence-leak for non-admin: existing ungranted vs nonexistent table & procedure
    exec_ok(db, admin, "CREATE PROCEDURE secret_proc(OUT r BIGINT) LANGUAGE UGARITSCRIPT AS BEGIN r := 1; END");
    sql::QueryResult r_tex, r_tmiss, r_pex, r_pmiss;
    const auto st_tex = db.execute_sql(analyst, "SELECT * FROM orgs", r_tex);
    const auto st_tmiss = db.execute_sql(analyst, "SELECT * FROM nonexistent_tbl_999", r_tmiss);
    CHECK(st_tex.code == UGARIT_ERR_PERMISSION_DENIED && st_tmiss.code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(st_tex.message == st_tmiss.message);

    const auto st_pex = db.execute_sql(analyst, "CALL secret_proc()", r_pex);
    const auto st_pmiss = db.execute_sql(analyst, "CALL nonexistent_proc_999()", r_pmiss);
    CHECK(st_pex.code == UGARIT_ERR_PERMISSION_DENIED && st_pmiss.code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(st_pex.message == st_pmiss.message);
}

} // namespace

int main() {
    fw::FaultFileSystem fs;
    DatabaseConfig cfg;
    cfg.data_dir = "/v1_query_engine";
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    CHECK(Database::init_fresh(cfg).ok());

    Database db;
    CHECK(db.open(cfg).ok());
    CHECK(db.bootstrap_admin("operator", "OperatorPass-2026!").ok());
    SqlSession admin;
    CHECK(db.authenticate("operator", "OperatorPass-2026!", admin).ok());

    test_joins_and_expressions(db, admin);
    test_group_having_windows_cte_subquery(db, admin);
    test_dml_mutations_and_rbac(db, admin);

    CHECK(db.close().ok());
    std::cout << "v1_sql_query_engine_test PASSED\n";
    return 0;
}
