#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql.hpp"

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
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
            std::cerr << "v1 Types/DDL/Views/Triggers check failed at line "    \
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

void test_types_and_constraints(Database &db, const SqlSession &admin) {
    // 1. DECIMAL(10,2), DATE, TIMESTAMP, DEFAULT, CHECK
    exec_ok(db, admin,
        "CREATE COLUMN TABLE ledger ("
        "  id BIGINT PRIMARY KEY,"
        "  amount DECIMAL(10,2) NOT NULL CHECK (amount > '0.00'),"
        "  tx_date DATE NOT NULL,"
        "  created_at TIMESTAMP DEFAULT '2026-12-22 00:00:00',"
        "  note TEXT DEFAULT 'n/a'"
        ")");

    exec_ok(db, admin,
        "INSERT INTO ledger (id, amount, tx_date) VALUES (1, '0.10', '2026-02-28'), (2, '0.20', '2024-02-29'), (3, '9.50', '2026-01-01'), (4, '10.00', '2026-03-01')");

    // Exact decimal arithmetic & ordering ('9.50' < '10.00')
    auto rsum = exec_ok(db, admin, "SELECT SUM(amount) AS total, MIN(amount) AS lo, MAX(amount) AS hi FROM ledger");
    CHECK(std::get<std::string>(rsum.rows[0][0]) == "19.80");
    CHECK(std::get<std::string>(rsum.rows[0][1]) == "0.10");
    CHECK(std::get<std::string>(rsum.rows[0][2]) == "10.00");

    auto rarith = exec_ok(db, admin, "SELECT amount + '0.20' FROM ledger WHERE id = 1");
    CHECK(std::get<std::string>(rarith.rows[0][0]) == "0.30");

    auto rord = exec_ok(db, admin, "SELECT id, amount, created_at, note FROM ledger ORDER BY amount ASC");
    CHECK(std::get<std::int64_t>(rord.rows[2][0]) == 3); // 9.50 before 10.00
    CHECK(std::get<std::int64_t>(rord.rows[3][0]) == 4);
    CHECK(std::get<std::string>(rord.rows[0][2]) == "2026-12-22 00:00:00");
    CHECK(std::get<std::string>(rord.rows[0][3]) == "n/a");

    // Reject invalid DECIMAL overflow, invalid DATE (non-leap Feb 29), invalid TIMESTAMP, failed CHECK
    exec_err(db, admin, "INSERT INTO ledger (id, amount, tx_date) VALUES (5, '123456789.00', '2026-01-01')", UGARIT_ERR_INVALID_ARG);
    exec_err(db, admin, "INSERT INTO ledger (id, amount, tx_date) VALUES (5, '1.00', '2025-02-29')", UGARIT_ERR_INVALID_ARG);
    exec_err(db, admin, "INSERT INTO ledger (id, amount, tx_date, created_at) VALUES (5, '1.00', '2026-01-01', '2026-13-01 00:00:00')", UGARIT_ERR_INVALID_ARG);
    exec_err(db, admin, "INSERT INTO ledger (id, amount, tx_date) VALUES (5, '-1.00', '2026-01-01')", UGARIT_ERR_INVALID_ARG);
    exec_err(db, admin, "UPDATE ledger SET amount = '0.00' WHERE id = 1", UGARIT_ERR_INVALID_ARG);

    // 2. Composite PRIMARY KEY & Multi-column UNIQUE INDEX
    exec_ok(db, admin,
        "CREATE ROW TABLE enrollments ("
        "  student_id BIGINT NOT NULL,"
        "  course_id BIGINT NOT NULL,"
        "  term TEXT NOT NULL,"
        "  grade BIGINT,"
        "  PRIMARY KEY (student_id, course_id)"
        ")");
    exec_ok(db, admin, "CREATE UNIQUE INDEX idx_enr_term ON enrollments (student_id, term)");
    exec_ok(db, admin, "INSERT INTO enrollments VALUES (1, 101, '2026F', 95), (1, 102, '2027S', 88)");
    exec_err(db, admin, "INSERT INTO enrollments VALUES (1, 101, '2028S', 70)", UGARIT_ERR_ALREADY_EXISTS); // dup composite PK
    exec_err(db, admin, "INSERT INTO enrollments VALUES (1, 103, '2026F', 70)", UGARIT_ERR_ALREADY_EXISTS); // dup composite unique idx
    exec_ok(db, admin, "DROP INDEX idx_enr_term ON enrollments");
    exec_ok(db, admin, "INSERT INTO enrollments VALUES (1, 103, '2026F', 70)");

    // 3. FOREIGN KEY (RESTRICT & ON DELETE CASCADE)
    exec_ok(db, admin, "CREATE COLUMN TABLE parents (pid BIGINT PRIMARY KEY, pname TEXT NOT NULL)");
    exec_ok(db, admin, "CREATE ROW TABLE children_res (cid BIGINT PRIMARY KEY, pid BIGINT REFERENCES parents(pid) ON DELETE RESTRICT)");
    exec_ok(db, admin, "CREATE COLUMN TABLE children_cas (cid BIGINT PRIMARY KEY, pid BIGINT REFERENCES parents(pid) ON DELETE CASCADE)");

    exec_ok(db, admin, "INSERT INTO parents VALUES (1, 'P1'), (2, 'P2')");
    exec_ok(db, admin, "INSERT INTO children_res VALUES (10, 1)");
    exec_ok(db, admin, "INSERT INTO children_cas VALUES (20, 2)");
    exec_err(db, admin, "INSERT INTO children_res VALUES (11, 999)", UGARIT_ERR_INVALID_ARG);
    exec_err(db, admin, "DELETE FROM parents WHERE pid = 1", UGARIT_ERR_INVALID_ARG);
    exec_err(db, admin, "DROP TABLE parents", UGARIT_ERR_INVALID_ARG);

    exec_ok(db, admin, "DELETE FROM parents WHERE pid = 2");
    auto rcas = exec_ok(db, admin, "SELECT cid FROM children_cas");
    CHECK(rcas.rows.empty());
}

void test_alter_views_triggers_copy_catalog(Database &db, const SqlSession &admin) {
    // 4. ALTER TABLE ADD / DROP COLUMN on both Column & Row tables
    exec_ok(db, admin, "CREATE COLUMN TABLE items (id BIGINT PRIMARY KEY, title TEXT NOT NULL)");
    exec_ok(db, admin, "INSERT INTO items VALUES (1, 'Widget'), (2, 'Gadget')");
    exec_err(db, admin, "ALTER TABLE items ADD COLUMN req BIGINT NOT NULL", UGARIT_ERR_INVALID_ARG);
    exec_ok(db, admin, "ALTER TABLE items ADD COLUMN price DECIMAL(8,2) NOT NULL DEFAULT '4.50'");
    // The column of a calculation has the type of its values: DECIMAL values are texts.
    exec_ok(db, admin, "CREATE TABLE priced (id BIGINT PRIMARY KEY, quantity BIGINT, price DECIMAL(8,2))");
    exec_ok(db, admin, "INSERT INTO priced VALUES (1, 3, '4.50')");
    const auto priced = exec_ok(db, admin, "SELECT quantity * price, price * 2 * quantity, quantity * 2 FROM priced");
    CHECK(priced.columns.size() == 3U && priced.columns[0].type == ugarit::framework::ColumnType::TEXT && priced.columns[1].type == ugarit::framework::ColumnType::DOUBLE &&
          priced.columns[2].type == ugarit::framework::ColumnType::INT64);
    CHECK(std::get<std::string>(priced.rows[0][0]) == "13.50" && std::get<double>(priced.rows[0][1]) == 27.0);
    const auto priced_sum = exec_ok(db, admin, "SELECT SUM(quantity * price) FROM priced");
    CHECK(priced_sum.columns[0].type == ugarit::framework::ColumnType::TEXT && std::get<std::string>(priced_sum.rows[0][0]) == "13.50");
    // A view, subquery or CTE keeps them DECIMAL: they sort and compare as numbers, and can be added.
    exec_ok(db, admin, "INSERT INTO priced VALUES (2, 1, '100.00')");
    exec_ok(db, admin, "INSERT INTO priced VALUES (3, 1, '9.25')");
    exec_ok(db, admin, "CREATE VIEW priced_view AS SELECT id, SUM(quantity * price) AS total FROM priced GROUP BY id");
    exec_ok(db, admin, "CREATE MATERIALIZED VIEW priced_stored AS SELECT id, quantity * price AS total FROM priced");
    const std::string totals = "SELECT id, quantity * price AS total FROM priced";
    for (const std::string &query : std::vector<std::string>{
             totals + " ORDER BY total", totals + " ORDER BY 2", totals + " ORDER BY quantity * price", "SELECT DISTINCT id, price * quantity AS total FROM priced ORDER BY total",
             "SELECT id, SUM(price * quantity) AS total FROM priced GROUP BY id ORDER BY total", "SELECT id FROM priced GROUP BY id ORDER BY SUM(price * quantity)",
             "SELECT id, total FROM priced_view ORDER BY total", "SELECT id, total FROM priced_stored ORDER BY total",
             "SELECT x.id FROM (" + totals + ") x ORDER BY x.total", "WITH x AS (" + totals + ") SELECT id FROM x ORDER BY total",
             totals + " WHERE id = 2 UNION ALL " + totals + " WHERE id <> 2 ORDER BY total"}) {
        const auto sorted = exec_ok(db, admin, query);
        CHECK(sorted.rows.size() == 3U && std::get<std::int64_t>(sorted.rows[0][0]) == 3 && std::get<std::int64_t>(sorted.rows[1][0]) == 1 &&
              std::get<std::int64_t>(sorted.rows[2][0]) == 2);
    }
    for (const std::string &source : std::vector<std::string>{"priced_view", "priced_stored", "(" + totals + ") x"}) {
        const auto sums = exec_ok(db, admin, "SELECT SUM(total), MAX(total) FROM " + source);
        CHECK(std::get<std::string>(sums.rows[0][0]) == "122.75" && std::get<std::string>(sums.rows[0][1]) == "100.00");
        CHECK(exec_ok(db, admin, "SELECT id FROM " + source + " WHERE total > 10").rows.size() == 2U);
    }
    exec_ok(db, admin, "DROP MATERIALIZED VIEW priced_stored");
    exec_ok(db, admin, "DROP VIEW priced_view");
    exec_ok(db, admin, "DROP TABLE priced");
    auto radd = exec_ok(db, admin, "SELECT id, title, price FROM items ORDER BY id ASC");
    CHECK(radd.rows.size() == 2 && std::get<std::string>(radd.rows[0][2]) == "4.50");
    exec_ok(db, admin, "ALTER TABLE items DROP COLUMN title");
    auto rdrop = exec_ok(db, admin, "SELECT id, price FROM items ORDER BY id ASC");
    CHECK(rdrop.columns.size() == 2 && std::get<std::string>(rdrop.rows[1][1]) == "4.50");

    // 5. Views + RBAC on views
    exec_ok(db, admin, "CREATE VIEW expensive_ledger AS SELECT id, amount, tx_date FROM ledger WHERE amount >= '9.00'");
    auto rv = exec_ok(db, admin, "SELECT id, amount FROM expensive_ledger ORDER BY id ASC");
    CHECK(rv.rows.size() == 2);
    exec_ok(db, admin, "CREATE OR REPLACE VIEW expensive_ledger AS SELECT id, amount FROM ledger WHERE amount >= '10.00'");
    auto rv2 = exec_ok(db, admin, "SELECT id FROM expensive_ledger");
    CHECK(rv2.rows.size() == 1 && std::get<std::int64_t>(rv2.rows[0][0]) == 4);

    exec_ok(db, admin, "CREATE USER viewer", "ViewerPass-2026!");
    SqlSession viewer;
    CHECK(db.authenticate("viewer", "ViewerPass-2026!", viewer).ok());
    exec_err(db, viewer, "SELECT id FROM expensive_ledger", UGARIT_ERR_PERMISSION_DENIED);

    // 6. Triggers (BEFORE INSERT validation + AFTER INSERT/UPDATE/DELETE audit)
    exec_ok(db, admin, "CREATE ROW TABLE audit_log (seq BIGINT PRIMARY KEY, op TEXT NOT NULL, val BIGINT)");
    exec_ok(db, admin, "CREATE COLUMN TABLE accounts (id BIGINT PRIMARY KEY, bal BIGINT NOT NULL)");
    exec_ok(db, admin,
        "CREATE TRIGGER trg_acct_guard BEFORE INSERT ON accounts FOR EACH ROW LANGUAGE UGARITSCRIPT AS "
        "BEGIN "
        "  IF NEW.bal < 0 THEN SIGNAL 'Negative balance disallowed'; END IF; "
        "END");
    exec_ok(db, admin,
        "CREATE TRIGGER trg_acct_ins AFTER INSERT ON accounts FOR EACH ROW LANGUAGE UGARITSCRIPT AS "
        "BEGIN "
        "  INSERT INTO audit_log VALUES (NEW.id, 'INS', NEW.bal); "
        "END");
    exec_ok(db, admin,
        "CREATE TRIGGER trg_acct_upd AFTER UPDATE ON accounts FOR EACH ROW LANGUAGE UGARITSCRIPT AS "
        "BEGIN "
        "  DECLARE v_seq BIGINT := NEW.id + 100; "
        "  DECLARE v_diff BIGINT := NEW.bal - OLD.bal; "
        "  INSERT INTO audit_log VALUES (:v_seq, 'UPD', :v_diff); "
        "END");

    exec_err(db, admin, "INSERT INTO accounts VALUES (1, -50)", UGARIT_ERR_INVALID_ARG);
    exec_ok(db, admin, "INSERT INTO accounts VALUES (1, 100)");
    exec_ok(db, admin, "UPDATE accounts SET bal = 150 WHERE id = 1");
    auto rlog = exec_ok(db, admin, "SELECT seq, op, val FROM audit_log ORDER BY seq ASC");
    CHECK(rlog.rows.size() == 2);
    CHECK(std::get<std::string>(rlog.rows[0][1]) == "INS" && std::get<std::int64_t>(rlog.rows[0][2]) == 100);
    CHECK(std::get<std::string>(rlog.rows[1][1]) == "UPD" && std::get<std::int64_t>(rlog.rows[1][2]) == 50);

    // 7. COPY TO / COPY FROM CSV
    const auto tmp_csv = std::filesystem::temp_directory_path() / "ugarit_v1_copy_test.csv";
    std::filesystem::remove(tmp_csv);
    exec_ok(db, admin, "CREATE COLUMN TABLE csv_src (id BIGINT PRIMARY KEY, label TEXT, price DECIMAL(10,2))");
    exec_ok(db, admin, "CREATE ROW TABLE csv_dst (id BIGINT PRIMARY KEY, label TEXT, price DECIMAL(10,2))");
    exec_ok(db, admin, "INSERT INTO csv_src VALUES (1, 'a, b', '12.50'), (2, NULL, '3.00')");
    exec_ok(db, admin, "COPY csv_src TO '" + tmp_csv.string() + "' HEADER");
    exec_ok(db, admin, "COPY csv_dst FROM '" + tmp_csv.string() + "' HEADER");
    auto rcsv = exec_ok(db, admin, "SELECT id, label, price FROM csv_dst ORDER BY id ASC");
    CHECK(rcsv.rows.size() == 2);
    CHECK(std::get<std::string>(rcsv.rows[0][1]) == "a, b");
    CHECK(std::holds_alternative<std::monostate>(rcsv.rows[1][1]));
    CHECK(std::get<std::string>(rcsv.rows[1][2]) == "3.00");
    exec_err(db, viewer, "COPY csv_src TO '" + tmp_csv.string() + "' HEADER", UGARIT_ERR_PERMISSION_DENIED);
    std::filesystem::remove(tmp_csv);

    // 8. SHOW TABLES & information_schema.*
    CHECK(exec_ok(db, viewer, "SHOW TABLES").rows.empty()); // Nothing is granted yet
    exec_ok(db, admin, "CREATE ROLE reader");
    exec_ok(db, admin, "GRANT reader TO viewer");
    for (const char *name : {"ledger", "accounts", "children_cas", "audit_log", "csv_src"}) {
        exec_ok(db, admin, std::string("GRANT SELECT ON ") + name + " TO reader");
    }
    auto rst = exec_ok(db, viewer, "SHOW TABLES");
    CHECK(rst.rows.size() >= 6);
    auto rinf_t = exec_ok(db, viewer, "SELECT table_name, table_type FROM information_schema.tables WHERE table_name = 'ledger'");
    CHECK(rinf_t.rows.size() == 1 && std::get<std::string>(rinf_t.rows[0][1]) == "BASE TABLE");
    auto rinf_c = exec_ok(db, viewer, "SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 'ledger' AND column_name = 'amount'");
    CHECK(rinf_c.rows.size() == 1 && std::get<std::string>(rinf_c.rows[0][1]) == "DECIMAL(10,2)");
    auto rinf_v = exec_ok(db, viewer, "SELECT table_name FROM information_schema.views WHERE table_name = 'expensive_ledger'");
    CHECK(rinf_v.rows.size() == 1);
    auto rinf_tr = exec_ok(db, viewer, "SELECT trigger_name FROM information_schema.triggers WHERE event_object_table = 'accounts'");
    CHECK(rinf_tr.rows.size() == 3);
    auto rinf_tc = exec_ok(db, viewer, "SELECT constraint_type FROM information_schema.table_constraints WHERE table_name = 'children_cas'");
    CHECK(rinf_tc.rows.size() >= 2);

    exec_ok(db, admin, "DROP TRIGGER trg_acct_guard ON accounts");
    exec_ok(db, admin, "DROP VIEW expensive_ledger");
}

} // namespace

int main() {
    fw::FaultFileSystem fs;
    DatabaseConfig cfg;
    cfg.data_dir = "/v1_types_ddl_views_triggers";
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    CHECK(Database::init_fresh(cfg).ok());

    Database db;
    CHECK(db.open(cfg).ok());
    CHECK(db.bootstrap_admin("operator", "OperatorPass-2026!").ok());
    SqlSession admin;
    CHECK(db.authenticate("operator", "OperatorPass-2026!", admin).ok());

    test_types_and_constraints(db, admin);
    test_alter_views_triggers_copy_catalog(db, admin);

    CHECK(db.close().ok());
    std::cout << "v1_types_ddl_views_triggers_test PASSED\n";
    return 0;
}
