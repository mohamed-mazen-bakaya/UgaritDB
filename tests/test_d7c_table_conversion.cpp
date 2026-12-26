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
using ugarit::dbms::TableStorageKind;

#define CHECK(expr)                                                                                 \
    do {                                                                                            \
        if (!(expr)) {                                                                              \
            std::cerr << "CHECK FAILED at line " << __LINE__ << ": " << #expr << "\n";              \
            std::exit(1);                                                                           \
        }                                                                                           \
    } while (false)

namespace {

DatabaseConfig make_fault_config(fw::FaultFileSystem &fs, std::string dir) {
    DatabaseConfig cfg;
    cfg.data_dir = std::move(dir);
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    return cfg;
}

std::uint64_t table_id_of(Database &db, const std::string &name) {
    fw::MvccTransaction tx;
    CHECK(db.begin_transaction(tx).ok());
    fw::TableSchema schema;
    CHECK(db.catalog()->get_table(tx, name, &schema).ok());
    db.abort_transaction(tx);
    return schema.table_id;
}

void assert_kind(Database &db, const std::string &name, TableStorageKind expected) {
    fw::MvccTransaction tx;
    CHECK(db.begin_transaction(tx).ok());
    TableStorageKind actual = TableStorageKind::Row;
    CHECK(db.get_table_storage_kind(tx, name, actual).ok());
    CHECK(actual == expected);
    db.abort_transaction(tx);
}

void check_row_to_column_to_row_roundtrip() {
    fw::FaultFileSystem fs;
    const auto cfg = make_fault_config(fs, "/d7c_roundtrip");
    CHECK(Database::init_fresh(cfg).ok());

    Database db;
    CHECK(db.open(cfg).ok());

    fw::MvccTransaction tx;
    sql::QueryResult res;
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_ddl(tx,
        "CREATE ROW TABLE accounts ("
        "id BIGINT PRIMARY KEY, email TEXT, region TEXT, balance DOUBLE, active BOOLEAN)").ok());
    CHECK(db.execute_ddl(tx, "CREATE UNIQUE INDEX idx_email ON accounts(email)").ok());
    CHECK(db.execute_ddl(tx, "CREATE INDEX idx_region ON accounts(region)").ok());
    CHECK(db.execute_dml(tx,
        "INSERT INTO accounts VALUES "
        "(1, 'a@x', 'eu', 12.5, TRUE), "
        "(2, NULL, '', -0.0, FALSE), "
        "(3, 'c@x', NULL, 99.25, NULL)", res).ok());
    CHECK(db.commit_transaction(tx).ok());

    const auto tid_s = std::to_string(table_id_of(db, "accounts"));
    assert_kind(db, "accounts", TableStorageKind::Row);

    // Row -> Column via SQL DDL
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_ddl(tx, "ALTER TABLE accounts CONVERT TO COLUMN").ok());
    CHECK(db.commit_transaction(tx).ok());
    assert_kind(db, "accounts", TableStorageKind::Column);

    // Old __row/ data removed; __colmain/ + __colidx/ populated; values/NULLs/indexes intact.
    CHECK(db.begin_transaction(tx).ok());
    std::vector<fw::MvccRow> entries;
    CHECK(db.store()->scan_prefix(tx, "__row/" + tid_s + "/", &entries).ok() && entries.empty());
    CHECK(db.store()->scan_prefix(tx, "__colmain/" + tid_s + "/", &entries).ok() && entries.size() == 7); // The list, five columns, the row IDs
    CHECK(db.execute_dml(tx, "SELECT id, email, region, balance, active FROM accounts", res).ok() && res.rows.size() == 3);
    CHECK(std::get<std::int64_t>(res.rows[0][0]) == 1 && std::get<std::string>(res.rows[0][1]) == "a@x");
    CHECK(std::holds_alternative<std::monostate>(res.rows[1][1]) && std::get<std::string>(res.rows[1][2]).empty());
    CHECK(std::get<double>(res.rows[1][3]) == 0.0 && !std::get<bool>(res.rows[1][4]));
    CHECK(std::holds_alternative<std::monostate>(res.rows[2][2]) && std::holds_alternative<std::monostate>(res.rows[2][4]));
    // Unique index enforced in column mode
    CHECK(db.execute_dml(tx, "INSERT INTO accounts VALUES (4, 'a@x', 'us', 1.0, TRUE)", res).code == UGARIT_ERR_ALREADY_EXISTS);
    db.abort_transaction(tx);

    // Post-conversion column DML (delta + update + delete)
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_dml(tx, "INSERT INTO accounts VALUES (4, 'd@x', 'us', 50.0, TRUE)", res).ok());
    CHECK(db.execute_dml(tx, "UPDATE accounts SET region = 'apac' WHERE id = 3", res).ok() && res.affected_rows == 1);
    CHECK(db.execute_dml(tx, "DELETE FROM accounts WHERE id = 2", res).ok() && res.affected_rows == 1);
    CHECK(db.commit_transaction(tx).ok());

    // Column -> Row via Database::convert_table_storage
    CHECK(db.convert_table_storage("accounts", TableStorageKind::Row).ok());
    assert_kind(db, "accounts", TableStorageKind::Row);

    CHECK(db.begin_transaction(tx).ok());
    for (const char *pfx : {"__colmain/", "__colmeta/", "__coldelta/", "__colexist/", "__colpk/", "__colidx/"}) {
        CHECK(db.store()->scan_prefix(tx, std::string(pfx) + tid_s + "/", &entries).ok() && entries.empty());
    }
    CHECK(db.execute_dml(tx, "SELECT id, email, region, balance, active FROM accounts", res).ok() && res.rows.size() == 3);
    CHECK(std::get<std::int64_t>(res.rows[0][0]) == 1 && std::get<std::string>(res.rows[0][2]) == "eu");
    CHECK(std::get<std::int64_t>(res.rows[1][0]) == 3 && std::get<std::string>(res.rows[1][2]) == "apac");
    CHECK(std::get<std::int64_t>(res.rows[2][0]) == 4 && std::get<std::string>(res.rows[2][1]) == "d@x");
    // Secondary indexes still work in Row mode after round-trip
    CHECK(db.execute_dml(tx, "SELECT id FROM accounts WHERE email = 'd@x'", res).ok() && res.rows.size() == 1);
    CHECK(std::get<std::int64_t>(res.rows[0][0]) == 4);
    CHECK(db.execute_dml(tx, "SELECT id FROM accounts WHERE region = 'apac'", res).ok() && res.rows.size() == 1);
    CHECK(std::get<std::int64_t>(res.rows[0][0]) == 3);
    // Unique index still enforced in Row mode
    CHECK(db.execute_dml(tx, "INSERT INTO accounts VALUES (5, 'a@x', 'us', 2.0, FALSE)", res).code == UGARIT_ERR_ALREADY_EXISTS);
    db.abort_transaction(tx);
    CHECK(db.close().ok());
}

void check_keyless_and_legacy_tables() {
    fw::FaultFileSystem fs;
    const auto cfg = make_fault_config(fs, "/d7c_keyless_legacy");
    CHECK(Database::init_fresh(cfg).ok());

    Database db;
    CHECK(db.open(cfg).ok());

    fw::MvccTransaction tx;
    sql::QueryResult res;
    // Keyless row table with duplicate non-PK rows + NULLs
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_ddl(tx, "CREATE ROW TABLE logs (msg TEXT, lvl BIGINT)").ok());
    CHECK(db.execute_dml(tx, "INSERT INTO logs VALUES ('dup', 1), ('dup', 1), (NULL, 2)", res).ok());
    // Legacy v1 table created directly via catalog (no __sys/table_storage/ entry)
    CHECK(db.catalog()->create_table(tx, "legacy_v1",
          std::vector<fw::ColumnDef>{{"id", fw::ColumnType::INT64, false, true},
                                     {"note", fw::ColumnType::TEXT, true, false}}).ok());
    CHECK(db.execute_dml(tx, "INSERT INTO legacy_v1 VALUES (10, 'old'), (20, NULL)", res).ok());
    CHECK(db.commit_transaction(tx).ok());

    assert_kind(db, "legacy_v1", TableStorageKind::Row);
    // Idempotent Row -> Row
    CHECK(db.convert_table_storage("legacy_v1", TableStorageKind::Row).ok());
    assert_kind(db, "legacy_v1", TableStorageKind::Row);

    // Convert both keyless and legacy tables Row -> Column -> Row
    CHECK(db.convert_table_storage("logs", TableStorageKind::Column).ok());
    CHECK(db.convert_table_storage("legacy_v1", TableStorageKind::Column).ok());
    // Idempotent Column -> Column
    CHECK(db.convert_table_storage("legacy_v1", TableStorageKind::Column).ok());
    assert_kind(db, "logs", TableStorageKind::Column);
    assert_kind(db, "legacy_v1", TableStorageKind::Column);

    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_dml(tx, "SELECT msg, lvl FROM logs", res).ok() && res.rows.size() == 3);
    CHECK(db.execute_dml(tx, "SELECT id, note FROM legacy_v1", res).ok() && res.rows.size() == 2);
    CHECK(std::get<std::string>(res.rows[0][1]) == "old" && std::holds_alternative<std::monostate>(res.rows[1][1]));
    db.abort_transaction(tx);

    CHECK(db.convert_table_storage("logs", TableStorageKind::Row).ok());
    CHECK(db.convert_table_storage("legacy_v1", TableStorageKind::Row).ok());
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_dml(tx, "SELECT msg, lvl FROM logs", res).ok() && res.rows.size() == 3);
    CHECK(db.execute_dml(tx, "SELECT id, note FROM legacy_v1", res).ok() && res.rows.size() == 2);
    db.abort_transaction(tx);
    CHECK(db.close().ok());
}

void check_mvcc_isolation_rollback_and_rbac() {
    fw::FaultFileSystem fs;
    const auto cfg = make_fault_config(fs, "/d7c_mvcc_rbac");
    CHECK(Database::init_fresh(cfg).ok());

    Database db;
    CHECK(db.open(cfg).ok());
    CHECK(db.bootstrap_admin("admin", "AdminPass123!").ok());

    SqlSession admin;
    CHECK(db.authenticate("admin", "AdminPass123!", admin).ok());
    sql::QueryResult res;
    CHECK(db.execute_sql(admin, "CREATE USER alice", res, "AlicePass123!").ok());
    CHECK(db.execute_sql(admin, "CREATE ROLE reader", res).ok());
    CHECK(db.execute_sql(admin, "GRANT reader TO alice", res).ok());
    CHECK(db.execute_sql(admin, "CREATE ROW TABLE t (id BIGINT PRIMARY KEY, v TEXT)", res).ok());
    CHECK(db.execute_sql(admin, "GRANT SELECT ON TABLE t TO reader", res).ok());
    CHECK(db.execute_sql(admin, "INSERT INTO t VALUES (1, 'one'), (2, 'two')", res).ok());

    SqlSession alice;
    CHECK(db.authenticate("alice", "AlicePass123!", alice).ok());
    // Non-admin cannot convert table storage
    CHECK(db.execute_sql(alice, "ALTER TABLE t CONVERT TO COLUMN", res).code == UGARIT_ERR_PERMISSION_DENIED);
    // Missing table returns NOT_FOUND
    CHECK(db.execute_sql(admin, "ALTER TABLE missing_tbl CONVERT TO COLUMN", res).code == UGARIT_ERR_NOT_FOUND);

    // Snapshot isolation across Row -> Column conversion
    fw::MvccTransaction snap;
    CHECK(db.begin_transaction(snap).ok());
    CHECK(db.execute_sql(admin, "ALTER TABLE t CONVERT TO COLUMN", res).ok());
    assert_kind(db, "t", TableStorageKind::Column);
    CHECK(db.execute_dml(snap, "SELECT id, v FROM t", res).ok() && res.rows.size() == 2);
    db.abort_transaction(snap);

    // Uncommitted conversion rollback keeps Row/Column state clean
    fw::MvccTransaction tx;
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_ddl(tx, "ALTER TABLE t CONVERT TO ROW").ok());
    db.abort_transaction(tx);
    assert_kind(db, "t", TableStorageKind::Column);

    // Concurrent uncommitted DML causes conversion to fail with WRITE_BUSY
    fw::MvccTransaction writer;
    CHECK(db.begin_transaction(writer).ok());
    CHECK(db.execute_dml(writer, "INSERT INTO t VALUES (3, 'three')", res).ok());
    CHECK(db.convert_table_storage("t", TableStorageKind::Row).code == UGARIT_ERR_WRITE_BUSY);
    CHECK(db.commit_transaction(writer).ok());

    // Now Column -> Row succeeds and snapshot sees pre-conversion state
    CHECK(db.begin_transaction(snap).ok());
    CHECK(db.execute_sql(admin, "ALTER TABLE t CONVERT TO ROW", res).ok());
    assert_kind(db, "t", TableStorageKind::Row);
    CHECK(db.execute_dml(snap, "SELECT id, v FROM t", res).ok() && res.rows.size() == 3);
    db.abort_transaction(snap);
    CHECK(db.close().ok());
}

void check_corruption_and_recovery() {
    fw::FaultFileSystem fs;
    const auto cfg = make_fault_config(fs, "/d7c_recovery");
    CHECK(Database::init_fresh(cfg).ok());

    {
        Database db;
        CHECK(db.open(cfg).ok());
        fw::MvccTransaction tx;
        sql::QueryResult res;
        CHECK(db.begin_transaction(tx).ok());
        CHECK(db.execute_ddl(tx, "CREATE ROW TABLE r2c (id BIGINT PRIMARY KEY, name TEXT)").ok());
        CHECK(db.execute_ddl(tx, "CREATE COLUMN TABLE c2r (id BIGINT PRIMARY KEY, name TEXT)").ok());
        CHECK(db.execute_dml(tx, "INSERT INTO r2c VALUES (1, 'alpha')", res).ok());
        CHECK(db.execute_dml(tx, "INSERT INTO c2r VALUES (10, 'beta')", res).ok());
        CHECK(db.commit_transaction(tx).ok());

        // Corrupt a row in r2c temporarily in-tx and confirm conversion rejects with CORRUPTION
        const auto r2c_id = std::to_string(table_id_of(db, "r2c"));
        std::vector<fw::MvccRow> entries;
        CHECK(db.begin_transaction(tx).ok());
        CHECK(db.store()->scan_prefix(tx, "__row/" + r2c_id + "/r/", &entries).ok() && entries.size() == 1);
        CHECK(db.store()->put(tx, entries[0].key, std::vector<std::uint8_t>{'B', 'A', 'D'}).ok());
        CHECK(db.execute_ddl(tx, "ALTER TABLE r2c CONVERT TO COLUMN").code == UGARIT_ERR_CORRUPTION);
        // Original committed r2c row remains intact and Row-stored
        assert_kind(db, "r2c", TableStorageKind::Row);

        CHECK(db.convert_table_storage("r2c", TableStorageKind::Column).ok());
        CHECK(db.convert_table_storage("c2r", TableStorageKind::Row).ok());
        CHECK(db.checkpoint().ok());
        CHECK(db.close().ok());
    }

    fs.simulate_power_loss();

    Database reopened;
    CHECK(reopened.open(cfg).ok());
    assert_kind(reopened, "r2c", TableStorageKind::Column);
    assert_kind(reopened, "c2r", TableStorageKind::Row);
    fw::MvccTransaction tx;
    sql::QueryResult res;
    CHECK(reopened.begin_transaction(tx).ok());
    CHECK(reopened.execute_dml(tx, "SELECT id, name FROM r2c", res).ok() && res.rows.size() == 1);
    CHECK(std::get<std::int64_t>(res.rows[0][0]) == 1 && std::get<std::string>(res.rows[0][1]) == "alpha");
    CHECK(reopened.execute_dml(tx, "SELECT id, name FROM c2r", res).ok() && res.rows.size() == 1);
    CHECK(std::get<std::int64_t>(res.rows[0][0]) == 10 && std::get<std::string>(res.rows[0][1]) == "beta");
    reopened.abort_transaction(tx);
    CHECK(reopened.close().ok());
}

} // namespace

int main() {
    check_row_to_column_to_row_roundtrip();
    check_keyless_and_legacy_tables();
    check_mvcc_isolation_rollback_and_rbac();
    check_corruption_and_recovery();
    std::cout << "D7c row/column table conversion checks passed\n";
    return 0;
}
