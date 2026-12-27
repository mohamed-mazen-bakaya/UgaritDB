#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql.hpp"

#include <cstdlib>
#include <array>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <latch>
#include <thread>
#include <vector>

namespace sql = ugarit::dbms::sql;
namespace fw = ugarit::framework;
using ugarit::dbms::Database;
using ugarit::dbms::DatabaseConfig;

#define CHECK(condition)                                                       \
    do {                                                                       \
        if (!(condition)) {                                                    \
            std::cerr << "D3 check failed at line " << __LINE__                 \
                      << ": " << #condition << '\n';                          \
            std::exit(EXIT_FAILURE);                                           \
        }                                                                      \
    } while (false)

namespace {

void check_rows(const DatabaseConfig &cfg) {
    Database db;
    CHECK(db.open(cfg).ok());
    fw::MvccTransaction tx;
    sql::QueryResult result;
    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_ddl(tx, "CREATE ROW TABLE accounts (id BIGINT PRIMARY KEY, label TEXT, active BOOLEAN NOT NULL, score DOUBLE)").ok());
    CHECK(db.execute_ddl(tx, "CREATE ROW TABLE notes (label TEXT)").ok());
    CHECK(db.execute_ddl(tx, "CREATE ROW TABLE numbers (id DOUBLE PRIMARY KEY)").ok());
    CHECK(db.store()->commit(tx).ok());

    fw::MvccTransaction old;
    CHECK(db.store()->begin(&old).ok());
    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_dml(tx, "INSERT INTO accounts (active, id, label, score) VALUES "
                            "(true, 1, 'NULL', 2.5), (false, 2, NULL, 3)", result).ok());
    CHECK(result.affected_rows == 2 && result.rows.empty());
    CHECK(db.execute_dml(tx, "SELECT score, active FROM accounts WHERE id = 1", result).ok());
    CHECK(result.columns.size() == 2 && result.columns[0].name == "score");
    CHECK(result.rows.size() == 1 && std::get<double>(result.rows[0][0]) == 2.5 &&
          std::get<bool>(result.rows[0][1]));
    CHECK(db.store()->commit(tx).ok());
    CHECK(db.execute_dml(old, "SELECT * FROM accounts", result).ok() && result.rows.empty());
    db.store()->abort(old);

    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_dml(tx, "SELECT id FROM accounts WHERE label = 'NULL'", result).ok());
    CHECK(result.rows.size() == 1 && std::get<std::int64_t>(result.rows[0][0]) == 1);
    CHECK(db.execute_dml(tx, "SELECT id FROM accounts WHERE label IS NULL", result).ok());
    CHECK(result.rows.size() == 1 && std::get<std::int64_t>(result.rows[0][0]) == 2);
    CHECK(db.execute_dml(tx, "SELECT id FROM accounts WHERE label = NULL", result).ok() && result.rows.empty());
    CHECK(db.execute_dml(tx, "SELECT id FROM accounts WHERE id = NULL", result).ok() && result.rows.empty());
    CHECK(db.execute_dml(tx, "INSERT INTO accounts (id, active) VALUES (3, true), (1, true)", result).code ==
          UGARIT_ERR_ALREADY_EXISTS);
    CHECK(!tx.is_active());

    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_dml(tx, "SELECT * FROM accounts WHERE id = 3", result).ok() && result.rows.empty());
    CHECK(db.execute_dml(tx, "INSERT INTO notes VALUES (''), (''), (NULL)", result).ok());
    CHECK(db.execute_dml(tx, "INSERT INTO numbers VALUES (-0.0)", result).ok());
    CHECK(db.store()->commit(tx).ok());
    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_dml(tx, "INSERT INTO numbers VALUES (0.0)", result).code == UGARIT_ERR_ALREADY_EXISTS);
    CHECK(!tx.is_active());

    CHECK(db.checkpoint().ok());
    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_dml(tx, "INSERT INTO accounts (id, active) VALUES (4, true)", result).ok());
    CHECK(db.store()->commit(tx).ok());
}

void check_recovery_and_fencing(const DatabaseConfig &cfg) {
    Database db;
    CHECK(db.open(cfg).ok());
    fw::MvccTransaction tx;
    fw::MvccTransaction concurrent;
    sql::QueryResult result;
    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_dml(tx, "SELECT * FROM accounts WHERE id = 4", result).ok());
    CHECK(result.rows.size() == 1 && std::holds_alternative<std::monostate>(result.rows[0][1]));
    CHECK(db.execute_dml(tx, "SELECT * FROM notes WHERE label IS NOT NULL", result).ok());
    CHECK(result.rows.size() == 2 && std::get<std::string>(result.rows[0][0]).empty());
    CHECK(db.execute_dml(tx, "INSERT INTO notes VALUES ('after restart')", result).ok());
    CHECK(db.store()->commit(tx).ok());

    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.store()->begin(&concurrent).ok());
    CHECK(db.execute_dml(tx, "INSERT INTO accounts (id, active) VALUES (5, true)", result).ok());
    CHECK(db.execute_ddl(concurrent, "DROP TABLE accounts").code == UGARIT_ERR_WRITE_BUSY);
    CHECK(!concurrent.is_active());
    CHECK(db.store()->commit(tx).ok());

    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.store()->begin(&concurrent).ok());
    CHECK(db.execute_ddl(concurrent, "DROP TABLE accounts").ok());
    CHECK(db.store()->commit(concurrent).ok());
    CHECK(db.execute_dml(tx, "INSERT INTO accounts (id, active) VALUES (6, true)", result).code ==
          UGARIT_ERR_STALE_SNAPSHOT);
    CHECK(!tx.is_active());

    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_ddl(tx, "CREATE ROW TABLE accounts (id BIGINT PRIMARY KEY, active BOOLEAN)").ok());
    CHECK(db.execute_dml(tx, "SELECT * FROM accounts", result).ok() && result.rows.empty());
    CHECK(db.execute_dml(tx, "SELECT * FROM notes", result).ok() && result.rows.size() == 4);
    CHECK(db.store()->commit(tx).ok());
    CHECK(db.close().ok());
}

void check_mutations(const DatabaseConfig &cfg) {
    Database db;
    CHECK(db.open(cfg).ok());
    fw::MvccTransaction tx;
    sql::QueryResult result;
    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_ddl(tx, "CREATE ROW TABLE edited (id BIGINT PRIMARY KEY, label TEXT, active BOOLEAN NOT NULL)").ok());
    CHECK(db.execute_ddl(tx, "CREATE ROW TABLE scratch (label TEXT)").ok());
    CHECK(db.execute_dml(tx, "INSERT INTO edited VALUES (1, NULL, true), (2, 'two', false), (3, 'three', true)", result).ok());
    CHECK(db.execute_dml(tx, "INSERT INTO scratch VALUES ('old'), ('old')", result).ok());
    CHECK(db.store()->commit(tx).ok());
    CHECK(db.checkpoint().ok());

    fw::MvccTransaction snapshot;
    CHECK(db.store()->begin(&snapshot).ok());
    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_ddl(tx, "UPDATE edited SET label = 'ignored'").code == UGARIT_ERR_INVALID_ARG);
    CHECK(db.execute_dml(tx, "UPDATE edited SET label = 'x', LABEL = 'y'", result).code == UGARIT_ERR_INVALID_ARG);
    CHECK(db.execute_dml(tx, "UPDATE edited SET active = NULL", result).code == UGARIT_ERR_INVALID_ARG);
    CHECK(tx.is_active());
    CHECK(db.execute_dml(tx, "UPDATE edited SET id = 4, label = 'NULL', active = false WHERE label IS NULL", result).ok());
    CHECK(result.affected_rows == 1);
    CHECK(db.execute_dml(tx, "SELECT id FROM edited WHERE id = 1", result).ok() && result.rows.empty());
    CHECK(db.execute_dml(tx, "SELECT label FROM edited WHERE id = 4", result).ok());
    CHECK(result.rows.size() == 1 && std::get<std::string>(result.rows[0][0]) == "NULL");
    CHECK(db.execute_dml(tx, "DELETE FROM edited WHERE id = 2", result).ok() && result.affected_rows == 1);
    CHECK(db.execute_dml(tx, "DELETE FROM edited WHERE label = NULL", result).ok() && result.affected_rows == 0);
    CHECK(db.execute_dml(tx, "UPDATE scratch SET label = 'new'", result).ok() && result.affected_rows == 2);
    CHECK(db.execute_dml(tx, "DELETE FROM scratch", result).ok() && result.affected_rows == 2);
    CHECK(db.store()->commit(tx).ok());

    CHECK(db.execute_dml(snapshot, "SELECT label FROM edited WHERE id = 1", result).ok());
    CHECK(result.rows.size() == 1 && std::holds_alternative<std::monostate>(result.rows[0][0]));
    CHECK(db.execute_dml(snapshot, "SELECT * FROM edited WHERE id = 2", result).ok() && result.rows.size() == 1);
    CHECK(db.execute_dml(snapshot, "DELETE FROM edited WHERE id = 2", result).code == UGARIT_ERR_STALE_SNAPSHOT);
    CHECK(!snapshot.is_active());

    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_dml(tx, "UPDATE edited SET id = 10", result).code == UGARIT_ERR_ALREADY_EXISTS);
    CHECK(!tx.is_active());
}

void check_mutation_replay(const DatabaseConfig &cfg) {
    Database db;
    CHECK(db.open(cfg).ok());
    fw::MvccTransaction tx;
    sql::QueryResult result;
    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_dml(tx, "SELECT id FROM edited", result).ok());
    CHECK(result.rows.size() == 2);
    CHECK(db.execute_dml(tx, "SELECT id FROM edited WHERE id = 3", result).ok() && result.rows.size() == 1);
    CHECK(db.execute_dml(tx, "SELECT id FROM edited WHERE id = 10", result).ok() && result.rows.empty());
    CHECK(db.execute_dml(tx, "SELECT label, active FROM edited WHERE id = 4", result).ok());
    CHECK(result.rows.size() == 1 && std::get<std::string>(result.rows[0][0]) == "NULL" &&
          !std::get<bool>(result.rows[0][1]));
    CHECK(db.execute_dml(tx, "SELECT * FROM scratch", result).ok() && result.rows.empty());
    db.store()->abort(tx);
    CHECK(db.close().ok());
}

void check_indexes(const DatabaseConfig &cfg) {
    Database db;
    CHECK(db.open(cfg).ok());
    fw::MvccTransaction tx;
    sql::QueryResult result;
    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_ddl(tx, "CREATE ROW TABLE customers (id BIGINT PRIMARY KEY, region TEXT, email TEXT)").ok());
    CHECK(db.execute_dml(tx, "INSERT INTO customers VALUES "
                          "(1, 'west', 'one'), (2, 'west', 'two'), (3, 'western', NULL), (4, '', NULL)", result).ok());
    CHECK(db.store()->commit(tx).ok());
    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_ddl(tx, "CREATE UNIQUE INDEX region_idx ON customers(region)").code == UGARIT_ERR_ALREADY_EXISTS);
    CHECK(!tx.is_active());

    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_ddl(tx, "CREATE INDEX region_idx ON customers(region)").ok());
    CHECK(db.execute_ddl(tx, "CREATE UNIQUE INDEX email_idx ON customers(email)").ok());
    CHECK(db.execute_dml(tx, "SELECT id FROM customers WHERE region = 'west'", result).ok() && result.rows.size() == 2);
    CHECK(db.execute_dml(tx, "SELECT id FROM customers WHERE region = ''", result).ok() && result.rows.size() == 1);
    CHECK(db.execute_dml(tx, "SELECT id FROM customers WHERE email IS NULL", result).ok() && result.rows.size() == 2);
    CHECK(db.store()->commit(tx).ok());
    CHECK(db.checkpoint().ok());

    fw::MvccTransaction snapshot;
    CHECK(db.store()->begin(&snapshot).ok());
    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_dml(tx, "INSERT INTO customers VALUES (5, 'east', 'five'), (6, 'east', 'one')", result).code ==
          UGARIT_ERR_ALREADY_EXISTS);
    CHECK(!tx.is_active());
    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_dml(tx, "UPDATE customers SET email = 'one' WHERE id = 2", result).code == UGARIT_ERR_ALREADY_EXISTS);
    CHECK(!tx.is_active());

    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_dml(tx, "SELECT id FROM customers WHERE email = 'five'", result).ok() && result.rows.empty());
    CHECK(db.execute_dml(tx, "UPDATE customers SET id = 10, region = 'east' WHERE email = 'one'", result).ok());
    CHECK(result.affected_rows == 1);
    CHECK(db.execute_dml(tx, "SELECT id FROM customers WHERE email = 'one'", result).ok());
    CHECK(result.rows.size() == 1 && std::get<std::int64_t>(result.rows[0][0]) == 10);
    CHECK(db.execute_dml(tx, "DELETE FROM customers WHERE region = 'west'", result).ok() && result.affected_rows == 1);
    fw::MvccTransaction concurrent;
    CHECK(db.store()->begin(&concurrent).ok());
    CHECK(db.execute_ddl(concurrent, "DROP INDEX email_idx ON customers").code == UGARIT_ERR_WRITE_BUSY);
    CHECK(!concurrent.is_active());
    CHECK(db.execute_dml(tx, "INSERT INTO customers VALUES (7, 'east', 'two')", result).ok());
    CHECK(db.store()->commit(tx).ok());

    CHECK(db.execute_dml(snapshot, "SELECT id FROM customers WHERE region = 'west'", result).ok() &&
          result.rows.size() == 2);
    CHECK(db.execute_dml(snapshot, "SELECT id FROM customers WHERE email = 'one'", result).ok());
    CHECK(result.rows.size() == 1 && std::get<std::int64_t>(result.rows[0][0]) == 1);
    db.store()->abort(snapshot);
}

void check_index_replay_and_drop(const DatabaseConfig &cfg) {
    Database db;
    CHECK(db.open(cfg).ok());
    fw::MvccTransaction tx;
    sql::QueryResult result;
    CHECK(db.store()->begin(&tx).ok());
    fw::TableSchema table;
    CHECK(db.catalog()->get_table(tx, "customers", &table).ok() && table.indexes.size() == 2);
    const auto prefix = "__idx/" + std::to_string(table.table_id) + "/";
    std::vector<fw::MvccRow> entries;
    CHECK(db.store()->scan_prefix(tx, prefix + "email_idx/", &entries).ok() && entries.size() == 3);
    CHECK(db.store()->scan_prefix(tx, prefix + "region_idx/", &entries).ok() && entries.size() == 5);
    CHECK(db.execute_dml(tx, "SELECT id FROM customers WHERE region = 'west'", result).ok() && result.rows.empty());
    CHECK(db.execute_dml(tx, "SELECT id FROM customers WHERE region = 'east'", result).ok() && result.rows.size() == 2);
    CHECK(db.execute_dml(tx, "SELECT id FROM customers WHERE email = 'two'", result).ok());
    CHECK(result.rows.size() == 1 && std::get<std::int64_t>(result.rows[0][0]) == 7);
    db.store()->abort(tx);

    fw::MvccTransaction snapshot;
    CHECK(db.store()->begin(&snapshot).ok());
    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_ddl(tx, "DROP INDEX region_idx ON customers").ok());
    CHECK(db.store()->scan_prefix(tx, prefix + "region_idx/", &entries).ok() && entries.size() == 4);
    CHECK(db.execute_dml(tx, "SELECT id FROM customers WHERE region = 'east'", result).ok() && result.rows.size() == 2);
    CHECK(db.execute_ddl(tx, "CREATE INDEX region_idx ON customers(region)").ok());
    CHECK(db.execute_dml(tx, "UPDATE customers SET region = 'south' WHERE id = 7", result).ok());
    CHECK(db.store()->commit(tx).ok());
    CHECK(db.reclaim_dropped_tables(8).ok());
    CHECK(db.store()->scan_prefix(snapshot, prefix + "region_idx/", &entries).ok() && entries.size() == 5);
    CHECK(db.execute_dml(snapshot, "SELECT id FROM customers WHERE region = 'east'", result).ok() && result.rows.size() == 2);
    CHECK(db.execute_dml(snapshot, "UPDATE customers SET region = 'north' WHERE id = 10", result).code ==
          UGARIT_ERR_STALE_SNAPSHOT);
    CHECK(!snapshot.is_active());

    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.store()->scan_prefix(tx, prefix + "region_idx/", &entries).ok() && entries.size() == 1);
    CHECK(entries.front().value.front() == 2);
    CHECK(db.execute_dml(tx, "SELECT id FROM customers WHERE region = 'south'", result).ok());
    CHECK(result.rows.size() == 1 && std::get<std::int64_t>(result.rows[0][0]) == 7);
    CHECK(db.execute_dml(tx, "DELETE FROM customers WHERE region = 'south' LIMIT 1", result).ok());
    CHECK(result.affected_rows == 1);
    CHECK(db.execute_ddl(tx, "DROP INDEX region_idx ON customers").ok());
    CHECK(db.execute_ddl(tx, "DROP TABLE customers").ok());
    CHECK(db.catalog()->get_table(tx, "customers", &table).code == UGARIT_ERR_NOT_FOUND);
    CHECK(db.store()->commit(tx).ok());
    CHECK(db.reclaim_dropped_tables(8).ok());
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.store()->scan_prefix(tx, prefix, &entries).ok() && entries.empty());
    db.abort_transaction(tx);

    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.catalog()->create_index(tx, "notes", fw::IndexDef{"notes_label", {"label"}, false}).ok());
    CHECK(db.store()->commit(tx).ok());
    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_dml(tx, "SELECT label FROM notes WHERE label = ''", result).ok() && result.rows.size() == 2);
    CHECK(db.execute_dml(tx, "INSERT INTO notes VALUES ('legacy')", result).code == UGARIT_ERR_INVALID_ARG);
    CHECK(!tx.is_active());
    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_ddl(tx, "DROP INDEX notes_label ON notes").ok());
    CHECK(db.execute_ddl(tx, "CREATE INDEX notes_label ON notes(label)").ok());
    CHECK(db.execute_dml(tx, "INSERT INTO notes VALUES ('legacy'), ('legacy')", result).ok());
    CHECK(db.execute_dml(tx, "SELECT label FROM notes WHERE label = 'legacy'", result).ok() && result.rows.size() == 2);
    CHECK(db.store()->commit(tx).ok());
    CHECK(db.close().ok());
}

void check_concurrent_writes(const DatabaseConfig &cfg) {
    Database db;
    CHECK(db.open(cfg).ok());
    auto &store = *db.store();
    fw::MvccTransaction first, second, conflict, ddl;
    sql::QueryResult result;
    CHECK(store.begin(&first).ok());
    CHECK(db.execute_ddl(first, "CREATE ROW TABLE work (id BIGINT PRIMARY KEY, label TEXT)").ok());
    CHECK(db.execute_ddl(first, "CREATE UNIQUE INDEX work_label ON work(label)").ok());
    CHECK(db.execute_ddl(first, "CREATE ROW TABLE guarded (id BIGINT PRIMARY KEY, label TEXT)").ok());
    CHECK(db.execute_dml(first, "INSERT INTO work VALUES (1, 'one'), (2, 'two')", result).ok());
    CHECK(store.commit(first).ok());

    CHECK(store.begin(&first).ok() && store.begin(&second).ok() && store.begin(&conflict).ok());
    CHECK(db.execute_dml(first, "UPDATE work SET label = 'first' WHERE id = 1", result).ok());
    CHECK(db.execute_dml(second, "UPDATE work SET label = 'second' WHERE id = 2", result).ok());
    CHECK(db.execute_dml(conflict, "DELETE FROM work WHERE id = 1", result).code == UGARIT_ERR_WRITE_BUSY);
    CHECK(!conflict.is_active());
    CHECK(store.begin(&conflict).ok());
    CHECK(store.commit(second).ok() && store.commit(first).ok());
    CHECK(db.execute_dml(conflict, "UPDATE work SET label = 'stale' WHERE id = 1", result).code ==
          UGARIT_ERR_STALE_SNAPSHOT);
    CHECK(!conflict.is_active());

    CHECK(store.begin(&first).ok() && store.begin(&second).ok());
    CHECK(db.execute_dml(first, "INSERT INTO work VALUES (3, 'shared')", result).ok());
    CHECK(db.execute_dml(second, "INSERT INTO work VALUES (4, 'shared')", result).code == UGARIT_ERR_WRITE_BUSY);
    CHECK(!second.is_active());
    CHECK(store.commit(first).ok());
    CHECK(store.begin(&second).ok());
    CHECK(db.execute_dml(second, "INSERT INTO work VALUES (4, 'shared')", result).code == UGARIT_ERR_ALREADY_EXISTS);
    CHECK(!second.is_active());

    CHECK(store.begin(&first).ok() && store.begin(&second).ok());
    CHECK(db.execute_dml(first, "INSERT INTO notes VALUES ('concurrent A')", result).ok());
    CHECK(db.execute_dml(second, "INSERT INTO notes VALUES ('concurrent B')", result).ok());
    CHECK(store.commit(first).ok() && store.commit(second).ok());

    CHECK(store.begin(&ddl).ok() && store.begin(&conflict).ok() && store.begin(&first).ok());
    CHECK(db.execute_dml(first, "INSERT INTO guarded VALUES (1, 'backfill me')", result).ok());
    CHECK(db.execute_ddl(conflict, "DROP TABLE guarded").code == UGARIT_ERR_WRITE_BUSY);
    CHECK(store.commit(first).ok());
    // An index built from ddl's snapshot would omit the newly committed row.
    CHECK(db.execute_ddl(ddl, "CREATE INDEX guard_idx ON guarded(label)").code == UGARIT_ERR_STALE_SNAPSHOT);
    CHECK(!ddl.is_active());

    CHECK(store.begin(&ddl).ok() && store.begin(&first).ok() && store.begin(&second).ok());
    CHECK(db.execute_ddl(ddl, "CREATE INDEX guard_idx ON guarded(label)").ok());
    CHECK(db.execute_dml(first, "INSERT INTO guarded VALUES (2, 'busy')", result).code == UGARIT_ERR_WRITE_BUSY);
    CHECK(store.commit(ddl).ok());
    CHECK(db.execute_dml(second, "INSERT INTO guarded VALUES (2, 'stale')", result).code == UGARIT_ERR_STALE_SNAPSHOT);
    CHECK(store.begin(&ddl).ok() && store.begin(&first).ok());
    CHECK(db.execute_dml(first, "INSERT INTO guarded VALUES (2, 'also indexed')", result).ok());
    CHECK(store.commit(first).ok());
    CHECK(db.execute_ddl(ddl, "DROP TABLE guarded").code == UGARIT_ERR_STALE_SNAPSHOT);
    CHECK(!ddl.is_active());

    CHECK(db.checkpoint().ok());
    CHECK(store.begin(&first).ok() && store.begin(&second).ok());
    CHECK(db.execute_dml(first, "INSERT INTO notes VALUES ('tail A')", result).ok());
    CHECK(db.execute_dml(second, "INSERT INTO notes VALUES ('tail B')", result).ok());
    CHECK(store.commit(second).ok() && store.commit(first).ok());
}

void check_concurrent_write_recovery(const DatabaseConfig &cfg) {
    Database db;
    CHECK(db.open(cfg).ok());
    fw::MvccTransaction tx;
    sql::QueryResult result;
    CHECK(db.store()->begin(&tx).ok());
    CHECK(db.execute_dml(tx, "SELECT id FROM work WHERE label = 'first'", result).ok() && result.rows.size() == 1);
    CHECK(std::get<std::int64_t>(result.rows[0][0]) == 1);
    CHECK(db.execute_dml(tx, "SELECT id FROM work WHERE label = 'second'", result).ok() && result.rows.size() == 1);
    CHECK(std::get<std::int64_t>(result.rows[0][0]) == 2);
    CHECK(db.execute_dml(tx, "SELECT id FROM guarded WHERE label = 'backfill me'", result).ok() && result.rows.size() == 1);
    CHECK(db.execute_dml(tx, "SELECT id FROM guarded WHERE label = 'also indexed'", result).ok() && result.rows.size() == 1);
    CHECK(db.execute_dml(tx, "SELECT label FROM notes WHERE label = 'tail A'", result).ok() && result.rows.size() == 1);
    CHECK(db.execute_dml(tx, "SELECT label FROM notes WHERE label = 'tail B'", result).ok() && result.rows.size() == 1);
    CHECK(db.execute_dml(tx, "SELECT label FROM notes WHERE label = 'concurrent A'", result).ok() && result.rows.size() == 1);
    CHECK(db.execute_dml(tx, "SELECT label FROM notes WHERE label = 'concurrent B'", result).ok() && result.rows.size() == 1);
    CHECK(db.store()->commit(tx).ok());
    CHECK(db.close().ok());
}

std::vector<std::uint8_t> retirement_state(Database &db, const std::string &key) {
    fw::MvccTransaction tx;
    CHECK(db.begin_transaction(tx).ok());
    std::vector<std::uint8_t> state;
    bool found = false;
    CHECK(db.store()->get(tx, key, &found, &state).ok() && found);
    db.abort_transaction(tx);
    return state;
}

void check_bounded_delete_and_drop_recovery() {
    fw::FaultFileSystem fs;
    DatabaseConfig cfg;
    cfg.data_dir = "/d3_bounded_drop";
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    cfg.wal_config.max_group_commit_batch_bytes = 4096;
    CHECK(Database::init_fresh(cfg).ok());
    std::string old_id;
    std::vector<std::uint8_t> saved_cursor;
    {
        Database db;
        CHECK(db.open(cfg).ok());
        fw::MvccTransaction tx;
        sql::QueryResult result;
        CHECK(db.begin_transaction(tx).ok());
        CHECK(db.execute_ddl(tx, "CREATE ROW TABLE stock(id BIGINT PRIMARY KEY, label TEXT)").ok());
        CHECK(db.execute_ddl(tx, "CREATE INDEX stock_label ON stock(label)").ok());
        fw::TableSchema table;
        CHECK(db.catalog()->get_table(tx, "stock", &table).ok());
        old_id = std::to_string(table.table_id);
        CHECK(db.commit_transaction(tx).ok());
        for (int first = 0; first < 200; first += 10) {
            std::string insert = "INSERT INTO stock VALUES ";
            for (int id = first; id < first + 10; ++id) {
                if (id > first) insert += ", ";
                insert += "(" + std::to_string(id) + ", 'open')";
            }
            CHECK(db.begin_transaction(tx).ok());
            CHECK(db.execute_dml(tx, insert, result).ok());
            CHECK(db.commit_transaction(tx).ok());
        }

        // All 200 rows and index entries need several batches of the log.
        CHECK(db.begin_transaction(tx).ok());
        CHECK(db.execute_dml(tx, "UPDATE stock SET label = 'more'", result).ok() && result.affected_rows == 200);
        CHECK(db.commit_transaction(tx).ok());
        CHECK(db.begin_transaction(tx).ok());
        CHECK(db.execute_dml(tx, "UPDATE stock SET label = 'open'", result).ok() && result.affected_rows == 200);
        CHECK(db.commit_transaction(tx).ok());
        CHECK(db.begin_transaction(tx).ok());
        CHECK(db.execute_dml(tx, "DELETE FROM stock", result).ok() && result.affected_rows == 200);
        db.abort_transaction(tx);
        CHECK(db.begin_transaction(tx).ok());
        CHECK(db.execute_dml(tx, "SELECT id FROM stock WHERE label = 'open'", result).ok());
        CHECK(result.rows.size() == 200);
        CHECK(db.execute_dml(tx, "SELECT id FROM stock LIMIT 0", result).ok() && result.rows.empty());
        CHECK(db.execute_dml(tx, "SELECT id FROM stock LIMIT 2 OFFSET 3", result).ok() && result.rows.size() == 2);
        auto paged = result.rows;
        CHECK(db.execute_dml(tx, "SELECT id FROM stock LIMIT 5", result).ok() && result.rows.size() == 5);
        CHECK(paged[0] == result.rows[3] && paged[1] == result.rows[4]);
        CHECK(db.execute_dml(tx, "SELECT id FROM stock WHERE label = 'open' LIMIT 70", result).ok());
        CHECK(result.rows.size() == 70);
        CHECK(db.execute_dml(tx, "DELETE FROM stock WHERE label = 'open' LIMIT 16", result).ok());
        CHECK(result.affected_rows == 16);
        CHECK(db.commit_transaction(tx).ok());

        fw::MvccTransaction old_snapshot;
        CHECK(db.begin_transaction(old_snapshot).ok());
        CHECK(db.begin_transaction(tx).ok());
        CHECK(db.execute_ddl(tx, "DROP TABLE stock").ok());
        CHECK(db.commit_transaction(tx).ok());
        std::size_t batches = 0;
        CHECK(db.reclaim_dropped_tables(1, &batches).ok() && batches == 1);
        const auto key = "__sys/dbms/retired_tables/" + old_id;
        const auto first_cursor = retirement_state(db, key);
        CHECK(db.reclaim_dropped_tables(1, &batches).ok() && batches == 1);
        saved_cursor = retirement_state(db, key);
        CHECK(first_cursor.size() > 2 && saved_cursor.size() > 2 && first_cursor[0] == 2 &&
              saved_cursor[1] == first_cursor[1] && saved_cursor > first_cursor);
        CHECK(db.execute_dml(old_snapshot, "SELECT id FROM stock WHERE label = 'open'", result).ok());
        CHECK(result.rows.size() == 184);
        db.abort_transaction(old_snapshot);
        fs.simulate_power_loss();
    }

    Database db;
    CHECK(db.open(cfg).ok());
    CHECK(retirement_state(db, "__sys/dbms/retired_tables/" + old_id) == saved_cursor);
    fw::MvccTransaction tx;
    sql::QueryResult result;
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_dml(tx, "SELECT * FROM stock", result).code == UGARIT_ERR_NOT_FOUND);
    CHECK(db.execute_ddl(tx, "CREATE ROW TABLE stock(id BIGINT PRIMARY KEY, label TEXT)").ok());
    CHECK(db.execute_dml(tx, "INSERT INTO stock VALUES (999, 'replacement')", result).ok());
    CHECK(db.commit_transaction(tx).ok());

    // Readers use independent transactions and run through the shared statement lock.
    std::latch readers_ready(2);
    const auto read_replacement = [&] {
        fw::MvccTransaction reader;
        sql::QueryResult rows;
        CHECK(db.begin_transaction(reader).ok());
        readers_ready.arrive_and_wait();
        CHECK(db.execute_dml(reader, "SELECT id FROM stock LIMIT 1", rows).ok());
        CHECK(rows.rows.size() == 1 && std::get<std::int64_t>(rows.rows[0][0]) == 999);
        CHECK(db.commit_transaction(reader).ok());
    };
    {
        std::jthread first(read_replacement);
        std::jthread second(read_replacement);
    }

    std::size_t batches = 0;
    CHECK(db.reclaim_dropped_tables(64, &batches).ok() && batches > 1 && batches < 64);
    CHECK(db.begin_transaction(tx).ok());
    std::vector<fw::MvccRow> entries;
    CHECK(db.store()->scan_prefix(tx, "__row/" + old_id + "/", &entries).ok() && entries.empty());
    CHECK(db.store()->scan_prefix(tx, "__idx/" + old_id + "/", &entries).ok() && entries.empty());
    CHECK(db.store()->scan_prefix(tx, "__sys/dbms/retired_tables/", &entries).ok() && entries.empty());
    CHECK(db.execute_dml(tx, "SELECT id FROM stock", result).ok() && result.rows.size() == 1);
    CHECK(std::get<std::int64_t>(result.rows[0][0]) == 999);
    db.abort_transaction(tx);
    CHECK(db.close().ok());
}

void check_bounded_index_drop_recovery() {
    fw::FaultFileSystem fs;
    DatabaseConfig cfg;
    cfg.data_dir = "/d3_retired_index";
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    cfg.wal_config.max_group_commit_batch_bytes = 4096;
    CHECK(Database::init_fresh(cfg).ok());
    Database db;
    fw::MvccTransaction tx;
    sql::QueryResult result;
    CHECK(db.open(cfg).ok() && db.begin_transaction(tx).ok());
    CHECK(db.execute_ddl(tx, "CREATE ROW TABLE stock(id BIGINT PRIMARY KEY, label TEXT)").ok());
    CHECK(db.execute_ddl(tx, "CREATE INDEX stock_label ON stock(label)").ok());
    fw::TableSchema table;
    CHECK(db.catalog()->get_table(tx, "stock", &table).ok());
    const auto id = std::to_string(table.table_id);
    CHECK(db.commit_transaction(tx).ok());
    for (int first = 0; first < 200; first += 10) {
        std::string sql = "INSERT INTO stock VALUES ";
        for (int row = first; row < first + 10; ++row) {
            if (row > first) sql += ", ";
            sql += "(" + std::to_string(row) + ", 'open')";
        }
        CHECK(db.begin_transaction(tx).ok());
        CHECK(db.execute_dml(tx, sql, result).ok());
        CHECK(db.commit_transaction(tx).ok());
    }

    fw::MvccTransaction old_snapshot;
    CHECK(db.begin_transaction(old_snapshot).ok());
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_ddl(tx, "DROP INDEX stock_label ON stock").ok());
    CHECK(db.commit_transaction(tx).ok());
    const auto marker = "__sys/dbms/retired_indexes/" + id + "/stock_label";
    std::size_t batches = 0;
    CHECK(db.reclaim_dropped_tables(1, &batches).ok() && batches == 1);
    const auto cursor = retirement_state(db, marker);
    CHECK(cursor.size() > 2 && cursor[0] == 2);
    CHECK(db.execute_dml(old_snapshot, "SELECT id FROM stock WHERE label = 'open'", result).ok());
    CHECK(result.rows.size() == 200);
    db.abort_transaction(old_snapshot);
    CHECK(db.close().ok());
    fs.simulate_power_loss();

    CHECK(db.open(cfg).ok());
    CHECK(retirement_state(db, marker) == cursor);
    CHECK(db.reclaim_dropped_tables(64, &batches).ok() && batches > 1 && batches < 64);
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.catalog()->get_table(tx, "stock", &table).ok() && table.indexes.empty());
    std::vector<fw::MvccRow> entries;
    CHECK(db.store()->scan_prefix(tx, "__idx/" + id + "/", &entries).ok() && entries.empty());
    CHECK(db.store()->scan_prefix(tx, marker, &entries).ok() && entries.empty());
    CHECK(db.execute_dml(tx, "SELECT id FROM stock WHERE label = 'open'", result).ok());
    CHECK(result.rows.size() == 200);
    db.abort_transaction(tx);
    CHECK(db.close().ok());
}

void check_checkpoint_reports_reclamation_failure() {
    fw::FaultFileSystem fs;
    DatabaseConfig cfg;
    cfg.data_dir = "/d3_checkpoint_retirement_io";
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    CHECK(Database::init_fresh(cfg).ok());
    std::uint64_t saved_lsn = 0;
    {
        Database db;
        CHECK(db.open(cfg).ok());
        fw::MvccTransaction tx;
        sql::QueryResult rows;
        CHECK(db.begin_transaction(tx).ok());
        CHECK(db.execute_ddl(tx, "CREATE ROW TABLE stock(id BIGINT PRIMARY KEY)").ok());
        CHECK(db.execute_dml(tx, "INSERT INTO stock VALUES (10), (20)", rows).ok());
        CHECK(db.commit_transaction(tx).ok());
        CHECK(db.begin_transaction(tx).ok());
        CHECK(db.execute_ddl(tx, "DROP TABLE stock").ok());
        CHECK(db.commit_transaction(tx).ok());

        // The first checkpoint reclaims rows and leaves the retirement marker
        // for its own batch. The next checkpoint has no newer committed LSN.
        CHECK(db.checkpoint(nullptr, 1000, false).ok());
        saved_lsn = db.stats().checkpoint_lsn;
        CHECK(saved_lsn > 0);
        fs.inject_fault(fw::FaultOp::FSYNC, 1);
        const auto status = db.checkpoint(nullptr, 1001, false);
        CHECK(status.code == UGARIT_ERR_POISONED);
        CHECK(status.detail == fw::StatusDetail::OUTCOME_UNKNOWN);
        CHECK(db.is_poisoned() && db.stats().checkpoint_lsn == saved_lsn);
        fs.clear_faults();
        fs.simulate_power_loss();
    }

    Database db;
    CHECK(db.open(cfg).ok());
    CHECK(db.stats().checkpoint_lsn == saved_lsn);
    CHECK(db.checkpoint(nullptr, 1002, false).ok());
    fw::MvccTransaction tx;
    CHECK(db.begin_transaction(tx).ok());
    fw::TableSchema table;
    CHECK(db.catalog()->get_table(tx, "stock", &table).code == UGARIT_ERR_NOT_FOUND);
    db.abort_transaction(tx);
    CHECK(db.close().ok());
}

void check_automatic_reclamation_after_reopen() {
    fw::FaultFileSystem fs;
    DatabaseConfig cfg;
    cfg.data_dir = "/d3_automatic_reclamation";
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    CHECK(Database::init_fresh(cfg).ok());
    Database db;
    CHECK(db.open(cfg).ok());
    fw::MvccTransaction tx;
    sql::QueryResult result;
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_ddl(tx, "CREATE ROW TABLE stock(id BIGINT PRIMARY KEY)").ok());
    CHECK(db.execute_dml(tx, "INSERT INTO stock VALUES (10), (20)", result).ok());
    CHECK(db.commit_transaction(tx).ok());
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_ddl(tx, "DROP TABLE stock").ok());
    CHECK(db.commit_transaction(tx).ok());
    const auto retired_lsn = db.stats().last_lsn;
    CHECK(db.close().ok());
    cfg.automatic_reclamation = true;
    CHECK(db.open(cfg).ok());
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (db.stats().last_lsn < retired_lsn + 2 && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    // The row-removal and marker-removal batches each commit to the WAL.
    CHECK(db.stats().last_lsn >= retired_lsn + 2 && db.stats().reclamation_status == UGARIT_OK);
    CHECK(db.close().ok());
}

void check_storage_kind_metadata() {
    fw::FaultFileSystem fs;
    DatabaseConfig cfg;
    cfg.data_dir = "/d3_storage_kind_metadata";
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    CHECK(Database::init_fresh(cfg).ok());

    Database db;
    CHECK(db.open(cfg).ok());
    fw::MvccTransaction tx;
    sql::QueryResult result;
    using Kind = ugarit::dbms::TableStorageKind;

    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_ddl(tx, "CREATE TABLE kind_default(id BIGINT PRIMARY KEY)").ok());
    CHECK(db.execute_ddl(tx, "CREATE ROW TABLE kind_row(id BIGINT PRIMARY KEY)").ok());
    CHECK(db.execute_ddl(tx, "CREATE COLUMN TABLE kind_column(id BIGINT PRIMARY KEY)").ok());
    Kind kind = Kind::Row;
    CHECK(db.get_table_storage_kind(tx, "kind_default", kind).ok() && kind == Kind::Column);
    CHECK(db.get_table_storage_kind(tx, "kind_row", kind).ok() && kind == Kind::Row);
    CHECK(db.get_table_storage_kind(tx, "kind_column", kind).ok() && kind == Kind::Column);

    bool found = false;
    std::vector<std::uint8_t> bytes;
    CHECK(db.store()->get(tx, "__sys/table_storage/kind_default", &found, &bytes).ok());
    CHECK(found && bytes == std::vector<std::uint8_t>({'U', 'G', 'T', 'S', 1, 1}));

    // Framework-created legacy tables have no DBMS storage record and stay ROW.
    CHECK(db.catalog()->create_table(tx, "kind_legacy",
          std::vector<fw::ColumnDef>{{"id", fw::ColumnType::INT64, false, true}}).ok());
    CHECK(db.get_table_storage_kind(tx, "kind_legacy", kind).ok() && kind == Kind::Row);
    CHECK(db.store()->get(tx, "__sys/table_storage/kind_legacy", &found, &bytes).ok() && !found);

    // Every malformed field is treated as corruption, not silently coerced.
    CHECK(db.execute_ddl(tx, "CREATE TABLE kind_corrupt(id BIGINT PRIMARY KEY)").ok());
    const std::array<std::vector<std::uint8_t>, 4> malformed{{
        { 'U', 'G', 'T', 'S', 1 },
        { 'B', 'A', 'D', '!', 1, 1 },
        { 'U', 'G', 'T', 'S', 2, 1 },
        { 'U', 'G', 'T', 'S', 1, 3 }, // 0 to 2 are known
    }};
    for (const auto &bad : malformed) {
        CHECK(db.store()->put(tx, "__sys/table_storage/kind_corrupt", bad).ok());
        CHECK(db.get_table_storage_kind(tx, "kind_corrupt", kind).code == UGARIT_ERR_CORRUPTION);
    }
    CHECK(db.store()->put(tx, "__sys/table_storage/kind_corrupt",
                          std::vector<std::uint8_t>{'U', 'G', 'T', 'S', 1, 1}).ok());
    CHECK(db.get_table_storage_kind(tx, "kind_corrupt", kind).ok() && kind == Kind::Column);
    CHECK(db.commit_transaction(tx).ok());

    // Dropping removes the old record; recreation with the opposite layout gets a fresh value.
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_ddl(tx, "DROP TABLE kind_default").ok());
    CHECK(db.store()->get(tx, "__sys/table_storage/kind_default", &found, &bytes).ok() && !found);
    CHECK(db.commit_transaction(tx).ok());
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.get_table_storage_kind(tx, "kind_default", kind).code == UGARIT_ERR_NOT_FOUND);
    CHECK(db.execute_ddl(tx, "CREATE ROW TABLE kind_default(id BIGINT PRIMARY KEY)").ok());
    CHECK(db.get_table_storage_kind(tx, "kind_default", kind).ok() && kind == Kind::Row);
    CHECK(db.commit_transaction(tx).ok());

    // Checkpoint plus close/reopen recovers both newly written and legacy defaults.
    CHECK(db.checkpoint().ok());
    CHECK(db.close().ok());
    fs.simulate_power_loss();
    CHECK(db.open(cfg).ok());
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.get_table_storage_kind(tx, "kind_default", kind).ok() && kind == Kind::Row);
    CHECK(db.get_table_storage_kind(tx, "kind_column", kind).ok() && kind == Kind::Column);
    CHECK(db.get_table_storage_kind(tx, "kind_legacy", kind).ok() && kind == Kind::Row);
    CHECK(db.execute_ddl(tx, "DROP TABLE kind_legacy").ok());
    CHECK(db.commit_transaction(tx).ok());
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.get_table_storage_kind(tx, "kind_legacy", kind).code == UGARIT_ERR_NOT_FOUND);
    CHECK(db.execute_ddl(tx, "CREATE COLUMN TABLE kind_legacy(id BIGINT PRIMARY KEY)").ok());
    CHECK(db.get_table_storage_kind(tx, "kind_legacy", kind).ok() && kind == Kind::Column);
    db.abort_transaction(tx);
    CHECK(db.close().ok());
}

void check_sql_commit_recovery() {
    for (const auto op : {fw::FaultOp::PWRITE, fw::FaultOp::FSYNC}) {
        for (const auto failure_call : {1U, 2U}) {
            fw::FaultFileSystem fs;
            DatabaseConfig cfg;
            cfg.data_dir = "/d3_commit_boundary";
            cfg.filesystem = &fs;
            cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
            CHECK(Database::init_fresh(cfg).ok());
            {
                Database db;
                CHECK(db.open(cfg).ok());
                fw::MvccTransaction tx;
                sql::QueryResult result;
                CHECK(db.begin_transaction(tx).ok());
                CHECK(db.execute_ddl(tx, "CREATE ROW TABLE accounts(id BIGINT PRIMARY KEY)").ok());
                CHECK(db.commit_transaction(tx).ok());
                CHECK(db.begin_transaction(tx).ok());
                CHECK(db.execute_dml(tx, "INSERT INTO accounts VALUES (10), (20)", result).ok());
                fs.inject_fault(op, failure_call);
                CHECK(db.commit_transaction(tx).code == UGARIT_ERR_POISONED);
                fs.clear_faults();
                fs.simulate_power_loss();
            }
            Database db;
            CHECK(db.open(cfg).ok());
            fw::MvccTransaction tx;
            sql::QueryResult result;
            CHECK(db.begin_transaction(tx).ok());
            CHECK(db.execute_dml(tx, "SELECT id FROM accounts", result).ok());
            CHECK(result.rows.empty() || result.rows.size() == 2);
            if (!result.rows.empty()) {
                CHECK(std::get<std::int64_t>(result.rows[0][0]) == 10);
                CHECK(std::get<std::int64_t>(result.rows[1][0]) == 20);
            }
            db.abort_transaction(tx);
            CHECK(db.close().ok());
        }
    }
}

} // namespace

int main() {
    fw::FaultFileSystem fs;
    DatabaseConfig cfg;
    cfg.data_dir = "/d3_sql_rows";
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    CHECK(Database::init_fresh(cfg).ok());
    check_rows(cfg);
    fs.simulate_power_loss();
    check_recovery_and_fencing(cfg);
    check_mutations(cfg);
    fs.simulate_power_loss();
    check_mutation_replay(cfg);
    check_indexes(cfg);
    fs.simulate_power_loss();
    check_index_replay_and_drop(cfg);
    check_concurrent_writes(cfg);
    fs.simulate_power_loss();
    check_concurrent_write_recovery(cfg);
    check_bounded_delete_and_drop_recovery();
    check_bounded_index_drop_recovery();
    check_checkpoint_reports_reclamation_failure();
    check_automatic_reclamation_after_reopen();
    check_storage_kind_metadata();
    check_sql_commit_recovery();
    std::cout << "D3 row execution and recovery checks passed\n";
}
