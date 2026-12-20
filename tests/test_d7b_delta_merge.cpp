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

void check_main_delta_merge_and_limit_zero() {
    fw::FaultFileSystem fs;
    const auto cfg = make_fault_config(fs, "/d7b_merge_lifecycle");
    CHECK(Database::init_fresh(cfg).ok());

    Database db;
    CHECK(db.open(cfg).ok());

    fw::MvccTransaction tx;
    sql::QueryResult res;
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_ddl(tx, "CREATE COLUMN TABLE items (id BIGINT PRIMARY KEY, tag TEXT, qty BIGINT)").ok());
    CHECK(db.execute_ddl(tx, "CREATE INDEX idx_tag ON items(tag)").ok());
    CHECK(db.execute_dml(tx, "INSERT INTO items VALUES (1, 'alpha', 10), (2, 'beta', 20), (3, 'alpha', 30)", res).ok());
    // LIMIT 0 must return 0 rows even when matching rows exist.
    CHECK(db.execute_dml(tx, "SELECT id FROM items LIMIT 0", res).ok() && res.rows.empty());
    CHECK(db.commit_transaction(tx).ok());

    const auto tid = table_id_of(db, "items");
    const std::string tid_s = std::to_string(tid);

    // First merge: delta -> UGCM gen 1, delta cleared.
    CHECK(db.merge_column_table("items").ok());
    CHECK(db.begin_transaction(tx).ok());
    bool found = false;
    std::vector<std::uint8_t> bytes;
    CHECK(db.store()->get(tx, "__colmeta/" + tid_s + "/active", &found, &bytes).ok() && found);
    CHECK(bytes.size() == 13 && bytes[0] == 'U' && bytes[1] == 'G' && bytes[2] == 'C' && bytes[3] == 'G');
    CHECK(db.store()->get(tx, "__colmain/" + tid_s + "/1", &found, &bytes).ok() && found);
    std::vector<fw::MvccRow> entries;
    CHECK(db.store()->scan_prefix(tx, "__coldelta/" + tid_s + "/", &entries).ok() && entries.empty());
    CHECK(db.execute_dml(tx, "SELECT id, tag, qty FROM items WHERE tag = 'alpha'", res).ok());
    CHECK(res.rows.size() == 2);
    db.abort_transaction(tx);

    // Post-merge delta mutations: update main row 1, delete main row 2, insert delta row 4.
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_dml(tx, "UPDATE items SET qty = 15 WHERE id = 1", res).ok() && res.affected_rows == 1);
    CHECK(db.execute_dml(tx, "DELETE FROM items WHERE id = 2", res).ok() && res.affected_rows == 1);
    CHECK(db.execute_dml(tx, "INSERT INTO items VALUES (4, 'gamma', 40)", res).ok());
    CHECK(db.execute_dml(tx, "SELECT id, qty FROM items LIMIT 2 OFFSET 1", res).ok() && res.rows.size() == 2);
    CHECK(db.commit_transaction(tx).ok());

    // Second merge: gen 2 active, gen 1 retired, deleted row 2's __colexist removed.
    CHECK(db.merge_column_table("items").ok());
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.store()->get(tx, "__colmain/" + tid_s + "/1", &found, &bytes).ok() && !found);
    CHECK(db.store()->get(tx, "__colmain/" + tid_s + "/2", &found, &bytes).ok() && found);
    CHECK(db.store()->scan_prefix(tx, "__coldelta/" + tid_s + "/", &entries).ok() && entries.empty());
    CHECK(db.store()->scan_prefix(tx, "__colexist/" + tid_s + "/", &entries).ok() && entries.size() == 3);
    CHECK(db.execute_dml(tx, "SELECT id, tag, qty FROM items", res).ok() && res.rows.size() == 3);
    CHECK(std::get<std::int64_t>(res.rows[0][0]) == 1 && std::get<std::int64_t>(res.rows[0][2]) == 15);
    CHECK(std::get<std::int64_t>(res.rows[1][0]) == 3 && std::get<std::int64_t>(res.rows[1][2]) == 30);
    CHECK(std::get<std::int64_t>(res.rows[2][0]) == 4 && std::get<std::int64_t>(res.rows[2][2]) == 40);
    db.abort_transaction(tx);
    CHECK(db.close().ok());
}

void check_snapshot_isolation_and_errors() {
    fw::FaultFileSystem fs;
    const auto cfg = make_fault_config(fs, "/d7b_snapshot_errors");
    CHECK(Database::init_fresh(cfg).ok());

    Database db;
    CHECK(db.open(cfg).ok());

    fw::MvccTransaction tx;
    sql::QueryResult res;
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_ddl(tx, "CREATE ROW TABLE legacy_row (id BIGINT PRIMARY KEY)").ok());
    CHECK(db.execute_ddl(tx, "CREATE COLUMN TABLE col_snap (id BIGINT PRIMARY KEY, val BIGINT)").ok());
    CHECK(db.execute_dml(tx, "INSERT INTO col_snap VALUES (1, 100), (2, 200)", res).ok());
    CHECK(db.commit_transaction(tx).ok());

    CHECK(db.merge_column_table("legacy_row").code == UGARIT_ERR_INVALID_ARG);
    CHECK(db.merge_column_table("no_such_table").code == UGARIT_ERR_NOT_FOUND);
    CHECK(db.merge_column_table("col_snap").ok());

    // Open snapshot after gen 1 merge, then mutate and merge to gen 2.
    fw::MvccTransaction snap;
    CHECK(db.begin_transaction(snap).ok());
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_dml(tx, "UPDATE col_snap SET val = 999 WHERE id = 1", res).ok());
    CHECK(db.execute_dml(tx, "DELETE FROM col_snap WHERE id = 2", res).ok());
    CHECK(db.execute_dml(tx, "INSERT INTO col_snap VALUES (3, 300)", res).ok());
    CHECK(db.commit_transaction(tx).ok());
    CHECK(db.merge_column_table("col_snap").ok());

    // Pre-merge snapshot still sees gen 1 intact.
    CHECK(db.execute_dml(snap, "SELECT id, val FROM col_snap", res).ok() && res.rows.size() == 2);
    CHECK(std::get<std::int64_t>(res.rows[0][1]) == 100);
    CHECK(std::get<std::int64_t>(res.rows[1][1]) == 200);
    db.abort_transaction(snap);

    // Fresh tx sees gen 2.
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_dml(tx, "SELECT id, val FROM col_snap", res).ok() && res.rows.size() == 2);
    CHECK(std::get<std::int64_t>(res.rows[0][0]) == 1 && std::get<std::int64_t>(res.rows[0][1]) == 999);
    CHECK(std::get<std::int64_t>(res.rows[1][0]) == 3 && std::get<std::int64_t>(res.rows[1][1]) == 300);
    db.abort_transaction(tx);
    CHECK(db.close().ok());
}

void check_corruption_and_reclamation() {
    fw::FaultFileSystem fs;
    const auto cfg = make_fault_config(fs, "/d7b_corrupt_reclaim");
    CHECK(Database::init_fresh(cfg).ok());

    Database db;
    CHECK(db.open(cfg).ok());

    fw::MvccTransaction tx;
    sql::QueryResult res;
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_ddl(tx, "CREATE COLUMN TABLE unmerged (id BIGINT PRIMARY KEY, v BIGINT)").ok());
    CHECK(db.execute_dml(tx, "INSERT INTO unmerged VALUES (1, 10)", res).ok());
    CHECK(db.commit_transaction(tx).ok());

    // Corrupt a pre-merge delta row: must fail with UGARIT_ERR_CORRUPTION.
    const auto unmerged_id = std::to_string(table_id_of(db, "unmerged"));
    std::vector<fw::MvccRow> entries;
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.store()->scan_prefix(tx, "__coldelta/" + unmerged_id + "/", &entries).ok() && entries.size() == 1);
    CHECK(db.store()->put(tx, entries[0].key, std::vector<std::uint8_t>{'B', 'A', 'D', '!', 1}).ok());
    CHECK(db.execute_dml(tx, "SELECT id FROM unmerged", res).code == UGARIT_ERR_CORRUPTION);
    db.abort_transaction(tx);

    // Merged segment + metadata corruption checks.
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_ddl(tx, "CREATE COLUMN TABLE merged (id BIGINT PRIMARY KEY, v BIGINT)").ok());
    CHECK(db.execute_dml(tx, "INSERT INTO merged VALUES (1, 42)", res).ok());
    CHECK(db.commit_transaction(tx).ok());
    CHECK(db.merge_column_table("merged").ok());

    const auto merged_id = std::to_string(table_id_of(db, "merged"));
    CHECK(db.begin_transaction(tx).ok());
    bool found = false;
    std::vector<std::uint8_t> seg;
    CHECK(db.store()->get(tx, "__colmain/" + merged_id + "/1", &found, &seg).ok() && found);
    seg.back() ^= 0xFFU;
    CHECK(db.store()->put(tx, "__colmain/" + merged_id + "/1", seg).ok());
    CHECK(db.execute_dml(tx, "SELECT id FROM merged", res).code == UGARIT_ERR_CORRUPTION);
    db.abort_transaction(tx);

    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.store()->put(tx, "__colmeta/" + merged_id + "/active", std::vector<std::uint8_t>{'B', 'A', 'D'}).ok());
    CHECK(db.execute_dml(tx, "SELECT id FROM merged", res).code == UGARIT_ERR_CORRUPTION);
    db.abort_transaction(tx);

    // DROP TABLE + reclaim cleans up all main, meta, delta, exist, pk, and index keys.
    CHECK(db.begin_transaction(tx).ok());
    CHECK(db.execute_dml(tx, "INSERT INTO merged VALUES (2, 84)", res).ok());
    CHECK(db.execute_ddl(tx, "DROP TABLE merged").ok());
    CHECK(db.commit_transaction(tx).ok());
    std::size_t batches = 0;
    CHECK(db.reclaim_dropped_tables(32, &batches).ok());
    CHECK(db.begin_transaction(tx).ok());
    for (const char *pfx : {"__colmain/", "__colmeta/", "__coldelta/", "__colexist/", "__colpk/", "__colidx/"}) {
        CHECK(db.store()->scan_prefix(tx, std::string(pfx) + merged_id + "/", &entries).ok() && entries.empty());
    }
    db.abort_transaction(tx);
    CHECK(db.close().ok());
}

void check_checkpoint_and_power_loss_recovery() {
    fw::FaultFileSystem fs;
    const auto cfg = make_fault_config(fs, "/d7b_recovery");
    CHECK(Database::init_fresh(cfg).ok());

    {
        Database db;
        CHECK(db.open(cfg).ok());
        fw::MvccTransaction tx;
        sql::QueryResult res;
        CHECK(db.begin_transaction(tx).ok());
        CHECK(db.execute_ddl(tx, "CREATE COLUMN TABLE events (id BIGINT PRIMARY KEY, label TEXT)").ok());
        CHECK(db.execute_dml(tx, "INSERT INTO events VALUES (1, 'boot'), (2, 'sync')", res).ok());
        CHECK(db.commit_transaction(tx).ok());

        CHECK(db.merge_column_table("events").ok());

        CHECK(db.begin_transaction(tx).ok());
        CHECK(db.execute_dml(tx, "UPDATE events SET label = 'synced' WHERE id = 2", res).ok());
        CHECK(db.execute_dml(tx, "DELETE FROM events WHERE id = 1", res).ok());
        CHECK(db.execute_dml(tx, "INSERT INTO events VALUES (3, 'ready')", res).ok());
        CHECK(db.commit_transaction(tx).ok());
        CHECK(db.checkpoint().ok());
        CHECK(db.close().ok());
    }

    fs.simulate_power_loss();

    Database reopened;
    CHECK(reopened.open(cfg).ok());
    fw::MvccTransaction tx;
    sql::QueryResult res;
    CHECK(reopened.begin_transaction(tx).ok());
    CHECK(reopened.execute_dml(tx, "SELECT id, label FROM events", res).ok() && res.rows.size() == 2);
    CHECK(std::get<std::int64_t>(res.rows[0][0]) == 2 && std::get<std::string>(res.rows[0][1]) == "synced");
    CHECK(std::get<std::int64_t>(res.rows[1][0]) == 3 && std::get<std::string>(res.rows[1][1]) == "ready");
    reopened.abort_transaction(tx);
    CHECK(reopened.close().ok());
}

} // namespace

int main() {
    check_main_delta_merge_and_limit_zero();
    check_snapshot_isolation_and_errors();
    check_corruption_and_reclamation();
    check_checkpoint_and_power_loss_recovery();
    std::cout << "D7b delta merge and recovery checks passed\n";
    return 0;
}
