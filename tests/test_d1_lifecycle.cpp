#include "ugarit/dbms/database.hpp"

#include "ugarit/framework/crypto_openssl.h"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

using namespace ugarit::dbms;
using namespace ugarit::framework;

#define UGARIT_CHECK(cond)                                                              \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            std::cerr << "CHECK FAILED: " << #cond << " at " << __FILE__ << ":"        \
                      << __LINE__ << "\n";                                              \
            std::abort();                                                               \
        }                                                                               \
    } while (false)

namespace {

std::vector<std::uint8_t> to_bytes(std::string_view s) {
    return std::vector<std::uint8_t>(s.begin(), s.end());
}

std::string from_bytes(const std::vector<std::uint8_t> &v) {
    return std::string(v.begin(), v.end());
}

struct TempDirGuard {
    std::filesystem::path path;
    explicit TempDirGuard(const std::string &name) {
        path = std::filesystem::temp_directory_path() / name;
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::create_directories(path, ec);
    }
    ~TempDirGuard() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

void test_init_and_double_init_refusal() {
    std::cout << "[D1] test_init_and_double_init_refusal\n";

    // HostFileSystem temp directory
    TempDirGuard tmp("ugarit_d1_host_init_test");
    DatabaseConfig host_cfg{};
    host_cfg.data_dir = tmp.path.string();
    host_cfg.keystore_protection = KeyStoreProtection::FILE_0600;

    ugarit_uuid_t id1{};
    UGARIT_CHECK(Database::init_fresh(host_cfg, &id1).ok());
    const Status dup_host = Database::init_fresh(host_cfg);
    UGARIT_CHECK(dup_host.code == UGARIT_ERR_ALREADY_EXISTS);

    // FaultFileSystem
    FaultFileSystem ffs;
    DatabaseConfig ffs_cfg{};
    ffs_cfg.data_dir = "/d1_init";
    ffs_cfg.filesystem = &ffs;
    ffs_cfg.keystore_protection = KeyStoreProtection::FILE_0600;

    ugarit_uuid_t id2{};
    UGARIT_CHECK(Database::init_fresh(ffs_cfg, &id2).ok());
    const Status dup_ffs = Database::init_fresh(ffs_cfg);
    UGARIT_CHECK(dup_ffs.code == UGARIT_ERR_ALREADY_EXISTS);
}

void test_open_commit_close_reopen_and_uncommitted_discard() {
    std::cout << "[D1] test_open_commit_close_reopen_and_uncommitted_discard\n";
    FaultFileSystem ffs;
    DatabaseConfig cfg{};
    cfg.data_dir = "/d1_lifecycle";
    cfg.filesystem = &ffs;
    cfg.keystore_protection = KeyStoreProtection::FILE_0600;

    UGARIT_CHECK(Database::init_fresh(cfg).ok());

    {
        Database db;
        DatabaseOpenInfo info{};
        UGARIT_CHECK(db.open(cfg, &info, 1000ULL).ok());
        UGARIT_CHECK(db.is_open());
        UGARIT_CHECK(info.generation_id == 1ULL);
        UGARIT_CHECK(info.clean_prior_shutdown);

        MvccTransaction tx1;
        UGARIT_CHECK(db.begin_transaction(tx1).ok());
        UGARIT_CHECK(db.store()->put(tx1, "acct:alice", to_bytes("1000")).ok());
        UGARIT_CHECK(db.store()->put(tx1, "acct:bob", to_bytes("250")).ok());
        UGARIT_CHECK(db.close().code == UGARIT_ERR_WRITE_BUSY);
        UGARIT_CHECK(db.is_open() && db.stats().active_snapshots == 1U);
        UGARIT_CHECK(db.begin_transaction(tx1).code == UGARIT_ERR_INVALID_ARG);
        UGARIT_CHECK(db.commit_transaction(tx1).ok());

        // A transaction opened through the embedded store also blocks close().
        MvccTransaction tx_uncommitted;
        UGARIT_CHECK(db.store()->begin(&tx_uncommitted).ok());
        UGARIT_CHECK(db.store()->put(tx_uncommitted, "acct:ghost", to_bytes("9999")).ok());
        UGARIT_CHECK(db.close().code == UGARIT_ERR_WRITE_BUSY);
        db.abort_transaction(tx_uncommitted);

        UGARIT_CHECK(db.close().ok());
        UGARIT_CHECK(db.begin_transaction(tx_uncommitted).code == UGARIT_ERR_INVALID_ARG);
        UGARIT_CHECK(db.commit_transaction(tx_uncommitted).code == UGARIT_ERR_INVALID_ARG);
        UGARIT_CHECK(!db.is_open());
        UGARIT_CHECK(db.close().ok()); // idempotent
    }

    {
        Database db2;
        DatabaseOpenInfo info2{};
        UGARIT_CHECK(db2.open(cfg, &info2, 1010ULL).ok());
        UGARIT_CHECK(info2.clean_prior_shutdown);

        MvccTransaction rx;
        UGARIT_CHECK(db2.store()->begin(&rx).ok());
        bool found = false;
        std::vector<std::uint8_t> val;
        UGARIT_CHECK(db2.store()->get(rx, "acct:alice", &found, &val).ok() && found && from_bytes(val) == "1000");
        UGARIT_CHECK(db2.store()->get(rx, "acct:bob", &found, &val).ok() && found && from_bytes(val) == "250");
        UGARIT_CHECK(db2.store()->get(rx, "acct:ghost", &found, &val).ok() && !found);
        UGARIT_CHECK(db2.close().code == UGARIT_ERR_WRITE_BUSY);
        db2.abort_transaction(rx);
        UGARIT_CHECK(db2.close().ok());
    }
}

void test_single_instance_lock_refusal() {
    std::cout << "[D1] test_single_instance_lock_refusal\n";
    TempDirGuard tmp("ugarit_d1_lock_test");
    DatabaseConfig cfg{};
    cfg.data_dir = tmp.path.string();
    cfg.keystore_protection = KeyStoreProtection::FILE_0600;

    UGARIT_CHECK(Database::init_fresh(cfg).ok());

    Database db1;
    UGARIT_CHECK(db1.open(cfg).ok());

    Database db2;
    const Status st = db2.open(cfg);
    UGARIT_CHECK(st.code == UGARIT_ERR_WRITE_BUSY);
    UGARIT_CHECK(st.detail == StatusDetail::DATA_DIR_LOCKED);
    UGARIT_CHECK(!db2.is_open());

    UGARIT_CHECK(db1.close().ok());
    UGARIT_CHECK(db2.open(cfg).ok());
    UGARIT_CHECK(db2.close().ok());
}

void test_checkpoint_noop_leases_and_orphan_sweep() {
    std::cout << "[D1] test_checkpoint_noop_leases_and_orphan_sweep\n";
    FaultFileSystem ffs;
    DatabaseConfig cfg{};
    cfg.data_dir = "/d1_ckpt";
    cfg.filesystem = &ffs;
    cfg.keystore_protection = KeyStoreProtection::FILE_0600;
    cfg.sweep_orphans_on_open = false;

    UGARIT_CHECK(Database::init_fresh(cfg).ok());

    std::string ck1_filename;
    {
        Database db;
        UGARIT_CHECK(db.open(cfg, nullptr, 1000ULL).ok());

        for (int i = 0; i < 3; ++i) {
            MvccTransaction tx;
            UGARIT_CHECK(db.store()->begin(&tx).ok());
            UGARIT_CHECK(db.store()->put(tx, "k:" + std::to_string(i), to_bytes("v" + std::to_string(i))).ok());
            UGARIT_CHECK(db.store()->commit(tx).ok());
        }

        CheckpointResult ck1{};
        UGARIT_CHECK(db.checkpoint(&ck1, 1010ULL, false).ok());
        UGARIT_CHECK(!ck1.was_noop);
        UGARIT_CHECK(ck1.meta.generation_id == 1ULL);
        UGARIT_CHECK(ck1.meta.checkpoint_lsn > 0U);
        ck1_filename = ck1.meta.filename;
        UGARIT_CHECK(ck1_filename == CheckpointStore::format_checkpoint_filename(1ULL, ck1.meta.checkpoint_lsn));

        // Immediate re-checkpoint with no new commits is a clean no-op.
        CheckpointResult ck_noop{};
        UGARIT_CHECK(db.checkpoint(&ck_noop, 1011ULL, false).ok());
        UGARIT_CHECK(ck_noop.was_noop);
        UGARIT_CHECK(ck_noop.meta.checkpoint_lsn == ck1.meta.checkpoint_lsn);

        // Lease ck1 so the next checkpoint's sweep skips it.
        CheckpointLease lease{};
        UGARIT_CHECK(db.lease_manager().acquire_lease(
            1ULL, ck1.meta.checkpoint_lsn, ck1_filename, 1012ULL, 50ULL, &lease).ok());

        {
            MvccTransaction tx;
            UGARIT_CHECK(db.store()->begin(&tx).ok());
            UGARIT_CHECK(db.store()->put(tx, "k:3", to_bytes("v3")).ok());
            UGARIT_CHECK(db.store()->commit(tx).ok());
        }

        CheckpointResult ck2{};
        UGARIT_CHECK(db.checkpoint(&ck2, 1020ULL, true).ok());
        UGARIT_CHECK(!ck2.was_noop);
        UGARIT_CHECK(ck2.meta.checkpoint_lsn > ck1.meta.checkpoint_lsn);
        UGARIT_CHECK(!ck2.sweep.skipped_leased.empty());

        bool exists = false;
        UGARIT_CHECK(ffs.exists(cfg.data_dir + "/" + ck1_filename, &exists).ok() && exists);

        // After lease expires, sweep_orphans removes ck1 + its sidecar.
        OrphanSweepResult sweep_after{};
        UGARIT_CHECK(db.sweep_orphans(1070ULL, &sweep_after).ok());
        UGARIT_CHECK(sweep_after.removed_files.size() == 2U);
        UGARIT_CHECK(ffs.exists(cfg.data_dir + "/" + ck1_filename, &exists).ok() && !exists);

        // Tail commit after ck2.
        {
            MvccTransaction tx;
            UGARIT_CHECK(db.store()->begin(&tx).ok());
            UGARIT_CHECK(db.store()->put(tx, "k:tail", to_bytes("tail_ok")).ok());
            UGARIT_CHECK(db.store()->commit(tx).ok());
        }
        UGARIT_CHECK(db.close().ok());
    }

    // Reopen from ck2 + tail WAL.
    {
        Database db;
        DatabaseOpenInfo info{};
        UGARIT_CHECK(db.open(cfg, &info, 1080ULL).ok());
        UGARIT_CHECK(info.checkpoint_lsn > 0U);
        MvccTransaction rx;
        UGARIT_CHECK(db.store()->begin(&rx).ok());
        bool found = false;
        std::vector<std::uint8_t> val;
        UGARIT_CHECK(db.store()->get(rx, "k:0", &found, &val).ok() && found && from_bytes(val) == "v0");
        UGARIT_CHECK(db.store()->get(rx, "k:3", &found, &val).ok() && found && from_bytes(val) == "v3");
        UGARIT_CHECK(db.store()->get(rx, "k:tail", &found, &val).ok() && found && from_bytes(val) == "tail_ok");
        db.abort_transaction(rx);
        UGARIT_CHECK(db.close().ok());
    }
}

void test_online_backup_kek_fail_closed_key_rotation_and_restore() {
    std::cout << "[D1] test_online_backup_kek_fail_closed_key_rotation_and_restore\n";
    FaultFileSystem ffs;
    DatabaseConfig src_cfg{};
    src_cfg.data_dir = "/d1_bkp_src";
    src_cfg.filesystem = &ffs;
    src_cfg.keystore_protection = KeyStoreProtection::FILE_0600;
    src_cfg.wal_config.wal_segment_size_bytes = 512ULL;

    const std::string bkp_dir = "/d1_bkp_bundle";
    const std::string dst_dir = "/d1_bkp_dst";
    UGARIT_CHECK(Database::init_fresh(src_cfg).ok());

    PassphraseKeyProvider kek("StrongD1Passphrase-Backup!", UGARIT_PBKDF2_MIN_ITERATIONS);

    {
        Database db;
        UGARIT_CHECK(db.open(src_cfg, nullptr, 2000ULL).ok());

        // Create a catalog table + rows.
        {
            MvccTransaction tx;
            UGARIT_CHECK(db.store()->begin(&tx).ok());
            UGARIT_CHECK(db.catalog()->create_table(
                tx,
                "accounts",
                {
                    {"id", ColumnType::INT64, false, true},
                    {"owner", ColumnType::TEXT, false, false},
                }).ok());
            UGARIT_CHECK(db.store()->put(tx, "row:accounts:1", to_bytes("alice")).ok());
            UGARIT_CHECK(db.store()->commit(tx).ok());
        }

        // Checkpoint before rotation.
        CheckpointResult ck{};
        UGARIT_CHECK(db.checkpoint(&ck, 2010ULL, true).ok());

        // Fail closed when KEK provider is missing.
        BackupManifest bm{};
        const Status no_kek = db.create_backup(bkp_dir, nullptr, "kek-1", BackupOptions{2020ULL}, &bm);
        UGARIT_CHECK(!no_kek.ok() && no_kek.detail == StatusDetail::KEK_UNAVAILABLE);

        // Rotate WAL key and write post-rotation data.
        std::uint32_t new_kid = 0;
        UGARIT_CHECK(db.rotate_wal_key(&new_kid).ok());
        UGARIT_CHECK(new_kid == 2U);

        {
            MvccTransaction tx;
            UGARIT_CHECK(db.store()->begin(&tx).ok());
            UGARIT_CHECK(db.store()->put(tx, "row:accounts:2", to_bytes("bob")).ok());
            UGARIT_CHECK(db.store()->commit(tx).ok());
        }

        // Online backup succeeds and releases its checkpoint lease on return.
        UGARIT_CHECK(db.create_backup(bkp_dir, &kek, "kek-1", BackupOptions{2030ULL}, &bm).ok());
        UGARIT_CHECK(bm.checkpoint_lsn == ck.meta.checkpoint_lsn);
        UGARIT_CHECK(bm.wrapped_keys.size() >= 2U);
        UGARIT_CHECK(db.lease_manager().active_leases(2030ULL).empty());

        // Restore into a live locked data_dir must refuse with DATA_DIR_LOCKED.
        RestoreOptions ropts{};
        ropts.now_epoch_s = 2040ULL;
        ropts.keystore_protection = KeyStoreProtection::FILE_0600;
        RestoreResult locked_res{};
        const Status locked_st = Database::restore_from_backup(
            &ffs, bkp_dir, src_cfg.data_dir, &kek, ropts, &locked_res);
        UGARIT_CHECK(locked_st.code == UGARIT_ERR_WRITE_BUSY);
        UGARIT_CHECK(locked_st.detail == StatusDetail::DATA_DIR_LOCKED);

        UGARIT_CHECK(db.close().ok());
    }

    // Restore into dst_dir bumps generation_id from 1 to 2.
    RestoreOptions ropts{};
    ropts.now_epoch_s = 2050ULL;
    ropts.keystore_protection = KeyStoreProtection::FILE_0600;
    RestoreResult rres{};
    UGARIT_CHECK(Database::restore_from_backup(&ffs, bkp_dir, dst_dir, &kek, ropts, &rres).ok());
    UGARIT_CHECK(rres.new_generation_id == 2ULL);

    DatabaseConfig dst_cfg{};
    dst_cfg.data_dir = dst_dir;
    dst_cfg.filesystem = &ffs;
    dst_cfg.keystore_protection = KeyStoreProtection::FILE_0600;

    Database restored_db;
    DatabaseOpenInfo rinfo{};
    UGARIT_CHECK(restored_db.open(dst_cfg, &rinfo, 2060ULL).ok());
    UGARIT_CHECK(rinfo.generation_id == 2ULL);
    UGARIT_CHECK(restored_db.stats().generation_id == 2ULL);

    MvccTransaction rx;
    UGARIT_CHECK(restored_db.store()->begin(&rx).ok());
    TableSchema schema{};
    UGARIT_CHECK(restored_db.catalog()->get_table(rx, "accounts", &schema).ok());
    UGARIT_CHECK(schema.name == "accounts");
    bool found = false;
    std::vector<std::uint8_t> val;
    UGARIT_CHECK(restored_db.store()->get(rx, "row:accounts:1", &found, &val).ok() && found && from_bytes(val) == "alice");
    UGARIT_CHECK(restored_db.store()->get(rx, "row:accounts:2", &found, &val).ok() && found && from_bytes(val) == "bob");
    restored_db.abort_transaction(rx);
    UGARIT_CHECK(restored_db.close().ok());
}

} // namespace

int main() {
    test_init_and_double_init_refusal();
    test_open_commit_close_reopen_and_uncommitted_discard();
    test_single_instance_lock_refusal();
    test_checkpoint_noop_leases_and_orphan_sweep();
    test_online_backup_kek_fail_closed_key_rotation_and_restore();
    std::cout << "ALL D1 LIFECYCLE TESTS PASSED\n";
    return 0;
}
