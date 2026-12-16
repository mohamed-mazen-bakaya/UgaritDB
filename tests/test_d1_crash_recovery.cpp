#include "ugarit/dbms/database.hpp"

#include <cstdlib>
#include <iostream>
#include <string>
#include <thread>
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

void test_power_loss_recovers_acked_commits_only() {
    std::cout << "[D1] test_power_loss_recovers_acked_commits_only\n";
    FaultFileSystem ffs;
    DatabaseConfig cfg{};
    cfg.data_dir = "/d1_crash_acked";
    cfg.filesystem = &ffs;
    cfg.keystore_protection = KeyStoreProtection::FILE_0600;

    UGARIT_CHECK(Database::init_fresh(cfg).ok());

    {
        Database db;
        UGARIT_CHECK(db.open(cfg, nullptr, 1000ULL).ok());

        for (int i = 0; i < 5; ++i) {
            MvccTransaction tx;
            UGARIT_CHECK(db.store()->begin(&tx).ok());
            UGARIT_CHECK(db.store()->put(tx, "ack:" + std::to_string(i), to_bytes("ok:" + std::to_string(i))).ok());
            UGARIT_CHECK(db.store()->commit(tx).ok());
        }

        // Simulate abrupt power loss without clean_shutdown().
        ffs.simulate_power_loss();
    }

    Database db_rec;
    DatabaseOpenInfo info{};
    UGARIT_CHECK(db_rec.open(cfg, &info, 1010ULL).ok());
    UGARIT_CHECK(!info.clean_prior_shutdown);

    MvccTransaction rx;
    UGARIT_CHECK(db_rec.store()->begin(&rx).ok());
    for (int i = 0; i < 5; ++i) {
        bool found = false;
        std::vector<std::uint8_t> val;
        UGARIT_CHECK(db_rec.store()->get(rx, "ack:" + std::to_string(i), &found, &val).ok());
        UGARIT_CHECK(found && from_bytes(val) == "ok:" + std::to_string(i));
    }
    db_rec.abort_transaction(rx);
    UGARIT_CHECK(db_rec.close().ok());
}

void test_power_loss_after_checkpoint_and_tail_commits() {
    std::cout << "[D1] test_power_loss_after_checkpoint_and_tail_commits\n";
    FaultFileSystem ffs;
    DatabaseConfig cfg{};
    cfg.data_dir = "/d1_crash_ckpt_tail";
    cfg.filesystem = &ffs;
    cfg.keystore_protection = KeyStoreProtection::FILE_0600;

    UGARIT_CHECK(Database::init_fresh(cfg).ok());

    std::uint64_t expected_ckpt_lsn = 0;
    {
        Database db;
        UGARIT_CHECK(db.open(cfg, nullptr, 1000ULL).ok());

        for (int i = 0; i < 4; ++i) {
            MvccTransaction tx;
            UGARIT_CHECK(db.store()->begin(&tx).ok());
            UGARIT_CHECK(db.store()->put(tx, "pre:" + std::to_string(i), to_bytes("p" + std::to_string(i))).ok());
            UGARIT_CHECK(db.store()->commit(tx).ok());
        }

        CheckpointResult ck{};
        UGARIT_CHECK(db.checkpoint(&ck, 1005ULL, true).ok());
        expected_ckpt_lsn = ck.meta.checkpoint_lsn;
        UGARIT_CHECK(expected_ckpt_lsn > 0U);

        for (int i = 0; i < 3; ++i) {
            MvccTransaction tx;
            UGARIT_CHECK(db.store()->begin(&tx).ok());
            UGARIT_CHECK(db.store()->put(tx, "post:" + std::to_string(i), to_bytes("t" + std::to_string(i))).ok());
            UGARIT_CHECK(db.store()->commit(tx).ok());
        }

        ffs.simulate_power_loss();
    }

    Database db_rec;
    DatabaseOpenInfo info{};
    UGARIT_CHECK(db_rec.open(cfg, &info, 1020ULL).ok());
    UGARIT_CHECK(info.checkpoint_lsn == expected_ckpt_lsn);

    MvccTransaction rx;
    UGARIT_CHECK(db_rec.store()->begin(&rx).ok());
    for (int i = 0; i < 4; ++i) {
        bool found = false;
        std::vector<std::uint8_t> val;
        UGARIT_CHECK(db_rec.store()->get(rx, "pre:" + std::to_string(i), &found, &val).ok());
        UGARIT_CHECK(found && from_bytes(val) == "p" + std::to_string(i));
    }
    for (int i = 0; i < 3; ++i) {
        bool found = false;
        std::vector<std::uint8_t> val;
        UGARIT_CHECK(db_rec.store()->get(rx, "post:" + std::to_string(i), &found, &val).ok());
        UGARIT_CHECK(found && from_bytes(val) == "t" + std::to_string(i));
    }
    db_rec.abort_transaction(rx);
    UGARIT_CHECK(db_rec.close().ok());
}

void test_corrupt_checkpoint_fails_closed_and_releases_lock() {
    std::cout << "[D1] test_corrupt_checkpoint_fails_closed_and_releases_lock\n";
    FaultFileSystem ffs;
    DatabaseConfig cfg{};
    cfg.data_dir = "/d1_corrupt_ckpt";
    cfg.filesystem = &ffs;
    cfg.keystore_protection = KeyStoreProtection::FILE_0600;

    UGARIT_CHECK(Database::init_fresh(cfg).ok());

    std::string ck_path;
    {
        Database db;
        UGARIT_CHECK(db.open(cfg, nullptr, 1000ULL).ok());

        MvccTransaction tx;
        UGARIT_CHECK(db.store()->begin(&tx).ok());
        UGARIT_CHECK(db.store()->put(tx, "k", to_bytes("v")).ok());
        UGARIT_CHECK(db.store()->commit(tx).ok());

        CheckpointResult ck{};
        UGARIT_CHECK(db.checkpoint(&ck, 1005ULL, true).ok());
        ck_path = cfg.data_dir + "/" + ck.meta.filename;
        UGARIT_CHECK(db.close().ok());
    }

    // Flip 1 byte in the checkpoint payload.
    {
        std::unique_ptr<FileHandle> fh;
        UGARIT_CHECK(ffs.open(ck_path, OpenOptions{.read = true, .write = true}, &fh).ok());
        std::uint8_t byte0 = 0;
        std::size_t got = 0;
        UGARIT_CHECK(fh->pread(0ULL, &byte0, 1U, &got).ok() && got == 1U);
        byte0 ^= 0xFFU;
        UGARIT_CHECK(fh->pwrite(0ULL, &byte0, 1U).ok());
        UGARIT_CHECK(fh->fsync().ok());
        UGARIT_CHECK(fh->close().ok());
    }

    Database db_fail1;
    const Status st1 = db_fail1.open(cfg, nullptr, 1010ULL);
    UGARIT_CHECK(st1.code == UGARIT_ERR_CORRUPTION);
    UGARIT_CHECK(!db_fail1.is_open());

    // Subsequent open() must also return CORRUPTION, NOT WRITE_BUSY / DATA_DIR_LOCKED.
    Database db_fail2;
    const Status st2 = db_fail2.open(cfg, nullptr, 1011ULL);
    UGARIT_CHECK(st2.code == UGARIT_ERR_CORRUPTION);
    UGARIT_CHECK(st2.detail != StatusDetail::DATA_DIR_LOCKED);
}

void test_concurrent_writer_and_checkpoint_crash_consistency() {
    std::cout << "[D1] test_concurrent_writer_and_checkpoint_crash_consistency\n";
    FaultFileSystem ffs;
    DatabaseConfig cfg{};
    cfg.data_dir = "/d1_concurrent_ckpt";
    cfg.filesystem = &ffs;
    cfg.keystore_protection = KeyStoreProtection::FILE_0600;

    UGARIT_CHECK(Database::init_fresh(cfg).ok());

    {
        Database db;
        UGARIT_CHECK(db.open(cfg, nullptr, 3000ULL).ok());

        constexpr int kCommits = 100;
        std::thread writer([&]() {
            for (int i = 0; i < kCommits; ++i) {
                MvccTransaction tx;
                UGARIT_CHECK(db.store()->begin(&tx).ok());
                UGARIT_CHECK(db.store()->put(
                    tx,
                    "row:" + std::to_string(i),
                    to_bytes("val:" + std::to_string(i))).ok());
                UGARIT_CHECK(db.store()->commit(tx).ok());
            }
        });

        for (int c = 0; c < 6; ++c) {
            CheckpointResult ck{};
            UGARIT_CHECK(db.checkpoint(&ck, 3001ULL + static_cast<std::uint64_t>(c), true).ok());
        }
        writer.join();

        ffs.simulate_power_loss();
    }

    Database db_rec;
    UGARIT_CHECK(db_rec.open(cfg, nullptr, 3020ULL).ok());
    MvccTransaction rx;
    UGARIT_CHECK(db_rec.store()->begin(&rx).ok());
    for (int i = 0; i < 100; ++i) {
        bool found = false;
        std::vector<std::uint8_t> val;
        UGARIT_CHECK(db_rec.store()->get(rx, "row:" + std::to_string(i), &found, &val).ok());
        UGARIT_CHECK(found && from_bytes(val) == "val:" + std::to_string(i));
    }
    db_rec.abort_transaction(rx);
    UGARIT_CHECK(db_rec.close().ok());
}

void test_interrupted_restore_to_fresh_dir_recovers_via_database_open() {
    std::cout << "[D1] test_interrupted_restore_to_fresh_dir_recovers_via_database_open\n";
    PassphraseKeyProvider kek("Strong-D1-Restore-Interrupt!", UGARIT_PBKDF2_MIN_ITERATIONS);

    auto setup_backup = [&](FaultFileSystem &ffs, const std::string &src_dir, const std::string &bkp_dir) {
        DatabaseConfig src_cfg{};
        src_cfg.data_dir = src_dir;
        src_cfg.filesystem = &ffs;
        src_cfg.keystore_protection = KeyStoreProtection::FILE_0600;
        UGARIT_CHECK(Database::init_fresh(src_cfg).ok());

        Database db;
        UGARIT_CHECK(db.open(src_cfg, nullptr, 4000ULL).ok());
        {
            MvccTransaction tx;
            UGARIT_CHECK(db.store()->begin(&tx).ok());
            UGARIT_CHECK(db.catalog()->create_table(
                tx,
                "items",
                {{"id", ColumnType::INT64, false, true}, {"name", ColumnType::TEXT, false, false}}).ok());
            UGARIT_CHECK(db.store()->put(tx, "item:1", to_bytes("alpha")).ok());
            UGARIT_CHECK(db.store()->put(tx, "item:2", to_bytes("beta")).ok());
            UGARIT_CHECK(db.store()->put(tx, "item:3", to_bytes("gamma")).ok());
            UGARIT_CHECK(db.store()->commit(tx).ok());
        }
        CheckpointResult ck{};
        UGARIT_CHECK(db.checkpoint(&ck, 4005ULL, true).ok());
        UGARIT_CHECK(db.create_backup(bkp_dir, &kek, "kek-d1", BackupOptions{4010ULL}, nullptr).ok());
        UGARIT_CHECK(db.close().ok());
    };

    std::uint64_t replace_count = 0;
    {
        FaultFileSystem ffs;
        setup_backup(ffs, "/ir_src", "/ir_bkp");
        const std::uint64_t before = ffs.metrics().atomic_replace_count;
        RestoreOptions ropts{};
        ropts.now_epoch_s = 4020ULL;
        ropts.keystore_protection = KeyStoreProtection::FILE_0600;
        RestoreResult rres{};
        UGARIT_CHECK(Database::restore_from_backup(&ffs, "/ir_bkp", "/ir_tgt", &kek, ropts, &rres).ok());
        replace_count = ffs.metrics().atomic_replace_count - before;
        UGARIT_CHECK(replace_count >= 5ULL);
    }

    int post_manifest_no_ks = 0;
    for (std::uint64_t k = 1; k <= replace_count; ++k) {
        FaultFileSystem ffs;
        setup_backup(ffs, "/ir_src", "/ir_bkp");
        ffs.inject_fault(FaultOp::ATOMIC_REPLACE, k, UGARIT_ERR_IO, true);

        RestoreOptions ropts{};
        ropts.now_epoch_s = 4020ULL;
        ropts.keystore_protection = KeyStoreProtection::FILE_0600;
        RestoreResult rres{};
        const Status rst = Database::restore_from_backup(&ffs, "/ir_bkp", "/ir_tgt", &kek, ropts, &rres);
        UGARIT_CHECK(!rst.ok());

        ffs.clear_faults();
        ffs.simulate_power_loss();

        bool has_manifest = false;
        bool has_ks = false;
        (void)ffs.exists("/ir_tgt/manifest.json", &has_manifest);
        (void)ffs.exists("/ir_tgt/keystore.dat", &has_ks);

        DatabaseConfig tgt_cfg{};
        tgt_cfg.data_dir = "/ir_tgt";
        tgt_cfg.filesystem = &ffs;
        tgt_cfg.keystore_protection = KeyStoreProtection::FILE_0600;

        if (!has_manifest) {
            Database db_pre;
            const Status ost = db_pre.open(tgt_cfg, nullptr, 4030ULL);
            UGARIT_CHECK(!ost.ok());
            // Ensure lock was released on failed open.
            Database db_pre2;
            const Status ost2 = db_pre2.open(tgt_cfg, nullptr, 4031ULL);
            UGARIT_CHECK(ost2.detail != StatusDetail::DATA_DIR_LOCKED);
            continue;
        }

        if (!has_ks) {
            ++post_manifest_no_ks;
        }

        Database db_post;
        DatabaseOpenInfo info{};
        UGARIT_CHECK(db_post.open(tgt_cfg, &info, 4030ULL).ok());
        UGARIT_CHECK(info.generation_id == 2ULL);

        MvccTransaction rx;
        UGARIT_CHECK(db_post.store()->begin(&rx).ok());
        TableSchema schema{};
        UGARIT_CHECK(db_post.catalog()->get_table(rx, "items", &schema).ok());
        bool found = false;
        std::vector<std::uint8_t> val;
        UGARIT_CHECK(db_post.store()->get(rx, "item:1", &found, &val).ok() && found && from_bytes(val) == "alpha");
        UGARIT_CHECK(db_post.store()->get(rx, "item:2", &found, &val).ok() && found && from_bytes(val) == "beta");
        UGARIT_CHECK(db_post.store()->get(rx, "item:3", &found, &val).ok() && found && from_bytes(val) == "gamma");
        db_post.abort_transaction(rx);
        UGARIT_CHECK(db_post.close().ok());
    }
    UGARIT_CHECK(post_manifest_no_ks >= 4);
}

} // namespace

int main() {
    test_power_loss_recovers_acked_commits_only();
    test_power_loss_after_checkpoint_and_tail_commits();
    test_corrupt_checkpoint_fails_closed_and_releases_lock();
    test_concurrent_writer_and_checkpoint_crash_consistency();
    test_interrupted_restore_to_fresh_dir_recovers_via_database_open();
    std::cout << "ALL D1 CRASH RECOVERY TESTS PASSED\n";
    return 0;
}
