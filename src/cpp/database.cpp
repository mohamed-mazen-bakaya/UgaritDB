#include "ugarit/dbms/database.hpp"

#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/auth.hpp"

#include <chrono>
#include <condition_variable>
#include <system_error>
#include <utility>
#include <vector>

namespace ugarit::dbms {

namespace {

std::uint64_t resolve_epoch_s(std::uint64_t now_epoch_s) noexcept {
    if (now_epoch_s != 0U) {
        return now_epoch_s;
    }
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    const auto secs = std::chrono::duration_cast<std::chrono::seconds>(now).count();
    return secs > 0 ? static_cast<std::uint64_t>(secs) : 1ULL;
}

class LeaseGuard {
public:
    LeaseGuard(framework::CheckpointLeaseManager *mgr, std::uint64_t lease_id) noexcept
        : mgr_(mgr), lease_id_(lease_id) {}
    ~LeaseGuard() {
        if (mgr_ != nullptr && lease_id_ != 0U) {
            (void)mgr_->release_lease(lease_id_);
        }
    }
    LeaseGuard(const LeaseGuard &) = delete;
    LeaseGuard &operator=(const LeaseGuard &) = delete;

private:
    framework::CheckpointLeaseManager *mgr_;
    std::uint64_t lease_id_;
};

} // namespace

Database::~Database() {
    std::lock_guard lk(lifecycle_mu_);
    reset_components_locked();
}

void Database::reset_components_locked() noexcept {
    if (reclamation_worker_.joinable()) {
        reclamation_worker_.request_stop();
        reclamation_worker_.join();
    }
    reclamation_status_ = UGARIT_OK;
    session_scope_.reset();
    provisioning_.reset();
    last_audit_seq_ = 0;
    sequences_.clear();
    sequences_dirty_ = false;
    if (store_) {
        store_->attach_wal(nullptr);
    }
    catalog_.reset();
    store_.reset();
    wal_.reset();
    ks_.reset();
    fs_ = nullptr;
    owned_fs_.reset();
    data_dir_.clear();
    open_ = false;
}

framework::Status Database::init_fresh(
    const DatabaseConfig &cfg,
    ugarit_uuid_t *out_uuid,
    const ugarit_uuid_t *explicit_uuid) {
    if (cfg.data_dir.empty()) {
        return framework::Status::Error(
            UGARIT_ERR_INVALID_ARG,
            framework::StatusDetail::NONE,
            "DatabaseConfig::data_dir must not be empty");
    }

    framework::HostFileSystem local_fs;
    framework::FileSystem *fs = cfg.filesystem != nullptr ? cfg.filesystem : &local_fs;

    framework::Status st = fs->create_directories(cfg.data_dir);
    if (!st.ok()) {
        return st;
    }

    ugarit_uuid_t db_uuid{};
    if (explicit_uuid != nullptr) {
        db_uuid = *explicit_uuid;
    } else if (ugarit_crypto_random_bytes(db_uuid.bytes, sizeof(db_uuid.bytes)) != UGARIT_OK) {
        return framework::Status::Error(
            UGARIT_ERR_IO,
            framework::StatusDetail::NONE,
            "CSPRNG failed generating database UUID");
    }

    framework::LocalKeyStore ks(fs, cfg.data_dir, cfg.keystore_protection);
    st = framework::WalEngine::init_fresh(fs, &ks, cfg.data_dir, db_uuid, cfg.wal_config);
    if (!st.ok()) {
        return st;
    }

    if (out_uuid != nullptr) {
        *out_uuid = db_uuid;
    }
    return framework::Status::Ok();
}

framework::Status Database::restore_from_backup(
    framework::FileSystem *fs,
    const std::string &backup_dir,
    const std::string &target_data_dir,
    framework::KeyProvider *kek_provider,
    const framework::RestoreOptions &opts,
    framework::RestoreResult *out_result) {
    framework::HostFileSystem local_fs;
    framework::FileSystem *effective_fs = fs != nullptr ? fs : &local_fs;
    return framework::BackupStore::restore(
        *effective_fs,
        backup_dir,
        target_data_dir,
        kek_provider,
        opts,
        out_result);
}

framework::Status Database::open(
    const DatabaseConfig &cfg,
    DatabaseOpenInfo *out_info,
    std::uint64_t now_epoch_s) {
    std::lock_guard lk(lifecycle_mu_);
    if (open_) {
        return framework::Status::Error(
            UGARIT_ERR_INVALID_ARG,
            framework::StatusDetail::NONE,
            "Database is already open");
    }
    if (cfg.data_dir.empty()) {
        return framework::Status::Error(
            UGARIT_ERR_INVALID_ARG,
            framework::StatusDetail::NONE,
            "DatabaseConfig::data_dir must not be empty");
    }

    if (cfg.filesystem != nullptr) {
        owned_fs_.reset();
        fs_ = cfg.filesystem;
    } else {
        owned_fs_ = std::make_unique<framework::HostFileSystem>();
        fs_ = owned_fs_.get();
    }
    data_dir_ = cfg.data_dir;
    wal_config_ = cfg.wal_config;
    monitor_.set_slow_threshold_ms(cfg.slow_query_threshold_ms);
    max_query_rows_ = cfg.max_query_rows;
    statement_timeout_ = cfg.statement_timeout;
    max_statement_memory_bytes_ = cfg.max_statement_memory_bytes;
    plan_cache_.clear();

    // Construct LocalKeyStore unloaded and let wal_->open() promote any staged .new
    // restore files and load/verify keys under the exclusive data_dir/.ugarit.lock.
    ks_ = std::make_unique<framework::LocalKeyStore>(fs_, data_dir_, cfg.keystore_protection);
    wal_ = std::make_unique<framework::WalEngine>();
    framework::WalRecoveryResult wrec{};
    framework::Status st = wal_->open(fs_, ks_.get(), data_dir_, cfg.wal_config, &wrec);
    if (!st.ok()) {
        reset_components_locked();
        return st;
    }

    store_ = std::make_unique<framework::MvccStore>();
    store_->set_auto_prune_threshold(cfg.mvcc_auto_prune_threshold);

    if (wrec.manifest.checkpoint_lsn > 0U) {
        framework::CheckpointMeta ck_meta{};
        std::vector<std::uint8_t> ck_payload;
        st = framework::CheckpointStore::load_checkpoint(*fs_, data_dir_, &ck_meta, &ck_payload);
        if (!st.ok()) {
            reset_components_locked();
            return st;
        }
        if (ck_meta.generation_id != wrec.manifest.generation_id ||
            ck_meta.checkpoint_lsn != wrec.manifest.checkpoint_lsn) {
            reset_components_locked();
            return framework::Status::Error(
                UGARIT_ERR_CORRUPTION,
                framework::StatusDetail::NONE,
                "Loaded checkpoint metadata does not match manifest");
        }
        st = store_->load_snapshot(ck_payload);
        if (!st.ok()) {
            reset_components_locked();
            return st;
        }
    }

    st = store_->replay_wal_records(wrec.records);
    if (!st.ok()) {
        reset_components_locked();
        return st;
    }

    store_->attach_wal(wal_.get());
    catalog_ = std::make_unique<framework::Catalog>(*store_);

    framework::OrphanSweepResult sweep_res{};
    if (cfg.sweep_orphans_on_open) {
        st = framework::CheckpointStore::sweep_orphans(
            *fs_,
            data_dir_,
            leases_,
            resolve_epoch_s(now_epoch_s),
            &sweep_res);
        if (!st.ok()) {
            reset_components_locked();
            return st;
        }
    }

    if (!cfg.provisioning_queue_capacity || cfg.provisioning_queue_capacity > 256) {
        reset_components_locked();
        return framework::Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, "Invalid provisioning queue size");
    }
    try {
        provisioning_ = std::make_shared<framework::PasswordDerivationQueue>(cfg.provisioning_queue_capacity);
    } catch (const std::system_error &) {
        reset_components_locked();
        return framework::Status::Error(UGARIT_ERR_IO, framework::StatusDetail::NONE, "Could not start provisioning worker");
    }
    session_scope_ = std::make_shared<const int>(0);
    open_ = true;
    if (cfg.automatic_reclamation.value_or(cfg.filesystem == nullptr)) {
        try {
            reclamation_worker_ = std::jthread([this](std::stop_token stop) { run_reclamation(stop); });
        } catch (const std::system_error &) {
            reset_components_locked();
            return framework::Status::Error(UGARIT_ERR_IO, framework::StatusDetail::NONE,
                                            "Could not start reclamation worker");
        }
    }
    if (out_info != nullptr) {
        out_info->db_uuid = wrec.manifest.db_uuid;
        out_info->generation_id = wrec.manifest.generation_id;
        out_info->checkpoint_lsn = wrec.manifest.checkpoint_lsn;
        out_info->last_lsn = wal_->last_lsn();
        out_info->replayed_wal_records = wrec.records.size();
        out_info->clean_prior_shutdown = wrec.manifest.clean_shutdown;
        out_info->startup_sweep = std::move(sweep_res);
    }
    return framework::Status::Ok();
}

void Database::run_reclamation(std::stop_token stop) {
    std::condition_variable_any wake;
    std::mutex sleep_mu;
    std::unique_lock sleeper(sleep_mu);
    while (!stop.stop_requested()) {
        wake.wait_for(sleeper, stop, std::chrono::milliseconds(250), [] { return false; });
        if (stop.stop_requested()) break;
        // Close can stop and join this worker while holding the lifecycle lock.
        std::unique_lock lock(lifecycle_mu_, std::try_to_lock);
        if (!lock.owns_lock()) continue;
        const auto status = reclaim_dropped_tables_locked(1U, nullptr);
        reclamation_status_ = status.code;
        if (!status.ok() && status.code != UGARIT_ERR_LIMIT_EXCEEDED &&
            status.code != UGARIT_ERR_WRITE_BUSY && status.code != UGARIT_ERR_STALE_SNAPSHOT) {
            return;
        }
    }
}

framework::Status Database::checkpoint(
    CheckpointResult *out_result,
    std::uint64_t now_epoch_s,
    bool sweep_after) {
    std::lock_guard lk(lifecycle_mu_);
    if (!open_ || !wal_ || !store_) {
        return framework::Status::Error(
            UGARIT_ERR_INVALID_ARG,
            framework::StatusDetail::NONE,
            "Database is not open");
    }
    if (wal_->is_poisoned()) {
        return framework::Status::Error(
            UGARIT_ERR_POISONED,
            framework::StatusDetail::NONE,
            "WAL engine is poisoned; reopen required");
    }

    // A checkpoint can make room when maintenance hits the WAL size limit.
    // Other failures must reach the caller before snapshot work, including
    // a poisoned WAL that would otherwise be masked by a no-op checkpoint.
    const auto cleanup = reclaim_dropped_tables_locked(1U, nullptr);
    if (!cleanup.ok() && cleanup.code != UGARIT_ERR_LIMIT_EXCEEDED) return cleanup;
    std::uint64_t snap_ts = 0;
    std::uint64_t applied_lsn = 0;
    std::vector<std::uint8_t> snap_bytes;
    framework::Status st = store_->serialize_snapshot(&snap_ts, &snap_bytes, &applied_lsn);
    if (!st.ok()) {
        return st;
    }

    const std::uint64_t prev_ckpt_lsn = wal_->manifest().checkpoint_lsn;
    framework::CheckpointMeta ck_meta{};
    st = framework::CheckpointStore::create_checkpoint(
        *fs_,
        data_dir_,
        applied_lsn,
        snap_bytes,
        &ck_meta,
        wal_.get());
    if (!st.ok()) {
        return st;
    }

    framework::OrphanSweepResult sweep_res{};
    if (sweep_after) {
        st = framework::CheckpointStore::sweep_orphans(
            *fs_,
            data_dir_,
            leases_,
            resolve_epoch_s(now_epoch_s),
            &sweep_res);
        if (!st.ok()) {
            return st;
        }
    }

    if (out_result != nullptr) {
        out_result->meta = std::move(ck_meta);
        out_result->snapshot_ts = snap_ts;
        out_result->was_noop = (applied_lsn == prev_ckpt_lsn);
        out_result->sweep = std::move(sweep_res);
    }
    return framework::Status::Ok();
}

framework::Status Database::sweep_orphans(
    std::uint64_t now_epoch_s,
    framework::OrphanSweepResult *out_result) {
    std::lock_guard lk(lifecycle_mu_);
    if (!open_ || !fs_) {
        return framework::Status::Error(
            UGARIT_ERR_INVALID_ARG,
            framework::StatusDetail::NONE,
            "Database is not open");
    }
    return framework::CheckpointStore::sweep_orphans(
        *fs_,
        data_dir_,
        leases_,
        resolve_epoch_s(now_epoch_s),
        out_result);
}

framework::Status Database::create_backup(
    const std::string &backup_dir,
    framework::KeyProvider *kek_provider,
    const std::string &kek_id,
    const framework::BackupOptions &opts,
    framework::BackupManifest *out_manifest) {
    std::lock_guard lk(lifecycle_mu_);
    if (!open_ || !wal_ || !ks_) {
        return framework::Status::Error(
            UGARIT_ERR_INVALID_ARG,
            framework::StatusDetail::NONE,
            "Database is not open");
    }
    if (wal_->is_poisoned()) {
        return framework::Status::Error(
            UGARIT_ERR_POISONED,
            framework::StatusDetail::NONE,
            "WAL engine is poisoned; reopen required");
    }
    if (kek_provider == nullptr) {
        return framework::Status::Error(
            UGARIT_ERR_KEY_MISMATCH,
            framework::StatusDetail::KEK_UNAVAILABLE,
            "Backup KEK provider is unavailable");
    }

    const framework::Manifest m = wal_->manifest();
    std::uint64_t acquired_lease_id = 0;
    if (m.checkpoint_lsn > 0U) {
        const std::string ck_name = framework::CheckpointStore::format_checkpoint_filename(
            m.generation_id,
            m.checkpoint_lsn);
        framework::CheckpointLease lease{};
        framework::Status lst = leases_.acquire_lease(
            m.generation_id,
            m.checkpoint_lsn,
            ck_name,
            resolve_epoch_s(opts.now_epoch_s),
            3600ULL,
            &lease);
        if (!lst.ok()) {
            return lst;
        }
        acquired_lease_id = lease.lease_id;
    }
    LeaseGuard lease_guard(&leases_, acquired_lease_id);

    return framework::BackupStore::create_backup(
        *fs_,
        wal_.get(),
        data_dir_,
        backup_dir,
        *ks_,
        kek_provider,
        kek_id,
        opts,
        out_manifest);
}

framework::Status Database::rotate_wal_key(std::uint32_t *out_new_key_id) {
    std::lock_guard lk(lifecycle_mu_);
    if (!open_ || !wal_) {
        return framework::Status::Error(
            UGARIT_ERR_INVALID_ARG,
            framework::StatusDetail::NONE,
            "Database is not open");
    }
    if (wal_->is_poisoned()) {
        return framework::Status::Error(
            UGARIT_ERR_POISONED,
            framework::StatusDetail::NONE,
            "WAL engine is poisoned; reopen required");
    }
    return wal_->rotate_active_key(out_new_key_id);
}

framework::Status Database::begin_transaction(framework::MvccTransaction &tx) {
    std::shared_lock lk(lifecycle_mu_);
    if (!open_ || !store_) {
        return framework::Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE,
                                        "Database is not open");
    }
    if (tx.is_active()) {
        return framework::Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE,
                                        "Transaction is already active");
    }
    return store_->begin(&tx);
}

framework::Status Database::commit_transaction(framework::MvccTransaction &tx,
                                                std::uint64_t *out_commit_ts) {
    std::shared_lock lk(lifecycle_mu_);
    if (!open_ || !store_) {
        return framework::Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE,
                                        "Database is not open");
    }
    return store_->commit(tx, out_commit_ts);
}

void Database::abort_transaction(framework::MvccTransaction &tx) {
    std::shared_lock lk(lifecycle_mu_);
    if (store_) {
        store_->abort(tx);
    }
}

framework::Status Database::close() {
    std::lock_guard lk(lifecycle_mu_);
    if (!open_) {
        return framework::Status::Ok();
    }
    if (store_ && store_->active_snapshot_count() != 0U) {
        return framework::Status::Error(UGARIT_ERR_WRITE_BUSY, framework::StatusDetail::NONE,
                                        "Finish active transactions before closing the database");
    }
    if (store_) {
        store_->attach_wal(nullptr);
    }
    framework::Status st = framework::Status::Ok();
    if (wal_) {
        st = wal_->clean_shutdown();
    }
    reset_components_locked();
    return st;
}

bool Database::is_open() const {
    std::shared_lock lk(lifecycle_mu_);
    return open_;
}

bool Database::is_poisoned() const {
    std::shared_lock lk(lifecycle_mu_);
    return wal_ ? wal_->is_poisoned() : false;
}

DatabaseStats Database::stats() const {
    std::shared_lock lk(lifecycle_mu_);
    DatabaseStats out{};
    if (!open_ || !wal_ || !store_) {
        return out;
    }
    const framework::Manifest m = wal_->manifest();
    out.is_open = open_;
    out.is_poisoned = wal_->is_poisoned();
    out.db_uuid = m.db_uuid;
    out.generation_id = m.generation_id;
    out.checkpoint_lsn = m.checkpoint_lsn;
    out.last_lsn = wal_->last_lsn();
    out.applied_wal_lsn = store_->applied_wal_lsn();
    out.active_key_id = m.active_key_id;
    out.committed_ts = store_->committed_ts();
    out.active_snapshots = store_->active_snapshot_count();
    out.total_versions = store_->total_version_count();
    out.reclamation_status = reclamation_status_;
    return out;
}

} // namespace ugarit::dbms
