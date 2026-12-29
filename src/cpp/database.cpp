#include "change_streams.hpp"
#include "cluster.hpp"
#include "ugarit/dbms/database.hpp"
#include "models.hpp"
#include "row_set.hpp"
#include "ugarit/framework/scheduler.hpp"
#include "sql_indexes.hpp"
#include "sql_table_meta.hpp"
#include "statement_context.hpp"
#include "time_series.hpp"
#include "ugarit/dbms/column_store.hpp"

#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/auth.hpp"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <condition_variable>
#include <filesystem>
#include <limits>
#include <string>
#include <system_error>
#include <thread>
#include <unordered_set>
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

// A backup or an archive in the data folder would mix with the files of the database.
bool is_inside(const std::string &path, const std::string &folder) {
    std::error_code failed;
    const auto a = std::filesystem::weakly_canonical(framework::path_of(path), failed);
    if (failed) return false;
    const auto b = std::filesystem::weakly_canonical(framework::path_of(folder), failed);
    if (failed) return false;
    const auto relative = a.lexically_relative(b);
    return !relative.empty() && *relative.begin() != "..";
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

Database::Database() = default;

Database::~Database() {
    std::lock_guard lk(lifecycle_mu_);
    reset_components_locked();
}

void Database::reset_components_locked() noexcept {
    if (pipe_worker_.joinable()) {
        pipe_worker_.request_stop();
        pipe_worker_.join();
    }
    if (view_worker_.joinable()) {
        view_worker_.request_stop();
        view_worker_.join();
    }
    if (maintenance_worker_.joinable()) {
        maintenance_worker_.request_stop();
        maintenance_worker_.join();
    }
    cluster_.reset();
    prepared_.clear();
    prepared_term_ = 0;
    schema_index_ = 0;
    audit_term_ = 0;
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
    places_.reset();
    wal_.reset();
    ks_.reset();
    fs_ = nullptr;
    owned_fs_.reset();
    data_dir_.clear();
    open_ = false;
    const std::lock_guard keys(data_keys_mu_);
    for (auto &[_, key] : data_keys_) ugarit_crypto_cleanse(key.bytes.data(), key.bytes.size());
    data_keys_.clear();
}

framework::Status Database::data_key(std::uint32_t id, std::string_view purpose, framework::PageKey *out) {
    out->id = id == 0U ? active_key_.load() : id;
    const std::lock_guard lock(data_keys_mu_);
    auto &known = data_keys_[{out->id, std::string(purpose)}];
    if (known.id == 0U) {
        std::array<std::uint8_t, 32> master{};
        auto st = ks_->get_master_key(out->id, &master);
        if (st.ok()) st = framework::LocalKeyStore::derive_data_key(master, db_uuid_, purpose, &known.bytes);
        ugarit_crypto_cleanse(master.data(), master.size());
        if (!st.ok()) return st;
        known.id = out->id;
    }
    *out = known;
    return framework::Status::Ok();
}

framework::Status Database::attach_pages(const framework::Manifest &manifest, const framework::PageCheckpoint *checkpoint) {
    framework::PageStoreOptions options;
    options.cache_bytes = page_cache_bytes_;
    options.key = [this](std::uint32_t id, framework::PageKey *key) { return data_key(id, "UGARIT-PAGES", key); };
    std::unique_ptr<framework::PageStore> pages;
    auto st = framework::PageStore::open(*fs_, data_dir_ + "/" + framework::CheckpointStore::format_pages_filename(manifest.generation_id),
                                         manifest.db_uuid, options, checkpoint != nullptr ? &checkpoint->root : nullptr, &pages);
    if (st.ok()) st = store_->attach_pages(std::move(pages), checkpoint);
    if (st.ok()) store_->set_log_key([this](std::uint32_t id, framework::PageKey *key) { return data_key(id, "UGARIT-LOG-DATA", key); });
    return st;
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
    ks.set_protector(cfg.keystore_protector, cfg.keystore_protector_id);
    if (cfg.storage_format != 1U && cfg.storage_format != 2U) {
        return framework::Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, "Unknown storage format");
    }
    auto wal_config = cfg.wal_config;
    wal_config.new_format_version = cfg.storage_format;
    st = framework::WalEngine::init_fresh(fs, &ks, cfg.data_dir, db_uuid, wal_config);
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

    if (!cfg.archive_dir.empty() && (!cfg.backup_keys || cfg.backup_key_id.empty() || is_inside(cfg.archive_dir, cfg.data_dir))) {
        return framework::Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE,
                                        "The log archive needs a backup key and a folder outside of the data folder");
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
    for (const auto &source : cfg.foreign_sources) {
        if (source != "csv" && source != "parquet" && source != "postgresql" && source != "odbc" && source != "kafka") {
            return framework::Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, "Foreign servers are csv, parquet, postgresql, odbc and kafka, not " + source);
        }
    }
    foreign_sources_ = cfg.foreign_sources;
    foreign_dir_ = cfg.foreign_dir;
    onnx_models_ = cfg.onnx_models;
    model_dir_ = cfg.model_dir;
    model_cache_ = std::make_shared<models::Cache>();
    max_query_rows_ = cfg.max_query_rows;
    statement_timeout_ = cfg.statement_timeout;
    max_statement_memory_bytes_ = cfg.max_statement_memory_bytes;
    memory_budget_ = cfg.statements_memory_bytes == 0U ? nullptr : std::make_shared<MemoryBudget>(cfg.statements_memory_bytes);
    plan_cache_.clear();

    // Construct LocalKeyStore unloaded and let wal_->open() promote any staged .new
    // restore files and load/verify keys under the exclusive data_dir/.ugarit.lock.
    ks_ = std::make_unique<framework::LocalKeyStore>(fs_, data_dir_, cfg.keystore_protection);
    keystore_protection_ = cfg.keystore_protection;
    ks_->set_protector(cfg.keystore_protector, cfg.keystore_protector_id);
    wal_ = std::make_unique<framework::WalEngine>();
    framework::WalRecoveryResult wrec{};
    // The engine counts every byte written since it was opened. The limit here
    // compares the log that is on disk.
    if (cfg.wal_config.max_total_wal_bytes == framework::WalConfig{}.max_total_wal_bytes) {
        wal_config_.max_total_wal_bytes = std::numeric_limits<std::uint64_t>::max() / 2U;
    }
    framework::Status st = wal_->open(fs_, ks_.get(), data_dir_, wal_config_, &wrec);
    if (!st.ok()) {
        reset_components_locked();
        return st;
    }

    store_ = std::make_unique<framework::MvccStore>();
    store_->set_auto_prune_threshold(cfg.mvcc_auto_prune_threshold);

    db_uuid_ = wrec.manifest.db_uuid;
    active_key_ = wrec.manifest.active_key_id;
    page_cache_bytes_ = cfg.page_cache_bytes;
    checkpoint_memory_bytes_ = cfg.checkpoint_memory_bytes;
    const bool on_pages = wrec.manifest.format_version == 2U;
    bool joins = false;
    const bool has_data = wrec.manifest.checkpoint_lsn > 0U ||
                          std::any_of(wrec.records.begin(), wrec.records.end(), [](const auto &r) { return r.type == framework::WalRecordType::COMMIT; });
    st = join_cluster_locked(cfg, has_data, joins);
    if (!st.ok()) {
        reset_components_locked();
        return st;
    }
    framework::PageCheckpoint page_checkpoint;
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
        st = on_pages ? framework::PageCheckpoint::decode(ck_payload, &page_checkpoint) : store_->load_snapshot(ck_payload);
        if (!st.ok()) {
            reset_components_locked();
            return st;
        }
    }

    if (on_pages) st = attach_pages(wrec.manifest, wrec.manifest.checkpoint_lsn > 0U ? &page_checkpoint : nullptr);
    if (st.ok() && places_) st = places_->load(*store_);
    if (st.ok()) st = store_->replay_wal_records(wrec.records, joins);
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
    spill_.reset();
    if (cfg.filesystem == nullptr || !cfg.temp_dir.empty()) {
        const auto folder = cfg.temp_dir.empty() ? data_dir_ + "/temp" : cfg.temp_dir;
        spill_ = std::make_shared<framework::SpillSpace>(*fs_, folder, cfg.max_temp_bytes);
    }
    const auto cores = std::clamp<std::size_t>(cfg.query_threads != 0U ? cfg.query_threads : std::thread::hardware_concurrency(), 1U, 1024U);
    try {
        scheduler_ = std::make_shared<framework::Scheduler>(cores - 1U);
    } catch (const std::system_error &) {
        reset_components_locked();
        return framework::Status::Error(UGARIT_ERR_IO, framework::StatusDetail::NONE, "Could not start the threads for queries");
    }
    parallel_min_rows_ = cfg.parallel_min_rows;
    open_ = true;
    max_log_bytes_ = cfg.max_log_bytes;
    if (cfg.wal_config.max_total_wal_bytes != wal_config_.max_total_wal_bytes && max_log_bytes_ == 0U) {
        max_log_bytes_ = framework::WalConfig{}.max_total_wal_bytes;
        std::error_code failed;
        const auto disk = std::filesystem::space(framework::path_of(data_dir_), failed);
        if (cfg.filesystem == nullptr && !failed) {
            max_log_bytes_ = std::min<std::uint64_t>(
                max_log_bytes_, std::max<std::uint64_t>(disk.capacity / 4U, 4U * wal_config_.wal_segment_size_bytes));
        }
    }
    if (!joins) st = check_complete_locked(left_cluster_as_);
    if (st.ok()) st = joins ? start_cluster_locked() : forget_rebuilds_locked();
    if (const auto status = st; !status.ok()) {
        reset_components_locked();
        return status;
    }
    reclaims_ = cfg.automatic_reclamation.value_or(cfg.filesystem == nullptr);
    checkpoints_ = cfg.automatic_checkpoints.value_or(cfg.filesystem == nullptr);
    vacuums_ = cfg.automatic_vacuum.value_or(cfg.filesystem == nullptr);
    vacuum_interval_ = cfg.vacuum_interval;
    vacuum_free_bytes_ = cfg.vacuum_free_bytes;
    vacuum_status_ = UGARIT_OK;
    retains_ = cfg.automatic_retention.value_or(cfg.filesystem == nullptr);
    retention_interval_ = cfg.retention_interval;
    retention_status_ = UGARIT_OK;
    removed_partitions_ = 0;
    automatic_merges_ = automatic_shrinks_ = 0;
    checkpoint_log_bytes_ = cfg.checkpoint_log_bytes;
    checkpoint_interval_ = cfg.checkpoint_interval;
    reclamation_status_ = UGARIT_OK;
    checkpoint_status_ = UGARIT_OK;
    automatic_checkpoints_ = 0;
    backup_keys_ = cfg.backup_keys;
    backup_key_id_ = cfg.backup_key_id;
    compress_backups_ = cfg.compress_backups;
    archive_dir_ = cfg.archive_dir;
    archive_interval_ = cfg.archive_interval;
    archived_segment_ = 0;
    archived_lsn_ = 0;
    backup_time_ = 0;
    archive_status_ = UGARIT_OK;
    last_seal_ = std::chrono::steady_clock::now();
    {
        const std::lock_guard sizes(log_sizes_mu_);
        log_sizes_.clear();
    }
    (void)measure_log();
    if (!cluster_) {
        // Before anybody else can take the locks of prepared transactions
        const auto loaded = load_prepared_locked();
        if (!loaded.ok()) {
            reset_components_locked();
            return loaded;
        }
    }
    if (reclaims_ || checkpoints_ || vacuums_ || retains_ || !archive_dir_.empty()) {
        try {
            maintenance_worker_ = std::jthread([this](std::stop_token stop) { run_maintenance(stop); });
        } catch (const std::system_error &) {
            reset_components_locked();
            return framework::Status::Error(UGARIT_ERR_IO, framework::StatusDetail::NONE,
                                            "Could not start the maintenance worker");
        }
    }
    view_errors_.clear();
    view_interval_ = cfg.view_interval;
    if (cfg.automatic_views.value_or(cfg.filesystem == nullptr)) {
        try {
            view_worker_ = std::jthread([this](std::stop_token stop) { run_views(stop); });
        } catch (const std::system_error &) {
            reset_components_locked();
            return framework::Status::Error(UGARIT_ERR_IO, framework::StatusDetail::NONE, "Could not start the worker for materialized views");
        }
    }
    pipe_errors_.clear();
    pipe_interval_ = cfg.pipe_interval;
    if (cfg.automatic_pipes.value_or(cfg.filesystem == nullptr) && std::ranges::find(foreign_sources_, "kafka") != foreign_sources_.end()) {
        try {
            pipe_worker_ = std::jthread([this](std::stop_token stop) { run_pipes(stop); });
        } catch (const std::system_error &) {
            reset_components_locked();
            return framework::Status::Error(UGARIT_ERR_IO, framework::StatusDetail::NONE, "Could not start the worker for pipes");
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

struct Database::Maintenance {
    using Clock = std::chrono::steady_clock;

    bool reclaims = true;
    Clock::time_point next_check = Clock::now();
    Clock::time_point last_checkpoint = Clock::now();
    Clock::time_point not_before = Clock::now(); // Of the next try
    Clock::time_point next_archive = Clock::now();
    Clock::duration last_duration{};
    std::uint64_t checkpoint_lsn = 0; // Last record when the checkpoint ended
    std::uint64_t seen_lsn = 0;
    Clock::time_point seen_at = Clock::now();
    bool attested = true;
    std::size_t left_bytes = 0; // The least memory for versions since the last checkpoint, while
    std::uint64_t left_ts = 0;  // transactions from before its end are active
    Clock::time_point next_vacuum = Clock::now();
    Clock::time_point next_retention = Clock::now();
    std::uint64_t vacuumed_lsn = 0, vacuumed_ts = 0;
};

void Database::run_maintenance(std::stop_token stop) {
    std::condition_variable_any wake;
    std::mutex sleep_mu;
    std::unique_lock sleeper(sleep_mu);
    Maintenance state;
    state.reclaims = reclaims_;
    state.checkpoint_lsn = wal_->manifest().checkpoint_lsn;
    state.seen_lsn = wal_->last_lsn();
    while (!stop.stop_requested()) {
        wake.wait_for(sleeper, stop, std::chrono::milliseconds(250), [] { return false; });
        if (stop.stop_requested()) break;
        // Close can stop and join this worker while holding the lifecycle lock.
        if (state.reclaims && main_locked()) {
            const std::unique_lock lock(lifecycle_mu_, std::try_to_lock);
            if (lock.owns_lock()) {
                const auto status = reclaim_dropped_tables_locked(1U, nullptr);
                reclamation_status_ = status.code;
                state.reclaims = status.ok() || status.code == UGARIT_ERR_LIMIT_EXCEEDED ||
                                 status.code == UGARIT_ERR_WRITE_BUSY || status.code == UGARIT_ERR_STALE_SNAPSHOT ||
                                 status.code == UGARIT_ERR_READ_ONLY;
            }
        }
        if (Maintenance::Clock::now() < state.next_check) continue;
        if (cluster_ && !wal_->is_poisoned()) (void)load_prepared_locked(); // Or gives back the locks, when this is not the main server any more
        state.next_check = Maintenance::Clock::now() + std::min<Maintenance::Clock::duration>(std::chrono::seconds(1), checkpoint_interval_);
        if (!archive_dir_.empty() && Maintenance::Clock::now() >= state.next_archive) {
            const std::unique_lock backup(backup_mu_, std::try_to_lock);
            if (backup.owns_lock()) {
                archive_log_locked(false);
                // A folder that is away for a moment is not asked all the time.
                if (archive_status_ != UGARIT_OK) state.next_archive = Maintenance::Clock::now() + std::chrono::seconds(10);
            }
        }
        maintain_log(state, stop);
        if (vacuums_ && Maintenance::Clock::now() >= state.next_vacuum) vacuum_by_itself(state, stop);
        if (retains_ && main_locked() && Maintenance::Clock::now() >= state.next_retention) {
            remove_old_partitions(stop);
            remove_old_changes(stop);
            state.next_retention = Maintenance::Clock::now() + retention_interval_;
        }
    }
}

void Database::remove_old_partitions(std::stop_token stop) {
    if (wal_->is_poisoned()) return;
    std::vector<sql::AlterPartition> old;
    auto status = framework::Status::Ok();
    {
        const std::shared_lock lock(lifecycle_mu_, std::try_to_lock);
        if (!lock.owns_lock()) return;
        framework::MvccTransaction tx;
        std::vector<framework::MvccRow> tables;
        const std::string root = sql_meta::partition_key("");
        status = store_->begin(&tx);
        if (status.ok()) status = store_->scan_prefix(tx, root, &tables);
        const auto now = times::now();
        for (const auto &table : tables) {
            sql_meta::PartitionMeta partitions;
            status = sql_meta::decode_partition_meta(table.value, partitions);
            if (!status.ok()) break;
            times::Interval interval;
            if (partitions.retention.empty() || !times::parse_interval(partitions.retention, interval).ok()) continue;
            const auto limit = times::add(now.micros, -interval);
            for (const auto &range : partitions.ranges) {
                const auto *end = std::get_if<std::string>(&range.to_val.value);
                const auto until = end ? times::parse_moment(*end) : std::nullopt;
                if (limit && until && until->micros <= *limit) old.push_back({{table.key.substr(root.size())}, {range.name}, false});
            }
        }
        if (tx.is_active()) store_->abort(tx);
    }
    for (const auto &partition : old) {
        // Close can hold lifecycle_mu_ while it waits for this worker, so that lock is only tried.
        const std::unique_lock gate(gate_, std::try_to_lock);
        std::unique_lock lock(lifecycle_mu_, std::defer_lock);
        const auto until = Maintenance::Clock::now() + std::chrono::seconds(1);
        while (gate.owns_lock() && !stop.stop_requested() && !lock.try_lock() && Maintenance::Clock::now() < until) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        if (!lock.owns_lock() || stop.stop_requested()) return;
        framework::MvccTransaction tx;
        auto removed = store_->begin(&tx);
        if (removed.ok()) removed = execute_ddl_locked(tx, partition);
        if (removed.ok()) removed = append_audit_events_locked(tx, "retention", {AuditEvent{"REMOVE_OLD_PARTITION", partition.table.text}}, "ALLOW");
        if (removed.ok()) removed = store_->commit(tx);
        if (tx.is_active()) store_->abort(tx);
        if (removed.ok()) ++removed_partitions_;
        // Another change of the table came first, and the next search finds what is left.
        else if (removed.code != UGARIT_ERR_WRITE_BUSY && removed.code != UGARIT_ERR_STALE_SNAPSHOT && removed.code != UGARIT_ERR_NOT_FOUND) status = removed;
    }
    retention_status_ = status.code;
}

void Database::run_views(std::stop_token stop) {
    using Clock = std::chrono::steady_clock;
    struct Stopped : CancelRequest {
        std::stop_token stop;
        bool cancelled() override { return stop.stop_requested(); }
    } stopped;
    stopped.stop = stop;
    const CancelRequestScope cancel(stopped);
    std::condition_variable_any wake;
    std::mutex sleep_mu;
    std::unique_lock sleeper(sleep_mu);
    std::optional<std::uint64_t> seen; // The snapshot that has nothing new for any view
    struct Waiting {
        Clock::time_point until;
        std::chrono::seconds pause{1};
    };
    std::map<std::string, Waiting> waiting; // Views with an error
    while (!stop.stop_requested()) {
        wake.wait_for(sleeper, stop, view_interval_, [] { return false; });
        if (stop.stop_requested()) continue;
        if (wal_->is_poisoned() || !main_locked()) continue;
        // Close can hold lifecycle_mu_ while it waits for this worker, so that lock is only tried.
        const std::shared_lock lock(lifecycle_mu_, std::try_to_lock);
        if (!lock.owns_lock()) continue;
        StatementLimits limits;
        limits.budget = memory_budget_.get();
        const StatementLimitsScope limited(limits);
        const auto in_transaction = [&](const auto &work) {
            framework::MvccTransaction tx;
            auto status = store_->begin(&tx);
            if (status.ok()) status = work(tx);
            if (status.ok()) status = store_->commit(tx);
            if (tx.is_active()) store_->abort(tx);
            return status;
        };
        std::vector<std::string> behind;
        std::set<std::string> known;
        std::uint64_t snapshot = 0;
        bool quiet = false;
        auto status = in_transaction([&](auto &tx) {
            snapshot = tx.snapshot_ts();
            quiet = seen == snapshot && waiting.empty();
            if (quiet) return framework::Status::Ok();
            std::vector<framework::MvccRow> rows;
            auto found = store_->scan_prefix(tx, std::string(streams::views_root), &rows);
            for (const auto &row : rows) {
                streams::ContinuousView view;
                bool late = false;
                if (found.ok()) found = streams::decode(row.value, view);
                if (found.ok()) found = streams::is_behind(*store_, tx, view.number, late);
                const auto name = row.key.substr(streams::views_root.size());
                known.insert(name);
                if (late) behind.push_back(name);
            }
            return found;
        });
        if (!status.ok() || quiet) continue;
        std::erase_if(waiting, [&](const auto &one) { return !known.contains(one.first); });
        {
            const std::lock_guard errors(view_errors_mu_);
            std::erase_if(view_errors_, [&](const auto &one) { return !known.contains(one.first); });
        }
        bool again = false;
        for (const auto &name : behind) {
            const auto late = waiting.find(name);
            if (late != waiting.end() && Clock::now() < late->second.until) continue;
            const auto busy = [&] { return status.code == UGARIT_ERR_WRITE_BUSY || status.code == UGARIT_ERR_STALE_SNAPSHOT || stop.stop_requested(); };
            const auto keep = [&](bool from_table) { status = in_transaction([&](auto &tx) { return keep_view_locked(tx, name, from_table); }); };
            keep(false);
            // A value that no result can have may already be gone again.
            if (!status.ok() && !busy()) keep(true);
            again = again || busy();
            const std::lock_guard errors(view_errors_mu_);
            if (status.ok()) {
                waiting.erase(name);
                view_errors_.erase(name);
            } else if (!busy()) {
                auto &wait = waiting[name];
                wait.until = Clock::now() + wait.pause;
                wait.pause = std::min(wait.pause * 2, std::chrono::seconds(60));
                view_errors_[name] = status.message;
            }
        }
        if (!again) seen = snapshot;
    }
}

// Streams keep changes only for some time, when they say so.
void Database::remove_old_changes(std::stop_token stop) {
    constexpr std::size_t at_once = 1024U;
    auto status = framework::Status::Ok();
    std::vector<framework::MvccRow> rows;
    const auto step = [&](const auto &work) {
        const std::shared_lock lock(lifecycle_mu_, std::try_to_lock);
        if (!lock.owns_lock() || wal_->is_poisoned()) return false;
        framework::MvccTransaction tx;
        status = store_->begin(&tx);
        if (status.ok()) status = work(tx);
        if (status.ok()) status = store_->commit(tx);
        if (tx.is_active()) store_->abort(tx);
        return status.ok();
    };
    if (!step([&](auto &tx) { return store_->scan_prefix(tx, std::string(streams::root), &rows); })) return;
    for (const auto &row : rows) {
        streams::Stream stream;
        times::Interval keep;
        if (!streams::decode(row.value, stream).ok() || stream.keep.empty() || !times::parse_interval(stream.keep, keep).ok()) continue;
        const auto limit = times::add(times::now().micros, -keep);
        std::size_t removed = at_once;
        while (limit && removed >= at_once && !stop.stop_requested()) {
            removed = 0;
            if (!step([&](auto &tx) { return streams::remove_old(*store_, tx, stream.number, *limit, at_once, removed); })) break;
        }
        // Another change came first, and the next search finds what is left.
        if (!status.ok() && status.code != UGARIT_ERR_WRITE_BUSY && status.code != UGARIT_ERR_STALE_SNAPSHOT) retention_status_ = status.code;
    }
}

void Database::vacuum_by_itself(Maintenance &state, std::stop_token stop) {
    // Close can hold lifecycle_mu_ while it waits for this worker, so that lock is only tried.
    using Clock = Maintenance::Clock;
    constexpr std::size_t least_changes = 4096U;
    state.next_vacuum = Clock::now() + vacuum_interval_;
    // A change is in the log a moment before others see it, so the log alone does not tell what was looked at.
    const auto last_ts = store_->committed_ts();
    const auto last_lsn = wal_->last_lsn();
    if (wal_->is_poisoned() || (last_lsn == state.vacuumed_lsn && last_ts == state.vacuumed_ts)) return;
    std::vector<std::string> merges, bitmaps;
    auto status = framework::Status::Ok();
    if (main_locked()) { // Standbys get the result.
        const std::shared_lock lock(lifecycle_mu_, std::try_to_lock);
        if (!lock.owns_lock()) return;
        framework::MvccTransaction tx;
        std::vector<framework::TableSchema> tables;
        status = store_->begin(&tx);
        if (status.ok()) status = catalog_->list_tables(tx, &tables);
        for (std::size_t i = 0; i < tables.size() && status.ok() && !stop.stop_requested(); ++i) {
            TableStorageKind kind = TableStorageKind::Row;
            sql_meta::TableExtendedMeta meta;
            status = sql_meta::load_table_meta(*store_, tx, tables[i].name, meta);
            std::size_t changed = 0;
            for (const auto &index : meta.composite_indexes) {
                if (!status.ok() || changed >= least_changes || index.kind != sql::IndexKind::Bitmap) continue;
                status = sql_indexes::count_changes(*store_, tx, sql_indexes::root_of(tables[i].table_id, index), least_changes, changed);
            }
            if (changed >= least_changes && meta.rebuild.empty()) bitmaps.push_back(tables[i].name);
            if (status.ok()) status = get_table_storage_kind_locked(tx, tables[i].name, kind);
            if (!status.ok() || kind != TableStorageKind::Column) continue;
            std::size_t changes = 0;
            std::uint64_t rows = 0;
            status = ColumnStore(*store_, *catalog_).count_changes(tx, tables[i], least_changes, changes, rows);
            if (changes >= least_changes && changes >= rows / 10U) merges.push_back(tables[i].name);
        }
        if (tx.is_active()) store_->abort(tx);
    }
    bool finished = true;
    const auto count = [&](framework::Status &result) {
        if (result.ok()) ++automatic_merges_;
        const bool later = result.code == UGARIT_ERR_WRITE_BUSY || result.code == UGARIT_ERR_STALE_SNAPSHOT;
        if (later) finished = false;
        if (later || result.code == UGARIT_ERR_NOT_FOUND) result = framework::Status::Ok();
    };
    for (const auto &table : merges) {
        if (!status.ok()) break;
        const std::unique_lock gate(gate_, std::try_to_lock);
        std::unique_lock lock(lifecycle_mu_, std::defer_lock);
        const auto until = Clock::now() + std::chrono::seconds(1);
        while (gate.owns_lock() && !stop.stop_requested() && !lock.try_lock() && Clock::now() < until) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        if (stop.stop_requested()) return;
        // An open transaction that changed the same rows would fail.
        if (!lock.owns_lock() || store_->active_snapshot_count() != 0U) {
            finished = false;
            break;
        }
        status = merge_column_table_locked(table);
        count(status);
    }
    for (const auto &table : bitmaps) {
        const std::unique_lock gate(gate_, std::try_to_lock);
        std::unique_lock lock(lifecycle_mu_, std::try_to_lock);
        if (!status.ok() || stop.stop_requested()) break;
        if (!gate.owns_lock() || !lock.owns_lock() || store_->active_snapshot_count() != 0U) {
            finished = false;
            break;
        }
        status = rebuild_bitmaps_locked(table);
        count(status);
    }
    const auto pages = store_->pages();
    if (status.ok() && pages && !stop.stop_requested()) {
        const auto use = pages->stats();
        if (use.free_pages * 2U >= use.file_pages && use.free_pages * framework::PAGE_BYTES >= vacuum_free_bytes_) {
            const std::unique_lock backup(backup_mu_, std::try_to_lock);
            finished = finished && backup.owns_lock();
            if (backup.owns_lock()) status = shrink_storage_locked();
            if (cluster_ && status.code == UGARIT_ERR_WRITE_BUSY) { // Entries still wait for the majority.
                status = framework::Status::Ok();
                finished = false;
            }
            if (backup.owns_lock() && status.ok()) ++automatic_shrinks_;
            // Statements that read old pages can keep the file as it is.
            state.next_vacuum = Clock::now() + 10 * vacuum_interval_;
        }
    }
    vacuum_status_ = status.code;
    if (finished && status.ok()) {
        state.vacuumed_lsn = last_lsn;
        state.vacuumed_ts = last_ts;
    }
}

void Database::maintain_log(Maintenance &state, std::stop_token stop) {
    if (wal_->is_poisoned()) return;
    const std::uint64_t log_bytes = measure_log();
    const auto now = Maintenance::Clock::now();
    const auto last_lsn = wal_->last_lsn();
    if (last_lsn != state.seen_lsn) {
        state.seen_lsn = last_lsn;
        state.seen_at = now;
        state.attested = false;
    } else if (!state.attested && wal_config_.durability_mode == framework::DurabilityMode::RELAXED_SINGLE_FSYNC &&
               now - state.seen_at >= std::chrono::milliseconds(wal_config_.idle_attestation_timeout_ms)) {
        // Proves that the last batch is whole while no other batch follows it.
        state.attested = true;
        if (!wal_->write_attestation_batch().ok()) return;
    }
    if (!checkpoints_ || last_lsn <= state.checkpoint_lsn || now < state.not_before) return;

    const bool on_pages = store_->pages() != nullptr;
    state.left_bytes = store_->oldest_snapshot() >= state.left_ts ? 0U : std::min(state.left_bytes, store_->version_bytes());
    // What was left in memory last time belongs to old transactions, and stays.
    const bool much_memory = on_pages && store_->version_bytes() >= checkpoint_memory_bytes_ + state.left_bytes;
    const bool large = log_bytes >= checkpoint_log_bytes_ || much_memory;
    // Checkpoints by time use at most a twentieth of the time.
    const auto interval = std::max<Maintenance::Clock::duration>(checkpoint_interval_, 20 * state.last_duration);
    if (!large && now - state.last_checkpoint < interval) return;

    // A checkpoint removes files that a backup may be copying.
    const std::unique_lock backup(backup_mu_, std::try_to_lock);
    if (!backup.owns_lock()) return;
    const auto finish = [&](Maintenance::Clock::time_point start, const framework::Status &status) {
        checkpoint_status_ = status.code;
        const auto end = Maintenance::Clock::now();
        if (!status.ok()) {
            state.not_before = end + std::chrono::seconds(10);
            return;
        }
        ++automatic_checkpoints_;
        state.last_checkpoint = end;
        state.last_duration = end - start;
        state.checkpoint_lsn = wal_->last_lsn();
        state.left_bytes = store_->version_bytes();
        state.left_ts = store_->committed_ts();
    };
    if (on_pages) {
        const auto before = wal_->last_lsn();
        finish(now, checkpoint_pages(nullptr, 0U, true));
        state.checkpoint_lsn = std::min(state.checkpoint_lsn, before); // Statements went on.
        return;
    }
    // Wait for the running statements, longer when the log is much too large.
    const std::lock_guard gate(gate_);
    std::unique_lock lock(lifecycle_mu_, std::defer_lock);
    const auto patience = std::chrono::seconds(log_bytes / 4U >= checkpoint_log_bytes_ ? 10 : 1);
    while (!lock.try_lock()) {
        if (stop.stop_requested()) return;
        if (Maintenance::Clock::now() - now >= patience) {
            state.not_before = Maintenance::Clock::now() + std::chrono::seconds(10);
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    const auto start = Maintenance::Clock::now();
    finish(start, checkpoint_locked(nullptr, 0U, true));
}

std::uint64_t Database::measure_log() {
    // Whole segments that the checkpoint does not cover, or that are not archived.
    // The one that grows is not counted.
    const auto manifest = wal_->manifest();
    const std::lock_guard lock(log_sizes_mu_);
    std::map<std::uint64_t, std::uint64_t> sizes;
    std::uint64_t uncovered = 0, needed = 0;
    for (const auto &segment : manifest.sealed_segments) {
        const bool open = segment.end_lsn > manifest.checkpoint_lsn;
        if (!open && (archive_dir_.empty() || segment.seg_num <= archived_segment_)) continue;
        std::uint64_t size = wal_config_.wal_segment_size_bytes;
        if (const auto known = log_sizes_.find(segment.seg_num); known != log_sizes_.end()) {
            size = known->second;
        } else {
            std::unique_ptr<framework::FileHandle> file;
            const auto name = framework::WalEngine::format_segment_filename(manifest.generation_id, segment.seg_num);
            if (fs_->open(data_dir_ + "/" + name, framework::OpenOptions{.read = true}, &file).ok()) {
                (void)file->file_size(&size);
                (void)file->close();
            } else if (!open) {
                size = 0; // Removed before there was an archive
            }
        }
        sizes[segment.seg_num] = size;
        needed += size;
        if (open) uncovered += size;
    }
    log_sizes_ = std::move(sizes);
    log_bytes_ = needed;
    return uncovered;
}

void Database::archive_log_locked(bool now) {
    if (archive_dir_.empty() || wal_->is_poisoned()) return;
    const auto time = std::chrono::steady_clock::now();
    auto manifest = wal_->manifest();
    const std::uint64_t sealed = manifest.sealed_segments.empty() ? manifest.checkpoint_lsn : manifest.sealed_segments.back().end_lsn;
    if (wal_->last_lsn() <= sealed) {
        last_seal_ = time;
    } else if (now || time - last_seal_ >= archive_interval_) {
        const auto status = wal_->seal_active_segment();
        if (!status.ok()) {
            archive_status_ = status.code;
            return;
        }
        last_seal_ = time;
        manifest = wal_->manifest();
    }
    for (const auto &segment : manifest.sealed_segments) {
        if (segment.seg_num <= archived_segment_) continue;
        const auto name = framework::WalEngine::format_segment_filename(manifest.generation_id, segment.seg_num);
        bool present = true;
        auto status = fs_->exists(data_dir_ + "/" + name, &present);
        // Checkpoints removed older files while there was no archive.
        if (status.ok() && (present || segment.end_lsn > manifest.checkpoint_lsn)) {
            status = framework::BackupStore::archive_segment(*fs_, data_dir_, archive_dir_, *ks_, backup_keys_.get(),
                                                             backup_key_id_, manifest, segment);
        }
        archive_status_ = status.code;
        if (!status.ok()) return;
        archived_segment_ = segment.seg_num;
        archived_lsn_ = segment.end_lsn;
    }
    archive_status_ = UGARIT_OK;
}

framework::Status Database::remove_old_log_locked(bool also_for_cluster) {
    const auto manifest = wal_->manifest();
    if (manifest.sealed_segments.empty()) return framework::Status::Ok();
    std::vector<std::string> files;
    auto status = fs_->list_dir(data_dir_, &files);
    if (!status.ok()) return status;
    const std::unordered_set<std::string> present(files.begin(), files.end());
    // Oldest first, so that a crash leaves no gap. The newest sealed segment stays:
    // recovery numbers the records of an empty last segment after it.
    auto segments = manifest.sealed_segments;
    std::sort(segments.begin(), segments.end(), [](const auto &a, const auto &b) { return a.seg_num < b.seg_num; });
    segments.pop_back();
    if (cluster_ && !also_for_cluster) {
        const auto needed = cluster_->needed_position();
        std::uint64_t kept = 0;
        std::size_t old = segments.size();
        while (old > 0U) {
            const auto &segment = segments[old - 1U];
            std::unique_ptr<framework::FileHandle> file;
            std::uint64_t size = 0;
            const auto name = framework::WalEngine::format_segment_filename(manifest.generation_id, segment.seg_num);
            if (present.contains(name) && fs_->open(data_dir_ + "/" + name, framework::OpenOptions{.read = true}, &file).ok()) (void)file->file_size(&size);
            kept += size;
            if (kept > cluster_->keep_log_bytes() && (needed == 0U || segment.end_lsn < needed)) break;
            --old;
        }
        segments.resize(old);
    }
    bool removed = false;
    std::uint64_t last = 0;
    for (const auto &segment : segments) {
        if (segment.end_lsn > manifest.checkpoint_lsn) break;
        if (!archive_dir_.empty() && segment.seg_num > archived_segment_) break;
        last = segment.seg_num;
        const auto name = framework::WalEngine::format_segment_filename(manifest.generation_id, segment.seg_num);
        if (!present.contains(name)) continue;
        status = fs_->remove_file(data_dir_ + "/" + name);
        if (!status.ok()) return status;
        removed = true;
    }
    if (removed) {
        status = fs_->sync_dir(data_dir_);
        if (!status.ok()) return status;
    }
    return last == 0U ? framework::Status::Ok() : wal_->forget_sealed_segments(last);
}

framework::Status Database::checkpoint(
    CheckpointResult *out_result,
    std::uint64_t now_epoch_s,
    bool sweep_after) {
    const std::lock_guard backup(backup_mu_);
    {
        const std::lock_guard gate(gate_); // Or new readers could keep it waiting
        const std::lock_guard lock(lifecycle_mu_);
        if (!open_ || !store_ || !store_->pages()) return checkpoint_locked(out_result, now_epoch_s, sweep_after);
        if (!wal_->is_poisoned() && main_locked()) {
            const auto cleanup = reclaim_dropped_tables_locked(1U, nullptr);
            if (!cleanup.ok() && cleanup.code != UGARIT_ERR_LIMIT_EXCEEDED) return cleanup;
        }
    }
    return checkpoint_pages(out_result, now_epoch_s, sweep_after);
}

framework::Status Database::checkpoint_pages(
    CheckpointResult *out_result,
    std::uint64_t now_epoch_s,
    bool sweep_after,
    framework::PageRewrite rewrite) {
    if (wal_->is_poisoned()) {
        return framework::Status::Error(UGARIT_ERR_POISONED, framework::StatusDetail::NONE,
                                        "WAL engine is poisoned; reopen required");
    }
    const std::uint64_t before = wal_->manifest().checkpoint_lsn;
    framework::PageCheckpoint next;
    next.snapshot_ts = store_->committed_ts();
    next.wal_lsn = before;
    framework::CheckpointMeta meta{};
    const bool noop = store_->applied_wal_lsn() == before;
    auto st = noop ? framework::Status::Ok() : store_->write_pages(&next, rewrite);
    if (st.ok()) {
        st = framework::CheckpointStore::create_checkpoint(*fs_, data_dir_, next.wal_lsn, noop ? std::vector<std::uint8_t>{} : next.encode(),
                                                           &meta, wal_.get());
    }
    if (!st.ok()) return st;
    if (!noop) store_->publish_pages(next);
    (void)measure_log();
    framework::OrphanSweepResult swept{};
    if (sweep_after) {
        st = framework::CheckpointStore::sweep_orphans(*fs_, data_dir_, leases_, resolve_epoch_s(now_epoch_s), &swept, wal_.get());
        if (st.ok()) st = remove_old_log_locked(rewrite == framework::PageRewrite::Everything);
        if (!st.ok()) return st;
    }
    if (out_result != nullptr) {
        out_result->meta = std::move(meta);
        out_result->snapshot_ts = next.snapshot_ts;
        out_result->was_noop = noop;
        out_result->sweep = std::move(swept);
    }
    return st;
}

framework::Status Database::convert_storage() {
    const std::lock_guard backup(backup_mu_);
    const std::lock_guard lock(lifecycle_mu_);
    if (!open_) return framework::Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, "Database is not open");
    if (store_->pages()) return framework::Status::Ok();
    if (store_->active_snapshot_count() != 0U) {
        return framework::Status::Error(UGARIT_ERR_WRITE_BUSY, framework::StatusDetail::NONE, "Finish active transactions before the conversion");
    }
    // The file of a conversion that was stopped holds nothing that is needed.
    auto st = attach_pages(wal_->manifest(), nullptr);
    // The newest closed file of the log always stays. After this it is one without data,
    // and the ones before it, which are not encrypted, go away with the checkpoint.
    for (int i = 0; i < 2 && st.ok(); ++i) {
        st = store_->advance_log();
        if (st.ok()) st = wal_->seal_active_segment();
    }
    if (st.ok()) st = store_->advance_log();
    return st.ok() ? checkpoint_pages(nullptr, 0U, true) : st;
}

framework::Status Database::shrink_storage() {
    const std::lock_guard backup(backup_mu_);
    {
        const std::shared_lock lock(lifecycle_mu_);
        if (!open_) return framework::Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, "Database is not open");
    }
    return shrink_storage_locked();
}

framework::Status Database::shrink_storage_locked() {
    const auto pages = store_->pages();
    if (!pages) return framework::Status::Ok();
    // Statements that run now still read the pages that a checkpoint left.
    const auto settle = [&] {
        for (int i = 0; i < 200 && pages->waits_for_readers(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    };
    // The first pass frees the places at the start, the next ones move the rest there.
    for (int i = 0; i < 3; ++i) {
        settle();
        const auto before = pages->stats().file_pages;
        auto st = store_->advance_log();
        if (st.ok()) st = checkpoint_pages(nullptr, 0U, true, framework::PageRewrite::Compact);
        settle();
        if (st.ok()) st = pages->shrink();
        if (!st.ok()) return st;
        if (i > 0 && pages->stats().file_pages >= before) break;
    }
    return framework::Status::Ok();
}

framework::Status Database::checkpoint_locked(
    CheckpointResult *out_result,
    std::uint64_t now_epoch_s,
    bool sweep_after) {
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

    (void)measure_log();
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
        st = remove_old_log_locked();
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
    const std::lock_guard gate(gate_); // Or new readers could keep it waiting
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

void Database::note_backup(const framework::Status &status) {
    backup_status_ = status.code;
    backup_time_ = static_cast<std::int64_t>(std::time(nullptr));
}

framework::Status Database::create_backup(
    const std::string &backup_dir,
    framework::KeyProvider *kek_provider,
    const std::string &kek_id,
    const framework::BackupOptions &opts,
    framework::BackupManifest *out_manifest) {
    const auto status = write_backup(backup_dir, kek_provider, kek_id, opts, out_manifest);
    note_backup(status);
    return status;
}

framework::Status Database::write_backup(
    const std::string &backup_dir,
    framework::KeyProvider *kek_provider,
    const std::string &kek_id,
    const framework::BackupOptions &opts,
    framework::BackupManifest *out_manifest) {
    {
        std::shared_lock here(lifecycle_mu_);
        const bool divided = open_ && places_ && places_->divides();
        const bool inside = is_inside(backup_dir, data_dir_);
        here.unlock();
        if (divided && !inside) return back_up_divided(backup_dir, kek_provider, kek_id, opts, out_manifest);
    }
    // Keeps the files in place. Statements go on, and only wait while a file of the log is closed.
    const std::lock_guard backup(backup_mu_);
    std::shared_lock lk(lifecycle_mu_);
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
    if (is_inside(backup_dir, data_dir_)) {
        return framework::Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE,
                                        "The backup needs a folder outside of the data folder");
    }
    lk.unlock(); // Closing needs backup_mu_ too.
    if (const auto pages = store_->pages()) {
        // A damaged file must not replace a good backup.
        framework::PageCheck found;
        const auto st = pages->check(pages->root(), &found);
        if (!st.ok()) return st;
        if (!found.damaged.empty()) return framework::Status::Error(UGARIT_ERR_CORRUPTION, framework::StatusDetail::NONE, found.damaged.front());
    }
    framework::BackupOptions options = opts;
    options.now_epoch_s = resolve_epoch_s(opts.now_epoch_s);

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

    const auto status = framework::BackupStore::create_backup(
        *fs_,
        wal_.get(),
        data_dir_,
        backup_dir,
        *ks_,
        kek_provider,
        kek_id,
        options,
        out_manifest);
    return status.ok() ? framework::BackupStore::verify(*fs_, backup_dir, kek_provider, nullptr) : status;
}

framework::Status Database::rotate_wal_key(std::uint32_t *out_new_key_id) {
    const std::lock_guard backup(backup_mu_);
    const std::lock_guard gate(gate_); // Or new readers could keep it waiting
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
    const auto st = wal_->rotate_active_key(out_new_key_id);
    active_key_ = wal_->manifest().active_key_id;
    return st;
}

framework::Status Database::change_key(std::uint32_t *out_new_key_id, bool *out_old_deleted) {
    if (out_old_deleted != nullptr) *out_old_deleted = false;
    const std::lock_guard backup(backup_mu_);
    auto status = framework::Status::Ok();
    {
        const std::lock_guard gate(gate_);
        const std::lock_guard lock(lifecycle_mu_);
        if (!open_) return framework::Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, "Database is not open");
        if (!store_->pages()) {
            return framework::Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE,
                                            "This database has the format of an older version. Run ugarit-admin convert first");
        }
        // Transactions that began before still read pages with the older keys, so memory keeps them.
        for (const auto &entry : wal_->manifest().wal_key_ring) {
            framework::PageKey known;
            status = data_key(entry.key_id, "UGARIT-PAGES", &known);
            ugarit_crypto_cleanse(known.bytes.data(), known.bytes.size());
            if (!status.ok()) return status;
        }
        status = wal_->rotate_active_key(out_new_key_id);
        active_key_ = wal_->manifest().active_key_id;
        if (!status.ok()) return status;
    }
    // Two files of the log end here. The newest one that is closed always stays, so it must have
    // the new key only.
    std::uint64_t last_old = 0;
    for (int i = 0; i < 2 && status.ok(); ++i) {
        status = store_->advance_log();
        if (status.ok()) status = wal_->seal_active_segment();
        if (i == 0 && status.ok()) last_old = wal_->manifest().sealed_segments.back().seg_num;
    }
    if (status.ok()) status = store_->advance_log();
    if (!status.ok()) return status;
    archive_log_locked(true);
    status = checkpoint_pages(nullptr, 0U, true, framework::PageRewrite::Everything);
    if (!status.ok()) return status;
    const auto left = wal_->manifest().sealed_segments;
    if (std::any_of(left.begin(), left.end(), [&](const auto &segment) { return segment.seg_num <= last_old; })) return status;
    status = wal_->retire_old_keys();
    if (status.ok() && out_old_deleted != nullptr) *out_old_deleted = true;
    return status;
}

framework::Status Database::protect_keystore(std::shared_ptr<framework::KeyProvider> protector, const std::string &key_id) {
    const std::lock_guard backup(backup_mu_);
    const std::lock_guard lock(lifecycle_mu_);
    if (!open_) return framework::Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, "Database is not open");
    return ks_->protect_with(std::move(protector), key_id);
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
    const std::lock_guard backup(backup_mu_);
    std::unique_lock gate(gate_); // Or new readers could keep it waiting
    std::lock_guard lk(lifecycle_mu_);
    gate.unlock(); // A worker that is joined below can wait for it.
    if (!open_) {
        return framework::Status::Ok();
    }
    const auto own = cluster_ ? cluster_->own_snapshots() : 0U;
    const std::lock_guard prepared(prepared_mu_);
    if (store_ && store_->active_snapshot_count() > own + prepared_.size()) {
        return framework::Status::Error(UGARIT_ERR_WRITE_BUSY, framework::StatusDetail::NONE,
                                        "Finish active transactions before closing the database");
    }
    for (auto &[_, tx] : prepared_) store_->abort(tx); // Their records stay for the next start.
    prepared_.clear();
    prepared_term_ = 0;
    if (cluster_) {
        cluster_->hand_over();
        cluster_->stop();
    }
    // What cannot be copied now is copied after the next start.
    archive_log_locked(true);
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
    return stats_locked();
}

sql::QueryResult Database::health() const {
    std::shared_lock lk(lifecycle_mu_);
    return health_locked();
}

sql::QueryResult Database::health_locked() const {
    const auto state = stats_locked();
    const auto queries = monitor_.snapshot();
    sql::QueryResult out;
    for (const char *column : {"component", "status", "detail"}) {
        out.columns.push_back({column, framework::ColumnType::TEXT, false, false});
    }
    const auto add = [&](const char *component, const char *status, std::string detail) {
        out.rows.push_back({std::string(component), std::string(status), std::move(detail)});
    };
    add("storage", state.is_poisoned ? "DEGRADED" : "OK", "checkpoint_lsn=" + std::to_string(state.checkpoint_lsn));
    if (state.storage_format == 2U) {
        const auto &p = state.pages;
        const auto reads = p.cache_hits + p.cache_misses;
        add("pages", "OK", "file_bytes=" + std::to_string(p.file_pages * framework::PAGE_BYTES) +
                               " free_bytes=" + std::to_string(p.free_pages * framework::PAGE_BYTES) +
                               " cache_bytes=" + std::to_string(p.cache_bytes) + " cache_limit=" + std::to_string(p.cache_limit) +
                               " cache_hit_percent=" + std::to_string(reads == 0U ? 100U : p.cache_hits * 100U / reads) +
                               " changed_bytes=" + std::to_string(state.version_bytes));
    }
    // With a full log, statements that change something fail until a checkpoint shortens it.
    const bool full = state.max_log_bytes != 0U && state.log_bytes > state.max_log_bytes;
    add("wal", state.is_poisoned ? "POISONED" : full ? "FULL" : "OK",
        "last_lsn=" + std::to_string(state.last_lsn) + " log_bytes=" + std::to_string(state.log_bytes));
    add("checkpoints", state.checkpoint_status == UGARIT_OK ? "OK" : "FAILED",
        "automatic=" + std::to_string(state.automatic_checkpoints));
    add("vacuum", state.vacuum_status == UGARIT_OK ? "OK" : "FAILED",
        "merges=" + std::to_string(state.automatic_merges) + " shrinks=" + std::to_string(state.automatic_shrinks));
    add("retention", state.retention_status == UGARIT_OK ? "OK" : "FAILED", "removed_partitions=" + std::to_string(state.removed_partitions));
    {
        const std::lock_guard errors(view_errors_mu_);
        std::string names;
        for (const auto &[name, _] : view_errors_) names += (names.empty() ? " views=" : ",") + name;
        add("continuous_views", view_errors_.empty() ? "OK" : "FAILED", "failed=" + std::to_string(view_errors_.size()) + names);
    }
    {
        const std::lock_guard errors(pipe_errors_mu_);
        std::string names;
        for (const auto &[name, _] : pipe_errors_) names += (names.empty() ? " pipes=" : ",") + name;
        add("pipes", pipe_errors_.empty() ? "OK" : "FAILED", "failed=" + std::to_string(pipe_errors_.size()) + names);
    }
    add("memory", "OK", "statement_bytes=" + std::to_string(state.statement_memory) + " statement_limit=" +
                            std::to_string(memory_budget_ ? memory_budget_->total() : 0U) + " temp_bytes=" + std::to_string(state.temp_bytes) +
                            " temp_limit=" + std::to_string(spill_ ? spill_->max_bytes() : 0U) +
                            " temp_bytes_written=" + std::to_string(state.temp_bytes_written));
    if (state.archives_log) {
        add("log_archive", state.archive_status == UGARIT_OK ? "OK" : "FAILED",
            "archived_lsn=" + std::to_string(state.archived_lsn));
    }
    if (cluster_) {
        const auto problem = cluster_->problem();
        add("cluster", problem.empty() ? "OK" : "DEGRADED", problem.empty() ? main_locked() ? "This is the main server" : "This is a standby server" : problem);
    }
    if (const auto time = backup_time_.load(); time != 0) {
        add("backup", backup_status_ == UGARIT_OK ? "OK" : "FAILED", "last_backup=" + std::to_string(time));
    }
    add("query_engine", "OK", "queries_total=" + std::to_string(queries.queries_total) +
                                  " cache_hits=" + std::to_string(queries.plan_cache_hits));
    return out;
}

DatabaseStats Database::stats_locked() const {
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
    out.storage_format = m.format_version;
    if (memory_budget_) out.statement_memory = memory_budget_->used();
    if (spill_) {
        out.temp_bytes = spill_->used();
        out.temp_bytes_written = spill_->written();
    }
    out.version_bytes = store_->version_bytes();
    if (const auto pages = store_->pages()) out.pages = pages->stats();
    out.applied_wal_lsn = store_->applied_wal_lsn();
    out.active_key_id = m.active_key_id;
    out.committed_ts = store_->committed_ts();
    out.active_snapshots = store_->active_snapshot_count();
    out.total_versions = store_->total_version_count();
    out.reclamation_status = reclamation_status_;
    out.checkpoint_status = checkpoint_status_;
    out.automatic_checkpoints = automatic_checkpoints_;
    out.vacuum_status = vacuum_status_;
    out.automatic_merges = automatic_merges_;
    out.automatic_shrinks = automatic_shrinks_;
    out.retention_status = retention_status_;
    out.removed_partitions = removed_partitions_;
    out.archives_log = !archive_dir_.empty();
    out.archive_status = archive_status_;
    out.archived_lsn = archived_lsn_;
    out.log_bytes = log_bytes_;
    out.max_log_bytes = max_log_bytes_;
    return out;
}

} // namespace ugarit::dbms
