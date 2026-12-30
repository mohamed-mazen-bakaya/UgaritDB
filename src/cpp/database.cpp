#include "change_streams.hpp"
#include "ugarit/framework/cluster.hpp"
#include "ugarit/dbms/database.hpp"
#include "models.hpp"
#include "row_set.hpp"
#include "ugarit/framework/scheduler.hpp"
#include "sql_indexes.hpp"
#include "sql_table_meta.hpp"
#include "statement_context.hpp"
#include "time_series.hpp"
#include "ugarit/dbms/column_store.hpp"
#include "ugarit/framework/confined_process.hpp"
#include "ugaritscript/python.hpp"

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

framework::Status without_folder() {
    return framework::Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, "DatabaseConfig::data_dir must not be empty");
}

} // namespace

Database::Database() = default;

Database::~Database() {
    end_debugging();
    std::lock_guard lk(lifecycle_mu_);
    reset_locked(); // While all members are still there
}

framework::Status Database::close() {
    end_debugging();
    return StorageEngine::close();
}

void Database::lock_alone(std::unique_lock<std::shared_mutex> &lock) {
    const std::lock_guard gate(gate_);
    while (!lock.try_lock()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
}

void Database::release_locked() noexcept {
    for (auto *worker : {&job_worker_, &pipe_worker_, &quality_worker_, &view_worker_, &maintenance_worker_}) {
        if (!worker->joinable()) continue;
        worker->request_stop();
        worker->join();
    }
    cluster_.reset();
    prepared_.clear();
    schema_index_ = 0;
    audit_term_ = 0;
    reclamation_status_ = UGARIT_OK;
    session_scope_.reset();
    provisioning_.reset();
    last_audit_seq_ = 0;
    sequences_.clear();
    sequences_dirty_ = false;
    catalog_.reset();
    if (store_) store_->set_placement(nullptr);
    places_.reset();
}

framework::Status Database::clean_locked() {
    return main_locked() ? reclaim_dropped_tables_locked(1U, nullptr) : framework::Status::Ok();
}

std::optional<framework::StorageEngine::LogToKeep> Database::log_to_keep() const {
    if (!cluster_) return std::nullopt;
    return LogToKeep{cluster_->keep_log_bytes(), cluster_->needed_position()};
}

framework::Status Database::finish_locked() {
    // In a cluster this would wait for the other servers.
    if (logs_uses_ && !cluster_ && uses_.waiting() && !wal_->is_poisoned()) (void)keep_uses_locked(false);
    const auto own = cluster_ ? cluster_->own_snapshots() : 0U;
    if (!prepared_.release(*store_, own)) return StorageEngine::finish_locked();
    if (cluster_) {
        cluster_->hand_over();
        cluster_->stop();
    }
    return framework::Status::Ok();
}

framework::Status Database::init_fresh(const DatabaseConfig &cfg, ugarit_uuid_t *out_uuid, const ugarit_uuid_t *explicit_uuid) {
    return cfg.data_dir.empty() ? without_folder() : StorageEngine::init_fresh(cfg, out_uuid, explicit_uuid);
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
    if (cfg.data_dir.empty()) return without_folder();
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
    component_check_ = std::make_unique<framework::ComponentCheck>(cfg.security_list, cfg.accepted_problems);
    model_cache_ = std::make_shared<models::Cache>();
    python_ = cfg.python.empty() ? nullptr : std::make_shared<script::PythonEngine>(script::PythonOptions{cfg.python, cfg.python_memory_bytes, cfg.python_processes});
    max_query_rows_ = cfg.max_query_rows;
    statement_timeout_ = cfg.statement_timeout;
    max_statement_memory_bytes_ = cfg.max_statement_memory_bytes;
    memory_budget_ = cfg.statements_memory_bytes == 0U ? nullptr : std::make_shared<MemoryBudget>(cfg.statements_memory_bytes);
    plan_cache_.clear();

    bool joins = false;
    OpenSteps steps;
    steps.before_load = [&](bool has_data, bool &keep_tail) {
        const auto joined = join_cluster_locked(cfg, has_data, joins);
        keep_tail = joins;
        return joined;
    };
    steps.before_replay = [&] { return places_ ? places_->load(*store_) : framework::Status::Ok(); };
    auto st = open_locked(cfg, steps, out_info, now_epoch_s);
    if (!st.ok()) return st;
    catalog_ = std::make_unique<framework::Catalog>(*store_);

    if (!cfg.provisioning_queue_capacity || cfg.provisioning_queue_capacity > 256) {
        reset_locked();
        return framework::Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, "Invalid provisioning queue size");
    }
    try {
        provisioning_ = std::make_shared<framework::PasswordDerivationQueue>(cfg.provisioning_queue_capacity);
    } catch (const std::system_error &) {
        reset_locked();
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
        reset_locked();
        return framework::Status::Error(UGARIT_ERR_IO, framework::StatusDetail::NONE, "Could not start the threads for queries");
    }
    parallel_min_rows_ = cfg.parallel_min_rows;
    if (!joins) st = check_complete_locked(left_cluster_as_);
    if (st.ok()) st = joins ? start_cluster_locked() : forget_rebuilds_locked();
    if (!st.ok()) {
        reset_locked();
        return st;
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
    logs_uses_ = cfg.automatic_use_log.value_or(cfg.filesystem == nullptr);
    use_interval_ = cfg.use_interval;
    unused_objects_ = 0;
    automatic_merges_ = automatic_shrinks_ = 0;
    reclamation_status_ = UGARIT_OK;
    compress_backups_ = cfg.compress_backups;
    backup_time_ = 0;
    if (!cluster_) {
        // Before anybody else can take the locks of prepared transactions
        const auto loaded = load_prepared_locked();
        if (!loaded.ok()) {
            reset_locked();
            return loaded;
        }
    }
    if (reclaims_ || checkpoints_ || vacuums_ || retains_ || logs_uses_ || !archive_dir_.empty()) {
        try {
            maintenance_worker_ = std::jthread([this](std::stop_token stop) { run_maintenance(stop); });
        } catch (const std::system_error &) {
            reset_locked();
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
            reset_locked();
            return framework::Status::Error(UGARIT_ERR_IO, framework::StatusDetail::NONE, "Could not start the worker for materialized views");
        }
    }
    quality_interval_ = cfg.quality_interval;
    if (cfg.automatic_quality.value_or(cfg.filesystem == nullptr)) {
        try {
            quality_worker_ = std::jthread([this](std::stop_token stop) { run_quality(stop); });
        } catch (const std::system_error &) {
            reset_locked();
            return framework::Status::Error(UGARIT_ERR_IO, framework::StatusDetail::NONE, "Could not start the worker for quality rules");
        }
    }
    job_interval_ = cfg.job_interval;
    if (cfg.automatic_jobs.value_or(cfg.filesystem == nullptr)) {
        try {
            job_worker_ = std::jthread([this](std::stop_token stop) { run_jobs(stop); });
        } catch (const std::system_error &) {
            reset_locked();
            return framework::Status::Error(UGARIT_ERR_IO, framework::StatusDetail::NONE, "Could not start the worker for jobs");
        }
    }
    pipe_errors_.clear();
    pipe_interval_ = cfg.pipe_interval;
    if (cfg.automatic_pipes.value_or(cfg.filesystem == nullptr) && std::ranges::find(foreign_sources_, "kafka") != foreign_sources_.end()) {
        try {
            pipe_worker_ = std::jthread([this](std::stop_token stop) { run_pipes(stop); });
        } catch (const std::system_error &) {
            reset_locked();
            return framework::Status::Error(UGARIT_ERR_IO, framework::StatusDetail::NONE, "Could not start the worker for pipes");
        }
    }
    return framework::Status::Ok();
}

struct Database::Maintenance {
    using Clock = std::chrono::steady_clock;

    Upkeep log;
    bool reclaims = true;
    Clock::time_point next_check = Clock::now();
    Clock::time_point next_vacuum = Clock::now();
    Clock::time_point next_retention = Clock::now();
    Clock::time_point next_uses = Clock::now();
    std::int64_t uses_counted = 0;
    std::uint64_t vacuumed_lsn = 0, vacuumed_ts = 0;
};

void Database::run_maintenance(std::stop_token stop) {
    std::condition_variable_any wake;
    std::mutex sleep_mu;
    std::unique_lock sleeper(sleep_mu);
    Maintenance state;
    state.reclaims = reclaims_;
    state.log = first_upkeep();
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
        keep_log(state.log, checkpoints_, stop);
        if (vacuums_ && Maintenance::Clock::now() >= state.next_vacuum) vacuum_by_itself(state, stop);
        if (retains_ && main_locked() && Maintenance::Clock::now() >= state.next_retention) {
            remove_old_partitions(stop);
            remove_old_changes(stop);
            state.next_retention = Maintenance::Clock::now() + retention_interval_;
        }
        if (logs_uses_ && Maintenance::Clock::now() >= state.next_uses) {
            keep_uses(state);
            state.next_uses = Maintenance::Clock::now() + use_interval_;
        }
    }
}

void Database::keep_uses(Maintenance &state) {
    const auto now = times::now().micros;
    const bool count = now - state.uses_counted >= framework::UseLog::step; // New objects are watched from then on.
    if (cluster_ && !main_locked() && uses_.waiting()) send_uses();
    if (!count && (!uses_.waiting() || !main_locked())) return;
    // Close can hold lifecycle_mu_ while it waits for this worker, so that lock is only tried.
    const std::shared_lock lock(lifecycle_mu_, std::try_to_lock);
    if (!lock.owns_lock() || wal_->is_poisoned() || (max_log_bytes_ != 0U && log_bytes_ > max_log_bytes_)) return;
    if (keep_uses_locked(count).ok() && count) state.uses_counted = now;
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

void Database::note_backup(const framework::Status &status) {
    backup_status_ = status.code;
    backup_time_ = static_cast<std::int64_t>(std::time(nullptr));
}

framework::Status Database::create_backup(const std::string &backup_dir, framework::KeyProvider *kek_provider, const std::string &kek_id,
                                          const framework::BackupOptions &opts, framework::BackupManifest *out_manifest) {
    std::shared_lock here(lifecycle_mu_);
    const bool divided = open_ && places_ && places_->divides() && !is_inside(backup_dir, data_dir_);
    here.unlock();
    const auto status = divided ? back_up_divided(backup_dir, kek_provider, kek_id, opts, out_manifest)
                                : StorageEngine::create_backup(backup_dir, kek_provider, kek_id, opts, out_manifest);
    note_backup(status);
    return status;
}

framework::Status Database::change_key(std::uint32_t *out_new_key_id, bool *out_old_deleted) {
    if (std::shared_lock lock(lifecycle_mu_); open_ && !store_->pages()) {
        return framework::Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE,
                                        "This database has the format of an older version. Run ugarit-admin convert first");
    }
    return StorageEngine::change_key(out_new_key_id, out_old_deleted);
}

DatabaseStats Database::stats() const {
    std::shared_lock lk(lifecycle_mu_);
    return stats_locked();
}

std::vector<framework::Component> database_components() {
    auto out = framework::framework_components();
    out.insert(out.begin(), {{"UgaritDB", UGARIT_VERSION}, {"UgaritScript", UGARITSCRIPT_VERSION}});
    return out;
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
    add_governance_health_locked(add);
    add_job_health_locked(add);
    if (python_) {
        std::string version;
        const auto status = python_->version(version);
        const auto walls = framework::ConfinedProcess::walls();
        const auto closed = [](bool is) { return std::string(is ? "closed" : "open"); };
        // Windows cannot close the network for one process.
        add("python", status.ok() ? "OK" : "FAILED", status.ok() ? "version=" + version + " files=" + closed(walls.files) + " network=" + closed(walls.network) : status.message);
    }
    add("memory", "OK", "statement_bytes=" + std::to_string(state.statement_memory) + " statement_limit=" +
                            std::to_string(memory_budget_ ? memory_budget_->total() : 0U) + " temp_bytes=" + std::to_string(state.temp_bytes) +
                            " temp_limit=" + std::to_string(spill_ ? spill_->max_bytes() : 0U) +
                            " temp_bytes_written=" + std::to_string(state.temp_bytes_written));
    if (logs_uses_) add("unused_objects", "OK", "unused_90_days=" + std::to_string(unused_objects_));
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
    {
        const auto parts = database_components();
        const auto report = component_check_->run(parts);
        std::string detail = "open_problems=" + std::to_string(report.open());
        for (const auto &line : report.lines) {
            if (line.state == framework::ComponentLine::State::Open) detail += " " + line.component.name + ":" + line.problem->id;
        }
        if (!report.trouble.empty()) detail += " " + report.trouble;
        else detail += report.updated.empty() ? " No list of security problems is set" : " list of " + report.updated;
        add("components", report.good() ? "OK" : "FAILED", detail);
    }
    add("query_engine", "OK", "queries_total=" + std::to_string(queries.queries_total) +
                                  " cache_hits=" + std::to_string(queries.plan_cache_hits));
    return out;
}

DatabaseStats Database::stats_locked() const {
    DatabaseStats out{StorageEngine::stats_locked()};
    if (!out.is_open) return out;
    if (memory_budget_) out.statement_memory = memory_budget_->used();
    if (spill_) {
        out.temp_bytes = spill_->used();
        out.temp_bytes_written = spill_->written();
    }
    out.reclamation_status = reclamation_status_;
    out.vacuum_status = vacuum_status_;
    out.automatic_merges = automatic_merges_;
    out.automatic_shrinks = automatic_shrinks_;
    out.retention_status = retention_status_;
    out.removed_partitions = removed_partitions_;
    return out;
}

} // namespace ugarit::dbms
