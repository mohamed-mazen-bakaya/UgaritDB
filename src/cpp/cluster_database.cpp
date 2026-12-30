// What a database does when it is one of several servers with the same data

#include "ugarit/framework/cluster.hpp"
#include "ugarit/framework/scheduler.hpp"
#include "sql_access.hpp"
#include "sql_codec.hpp"
#include "sql_partitions.hpp"

#include "ugarit/framework/crypto_openssl.h"

#include <algorithm>
#include <charconv>
#include <thread>
#include <utility>

namespace ugarit::dbms {

using framework::MvccTransaction;
using framework::Status;
using framework::StatusDetail;

namespace {

Status error(ugarit_status_t code, std::string text) { return Status::Error(code, StatusDetail::NONE, std::move(text)); }

// The order is the one in which partitions are copied.
cluster::Layout layout() { return cluster::Layout({{"__coldelta/", ""}, {"__colmain/", "p"}, {"__row/", "r/"}}); }

std::string new_id() {
    std::array<std::uint8_t, 16> bytes{};
    if (ugarit_crypto_random_bytes(bytes.data(), bytes.size()) != UGARIT_OK) return {};
    constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (const auto byte : bytes) {
        out.push_back(digits[byte >> 4U]);
        out.push_back(digits[byte & 15U]);
    }
    return out;
}

// Changes that no plan of a query depends on
bool changes_schema(const framework::LogEntry &entry) {
    constexpr std::string_view root = "__sys/";
    auto it = std::lower_bound(entry.writes.begin(), entry.writes.end(), root, [](const auto &w, std::string_view k) { return w.key < k; });
    for (; it != entry.writes.end() && it->key.starts_with(root); ++it) {
        const auto rest = std::string_view(it->key).substr(root.size());
        if (!rest.starts_with("gov/audit_log/") && !rest.starts_with("sequences/") && !rest.starts_with("cluster/") && !rest.starts_with("continuous/") && !rest.starts_with("used/") && !rest.starts_with("prepared/") && !rest.starts_with("pipe_places/") && !rest.starts_with("job_runs/")) return true;
    }
    return false;
}

} // namespace

bool Database::main_locked() const { return !cluster_ || cluster_->is_main(); }

Status Database::standby_error_locked(const std::string &what) const {
    std::string main;
    for (const auto &server : cluster_->servers()) {
        // A main server that hears no majority any more knows of no other one.
        if (server.role == "main" && server.name != cluster_->name()) main = server.name + (server.client_address.empty() ? "" : " at " + server.client_address);
    }
    return error(UGARIT_ERR_READ_ONLY, what + " needs the main server of the cluster" + (main.empty() ? ", and there is none at this moment" : ", which is " + main));
}

std::vector<ClusterServer> SqlAccess::cluster_servers(const Database &db) {
    return db.cluster_ ? db.cluster_->servers() : std::vector<ClusterServer>{};
}

bool Database::takes_changes() const {
    const std::shared_lock lock(lifecycle_mu_);
    return open_ && main_locked();
}

std::vector<ClusterServer> Database::cluster_servers() const {
    const std::shared_lock lock(lifecycle_mu_);
    return open_ && cluster_ ? cluster_->servers() : std::vector<ClusterServer>{};
}

Status Database::cluster_command(const std::vector<std::string> &words, std::string &answer) {
    const std::shared_lock lock(lifecycle_mu_);
    if (!open_ || !cluster_) return error(UGARIT_ERR_INVALID_ARG, "This database has no cluster");
    return cluster_->command(words, answer);
}

Status Database::ask_cluster(const std::string &address, const std::string &key_file, const std::vector<std::string> &words, std::string &answer,
                             std::vector<ClusterServer> *servers) {
    framework::net::SharedKey key{};
    auto status = cluster::load_key(key_file, {}, key);
    if (status.ok()) status = cluster::ask(address, key, words, answer);
    ugarit_crypto_cleanse(key.data(), key.size());
    if (status.ok() && servers != nullptr && !cluster::read_status(answer, *servers)) status = error(UGARIT_ERR_IO, "The answer of the server cannot be read");
    return status;
}

Status Database::create_cluster(const DatabaseConfig &cfg) {
    if (!cfg.cluster) return error(UGARIT_ERR_INVALID_ARG, "The configuration has no cluster");
    framework::HostFileSystem host;
    auto &fs = cfg.filesystem != nullptr ? *cfg.filesystem : host;
    framework::net::SharedKey key{};
    auto status = cluster::check_config(*cfg.cluster);
    if (status.ok()) status = cluster::load_key(cfg.cluster->key_file, cfg.filesystem != nullptr ? std::string() : cfg.data_dir, key);
    ugarit_crypto_cleanse(key.data(), key.size());
    if (!status.ok()) return status;

    auto alone = cfg;
    alone.cluster.reset();
    alone.automatic_reclamation = alone.automatic_checkpoints = alone.automatic_vacuum = alone.automatic_retention = alone.automatic_views = alone.automatic_quality = alone.automatic_use_log = alone.automatic_pipes = alone.automatic_jobs = false;
    Database db;
    status = db.open(alone); // Refuses the server of another cluster.
    if (!status.ok()) return status;
    if (!db.store_->pages()) {
        (void)db.close();
        return error(UGARIT_ERR_INVALID_ARG, "This database has the format of an older version. Run ugarit-admin convert first");
    }
    cluster::State state{new_id(), new_id(), {}};
    if (state.cluster.empty() || state.id.empty()) return error(UGARIT_ERR_IO, "There are no random numbers");
    // The log may still have entries of a cluster that this database was in before.
    framework::PageValue last;
    status = db.store_->newest(cluster::term_key, &last);
    if (status.ok() && last) std::from_chars(reinterpret_cast<const char *>(last->data()), reinterpret_cast<const char *>(last->data() + last->size()), state.raft.term);
    const auto &c = *cfg.cluster;
    MvccTransaction tx;
    if (status.ok()) status = db.store_->begin(&tx);
    if (status.ok()) status = db.store_->put(tx, std::string(cluster::members_key), cluster::encode_members({{c.name, c.address, c.client_address, state.id, true, true}}));
    if (status.ok()) status = db.store_->commit(tx);
    if (tx.is_active()) db.store_->abort(tx);
    const auto closed = db.close();
    if (status.ok()) status = closed;
    return status.ok() ? cluster::save_state(fs, cfg.data_dir, state) : status;
}

Status Database::join_cluster_locked(const DatabaseConfig &cfg, bool has_data, bool &joins) {
    joins = false;
    bool found = false;
    cluster::State state;
    auto status = cluster::load_state(*fs_, data_dir_, found, state);
    if (!status.ok()) return status;
    left_cluster_as_.clear();
    if (cfg.leave_cluster) {
        if (!found) return error(UGARIT_ERR_NOT_FOUND, "This database is in no cluster");
        left_cluster_as_ = state.id;
        return status;
    }
    if (!cfg.cluster) {
        return found ? error(UGARIT_ERR_INVALID_ARG, "This database is one of a cluster, so it needs the settings of the cluster. "
                                                     "To use it alone, run ugarit-admin cluster leave")
                     : status;
    }
    if (wal_->manifest().format_version != 2U) {
        return error(UGARIT_ERR_INVALID_ARG, "A cluster needs storage format 2. Run ugarit-admin convert first");
    }
    status = cluster::check_config(*cfg.cluster);
    if (!status.ok()) return status;
    if (!found) {
        if (has_data) {
            return error(UGARIT_ERR_INVALID_ARG, "This database has data already. Only an empty one can join a cluster. "
                                                 "To begin a new cluster with it, run ugarit-admin cluster create");
        }
        state.id = new_id();
        if (state.id.empty()) return error(UGARIT_ERR_IO, "There are no random numbers");
        status = cluster::save_state(*fs_, data_dir_, state);
        if (!status.ok()) return status;
    }
    joins = true;
    framework::net::SharedKey key{};
    status = cluster::load_key(cfg.cluster->key_file, cfg.filesystem != nullptr ? std::string() : data_dir_, key);
    if (!status.ok()) return status;
    cluster::Host host;
    host.product = "UgaritDB";
    host.command = "ugarit-admin cluster";
    host.rule_command = "ALTER TABLE";
    host.store = store_.get();
    host.wal = wal_.get();
    host.fs = fs_;
    host.data_dir = data_dir_;
    places_ = std::make_unique<cluster::Places>(cluster::Member{cfg.cluster->name, {}, {}, state.id}.raft_name(), layout());
    places_->connect([this](const auto &servers, std::uint64_t snapshot, std::string_view start, bool after, std::string_view end, std::size_t limit, auto *rows, bool *done) {
        return cluster_->read_rows(servers, snapshot, start, after, end, limit, rows, done);
    });
    store_->set_placement(places_.get());
    host.places = places_.get();
    host.divided_tables = [this](const MvccTransaction &tx, std::vector<cluster::DividedTable> &out) { return divided_tables(tx, out); };
    host.run_fragment = [this](std::string_view body, const std::function<Status(std::string &&)> &send, const std::function<bool()> &stopped) { return run_fragment(body, send, stopped); };
    host.take_note = [this](const std::vector<std::string> &words) { return take_uses(words); };
    host.running = [this] { return running_.load(); };
    shares_queries_ = cfg.cluster->share_queries;
    share_from_ = cfg.cluster->share_from;
    host.write_checkpoint = [this] {
        const std::unique_lock backup(backup_mu_, std::try_to_lock); // Close holds it, and waits for this thread.
        if (backup.owns_lock()) (void)checkpoint_pages(nullptr, 0U, true);
    };
    host.applying = [this](const framework::LogEntry &entry) {
        if (changes_schema(entry)) schema_index_.store(entry.index, std::memory_order_release);
    };
    host.became_main = [this](const auto &stopped) { become_main(stopped); };
    host.take_copy = [this](const auto &rows, std::uint64_t index, std::uint64_t term, const auto &stopped) { return take_copy(rows, index, term, stopped); };
    cluster_ = std::make_unique<cluster::Cluster>(*cfg.cluster, key, std::move(state), std::move(host));
    ugarit_crypto_cleanse(key.data(), key.size());
    return status;
}

Status Database::divided_tables(const MvccTransaction &tx, std::vector<cluster::DividedTable> &out) const {
    std::vector<framework::MvccRow> rules;
    auto status = store_->scan_prefix(tx, cluster::rules_root, &rules);
    if (!status.ok() || rules.empty()) return status;
    std::vector<framework::TableSchema> tables;
    status = catalog_->list_tables(tx, &tables);
    for (const auto &table : tables) {
        const auto key = cluster::rule_key(table.table_id);
        const auto rule = std::find_if(rules.begin(), rules.end(), [&](const auto &row) { return row.key == key; });
        if (!status.ok() || rule == rules.end()) continue;
        cluster::DividedTable divided{table.table_id, table.name, {}, {}};
        if (!cluster::decode_rule(rule->value, divided.rule)) return error(UGARIT_ERR_CORRUPTION, "The rule for the copies of " + table.name + " is damaged");
        sql_partitions::Partitioning partitions;
        status = sql_partitions::load(*store_, tx, table, partitions);
        if (!partitions.split()) continue;
        divided.partitions = sql_partitions::numbers_of(*partitions.meta);
        out.push_back(std::move(divided));
    }
    return status;
}

Status SqlAccess::cluster_partitions(Database &db, const MvccTransaction &tx, std::vector<std::vector<sql::Value>> &out) {
    if (!db.cluster_) return Status::Ok();
    std::vector<cluster::DividedTable> tables;
    auto status = db.divided_tables(tx, tables);
    const auto placed = db.places_->at(tx.snapshot_ts());
    const auto servers = db.cluster_->servers();
    for (const auto &table : tables) {
        framework::TableSchema schema;
        sql_partitions::Partitioning partitions;
        if (status.ok()) status = db.catalog_->get_table(tx, table.name, &schema);
        if (status.ok()) status = sql_partitions::load(*db.store_, tx, schema, partitions);
        if (!status.ok()) return status;
        for (const auto number : table.partitions) {
            const auto name = sql_partitions::name_of(table.name, *partitions.meta, number);
            const auto add = [&](const std::string &server, const char *state) { out.push_back({table.name, name, server.substr(0U, server.find('#')), std::string(state)}); };
            const auto *place = placed->find(table.id, number);
            if (place == nullptr) {
                for (const auto &server : servers) add(server.name, "complete");
                continue;
            }
            for (const auto &server : place->complete) add(server, "complete");
            if (!place->coming.empty()) add(place->coming, "copying");
        }
    }
    return status;
}

Status Database::back_up_divided(const std::string &backup_dir, framework::KeyProvider *kek_provider, const std::string &kek_id, const framework::BackupOptions &opts,
                                 framework::BackupManifest *out_manifest) {
    const std::lock_guard one(divided_backup_mu_);
    MvccTransaction tx;
    DatabaseConfig cfg;
    const auto closed = [] { return error(UGARIT_ERR_INVALID_ARG, "Database is not open"); };
    {
        const std::shared_lock lock(lifecycle_mu_);
        if (!open_) return closed();
        cfg.data_dir = data_dir_ + "/backup-copy";
        cfg.filesystem = fs_;
        cfg.keystore_protection = keystore_protection_;
        const auto status = store_->begin(&tx);
        if (!status.ok()) return status;
    }
    cfg.automatic_reclamation = cfg.automatic_checkpoints = cfg.automatic_vacuum = cfg.automatic_retention = cfg.automatic_views = cfg.automatic_quality = cfg.automatic_pipes = cfg.automatic_jobs = false;
    const auto clear = [&] {
        std::vector<std::string> names;
        (void)fs_->list_dir(cfg.data_dir, &names);
        for (const auto &name : names) (void)fs_->remove_file(cfg.data_dir + "/" + name);
    };
    clear(); // Of one that did not end
    const auto work = [&]() -> Status {
        Database copy;
        auto status = init_fresh(cfg);
        if (status.ok()) status = copy.open(cfg);
        if (!status.ok()) return status;
        std::vector<framework::MvccRow> rows;
        std::size_t at = 0;
        std::string after;
        const framework::PageStore::ChangeSource all = [&](framework::PageStore::Change *change, bool *end) -> Status {
            for (;; ++at) {
                if (at == rows.size()) {
                    if (!rows.empty()) after = std::move(rows.back().key);
                    rows.clear();
                    at = 0;
                    // Closing the database ends the transaction, and does not wait for the whole copy.
                    const std::shared_lock lock(lifecycle_mu_);
                    if (!open_ || !tx.is_active()) return closed();
                    const auto got = store_->scan_prefix_page(tx, {}, after, 256U, &rows);
                    *end = rows.empty();
                    if (!got.ok() || *end) return got;
                }
                auto &row = rows[at];
                if (row.key.starts_with(cluster::placement_root) || row.key.starts_with(cluster::moving_root)) continue; // The copy has everything.
                *change = {row.key, std::make_shared<const std::vector<std::uint8_t>>(std::move(row.value))};
                ++at;
                return Status::Ok();
            }
        };
        framework::PageCheckpoint made;
        framework::CheckpointMeta meta{};
        status = copy.store_->write_copy(all, &made);
        if (status.ok()) status = copy.store_->place_copy(tx.snapshot_ts(), 1U, &made);
        if (status.ok()) status = framework::CheckpointStore::create_checkpoint(*fs_, cfg.data_dir, made.wal_lsn, made.encode(), &meta, copy.wal_.get());
        if (status.ok()) {
            copy.store_->install_copy(made);
            status = copy.create_backup(backup_dir, kek_provider, kek_id, opts, out_manifest);
        }
        const auto ended = copy.close();
        return status.ok() ? ended : status;
    };
    auto status = work();
    clear();
    const std::shared_lock lock(lifecycle_mu_);
    if (open_ && tx.is_active()) store_->abort(tx);
    return status;
}

// Part of a query of another server. It ends early when that one does not want it any more.
Status Database::run_fragment(std::string_view body, const std::function<Status(std::string &&)> &send, const std::function<bool()> &stopped) {
    using namespace std::chrono_literals;
    sql_codec::Fragment fragment;
    sql_codec::Whole whole;
    const bool is_whole = sql_codec::is_whole(body);
    if (!(is_whole ? sql_codec::decode(body, whole) : sql_codec::decode(body, fragment))) return error(UGARIT_ERR_IO, "A part of a query from another server cannot be read");
    struct Stopped final : CancelRequest {
        explicit Stopped(const std::function<bool()> &ask) : asks(ask) {}
        [[nodiscard]] bool cancelled() override { return asks(); }
        const std::function<bool()> &asks;
    } request(stopped);
    const CancelRequestScope cancels(request);
    const auto begin = std::chrono::steady_clock::now();
    StatementLimits limits;
    limits.max_memory = max_statement_memory_bytes_;
    limits.budget = memory_budget_.get();
    limits.spill = spill_.get();
    limits.scheduler = scheduler_.get();
    limits.parallel_rows = parallel_min_rows_;
    const auto snapshot = is_whole ? whole.snapshot : fragment.snapshot;
    if (const auto time_ms = is_whole ? whole.time_ms : fragment.time_ms; time_ms != 0U) limits.deadline = begin + std::chrono::milliseconds(time_ms);
    if (is_whole) limits.workers = scheduler_->threads() + 1U;
    const StatementLimitsScope limits_scope(limits);
    // Closing the database waits for this thread.
    std::shared_lock lock(lifecycle_mu_, std::try_to_lock);
    while (!lock.owns_lock()) {
        if (const auto status = statement_limits.check_now(); !status.ok()) return status;
        std::this_thread::sleep_for(1ms);
        (void)lock.try_lock();
    }
    while (store_->committed_ts() < snapshot) {
        if (const auto status = statement_limits.check_now(); !status.ok()) return status;
        // A whole query can also run on the server that it came to.
        if (std::chrono::steady_clock::now() > begin + (is_whole ? 1s : 10s)) return error(UGARIT_ERR_WRITE_BUSY, "This server does not have the newest transactions yet");
        std::this_thread::sleep_for(1ms);
    }
    MvccTransaction tx;
    const Working working(running_);
    auto status = store_->begin_at(&tx, snapshot);
    if (status.ok()) status = is_whole ? run_whole_locked(tx, whole, send) : execute_fragment_locked(tx, fragment, send);
    if (tx.is_active()) store_->abort(tx);
    return status;
}

Status Database::remove_range(const std::string &start, const std::string &end) {
    std::vector<framework::MvccRow> rows;
    auto status = Status::Ok();
    do {
        MvccTransaction tx;
        status = store_->begin(&tx);
        if (status.ok()) status = store_->scan_page(tx, start, false, end, 1000U, &rows);
        for (const auto &row : rows) {
            if (status.ok()) status = store_->del(tx, row.key);
        }
        if (status.ok() && !rows.empty()) status = store_->commit(tx);
        if (tx.is_active()) store_->abort(tx);
    } while (status.ok() && !rows.empty());
    return status;
}

Status Database::check_complete_locked(const std::string &server) {
    MvccTransaction tx;
    std::vector<framework::MvccRow> places, moving;
    auto status = store_->begin(&tx);
    if (status.ok()) status = store_->scan_prefix(tx, cluster::placement_root, &places);
    if (status.ok()) status = store_->scan_prefix(tx, cluster::moving_root, &moving);
    for (const auto &row : places) {
        cluster::Place place;
        // The name of a table that was dropped is not the one of a partition.
        if (!status.ok() || row.key.ends_with("/-") || !cluster::decode_place(row.value, place) || place.nowhere()) continue;
        const bool here = !server.empty() && std::any_of(place.complete.begin(), place.complete.end(), [&](const auto &name) { return name.ends_with("#" + server); });
        if (!here) {
            status = error(UGARIT_ERR_INVALID_ARG, "Some rows of this database are only on other servers of its cluster, so it cannot be used alone. "
                                                   "In the cluster, run ALTER TABLE ... SET COPIES ALL for the tables in information_schema.cluster_partitions, or remove the other servers");
        }
    }
    if (status.ok() && !server.empty()) {
        // What it still has of rows that are nowhere must not come back.
        for (const auto &row : places) {
            const auto name = std::string_view(row.key).substr(cluster::placement_root.size());
            const auto slash = name.find('/');
            const auto table = std::strtoull(std::string(name.substr(0U, slash)).c_str(), nullptr, 10);
            cluster::Place place;
            std::vector<framework::Placement::Range> ranges;
            if (name.substr(slash) == "/-") {
                ranges = layout().ranges(table);
            } else if (cluster::decode_place(row.value, place) && place.nowhere()) {
                std::uint32_t partition = 0;
                for (const char c : name.substr(slash + 1U)) partition = partition << 8U | static_cast<std::uint8_t>(c);
                ranges = layout().ranges(table, partition);
            }
            for (const auto &range : ranges) status = status.ok() ? remove_range(range.begin, range.end) : status;
        }
        // It has everything now. A cluster of later divides it anew.
        places.insert(places.end(), moving.begin(), moving.end());
        for (const auto &row : places) {
            if (status.ok()) status = store_->del(tx, row.key);
        }
        if (status.ok()) status = store_->commit(tx);
        if (status.ok()) status = fs_->remove_file(data_dir_ + "/" + std::string(cluster::state_file));
        if (status.ok()) status = fs_->sync_dir(data_dir_);
    }
    if (tx.is_active()) store_->abort(tx);
    return status;
}

Status Database::start_cluster_locked() {
    schema_index_ = store_->committed_ts();
    return cluster_->start();
}

void Database::become_main(const std::function<bool()> &stopped) {
    // What the main server before this one had begun, and could not end
    while (!stopped()) {
        {
            const std::unique_lock gate(gate_, std::try_to_lock);
            std::unique_lock lock(lifecycle_mu_, std::defer_lock);
            const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(1);
            while (gate.owns_lock() && !stopped() && !lock.try_lock() && std::chrono::steady_clock::now() < until) std::this_thread::sleep_for(std::chrono::milliseconds(1));
            if (lock.owns_lock() && forget_rebuilds_locked().ok()) return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
}

Status Database::take_copy(const framework::PageStore::ChangeSource &rows, std::uint64_t index, std::uint64_t term, const std::function<bool()> &stopped) {
    // Close holds these locks while it waits for the threads of the cluster, so they are only tried.
    const auto lock_unless_stopped = [&](auto &lock) {
        while (!lock.try_lock()) {
            if (stopped()) return false;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return true;
    };
    const auto stops = [] { return error(UGARIT_ERR_IO, "The server stops"); };
    std::unique_lock backup(backup_mu_, std::defer_lock);
    if (!lock_unless_stopped(backup)) return stops();
    framework::PageCheckpoint copy;
    std::vector<framework::MvccRow> places;
    const framework::PageStore::ChangeSource watched = [&](framework::PageStore::Change *change, bool *end) {
        const auto got = rows(change, end);
        if (got.ok() && !*end && change->value && change->key.starts_with(cluster::placement_root)) places.push_back({change->key, *change->value});
        return got;
    };
    auto status = store_->write_copy(watched, &copy); // Statements go on with the data from before.
    if (!status.ok()) return status;
    std::unique_lock gate(gate_, std::defer_lock);
    std::unique_lock lock(lifecycle_mu_, std::defer_lock);
    if (!lock_unless_stopped(gate) || !lock_unless_stopped(lock)) return stops();
    status = store_->place_copy(index, term, &copy);
    framework::CheckpointMeta meta{};
    if (status.ok()) status = framework::CheckpointStore::create_checkpoint(*fs_, data_dir_, copy.wal_lsn, copy.encode(), &meta, wal_.get());
    if (status.ok()) status = places_->replace(index, places);
    if (!status.ok()) return status;
    store_->install_copy(copy);
    schema_index_.store(index, std::memory_order_release);
    framework::OrphanSweepResult swept{};
    (void)framework::CheckpointStore::sweep_orphans(*fs_, data_dir_, leases_, static_cast<std::uint64_t>(std::time(nullptr)), &swept, wal_.get());
    (void)remove_old_log_locked();
    return status;
}

} // namespace ugarit::dbms
