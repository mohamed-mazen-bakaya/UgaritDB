// What a database does when it is one of several servers with the same data

#include "cluster.hpp"
#include "sql_access.hpp"

#include "ugarit/framework/crypto_openssl.h"

#include <charconv>
#include <thread>
#include <utility>

namespace ugarit::dbms {

using framework::MvccTransaction;
using framework::Status;
using framework::StatusDetail;

namespace {

Status error(ugarit_status_t code, std::string text) { return Status::Error(code, StatusDetail::NONE, std::move(text)); }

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
        if (!rest.starts_with("gov/audit_log/") && !rest.starts_with("sequences/") && !rest.starts_with("cluster/") && !rest.starts_with("continuous/")) return true;
    }
    return false;
}

} // namespace

bool Database::main_locked() const { return !cluster_ || cluster_->is_main(); }

Status Database::standby_error_locked(const std::string &what) const {
    std::string main;
    for (const auto &server : cluster_->servers()) {
        if (server.role == "main") main = server.name + (server.client_address.empty() ? "" : " at " + server.client_address);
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
    net::SharedKey key{};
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
    net::SharedKey key{};
    auto status = cluster::check_config(*cfg.cluster);
    if (status.ok()) status = cluster::load_key(cfg.cluster->key_file, cfg.filesystem != nullptr ? std::string() : cfg.data_dir, key);
    ugarit_crypto_cleanse(key.data(), key.size());
    if (!status.ok()) return status;

    auto alone = cfg;
    alone.cluster.reset();
    alone.automatic_reclamation = alone.automatic_checkpoints = alone.automatic_vacuum = alone.automatic_retention = alone.automatic_views = false;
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
    if (cfg.leave_cluster) {
        if (!found) return error(UGARIT_ERR_NOT_FOUND, "This database is in no cluster");
        status = fs_->remove_file(data_dir_ + "/" + std::string(cluster::state_file));
        return status.ok() ? fs_->sync_dir(data_dir_) : status;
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
    net::SharedKey key{};
    status = cluster::load_key(cfg.cluster->key_file, cfg.filesystem != nullptr ? std::string() : data_dir_, key);
    if (!status.ok()) return status;
    cluster::Host host;
    host.store = store_.get();
    host.wal = wal_.get();
    host.fs = fs_;
    host.data_dir = data_dir_;
    host.applying = [this](const framework::LogEntry &entry) {
        if (changes_schema(entry)) schema_index_.store(entry.index, std::memory_order_release);
    };
    host.became_main = [this](const auto &stopped) { become_main(stopped); };
    host.take_copy = [this](const auto &rows, std::uint64_t index, std::uint64_t term, const auto &stopped) { return take_copy(rows, index, term, stopped); };
    cluster_ = std::make_unique<cluster::Cluster>(*cfg.cluster, key, std::move(state), std::move(host));
    ugarit_crypto_cleanse(key.data(), key.size());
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
    auto status = store_->write_copy(rows, &copy); // Statements go on with the data from before.
    if (!status.ok()) return status;
    std::unique_lock gate(gate_, std::defer_lock);
    std::unique_lock lock(lifecycle_mu_, std::defer_lock);
    if (!lock_unless_stopped(gate) || !lock_unless_stopped(lock)) return stops();
    status = store_->place_copy(index, term, &copy);
    framework::CheckpointMeta meta{};
    if (status.ok()) status = framework::CheckpointStore::create_checkpoint(*fs_, data_dir_, copy.wal_lsn, copy.encode(), &meta, wal_.get());
    if (!status.ok()) return status;
    store_->install_copy(copy);
    schema_index_.store(index, std::memory_order_release);
    framework::OrphanSweepResult swept{};
    (void)framework::CheckpointStore::sweep_orphans(*fs_, data_dir_, leases_, static_cast<std::uint64_t>(std::time(nullptr)), &swept, wal_.get());
    (void)remove_old_log_locked();
    return status;
}

} // namespace ugarit::dbms
