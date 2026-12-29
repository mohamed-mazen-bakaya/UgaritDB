#pragma once

#include "ugarit/dbms/sql.hpp"
#include "ugarit/dbms/sql_monitor.hpp"
#include "ugarit/dbms/sql_optimizer.hpp"
#include "ugarit/framework/backup_store.hpp"
#include "ugarit/framework/catalog.hpp"
#include "ugarit/framework/checkpoint.hpp"
#include "ugarit/framework/filesystem.hpp"
#include "ugarit/framework/keystore.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/status.hpp"
#include "ugarit/framework/ugarit_abi.h"
#include "ugarit/framework/wal.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <functional>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace ugarit::framework { struct AuthUserRecord; class MemoryBudget; class PasswordDerivationQueue; class Scheduler; class SpillSpace; }
namespace ugarit::dbms::sql { class SqlExecutor; }

namespace ugarit::dbms {

namespace sql_meta {
struct TableExtendedMeta;
}

struct AuditEvent;
struct SessionTxState;
struct SqlAccess;
namespace cluster {
class Cluster;
class Places;
struct DividedTable;
}
namespace models {
class Cache;
}
namespace prepared {
struct Appended;
}
namespace sql_codec {
struct Fragment;
struct Whole;
}

class SqlSession {
public:
    SqlSession() = default;

private:
    friend class Database;
    friend class TlsServer;
    [[nodiscard]] bool in_transaction() const;

    std::weak_ptr<const int> database_scope_;
    std::string username_;
    std::array<std::uint8_t, 16> credential_salt_{};
    mutable std::shared_ptr<SessionTxState> tx_state_;
};

// Several servers with the same data. One is the main server, which takes all changes, and
// the others follow it. When it is lost, a majority of the others elects another one.
struct ClusterConfig {
    std::string name;           // Of this server
    std::string listen;         // host:port for the other servers
    std::string address;        // Where the others reach it
    std::string client_address; // Where clients reach it
    std::string key_file;       // The same key on all servers
    std::chrono::milliseconds election_time{1500};
    // Log that stays for servers that were away. After more than that they get a copy of all data.
    std::uint64_t keep_log_bytes = 256ULL * 1024ULL * 1024ULL;
    std::size_t memory_log_bytes = 64ULL * 1024ULL * 1024ULL;
    std::chrono::milliseconds check_interval{std::chrono::hours{24}}; // Of comparing the data. 0 = only on command
    // Queries also run on servers with less to do, from this many statements at a time on. 1: always, and
    // servers with the same work take turns. 0: from the number of processors on
    bool share_queries = true;
    std::size_t share_from = 0;
    std::function<bool(const std::string &name)> reaches;             // For tests that cut connections
};

// What information_schema.cluster_servers shows
struct ClusterServer {
    std::string name;
    std::string role; // main, standby or unknown
    std::string state;
    std::string address;
    std::string client_address;
    bool votes = false;
    std::uint64_t applied_index = 0;
    std::int64_t delay_ms = -1; // How far behind the main server. -1: not known
    std::int64_t running = -1;  // Statements that it works on. -1: not known
};

struct DatabaseConfig {
    std::string data_dir;
    framework::WalConfig wal_config{};
    framework::KeyStoreProtection keystore_protection = framework::KeyStoreProtection::AUTO;
    // Encrypts the key store too, for example with a PKCS#11 device. A key store without this
    // protection gets it when the database is opened.
    std::shared_ptr<framework::KeyProvider> keystore_protector;
    std::string keystore_protector_id = "keystore";
    framework::FileSystem *filesystem = nullptr; // optional non-owning override; uses HostFileSystem when null
    bool sweep_orphans_on_open = true;
    std::size_t mvcc_auto_prune_threshold = 1024U;
    // Of a new database. 2: data on encrypted and compressed pages that are read when they
    // are needed. 1: as in older versions, all data in memory. An existing database keeps
    // its format until convert_storage.
    std::uint32_t storage_format = 2U;
    std::size_t page_cache_bytes = 256ULL * 1024ULL * 1024ULL;
    // With format 2: a checkpoint also starts when changes since the last one need this much memory.
    std::size_t checkpoint_memory_bytes = 128ULL * 1024ULL * 1024ULL;
    // Default on for host storage. Custom filesystems must opt in to concurrent callbacks.
    std::optional<bool> automatic_reclamation;
    // Checkpoints by log size and by time. On or off like automatic_reclamation.
    std::optional<bool> automatic_checkpoints;
    std::uint64_t checkpoint_log_bytes = 256ULL * 1024ULL * 1024ULL;
    std::chrono::milliseconds checkpoint_interval{std::chrono::minutes{5}}; // When there is something new
    // What VACUUM does, by itself: changes of column tables move into their blocks, and the
    // file gets smaller when half of it and at least vacuum_free_bytes are free. On or off like
    // automatic_reclamation.
    std::optional<bool> automatic_vacuum;
    std::chrono::milliseconds vacuum_interval{std::chrono::minutes{1}};
    std::uint64_t vacuum_free_bytes = 64ULL * 1024ULL * 1024ULL;
    // Removes partitions that are older than the RETENTION of their table. On or off like automatic_reclamation.
    std::optional<bool> automatic_retention;
    std::chrono::milliseconds retention_interval{std::chrono::minutes{1}};
    // Brings continuous materialized views up to date. On or off like automatic_reclamation.
    std::optional<bool> automatic_views;
    std::chrono::milliseconds view_interval{100};
    // Brings messages from Kafka into tables. On or off like automatic_reclamation.
    std::optional<bool> automatic_pipes;
    std::chrono::milliseconds pipe_interval{200}; // How soon a new pipe begins
    // Statements that write fail while the log is larger. 0 = the smaller of 32 GiB
    // and a quarter of the disk. Used unless wal_config sets a limit of its own.
    std::uint64_t max_log_bytes = 0U;
    // The keys of backups and of the log archive are wrapped by this provider.
    // BACKUP DATABASE and the archive need it.
    std::shared_ptr<framework::KeyProvider> backup_keys;
    std::string backup_key_id = "backup";
    bool compress_backups = true; // BACKUP DATABASE, with Zstandard
    // Copies the log here, at the latest this long after a change, so that a backup
    // can be restored up to any later moment. Empty = no archive.
    std::string archive_dir;
    std::chrono::milliseconds archive_interval{std::chrono::minutes{1}};
    std::size_t provisioning_queue_capacity = 16;
    std::uint64_t slow_query_threshold_ms = 100U;
    std::size_t max_query_rows = 0U; // 0 = unlimited (Resource Governor)
    std::chrono::milliseconds statement_timeout{0}; // 0 = unlimited
    // Estimates of the rows held, for one statement and for all together. 0 = unlimited.
    // Before a limit is reached, large sorts, joins and groups go to temporary files.
    std::size_t max_statement_memory_bytes = 0U;
    std::size_t statements_memory_bytes = 1024ULL * 1024ULL * 1024ULL;
    // For encrypted temporary files. Empty = the folder "temp" in data_dir, or none with a filesystem of your own.
    std::string temp_dir;
    // Threads that queries share. One query uses as many at most, and SET parallel_workers can give it fewer.
    // 0 = one for each core, 1 = every query runs in the thread of its session
    std::size_t query_threads = 0U;
    std::size_t parallel_min_rows = 20000U; // Smaller tables are read by one thread.
    std::uint64_t max_temp_bytes = 0U; // Of all statements. 0 = a quarter of the free disk space at the start
    // From where foreign tables may read: csv, parquet, postgresql, odbc. Empty: there are none.
    std::vector<std::string> foreign_sources;
    std::string foreign_dir; // The files of csv and parquet are below it.
    bool onnx_models = false; // Whether there is CREATE MODEL and PREDICT
    std::string model_dir;    // CREATE MODEL ... FROM 'file' reads files below it.
    std::optional<ClusterConfig> cluster;
    bool leave_cluster = false; // The database goes on alone, with all data that it has.
};

struct DatabaseOpenInfo {
    ugarit_uuid_t db_uuid{};
    std::uint64_t generation_id = 0;
    std::uint64_t checkpoint_lsn = 0;
    std::uint64_t last_lsn = 0;
    std::size_t replayed_wal_records = 0;
    bool clean_prior_shutdown = false;
    framework::OrphanSweepResult startup_sweep{};
};

struct CheckpointResult {
    framework::CheckpointMeta meta{};
    std::uint64_t snapshot_ts = 0;
    bool was_noop = false;
    framework::OrphanSweepResult sweep{};
};

struct DatabaseStats {
    bool is_open = false;
    bool is_poisoned = false;
    ugarit_uuid_t db_uuid{};
    std::uint64_t generation_id = 0;
    std::uint64_t checkpoint_lsn = 0;
    std::uint64_t last_lsn = 0;
    std::uint64_t applied_wal_lsn = 0;
    std::uint32_t active_key_id = 0;
    std::uint64_t committed_ts = 0;
    std::size_t active_snapshots = 0;
    std::size_t total_versions = 0;
    ugarit_status_t reclamation_status = UGARIT_OK;
    ugarit_status_t checkpoint_status = UGARIT_OK; // Of the last automatic checkpoint
    std::uint64_t automatic_checkpoints = 0;
    ugarit_status_t vacuum_status = UGARIT_OK; // Of the last automatic one
    std::uint64_t automatic_merges = 0;        // Of the changes of one table
    std::uint64_t automatic_shrinks = 0;
    ugarit_status_t retention_status = UGARIT_OK; // Of the last search for old partitions
    std::uint64_t removed_partitions = 0;
    bool archives_log = false;
    ugarit_status_t archive_status = UGARIT_OK; // Of the last copy to the archive
    std::uint64_t archived_lsn = 0;             // All log up to here is in the archive
    std::uint64_t log_bytes = 0;     // Size of the finished log files that are still needed
    std::uint64_t max_log_bytes = 0; // 0 = left to wal_config
    std::uint32_t storage_format = 0;
    std::uint64_t statement_memory = 0;   // Of the statements that run now
    std::uint64_t temp_bytes = 0;         // In temporary files now
    std::uint64_t temp_bytes_written = 0; // Since the start
    std::size_t version_bytes = 0;       // Memory for changes that are not on pages yet
    framework::PageStoreStats pages{};   // With format 2
};

struct NativeFilterDiagnostics {
    bool avx2_selected = false;
    bool has_avx2 = false;
    bool osxsave_verified = false;
    std::string selected_routine;
    std::string fallback_reason;
};

struct StatisticsCache;
std::shared_ptr<StatisticsCache> make_statistics_cache();

class Database {
public:
    Database();
    ~Database();

    Database(const Database &) = delete;
    Database &operator=(const Database &) = delete;
    Database(Database &&) = delete;
    Database &operator=(Database &&) = delete;

    [[nodiscard]] static framework::Status init_fresh(
        const DatabaseConfig &cfg,
        ugarit_uuid_t *out_uuid = nullptr,
        const ugarit_uuid_t *explicit_uuid = nullptr);

    [[nodiscard]] static framework::Status restore_from_backup(
        framework::FileSystem *fs,
        const std::string &backup_dir,
        const std::string &target_data_dir,
        framework::KeyProvider *kek_provider,
        const framework::RestoreOptions &opts,
        framework::RestoreResult *out_result);

    [[nodiscard]] framework::Status open(
        const DatabaseConfig &cfg,
        DatabaseOpenInfo *out_info = nullptr,
        std::uint64_t now_epoch_s = 0);

    // Makes a cluster with this server only, from a database that is not open. The others
    // begin with an empty database, and join when cluster_command({"add", ...}) names them.
    [[nodiscard]] static framework::Status create_cluster(const DatabaseConfig &cfg);
    [[nodiscard]] std::vector<ClusterServer> cluster_servers() const;
    // status, add <name> <address> vote|no-vote, remove <name>, promote <name>, check
    [[nodiscard]] framework::Status cluster_command(const std::vector<std::string> &words, std::string &answer);
    // The same for a server that runs, from outside. Whoever has the key file may do it.
    [[nodiscard]] static framework::Status ask_cluster(const std::string &address, const std::string &key_file,
                                                       const std::vector<std::string> &words, std::string &answer,
                                                       std::vector<ClusterServer> *servers = nullptr);
    // Whether this server is the main one now. Always true without a cluster
    [[nodiscard]] bool takes_changes() const;

    [[nodiscard]] framework::Status checkpoint(
        CheckpointResult *out_result = nullptr,
        std::uint64_t now_epoch_s = 0,
        bool sweep_after = true);

    // Moves a database with format 1 to format 2. It needs a moment without transactions.
    // Older versions cannot open it afterwards, so make a backup first.
    [[nodiscard]] framework::Status convert_storage();

    // Moves data to free places in the page file, and gives the rest back to the disk.
    // Statements go on meanwhile. Does nothing with format 1.
    [[nodiscard]] framework::Status shrink_storage();

    [[nodiscard]] framework::Status sweep_orphans(
        std::uint64_t now_epoch_s,
        framework::OrphanSweepResult *out_result);

    // Other sessions go on reading and writing. The files are checked after writing.
    [[nodiscard]] framework::Status create_backup(
        const std::string &backup_dir,
        framework::KeyProvider *kek_provider,
        const std::string &kek_id,
        const framework::BackupOptions &opts,
        framework::BackupManifest *out_manifest);

    [[nodiscard]] framework::Status rotate_wal_key(std::uint32_t *out_new_key_id = nullptr);
    // Writes all data again with a new key, while other sessions go on, and deletes the old
    // keys. They stay when the archive does not have the old log yet; call it again then.
    [[nodiscard]] framework::Status change_key(std::uint32_t *out_new_key_id = nullptr, bool *out_old_deleted = nullptr);
    // Replaces what protects the key store. Null removes it.
    [[nodiscard]] framework::Status protect_keystore(std::shared_ptr<framework::KeyProvider> protector, const std::string &key_id);

    // Returns WRITE_BUSY while transactions are active. Finish them and retry.
    [[nodiscard]] framework::Status close();

    // Reclaim retired table and index data in at most max_batches durable WAL transactions.
    [[nodiscard]] framework::Status reclaim_dropped_tables(std::size_t max_batches,
                                                           std::size_t *out_batches = nullptr);

    // Local operator API. A database can be bootstrapped once with explicit credentials.
    [[nodiscard]] framework::Status bootstrap_admin(std::string_view username, std::string_view password);

    [[nodiscard]] framework::Status authenticate(std::string_view username, std::string_view password,
                                                SqlSession &out);

    // Authenticated, single-statement execution. Account passwords are supplied separately.
    [[nodiscard]] framework::Status execute_sql(const SqlSession &session, std::string_view input,
                                               sql::QueryResult &out, std::string_view new_user_password = {});

    // The following transaction primitives are for trusted embedded callers.
    [[nodiscard]] framework::Status begin_transaction(framework::MvccTransaction &tx);
    [[nodiscard]] framework::Status commit_transaction(framework::MvccTransaction &tx,
                                                       std::uint64_t *out_commit_ts = nullptr);
    void abort_transaction(framework::MvccTransaction &tx);

    // Stages one table, index, or routine DDL statement in tx. A staging failure aborts tx.
    // The caller commits successful changes with commit_transaction().
    [[nodiscard]] framework::Status execute_ddl(framework::MvccTransaction &tx,
                                                std::string_view input);

    // Executes SELECT or stages INSERT, UPDATE, or DELETE in the caller's transaction.
    // A write execution failure aborts tx. The caller commits successful writes.
    [[nodiscard]] framework::Status execute_dml(framework::MvccTransaction &tx,
                                                std::string_view input,
                                                sql::QueryResult &out);

    // Merge committed column-table delta rows into a new immutable segment.
    [[nodiscard]] framework::Status merge_column_table(std::string_view table_name);

    // Transactionally convert an existing table between Row and Column storage.
    [[nodiscard]] framework::Status convert_table_storage(std::string_view table_name, TableStorageKind target_kind);

    // Returns the persisted storage kind for an existing table. Tables without
    // DBMS storage metadata (legacy v1 tables) resolve to Row.
    [[nodiscard]] framework::Status get_table_storage_kind(
        const framework::MvccTransaction &tx,
        std::string_view table_name,
        TableStorageKind &out_kind) const;

    // The name uses catalog spelling after SQL identifier normalization.
    [[nodiscard]] framework::Status get_routine(const framework::MvccTransaction &tx,
                                                sql::RoutineKind kind,
                                                std::string_view name,
                                                sql::RoutineSignature &out) const;

    // Execute a stored UgaritScript procedure or function inside tx.
    [[nodiscard]] framework::Status call_routine(framework::MvccTransaction &tx,
                                                 sql::RoutineKind kind,
                                                 std::string_view name,
                                                 const std::vector<sql::Value> &args,
                                                 sql::QueryResult &out);

    [[nodiscard]] bool is_open() const;
    [[nodiscard]] bool is_poisoned() const;
    [[nodiscard]] DatabaseStats stats() const;
    [[nodiscard]] sql::QueryResult health() const; // The rows of SHOW HEALTH
    [[nodiscard]] NativeFilterDiagnostics native_filter_diagnostics() const;

    // Borrowed embedding interfaces. Keep the Database alive and open, and
    // synchronize these accesses with any concurrent open, close or destruction.
    [[nodiscard]] framework::MvccStore *store() noexcept { return store_.get(); }
    [[nodiscard]] const framework::MvccStore *store() const noexcept { return store_.get(); }
    [[nodiscard]] framework::Catalog *catalog() noexcept { return catalog_.get(); }
    [[nodiscard]] const framework::Catalog *catalog() const noexcept { return catalog_.get(); }
    [[nodiscard]] framework::WalEngine *wal() noexcept { return wal_.get(); }
    [[nodiscard]] const framework::WalEngine *wal() const noexcept { return wal_.get(); }
    [[nodiscard]] framework::CheckpointLeaseManager &lease_manager() noexcept { return leases_; }
    [[nodiscard]] const framework::CheckpointLeaseManager &lease_manager() const noexcept { return leases_; }
    [[nodiscard]] const std::string &data_dir() const noexcept { return data_dir_; }
    [[nodiscard]] SqlMonitor &monitor() noexcept { return monitor_; }
    [[nodiscard]] const SqlMonitor &monitor() const noexcept { return monitor_; }

private:
    friend class TlsServer;
    friend class sql::SqlExecutor;
    friend struct SqlAccess;
    framework::Status authorize_listener(const SqlSession &session, std::array<std::uint8_t, 32> &secret);
    framework::Status load_scram_verifier(std::string_view username, framework::AuthUserRecord &record,
                                         SqlSession &pending);
    framework::Status validate_scram_session(const SqlSession &pending);
    framework::Status execute_sql_bounded(const SqlSession &session, std::string_view input,
                                           sql::QueryResult &out, std::string_view new_user_password,
                                           std::size_t result_budget);
    void reset_components_locked() noexcept;
    framework::Status execute_ddl_locked(framework::MvccTransaction &tx, const sql::Statement &statement);
    framework::Status execute_dml_locked(framework::MvccTransaction &tx, const sql::Statement &statement,
                                        sql::QueryResult &out,
                                        std::size_t result_budget = std::numeric_limits<std::size_t>::max(),
                                        std::string_view caller_user = {},
                                        bool caller_is_admin = true,
                                        std::string_view raw_sql = {});
    framework::Status execute_analytics_select_locked(framework::MvccTransaction &tx,
                                                      const sql::Select &select,
                                                      sql::QueryResult &out,
                                                      std::size_t result_budget,
                                                      std::string_view caller_user = {},
                                                      bool caller_is_admin = true,
                                                      std::vector<sql::ColumnExtDef> *out_exts = nullptr);
    framework::Status execute_expr_mutation_locked(framework::MvccTransaction &tx,
                                                   const sql::Statement &statement,
                                                   sql::QueryResult &out,
                                                   std::size_t result_budget,
                                                   std::string_view caller_user = {},
                                                   bool caller_is_admin = true);
    framework::Status authorize_routine_execute_locked(const framework::MvccTransaction &tx,
                                                       std::string_view username,
                                                       sql::RoutineKind kind,
                                                       std::string_view routine_name) const;
    framework::Status get_table_storage_kind_locked(const framework::MvccTransaction &tx,
                                                    std::string_view table_name,
                                                    TableStorageKind &out_kind) const;
    framework::Status get_routine_locked(const framework::MvccTransaction &tx,
                                         sql::RoutineKind kind,
                                         std::string_view name,
                                         sql::RoutineSignature &out) const;
    framework::Status call_routine_as(framework::MvccTransaction &tx,
                                      sql::RoutineKind kind,
                                      std::string_view name,
                                      const std::vector<sql::Value> &args,
                                      std::string_view caller_user,
                                      bool caller_is_admin,
                                      std::size_t depth,
                                      sql::QueryResult &out,
                                      std::size_t result_budget);
    framework::Status write_table_storage_kind_locked(framework::MvccTransaction &tx,
                                                      std::string_view table_name,
                                                      TableStorageKind kind);
    framework::Status stage_convert_table_storage(framework::MvccTransaction &tx,
                                                  std::string_view table_name,
                                                  TableStorageKind target_kind);
    framework::Status stage_drop_table(framework::MvccTransaction &tx, const sql::DropTable &drop,
                                       bool keep_dependent_views = false);
    framework::Status stage_create_index(framework::MvccTransaction &tx, const sql::CreateIndex &index);
    framework::Status stage_drop_index(framework::MvccTransaction &tx, const sql::DropIndex &index);
    framework::Status stage_alter_add_column(framework::MvccTransaction &tx, const sql::AlterTableAddColumn &alter);
    framework::Status stage_alter_change(framework::MvccTransaction &tx, const sql::AlterTableChange &alter);
    framework::Status rename_table_locked(framework::MvccTransaction &tx, const framework::TableSchema &table, const std::string &new_name);
    framework::Status rename_column_locked(framework::MvccTransaction &tx, framework::TableSchema table, const std::string &column, const std::string &new_name);
    // Gives the value of an expression for each row.
    framework::Status eval_for_rows_locked(framework::MvccTransaction &tx, const framework::TableSchema &table, std::string_view expression,
                                           const std::map<std::string, std::vector<sql::Value>> &rows,
                                           const std::function<framework::Status(const std::string &, sql::Value &&)> &each);
    framework::Status stage_alter_drop_column(framework::MvccTransaction &tx, const sql::AlterTableDropColumn &alter);
    framework::Status stage_create_view(framework::MvccTransaction &tx, const sql::CreateView &view);
    framework::Status stage_drop_view(framework::MvccTransaction &tx, const sql::DropView &view);
    framework::Status stage_create_graph(framework::MvccTransaction &tx, const sql::CreateGraph &graph);
    framework::Status stage_drop_graph(framework::MvccTransaction &tx, const sql::DropGraph &graph);
    framework::Status stage_create_server(framework::MvccTransaction &tx, const sql::CreateServer &server);
    framework::Status stage_drop_server(framework::MvccTransaction &tx, const sql::DropServer &server);
    framework::Status stage_create_stream(framework::MvccTransaction &tx, const sql::CreateStream &create);
    framework::Status stage_create_pipe(framework::MvccTransaction &tx, const sql::CreatePipe &create, std::string_view caller_user, bool caller_is_admin);
    void run_pipes(std::stop_token stop);
    // Queries that a server with less to do runs, in cluster_share.cpp
    [[nodiscard]] bool may_share_locked(const framework::MvccTransaction &tx, std::string_view text, unsigned depth) const;
    framework::Status share_query_locked(framework::MvccTransaction &tx, const sql::Select &query, std::string_view text, const std::string &user, bool admin,
                                         std::size_t result_budget, sql::QueryResult &out, bool &done);
    framework::Status run_whole_locked(framework::MvccTransaction &tx, const sql_codec::Whole &whole, const std::function<framework::Status(std::string &&part)> &send);
    // Transactions that wait for COMMIT PREPARED or ROLLBACK PREPARED
    framework::Status load_prepared_locked();
    framework::Status prepare_locked(framework::MvccTransaction &tx, const std::string &name, const std::string &owner, const std::vector<prepared::Appended> &appended);
    framework::Status finish_prepared_locked(const std::string &name, const std::string &user, bool admin, bool commits);
    void run_pipe(std::stop_token stop, const std::string &name, const std::vector<std::uint8_t> &definition);
    framework::Status stage_create_foreign_table(framework::MvccTransaction &tx, const sql::CreateForeignTable &create);
    framework::Status stage_create_trigger(framework::MvccTransaction &tx, const sql::CreateTrigger &trig);
    framework::Status stage_drop_trigger(framework::MvccTransaction &tx, const sql::DropTrigger &trig);
    framework::Status execute_copy_locked(framework::MvccTransaction &tx,
                                          const sql::CopyTable &copy,
                                          sql::QueryResult &out,
                                          std::size_t result_budget,
                                          std::string_view caller_user,
                                          bool caller_is_admin);
    framework::Status fire_triggers_locked(framework::MvccTransaction &tx,
                                           std::string_view table_name,
                                           sql::TriggerTiming timing,
                                           sql::TriggerEvent event,
                                           const framework::TableSchema &schema,
                                           const std::vector<sql::Value> *old_row,
                                           const std::vector<sql::Value> *new_row,
                                           std::string_view caller_user,
                                           bool caller_is_admin,
                                           std::size_t depth);
    framework::Status check_write_constraints_locked(framework::MvccTransaction &tx,
                                                     const framework::TableSchema &table,
                                                     std::vector<sql::Value> &row);
    // The parent rows found are guarded, so that they cannot be deleted before
    // this transaction ends.
    framework::Status check_foreign_keys_locked(framework::MvccTransaction &tx,
                                                const framework::TableSchema &table,
                                                const std::vector<sql::Value> &row);
    framework::Status row_exists_locked(const framework::MvccTransaction &tx, const framework::TableSchema &table,
                                        std::string_view rid, bool columnar, bool &found) const;
    framework::Status find_rows_locked(const framework::MvccTransaction &tx, const framework::TableSchema &table,
                                       bool columnar, const std::vector<std::size_t> &columns,
                                       const std::vector<sql::Value> &values,
                                       std::vector<std::pair<std::string, std::vector<sql::Value>>> &out) const;
    // new_row is null for DELETE. ON DELETE CASCADE deletes the dependent rows.
    framework::Status enforce_parent_fk_locked(framework::MvccTransaction &tx,
                                               const framework::TableSchema &parent,
                                               std::string_view parent_rid,
                                               const std::vector<sql::Value> &old_row,
                                               const std::vector<sql::Value> *new_row,
                                               std::string_view caller_user,
                                               bool caller_is_admin,
                                               std::size_t depth);
    // Columns of this table that a FOREIGN KEY refers to.
    framework::Status fk_referenced_columns_locked(const framework::MvccTransaction &tx,
                                                   std::string_view table_name,
                                                   std::unordered_set<std::string> &columns) const;
    framework::Status ensure_composite_pk_index_locked(framework::MvccTransaction &tx,
                                                       const framework::TableSchema &table);
    framework::Status update_composite_indexes_locked(framework::MvccTransaction &tx,
                                                      const framework::TableSchema &table,
                                                      std::string_view rid,
                                                      const std::vector<sql::Value> *old_row,
                                                      const std::vector<sql::Value> *new_row,
                                                      // The other state of the same row: what is equal stays as it is
                                                      const std::vector<sql::Value> *other_row = nullptr);
    framework::Status visit_rows_locked(const framework::MvccTransaction &tx, const framework::TableSchema &table,
                                        const std::function<framework::Status(const std::string &rid, const std::vector<sql::Value> &cells)> &visit) const;
    // Names for storages that nothing uses, not even what is still being removed.
    framework::Status new_index_storages_locked(const framework::MvccTransaction &tx, const framework::TableSchema &table,
                                                const sql_meta::TableExtendedMeta &meta, std::size_t count,
                                                std::vector<std::string> &out) const;
    framework::Status eval_row_check_locked(framework::MvccTransaction &tx,
                                            const framework::TableSchema &table,
                                            const std::vector<sql::Value> &row,
                                            std::string_view check_sql,
                                            bool &out_passed);
    framework::Status stage_create_policy(framework::MvccTransaction &tx, const sql::CreatePolicy &pol);
    framework::Status stage_drop_policy(framework::MvccTransaction &tx, const sql::DropPolicy &pol);
    framework::Status stage_create_masking_policy(framework::MvccTransaction &tx, const sql::CreateMaskingPolicy &pol);
    framework::Status stage_drop_masking_policy(framework::MvccTransaction &tx, const sql::DropMaskingPolicy &pol);
    framework::Status stage_label_column(framework::MvccTransaction &tx, const sql::LabelColumn &lbl);
    // Gives all columns of a copy the highest label of what its query reads.
    framework::Status label_copy_locked(framework::MvccTransaction &tx, const sql::Select &query, const std::string &copy,
                                        const std::vector<framework::ColumnDef> &columns);
    framework::Status stage_create_audit_policy(framework::MvccTransaction &tx, const sql::CreateAuditPolicy &pol);
    framework::Status stage_drop_audit_policy(framework::MvccTransaction &tx, const sql::DropAuditPolicy &pol);
    framework::Status stage_create_partition(framework::MvccTransaction &tx, const sql::CreatePartition &part);
    framework::Status stage_alter_partition(framework::MvccTransaction &tx, const sql::AlterPartition &change);
    framework::Status stage_alter_retention(framework::MvccTransaction &tx, const sql::AlterRetention &change);
    framework::Status stage_alter_copies(framework::MvccTransaction &tx, const sql::AlterCopies &change);
    // The rows of a table by row ID, and storing them in a table without rows
    framework::Status read_rows_locked(const framework::MvccTransaction &tx, const framework::TableSchema &table,
                                       std::map<std::string, std::vector<sql::Value>> &rows) const;
    framework::Status store_rows_locked(framework::MvccTransaction &tx, const framework::TableSchema &table,
                                        const std::map<std::string, std::vector<sql::Value>> &rows);
    // Gives a table other columns or other places for its rows. rows have the new
    // columns; split_before says whether their IDs start with a partition.
    framework::Status rebuild_table_locked(framework::MvccTransaction &tx, const framework::TableSchema &old_table,
                                           std::vector<framework::ColumnDef> columns, sql_meta::TableExtendedMeta meta,
                                           std::map<std::string, std::vector<sql::Value>> rows, bool split_before,
                                           const std::string &new_name = {});
    // Gives the partitions of a table from before format 2 their own storage.
    framework::Status split_partitions(std::string_view table_name);
    framework::Status stage_analyze_table(framework::MvccTransaction &tx, const sql::AnalyzeTable &analyze);
    static framework::Status require_schema(framework::MvccStore &store, framework::MvccTransaction &tx, std::string_view name);
    framework::Status apply_search_path_locked(const framework::MvccTransaction &tx, const std::vector<std::string> &path,
                                               std::string_view input, sql::Statement &statement,
                                               std::string &rewritten) const;
    framework::Status stage_create_schema(framework::MvccTransaction &tx, const sql::CreateSchema &schema, std::string_view owner);
    framework::Status stage_drop_schema(framework::MvccTransaction &tx, const sql::DropSchema &schema);
    framework::Status stage_create_sequence(framework::MvccTransaction &tx, const sql::CreateSequence &seq);
    framework::Status stage_drop_sequence(framework::MvccTransaction &tx, const sql::DropSequence &seq);
    framework::Status stage_create_materialized_view(framework::MvccTransaction &tx, const sql::CreateMaterializedView &mv,
                                                     std::string_view caller_user, bool caller_is_admin, std::size_t result_budget);
    framework::Status stage_refresh_materialized_view(framework::MvccTransaction &tx, const sql::RefreshMaterializedView &mv,
                                                      std::string_view caller_user, bool caller_is_admin, std::size_t result_budget);
    framework::Status stage_create_model(framework::MvccTransaction &tx, const sql::CreateModel &create,
                                         std::string_view caller_user, bool caller_is_admin, std::size_t result_budget);
    // What a function that is stored in the database returns
    std::optional<framework::ColumnType> type_of_call_locked(const framework::MvccTransaction &tx, const sql::Expr &call) const;
    // Whether a continuous view can have this query
    framework::Status check_continuous_locked(framework::MvccTransaction &tx, const sql::Select &query);
    // Adds what has changed since the last time to a continuous view, or reads its whole table again.
    framework::Status keep_view_locked(framework::MvccTransaction &tx, const std::string &name, bool from_table);
    // Gives a table that is stored by rows this row under an ID that the caller chose, or none.
    framework::Status replace_row_locked(framework::MvccTransaction &tx, const framework::TableSchema &table,
                                         const std::string &rid, const std::vector<sql::Value> *after);
    void run_views(std::stop_token stop);
    framework::Status stage_drop_materialized_view(framework::MvccTransaction &tx, const sql::DropMaterializedView &mv);
    // Leaves out events that no audit policy asks for. The numbers are unique
    // even when the transaction is rolled back.
    framework::Status append_audit_events_locked(framework::MvccTransaction &tx,
                                                 std::string_view username,
                                                 const std::vector<AuditEvent> &events,
                                                 std::string_view status_str);
    // For events that must stay when the audited transaction is rolled back.
    framework::Status commit_audit_events_locked(std::string_view username,
                                                 const std::vector<AuditEvent> &events,
                                                 std::string_view status_str);
    // Lists what a statement of a trigger reaches, if the statement is audited.
    framework::Status audit_script_statement_locked(const framework::MvccTransaction &tx,
                                                    const sql::Statement &statement);
    // Stores the sequence numbers given out. Needed before a caller sees them.
    framework::Status flush_sequences_locked();
    // Gives up the transaction of a failed write, except in a session's
    // transaction block, which ROLLBACK TO SAVEPOINT can still repair.
    void discard_locked(framework::MvccTransaction &tx);

    framework::Status reclaim_dropped_tables_locked(std::size_t max_batches, std::size_t *out_batches);
    [[nodiscard]] framework::Status checkpoint_locked(CheckpointResult *out_result, std::uint64_t now_epoch_s,
                                                      bool sweep_after);
    // For a database with pages. Needs backup_mu_, which keeps the database open, and not
    // lifecycle_mu_, so statements go on.
    [[nodiscard]] framework::Status checkpoint_pages(CheckpointResult *out_result, std::uint64_t now_epoch_s,
                                                     bool sweep_after,
                                                     framework::PageRewrite rewrite = framework::PageRewrite::None);
    [[nodiscard]] framework::Status attach_pages(const framework::Manifest &manifest,
                                                 const framework::PageCheckpoint *checkpoint);
    [[nodiscard]] framework::Status data_key(std::uint32_t id, std::string_view purpose, framework::PageKey *out);
    // Deletes the parts of the log that the last checkpoint covers.
    [[nodiscard]] framework::Status remove_old_log_locked(bool also_for_cluster = false);
    std::uint64_t measure_log(); // Returns the part that a checkpoint would make superfluous
    void archive_log_locked(bool now); // Needs backup_mu_
    [[nodiscard]] framework::Status backup_statement(const SqlSession &session, const sql::BackupDatabase &backup,
                                                     sql::QueryResult &out);
    [[nodiscard]] framework::Status change_key_statement(const SqlSession &session, sql::QueryResult &out);
    // Work of an administrator that takes long. It runs without a lock on the database.
    [[nodiscard]] framework::Status run_as_admin(const SqlSession &session, const std::string &action, const std::string &object,
                                                 const std::function<framework::Status()> &work);
    // Runs without a lock on the database, except for moments.
    [[nodiscard]] framework::Status vacuum_statement(const SqlSession &session, const sql::VacuumStmt &vacuum,
                                                     sql::QueryResult &out);
    [[nodiscard]] framework::Status reindex_statement(const SqlSession &session, const sql::Reindex &reindex, sql::QueryResult &out);
    // Builds indexes again while others write to the table. Without a name all, or only bitmap indexes.
    [[nodiscard]] framework::Status rebuild_indexes(const std::string &table_name, const std::optional<std::string> &index,
                                                    bool only_bitmaps, std::vector<std::string> &names);
    [[nodiscard]] framework::Status check_indexes(const std::string &table_name, const std::optional<std::string> &index, sql::QueryResult &out);
    // Alone in the database, and when no transaction uses the table. Commits when work succeeds.
    [[nodiscard]] framework::Status change_table_alone(const std::string &table_name, const std::function<framework::Status(framework::MvccTransaction &)> &work);
    // In one step, when nothing else uses the database
    [[nodiscard]] framework::Status rebuild_bitmaps_locked(const std::string &table_name);
    // After a REINDEX that did not end: removes what it has built.
    [[nodiscard]] framework::Status forget_rebuild_locked(framework::MvccTransaction &tx, const std::string &table_name);
    [[nodiscard]] framework::Status forget_rebuilds_locked();
    // ---- With other servers
    [[nodiscard]] framework::Status join_cluster_locked(const DatabaseConfig &cfg, bool has_data, bool &joins);
    [[nodiscard]] framework::Status start_cluster_locked();
    [[nodiscard]] framework::Status take_copy(const framework::PageStore::ChangeSource &rows, std::uint64_t index, std::uint64_t term,
                                              const std::function<bool()> &stopped);
    void become_main(const std::function<bool()> &stopped);
    [[nodiscard]] framework::Status run_fragment(std::string_view body, const std::function<framework::Status(std::string &&part)> &send, const std::function<bool()> &stopped);
    [[nodiscard]] framework::Status execute_fragment_locked(framework::MvccTransaction &tx, const sql_codec::Fragment &fragment,
                                                            const std::function<framework::Status(std::string &&part)> &send);
    // Tables with a rule about the servers for their partitions
    [[nodiscard]] framework::Status divided_tables(const framework::MvccTransaction &tx, std::vector<cluster::DividedTable> &out) const;
    // A database that is opened alone needs all rows. server: who it was in the cluster that it leaves
    [[nodiscard]] framework::Status check_complete_locked(const std::string &server);
    [[nodiscard]] framework::Status remove_range(const std::string &start, const std::string &end);
    [[nodiscard]] bool main_locked() const;
    [[nodiscard]] framework::Status standby_error_locked(const std::string &what) const;
    [[nodiscard]] DatabaseStats stats_locked() const;
    [[nodiscard]] sql::QueryResult health_locked() const; // SHOW HEALTH and information_schema.health

    struct Maintenance;
    void run_maintenance(std::stop_token stop);
    void remove_old_partitions(std::stop_token stop);
    void remove_old_changes(std::stop_token stop);
    void maintain_log(Maintenance &state, std::stop_token stop);
    void vacuum_by_itself(Maintenance &state, std::stop_token stop);
    [[nodiscard]] framework::Status merge_column_table_locked(std::string_view table_name);
    [[nodiscard]] framework::Status shrink_storage_locked(); // Needs backup_mu_

    // Held while files of the log and of checkpoints are copied, and to remove
    // them, to rotate keys and to close. Locked before lifecycle_mu_.
    std::mutex backup_mu_;
    [[nodiscard]] framework::Status write_backup(
        const std::string &backup_dir,
        framework::KeyProvider *kek_provider,
        const std::string &kek_id,
        const framework::BackupOptions &opts,
        framework::BackupManifest *out_manifest);
    // The backup of a server with only some of the rows: it gets the others first, into a database beside its own.
    [[nodiscard]] framework::Status back_up_divided(
        const std::string &backup_dir,
        framework::KeyProvider *kek_provider,
        const std::string &kek_id,
        const framework::BackupOptions &opts,
        framework::BackupManifest *out_manifest);
    std::mutex divided_backup_mu_; // One after the other
    framework::KeyStoreProtection keystore_protection_ = framework::KeyStoreProtection::AUTO;
    void note_backup(const framework::Status &status);
    // Of the last backup since the database was opened
    std::atomic<ugarit_status_t> backup_status_{UGARIT_OK};
    std::atomic<std::int64_t> backup_time_{0}; // 0: none
    mutable std::shared_mutex lifecycle_mu_;
    // Statements pass through before they lock lifecycle_mu_. Whoever holds it
    // gets the exclusive lock once the running statements end.
    std::mutex gate_;
    framework::WalConfig wal_config_{};
    std::string data_dir_;
    framework::CheckpointLeaseManager leases_;
    bool open_ = false;
    std::shared_ptr<const int> session_scope_;

    // Destruction order is reverse of declaration:
    // catalog_ -> store_ -> wal_ -> ks_ -> owned_fs_
    std::unique_ptr<framework::HostFileSystem> owned_fs_;
    framework::FileSystem *fs_ = nullptr;
    std::unique_ptr<framework::LocalKeyStore> ks_;
    std::unique_ptr<framework::WalEngine> wal_;
    std::unique_ptr<cluster::Places> places_; // Null without other servers
    std::unique_ptr<framework::MvccStore> store_;
    std::unique_ptr<framework::Catalog> catalog_;
    std::unique_ptr<cluster::Cluster> cluster_; // Null without other servers
    std::string left_cluster_as_; // While the database is opened to leave its cluster
    // The last commit that changed a schema, by which the plans of all servers know that they are old
    std::atomic<std::uint64_t> schema_index_{0};
    ugarit_status_t reclamation_status_ = UGARIT_OK;
    std::atomic<ugarit_status_t> checkpoint_status_{UGARIT_OK};
    std::atomic<std::uint64_t> automatic_checkpoints_{0};
    bool vacuums_ = false;
    bool retains_ = false; // Removes old partitions
    std::chrono::milliseconds retention_interval_{};
    std::atomic<ugarit_status_t> retention_status_{UGARIT_OK};
    std::atomic<std::uint64_t> removed_partitions_{0};
    std::chrono::milliseconds vacuum_interval_{};
    std::uint64_t vacuum_free_bytes_ = 0;
    std::atomic<ugarit_status_t> vacuum_status_{UGARIT_OK};
    std::atomic<std::uint64_t> automatic_merges_{0}, automatic_shrinks_{0};
    std::atomic<std::uint64_t> log_bytes_{0}; // Kept current by the worker and by checkpoints
    std::mutex log_sizes_mu_;
    std::map<std::uint64_t, std::uint64_t> log_sizes_; // By segment number
    std::shared_ptr<framework::KeyProvider> backup_keys_;
    std::string backup_key_id_;
    bool compress_backups_ = true;
    std::string archive_dir_;
    std::chrono::milliseconds archive_interval_{0};
    std::chrono::steady_clock::time_point last_seal_{};
    std::atomic<std::uint64_t> archived_segment_{0};
    std::atomic<std::uint64_t> archived_lsn_{0};
    std::atomic<ugarit_status_t> archive_status_{UGARIT_OK};
    std::uint64_t checkpoint_log_bytes_ = 0;
    std::size_t checkpoint_memory_bytes_ = 0;
    std::size_t page_cache_bytes_ = 0;
    ugarit_uuid_t db_uuid_{};
    std::atomic<std::uint32_t> active_key_{0};
    std::mutex data_keys_mu_;
    std::map<std::pair<std::uint32_t, std::string>, framework::PageKey, std::less<>> data_keys_;
    std::chrono::milliseconds checkpoint_interval_{0};
    std::uint64_t max_log_bytes_ = 0;
    bool reclaims_ = false;
    bool checkpoints_ = false;
    std::shared_ptr<framework::PasswordDerivationQueue> provisioning_;
    std::jthread maintenance_worker_;
    std::jthread view_worker_;
    std::chrono::milliseconds view_interval_{};
    mutable std::mutex view_errors_mu_;
    std::map<std::string, std::string> view_errors_; // Of views that could not be brought up to date
    bool shares_queries_ = true;
    std::size_t share_from_ = 0;
    mutable std::atomic<std::size_t> running_{0}; // Statements that this server works on itself
    std::mutex prepared_mu_;
    std::map<std::string, framework::MvccTransaction> prepared_; // By name. They hold their locks.
    std::atomic<std::uint64_t> prepared_term_{0};                // Of the cluster when they were loaded, 0 for not yet
    std::jthread pipe_worker_;
    std::chrono::milliseconds pipe_interval_{};
    mutable std::mutex pipe_errors_mu_;
    std::map<std::string, std::string> pipe_errors_; // The last error of each pipe
    SqlMonitor monitor_;
    mutable sql::SqlPlanCache plan_cache_{256U};
    std::shared_ptr<StatisticsCache> statistics_ = make_statistics_cache();
    std::atomic<std::uint64_t> schema_epoch_{1U};
    std::vector<std::string> foreign_sources_;
    std::string foreign_dir_;
    bool onnx_models_ = false;
    std::string model_dir_;
    std::shared_ptr<models::Cache> model_cache_;
    std::size_t max_query_rows_ = 0U;
    std::chrono::milliseconds statement_timeout_{0};
    std::size_t max_statement_memory_bytes_ = 0U;
    std::shared_ptr<framework::Scheduler> scheduler_;
    std::size_t parallel_min_rows_ = 0U;
    std::shared_ptr<framework::MemoryBudget> memory_budget_; // Null: without a limit
    std::shared_ptr<framework::SpillSpace> spill_;           // Null: no temporary files

    std::mutex audit_mu_;
    std::uint64_t last_audit_seq_ = 0; // Zero until the log has been read
    std::uint64_t audit_term_ = 0;     // Another main server may have added to it since.

    // Sequences do not follow transactions: a number is never given out twice.
    struct LiveSequence {
        std::vector<std::uint8_t> stored; // The record the value was read from or written to
        std::int64_t value = 0;
        std::int64_t increment = 1;
        bool started = false;
        bool dirty = false;
    };
    std::mutex sequence_mu_;
    std::unordered_map<std::string, LiveSequence> sequences_;
    std::atomic<bool> sequences_dirty_{false};
};

} // namespace ugarit::dbms
