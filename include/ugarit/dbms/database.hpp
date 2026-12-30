#pragma once

#include "ugarit/dbms/sql.hpp"
#include "ugarit/dbms/sql_monitor.hpp"
#include "ugarit/dbms/sql_optimizer.hpp"
#include "ugarit/framework/catalog.hpp"
#include "ugarit/framework/cluster_config.hpp"
#include "ugarit/framework/components.hpp"
#include "ugarit/framework/prepared.hpp"
#include "ugarit/framework/status.hpp"
#include "ugarit/framework/storage_engine.hpp"
#include "ugarit/framework/use_log.hpp"
#include "ugarit/framework/ugarit_abi.h"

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
namespace ugarit::framework::cluster { class Cluster; class Places; struct DividedTable; }
namespace ugarit::dbms::sql { class SqlExecutor; }

namespace ugarit::framework::models {
class Cache;
}
namespace ugarit::script { class PythonEngine; }

namespace ugarit::dbms {

namespace sql_meta {
struct TableExtendedMeta;
struct StoredTrigger;
}
namespace scripts {
struct Run;
class Host;
}

struct AuditEvent;
struct ChangedRows;
struct SessionTxState;
struct Debugging;
struct SqlAccess;
struct ObjectUsage;
namespace cluster = framework::cluster;
namespace models {
using framework::models::Cache;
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

using framework::ClusterConfig;
using framework::ClusterServer;

namespace governance {
struct QualityRule;
struct QualityResult;
} // namespace governance

struct DatabaseConfig : framework::StorageConfig {
    // Default on for host storage. Custom filesystems must opt in to concurrent callbacks.
    std::optional<bool> automatic_reclamation;
    // Checkpoints by log size and by time. On or off like automatic_reclamation.
    std::optional<bool> automatic_checkpoints;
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
    // Checks the quality rules that have EVERY. On or off like automatic_reclamation.
    std::optional<bool> automatic_quality;
    std::chrono::milliseconds quality_interval{std::chrono::seconds{5}}; // How often it looks for rules that are due
    // Brings messages from Kafka into tables. On or off like automatic_reclamation.
    std::optional<bool> automatic_jobs;
    std::chrono::milliseconds job_interval{std::chrono::seconds{1}}; // How often it looks for jobs that are due
    std::optional<bool> automatic_pipes;
    std::chrono::milliseconds pipe_interval{200}; // How soon a new pipe begins
    // Keeps when each table, view, index and routine was last used. On or off like automatic_reclamation.
    std::optional<bool> automatic_use_log;
    std::chrono::milliseconds use_interval{std::chrono::minutes{1}}; // At most once an hour for each object
    bool compress_backups = true; // BACKUP DATABASE, with Zstandard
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
    std::string python;       // Routines in Python run with this one, given by its full path. Empty: there are none.
    std::size_t python_memory_bytes = 512ULL * 1024ULL * 1024ULL; // Of one process. 0 = unlimited
    std::size_t python_processes = 4U;                            // At the same time
    // A file with known security problems, as in framework/components.hpp, and those of them that do not matter here
    std::string security_list;
    std::vector<std::string> accepted_problems;
    std::optional<ClusterConfig> cluster;
    bool leave_cluster = false; // The database goes on alone, with all data that it has.
};

using DatabaseOpenInfo = framework::StorageOpenInfo;
using framework::CheckpointResult;

struct DatabaseStats : framework::StorageStats {
    ugarit_status_t reclamation_status = UGARIT_OK;
    ugarit_status_t vacuum_status = UGARIT_OK; // Of the last automatic one
    std::uint64_t automatic_merges = 0;        // Of the changes of one table
    std::uint64_t automatic_shrinks = 0;
    ugarit_status_t retention_status = UGARIT_OK; // Of the last search for old partitions
    std::uint64_t removed_partitions = 0;
    std::uint64_t statement_memory = 0;   // Of the statements that run now
    std::uint64_t temp_bytes = 0;         // In temporary files now
    std::uint64_t temp_bytes_written = 0; // Since the start
};

struct NativeFilterDiagnostics {
    bool avx2_selected = false;
    bool has_avx2 = false;
    bool osxsave_verified = false;
    std::string selected_routine;
    std::string fallback_reason;
};

// UgaritDB and all that is built into it, with the versions that run now
[[nodiscard]] std::vector<framework::Component> database_components();

struct StatisticsCache;
std::shared_ptr<StatisticsCache> make_statistics_cache();

// The files, the log and the transactions are the work of the engine of the framework.
class Database : private framework::StorageEngine {
public:
    Database();
    ~Database() override;

    Database(const Database &) = delete;
    Database &operator=(const Database &) = delete;
    Database(Database &&) = delete;
    Database &operator=(Database &&) = delete;

    [[nodiscard]] static framework::Status init_fresh(const DatabaseConfig &cfg, ugarit_uuid_t *out_uuid = nullptr,
                                                      const ugarit_uuid_t *explicit_uuid = nullptr);
    using StorageEngine::restore_from_backup;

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

    using StorageEngine::checkpoint;
    [[nodiscard]] framework::Status close();
    using StorageEngine::convert_storage;
    using StorageEngine::protect_keystore;
    using StorageEngine::rotate_wal_key;
    using StorageEngine::shrink_storage;
    using StorageEngine::sweep_orphans;

    // Other sessions go on reading and writing. The files are checked after writing.
    [[nodiscard]] framework::Status create_backup(
        const std::string &backup_dir,
        framework::KeyProvider *kek_provider,
        const std::string &kek_id,
        const framework::BackupOptions &opts,
        framework::BackupManifest *out_manifest);

    // Writes all data again with a new key, while other sessions go on, and deletes the old
    // keys. They stay when the archive does not have the old log yet; call it again then.
    [[nodiscard]] framework::Status change_key(std::uint32_t *out_new_key_id = nullptr, bool *out_old_deleted = nullptr);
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
    using StorageEngine::abort_transaction;
    using StorageEngine::begin_transaction;
    using StorageEngine::commit_transaction;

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

    using StorageEngine::is_open;
    using StorageEngine::is_poisoned;
    [[nodiscard]] DatabaseStats stats() const;
    [[nodiscard]] sql::QueryResult health() const; // The rows of SHOW HEALTH
    [[nodiscard]] NativeFilterDiagnostics native_filter_diagnostics() const;

    // Borrowed embedding interfaces. Keep the Database alive and open, and
    // synchronize these accesses with any concurrent open, close or destruction.
    using StorageEngine::data_dir;
    using StorageEngine::lease_manager;
    using StorageEngine::store;
    using StorageEngine::wal;
    [[nodiscard]] framework::Catalog *catalog() noexcept { return catalog_.get(); }
    [[nodiscard]] const framework::Catalog *catalog() const noexcept { return catalog_.get(); }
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
    // What the engine asks
    [[nodiscard]] framework::Status clean_locked() override;
    [[nodiscard]] std::optional<LogToKeep> log_to_keep() const override;
    [[nodiscard]] framework::Status finish_locked() override;
    void release_locked() noexcept override;
    framework::Status execute_ddl_locked(framework::MvccTransaction &tx, const sql::Statement &statement);
    framework::Status execute_dml_locked(framework::MvccTransaction &tx, const sql::Statement &statement,
                                        sql::QueryResult &out,
                                        std::size_t result_budget = std::numeric_limits<std::size_t>::max(),
                                        std::string_view caller_user = {},
                                        bool caller_is_admin = true,
                                        std::string_view raw_sql = {});
    // The Governance & Maturity sub-framework, src/cpp/governance
    framework::Status execute_governance_locked(framework::MvccTransaction &tx, const sql::Statement &statement, std::string_view input,
                                                std::string_view caller_user, bool caller_is_admin);
    framework::Status stage_quality_rule(framework::MvccTransaction &tx, const sql::CreateQualityRule &create, std::string_view caller_user, bool caller_is_admin);
    framework::Status stage_drop_quality_rule(framework::MvccTransaction &tx, const std::string &table, const std::string &name, bool keep_results = false);
    framework::Status stage_domain(framework::MvccTransaction &tx, const sql::DefineDomain &define);
    framework::Status stage_table_domain(framework::MvccTransaction &tx, const sql::SetTableDomain &change);
    framework::Status check_quality_locked(framework::MvccTransaction &tx, const sql::CheckQuality &check, std::string_view caller_user, bool caller_is_admin,
                                           sql::QueryResult &out);
    framework::Status measure_quality_locked(framework::MvccTransaction &tx, const governance::QualityRule &rule, governance::QualityResult &result);
    framework::Status execute_guarded_ddl_locked(framework::MvccTransaction &tx, const sql::Statement &statement);
    framework::Status authorize_query_locked(const framework::MvccTransaction &tx, std::string_view username, std::string_view query) const;
    void add_governance_health_locked(const std::function<void(const char *, const char *, std::string)> &add) const;
    void run_quality(std::stop_token stop);
    framework::Status execute_unguarded_dml_locked(framework::MvccTransaction &tx, const sql::Statement &statement, sql::QueryResult &out,
                                                   std::size_t result_budget, std::string_view caller_user, bool caller_is_admin, std::string_view raw_sql);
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
    // MERGE and INSERT ... ON CONFLICT
    framework::Status execute_merge_locked(framework::MvccTransaction &tx,
                                           const sql::Statement &statement,
                                           sql::QueryResult &out,
                                           std::string_view caller_user = {},
                                           bool caller_is_admin = true);
    struct RowChange {
        std::string rid;
        std::string new_rid;
        std::vector<sql::Value> before;
        std::vector<sql::Value> after; // Empty for DELETE
    };
    // Stores the changes of UPDATE, or deletes the rows, with all that hangs on them. targets: the
    // changed columns. may_be_gone: the statement has already deleted other rows. Adds to affected.
    framework::Status change_rows_locked(framework::MvccTransaction &tx, const framework::TableSchema &table, TableStorageKind kind,
                                         std::vector<RowChange> &changes, bool is_update, const std::vector<std::size_t> &targets, bool may_be_gone,
                                         std::string_view caller_user, bool caller_is_admin, std::size_t &affected);
    framework::Status authorize_routine_execute_locked(const framework::MvccTransaction &tx,
                                                       std::string_view username,
                                                       sql::RoutineKind kind,
                                                       std::string_view routine_name) const;
    framework::Status get_table_storage_kind_locked(const framework::MvccTransaction &tx,
                                                    std::string_view table_name,
                                                    TableStorageKind &out_kind) const;
    // ---- UgaritScript, in scripts.cpp ----
    friend class scripts::Host;
    framework::Status run_routine_locked(framework::MvccTransaction &tx, sql::RoutineKind kind, std::string_view name, std::vector<script::Variable> &args,
                                         std::string_view user, bool admin, std::size_t depth, bool from_package, script::Variable &returned, script::Routine *called,
                                         std::size_t budget);
    // CALL and DO, also with PROFILE or DEBUG
    framework::Status execute_call_locked(framework::MvccTransaction &tx, const sql::Statement &statement, std::string_view user, bool admin, sql::QueryResult &out,
                                          std::size_t budget);
    framework::Status run_tests_locked(framework::MvccTransaction &tx, const sql::RunTests &tests, std::string_view user, bool admin, sql::QueryResult &out, std::size_t budget);
    framework::Status execute_script_statement_locked(framework::MvccTransaction &tx, const sql::Statement &statement, std::string_view text, std::string_view user, bool admin,
                                                      bool checks_rights, sql::QueryResult &out, std::size_t budget);
    // Statements that need an administrator, apart from those with a password
    framework::Status execute_admin_statement_locked(framework::MvccTransaction &tx, const sql::Statement &statement, std::string_view text, const std::string &user,
                                                     sql::QueryResult &out, std::size_t budget);
    framework::Status read_definer_locked(const framework::MvccTransaction &tx, const std::string &definer, bool &admin) const;
    framework::Status check_routine_locked(framework::MvccTransaction &tx, const sql::RoutineSignature &routine);
    framework::Status check_ddl_trigger_locked(framework::MvccTransaction &tx, const std::string &name, const std::string &body, std::size_t first_line, const std::string &definer);
    framework::Status check_routines_locked(framework::MvccTransaction &tx, const sql::CheckRoutines &check, sql::QueryResult &out);
    // DEBUG START and all that is said to a script that stands still, in debugging.cpp
    framework::Status debug_statement(const SqlSession &session, const sql::DebugCommand &command, sql::QueryResult &out, std::size_t result_budget);
    framework::Status start_debugging(const SqlSession &session, SessionTxState &state, const sql::DebugCommand &command, std::size_t result_budget);
    framework::Status add_breakpoint(const SqlSession &session, SessionTxState &state, const sql::DebugCommand &command, sql::QueryResult &out);
    void end_debugging();
    std::mutex debugging_mu_;
    std::vector<std::weak_ptr<Debugging>> debugging_;
    framework::Status check_trigger_locked(framework::MvccTransaction &tx, const sql::CreateTrigger &trigger, const framework::TableSchema &table);
    framework::Status stage_create_package(framework::MvccTransaction &tx, const sql::CreatePackage &create);
    framework::Status load_triggers_locked(const framework::MvccTransaction &tx, std::string_view table, sql::TriggerTiming timing, sql::TriggerEvent event, bool for_statement,
                                           std::vector<sql_meta::StoredTrigger> &out) const;
    framework::Status run_triggers_locked(framework::MvccTransaction &tx, const std::vector<sql_meta::StoredTrigger> &triggers,
                                          std::unordered_map<std::string, script::Variable> &records, std::string_view user, bool admin, std::size_t depth);
    framework::Status has_statement_triggers_locked(const framework::MvccTransaction &tx, std::string_view table, bool &out) const;
    framework::Status execute_with_statement_triggers_locked(framework::MvccTransaction &tx, const sql::Statement &statement, const sql::Name &target, sql::QueryResult &out,
                                                             std::size_t budget, std::string_view caller_user, bool caller_is_admin);
    framework::Status fire_statement_triggers_locked(framework::MvccTransaction &tx, const framework::TableSchema &schema, sql::TriggerTiming timing, sql::TriggerEvent event,
                                                     ChangedRows *rows, std::string_view caller_user, bool caller_is_admin);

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
    // In jobs.cpp
    // COMMIT or ROLLBACK of a script, and a new transaction behind it. relock lets others in between,
    // and gives false when the database was closed meanwhile.
    framework::Status renew_transaction_locked(framework::MvccTransaction &tx, bool commit, const std::string &user, bool admin, std::vector<AuditEvent> &events,
                                               scripts::Run &run, const std::function<bool()> &relock);
    framework::Status stage_create_ddl_trigger(framework::MvccTransaction &tx, const sql::CreateDdlTrigger &trigger);
    // Does the work of a statement between the triggers ON DATABASE that it fires.
    framework::Status with_ddl_triggers_locked(framework::MvccTransaction &tx, const sql::Statement &statement, std::string_view text, const std::string &user,
                                               const std::function<framework::Status()> &work);
    framework::Status run_admin_statement_locked(framework::MvccTransaction &tx, const sql::Statement &statement, const std::string &user, sql::QueryResult &result,
                                                 std::size_t result_budget);
    framework::Status stage_create_job(framework::MvccTransaction &tx, const sql::CreateJob &create, const std::string &user);
    void run_jobs(std::stop_token stop);
    // Runs the job when its time has come. busy: another transaction holds what it needs, so it is tried again.
    void run_job(std::stop_token stop, const std::string &name, bool last_try, bool &busy);
    void add_job_health_locked(const std::function<void(const char *, const char *, std::string)> &add) const;
    // Queries that a server with less to do runs, in cluster_share.cpp
    [[nodiscard]] bool may_share_locked(const framework::MvccTransaction &tx, std::string_view text, unsigned depth) const;
    framework::Status share_query_locked(framework::MvccTransaction &tx, const sql::Select &query, std::string_view text, const std::string &user, bool admin,
                                         std::size_t result_budget, sql::QueryResult &out, bool &done);
    framework::Status run_whole_locked(framework::MvccTransaction &tx, const sql_codec::Whole &whole, const std::function<framework::Status(std::string &&part)> &send);
    // Transactions that wait for COMMIT PREPARED or ROLLBACK PREPARED
    framework::Status load_prepared_locked();
    framework::Status prepare_locked(framework::MvccTransaction &tx, const std::string &name, const std::string &owner, const std::vector<framework::prepared::Appended> &appended);
    framework::Status finish_prepared_locked(const std::string &name, const std::string &user, bool admin, bool commits);
    void run_pipe(std::stop_token stop, const std::string &name, const std::vector<std::uint8_t> &definition);
    framework::Status stage_create_foreign_table(framework::MvccTransaction &tx, const sql::CreateForeignTable &create);
    framework::Status stage_create_trigger(framework::MvccTransaction &tx, const sql::CreateTrigger &trig);
    framework::Status stage_drop_trigger(framework::MvccTransaction &tx, const sql::DropTrigger &trig);
    static bool copies_in_parts();
    framework::Status copy_statement(const SqlSession &session, std::string_view input, const sql::CopyTable &copy, const std::vector<std::string> &search_path, bool in_block,
                          framework::MvccTransaction *block, sql::QueryResult &out, std::size_t result_budget);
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
                                           std::size_t depth,
                                           std::vector<sql::Value> *changed = nullptr); // Gets the row as a BEFORE trigger leaves it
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
    std::optional<script::ScalarType> type_of_call_locked(const framework::MvccTransaction &tx, const sql::Expr &call) const;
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
    [[nodiscard]] framework::Status backup_statement(const SqlSession &session, const sql::BackupDatabase &backup,
                                                     sql::QueryResult &out);
    [[nodiscard]] framework::Status change_key_statement(const SqlSession &session, sql::QueryResult &out);
    // Work of an administrator that takes long. It runs without a lock on the database.
    [[nodiscard]] framework::Status run_as_admin(const SqlSession &session, const std::string &action, const std::string &object,
                                                 const std::function<framework::Status()> &work);
    // Runs without a lock on the database, except for moments.
    [[nodiscard]] framework::Status vacuum_statement(const SqlSession *session, const std::string &user, const sql::VacuumStmt &vacuum,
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
    // Locks lifecycle_mu_ alone. It holds the gate and tries: a thread that waits in the
    // lock itself can keep out the parts of queries from other servers, and a query here
    // can wait for the answer to one of these.
    void lock_alone(std::unique_lock<std::shared_mutex> &lock);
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

    // Everything that information_schema.object_usage shows. Without details only the names and what an index is for
    [[nodiscard]] framework::Status list_objects_locked(const framework::MvccTransaction &tx, bool details, std::vector<ObjectUsage> &out) const;
    [[nodiscard]] framework::Status keep_uses_locked(bool count);
    void send_uses();
    [[nodiscard]] framework::Status take_uses(const std::vector<std::string> &words);

    struct Maintenance;
    void keep_uses(Maintenance &state);
    void run_maintenance(std::stop_token stop);
    void remove_old_partitions(std::stop_token stop);
    void remove_old_changes(std::stop_token stop);
    void vacuum_by_itself(Maintenance &state, std::stop_token stop);
    [[nodiscard]] framework::Status merge_column_table_locked(std::string_view table_name);

    // The backup of a server with only some of the rows: it gets the others first, into a database beside its own.
    [[nodiscard]] framework::Status back_up_divided(
        const std::string &backup_dir,
        framework::KeyProvider *kek_provider,
        const std::string &kek_id,
        const framework::BackupOptions &opts,
        framework::BackupManifest *out_manifest);
    std::mutex divided_backup_mu_; // One after the other
    void note_backup(const framework::Status &status);
    // Of the last backup since the database was opened
    std::atomic<ugarit_status_t> backup_status_{UGARIT_OK};
    std::atomic<std::int64_t> backup_time_{0}; // 0: none
    std::shared_ptr<const int> session_scope_;

    std::unique_ptr<cluster::Places> places_; // Null without other servers
    std::unique_ptr<framework::Catalog> catalog_;
    std::unique_ptr<cluster::Cluster> cluster_; // Null without other servers
    std::string left_cluster_as_; // While the database is opened to leave its cluster
    // The last commit that changed a schema, by which the plans of all servers know that they are old
    std::atomic<std::uint64_t> schema_index_{0};
    ugarit_status_t reclamation_status_ = UGARIT_OK;
    bool vacuums_ = false;
    bool retains_ = false; // Removes old partitions
    std::chrono::milliseconds retention_interval_{};
    std::atomic<ugarit_status_t> retention_status_{UGARIT_OK};
    std::atomic<std::uint64_t> removed_partitions_{0};
    std::chrono::milliseconds vacuum_interval_{};
    std::uint64_t vacuum_free_bytes_ = 0;
    std::atomic<ugarit_status_t> vacuum_status_{UGARIT_OK};
    std::atomic<std::uint64_t> automatic_merges_{0}, automatic_shrinks_{0};
    bool compress_backups_ = true;
    bool reclaims_ = false;
    bool checkpoints_ = false;
    std::shared_ptr<framework::PasswordDerivationQueue> provisioning_;
    std::jthread maintenance_worker_;
    std::jthread view_worker_;
    std::jthread quality_worker_;
    std::chrono::milliseconds quality_interval_{};
    std::chrono::milliseconds view_interval_{};
    mutable std::mutex view_errors_mu_;
    std::map<std::string, std::string> view_errors_; // Of views that could not be brought up to date
    bool shares_queries_ = true;
    std::size_t share_from_ = 0;
    mutable std::atomic<std::size_t> running_{0}; // Statements that this server works on itself
    framework::prepared::Transactions prepared_;
    std::jthread job_worker_;
    std::chrono::milliseconds job_interval_{};
    std::jthread pipe_worker_;
    std::chrono::milliseconds pipe_interval_{};
    mutable std::mutex pipe_errors_mu_;
    std::map<std::string, std::string> pipe_errors_; // The last error of each pipe
    SqlMonitor monitor_;
    mutable framework::UseLog uses_;
    bool logs_uses_ = false;
    std::chrono::milliseconds use_interval_{};
    std::atomic<std::int64_t> unused_objects_{0}; // For 90 days, as counted last
    mutable sql::SqlPlanCache plan_cache_{256U};
    std::shared_ptr<StatisticsCache> statistics_ = make_statistics_cache();
    std::atomic<std::uint64_t> schema_epoch_{1U};
    std::vector<std::string> foreign_sources_;
    std::string foreign_dir_;
    bool onnx_models_ = false;
    std::string model_dir_;
    std::unique_ptr<framework::ComponentCheck> component_check_ = std::make_unique<framework::ComponentCheck>();
    std::shared_ptr<models::Cache> model_cache_;
    std::shared_ptr<script::PythonEngine> python_; // None: switched off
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
