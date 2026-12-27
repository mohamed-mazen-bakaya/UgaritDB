#include "ugarit/dbms/database.hpp"
#include "change_streams.hpp"
#include "foreign.hpp"
#include "graphs.hpp"
#include "placement.hpp"
#include "sql_dependencies.hpp"
#include "storage_reclamation.hpp"
#include "sql_table_meta.hpp"

#include <string>
#include <utility>
#include <vector>

namespace ugarit::dbms {
namespace {

using framework::MvccRow;
using framework::MvccTransaction;
using framework::Status;
using Bytes = std::vector<std::uint8_t>;

constexpr std::size_t cleanup_page_rows = 1024U;
// WalEngine::append_batch includes the batch header and BEGIN/COMMIT framing.
// MVCC stores a length-prefixed key and, for PUT, a length-prefixed value.
constexpr std::size_t transaction_framing = 120U;
constexpr std::size_t delete_framing = 44U;
constexpr std::size_t put_framing = 48U;
constexpr std::size_t put_record_framing = 20U;
constexpr std::size_t cursor_header = 2U;
constexpr std::uint8_t initial_format = 1U;
constexpr std::uint8_t cursor_format = 2U;

Status corruption() {
    return Status::Error(UGARIT_ERR_CORRUPTION, framework::StatusDetail::NONE, "Invalid retirement marker");
}

Status read_ranges(std::string_view marker, std::vector<std::string> &ranges) {
    if (marker.starts_with(storage::retired_tables)) {
        const auto id = marker.substr(storage::retired_tables.size());
        if (!storage::valid_number(id)) return corruption();
        const auto suffix = std::string(id) + "/";
        ranges = {"__sys/auth/grants/" + suffix, "__idx/" + suffix, "__midx/" + suffix, "__row/" + suffix,
                  "__col/" + suffix, "__coldelta/" + suffix, "__colexist/" + suffix,
                  "__colpk/" + suffix, "__colidx/" + suffix,
                  "__colmain/" + suffix, "__colmeta/" + suffix, "__partkey/" + suffix};
        return Status::Ok();
    }
    for (const auto &[retired, stored] : {std::pair{storage::retired_streams, "__stream/"}, std::pair{storage::retired_models, "__model/"}}) {
        if (!marker.starts_with(retired)) continue;
        const auto number = marker.substr(retired.size());
        if (!storage::valid_number(number)) return corruption();
        ranges = {stored + std::string(number) + "/"};
        return Status::Ok();
    }
    if (!marker.starts_with(storage::retired_indexes)) return corruption();
    const auto index = marker.substr(storage::retired_indexes.size());
    const auto separator = index.find('/');
    if (separator == std::string_view::npos || !storage::valid_number(index.substr(0, separator))) {
        return corruption();
    }
    const auto physical_name = index.substr(separator + 1U);
    if (physical_name.empty() || physical_name.size() > 128U ||
        physical_name.find('\0') != std::string_view::npos ||
        (physical_name.starts_with('/') ? !storage::valid_number(physical_name.substr(1U)) :
                                          physical_name.find('/') != std::string_view::npos)) {
        return corruption();
    }
    ranges = {"__idx/" + std::string(index) + "/", "__colidx/" + std::string(index) + "/"};
    // Without the number, an index of today can have the same name.
    if (physical_name.starts_with('/')) ranges.push_back("__midx/" + std::string(index) + "/");
    return Status::Ok();
}

Status stage_reclamation(MvccTransaction &tx, framework::MvccStore &store,
                         const framework::WalConfig &wal, const MvccRow &marker,
                         const std::vector<std::string> &ranges) {
    const bool index_job = marker.key.starts_with(storage::retired_indexes);
    const bool has_cursor = marker.value.size() >= cursor_header && marker.value.front() == cursor_format;
    if (!has_cursor && marker.value != Bytes{initial_format}) return corruption();

    std::size_t phase = has_cursor ? marker.value[1] : 0U;
    if (phase >= ranges.size()) return corruption();
    // An index's bare logical key can be reused by its replacement generation.
    // Always exclude it when reclaiming an individual index.
    std::string after = index_job || has_cursor ? ranges[phase] : std::string{};
    if (has_cursor) {
        after.append(reinterpret_cast<const char *>(marker.value.data() + cursor_header),
                     marker.value.size() - cursor_header);
    }
    std::vector<MvccRow> entries;
    for (; phase < ranges.size(); ++phase) {
        auto status = store.scan_prefix_page(tx, ranges[phase], after, cleanup_page_rows, &entries);
        if (!status.ok()) return status;
        if (!entries.empty()) break;
        after.clear();
    }
    if (entries.empty()) return store.del(tx, marker.key);

    const auto &prefix = ranges[phase];
    const std::size_t limit = wal.max_group_commit_batch_bytes;
    std::size_t used = transaction_framing;
    std::size_t deleted = 0;
    for (const auto &entry : entries) {
        const auto delete_bytes = delete_framing + entry.key.size();
        const auto progress_bytes = marker.key.size() + cursor_header + entry.key.size() - prefix.size();
        if (used > limit || delete_bytes > limit - used ||
            put_framing + progress_bytes > limit - used - delete_bytes ||
            put_record_framing + progress_bytes > wal.max_record_bytes) break;
        auto status = store.del(tx, entry.key);
        if (!status.ok()) return status;
        used += delete_bytes;
        ++deleted;
    }
    if (deleted == 0) {
        // A custom, tight WAL limit may fit one large deletion but no cursor
        // update in that batch. Delete safely, keeping the previous cursor.
        if (transaction_framing + delete_framing + entries.front().key.size() <= limit) {
            return store.del(tx, entries.front().key);
        }
        return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, framework::StatusDetail::NONE,
                             "WAL limit too small for one retired storage key");
    }
    const auto &last = entries[deleted - 1U].key;
    Bytes progress{cursor_format, static_cast<std::uint8_t>(phase)};
    progress.insert(progress.end(), last.begin() + static_cast<std::ptrdiff_t>(prefix.size()), last.end());
    // The same WAL transaction records deletions and their resume position.
    return store.put(tx, marker.key, progress);
}

} // namespace

Status Database::stage_drop_table(MvccTransaction &tx, const sql::DropTable &drop, bool keep_dependent_views) {
    std::string server;
    auto status = foreign::server_of(*store_, tx, drop.table.text, server);
    if (!status.ok()) return status;
    if (server.empty() == drop.foreign) {
        framework::TableSchema schema;
        status = catalog_->get_table(tx, drop.table.text, &schema);
        return !status.ok() ? status : Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, drop.table.text + (drop.foreign ? " is no foreign table. Use DROP TABLE" : " is a foreign table. Use DROP FOREIGN TABLE"));
    }
    if (drop.foreign) status = store_->del(tx, foreign::table_key(drop.table.text));
    if (!status.ok()) return status;
    // Reject DROP TABLE if another table's FOREIGN KEY references it
    std::vector<framework::MvccRow> metas;
    status = store_->scan_prefix(tx, "__sys/table_meta/", &metas);
    if (!status.ok()) return status;
    const std::string self_meta_key = sql_meta::table_meta_key(drop.table.text);
    for (const auto &m : metas) {
        if (m.key == self_meta_key) continue;
        sql_meta::TableExtendedMeta ext;
        status = sql_meta::decode_table_meta(m.value, ext);
        if (!status.ok()) return status;
        if (drop.cascade) { // The other table stays, without its foreign key
            if (std::erase_if(ext.foreign_keys, [&](const auto &fk) { return fk.ref_table == drop.table.text; }) == 0U) continue;
            status = sql_meta::save_table_meta(*store_, tx, m.key.substr(std::string_view("__sys/table_meta/").size()), ext);
            if (!status.ok()) return status;
            continue;
        }
        for (const auto &fk : ext.foreign_keys) {
            if (fk.ref_table == drop.table.text) {
                return Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE,
                                     "Cannot drop table referenced by FOREIGN KEY on " +
                                         m.key.substr(std::string_view("__sys/table_meta/").size()));
            }
        }
    }

    std::vector<streams::Follower> followers;
    status = streams::followers_of(*store_, tx, drop.table.text, followers);
    if (!status.ok()) return status;
    for (const auto &follower : followers) {
        if (!drop.cascade) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE,
                                 "Cannot drop table that the " + std::string(follower.view ? "continuous materialized view " : "stream ") + follower.name + " follows");
        }
        if (follower.view) status = stage_drop_materialized_view(tx, sql::DropMaterializedView{{follower.name}, true});
        else status = streams::remove_table(*store_, tx, follower.name, drop.table.text);
        if (!status.ok()) return status;
    }
    status = streams::drop_view(*store_, tx, drop.table.text);
    if (status.ok()) status = store_->del(tx, sql_meta::matview_key(drop.table.text)); // When it is one
    if (!status.ok()) return status;

    if (!keep_dependent_views) {
        std::vector<framework::MvccRow> views;
        status = store_->scan_prefix(tx, "__sys/views/", &views);
        if (!status.ok()) return status;
        std::vector<std::pair<std::string, sql_deps::NameSet>> readers;
        for (const auto &v : views) {
            const std::string vname = v.key.substr(std::string_view("__sys/views/").size());
            sql_meta::StoredView sv;
            status = sql_meta::decode_view(v.value, vname, sv);
            if (!status.ok()) return status;
            readers.emplace_back(v.key, sql_deps::query_sources(sv.select_sql));
        }
        std::vector<framework::MvccRow> graph_rows;
        status = store_->scan_prefix(tx, std::string(graphs::root), &graph_rows);
        if (!status.ok()) return status;
        for (const auto &row : graph_rows) {
            readers.emplace_back(row.key, sql_deps::query_sources(std::string_view(reinterpret_cast<const char *>(row.value.data()), row.value.size())));
        }
        // CASCADE also removes the views that read a removed view or graph.
        std::vector<std::string> removed{drop.table.text};
        for (std::size_t next = 0; next < removed.size(); ++next) {
            for (auto &[key, sources] : readers) {
                if (!sources.contains(removed[next])) continue;
                const bool graph = key.starts_with(graphs::root);
                const std::string reader = key.substr(graph ? graphs::root.size() : std::string_view("__sys/views/").size());
                if (!drop.cascade) {
                    return Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE,
                                         "Cannot drop table referenced by " + std::string(graph ? "PROPERTY GRAPH " : "VIEW ") + reader);
                }
                status = store_->del(tx, key);
                if (!status.ok()) return status;
                sources.clear();
                removed.push_back(reader);
            }
        }
    }

    framework::TableSchema table;
    status = catalog_->detach_table(tx, drop.table.text, table);
    if (!status.ok()) return status;
    status = store_->del(tx, std::string("__sys/table_storage/") + drop.table.text);
    if (!status.ok()) return status;
    status = store_->del(tx, self_meta_key);
    if (!status.ok()) return status;
    std::vector<framework::MvccRow> trigs;
    status = store_->scan_prefix(tx, sql_meta::trigger_prefix(drop.table.text), &trigs);
    if (!status.ok()) return status;
    for (const auto &tr : trigs) {
        status = store_->del(tx, tr.key);
        if (!status.ok()) return status;
    }
    for (const auto &gpfx : {sql_meta::rls_prefix(drop.table.text),
                              sql_meta::mask_prefix(drop.table.text),
                              sql_meta::label_prefix(drop.table.text),
                              sql_meta::col_grant_prefix(table.table_id)}) {
        std::vector<framework::MvccRow> gentries;
        status = store_->scan_prefix(tx, gpfx, &gentries);
        if (!status.ok()) return status;
        for (const auto &ge : gentries) {
            status = store_->del(tx, ge.key);
            if (!status.ok()) return status;
        }
    }
    status = store_->del(tx, sql_meta::partition_key(drop.table.text));
    if (!status.ok()) return status;
    status = store_->del(tx, sql_meta::stats_key(drop.table.text));
    if (!status.ok()) return status;
    status = cluster::remove_table(*store_, tx, table.table_id);
    if (!status.ok()) return status;
    // The marker and metadata removal commit together. Recovery can therefore
    // find orphaned data without ever mistaking a live table for a dropped one.
    return store_->put(tx, std::string(storage::retired_tables) + std::to_string(table.table_id), {initial_format});
}

Status Database::reclaim_dropped_tables(std::size_t max_batches, std::size_t *out_batches) {
    const std::lock_guard gate(gate_); // Or new readers could keep it waiting
    std::lock_guard lock(lifecycle_mu_);
    return reclaim_dropped_tables_locked(max_batches, out_batches);
}

Status Database::reclaim_dropped_tables_locked(std::size_t max_batches, std::size_t *out_batches) {
    if (out_batches) *out_batches = 0;
    if (!open_ || !store_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, "Database is not open");
    }
    for (std::size_t batch = 0; batch < max_batches; ++batch) {
        MvccTransaction tx;
        auto status = store_->begin(&tx);
        if (!status.ok()) return status;
        std::vector<MvccRow> jobs;
        for (const auto root : {storage::retired_indexes, storage::retired_streams, storage::retired_models, storage::retired_tables}) {
            status = store_->scan_prefix_page(tx, root, {}, 1U, &jobs);
            if (!status.ok()) return status;
            if (!jobs.empty()) break;
        }
        if (jobs.empty()) return status;
        std::vector<std::string> ranges;
        status = read_ranges(jobs.front().key, ranges);
        if (!status.ok()) return status;
        status = stage_reclamation(tx, *store_, wal_config_, jobs.front(), ranges);
        if (!status.ok()) return status;
        status = store_->commit(tx);
        if (!status.ok()) return status;
        if (out_batches) ++(*out_batches);
    }
    return Status::Ok();
}

} // namespace ugarit::dbms
