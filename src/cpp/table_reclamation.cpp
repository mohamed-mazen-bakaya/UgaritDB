#include "governance/governance.hpp"
#include "ugarit/dbms/database.hpp"
#include "change_streams.hpp"
#include "pipes.hpp"
#include "foreign.hpp"
#include "graphs.hpp"
#include "ugarit/framework/placement.hpp"
#include "sql_dependencies.hpp"
#include "storage_reclamation.hpp"
#include "sql_table_meta.hpp"
#include "ugarit/framework/removal.hpp"

#include <string>
#include <utility>
#include <vector>

namespace ugarit::dbms {
namespace {

using framework::MvccRow;
using framework::MvccTransaction;
using framework::Status;

constexpr std::uint8_t initial_format = framework::removal::not_begun;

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
        streams::Stream left;
        if (!status.ok() || follower.view || streams::load(*store_, tx, follower.name, left).code != UGARIT_ERR_NOT_FOUND) {
            if (!status.ok()) return status;
            continue;
        }
        std::vector<std::string> senders; // It was the last table of the stream.
        status = pipes::senders_of(*store_, tx, follower.name, senders);
        for (const auto &sender : senders) {
            if (status.ok()) status = pipes::drop(*store_, tx, sender);
        }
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
    if (!keep_dependent_views) status = governance::table_dropped(*store_, tx, drop.table.text);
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
    std::unique_lock lock(lifecycle_mu_, std::defer_lock);
    lock_alone(lock);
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
        // The bare logical key of an index can be reused by its replacement.
        status = framework::removal::stage(tx, *store_, wal_config_, jobs.front(), ranges, jobs.front().key.starts_with(storage::retired_indexes));
        if (!status.ok()) return status;
        status = store_->commit(tx);
        if (!status.ok()) return status;
        if (out_batches) ++(*out_batches);
    }
    return Status::Ok();
}

} // namespace ugarit::dbms
