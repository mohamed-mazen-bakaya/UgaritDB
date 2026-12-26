// REINDEX and CHECK. An index is built again beside the old one while others write:
// first from one state of the table, then from the rows that writers have listed
// since, and at the end, for a moment without writers, it takes the place of the old one.

#include "ugarit/dbms/column_store.hpp"
#include "ugarit/dbms/database.hpp"
#include "sql_indexes.hpp"
#include "statement_context.hpp"
#include "storage_reclamation.hpp"

#include <algorithm>
#include <charconv>
#include <thread>

namespace ugarit::dbms {
namespace {

using framework::ColumnType;
using framework::MvccRow;
using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;
using sql::Value;
using sql_indexes::Target;
using Bytes = std::vector<std::uint8_t>;
using Clock = std::chrono::steady_clock;

constexpr std::size_t written_at_once = 4U * 1024U * 1024U;
constexpr std::uint64_t first_storage = 1'000'000'000'000'000U; // Far from the versions of a table, which name storages too

Status error(ugarit_status_t code, std::string message) {
    return Status::Error(code, framework::StatusDetail::NONE, std::move(message));
}

// What a REINDEX builds
struct Work {
    framework::TableSchema table;
    TableStorageKind kind = TableStorageKind::Row;
    std::vector<Target> indexes;
    std::vector<std::string> storages; // Of the list of changed rows, of the row numbers, and of each index
    bool bitmaps = false;

    [[nodiscard]] std::string changed_rows() const { return sql_indexes::root_of(table.table_id, storages[0]); }
    [[nodiscard]] std::optional<std::string> row_numbers() const {
        return bitmaps ? std::optional{sql_indexes::root_of(table.table_id, storages[1])} : std::nullopt;
    }
};

Status retire(MvccStore &store, MvccTransaction &tx, std::uint64_t table_id, const std::string &storage) {
    return store.put(tx, storage::retired_index_key(table_id, storage), {1});
}

} // namespace

Status Database::visit_rows_locked(const MvccTransaction &tx, const framework::TableSchema &table,
                                   const std::function<Status(const std::string &, const std::vector<Value> &)> &visit) const {
    TableStorageKind kind = TableStorageKind::Row;
    auto status = get_table_storage_kind_locked(tx, table.name, kind);
    if (!status.ok()) return status;
    if (kind == TableStorageKind::Column) {
        ColumnScan all;
        return ColumnStore(*store_, *catalog_).scan(tx, table, all, [&](const std::string &row, std::vector<Value> &&cells, bool &) { return visit(row, cells); });
    }
    const auto prefix = "__row/" + std::to_string(table.table_id) + "/r/";
    bool done = false;
    return sql_storage::visit_prefix(*store_, tx, prefix, done, [&](MvccRow &&row, bool &) -> Status {
        std::vector<Value> cells;
        if (!sql_storage::decode_stored_row(row.value, table, cells)) return error(UGARIT_ERR_CORRUPTION, "Invalid persisted SQL row in " + table.name);
        return visit(row.key.substr(prefix.size()), cells);
    });
}

Status Database::new_index_storages_locked(const MvccTransaction &tx, const framework::TableSchema &table, const sql_meta::TableExtendedMeta &meta,
                                           std::size_t count, std::vector<std::string> &out) const {
    std::uint64_t last = first_storage;
    const auto used = [&](std::string_view storage) {
        std::uint64_t number = 0;
        if (storage.starts_with('/') && std::from_chars(storage.data() + 1, storage.data() + storage.size(), number).ec == std::errc{}) last = std::max(last, number);
    };
    for (const auto &index : meta.composite_indexes) used(index.storage);
    for (const auto &storage : meta.rebuild) used(storage);
    used(meta.row_numbers);
    for (const auto &index : table.indexes) {
        bool ready = false;
        std::string storage;
        const auto status = sql_storage::read_index_storage(*store_, tx, table, index.name, ready, storage);
        if (!status.ok()) return status;
        used(storage);
    }
    const auto retired = storage::retired_index_key(table.table_id, {});
    std::vector<MvccRow> rows;
    const auto status = store_->scan_prefix(tx, retired, &rows);
    for (const auto &row : rows) used(std::string_view(row.key).substr(retired.size()));
    out.clear();
    for (std::size_t i = 0; i < count; ++i) out.push_back("/" + std::to_string(++last));
    return status;
}

Status Database::change_table_alone(const std::string &table_name, const std::function<Status(MvccTransaction &)> &work) {
    const auto until = Clock::now() + std::chrono::minutes(1);
    for (;;) {
        Status status;
        {
            const std::lock_guard gate(gate_); // Or new readers could keep it waiting
            const std::unique_lock lock(lifecycle_mu_);
            if (!open_) return error(UGARIT_ERR_INVALID_ARG, "Database is not open");
            MvccTransaction tx;
            status = store_->begin(&tx);
            // Refused while a transaction has written to the table
            const auto key = "__sys/tables/" + table_name;
            bool found = false;
            Bytes data;
            if (status.ok()) status = store_->get(tx, key, &found, &data);
            if (status.ok() && !found) status = error(UGARIT_ERR_NOT_FOUND, "Table not found: " + table_name);
            if (status.ok()) status = store_->put(tx, key, data);
            if (status.ok()) status = work(tx);
            if (status.ok()) status = store_->commit(tx);
            if (tx.is_active()) store_->abort(tx);
            if (status.ok()) schema_epoch_.fetch_add(1U, std::memory_order_release);
        }
        if (status.code != UGARIT_ERR_WRITE_BUSY || Clock::now() >= until) return status;
        const auto stopped = statement_limits.check_now();
        if (!stopped.ok()) return stopped;
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
}

namespace {

Status choose(const MvccStore &store, const MvccTransaction &tx, const sql_meta::TableExtendedMeta &meta, const std::optional<std::string> &only,
              bool only_bitmaps, Work &work) {
    const auto wanted = [&](const std::string &name) { return !only || *only == name; };
    work.indexes.clear();
    work.bitmaps = std::any_of(meta.composite_indexes.begin(), meta.composite_indexes.end(), [&](const auto &index) {
        return index.kind == sql::IndexKind::Bitmap && wanted(index.name);
    });
    for (const auto &index : meta.composite_indexes) {
        // Bitmaps share the numbers of the rows, so they are built together.
        if (index.kind == sql::IndexKind::Bitmap ? !work.bitmaps : only_bitmaps || !wanted(index.name)) continue;
        auto target = sql_indexes::target_of(work.table, index);
        if (!target) return error(UGARIT_ERR_CORRUPTION, "Missing column of index " + index.name);
        work.indexes.push_back(std::move(*target));
    }
    for (const auto &index : work.table.indexes) {
        if (only_bitmaps || !wanted(index.name)) continue;
        bool ready = false;
        std::string storage;
        const auto status = sql_storage::read_index_storage(store, tx, work.table, index.name, ready, storage);
        if (!status.ok()) return status;
        if (ready) work.indexes.push_back(sql_indexes::target_of(work.table, index, storage, work.kind == TableStorageKind::Column));
    }
    return only && work.indexes.empty() ? error(UGARIT_ERR_NOT_FOUND, "Index not found: " + *only) : Status::Ok();
}

// Moves the indexes to their new storages.
void use_storages(Work &work) {
    for (std::size_t i = 0; i < work.indexes.size(); ++i) {
        auto &index = work.indexes[i];
        index.root = index.root.substr(0, index.root.size() - index.storage.size() - 1U) + work.storages[i + 2U] + "/";
        index.storage = work.storages[i + 2U];
    }
}

Status take_place(MvccStore &store, MvccTransaction &tx, const Work &work) {
    const auto id = work.table.table_id;
    sql_meta::TableExtendedMeta meta;
    auto status = sql_meta::load_table_meta(store, tx, work.table.name, meta);
    for (const auto &index : work.indexes) {
        if (!status.ok()) return status;
        if (index.in_catalog) {
            bool ready = false;
            std::string old;
            status = sql_storage::read_index_storage(store, tx, work.table, index.name, ready, old);
            Bytes marker{2};
            marker.insert(marker.end(), index.storage.begin() + 1, index.storage.end());
            if (status.ok()) status = store.put(tx, "__idx/" + std::to_string(id) + "/" + index.name + "/", marker);
            if (status.ok()) status = retire(store, tx, id, old);
            continue;
        }
        const auto stored = std::find_if(meta.composite_indexes.begin(), meta.composite_indexes.end(), [&](const auto &other) { return other.name == index.name; });
        if (stored == meta.composite_indexes.end()) return error(UGARIT_ERR_CORRUPTION, "Index not found: " + index.name);
        if (stored->storage.empty()) { // As 1.0.0 stored it
            bool done = false;
            status = sql_storage::visit_prefix(store, tx, sql_indexes::root_of(id, *stored), done, [&](MvccRow &&entry, bool &) { return store.del(tx, entry.key); });
        } else {
            status = retire(store, tx, id, stored->storage);
        }
        stored->storage = index.storage;
    }
    if (status.ok() && work.bitmaps) status = retire(store, tx, id, std::exchange(meta.row_numbers, work.storages[1]));
    if (status.ok() && !meta.rebuild.empty()) status = retire(store, tx, id, meta.rebuild.front());
    meta.rebuild.clear();
    return status.ok() ? sql_meta::save_table_meta(store, tx, work.table.name, meta) : status;
}

} // namespace

Status Database::forget_rebuild_locked(MvccTransaction &tx, const std::string &table_name) {
    framework::TableSchema table;
    auto status = catalog_->get_table(tx, table_name, &table);
    sql_meta::TableExtendedMeta meta;
    if (status.ok()) status = sql_meta::load_table_meta(*store_, tx, table_name, meta);
    if (!status.ok() || meta.rebuild.empty()) return status;
    for (const auto &storage : meta.rebuild) {
        status = retire(*store_, tx, table.table_id, storage);
        if (!status.ok()) return status;
    }
    meta.rebuild.clear();
    return sql_meta::save_table_meta(*store_, tx, table_name, meta);
}

Status Database::forget_rebuilds_locked() {
    constexpr std::string_view prefix = "__sys/table_meta/";
    MvccTransaction tx;
    auto status = store_->begin(&tx);
    std::vector<std::string> tables;
    bool done = false;
    if (status.ok()) status = sql_storage::visit_prefix(*store_, tx, prefix, done, [&](MvccRow &&row, bool &) {
        sql_meta::TableExtendedMeta meta;
        // What cannot be read fails where it is needed.
        if (sql_meta::decode_table_meta(row.value, meta).ok() && !meta.rebuild.empty()) tables.push_back(row.key.substr(prefix.size()));
        return Status::Ok();
    });
    for (const auto &table : tables) {
        if (status.ok()) status = forget_rebuild_locked(tx, table);
    }
    if (status.ok() && !tables.empty()) status = store_->commit(tx);
    if (tx.is_active()) store_->abort(tx);
    return status;
}

Status Database::rebuild_indexes(const std::string &table_name, const std::optional<std::string> &index, bool only_bitmaps, std::vector<std::string> &names) {
    Work work;
    names.clear();
    auto status = change_table_alone(table_name, [&](MvccTransaction &tx) {
        sql_meta::TableExtendedMeta meta;
        auto st = catalog_->get_table(tx, table_name, &work.table);
        if (st.ok()) st = get_table_storage_kind_locked(tx, table_name, work.kind);
        if (st.ok()) st = sql_meta::load_table_meta(*store_, tx, table_name, meta);
        if (st.ok()) st = sql_meta::ready_for_new_index(meta, table_name); // Waits for another REINDEX
        if (st.ok()) st = choose(*store_, tx, meta, index, only_bitmaps, work);
        if (st.ok()) st = new_index_storages_locked(tx, work.table, meta, work.indexes.size() + 2U, work.storages);
        if (!st.ok() || work.indexes.empty()) return st;
        meta.rebuild = work.storages; // From now on writers list the rows they change.
        return sql_meta::save_table_meta(*store_, tx, table_name, meta);
    });
    if (!status.ok() || work.indexes.empty()) return status;
    use_storages(work);

    const auto same = [&](const MvccTransaction &tx) -> Status {
        framework::TableSchema now;
        sql_meta::TableExtendedMeta meta;
        auto st = catalog_->get_table(tx, table_name, &now);
        if (st.ok()) st = sql_meta::load_table_meta(*store_, tx, table_name, meta);
        if (st.ok() && (now.table_id != work.table.table_id || meta.rebuild != work.storages)) st = error(UGARIT_ERR_STALE_SNAPSHOT, "The table was changed during REINDEX: " + table_name);
        return st;
    };
    const auto locked = [&](const std::function<Status()> &step) -> Status {
        { const std::lock_guard gate(gate_); }
        const std::shared_lock lock(lifecycle_mu_);
        return open_ ? step() : error(UGARIT_ERR_INVALID_ARG, "Database is not open");
    };
    const auto rows_of = [&](const MvccTransaction &tx, const std::set<std::string> &wanted, std::map<std::string, std::vector<Value>> &out) -> Status {
        out.clear();
        if (work.kind == TableStorageKind::Column) return ColumnStore(*store_, *catalog_).export_rows(tx, work.table, out, &wanted);
        for (const auto &row : wanted) {
            bool found = false;
            Bytes data;
            const auto st = store_->get(tx, "__row/" + std::to_string(work.table.table_id) + "/r/" + row, &found, &data);
            if (!st.ok()) return st;
            if (found && !sql_storage::decode_stored_row(data, work.table, out[row])) return error(UGARIT_ERR_CORRUPTION, "Invalid persisted SQL row in " + table_name);
        }
        return Status::Ok();
    };
    // Brings the new indexes from one state of the listed rows to another. All old entries go
    // before the new ones come, because rows can have exchanged unique values.
    const auto follow = [&](const MvccTransaction &from, const MvccTransaction &to, MvccTransaction &out, std::size_t &changed) -> Status {
        changed = 0;
        for (const bool adding : {false, true}) {
            std::string after;
            for (;;) {
                std::vector<MvccRow> page;
                auto st = store_->scan_prefix_page(to, work.changed_rows(), after, 1024U, &page);
                if (!st.ok()) return st;
                if (page.empty()) break;
                after = page.back().key;
                std::set<std::string> rows;
                for (const auto &entry : page) rows.insert(entry.key.substr(work.changed_rows().size()));
                std::map<std::string, std::vector<Value>> before, now;
                st = rows_of(from, rows, before);
                if (st.ok()) st = rows_of(to, rows, now);
                if (st.ok()) st = statement_limits.check_now();
                if (!st.ok()) return st;
                for (const auto &row : rows) {
                    const auto old = before.find(row), next = now.find(row);
                    if (old == before.end() ? next == now.end() : next != now.end() && old->second == next->second) continue;
                    if (adding) ++changed;
                    for (const auto &target : work.indexes) {
                        if (target.kind == sql::IndexKind::Bitmap) {
                            if (adding) st = store_->put(out, target.root + "d" + row, next == now.end() ? Bytes{} : sql_indexes::bitmap_value(next->second[target.columns.front()]));
                        } else if (!adding && old != before.end()) {
                            st = sql_indexes::entries(target, row, old->second, [&](std::string &&key, Bytes &&) { return store_->del(out, key); });
                        } else if (adding && next != now.end()) {
                            st = sql_indexes::entries(target, row, next->second, [&](std::string &&key, Bytes &&value) { return store_->put(out, key, value); });
                        }
                        if (!st.ok()) return st;
                    }
                }
            }
        }
        return Status::Ok();
    };

    MvccTransaction seen; // The state that the new indexes show
    status = locked([&] {
        MvccTransaction tx;
        auto st = store_->begin(&seen);
        if (st.ok()) st = same(seen);
        if (st.ok()) st = store_->begin(&tx);
        sql_indexes::Builder builder(*store_, work.indexes, work.row_numbers(), nullptr);
        std::size_t written = 0;
        if (st.ok()) st = visit_rows_locked(seen, work.table, [&](const std::string &row, const std::vector<Value> &cells) {
            auto added = statement_limits.check();
            if (added.ok()) added = builder.add(tx, row, cells);
            if (!added.ok() || builder.bytes() - written < written_at_once) return added;
            written = builder.bytes();
            added = store_->commit(tx);
            return added.ok() ? store_->begin(&tx) : added;
        });
        if (st.ok()) st = builder.finish(tx);
        return st.ok() ? store_->commit(tx) : st;
    });
    std::size_t changed = 0;
    for (int round = 0; round < 20 && status.ok(); ++round) {
        status = locked([&] {
            MvccTransaction now, tx;
            auto st = store_->begin(&now);
            if (st.ok()) st = same(now);
            if (st.ok()) st = store_->begin(&tx);
            if (st.ok()) st = follow(seen, now, tx, changed);
            if (st.ok()) st = store_->commit(tx);
            if (st.ok()) seen = std::move(now);
            return st;
        });
        if (changed < 1000U) break;
    }
    if (status.ok()) status = change_table_alone(table_name, [&](MvccTransaction &tx) {
        auto st = same(tx);
        if (st.ok()) st = follow(seen, tx, tx, changed);
        return st.ok() ? take_place(*store_, tx, work) : st;
    });
    seen = MvccTransaction{};
    if (!status.ok()) {
        const StatementLimitsPause pause; // Also when the statement has no time left
        (void)change_table_alone(table_name, [&](MvccTransaction &tx) { return same(tx).ok() ? forget_rebuild_locked(tx, table_name) : Status::Ok(); });
        return status;
    }
    for (const auto &target : work.indexes) names.push_back(target.name);
    return status;
}

Status Database::rebuild_bitmaps_locked(const std::string &table_name) {
    MvccTransaction tx;
    Work work;
    sql_meta::TableExtendedMeta meta;
    auto status = store_->begin(&tx);
    if (status.ok()) status = catalog_->get_table(tx, table_name, &work.table);
    if (status.ok()) status = get_table_storage_kind_locked(tx, table_name, work.kind);
    if (status.ok()) status = sql_meta::load_table_meta(*store_, tx, table_name, meta);
    if (status.ok()) status = sql_meta::ready_for_new_index(meta, table_name);
    if (status.ok()) status = choose(*store_, tx, meta, std::nullopt, true, work);
    if (status.ok()) status = new_index_storages_locked(tx, work.table, meta, work.indexes.size() + 2U, work.storages);
    if (status.ok() && !work.indexes.empty()) {
        use_storages(work);
        sql_indexes::Builder builder(*store_, work.indexes, work.row_numbers(), nullptr);
        status = visit_rows_locked(tx, work.table, [&](const std::string &row, const std::vector<Value> &cells) { return builder.add(tx, row, cells); });
        if (status.ok()) status = builder.finish(tx);
        if (status.ok()) status = take_place(*store_, tx, work);
        if (status.ok()) status = store_->commit(tx);
        if (status.ok()) schema_epoch_.fetch_add(1U, std::memory_order_release);
    }
    if (tx.is_active()) store_->abort(tx);
    return status;
}

Status Database::check_indexes(const std::string &table_name, const std::optional<std::string> &index, sql::QueryResult &out) {
    { const std::lock_guard gate(gate_); }
    const std::shared_lock lock(lifecycle_mu_);
    if (!open_) return error(UGARIT_ERR_INVALID_ARG, "Database is not open");
    MvccTransaction tx;
    Work work;
    sql_meta::TableExtendedMeta meta;
    auto status = store_->begin(&tx);
    if (status.ok()) status = catalog_->get_table(tx, table_name, &work.table);
    if (status.ok()) status = get_table_storage_kind_locked(tx, table_name, work.kind);
    if (status.ok()) status = sql_meta::load_table_meta(*store_, tx, table_name, meta);
    if (status.ok()) status = choose(*store_, tx, meta, index, false, work);
    if (!status.ok()) return status;
    if (index) std::erase_if(work.indexes, [&](const Target &target) { return target.name != *index; });
    if (!index && !meta.composite_pk.empty()) {
        bool found = false;
        Bytes marker;
        status = store_->get(tx, sql_meta::composite_pk_marker(work.table.table_id), &found, &marker);
        if (!status.ok()) return status;
        auto target = sql_indexes::target_of(work.table, {"__pk", meta.composite_pk, true});
        if (found && target) {
            target->name = "PRIMARY KEY";
            work.indexes.insert(work.indexes.begin(), std::move(*target));
        }
    }
    out = {};
    for (const char *name : {"index_name", "index_type", "status"}) out.columns.push_back({name, ColumnType::TEXT, false, false});
    for (const char *name : {"entries", "missing", "extra"}) out.columns.push_back({name, ColumnType::INT64, false, false});
    out.columns.push_back({"detail", ColumnType::TEXT, true, false});
    for (const auto &target : work.indexes) {
        const MemoryScope memory;
        sql_indexes::Checked checked;
        status = sql_indexes::check(*store_, tx, target, sql_indexes::root_of(work.table.table_id, meta.row_numbers),
                                    [&](const sql_indexes::VisitRow &visit) {
                                        return visit_rows_locked(tx, work.table, [&](const std::string &row, const std::vector<Value> &cells) {
                                            const auto stopped = statement_limits.check();
                                            return stopped.ok() ? visit(row, cells) : stopped;
                                        });
                                    }, checked);
        if (status.code == UGARIT_ERR_CORRUPTION) checked.error = status.message;
        else if (!status.ok()) return status;
        out.rows.push_back({target.name, std::string(sql_indexes::name_of(target.kind)), std::string(checked.good() ? "OK" : "DAMAGED"),
                            static_cast<std::int64_t>(checked.entries), static_cast<std::int64_t>(checked.missing), static_cast<std::int64_t>(checked.extra),
                            checked.error.empty() ? Value{std::monostate{}} : Value{checked.error}});
    }
    return Status::Ok();
}

Status Database::reindex_statement(const SqlSession &session, const sql::Reindex &reindex, sql::QueryResult &out) {
    std::vector<std::string> names;
    const auto index = reindex.index ? std::optional{reindex.index->text} : std::nullopt;
    const auto status = run_as_admin(session, reindex.only_check ? "CHECK_INDEXES" : "REINDEX", reindex.table.text, [&] {
        if (reindex.only_check) return check_indexes(reindex.table.text, index, out);
        auto done = rebuild_indexes(reindex.table.text, index, false, names);
        for (std::size_t batches = 1U; batches != 0U && done.ok();) done = reclaim_dropped_tables(16U, &batches);
        return done;
    });
    if (!status.ok() || reindex.only_check) return status;
    out = {};
    out.columns.push_back({"index_name", ColumnType::TEXT, false, false});
    for (auto &name : names) out.rows.push_back({std::move(name)});
    return status;
}

} // namespace ugarit::dbms
