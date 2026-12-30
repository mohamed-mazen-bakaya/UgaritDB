#include "object_usage.hpp"

#include "change_streams.hpp"
#include "ddl_triggers.hpp"
#include "governance/governance.hpp"
#include "graphs.hpp"
#include "jobs.hpp"
#include "pipes.hpp"
#include "scripts.hpp"
#include "sql_access.hpp"
#include "sql_dependencies.hpp"
#include "sql_planner.hpp"
#include "ugarit/framework/cluster.hpp"
#include "ugarit/framework/text.hpp"
#include "ugarit/framework/times.hpp"

#include <algorithm>
#include <charconv>
#include <set>
#include <utility>

namespace ugarit::dbms {
namespace {

using framework::MvccRow;
using framework::MvccTransaction;
using framework::Status;
using sql_deps::NameSet;

// The words of a text that can be names, in small letters
NameSet words_of(std::string_view text) {
    NameSet out;
    std::string word;
    for (const char c : text) {
        const auto byte = static_cast<unsigned char>(c);
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || c == '_' || byte >= 0x80U) word += c;
        else if (c >= 'A' && c <= 'Z') word += static_cast<char>(c - 'A' + 'a');
        else if (!word.empty()) out.insert(std::exchange(word, {}));
    }
    if (!word.empty()) out.insert(std::move(word));
    return out;
}

// Something with a text of its own that can use other objects
struct Reader {
    std::string label;             // Such as "view hr.staff"
    std::string key;               // Of the object itself
    std::optional<NameSet> tables; // That a query reads. Nothing for scripts and conditions, where only words are known
    NameSet words;

    // By a name without its schema too, because of search_path. So it says rather too often that something is needed.
    [[nodiscard]] bool mentions(const std::string &name) const {
        const auto parts = words_of(std::string_view(name).substr(name.find('.') == std::string::npos ? 0U : name.find('.') + 1U));
        return !parts.empty() && std::ranges::all_of(parts, [&](const auto &part) { return words.contains(part); });
    }
    [[nodiscard]] bool reads(const std::string &name) const { return tables ? tables->contains(name) : mentions(name); }
};

std::string text_of(const std::vector<std::uint8_t> &bytes) { return {bytes.begin(), bytes.end()}; }

} // namespace

Status Database::list_objects_locked(const MvccTransaction &tx, bool details, std::vector<ObjectUsage> &out) const {
    out.clear();
    std::vector<Reader> readers;
    auto status = Status::Ok();
    // Each entry below a key, with the rest of its key as the name
    const auto each = [&](std::string_view root, const std::function<Status(std::string &&name, const MvccRow &row)> &visit) {
        std::vector<MvccRow> rows;
        if (status.ok()) status = store_->scan_prefix(tx, root, &rows);
        for (const auto &row : rows) {
            if (status.ok()) status = visit(row.key.substr(root.size()), row);
        }
    };
    const auto add_query = [&](std::string label, std::string key, const std::string &query) {
        readers.push_back({std::move(label), std::move(key), sql_deps::query_sources(query), words_of(query)});
    };
    const auto add_text = [&](std::string label, std::string key, std::string_view text) { readers.push_back({std::move(label), std::move(key), std::nullopt, words_of(text)}); };

    std::set<std::string> kept_results;
    each("__sys/matviews/", [&](std::string &&name, const MvccRow &row) {
        kept_results.insert(name);
        if (!details) return Status::Ok();
        sql_meta::StoredMatView view;
        const auto read = sql_meta::decode_matview(row.value, view);
        if (read.ok()) add_query("materialized view " + name, object_usage::table_key(name), view.query_sql);
        return read;
    });
    std::vector<framework::TableSchema> tables;
    if (status.ok()) status = catalog_->list_tables(tx, &tables);
    std::vector<std::pair<std::string, std::string>> references; // The table that another one refers to
    const auto size_of = [&](const std::string &prefix, std::uint64_t &sum) {
        std::uint64_t bytes = 0;
        if (status.ok()) status = store_->stored_bytes(tx, prefix, &bytes);
        sum += bytes;
    };
    for (const auto &table : tables) {
        TableStorageKind kind = TableStorageKind::Row;
        sql_meta::TableExtendedMeta meta;
        if (status.ok()) status = get_table_storage_kind_locked(tx, table.name, kind);
        if (status.ok()) status = sql_meta::load_table_meta(*store_, tx, table.name, meta);
        if (!status.ok()) return status;
        const bool foreign = kind == TableStorageKind::Foreign;
        const auto place = out.size();
        out.push_back({object_usage::table_key(table.name), foreign ? "FOREIGN TABLE" : kept_results.contains(table.name) ? "MATERIALIZED VIEW" : "TABLE", table.name, {}, {}, {}, {}});
        const auto add_index = [&](const std::string &name, const std::vector<std::string> &columns, bool unique) {
            auto &index = out.emplace_back(ObjectUsage{object_usage::index_key(table.name, name), "INDEX", name, table.name, {}, {}, {}});
            if (unique) index.needed_for = "unique values";
            for (const auto &key : meta.foreign_keys) {
                // Without it a change of the other table reads all rows of this one.
                const bool first = columns.size() >= key.columns.size() && std::is_permutation(key.columns.begin(), key.columns.end(), columns.begin());
                if (first && index.needed_for.empty()) index.needed_for = "foreign key to " + key.ref_table;
            }
        };
        for (const auto &index : table.indexes) add_index(index.name, index.column_names, index.unique);
        for (const auto &index : meta.composite_indexes) add_index(index.name, index.columns, index.unique);
        if (!details) continue;
        for (const auto &key : meta.foreign_keys) {
            if (key.ref_table != table.name) references.emplace_back(key.ref_table, table.name);
        }
        std::string checks;
        for (const auto &check : meta.table_checks) checks += check + "\n";
        for (const auto &column : meta.columns) checks += column.check_sql + "\n";
        if (words_of(checks).size() > 0U) add_text("table " + table.name, object_usage::table_key(table.name), checks);
        if (foreign) continue;
        const auto id = std::to_string(table.table_id) + "/";
        std::uint64_t bytes = 0;
        for (const char *part : {"__row/", "__col/", "__coldelta/", "__colexist/", "__colmain/", "__colmeta/", "__colpk/", "__partkey/"}) size_of(part + id, bytes);
        if (!meta.composite_pk.empty()) size_of("__midx/" + id + "__pk/", bytes);
        out[place].bytes = bytes;
        std::vector<sql_planner::Index> indexes;
        if (status.ok()) status = sql_planner::usable_indexes(*store_, tx, {&table, &meta, kind}, indexes);
        for (auto one = place + 1U; one < out.size(); ++one) {
            const auto found = std::ranges::find(indexes, out[one].name, &sql_planner::Index::name);
            if (found == indexes.end()) continue;
            std::uint64_t taken = 0;
            size_of(found->root, taken);
            out[one].bytes = taken;
        }
        if (!status.ok()) return status;
    }
    each("__sys/views/", [&](std::string &&name, const MvccRow &row) {
        out.push_back({object_usage::view_key(name), "VIEW", name, {}, {}, {}, {}});
        if (!details) return Status::Ok();
        sql_meta::StoredView view;
        const auto read = sql_meta::decode_view(row.value, name, view);
        if (read.ok()) add_query("view " + name, object_usage::view_key(name), view.select_sql);
        return read;
    });
    for (const bool function : {false, true}) {
        const auto kind = function ? sql::RoutineKind::Function : sql::RoutineKind::Procedure;
        each(function ? "__sys/routines/functions/" : "__sys/routines/procedures/", [&](std::string &&name, const MvccRow &) {
            out.push_back({object_usage::routine_key(function, name), function ? "FUNCTION" : "PROCEDURE", name, {}, {}, {}, {}});
            if (!details) return Status::Ok();
            sql::RoutineSignature routine;
            const auto read = get_routine_locked(tx, kind, name, routine);
            if (read.ok()) add_text((function ? "function " : "procedure ") + name, object_usage::routine_key(function, name), routine.body);
            return read;
        });
    }
    each(scripts::packages_root, [&](std::string &&name, const MvccRow &) {
        out.push_back({object_usage::package_key(name), "PACKAGE", name, {}, {}, {}, {}});
        if (!details) return Status::Ok();
        sql::CreatePackage package;
        int revision = 0;
        const auto read = scripts::load_package(*store_, tx, name, package, revision);
        if (read.ok()) add_text("package " + name, object_usage::package_key(name), package.body);
        return read;
    });
    if (!details || !status.ok()) return status;

    each("__sys/triggers/", [&](std::string &&name, const MvccRow &row) {
        const auto slash = name.find('/');
        sql_meta::StoredTrigger trigger;
        const auto read = sql_meta::decode_trigger(row.value, name.substr(0U, slash), slash == std::string::npos ? std::string() : name.substr(slash + 1U), trigger);
        // A trigger does not need the table that it belongs to.
        if (read.ok()) add_text("trigger " + trigger.name, object_usage::table_key(trigger.table), trigger.body);
        return read;
    });
    each(jobs::root, [&](std::string &&name, const MvccRow &) {
        jobs::Job job;
        jobs::Runs runs;
        const auto read = jobs::load(*store_, tx, name, job, runs);
        if (read.ok()) add_text("job " + name, {}, job.statement);
        return read;
    });
    std::vector<ddl_triggers::Trigger> of_database;
    if (status.ok()) status = ddl_triggers::load(*store_, tx, of_database);
    for (const auto &trigger : of_database) add_text("trigger " + trigger.script.name, {}, trigger.script.body);
    each(graphs::root, [&](std::string &&name, const MvccRow &row) {
        add_query("graph " + name, {}, text_of(row.value));
        return Status::Ok();
    });
    each(pipes::root, [&](std::string &&name, const MvccRow &row) {
        pipes::Pipe pipe;
        const auto read = pipes::decode(row.value, pipe);
        if (read.ok()) add_text("pipe " + name, {}, pipe.statement);
        return read;
    });
    each(streams::root, [&](std::string &&name, const MvccRow &row) {
        streams::Stream stream;
        const auto read = streams::decode(row.value, stream);
        NameSet followed;
        for (const auto &table : stream.tables) followed.insert(table.name);
        if (read.ok()) readers.push_back({"stream " + name, {}, std::move(followed), {}});
        return read;
    });
    each("__sys/gov/rls/", [&](std::string &&name, const MvccRow &row) {
        add_text("row policy " + name, object_usage::table_key(name.substr(0U, name.find('/'))), text_of(row.value));
        return Status::Ok();
    });
    std::vector<governance::QualityRule> rules;
    if (status.ok()) status = governance::load_rules(*store_, tx, {}, rules);
    for (const auto &rule : rules) add_text("quality rule " + rule.name, object_usage::table_key(rule.table), rule.condition);
    if (!status.ok()) return status;

    for (auto &object : out) {
        if (object.type == "INDEX") continue;
        const bool routine = object.type == "FUNCTION" || object.type == "PROCEDURE" || object.type == "PACKAGE";
        std::vector<std::string> users;
        for (const auto &[to, from] : references) {
            if (!routine && object.type != "VIEW" && to == object.name) users.push_back("table " + from);
        }
        for (const auto &reader : readers) {
            if (reader.key != object.key && (routine ? reader.mentions(object.name) : reader.reads(object.name))) users.push_back(reader.label);
        }
        if (users.empty()) continue;
        object.needed_for = users.front();
        if (users.size() > 1U) object.needed_for += " and " + std::to_string(users.size() - 1U) + " more";
    }
    return status;
}

Status SqlAccess::object_usage(const Database &db, const MvccTransaction &tx, std::vector<ObjectUsage> &out) {
    auto status = db.list_objects_locked(tx, true, out);
    std::map<std::string, framework::Use> uses;
    if (status.ok()) status = db.uses_.load(*db.store_, tx, object_usage::root, uses);
    for (auto &object : out) {
        if (const auto found = uses.find(object.key); found != uses.end()) object.use = found->second;
    }
    return status;
}

Status Database::keep_uses_locked(bool count) {
    MvccTransaction tx;
    std::vector<ObjectUsage> objects;
    auto status = store_->begin(&tx);
    const auto now = framework::times::now().micros;
    if (status.ok()) status = count ? SqlAccess::object_usage(*this, tx, objects) : list_objects_locked(tx, false, objects);
    if (tx.is_active()) store_->abort(tx);
    if (!status.ok()) return status;
    if (count) {
        unused_objects_ = std::ranges::count_if(objects, [&](const auto &object) {
            return object.needed_for.empty() && object_usage::unused_days(object.use, now).value_or(0) >= object_usage::long_unused;
        });
    }
    if (!main_locked()) return status;
    std::set<std::string> names;
    for (auto &object : objects) names.insert(std::move(object.key));
    return uses_.save(*store_, object_usage::root, names, now);
}

// A standby server tells the main one, which writes for all.
void Database::send_uses() {
    constexpr std::size_t most = 1000U;
    const auto notes = uses_.take();
    for (std::size_t at = 0; at < notes.size(); at += most) {
        std::vector<std::string> words{"note"};
        for (auto i = at; i < std::min(notes.size(), at + most); ++i) {
            words.push_back(notes[i].name);
            words.emplace_back(notes[i].kind == framework::UseLog::Kind::Read ? "r" : "w");
            words.push_back(std::to_string(notes[i].micros));
        }
        std::string answer;
        if (cluster_->command(words, answer).ok()) continue;
        uses_.give_back();
        return;
    }
}

Status Database::take_uses(const std::vector<std::string> &words) {
    const auto latest = framework::times::now().micros + object_usage::day; // The clocks of two servers can differ.
    for (std::size_t i = 0; i + 2U < words.size(); i += 3U) {
        std::int64_t micros = 0;
        const auto &number = words[i + 2U];
        const auto read = std::from_chars(number.data(), number.data() + number.size(), micros);
        if (read.ec != std::errc{} || micros <= 0 || micros > latest) continue;
        uses_.note(words[i], words[i + 1U] == "r" ? framework::UseLog::Kind::Read : framework::UseLog::Kind::Write, micros);
    }
    return Status::Ok();
}

} // namespace ugarit::dbms
