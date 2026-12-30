#include "pipes.hpp"

#include "change_streams.hpp"
#include "foreign.hpp"
#include "kafka.hpp"
#include "sql_table_meta.hpp"
#include "statement_context.hpp"
#include "text_functions.hpp"
#include "time_series.hpp"
#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql_binder.hpp"
#include "ugarit/dbms/ugaritscript.hpp"

#include <algorithm>
#include <charconv>
#include <condition_variable>
#include <functional>
#include <limits>
#include <mutex>
#include <optional>
#include <set>
#include <shared_mutex>
#include <span>
#include <thread>

namespace ugarit::dbms {
namespace pipes {
namespace {

constexpr std::uint8_t format = 1U;

Status error(ugarit_status_t code, std::string message) { return Status::Error(code, framework::StatusDetail::NONE, std::move(message)); }
std::string key_of(std::string_view name) { return std::string(root) + std::string(name); }
std::string places_of(std::string_view name) { return std::string(places_root) + std::string(name) + "/"; }

Status remove_places(MvccStore &store, MvccTransaction &tx, std::string_view name) {
    std::vector<framework::MvccRow> rows;
    auto status = store.scan_prefix(tx, places_of(name), &rows);
    for (const auto &row : rows) {
        if (status.ok()) status = store.del(tx, row.key);
    }
    return status;
}

} // namespace

Bytes encode(const Pipe &pipe) {
    Bytes out{format};
    sql_meta::write_u64(out, pipe.number);
    for (const auto *text : {&pipe.server, &pipe.topic, &pipe.statement}) sql_meta::write_str(out, *text);
    out.push_back(static_cast<std::uint8_t>((pipe.from_last ? 1U : 0U) | (pipe.skips_errors ? 2U : 0U) | (pipe.paused ? 4U : 0U)));
    return out;
}

Status decode(const Bytes &bytes, Pipe &out) {
    std::size_t at = 1;
    const bool good = !bytes.empty() && bytes[0] == format && sql_meta::read_u64(bytes, at, out.number) && sql_meta::read_str(bytes, at, out.server) &&
                      sql_meta::read_str(bytes, at, out.topic) && sql_meta::read_str(bytes, at, out.statement) && at + 1U == bytes.size();
    if (!good) return error(UGARIT_ERR_CORRUPTION, "Invalid definition of a pipe");
    out.from_last = (bytes[at] & 1U) != 0U;
    out.skips_errors = (bytes[at] & 2U) != 0U;
    out.paused = (bytes[at] & 4U) != 0U;
    return Status::Ok();
}

Status load(const MvccStore &store, const MvccTransaction &tx, std::string_view name, Pipe &out) {
    bool found = false;
    Bytes bytes;
    const auto status = store.get(tx, key_of(name), &found, &bytes);
    if (!status.ok()) return status;
    return found ? decode(bytes, out) : error(UGARIT_ERR_NOT_FOUND, "Pipe not found: " + std::string(name));
}

Status load_places(const MvccStore &store, const MvccTransaction &tx, std::string_view name, std::map<std::int32_t, Place> &out) {
    out.clear();
    std::vector<framework::MvccRow> rows;
    const auto prefix = places_of(name);
    const auto status = store.scan_prefix(tx, prefix, &rows);
    for (const auto &row : rows) {
        std::int32_t partition = 0;
        std::uint64_t next = 0;
        std::size_t at = 0;
        Place place;
        const auto *end = row.key.data() + row.key.size();
        const auto read = std::from_chars(row.key.data() + prefix.size(), end, partition);
        if (read.ec != std::errc{} || read.ptr != end || !sql_meta::read_u64(row.value, at, next) || !sql_meta::read_u64(row.value, at, place.messages) ||
            !sql_meta::read_u64(row.value, at, place.skipped) || at != row.value.size()) {
            return error(UGARIT_ERR_CORRUPTION, "Invalid place of a pipe");
        }
        place.next = static_cast<std::int64_t>(next);
        out.emplace(partition, place);
    }
    return status;
}

Status put_place(MvccStore &store, MvccTransaction &tx, std::string_view name, std::int32_t partition, const Place &place) {
    Bytes value;
    sql_meta::write_u64(value, static_cast<std::uint64_t>(place.next));
    sql_meta::write_u64(value, place.messages);
    sql_meta::write_u64(value, place.skipped);
    return store.put(tx, places_of(name) + std::to_string(partition), value);
}

Status alter(MvccStore &store, MvccTransaction &tx, const sql::AlterPipe &change) {
    Pipe pipe;
    auto status = load(store, tx, change.name.text, pipe);
    if (!status.ok()) return status;
    using Action = sql::AlterPipe::Action;
    if (change.action == Action::Pause || change.action == Action::Resume) {
        pipe.paused = change.action == Action::Pause;
    } else {
        pipe.from_last = change.action == Action::StartLast;
        status = streams::new_number(store, tx, pipe.number);
        if (status.ok()) status = remove_places(store, tx, change.name.text);
    }
    return status.ok() ? store.put(tx, key_of(change.name.text), encode(pipe)) : status;
}

Status drop(MvccStore &store, MvccTransaction &tx, std::string_view name) {
    Pipe pipe;
    auto status = load(store, tx, name, pipe);
    if (status.ok()) status = remove_places(store, tx, name);
    return status.ok() ? store.del(tx, key_of(name)) : status;
}

} // namespace pipes

namespace {

using framework::ColumnType;
using framework::MvccTransaction;
using framework::Status;

constexpr std::size_t most_messages = 10'000U; // In one transaction
constexpr std::chrono::milliseconds fetch_wait{500};
constexpr std::chrono::seconds partitions_time{30}, longest_pause{30};

// The messages as the table that the statement reads
Status attach(std::span<const kafka::Message> messages, sql::Statement &statement) {
    auto table = std::make_shared<sql::QueryResult>();
    table->columns = {{"partition_number", ColumnType::INT64, false, false}, {"message_offset", ColumnType::INT64, false, false}, {"sent_at", ColumnType::TEXT, false, false},
                      {"message_key", ColumnType::TEXT, true, false},        {"message", ColumnType::TEXT, true, false},          {"message_bytes", ColumnType::BLOB, true, false}};
    for (const auto &message : messages) {
        const auto text = [](const std::optional<std::string> &value) { return value && framework::text::valid_utf8(*value) ? sql::Value{*value} : sql::Value{}; };
        table->rows.push_back({std::int64_t{message.partition}, message.offset, times::to_text({message.millis * 1000, false}), text(message.key), text(message.value),
                               message.value ? sql::Value{*message.value} : sql::Value{}});
    }
    sql::CteDef source;
    source.name.text = "messages";
    source.rows = std::move(table);
    return attach_table_variables(statement, {source});
}

} // namespace

Status Database::stage_create_pipe(MvccTransaction &tx, const sql::CreatePipe &create, std::string_view caller_user, bool caller_is_admin) {
    const auto refuse = [](std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, std::move(message)); };
    const auto &name = create.name.text;
    if (name.empty() || name.find('/') != std::string::npos) return refuse("Invalid name of a pipe");
    foreign::Server server;
    auto status = foreign::load(*store_, tx, create.server.text, server);
    if (status.ok()) status = store_->guard_key(tx, foreign::server_key(create.server.text));
    if (status.ok()) status = foreign::Settings{foreign_sources_, foreign_dir_}.allow(server.source);
    if (!status.ok()) return status;
    if (server.source != "kafka") return refuse("A pipe needs a server for kafka");
    if (create.topic.empty() || create.topic.size() > 249U || create.topic.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != std::string::npos) return refuse("A topic has a name with letters, digits, '.', '_' and '-'");
    bool found = false;
    pipes::Bytes ignored;
    const auto key = std::string(pipes::root) + name;
    status = store_->get(tx, key, &found, &ignored);
    if (!status.ok()) return status;
    if (found) return Status::Error(UGARIT_ERR_ALREADY_EXISTS, framework::StatusDetail::NONE, "Pipe already exists: " + name);
    // Without messages it shows whether the names and types are right.
    sql::Statement statement;
    status = sql::parse(create.statement, statement);
    if (status.ok()) status = attach({}, statement);
    sql::BoundQuery bound;
    if (const auto *insert = std::get_if<sql::Insert>(&statement); status.ok() && insert != nullptr && insert->select_source) {
        status = sql::bind_query(*insert->select_source, *store_, *catalog_, tx, bound);
    }
    sql::QueryResult result;
    if (status.ok()) status = execute_dml_locked(tx, statement, result, std::numeric_limits<std::size_t>::max(), caller_user, caller_is_admin);
    pipes::Pipe pipe{0U, create.server.text, create.topic, create.statement, create.from_last, create.skips_errors, false};
    if (status.ok()) status = streams::new_number(*store_, tx, pipe.number);
    return status.ok() ? store_->put(tx, key, pipes::encode(pipe)) : status;
}

// Starts and stops a thread for each pipe, because each one waits for its own topic.
void Database::run_pipes(std::stop_token stop) {
    struct Running {
        pipes::Bytes definition;
        std::jthread thread;
    };
    std::map<std::string, Running> running;
    std::condition_variable_any wake;
    std::mutex sleep_mu;
    std::unique_lock sleeper(sleep_mu);
    while (!stop.stop_requested()) {
        wake.wait_for(sleeper, stop, pipe_interval_, [] { return false; });
        if (stop.stop_requested()) break;
        std::map<std::string, pipes::Bytes> wanted;
        std::set<std::string> known;
        {
            const std::shared_lock lock(lifecycle_mu_, std::try_to_lock);
            if (!lock.owns_lock()) continue;
            if (!wal_->is_poisoned() && main_locked()) {
                MvccTransaction tx;
                std::vector<framework::MvccRow> rows;
                auto status = store_->begin(&tx);
                if (status.ok()) status = store_->scan_prefix(tx, std::string(pipes::root), &rows);
                if (tx.is_active()) store_->abort(tx);
                if (!status.ok()) continue;
                for (auto &row : rows) {
                    pipes::Pipe pipe;
                    const auto name = row.key.substr(pipes::root.size());
                    known.insert(name);
                    if (pipes::decode(row.value, pipe).ok() && !pipe.paused) wanted.emplace(name, std::move(row.value));
                }
            }
        }
        std::erase_if(running, [&](const auto &one) { // Waits for the end of its thread
            const auto now = wanted.find(one.first);
            return now == wanted.end() || now->second != one.second.definition;
        });
        {
            const std::lock_guard errors(pipe_errors_mu_);
            std::erase_if(pipe_errors_, [&](const auto &one) { return !known.contains(one.first); });
        }
        for (auto &[name, definition] : wanted) {
            if (running.contains(name)) continue;
            try {
                std::jthread thread([this, name = name, definition](std::stop_token mine) { run_pipe(mine, name, definition); });
                running.emplace(name, Running{definition, std::move(thread)});
            } catch (const std::system_error &) {
                const std::lock_guard errors(pipe_errors_mu_);
                pipe_errors_[name] = "There is no thread for this pipe now";
            }
        }
    }
}

void Database::run_pipe(std::stop_token stop, const std::string &name, const std::vector<std::uint8_t> &definition) {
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
    const auto rest = [&](std::chrono::milliseconds time) { wake.wait_for(sleeper, stop, time, [] { return false; }); };

    // Close can hold lifecycle_mu_ while it waits for this thread, so that lock is only tried.
    const auto in_transaction = [&](const auto &work) {
        while (!stop.stop_requested()) {
            const std::shared_lock lock(lifecycle_mu_, std::try_to_lock);
            if (!lock.owns_lock()) {
                rest(std::chrono::milliseconds(5));
                continue;
            }
            StatementLimits limits;
            limits.budget = memory_budget_.get();
            const StatementLimitsScope limited(limits);
            MvccTransaction tx;
            auto status = main_locked() ? store_->begin(&tx) : Status::Error(UGARIT_ERR_READ_ONLY, framework::StatusDetail::NONE, "This is not the main server");
            bool found = false;
            pipes::Bytes now;
            if (status.ok()) status = load_prepared_locked();
            if (status.ok()) status = store_->get(tx, std::string(pipes::root) + name, &found, &now);
            if (status.ok() && (!found || now != definition)) status = Status::Error(UGARIT_ERR_STALE_SNAPSHOT, framework::StatusDetail::NONE, "The pipe has changed");
            if (status.ok()) status = work(tx);
            if (status.ok()) status = store_->commit(tx);
            if (tx.is_active()) store_->abort(tx);
            return status;
        }
        return Status::Error(UGARIT_ERR_STALE_SNAPSHOT, framework::StatusDetail::NONE, "The pipe stops");
    };
    const auto busy = [](const Status &status) { return status.code == UGARIT_ERR_WRITE_BUSY || status.code == UGARIT_ERR_STALE_SNAPSHOT || status.code == UGARIT_ERR_STALE_GENERATION; };
    const auto show = [&](std::string text) {
        const std::lock_guard errors(pipe_errors_mu_);
        if (text.empty()) pipe_errors_.erase(name);
        else pipe_errors_[name] = std::move(text);
    };

    pipes::Pipe pipe;
    if (!pipes::decode(definition, pipe).ok()) return;
    std::unique_ptr<kafka::Consumer> consumer;
    std::map<std::int32_t, pipes::Place> places;
    Clock::time_point look_again{};
    std::string skipped; // Why the last message was left out

    // Does the statement for some messages, and moves the places behind them.
    const auto write = [&](std::span<const kafka::Message> messages, const std::map<std::int32_t, std::int64_t> &ends, bool skip) {
        auto next = places;
        const auto status = in_transaction([&](MvccTransaction &tx) {
            std::map<std::int32_t, pipes::Place> stored;
            auto done = pipes::load_places(*store_, tx, name, stored);
            if (!done.ok()) return done;
            next = stored;
            std::set<std::int32_t> moved;
            for (const auto &message : messages) {
                auto &place = next[message.partition];
                if (message.offset < place.next) return Status::Error(UGARIT_ERR_STALE_SNAPSHOT, framework::StatusDetail::NONE, "These messages are already there");
                place.next = message.offset + 1;
                ++(skip ? place.skipped : place.messages);
                moved.insert(message.partition);
            }
            for (const auto &[partition, end] : ends) {
                auto &place = next[partition];
                if (end <= place.next) continue;
                place.next = end;
                moved.insert(partition);
            }
            for (const auto partition : moved) {
                if (done.ok()) done = pipes::put_place(*store_, tx, name, partition, next[partition]);
            }
            if (!done.ok() || skip || messages.empty()) return done;
            sql::Statement statement;
            sql::QueryResult result;
            done = sql::parse(pipe.statement, statement);
            if (done.ok()) done = attach(messages, statement);
            if (done.ok()) done = execute_dml_locked(tx, statement, result);
            return done.ok() ? flush_sequences_locked() : done;
        });
        if (status.ok()) places = std::move(next);
        return status;
    };
    // A message with an error does not hold up the others, if the pipe says so.
    const std::function<Status(std::span<const kafka::Message>)> write_all = [&](std::span<const kafka::Message> messages) {
        auto status = write(messages, {}, false);
        for (int i = 0; busy(status) && i < 20 && !stop.stop_requested(); ++i) {
            rest(std::chrono::milliseconds(5));
            status = write(messages, {}, false);
        }
        const bool of_a_message = status.code == UGARIT_ERR_INVALID_ARG || status.code == UGARIT_ERR_ALREADY_EXISTS || status.code == UGARIT_ERR_LIMIT_EXCEEDED;
        if (status.ok() || !of_a_message || !pipe.skips_errors || stop.stop_requested()) return status;
        if (messages.size() == 1U) {
            skipped = "Skipped offset " + std::to_string(messages[0].offset) + " of partition " + std::to_string(messages[0].partition) + ": " + status.message;
            return write(messages, {}, true);
        }
        status = write_all(messages.first(messages.size() / 2U));
        return status.ok() ? write_all(messages.subspan(messages.size() / 2U)) : status;
    };

    const auto step = [&]() -> Status {
        Status status;
        if (!consumer) {
            foreign::Server server;
            status = in_transaction([&](MvccTransaction &tx) {
                auto loaded = foreign::load(*store_, tx, pipe.server, server);
                if (loaded.ok()) loaded = foreign::Settings{foreign_sources_, foreign_dir_}.allow(server.source);
                return loaded.ok() ? pipes::load_places(*store_, tx, name, places) : loaded;
            });
            if (!status.ok()) return status;
            consumer = std::make_unique<kafka::Consumer>(std::move(server.options), [stop] {
                return stop.stop_requested() ? Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, framework::StatusDetail::NONE, "The pipe stops") : Status::Ok();
            }, "UgaritDB");
            look_again = {};
        }
        if (Clock::now() >= look_again) {
            std::vector<std::int32_t> partitions;
            status = consumer->partitions(pipe.topic, partitions);
            if (!status.ok()) return status;
            const bool first = !pipe.from_last || !places.empty(); // A partition that is new begins with its first message.
            std::map<std::int32_t, std::int64_t> starts;
            for (const auto partition : partitions) {
                if (places.contains(partition)) continue;
                status = consumer->offset(pipe.topic, partition, first, starts[partition]);
                if (!status.ok()) return status;
            }
            if (!starts.empty()) {
                auto next = places;
                status = in_transaction([&](MvccTransaction &tx) {
                    Status done;
                    for (const auto &[partition, start] : starts) {
                        next[partition].next = start;
                        if (done.ok()) done = pipes::put_place(*store_, tx, name, partition, next[partition]);
                    }
                    return done;
                });
                if (!status.ok()) return status;
                places = std::move(next);
            }
            look_again = Clock::now() + partitions_time;
        }
        std::map<std::int32_t, std::int64_t> from;
        for (const auto &[partition, place] : places) from[partition] = place.next;
        kafka::Batch batch;
        status = consumer->fetch(pipe.topic, from, fetch_wait, batch);
        if (status.code == UGARIT_ERR_NOT_FOUND) {
            status.message += ". Messages were removed from the topic before the pipe has read them. ALTER PIPE " + name + " START FIRST goes on with the oldest that is left";
        }
        if (!status.ok()) return status;
        for (std::span<const kafka::Message> rest_of(batch.messages); !rest_of.empty();) {
            const auto some = rest_of.first(std::min(rest_of.size(), most_messages));
            status = write_all(some);
            if (!status.ok()) return status;
            rest_of = rest_of.subspan(some.size());
        }
        // Behind what is no message, such as the notes of transactions
        const bool behind = std::ranges::any_of(batch.next, [&](const auto &end) { return end.second > places[end.first].next; });
        return behind ? write({}, batch.next, false) : status;
    };

    auto pause = std::chrono::milliseconds(500);
    while (!stop.stop_requested()) {
        const auto status = step();
        if (stop.stop_requested()) return;
        if (status.ok()) {
            show(skipped);
            pause = std::chrono::milliseconds(500);
            continue;
        }
        consumer.reset(); // It begins again with the places that are stored.
        if (busy(status)) {
            rest(std::chrono::milliseconds(20));
            continue;
        }
        show(status.message);
        rest(pause);
        pause = std::min<std::chrono::milliseconds>(pause * 2, longest_pause);
    }
}

} // namespace ugarit::dbms
