#include "jobs.hpp"

#include "scripts.hpp"
#include "sql_table_meta.hpp"
#include "statement_context.hpp"
#include "time_series.hpp"
#include "ugarit/dbms/database.hpp"

#include <algorithm>
#include <condition_variable>
#include <limits>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <thread>

namespace ugarit::dbms {
namespace jobs {
namespace {

using Bytes = std::vector<std::uint8_t>;
constexpr std::uint8_t format = 1U;

Status error(ugarit_status_t code, std::string message) { return Status::Error(code, framework::StatusDetail::NONE, std::move(message)); }

Status read(const MvccStore &store, const MvccTransaction &tx, std::string_view root_key, std::string_view name, bool &found, Bytes &bytes) {
    return store.get(tx, std::string(root_key) + std::string(name), &found, &bytes);
}

} // namespace

Status load(const MvccStore &store, const MvccTransaction &tx, std::string_view name, Job &job, Runs &runs) {
    bool found = false;
    Bytes bytes;
    auto status = read(store, tx, root, name, found, bytes);
    if (!status.ok()) return status;
    if (!found) return error(UGARIT_ERR_NOT_FOUND, "Job not found: " + std::string(name));
    std::size_t at = 1;
    std::uint64_t first = 0;
    bool good = !bytes.empty() && bytes[0] == format && sql_meta::read_str(bytes, at, job.owner) && sql_meta::read_str(bytes, at, job.every) &&
                sql_meta::read_str(bytes, at, job.statement) && sql_meta::read_u64(bytes, at, first) && at + 1U == bytes.size() && bytes[at] <= 1U;
    if (!good) return error(UGARIT_ERR_CORRUPTION, "Invalid definition of a job");
    job.first = static_cast<std::int64_t>(first);
    job.paused = bytes[at] == 1U;
    status = read(store, tx, runs_root, name, found, bytes);
    if (!status.ok() || !found) return status;
    std::uint64_t due = 0, last = 0;
    at = 1;
    good = !bytes.empty() && bytes[0] == format && sql_meta::read_u64(bytes, at, due) && sql_meta::read_u64(bytes, at, last) && sql_meta::read_u64(bytes, at, runs.micros) &&
           sql_meta::read_u64(bytes, at, runs.count) && sql_meta::read_u64(bytes, at, runs.failures) && sql_meta::read_str(bytes, at, runs.error) && at == bytes.size();
    if (!good) return error(UGARIT_ERR_CORRUPTION, "Invalid state of a job");
    runs.due = static_cast<std::int64_t>(due);
    runs.last = static_cast<std::int64_t>(last);
    return status;
}

Status store_job(MvccStore &store, MvccTransaction &tx, std::string_view name, const Job &job) {
    Bytes out{format};
    for (const auto *text : {&job.owner, &job.every, &job.statement}) sql_meta::write_str(out, *text);
    sql_meta::write_u64(out, static_cast<std::uint64_t>(job.first));
    out.push_back(job.paused ? 1U : 0U);
    return store.put(tx, std::string(root) + std::string(name), out);
}

Status store_runs(MvccStore &store, MvccTransaction &tx, std::string_view name, const Runs &runs) {
    Bytes out{format};
    for (const auto number : {static_cast<std::uint64_t>(runs.due), static_cast<std::uint64_t>(runs.last), runs.micros, runs.count, runs.failures}) sql_meta::write_u64(out, number);
    sql_meta::write_str(out, runs.error);
    return store.put(tx, std::string(runs_root) + std::string(name), out);
}

Status alter(MvccStore &store, MvccTransaction &tx, const sql::AlterJob &change) {
    Job job;
    Runs runs;
    auto status = load(store, tx, change.name.text, job, runs);
    if (!status.ok()) return status;
    if (change.action == sql::AlterJob::Action::Run) {
        if (job.paused) return error(UGARIT_ERR_INVALID_ARG, "The job " + change.name.text + " is paused. Use ALTER JOB " + change.name.text + " RESUME first");
        runs.due = framework::times::now().micros;
        return store_runs(store, tx, change.name.text, runs);
    }
    job.paused = change.action == sql::AlterJob::Action::Pause;
    return store_job(store, tx, change.name.text, job);
}

Status drop(MvccStore &store, MvccTransaction &tx, std::string_view name) {
    Job job;
    Runs runs;
    auto status = load(store, tx, name, job, runs);
    if (status.ok()) status = store.del(tx, std::string(runs_root) + std::string(name));
    return status.ok() ? store.del(tx, std::string(root) + std::string(name)) : status;
}

} // namespace jobs

using framework::MvccTransaction;
using framework::Status;
namespace times = framework::times;

namespace {

// The next time behind now. Runs that were missed are not made up for.
std::int64_t next_time(std::int64_t first, const times::Interval &every, std::int64_t now) {
    if (first > now) return first;
    if (every.months == 0) return first + ((now - first) / every.micros + 1) * every.micros;
    // Counted from the first time, so that a job of the 31st does not move to the 28th. No month has more than 31 days.
    constexpr std::int64_t day = 86'400'000'000;
    for (auto n = (now - first) / (every.months * 31 * day + every.micros);; ++n) {
        const auto next = times::add(first, {every.months * n, every.micros * n});
        if (!next) return std::numeric_limits<std::int64_t>::max();
        if (*next > now) return *next;
    }
}

} // namespace

Status Database::stage_create_job(MvccTransaction &tx, const sql::CreateJob &create, const std::string &user) {
    const auto refuse = [](std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, std::move(message)); };
    const auto &name = create.name.text;
    if (name.empty() || name.size() > 128U || name.find('/') != std::string::npos || name.find('\0') != std::string::npos) return refuse("Invalid name of a job");
    times::Interval every;
    auto status = times::parse_interval(create.every, every);
    if (!status.ok()) return status;
    if (every.months < 0 || every.micros < 0 || (every.months == 0 && every.micros < 1'000'000)) return refuse("SCHEDULE EVERY needs at least one second");
    jobs::Runs runs;
    runs.due = times::now().micros;
    if (!create.first.empty()) {
        const auto first = times::parse_moment(create.first);
        if (!first) return refuse("STARTING AT needs a time such as '2027-01-01 02:00:00'");
        runs.due = first->micros;
    }
    jobs::Job job, old;
    jobs::Runs old_runs;
    status = jobs::load(*store_, tx, name, old, old_runs);
    if (status.ok() && !create.replace) return Status::Error(UGARIT_ERR_ALREADY_EXISTS, framework::StatusDetail::NONE, "Job already exists: " + name);
    if (!status.ok() && status.code != UGARIT_ERR_NOT_FOUND) return status;
    sql::Statement statement;
    status = sql::parse(create.statement, statement);
    if (!status.ok()) return status;
    if (const auto *call = std::get_if<sql::CallRoutine>(&statement)) {
        sql::RoutineSignature routine;
        status = get_routine_locked(tx, sql::RoutineKind::Procedure, call->routine.text, routine);
    } else if (const auto *block = std::get_if<sql::DoBlock>(&statement)) {
        sql::RoutineSignature routine{sql::RoutineKind::Procedure, {name}, {}, {}, {}, user, block->body};
        status = check_routine_locked(tx, routine);
    }
    if (!status.ok()) return status;
    job = {user, create.every, create.statement, runs.due, false};
    status = jobs::store_job(*store_, tx, name, job);
    return status.ok() ? jobs::store_runs(*store_, tx, name, runs) : status;
}

void Database::run_jobs(std::stop_token stop) {
    constexpr unsigned most_tries = 60;
    struct Stopped : CancelRequest {
        std::stop_token stop;
        bool cancelled() override { return stop.stop_requested(); }
    } stopped;
    stopped.stop = stop;
    const CancelRequestScope cancel(stopped);
    std::condition_variable_any wake;
    std::mutex sleep_mu;
    std::unique_lock sleeper(sleep_mu);
    std::map<std::string, unsigned> tries; // Of jobs that had to wait for another transaction
    while (!stop.stop_requested()) {
        wake.wait_for(sleeper, stop, job_interval_, [] { return false; });
        std::vector<std::string> due;
        {
            // Close can hold lifecycle_mu_ while it waits for this worker, so that lock is only tried.
            const std::shared_lock lock(lifecycle_mu_, std::try_to_lock);
            if (!lock.owns_lock() || wal_->is_poisoned() || !main_locked() || (max_log_bytes_ != 0U && log_bytes_ > max_log_bytes_)) continue;
            MvccTransaction tx;
            std::vector<framework::MvccRow> rows;
            auto status = store_->begin(&tx);
            if (status.ok()) status = store_->scan_prefix(tx, std::string(jobs::root), &rows);
            const auto now = times::now().micros;
            for (const auto &row : rows) {
                jobs::Job job;
                jobs::Runs runs;
                const auto name = row.key.substr(jobs::root.size());
                if (status.ok() && jobs::load(*store_, tx, name, job, runs).ok() && !job.paused && runs.due <= now) due.push_back(name);
            }
            if (tx.is_active()) store_->abort(tx);
        }
        std::erase_if(tries, [&](const auto &one) { return std::find(due.begin(), due.end(), one.first) == due.end(); });
        for (const auto &name : due) {
            if (stop.stop_requested()) break;
            bool busy = false;
            run_job(stop, name, tries[name] + 1U >= most_tries, busy);
            if (busy) ++tries[name];
            else tries.erase(name);
        }
    }
}

void Database::run_job(std::stop_token stop, const std::string &name, bool last_try, bool &busy) {
    // A script can change definitions, so it has the database alone, like CALL.
    std::unique_lock lock(lifecycle_mu_, std::defer_lock);
    const auto take = [&] {
        std::unique_lock gate(gate_, std::defer_lock);
        while (!stop.stop_requested() && !gate.try_lock()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        while (!stop.stop_requested() && !lock.try_lock()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
    };
    take();
    if (!lock.owns_lock() || wal_->is_poisoned() || !main_locked()) return;

    StatementLimits limits;
    limits.max_memory = max_statement_memory_bytes_;
    limits.budget = memory_budget_.get();
    limits.spill = spill_.get();
    limits.scheduler = scheduler_.get();
    limits.parallel_rows = parallel_min_rows_;
    const auto start = std::chrono::steady_clock::now();
    if (statement_timeout_.count() > 0) limits.deadline = start + statement_timeout_;
    const StatementLimitsScope limited(limits);

    jobs::Job job;
    jobs::Runs runs;
    std::vector<AuditEvent> events;
    scripts::Run shared;
    const auto started = times::now().micros;
    bool admin = false;
    shared.end_transaction = [&](MvccTransaction &at, bool commit) {
        return renew_transaction_locked(at, commit, job.owner, admin, events, shared, [&] {
            lock.unlock();
            take();
            return lock.owns_lock();
        });
    };
    const auto note = [&](MvccTransaction &tx, const Status &done) {
        times::Interval every;
        const bool good = times::parse_interval(job.every, every).ok() && (every.months > 0 || every.micros > 0);
        runs.due = good ? next_time(job.first, every, times::now().micros) : std::numeric_limits<std::int64_t>::max();
        runs.last = started;
        runs.micros = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - start).count());
        ++runs.count;
        if (!done.ok()) ++runs.failures;
        runs.error = done.ok() ? std::string() : done.message;
        return jobs::store_runs(*store_, tx, name, runs);
    };

    MvccTransaction tx;
    auto status = store_->begin(&tx);
    if (status.ok()) status = jobs::load(*store_, tx, name, job, runs);
    if (!status.ok() || job.paused || runs.due > started) { // It has changed in the meantime.
        if (tx.is_active()) store_->abort(tx);
        return;
    }
    tx.set_owner(job.owner);
    std::vector<framework::MvccRow> policy;
    status = load_prepared_locked();
    if (status.ok()) status = store_->scan_prefix_page(tx, "__sys/gov/audit_policies/", {}, 1U, &policy);
    {
        const bool audited = !policy.empty();
        if (audited) events.push_back({"RUN_JOB", name});
        std::unordered_map<std::string, std::int64_t> sequence_values;
        StatementContext context;
        context.audit = audited ? &events : nullptr;
        context.sequence_values = &sequence_values;
        context.script = &shared;
        context.alone = true;
        const StatementContextScope scope(context);
        sql::Statement statement;
        sql::QueryResult result;
        if (status.ok()) status = read_definer_locked(tx, job.owner, admin);
        if (status.ok()) status = sql::parse(job.statement, statement);
        const auto *call = std::get_if<sql::CallRoutine>(&statement);
        if (status.ok() && call != nullptr && !admin) status = authorize_routine_execute_locked(tx, job.owner, sql::RoutineKind::Procedure, call->routine.text);
        if (status.ok()) status = execute_call_locked(tx, statement, job.owner, admin, result, std::numeric_limits<std::size_t>::max());
    }
    if (shared.closed) return;
    if (status.ok()) status = note(tx, status);
    if (status.ok()) status = flush_sequences_locked();
    if (status.ok()) status = append_audit_events_locked(tx, job.owner, events, "ALLOW");
    if (status.ok()) status = store_->commit(tx);
    if (tx.is_active()) store_->abort(tx);
    if (stop.stop_requested() && !status.ok()) return; // It is due again when the database opens.
    busy = !last_try && shared.transactions == 0U && // What it has committed is not done again.
            (status.code == UGARIT_ERR_WRITE_BUSY || status.code == UGARIT_ERR_STALE_SNAPSHOT || status.code == UGARIT_ERR_STALE_GENERATION);
    if (busy) return;
    if (!status.ok()) {
        (void)commit_audit_events_locked(job.owner, events, "DENY");
        MvccTransaction after;
        if (!store_->begin(&after).ok()) return;
        jobs::Job same;
        runs = {};
        if (jobs::load(*store_, after, name, same, runs).ok() && note(after, status).ok()) (void)store_->commit(after);
        if (after.is_active()) store_->abort(after);
        return;
    }
}

void Database::add_job_health_locked(const std::function<void(const char *, const char *, std::string)> &add) const {
    MvccTransaction tx;
    if (!store_->begin(&tx).ok()) return;
    std::vector<framework::MvccRow> rows;
    auto status = store_->scan_prefix(tx, std::string(jobs::root), &rows);
    std::size_t failed = 0;
    std::string names;
    for (const auto &row : rows) {
        jobs::Job job;
        jobs::Runs runs;
        const auto name = row.key.substr(jobs::root.size());
        if (status.ok()) status = jobs::load(*store_, tx, name, job, runs);
        if (runs.error.empty()) continue;
        if (++failed <= 10U) names += (names.empty() ? " jobs=" : ",") + name;
    }
    store_->abort(tx);
    if (!status.ok()) add("jobs", "FAILED", status.message);
    else if (!rows.empty()) add("jobs", failed == 0U ? "OK" : "FAILED", "failed=" + std::to_string(failed) + names);
}

} // namespace ugarit::dbms
