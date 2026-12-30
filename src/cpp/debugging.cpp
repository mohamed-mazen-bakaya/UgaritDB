// DEBUG START and the commands for a script that stands still

#include "scripts.hpp"
#include "session_state.hpp"
#include "statement_context.hpp"
#include "ugarit/dbms/database.hpp"

#include <algorithm>
#include <exception>
#include <functional>
#include <utility>

namespace ugarit::dbms {

using framework::ColumnType;
using framework::MvccTransaction;
using framework::Status;

namespace {

constexpr std::size_t most_scripts = 16; // That can be debugged at the same time

Status error(ugarit_status_t code, std::string message) { return Status::Error(code, framework::StatusDetail::NONE, std::move(message)); }

struct Rows {
    sql::QueryResult &out;

    explicit Rows(sql::QueryResult &result) : out(result) {
        out = {};
        out.columns = {{"what", ColumnType::TEXT, false, false}, {"routine", ColumnType::TEXT, true, false}, {"line", ColumnType::INT64, true, false},
                       {"name", ColumnType::TEXT, true, false},  {"value", ColumnType::TEXT, true, false}};
    }
    void add(std::string what, sql::Value name, sql::Value value) { out.rows.push_back({std::move(what), {}, {}, std::move(name), std::move(value)}); }
    void place(std::string what, const script::DebugView::Frame &frame, sql::Value name, sql::Value value) {
        out.rows.push_back({std::move(what), frame.routine, static_cast<std::int64_t>(frame.line), std::move(name), std::move(value)});
    }
};

void show(const script::DebugView &view, sql::QueryResult &out) {
    Rows rows(out);
    for (std::size_t i = 0; i < view.frames.size(); ++i) {
        if (i == 0U) rows.place("STOPPED", view.frames[i], view.statement, view.source);
        else rows.place("CALLED BY", view.frames[i], {}, {});
    }
    if (!view.note.empty()) rows.add("NOTE", {}, view.note);
    for (const auto &line : view.printed) rows.add("PRINT", {}, line);
    for (const auto &[name, value] : view.variables) rows.add("VARIABLE", name, value);
}

void show_end(Debugging &script, sql::QueryResult &out) {
    Rows rows(out);
    rows.add("FINISHED", {}, {});
    for (auto &line : script.printed) rows.add("PRINT", {}, std::move(line));
    const auto &result = script.result;
    for (std::size_t r = 0; r < result.rows.size(); ++r) {
        for (std::size_t c = 0; c < result.columns.size() && c < result.rows[r].size(); ++c) {
            script::Variable value;
            value.type.scalar = script::type_of(result, c);
            const auto text = script::sql_literal(result.rows[r][c], value.type.scalar);
            out.rows.push_back({std::string("RESULT"), {}, static_cast<std::int64_t>(r + 1U), result.columns[c].name, text});
        }
    }
}

bool given_up() { return StatementLimits::cancelled(); }

} // namespace

void Database::end_debugging() {
    std::vector<std::shared_ptr<Debugging>> all;
    {
        const std::lock_guard lock(debugging_mu_);
        for (const auto &one : debugging_) {
            if (auto script = one.lock()) all.push_back(std::move(script));
        }
        debugging_.clear();
    }
    for (const auto &script : all) script->debugger.stop();
    for (const auto &script : all) {
        script::DebugView ignored;
        script->debugger.wait(ignored, {}); // Its last work on the database is done then.
    }
}

Status Database::start_debugging(const SqlSession &session, SessionTxState &state, const sql::DebugCommand &command, std::size_t result_budget) {
    if (state.debugger != nullptr) return error(UGARIT_ERR_INVALID_ARG, "A script cannot debug another one");
    if (state.active) return error(UGARIT_ERR_INVALID_ARG, "DEBUG START cannot run inside a transaction. It begins one of its own");
    if (state.debugging) return error(UGARIT_ERR_INVALID_ARG, "This session already debugs a script. DEBUG END ends it");
    auto script = std::make_shared<Debugging>();
    {
        const std::lock_guard lock(debugging_mu_);
        std::erase_if(debugging_, [](const auto &one) { return one.expired(); });
        if (debugging_.size() >= most_scripts) return error(UGARIT_ERR_LIMIT_EXCEEDED, "Too many scripts are debugged at the moment");
        debugging_.push_back(script);
    }
    script->debugger.set_breakpoints(state.breakpoints);
    auto own = session;
    own.tx_state_ = std::make_shared<SessionTxState>();
    own.tx_state_->lock_timeout = state.lock_timeout;
    own.tx_state_->parallel_workers = state.parallel_workers;
    own.tx_state_->script_limits = state.script_limits;
    own.tx_state_->sequence_values = state.sequence_values;
    own.tx_state_->search_path = state.search_path;
    own.tx_state_->debugger = &script->debugger;
    try {
        script->thread = std::jthread([this, script = script.get(), own = std::move(own), text = command.text, result_budget] {
            struct Told final : CancelRequest {
                script::Debugger &debugger;
                explicit Told(script::Debugger &of) : debugger(of) {}
                bool cancelled() override { return debugger.ending(); }
            } told(script->debugger);
            const CancelRequestScope scope(told);
            try {
                script->status = execute_sql_bounded(own, text, script->result, {}, result_budget);
            } catch (const std::exception &failed) {
                script->status = error(UGARIT_ERR_LIMIT_EXCEEDED, std::string("The script failed: ") + failed.what());
            }
            script->printed = std::move(own.tx_state_->debug_printed);
            script->sequence_values = std::move(own.tx_state_->sequence_values);
            script->debugger.end();
        });
    } catch (const std::exception &) {
        return error(UGARIT_ERR_LIMIT_EXCEEDED, "No thread is left for the script");
    }
    state.debugging = std::move(script);
    return Status::Ok();
}

Status Database::add_breakpoint(const SqlSession &session, SessionTxState &state, const sql::DebugCommand &command, sql::QueryResult &out) {
    script::Breakpoint point{0U, command.routine, command.number, command.text};
    if (point.routine.empty()) {
        const auto view = state.debugging ? state.debugging->debugger.view() : script::DebugView{};
        if (view.frames.empty()) return error(UGARIT_ERR_INVALID_ARG, "No script stands still. Say in which routine: DEBUG BREAK AT 5 IN name");
        point.routine = view.frames.front().routine;
    }
    if (point.routine != "DO") {
        { const std::lock_guard gate(gate_); }
        const std::shared_lock lock(lifecycle_mu_);
        if (!open_ || session.database_scope_.lock() != session_scope_) return error(UGARIT_ERR_PERMISSION_DENIED, "Database session required");
        MvccTransaction tx;
        auto status = store_->begin(&tx);
        if (!status.ok()) return status;
        bool found = false, admin = false;
        std::size_t line = 0;
        status = read_definer_locked(tx, session.username_, admin);
        for (const auto kind : {sql::RoutineKind::Procedure, sql::RoutineKind::Function}) {
            sql::RoutineSignature routine;
            if (!status.ok() || line != 0U || !get_routine_locked(tx, kind, point.routine, routine).ok()) continue;
            if (!admin && !authorize_routine_execute_locked(tx, session.username_, kind, point.routine).ok()) continue;
            found = true;
            line = script::statement_line(scripts::routine_of(routine), point.line);
        }
        store_->abort(tx);
        if (!status.ok()) return status;
        if (!found) return error(UGARIT_ERR_NOT_FOUND, "Routine does not exist: " + point.routine);
        if (line == 0U) return error(UGARIT_ERR_NOT_FOUND, point.routine + " has no statement at line " + std::to_string(point.line) + " or behind it");
        point.line = line;
    }
    point.number = ++state.last_breakpoint;
    state.breakpoints.push_back(std::move(point));
    if (state.breakpoints.size() > 1000U) state.breakpoints.erase(state.breakpoints.begin());
    if (state.debugging) state.debugging->debugger.set_breakpoints(state.breakpoints);
    const auto &added = state.breakpoints.back();
    out = {};
    out.columns = {{"breakpoint", ColumnType::INT64, false, false}, {"routine", ColumnType::TEXT, false, false}, {"line", ColumnType::INT64, false, false}};
    out.rows.push_back({static_cast<std::int64_t>(added.number), added.routine, static_cast<std::int64_t>(added.line)});
    return Status::Ok();
}

Status Database::debug_statement(const SqlSession &session, const sql::DebugCommand &command, sql::QueryResult &out, std::size_t result_budget) {
    using Kind = sql::DebugCommand::Kind;
    using Step = script::Debugger::Step;
    out = {};
    auto *state = session.tx_state_.get();
    if (state == nullptr) return error(UGARIT_ERR_INVALID_ARG, "Session does not support DEBUG");
    std::shared_ptr<Debugging> script;
    {
        const std::lock_guard lock(state->mu);
        switch (command.kind) {
        case Kind::BreakAt: return add_breakpoint(session, *state, command, out);
        case Kind::BreakList:
            out.columns = {{"breakpoint", ColumnType::INT64, false, false}, {"routine", ColumnType::TEXT, false, false}, {"line", ColumnType::INT64, false, false},
                           {"condition", ColumnType::TEXT, true, false}};
            for (const auto &one : state->breakpoints) {
                out.rows.push_back({static_cast<std::int64_t>(one.number), one.routine, static_cast<std::int64_t>(one.line), one.condition.empty() ? sql::Value{} : sql::Value{one.condition}});
            }
            return Status::Ok();
        case Kind::BreakDrop: {
            const auto gone = std::erase_if(state->breakpoints, [&](const auto &one) { return command.number == 0U || one.number == command.number; });
            if (gone == 0U && command.number != 0U) return error(UGARIT_ERR_NOT_FOUND, "There is no breakpoint " + std::to_string(command.number));
            if (state->debugging) state->debugging->debugger.set_breakpoints(state->breakpoints);
            return Status::Ok();
        }
        case Kind::Start:
            if (const auto status = start_debugging(session, *state, command, result_budget); !status.ok()) return status;
            break;
        default: break;
        }
        script = state->debugging;
    }
    if (!script) return error(UGARIT_ERR_INVALID_ARG, "This session debugs no script. DEBUG START CALL or DEBUG START DO begins it");
    auto &debugger = script->debugger;
    script::DebugView view;
    auto status = Status::Ok();
    const auto go = [&](Step step) { status = debugger.go_on(step, view, given_up); };
    switch (command.kind) {
    case Kind::Into: go(Step::Into); break;
    case Kind::Over: go(Step::Over); break;
    case Kind::Out: go(Step::Out); break;
    case Kind::Continue: go(Step::Continue); break;
    case Kind::Print: {
        script::Variable value;
        status = debugger.evaluate(command.text, value, given_up);
        if (status.ok() && value.rows) {
            out = std::move(*value.rows);
        } else if (status.ok()) {
            script::set_columns(out, {{"value", value.type.scalar}});
            out.rows.push_back({std::move(value.value)});
        }
        break;
    }
    case Kind::Set: status = debugger.assign(command.target, command.text, view, given_up); break;
    case Kind::End: debugger.stop(); [[fallthrough]];
    default: debugger.wait(view, given_up); break;
    }
    if (!debugger.view().ended) {
        if (status.ok() && command.kind != Kind::Print) show(view, out);
        return status;
    }
    // It has ended, and that is told once.
    const std::lock_guard lock(state->mu);
    if (state->debugging != script) return error(UGARIT_ERR_INVALID_ARG, "The script has ended");
    state->debugging.reset();
    if (script->thread.joinable()) script->thread.join();
    for (const auto &[name, value] : script->sequence_values) state->sequence_values[name] = value;
    if (command.kind == Kind::End) {
        Rows rows(out);
        rows.add("ENDED", {}, std::string("What it has not committed is taken back"));
        return Status::Ok();
    }
    if (!script->status.ok()) {
        out = {};
        return script->status;
    }
    show_end(*script, out);
    return Status::Ok();
}

} // namespace ugarit::dbms
