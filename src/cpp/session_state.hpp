#pragma once

// What a session keeps between its statements

#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/prepared.hpp"
#include "ugaritscript/debugger.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace ugarit::dbms {

// A script that runs in a thread of its own, so that it can stand still between two statements of its session
struct Debugging {
    Debugging() = default;
    ~Debugging() { debugger.stop(); } // And waits for the thread
    Debugging(const Debugging &) = delete;
    Debugging &operator=(const Debugging &) = delete;

    script::Debugger debugger;
    // What the script left, once it has ended
    framework::Status status;
    sql::QueryResult result;
    std::vector<std::string> printed;
    std::unordered_map<std::string, std::int64_t> sequence_values;
    std::jthread thread; // The last member: it is joined before the others go.
};

struct SessionTxState {
    std::mutex mu;
    bool active = false;
    bool failed = false;
    framework::MvccTransaction tx;
    bool fresh = false; // Nothing has used its snapshot yet
    std::vector<std::string> savepoints; // The names of the savepoints of tx, by their number
    std::vector<framework::prepared::Appended> appended;     // For PREPARE TRANSACTION
    std::vector<std::size_t> appended_before;     // How many of them there were at each savepoint
    std::chrono::milliseconds lock_timeout{0};
    std::optional<std::size_t> parallel_workers; // Else as many as the server allows
    script::Limits script_limits{};
    std::unordered_map<std::string, std::string> prepared_statements;
    std::unordered_map<std::string, std::int64_t> sequence_values;
    std::vector<std::string> search_path{"public"};
    // DEBUG START: the script that it began, until its end was told, and the breakpoints
    std::shared_ptr<Debugging> debugging;
    std::vector<script::Breakpoint> breakpoints;
    std::size_t last_breakpoint = 0;
    // Only in the session of such a script
    script::Debugger *debugger = nullptr;
    std::vector<std::string> debug_printed;
};

} // namespace ugarit::dbms
