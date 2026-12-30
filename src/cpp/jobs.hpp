#pragma once

// Jobs run CALL or DO again and again, with the rights of the user who created them.
//   __sys/jobs/<name>     -> the job
//   __sys/job_runs/<name> -> when it is due, and what became of the last run

#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/mvcc.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms::jobs {

using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;

inline constexpr std::string_view root = "__sys/jobs/";
inline constexpr std::string_view runs_root = "__sys/job_runs/";

struct Job {
    std::string owner, every, statement;
    std::int64_t first = 0; // Its other times are counted from this one. Microseconds since 1970, in UTC
    bool paused = false;
};
struct Runs {
    std::int64_t due = 0; // Microseconds since 1970, in UTC
    std::int64_t last = 0;
    std::uint64_t micros = 0; // How long the last run took
    std::uint64_t count = 0, failures = 0;
    std::string error{}; // Of the last run
};

[[nodiscard]] Status load(const MvccStore &store, const MvccTransaction &tx, std::string_view name, Job &job, Runs &runs);
[[nodiscard]] Status store_job(MvccStore &store, MvccTransaction &tx, std::string_view name, const Job &job);
[[nodiscard]] Status store_runs(MvccStore &store, MvccTransaction &tx, std::string_view name, const Runs &runs);
[[nodiscard]] Status alter(MvccStore &store, MvccTransaction &tx, const sql::AlterJob &change);
[[nodiscard]] Status drop(MvccStore &store, MvccTransaction &tx, std::string_view name);

} // namespace ugarit::dbms::jobs
