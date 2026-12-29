#pragma once

// How deep SQL and scripts may go. Each limit turns what would be a stack overflow
// into an ordinary error.

#include "ugarit/framework/recursion_guard.hpp"

namespace ugarit::dbms {

using framework::RecursionScope;

// max_expression_height: the tallest expression tree either parser may build.
// max_evaluation_depth: the expression frames one thread may hold, summed over
// nested subqueries, views, routines, and triggers. An optimized frame takes
// about 1 KiB and an unoptimized one about 6 KiB.
#if defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define UGARIT_DBMS_LARGE_FRAMES 1
#endif
#endif
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define UGARIT_DBMS_LARGE_FRAMES 1
#endif
#if defined(_WIN32) || defined(__APPLE__) || defined(UGARIT_DBMS_LARGE_FRAMES)
// Threads have 1 MiB (Windows) or 512 KiB (macOS) of stack there, and the
// memory and thread checkers make a frame several times larger.
inline constexpr std::size_t max_expression_height = 200U;
inline constexpr std::size_t max_evaluation_depth = 250U;
#else
inline constexpr std::size_t max_expression_height = 1000U;
inline constexpr std::size_t max_evaluation_depth = 1250U;
#endif
// Routines and triggers that may be running inside one another. Their own
// depth counters restart when a call passes through a SQL statement.
inline constexpr std::size_t max_script_nesting = 24U;
inline constexpr std::size_t max_view_nesting = 16U;

inline thread_local std::size_t evaluation_depth = 0;
inline thread_local std::size_t script_nesting = 0;
inline thread_local std::size_t view_nesting = 0;

} // namespace ugarit::dbms
