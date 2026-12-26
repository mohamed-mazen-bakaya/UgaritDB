#pragma once

// Limits on recursion whose depth is chosen by SQL or script text. Each limit
// turns what would be a stack overflow into an ordinary error.

#include <cstddef>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif defined(__APPLE__)
#include <pthread.h>
#endif

namespace ugarit::dbms {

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

// False when a thread with a small stack has used most of it. The program that
// embeds the database chooses the stack size, so counting levels is not enough.
inline bool stack_left() {
#if defined(_WIN32) || defined(__APPLE__)
    constexpr std::size_t reserve = 192U * 1024U;
    const char here = 0;
#if defined(_WIN32)
    ULONG_PTR low = 0;
    ULONG_PTR high = 0;
    GetCurrentThreadStackLimits(&low, &high);
    return reinterpret_cast<ULONG_PTR>(&here) - low > reserve;
#else
    const auto self = pthread_self();
    const auto *low = static_cast<const char *>(pthread_get_stackaddr_np(self)) - pthread_get_stacksize_np(self);
    return static_cast<std::size_t>(&here - low) > reserve;
#endif
#else
    return true;
#endif
}

class RecursionScope {
public:
    RecursionScope(std::size_t &depth, std::size_t limit) : depth_(depth), within_limit_(depth < limit && stack_left()) { ++depth_; }
    ~RecursionScope() { --depth_; }
    RecursionScope(const RecursionScope &) = delete;
    RecursionScope &operator=(const RecursionScope &) = delete;

    bool within_limit() const { return within_limit_; }

private:
    std::size_t &depth_;
    bool within_limit_;
};

} // namespace ugarit::dbms
