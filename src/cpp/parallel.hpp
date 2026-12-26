#pragma once

// Several threads that work on one statement. They share its limits: its time, its
// memory and that its client can stop it.

#include "scheduler.hpp"
#include "statement_context.hpp"

#include <algorithm>
#include <atomic>
#include <functional>
#include <mutex>
#include <new>
#include <utility>

namespace ugarit::dbms {

class Parallel {
public:
    // Does one piece on a lane. Only one thread at a time uses the same lane.
    using Piece = std::function<framework::Status(std::size_t lane, bool &more)>;

    // The thread that makes it is part of all work, and its statement ends later.
    explicit Parallel(std::size_t lanes) : lanes_(lanes) { statement_limits.share(shared_); }
    ~Parallel() { statement_limits.unshare(); }
    Parallel(const Parallel &) = delete;
    Parallel &operator=(const Parallel &) = delete;

    [[nodiscard]] std::size_t lanes() const { return lanes_; }
    void use_at_most(std::size_t lanes) { lanes_ = std::min(lanes_, lanes); }

    // Until a piece says that there is no more, or fails
    [[nodiscard]] framework::Status run(const Piece &piece) {
        if (lanes_ == 1U || statement_limits.scheduler == nullptr) {
            for (bool more = true; more;) {
                const auto status = piece(0U, more);
                if (!status.ok()) return status;
            }
            return framework::Status::Ok();
        }
        const StatementLimits limits = statement_limits;
        const auto owner = std::this_thread::get_id();
        Stop stop;
        std::mutex mu;
        framework::Status failed;
        limits.scheduler->run(
            lanes_,
            [&](std::size_t lane) {
                if (stop.set) return false;
                bool more = false;
                framework::Status status;
                const auto work = [&] {
                    try {
                        status = piece(lane, more);
                    } catch (const std::bad_alloc &) {
                        status = framework::Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, framework::StatusDetail::NONE, "The computer has too little memory for this statement");
                    }
                };
                if (std::this_thread::get_id() == owner) {
                    work();
                } else {
                    const Borrowed borrowed(limits, stop);
                    work();
                }
                if (!status.ok()) {
                    const std::lock_guard lock(mu);
                    if (failed.ok() && !stop.set) failed = status;
                    stop.set = true;
                }
                return more && !stop.set;
            },
            // While the last pieces of others run
            [&] {
                const auto status = limits.check_now();
                if (status.ok()) return;
                const std::lock_guard lock(mu);
                if (failed.ok()) failed = status;
                stop.set = true;
            });
        return failed;
    }

private:
    struct Stop final : CancelRequest {
        std::atomic<bool> set = false;
        [[nodiscard]] bool cancelled() override { return set; }
    };
    // The limits of the statement, for a thread of the scheduler during one piece
    class Borrowed {
    public:
        Borrowed(const StatementLimits &limits, Stop &stop) {
            statement_limits = limits;
            cancel_request = &stop;
        }
        ~Borrowed() {
            statement_limits = {};
            cancel_request = nullptr;
        }
        Borrowed(const Borrowed &) = delete;
        Borrowed &operator=(const Borrowed &) = delete;
    };

    std::size_t lanes_;
    SharedMemory shared_;
};

} // namespace ugarit::dbms
