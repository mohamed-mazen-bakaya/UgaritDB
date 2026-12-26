#include "scheduler.hpp"

#include <algorithm>
#include <chrono>

namespace ugarit::dbms {

Scheduler::Scheduler(std::size_t threads) {
    for (std::size_t i = 0; i < threads; ++i) threads_.emplace_back([this](std::stop_token stop) { work(std::move(stop)); });
}

Scheduler::~Scheduler() {
    for (auto &thread : threads_) thread.request_stop();
    offered_.notify_all();
}

void Scheduler::run(std::size_t workers, const Piece &piece, const std::function<void()> &waiting) {
    workers = std::min(workers, threads_.size() + 1U);
    if (workers < 2U) {
        while (piece(0U)) {}
        return;
    }
    Job job;
    job.piece = &piece;
    for (std::size_t worker = workers - 1U; worker > 0U; --worker) job.free.push_back(worker);
    {
        const std::lock_guard lock(mu_);
        jobs_.push_back(&job);
    }
    offered_.notify_all();
    while (piece(0U)) {}
    std::unique_lock lock(mu_);
    job.finished = true;
    std::erase(jobs_, &job);
    while (!done_.wait_for(lock, std::chrono::milliseconds(20), [&] { return job.running == 0U; })) {
        lock.unlock();
        waiting();
        lock.lock();
    }
}

void Scheduler::work(std::stop_token stop) {
    std::unique_lock lock(mu_);
    for (;;) {
        const auto next = [&] { return std::find_if(jobs_.begin(), jobs_.end(), [](const Job *job) { return !job->finished && !job->free.empty(); }); };
        if (!offered_.wait(lock, stop, [&] { return next() != jobs_.end(); })) return;
        const auto at = next();
        Job &job = **at;
        jobs_.splice(jobs_.end(), jobs_, at); // The others come first next time.
        const auto worker = job.free.back();
        job.free.pop_back();
        ++job.running;
        lock.unlock();
        const bool more = (*job.piece)(worker);
        lock.lock();
        job.free.push_back(worker);
        job.finished = job.finished || !more;
        if (--job.running == 0U) done_.notify_all();
    }
}

} // namespace ugarit::dbms
