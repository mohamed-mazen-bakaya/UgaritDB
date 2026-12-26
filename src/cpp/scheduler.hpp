#pragma once

// Shares some threads between the parts of all queries. A query offers its work in
// small pieces. After each piece a thread takes one of the next query, so that all
// queries go on, also while a long one runs.

#include <condition_variable>
#include <cstddef>
#include <functional>
#include <list>
#include <mutex>
#include <stop_token>
#include <thread>
#include <vector>

namespace ugarit::dbms {

class Scheduler {
public:
    // Does the next piece, and returns false when there is none. Only one thread at a time
    // has a certain number of a worker, but it can be another thread for each piece.
    // It must not throw, and not wait for another piece.
    using Piece = std::function<bool(std::size_t worker)>;

    explicit Scheduler(std::size_t threads);
    ~Scheduler();
    Scheduler(const Scheduler &) = delete;
    Scheduler &operator=(const Scheduler &) = delete;

    // Returns when all pieces are done. The calling thread is worker 0, so this also
    // goes on when all threads are busy.
    // It calls waiting from time to time while others end their pieces.
    void run(std::size_t workers, const Piece &piece, const std::function<void()> &waiting);

    [[nodiscard]] std::size_t threads() const { return threads_.size(); }

private:
    struct Job {
        const Piece *piece = nullptr;
        std::vector<std::size_t> free; // Numbers of workers
        std::size_t running = 0;
        bool finished = false;
    };
    void work(std::stop_token stop);

    std::mutex mu_;
    std::condition_variable_any offered_;
    std::condition_variable done_;
    std::list<Job *> jobs_; // The next one that gets a thread is at the front.
    std::vector<std::jthread> threads_;
};

} // namespace ugarit::dbms
