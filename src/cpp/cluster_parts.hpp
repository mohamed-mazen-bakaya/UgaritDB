#pragma once

// What only the files of the cluster need to know about each other

#include "cluster.hpp"

#include <deque>
#include <map>
#include <optional>
#include <string>
#include <thread>
#include <utility>

namespace ugarit::dbms::cluster {

struct Cluster::Snapshot {
    explicit Snapshot(Cluster &c) : cluster(c) { ++cluster.own_snapshots_; }
    ~Snapshot() {
        if (tx.is_active()) cluster.host_.store->abort(tx);
        --cluster.own_snapshots_;
    }
    Snapshot(const Snapshot &) = delete;
    Snapshot &operator=(const Snapshot &) = delete;

    Cluster &cluster;
    framework::MvccTransaction tx;
};

struct Cluster::Peer {
    explicit Peer(Member m) : member(std::move(m)), raft_name(member.raft_name()) {}

    const Member member;
    const std::string raft_name;
    std::atomic<bool> stop{false};
    // The rest is protected by mu_.
    std::string problem;
    std::optional<Member> found; // Who has answered there
    Clock::time_point contact{};
    const Clock::time_point begun = Clock::now();
    Clock::time_point caught_up = Clock::now(); // When it had everything for the last time
    std::uint64_t oldest = 0; // The oldest snapshot that it uses. 0: not known
    std::uint64_t applied = 0;
    std::int64_t running = -1;
    std::uint64_t check_index = 0;
    std::string check_sum;
    std::map<std::string, std::string> check_parts;
    bool copying = false;
    bool needs_copy = false;
    std::uint64_t copy_index = 0;
    std::jthread beats, entries; // Last, so that they end first
};

// A part of a query of another server, while it runs here
struct Cluster::Running {
    std::mutex mu;
    std::condition_variable changed;
    std::deque<std::string> parts;
    std::optional<Status> end;
    std::atomic<bool> stop{false};
    std::jthread thread; // Last, so that it ends first

    ~Running() {
        stop = true;
        changed.notify_all();
    }
};

} // namespace ugarit::dbms::cluster
