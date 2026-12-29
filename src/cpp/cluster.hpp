#pragma once

// Keeps several servers with the same data together: one is the main server, which takes all
// changes, and the others get the log of it. The rules are those of framework::Raft. This part
// brings the time, the connections and the threads.

#include "cluster_messages.hpp"
#include "ugarit/framework/network.hpp"
#include "placement.hpp"
#include "ugarit/dbms/database.hpp"
#include "ugarit/framework/raft.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace ugarit::dbms::cluster {

using framework::Status;

inline constexpr std::string_view members_key = "__sys/cluster/members";
inline constexpr std::string_view term_key = "__sys/cluster/term";
inline constexpr std::string_view check_key = "__sys/cluster/check";
inline constexpr std::string_view state_file = "cluster.state";

// One server of the list that all servers have
struct Member {
    std::string name;
    std::string address;        // For the other servers
    std::string client_address; // For clients
    std::string id;             // Of its data folder. Empty until it was reached for the first time
    bool votes = false;         // The main server waits for a majority of those that vote.
    bool wants_vote = true;     // It gets its vote as soon as it has all the data.
    bool leaving = false;       // It gives its rows to the others, and is removed then.

    bool operator==(const Member &) const = default;
    [[nodiscard]] std::string raft_name() const { return name + "#" + id; }
};

[[nodiscard]] std::vector<std::uint8_t> encode_members(const std::vector<Member> &members);
[[nodiscard]] bool decode_members(const std::vector<std::uint8_t> &bytes, std::vector<Member> &out);

// What a server keeps beside its data: who it is, and its promises
struct State {
    std::string cluster; // Empty: it has not joined one yet.
    std::string id;
    framework::RaftState raft;
};

[[nodiscard]] Status load_state(framework::FileSystem &fs, const std::string &data_dir, bool &found, State &out);
[[nodiscard]] Status save_state(framework::FileSystem &fs, const std::string &data_dir, const State &state);
[[nodiscard]] Status check_config(const ClusterConfig &config);
[[nodiscard]] Status load_key(const std::string &file, const std::string &data_dir, framework::net::SharedKey &out);

using ServerInfo = ClusterServer; // A row of the list of servers

// A table with a rule about where its rows are
struct DividedTable {
    std::uint64_t id = 0;
    std::string name;
    Rule rule;
    std::vector<std::uint32_t> partitions; // All that it has
};

// What other servers find for a query. For the thread of the statement
class RemoteParts {
public:
    virtual ~RemoteParts() = default;
    // The next part that has come. Waits for it.
    [[nodiscard]] virtual Status next(std::string &part, bool &end) = 0;
};

// The rows of a partition, for a part of a query
struct Piece {
    std::string prefix; // What their IDs start with
    std::vector<std::string> holders;
};

// What the cluster needs from the database around the store
struct Host {
    framework::MvccStore *store = nullptr;
    framework::WalEngine *wal = nullptr;
    framework::FileSystem *fs = nullptr;
    Places *places = nullptr;
    std::string data_dir;
    // Before others see an entry, on every server
    std::function<void(const framework::LogEntry &)> applying;
    // This server can be written to now. Runs in a thread of its own.
    std::function<void(const std::function<bool()> &stopped)> became_main;
    std::function<Status(const framework::MvccTransaction &tx, std::vector<DividedTable> &out)> divided_tables;
    // Removes what this server does not keep any more
    std::function<void()> write_checkpoint;
    // Runs a part of a query for another server.
    std::function<Status(std::string_view body, const std::function<Status(std::string &&part)> &send, const std::function<bool()> &stopped)> run_fragment;
    std::function<std::size_t()> running; // Statements that work now
    // Replaces all data by these rows, which belong to the entry with this index.
    std::function<Status(const framework::PageStore::ChangeSource &rows, std::uint64_t index, std::uint64_t term, const std::function<bool()> &stopped)> take_copy;
};

class Cluster final : public framework::CommonLog {
public:
    using Clock = std::chrono::steady_clock;

    Cluster(ClusterConfig config, framework::net::SharedKey key, State state, Host host);
    ~Cluster() override;
    Cluster(const Cluster &) = delete;
    Cluster &operator=(const Cluster &) = delete;

    [[nodiscard]] Status start();
    void stop();

    [[nodiscard]] std::uint64_t writable_term() const noexcept override;
    void appended(std::uint64_t term, std::uint64_t index) override;

    [[nodiscard]] bool is_main() const noexcept { return writable_term() != 0U; }
    // The same on all servers that hear the main one
    [[nodiscard]] std::vector<ServerInfo> servers() const;
    [[nodiscard]] std::string problem() const; // For SHOW HEALTH, empty when all is well
    // Of the log, that is still needed for a server which gets a copy now. 0: none
    [[nodiscard]] std::uint64_t needed_position() const;
    [[nodiscard]] std::size_t own_snapshots() const noexcept { return own_snapshots_; } // Of the store
    [[nodiscard]] const std::string &name() const noexcept { return config_.name; }
    [[nodiscard]] std::uint64_t keep_log_bytes() const noexcept { return config_.keep_log_bytes; }

    // Changes when the balancer begins and ends a transaction. Odd while one runs.
    [[nodiscard]] std::uint64_t place_changes() const noexcept { return place_changes_; }

    // Commands. Each goes to the main server when this is not the one.
    [[nodiscard]] Status command(const std::vector<std::string> &words, std::string &answer);
    // Gives the role to another server that has everything, before this one stops
    void hand_over();

    // Rows that this server does not have, from one that does. For Places
    [[nodiscard]] Status read_rows(const std::vector<std::string> &servers, std::uint64_t snapshot, std::string_view start, bool after, std::string_view end,
                                   std::size_t limit, std::vector<framework::Placement::Row> *out_rows, bool *out_done);
    // Sends a part of a query to the servers with these rows. body: for those of the partitions with these prefixes
    [[nodiscard]] std::unique_ptr<RemoteParts> run_elsewhere(std::uint64_t snapshot, std::vector<Piece> pieces,
                                                             std::function<std::string(const std::vector<std::string> &prefixes)> body);
    // For a query that another server can do. shared_ended must follow.
    [[nodiscard]] std::optional<Member> less_busy(std::size_t here, bool in_turn);
    void shared_ended(const std::string &name);

private:
    struct Peer;
    struct Running; // A part of a query for another server
    class Elsewhere;
    struct Snapshot; // Counted
    struct Plan;     // Of who should have which partition
    struct Spoiled { // Has other rows of a partition than the rest
        std::uint64_t table = 0;
        std::uint32_t partition = 0;
        std::string server;
    };

    [[nodiscard]] Status stopped_status() const;
    [[nodiscard]] bool reaches(const std::string &other) const { return !config_.reaches || config_.reaches(other); }

    // Threads
    void keep_time();
    void work();
    void after_change();
    void listen();
    void serve(framework::net::Connection &connection);
    void beats(Peer &peer);
    void entries(Peer &peer);
    void check_rows(std::stop_token stop);

    // As the main server
    void begin_term(std::uint64_t term);
    void care_for_members();
    [[nodiscard]] Status change_members(const std::function<Status(std::vector<Member> &)> &change);
    [[nodiscard]] Status append_own(std::uint64_t term, std::vector<framework::LogWrite> writes, std::uint64_t *index);
    [[nodiscard]] Status send_copy(Peer &peer, framework::net::Connection &connection, std::uint64_t term);
    [[nodiscard]] Status promote(const std::string &name, bool check = false);
    [[nodiscard]] Status order_check(std::uint64_t *index);
    void compare_checks_locked(Clock::time_point now);
    [[nodiscard]] bool compare_parts_locked(const std::string &at);
    [[nodiscard]] Clock::time_point complete_until_locked(std::uint64_t index) const;
    [[nodiscard]] std::vector<ServerInfo> list_locked(Clock::time_point now) const;

    // Divided tables, in cluster_balance.cpp
    void balance();
    [[nodiscard]] Status balance_step(std::uint64_t term, bool &again);
    void list_servers(Plan &plan) const;
    [[nodiscard]] Status change_places(std::uint64_t term, const std::function<Status(framework::MvccTransaction &)> &change);
    [[nodiscard]] Status let_servers_leave(const Plan &plan);
    [[nodiscard]] Status drop_spoiled(std::uint64_t term, const Plan &plan, bool &again);
    [[nodiscard]] Status place_table(std::uint64_t term, Plan &plan, const DividedTable &table, std::string &waits, bool &again);
    [[nodiscard]] Status begin_moving(std::uint64_t term, const Plan &plan, std::uint64_t table, std::uint32_t partition, const std::string &to, bool &again);
    [[nodiscard]] Status go_on_moving(std::uint64_t term, const Plan &plan, const framework::MvccRow &row, bool &again);
    [[nodiscard]] Status forget_dropped(std::uint64_t term, const Plan &plan, bool &again);
    [[nodiscard]] Status prepare_to_leave(const std::string &name, bool lose_rows, bool &at_once);
    [[nodiscard]] bool is_clean(std::uint64_t table, std::optional<std::uint32_t> partition, bool hurry);
    [[nodiscard]] std::vector<Member> order_holders(const std::vector<std::string> &servers, std::uint64_t snapshot, std::size_t *answering = nullptr);
    [[nodiscard]] Status ask_holder(const Member &to, Kind kind, std::string_view body, std::chrono::milliseconds limit, std::string &answer);
    // The same, and keeps the connection for more messages to that server
    [[nodiscard]] Status ask_with(const Member &to, Kind kind, std::string_view body, std::chrono::milliseconds limit, std::string &answer, std::unique_ptr<framework::net::Connection> &out);
    void give_back(const Member &to, std::unique_ptr<framework::net::Connection> connection);
    [[nodiscard]] std::string serve_read(std::string_view body);
    [[nodiscard]] std::unique_ptr<Running> start_fragment(std::string body);
    void fetch_part(Running &running, Writer &answer) const;
    [[nodiscard]] std::uint64_t oldest_locked(Clock::time_point now) const;
    [[nodiscard]] std::uint64_t needed_by_holders_locked() const;
    void hold_locked(std::uint64_t snapshot);

    void read_members();
    void publish_locked(Clock::time_point now);
    [[nodiscard]] Status open_connection(const Member &to, std::chrono::milliseconds limit, bool as_admin, std::unique_ptr<framework::net::Connection> &out, Member &found);
    [[nodiscard]] std::string receive_entries(const std::string &from, std::string_view body);
    [[nodiscard]] Status receive_copy(framework::net::Connection &connection, const std::string &from, std::string_view body);
    [[nodiscard]] Status run_command(const std::vector<std::string> &words, std::string &answer);

    ClusterConfig config_;
    framework::net::SharedKey key_;
    Host host_;

    struct Log : framework::RaftLog {
        framework::MvccStore *store = nullptr;
        [[nodiscard]] std::uint64_t last_index() const override { return store->last_index(); }
        [[nodiscard]] std::optional<std::uint64_t> term_at(std::uint64_t index) const override { return store->term_at(index); }
    } log_;

    // Order of the locks: members_mu_, taking_mu_, applying_mu_, mu_, then the ones of the store
    mutable std::mutex mu_;
    std::condition_variable changed_;
    State state_;
    std::unique_ptr<framework::Raft> raft_;
    std::vector<Member> members_;
    std::list<std::unique_ptr<Peer>> peers_;
    std::vector<ServerInfo> list_; // From the main server
    Clock::time_point list_time_{};
    std::uint64_t term_begun_ = 0;       // Of the last term with an entry of this server
    std::uint64_t term_begins_ = 0;      // The index of that entry
    std::uint64_t handing_over_ = 0;     // The term in which this server gives the role away
    std::string problem_;
    Clock::time_point next_check_{};
    bool check_soon_ = false;   // The main server before this one had other data than the rest.
    std::string successor_;     // Has the data of the majority, and this main server does not.
    std::deque<std::pair<Clock::time_point, std::uint64_t>> commits_; // Of the main server, for the delay of the others
    std::uint64_t members_change_ = 0; // The entry of the last change by this server
    std::uint64_t check_wanted_ = 0; // The newest entry that asks for a checksum
    std::uint64_t check_index_ = 0;  // What this server has compared last
    std::string check_sum_;
    std::map<std::string, std::string> check_parts_; // The sums of the partitions that this server and others have
    std::vector<Spoiled> spoiled_;
    std::uint64_t hold_ = 0;   // The oldest snapshot that any server uses. 0: no table is divided.
    std::uint64_t needed_ = 0; // The first entry of the log that any server with rows of its own needs
    std::string balance_problem_;
    std::map<std::string, std::size_t> shared_; // Queries of this server that others work on
    std::uint64_t next_shared_ = 0;
    std::uint64_t compared_ = 0;     // The last one that the main server compared with the others

    std::mutex members_mu_;  // One change after the other
    std::mutex taking_mu_;   // One main server sends entries or a copy
    std::mutex applying_mu_; // Nothing is applied while a copy takes the place of the data.
    std::atomic<std::uint64_t> writable_{0};
    std::atomic<std::int64_t> lease_end_{0};
    std::atomic<std::size_t> own_snapshots_{0};

    std::mutex check_mu_;
    std::condition_variable_any check_ready_;
    std::unique_ptr<Snapshot> check_tx_;

    std::mutex pool_mu_;
    std::map<std::string, std::vector<std::unique_ptr<framework::net::Connection>>> pool_; // Idle ones for reading rows
    std::atomic<std::uint64_t> next_holder_{0};
    std::atomic<std::uint64_t> copies_{0}; // Changes when a copy takes the place of the data.
    std::atomic<std::uint64_t> place_changes_{0};
    std::atomic<bool> clean_wanted_{false};
    Clock::time_point next_forget_{}; // Only used by balance()

    std::atomic<bool> stop_{false};
    framework::net::Listener listener_;
    std::vector<std::jthread> threads_;
    struct Visitor {
        std::jthread thread;
        std::atomic<bool> done{false};
    };
    std::list<std::unique_ptr<Visitor>> visitors_; // Only used by listen()
};

// The message when no server with these rows has answered
[[nodiscard]] std::string only_on(const std::vector<std::string> &servers, const std::string &why);

// For ugarit-admin: asks one server of a cluster.
[[nodiscard]] Status ask(const std::string &address, const framework::net::SharedKey &key, const std::vector<std::string> &words, std::string &answer);
[[nodiscard]] bool read_status(std::string_view answer, std::vector<ServerInfo> &out); // Of the command status

} // namespace ugarit::dbms::cluster
