#pragma once

// Tables whose rows are divided over the servers of a cluster. The rows of a partition are only
// on some servers; everything else, such as the indexes and the list of blocks, is on all of them.
// Which server has what is stored with the data, so it is part of every snapshot.

#include "ugarit/framework/mvcc.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms::cluster {

using framework::Status;

// Followed by the number of the table: what ALTER TABLE or CREATE TABLE asked for
inline constexpr std::string_view rules_root = "__sys/cluster/rules/";
// Followed by the number of the table and the one of the partition: where its rows are.
// A partition without an entry is on all servers.
inline constexpr std::string_view placement_root = "__sys/cluster/placement/";
// The same for the partition that is copied to another server at the moment
inline constexpr std::string_view moving_root = "__sys/cluster/moving/";

struct Rule {
    std::uint32_t copies = 0;                                // 0: on all servers
    std::vector<std::string> servers;                        // By name. Empty: any
    std::map<std::uint32_t, std::vector<std::string>> fixed; // Partitions that are on certain servers

    bool operator==(const Rule &) const = default;
};
[[nodiscard]] std::vector<std::uint8_t> encode_rule(const Rule &rule);
[[nodiscard]] bool decode_rule(const std::vector<std::uint8_t> &bytes, Rule &out);

// The names are those of Member::raft_name.
struct Place {
    std::vector<std::string> complete; // Can be read there
    std::string coming;                // Gets all changes, and is given the rows from before

    bool operator==(const Place &) const = default;
    [[nodiscard]] bool has(std::string_view server) const;
    [[nodiscard]] bool stored(std::string_view server) const { return has(server) || (!coming.empty() && coming == server); }
    [[nodiscard]] bool nowhere() const { return complete.empty() && coming.empty(); } // It was removed.
};
[[nodiscard]] std::vector<std::uint8_t> encode_place(const Place &place);
[[nodiscard]] bool decode_place(const std::vector<std::uint8_t> &bytes, Place &out);

// How far a partition was copied. An entry of the log that changes this brings rows for one server.
struct Moving {
    std::string to;
    std::uint64_t range = 0; // The one of key_ranges that comes next
    std::string after;
    bool brings = false;
};
[[nodiscard]] std::vector<std::uint8_t> encode_moving(const Moving &moving);
[[nodiscard]] bool decode_moving(const std::vector<std::uint8_t> &bytes, Moving &out);

[[nodiscard]] std::string rule_key(std::uint64_t table);
[[nodiscard]] std::string place_prefix(std::uint64_t table);
[[nodiscard]] std::string place_key(std::uint64_t table, std::uint32_t partition);
[[nodiscard]] std::string moving_key(std::uint64_t table, std::uint32_t partition);
// For a table that was dropped: no server keeps its rows. Other entries of the table do not matter then.
[[nodiscard]] std::string dropped_key(std::uint64_t table);
// The rows of a table, and of a partition
[[nodiscard]] std::vector<framework::Placement::Range> key_ranges(std::uint64_t table);
[[nodiscard]] std::vector<framework::Placement::Range> key_ranges(std::uint64_t table, std::uint32_t partition);

// A table was made anew with another number, a partition was removed, or a table was dropped. The rows
// that servers still have of it are nowhere from then on.
[[nodiscard]] Status move_table(framework::MvccStore &store, framework::MvccTransaction &tx, std::uint64_t from, std::uint64_t to);
[[nodiscard]] Status remove_partition(framework::MvccStore &store, framework::MvccTransaction &tx, std::uint64_t table, std::uint32_t partition);
[[nodiscard]] Status remove_table(framework::MvccStore &store, framework::MvccTransaction &tx, std::uint64_t table);

struct Placed {
    struct Table {
        std::map<std::uint32_t, Place> partitions;
        bool dropped = false;
    };
    std::map<std::uint64_t, Table> tables;

    [[nodiscard]] bool divides() const { return !tables.empty(); }
    [[nodiscard]] const Place *find(std::uint64_t table, std::uint32_t partition) const;
    // What is not on a server, in order
    [[nodiscard]] std::vector<framework::Placement::Range> absent(std::string_view server) const;
    // Everything in it that is the same on all servers lies between these.
    [[nodiscard]] std::vector<framework::Placement::Range> divided() const;
};

class Places final : public framework::Placement {
public:
    // Reads from one of these servers, which are in no order.
    using Read = std::function<Status(const std::vector<std::string> &servers, std::uint64_t snapshot, std::string_view start, bool after,
                                      std::string_view end, std::size_t limit, std::vector<Row> *out_rows, bool *out_done)>;

    explicit Places(std::string self) : self_(std::move(self)) {}
    void connect(Read read) { read_ = std::move(read); }

    // What the store has now, before its log is read
    [[nodiscard]] Status load(framework::MvccStore &store);
    // After a copy of all data took the place of the store's. rows are those below placement_root.
    [[nodiscard]] Status replace(std::uint64_t snapshot, const std::vector<framework::MvccRow> &rows);
    // Forgets what only older snapshots need.
    void forget(std::uint64_t before);

    [[nodiscard]] std::shared_ptr<const Placed> at(std::uint64_t snapshot) const;
    [[nodiscard]] std::shared_ptr<const Placed> newest() const;
    [[nodiscard]] const std::string &self() const noexcept { return self_; }

    [[nodiscard]] bool divides() const noexcept override { return divides_.load(std::memory_order_acquire); }
    [[nodiscard]] bool applying(const framework::LogEntry &entry) override;
    [[nodiscard]] bool keeps(std::string_view key) const override;
    [[nodiscard]] Piece piece(std::string_view key, std::uint64_t snapshot) const override;
    [[nodiscard]] Status get(std::uint64_t snapshot, std::string_view key, framework::PageValue *out_value) const override;
    [[nodiscard]] Status scan(std::uint64_t snapshot, std::string_view start, bool after, std::string_view end, std::size_t limit,
                              std::vector<Row> *out_rows, bool *out_done) const override;
    [[nodiscard]] std::vector<Range> absent(std::uint64_t snapshot) const override;

private:
    struct Away {
        std::string begin, end;
        const Place *place = nullptr; // None: nowhere
    };
    struct Version {
        std::shared_ptr<const Placed> placed;
        std::vector<Away> away; // What this server cannot read itself, in order
    };
    [[nodiscard]] std::shared_ptr<const Version> make(std::shared_ptr<const Placed> placed) const;
    [[nodiscard]] std::shared_ptr<const Version> version(std::uint64_t snapshot) const;
    [[nodiscard]] static const Away *find(const Version &version, std::string_view key);

    const std::string self_;
    Read read_;
    mutable std::shared_mutex mu_;
    std::map<std::uint64_t, std::shared_ptr<const Version>> versions_; // By the first snapshot. Never empty after load
    std::atomic<bool> divides_{false};
    std::optional<std::string> only_; // The entry that is applied brings rows to this server.
};

} // namespace ugarit::dbms::cluster
