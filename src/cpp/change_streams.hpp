#pragma once

// Streams of the changes of tables. Whoever changes a row also adds a record to each stream
// of its table, in the same transaction. The commit gives the record its place, so a client
// that goes on behind the last record it knows misses nothing and gets nothing twice.
//   __sys/streams/<name>                 -> the stream
//   __sys/stream_tables/<table>/<name>   -> its number and that of the table in it, for the writers
//   __stream/<number>/r/<commit>/<n>     -> records
// A materialized view that keeps itself up to date follows its table in the same way:
//   __sys/continuous/<name>              -> its number and table
//   __stream/<number>/g/<group>          -> what its aggregates know about a group
//   __stream/<number>/p                  -> the last record that it contains

#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/catalog.hpp"
#include "ugarit/framework/mvcc.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms::streams {

using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;
using Bytes = std::vector<std::uint8_t>;
using Row = std::vector<sql::Value>;

inline constexpr std::string_view root = "__sys/streams/";
inline constexpr std::string_view views_root = "__sys/continuous/";
inline constexpr std::string_view grants_root = "__sys/auth/streams/";
[[nodiscard]] std::string records_of(std::uint64_t number);
[[nodiscard]] std::string groups_of(std::uint64_t number);
[[nodiscard]] std::string position_of(std::uint64_t number);

struct StreamTable {
    std::uint32_t number = 0; // In its stream. Records have it, because another table can get the name.
    std::string name;
};
struct Stream {
    std::uint64_t number = 0;
    std::vector<StreamTable> tables;
    std::string keep; // An interval, after which records are removed
};
struct ContinuousView {
    std::uint64_t number = 0;
    std::string table;
};

[[nodiscard]] Bytes encode(const Stream &stream);
[[nodiscard]] Bytes encode(const ContinuousView &view);
[[nodiscard]] Status decode(const Bytes &bytes, Stream &out);
[[nodiscard]] Status decode(const Bytes &bytes, ContinuousView &out);
[[nodiscard]] Status load(const MvccStore &store, const MvccTransaction &tx, std::string_view name, Stream &out);
[[nodiscard]] Status find_view(const MvccStore &store, const MvccTransaction &tx, std::string_view name, std::optional<ContinuousView> &out);

// A number that no stream had before
[[nodiscard]] Status new_number(MvccStore &store, MvccTransaction &tx, std::uint64_t &out);
// What follows a table
struct Follower {
    std::string name;
    bool view = false;
};
[[nodiscard]] Status followers_of(const MvccStore &store, const MvccTransaction &tx, std::string_view table, std::vector<Follower> &out);
[[nodiscard]] Status follow(MvccStore &store, MvccTransaction &tx, std::string_view table, const Follower &follower, std::uint64_t number, std::uint32_t table_number = 0U);
[[nodiscard]] Status unfollow(MvccStore &store, MvccTransaction &tx, std::string_view table, const Follower &follower);
// The records and groups are removed later, by the maintenance.
[[nodiscard]] Status drop(MvccStore &store, MvccTransaction &tx, std::string_view name);
[[nodiscard]] Status drop_view(MvccStore &store, MvccTransaction &tx, std::string_view name); // Ok without such a view
// Without its last table the stream is dropped.
[[nodiscard]] Status remove_table(MvccStore &store, MvccTransaction &tx, std::string_view name, std::string_view table);

// ---- Records ----

struct Change {
    enum class Kind : std::uint8_t { Start = 0, Insert = 1, Update = 2, Delete = 3 };
    Kind kind = Kind::Start;
    std::uint32_t table_number = 0;
    std::int64_t micros = 0; // When, since 1970
    std::string table;
    std::vector<framework::ColumnDef> columns; // Names and types, and what is in the primary key
    std::optional<Row> before, after;
};

[[nodiscard]] std::string to_json(const Change &change, const Row &row);
[[nodiscard]] std::string_view to_text(Change::Kind kind);

// Values of any kind, for the groups of a view
[[nodiscard]] Bytes encode(const Row &values);
[[nodiscard]] Status decode(const Bytes &bytes, Row &out);

// Adds the changes of one table to its streams.
class Recorder {
public:
    Recorder(MvccStore &store, MvccTransaction &tx) : store_(store), tx_(tx) {}

    [[nodiscard]] Status open(std::string_view table);
    [[nodiscard]] bool used() const { return !streams_.empty(); }
    // Without before a row was added, and without after it was removed.
    [[nodiscard]] Status add(const framework::TableSchema &table, const Row *before, const Row *after);
    [[nodiscard]] Status start(std::uint64_t number);

private:
    MvccStore &store_;
    MvccTransaction &tx_;
    std::vector<std::pair<std::uint64_t, std::uint32_t>> streams_; // With the number of the table in them
    std::vector<std::string> composite_key_; // Of the table, if it has several columns
};

// The place of a record, such as 1234.0.8f3a21bc. The end proves that it is a place of this stream.
struct Position {
    std::uint64_t commit = 0;
    std::uint64_t number = 0;
    std::uint32_t check = 0;
};
[[nodiscard]] std::string to_text(const Position &position);

using Visit = std::function<Status(const Position &position, Change &&change, bool &done)>;
// The records behind after, or all that are left without it. An error if records behind it are gone.
// including: also the one at after
[[nodiscard]] Status read(const MvccStore &store, const MvccTransaction &tx, std::uint64_t number, const std::optional<std::string> &after, const Visit &visit, bool including = false);
// The same behind a key, for a view. The key goes on with the records.
[[nodiscard]] Status read_from(const MvccStore &store, const MvccTransaction &tx, std::uint64_t number, std::string &key, const Visit &visit);
[[nodiscard]] Status first_position(const MvccStore &store, const MvccTransaction &tx, std::uint64_t number, std::optional<Position> &out);
[[nodiscard]] Status last_position(const MvccStore &store, const MvccTransaction &tx, std::uint64_t number, std::optional<Position> &out);
// Removes up to limit records from before a moment. The newest of them stays, because a client can go on behind it.
[[nodiscard]] Status remove_old(MvccStore &store, MvccTransaction &tx, std::uint64_t number, std::int64_t before, std::size_t limit, std::size_t &removed);

// Whether a view does not have all changes yet
[[nodiscard]] Status is_behind(const MvccStore &store, const MvccTransaction &tx, std::uint64_t number, bool &out);

// The columns of STREAM_CHANGES
[[nodiscard]] const std::vector<framework::ColumnDef> &columns();
[[nodiscard]] const std::vector<sql::ColumnExtDef> &types();

} // namespace ugarit::dbms::streams
