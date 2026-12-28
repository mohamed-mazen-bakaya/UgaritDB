#pragma once

// Pipes bring the messages of a topic of Kafka into tables. The statement of a pipe reads them as
// the table messages. The place where the topic goes on is stored in the same transaction as the
// rows, so that each message has its effect exactly once, also after a crash.
//   __sys/pipes/<name>                   -> the pipe
//   __sys/pipe_places/<name>/<partition> -> where it goes on

#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/mvcc.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms::pipes {

using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;
using Bytes = std::vector<std::uint8_t>;

inline constexpr std::string_view root = "__sys/pipes/";
inline constexpr std::string_view places_root = "__sys/pipe_places/";

struct Pipe {
    std::uint64_t number = 0; // Another one after each start from the first or last message
    std::string server, topic;
    std::string statement; // INSERT ... SELECT
    bool from_last = false, skips_errors = false, paused = false;
};
struct Place {
    std::int64_t next = 0; // The offset of the next message
    std::uint64_t messages = 0, skipped = 0;
};

[[nodiscard]] Bytes encode(const Pipe &pipe);
[[nodiscard]] Status decode(const Bytes &bytes, Pipe &out);
[[nodiscard]] Status load(const MvccStore &store, const MvccTransaction &tx, std::string_view name, Pipe &out);
[[nodiscard]] Status load_places(const MvccStore &store, const MvccTransaction &tx, std::string_view name, std::map<std::int32_t, Place> &out);
[[nodiscard]] Status put_place(MvccStore &store, MvccTransaction &tx, std::string_view name, std::int32_t partition, const Place &place);
[[nodiscard]] Status alter(MvccStore &store, MvccTransaction &tx, const sql::AlterPipe &change);
[[nodiscard]] Status drop(MvccStore &store, MvccTransaction &tx, std::string_view name);

} // namespace ugarit::dbms::pipes
