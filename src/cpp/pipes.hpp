#pragma once

// Pipes bring the messages of a topic of Kafka into tables. The statement of a pipe reads them as
// the table messages. The place where the topic goes on is stored in the same transaction as the
// rows, so that each message has its effect exactly once, also after a crash.
// A pipe can also send the changes of a stream to a topic. Before a batch goes out, its end and its
// numbers in Kafka are stored. After a crash the same batch goes out with the same numbers, and
// Kafka leaves out what it has already.
//   __sys/pipes/<name>                   -> the pipe
//   __sys/pipe_places/<name>/<partition> -> where it goes on
//   __sys/pipe_places/<name>/sent        -> how far the stream was sent

#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/mvcc.hpp"

#include <cstdint>
#include <map>
#include <optional>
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
    std::string stream{}; // Instead of the statement: what goes to the topic

    [[nodiscard]] bool sends() const { return !stream.empty(); }
};
struct Place {
    std::int64_t next = 0; // The offset of the next message
    std::uint64_t messages = 0, skipped = 0;
};

// The messages of a batch for one partition
struct SentPart {
    std::int32_t number = 0; // Of the first message that is on its way, in Kafka
    std::uint32_t done = 0;  // What Kafka has for sure
    std::uint32_t count = 0; // What is on its way behind it. Perhaps Kafka has it, perhaps not.
};
struct SentBatch {
    std::string end; // The change_id of the last change
    std::int64_t writer = 0;
    std::int16_t epoch = 0;
    std::int32_t partitions = 0; // Of the topic, when the batch was divided
    std::map<std::int32_t, SentPart> parts; // By partition, without those that Kafka has completely
};
// How far a stream was sent
struct Sent {
    std::string position;   // The last change that was sent. Empty: none
    bool including = false; // The change at the position was not sent yet.
    std::uint64_t messages = 0, skipped = 0;
    std::optional<SentBatch> batch{};
};

[[nodiscard]] Bytes encode(const Pipe &pipe);
[[nodiscard]] Status decode(const Bytes &bytes, Pipe &out);
[[nodiscard]] Status load(const MvccStore &store, const MvccTransaction &tx, std::string_view name, Pipe &out);
[[nodiscard]] Status load_places(const MvccStore &store, const MvccTransaction &tx, std::string_view name, std::map<std::int32_t, Place> &out);
[[nodiscard]] Status put_place(MvccStore &store, MvccTransaction &tx, std::string_view name, std::int32_t partition, const Place &place);
[[nodiscard]] Status load_sent(const MvccStore &store, const MvccTransaction &tx, std::string_view name, Sent &out);
[[nodiscard]] Status put_sent(MvccStore &store, MvccTransaction &tx, std::string_view name, const Sent &sent);
// Begins with the oldest change that is left, or behind the last one
[[nodiscard]] Status start_sending(MvccStore &store, MvccTransaction &tx, std::string_view name, const Pipe &pipe);
// The pipes that send a stream
[[nodiscard]] Status senders_of(const MvccStore &store, const MvccTransaction &tx, std::string_view stream, std::vector<std::string> &out);
[[nodiscard]] Status alter(MvccStore &store, MvccTransaction &tx, const sql::AlterPipe &change);
[[nodiscard]] Status drop(MvccStore &store, MvccTransaction &tx, std::string_view name);

} // namespace ugarit::dbms::pipes
