#pragma once

// Messages between servers of a cluster

#include "ugarit/framework/network.hpp"

#include "ugarit/framework/bytes.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms::cluster {

enum class Kind : std::uint8_t { Hello = 1, Vote, Beat, Entries, CopyBegin, CopyPart, CopyEnd, TakeOver, Command, Ping, Read, Clean, Run, Fetch };

// Sends a message and waits for the answer.
[[nodiscard]] framework::Status call(framework::net::Connection &connection, Kind kind, std::string_view body, std::chrono::milliseconds limit, std::string &answer);

using framework::bytes::Reader;
using framework::bytes::Writer;

} // namespace ugarit::dbms::cluster
