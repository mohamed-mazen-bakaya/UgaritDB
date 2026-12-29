#pragma once

// Reads topics of Apache Kafka, and of servers that speak the same protocol. Only for reading:
// the place in a topic is kept by the caller and not in Kafka.

#include "foreign.hpp"
#include "ugarit/framework/network.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace ugarit::dbms::kafka {

using framework::Status;

struct Message {
    std::int32_t partition = 0;
    std::int64_t offset = 0;
    std::int64_t millis = 0; // When, since 1970
    std::optional<std::string> key, value;
};

struct Batch {
    std::vector<Message> messages;
    std::map<std::int32_t, std::int64_t> next; // Where each partition goes on, also behind what is no message
};

class Consumer {
public:
    // server: a foreign server of the kind kafka. interrupted: asked while waiting
    Consumer(foreign::Server server, std::function<Status()> interrupted);
    ~Consumer();

    // The partitions of a topic
    [[nodiscard]] Status partitions(const std::string &topic, std::vector<std::int32_t> &out);
    // The first offset that is still there, or the one that the next message will get
    [[nodiscard]] Status offset(const std::string &topic, std::int32_t partition, bool first, std::int64_t &out);
    // Messages from these offsets on. Waits up to this time for the first one.
    // NOT_FOUND: an offset is no longer there.
    [[nodiscard]] Status fetch(const std::string &topic, const std::map<std::int32_t, std::int64_t> &from, std::chrono::milliseconds wait, Batch &out);

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace ugarit::dbms::kafka
