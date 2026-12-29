#include "kafka.hpp"

#include "parquet.hpp"
#include "ugarit/framework/scram.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/zstd.hpp"

#include <algorithm>
#include <set>
#include <span>
#include <string_view>

namespace ugarit::dbms::kafka {
namespace {

constexpr std::chrono::seconds answer_time{20};
constexpr std::size_t max_answer = 128U * 1024U * 1024U, fetch_bytes = 8U * 1024U * 1024U;

Status error(ugarit_status_t code, std::string message) { return Status::Error(code, framework::StatusDetail::NONE, std::move(message)); }

struct Damaged {};

// Numbers have the high byte first.
class Writer {
public:
    template <typename Number>
    Writer &add(Number value) {
        for (std::size_t i = sizeof(Number); i-- > 0U;) text.push_back(static_cast<char>((static_cast<std::uint64_t>(value) >> (8U * i)) & 0xffU));
        return *this;
    }
    Writer &add_text(std::string_view value) {
        add(static_cast<std::int16_t>(value.size()));
        text += value;
        return *this;
    }
    Writer &add_bytes(std::string_view value) {
        add(static_cast<std::int32_t>(value.size()));
        text += value;
        return *this;
    }
    std::string text;
};

class Reader {
public:
    explicit Reader(std::string_view text) : rest(text) {}
    template <typename Number>
    Number get() {
        std::uint64_t out = 0;
        for (const char c : take(sizeof(Number))) out = (out << 8U) | static_cast<std::uint8_t>(c);
        return static_cast<Number>(out);
    }
    std::string_view take(std::size_t size) {
        if (size > rest.size()) throw Damaged{};
        const auto out = rest.substr(0, size);
        rest.remove_prefix(size);
        return out;
    }
    std::string_view text() {
        const auto size = get<std::int16_t>();
        return size < 0 ? std::string_view{} : take(static_cast<std::size_t>(size));
    }
    std::string_view bytes() {
        const auto size = get<std::int32_t>();
        return size < 0 ? std::string_view{} : take(static_cast<std::size_t>(size));
    }
    std::size_t count() {
        const auto out = get<std::int32_t>();
        if (out > 0 && static_cast<std::size_t>(out) > rest.size()) throw Damaged{};
        return out < 0 ? 0U : static_cast<std::size_t>(out);
    }
    std::int64_t varying() { // A number in as few bytes as it needs
        std::uint64_t out = 0;
        for (unsigned shift = 0; shift < 64U; shift += 7U) {
            const auto byte = static_cast<std::uint8_t>(take(1U)[0]);
            out |= static_cast<std::uint64_t>(byte & 0x7fU) << shift;
            if ((byte & 0x80U) == 0U) return static_cast<std::int64_t>(out >> 1U) ^ -static_cast<std::int64_t>(out & 1U);
        }
        throw Damaged{};
    }
    std::optional<std::string> varying_bytes() {
        const auto size = varying();
        if (size < 0) return std::nullopt;
        return std::string(take(static_cast<std::size_t>(size)));
    }
    std::string_view rest;
};

std::span<const std::uint8_t> bytes_of(std::string_view text) { return {reinterpret_cast<const std::uint8_t *>(text.data()), text.size()}; }

// ---- Compression ----

std::uint32_t little(std::string_view text, std::size_t at) {
    if (text.size() < at + 4U) throw Damaged{};
    std::uint32_t out = 0;
    for (std::size_t i = 4U; i-- > 0U;) out = (out << 8U) | static_cast<std::uint8_t>(text[at + i]);
    return out;
}

void unpack_lz4_block(std::string_view in, std::string &out) {
    Reader from(in);
    const auto longer = [&](std::size_t &length) {
        for (unsigned next = 255U; next == 255U && length >= 15U; length += next) next = static_cast<std::uint8_t>(from.take(1U)[0]);
    };
    while (!from.rest.empty()) {
        const auto token = static_cast<std::uint8_t>(from.take(1U)[0]);
        std::size_t length = token >> 4U;
        if (length == 15U) longer(length);
        out += from.take(length);
        if (from.rest.empty()) return;
        const auto low = static_cast<std::uint8_t>(from.take(1U)[0]), high = static_cast<std::uint8_t>(from.take(1U)[0]);
        const std::size_t back = low + 256U * high;
        length = token & 15U;
        if (length == 15U) longer(length);
        length += 4U;
        if (back == 0U || back > out.size() || out.size() + length > max_answer) throw Damaged{};
        for (; length != 0U; --length) out.push_back(out[out.size() - back]);
    }
}

std::string unpack_lz4(std::string_view in) { // The frame format
    Reader from(in);
    if (little(from.take(4U), 0U) != 0x184d2204U) throw Damaged{};
    const auto flags = static_cast<std::uint8_t>(from.take(2U)[0]);
    if ((flags & 8U) != 0U) (void)from.take(8U);
    if ((flags & 1U) != 0U) (void)from.take(4U);
    (void)from.take(1U);
    std::string out;
    while (true) {
        const auto size = little(from.take(4U), 0U);
        if (size == 0U) return out;
        const auto block = from.take(size & 0x7fffffffU);
        if ((size & 0x80000000U) != 0U) out += block;
        else unpack_lz4_block(block, out);
        if ((flags & 16U) != 0U) (void)from.take(4U);
        if (out.size() > max_answer) throw Damaged{};
    }
}

std::string unpack_snappy(std::string_view in) {
    const auto block = [](std::string_view part) {
        std::string out;
        if (!parquet::unpack_snappy(bytes_of(part), max_answer, out)) throw Damaged{};
        return out;
    };
    constexpr std::string_view magic("\x82SNAPPY\0", 8U);
    if (!in.starts_with(magic)) return block(in);
    Reader from(in.substr(16U)); // Programs in Java write several blocks.
    std::string out;
    while (!from.rest.empty()) {
        out += block(from.bytes());
        if (out.size() > max_answer) throw Damaged{};
    }
    return out;
}

std::string unpack_zstd(std::string_view in) {
    std::vector<std::uint8_t> out;
    if (!framework::zstd_decompress(bytes_of(in), max_answer, &out)) throw Damaged{};
    return {out.begin(), out.end()};
}

std::string why(std::int16_t code) {
    switch (code) {
    case 1: return "an offset is no longer there";
    case 3: return "the topic or the partition is unknown";
    case 5: case 6: case 9: return "the partition has no leader now";
    case 7: return "it took too long";
    case 17: return "the name of the topic is not possible";
    case 29: return "the user may not read the topic";
    case 33: return "this way to log in is not switched on there";
    case 58: return "the user or the password is wrong";
    default: return "error " + std::to_string(code);
    }
}

} // namespace

struct Consumer::State {
    struct Line {
        std::unique_ptr<framework::net::Connection> connection;
        std::int32_t number = 0; // Of the last request
    };

    foreign::Server server;
    std::function<Status()> interrupted;
    std::map<std::string, Line> lines;               // By address
    std::map<std::int32_t, std::string> brokers;     // Their addresses
    std::map<std::pair<std::string, std::int32_t>, std::int32_t> leaders;
    bool newer = false; // The topic needs version 10 of the request for messages, which servers before Kafka 2.1 do not know.

    std::string option(std::string_view name) const {
        const auto *value = foreign::find(server.options, name);
        return value == nullptr ? std::string{} : *value;
    }

    Status ask(Line &line, std::int16_t kind, std::int16_t version, const Writer &body, std::string &answer, std::chrono::milliseconds more = {}) {
        Writer head;
        head.add(kind).add(version).add(++line.number).add_text("UgaritDB");
        line.connection->extend(answer_time + more);
        auto status = line.connection->send(Writer().add_bytes(head.text + body.text).text);
        std::string size;
        if (status.ok()) status = line.connection->receive(4U, size);
        if (!status.ok()) return status;
        const auto bytes = Reader(size).get<std::int32_t>();
        if (bytes < 4 || static_cast<std::size_t>(bytes) > max_answer) return line.connection->failed("sends an answer that is no Kafka message");
        status = line.connection->receive(static_cast<std::size_t>(bytes), answer);
        if (!status.ok()) return status;
        if (Reader(answer).get<std::int32_t>() != line.number) return line.connection->failed("sends an answer to another question");
        answer.erase(0, 4U);
        return status;
    }

    Status log_in(Line &line, bool secure) {
        const auto user = option("user"), password = option("password");
        if (user.empty()) return Status::Ok();
        const auto refused = [&](std::string_view text, std::int16_t code) {
            return error(UGARIT_ERR_PERMISSION_DENIED, line.connection->failed("refuses the login: " + (text.empty() ? why(code) : std::string(text))).message);
        };
        const bool plain = option("login") == "plain";
        if (plain && !secure) return line.connection->failed("would get the password as plain text, which needs TLS");
        std::string answer;
        auto status = ask(line, 17, 1, Writer().add_text(plain ? "PLAIN" : "SCRAM-SHA-256"), answer);
        if (!status.ok()) return status;
        if (const auto code = Reader(answer).get<std::int16_t>(); code != 0) return refused({}, code);
        const auto say = [&](const std::string &message, std::string &out) {
            auto sent = ask(line, 36, 0, Writer().add_bytes(message), answer);
            if (!sent.ok()) return sent;
            Reader from(answer);
            const auto code = from.get<std::int16_t>();
            const auto text = from.text();
            if (code != 0) return refused(text, code);
            out = from.bytes();
            return sent;
        };
        std::string got, message;
        if (plain) return say(std::string(1U, '\0') + user + std::string(1U, '\0') + password, got);
        framework::scram::PasswordClient scram;
        if (!scram.begin(user, message)) return error(UGARIT_ERR_IO, "No random numbers");
        status = say(message, got);
        if (!status.ok()) return status;
        if (!scram.answer(password, got, message)) return line.connection->failed("sends a wrong SCRAM challenge");
        status = say(message, got);
        if (!status.ok()) return status;
        return scram.proves(got) ? status : error(UGARIT_ERR_PERMISSION_DENIED, line.connection->failed("does not know the password itself").message);
    }

    Status line_to(const std::string &where, Line *&out) {
        if (const auto known = lines.find(where); known != lines.end()) {
            out = &known->second;
            return Status::Ok();
        }
        framework::net::Address address;
        if (!framework::net::parse_address(where, "9092", address)) return error(UGARIT_ERR_INVALID_ARG, "Not an address of a Kafka server: " + where);
        Line line;
        line.connection = std::make_unique<framework::net::Connection>("The Kafka server at " + where, answer_time, interrupted);
        auto status = line.connection->connect(address);
        const auto tls = option("tls");
        const bool secure = tls.empty() ? !address.local() : tls == "on" || tls == "true" || tls == "yes" || tls == "1";
        if (status.ok() && secure) status = line.connection->secure(address.host, option("ca_file"));
        if (status.ok()) status = log_in(line, secure);
        if (!status.ok()) return status;
        out = &lines.emplace(where, std::move(line)).first->second;
        return status;
    }

    // Any of the servers that were named
    Status any_line(Line *&out) {
        auto status = error(UGARIT_ERR_INVALID_ARG, "The server has no brokers");
        const auto all = option("brokers");
        for (std::string_view rest = all; !rest.empty();) {
            auto one = rest.substr(0, rest.find(','));
            rest.remove_prefix(std::min(rest.size(), one.size() + 1U));
            while (one.starts_with(' ')) one.remove_prefix(1U);
            while (one.ends_with(' ')) one.remove_suffix(1U);
            if (one.empty()) continue;
            status = line_to(std::string(one), out);
            if (status.ok() || status.code == UGARIT_ERR_PERMISSION_DENIED) return status;
        }
        return status;
    }

    Status find_leaders(const std::string &topic, std::vector<std::int32_t> *partitions) {
        Line *line = nullptr;
        auto status = any_line(line);
        std::string answer;
        // Version 4, without making a topic that does not exist
        if (status.ok()) status = ask(*line, 3, 4, Writer().add(std::int32_t{1}).add_text(topic).add(std::int8_t{0}), answer);
        if (!status.ok()) return status;
        Reader from(answer);
        (void)from.get<std::int32_t>(); // How long to wait
        for (auto count = from.count(); count-- > 0U;) {
            const auto number = from.get<std::int32_t>();
            const auto host = std::string(from.text());
            const auto port = from.get<std::int32_t>();
            (void)from.text();
            brokers[number] = (host.find(':') == std::string::npos ? host : "[" + host + "]") + ":" + std::to_string(port);
        }
        (void)from.text();
        (void)from.get<std::int32_t>();
        for (auto count = from.count(); count-- > 0U;) {
            const auto code = from.get<std::int16_t>();
            const auto name = std::string(from.text());
            (void)from.get<std::int8_t>();
            if (code != 0) return error(code == 3 ? UGARIT_ERR_NOT_FOUND : code == 29 ? UGARIT_ERR_PERMISSION_DENIED : UGARIT_ERR_IO, "Kafka: " + why(code) + " (" + topic + ")");
            for (auto parts = from.count(); parts-- > 0U;) {
                (void)from.get<std::int16_t>();
                const auto partition = from.get<std::int32_t>(), leader = from.get<std::int32_t>();
                if (name == topic) {
                    leaders[{topic, partition}] = leader;
                    if (partitions != nullptr) partitions->push_back(partition);
                }
                for (int lists = 0; lists < 2; ++lists) for (auto copies = from.count(); copies-- > 0U;) (void)from.get<std::int32_t>();
            }
        }
        if (partitions != nullptr) std::sort(partitions->begin(), partitions->end());
        return status;
    }

    Status leader_of(const std::string &topic, std::int32_t partition, std::string &where) {
        auto known = leaders.find({topic, partition});
        if (known == leaders.end() || known->second < 0) {
            const auto status = find_leaders(topic, nullptr);
            if (!status.ok()) return status;
            known = leaders.find({topic, partition});
        }
        if (known == leaders.end() || !brokers.contains(known->second)) return error(UGARIT_ERR_IO, "Kafka: partition " + std::to_string(partition) + " of " + topic + " has no leader now");
        where = brokers[known->second];
        return Status::Ok();
    }

    // After an error everything is asked again.
    template <typename Work>
    Status guarded(const Work &work) {
        Status status;
        try {
            status = work();
        } catch (const Damaged &) {
            status = error(UGARIT_ERR_IO, "The Kafka server sends an answer that is damaged");
        }
        if (!status.ok()) {
            lines.clear();
            leaders.clear();
        }
        return status;
    }

    // aborted: the first message and the writer of each transaction that was given up, in order
    Status read_records(std::string_view records, std::int32_t partition, std::int64_t from, std::vector<std::pair<std::int64_t, std::int64_t>> aborted, Batch &out) {
        std::set<std::int64_t> given_up; // By writer
        while (records.size() >= 61U) {
            Reader batch(records);
            const auto first = batch.get<std::int64_t>();
            const auto size = batch.get<std::int32_t>();
            if (size < 49) throw Damaged{};
            if (static_cast<std::size_t>(size) > batch.rest.size()) return Status::Ok(); // The end was cut off.
            records.remove_prefix(12U + static_cast<std::size_t>(size));
            Reader body(batch.take(static_cast<std::size_t>(size)));
            (void)body.get<std::int32_t>();
            if (body.get<std::int8_t>() != 2) return error(UGARIT_ERR_IO, "The topic has messages in the format from before Kafka 0.11");
            const auto crc = body.get<std::uint32_t>();
            if (ugarit_crc32c(0U, bytes_of(body.rest).data(), body.rest.size()) != crc) throw Damaged{};
            const auto attributes = body.get<std::uint16_t>();
            const auto last = body.get<std::int32_t>();
            const auto time = body.get<std::int64_t>(), newest = body.get<std::int64_t>();
            const auto writer = body.get<std::int64_t>();
            (void)body.take(6U);
            const auto count = body.get<std::int32_t>();
            auto &next = out.next[partition];
            next = std::max(next, first + last + 1);
            // What a transaction wrote that was given up counts from its first message to its end.
            for (; !aborted.empty() && aborted.front().first <= first; aborted.erase(aborted.begin())) given_up.insert(aborted.front().second);
            if ((attributes & 32U) != 0U) { // The end of a transaction
                given_up.erase(writer);
                continue;
            }
            if ((attributes & 16U) != 0U && given_up.contains(writer)) continue;
            std::string unpacked;
            switch (attributes & 7U) {
            case 0: break;
            case 1:
                if (!parquet::unpack_gzip(bytes_of(body.rest), max_answer, unpacked)) throw Damaged{};
                break;
            case 2: unpacked = unpack_snappy(body.rest); break;
            case 3: unpacked = unpack_lz4(body.rest); break;
            case 4: unpacked = unpack_zstd(body.rest); break;
            default: return error(UGARIT_ERR_INVALID_ARG, "The topic has messages with a compression that UgaritDB does not know");
            }
            Reader all((attributes & 7U) == 0U ? body.rest : std::string_view(unpacked));
            for (std::int32_t i = 0; i < count; ++i) {
                const auto bytes = all.varying();
                if (bytes < 0) throw Damaged{};
                Reader one(all.take(static_cast<std::size_t>(bytes)));
                (void)one.take(1U);
                Message message;
                message.partition = partition;
                message.millis = (attributes & 8U) != 0U ? newest : time;
                const auto later = one.varying();
                if ((attributes & 8U) == 0U) message.millis += later;
                message.offset = first + one.varying();
                message.key = one.varying_bytes();
                message.value = one.varying_bytes();
                if (message.offset >= from) out.messages.push_back(std::move(message)); // A batch can begin before.
            }
        }
        return Status::Ok();
    }
};

Consumer::Consumer(foreign::Server server, std::function<Status()> interrupted) : state_(std::make_unique<State>()) {
    state_->server = std::move(server);
    state_->interrupted = std::move(interrupted);
}
Consumer::~Consumer() = default;

Status Consumer::partitions(const std::string &topic, std::vector<std::int32_t> &out) {
    out.clear();
    return state_->guarded([&] { return state_->find_leaders(topic, &out); });
}

Status Consumer::offset(const std::string &topic, std::int32_t partition, bool first, std::int64_t &out) {
    return state_->guarded([&] {
        std::string where, answer;
        auto status = state_->leader_of(topic, partition, where);
        State::Line *line = nullptr;
        if (status.ok()) status = state_->line_to(where, line);
        if (status.ok()) {
            Writer body;
            body.add(std::int32_t{-1}).add(std::int8_t{1}).add(std::int32_t{1}).add_text(topic).add(std::int32_t{1}).add(partition).add(std::int64_t{first ? -2 : -1});
            status = state_->ask(*line, 2, 2, body, answer);
        }
        if (!status.ok()) return status;
        Reader from(answer);
        (void)from.get<std::int32_t>();
        if (from.count() != 1U) throw Damaged{};
        (void)from.text();
        if (from.count() != 1U) throw Damaged{};
        (void)from.get<std::int32_t>();
        const auto code = from.get<std::int16_t>();
        if (code != 0) return error(UGARIT_ERR_IO, "Kafka: " + why(code) + " (" + topic + ")");
        (void)from.get<std::int64_t>();
        out = from.get<std::int64_t>();
        return status;
    });
}

Status Consumer::fetch(const std::string &topic, const std::map<std::int32_t, std::int64_t> &from, std::chrono::milliseconds wait, Batch &out) {
    out = {};
    return state_->guarded([&] {
        std::map<std::string, std::vector<std::int32_t>> by_leader;
        Status status;
        for (const auto &[partition, offset] : from) {
            std::string where;
            status = state_->leader_of(topic, partition, where);
            if (!status.ok()) return status;
            by_leader[where].push_back(partition);
        }
        const auto each = wait / static_cast<std::int64_t>(std::max<std::size_t>(by_leader.size(), 1U));
        for (const auto &[where, partitions] : by_leader) {
            State::Line *line = nullptr;
            status = state_->line_to(where, line);
            if (!status.ok()) return status;
            const bool newer = state_->newer;
            Writer body; // Version 4 or 10. Only what transactions have committed
            body.add(std::int32_t{-1}).add(static_cast<std::int32_t>(out.messages.empty() ? each.count() : 0)).add(std::int32_t{1}).add(static_cast<std::int32_t>(fetch_bytes)).add(std::int8_t{1});
            if (newer) body.add(std::int32_t{0}).add(std::int32_t{-1}); // Without a session
            body.add(std::int32_t{1}).add_text(topic).add(static_cast<std::int32_t>(partitions.size()));
            for (const auto partition : partitions) {
                body.add(partition);
                if (newer) body.add(std::int32_t{-1});
                body.add(from.at(partition));
                if (newer) body.add(std::int64_t{-1});
                body.add(static_cast<std::int32_t>(fetch_bytes / 4U));
            }
            if (newer) body.add(std::int32_t{0});
            std::string answer;
            status = state_->ask(*line, 1, newer ? 10 : 4, body, answer, each);
            if (!status.ok()) return status;
            Reader reader(answer);
            (void)reader.get<std::int32_t>();
            if (newer) {
                const auto code = reader.get<std::int16_t>();
                (void)reader.get<std::int32_t>();
                if (code != 0) return error(UGARIT_ERR_IO, "Kafka: " + why(code) + " (" + topic + ")");
            }
            for (auto topics = reader.count(); topics-- > 0U;) {
                (void)reader.text();
                for (auto parts = reader.count(); parts-- > 0U;) {
                    const auto partition = reader.get<std::int32_t>();
                    const auto code = reader.get<std::int16_t>();
                    (void)reader.get<std::int64_t>();
                    (void)reader.get<std::int64_t>();
                    if (newer) (void)reader.get<std::int64_t>();
                    std::vector<std::pair<std::int64_t, std::int64_t>> aborted;
                    for (auto count = reader.count(); count-- > 0U;) {
                        const auto who = reader.get<std::int64_t>();
                        aborted.emplace_back(reader.get<std::int64_t>(), who);
                    }
                    std::sort(aborted.begin(), aborted.end());
                    const auto records = reader.bytes();
                    if (code == 76 && !newer) { // The topic is set to Zstandard. The next request asks in the newer way.
                        state_->newer = true;
                        continue;
                    }
                    if (code != 0) return error(code == 1 ? UGARIT_ERR_NOT_FOUND : UGARIT_ERR_IO, "Kafka: " + why(code) + " (" + topic + ", partition " + std::to_string(partition) + ")");
                    const auto start = from.find(partition);
                    if (start == from.end()) throw Damaged{};
                    status = state_->read_records(records, partition, start->second, std::move(aborted), out);
                    if (!status.ok()) return status;
                }
            }
        }
        return status;
    });
}

} // namespace ugarit::dbms::kafka
