#pragma once

// Numbers and texts in the messages between servers of a cluster, and in what they store

#include "network.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms::cluster {

enum class Kind : std::uint8_t { Hello = 1, Vote, Beat, Entries, CopyBegin, CopyPart, CopyEnd, TakeOver, Command, Ping, Read, Clean, Run, Fetch };

// Sends a message and waits for the answer.
[[nodiscard]] framework::Status call(net::Connection &connection, Kind kind, std::string_view body, std::chrono::milliseconds limit, std::string &answer);

struct Writer {
    std::string out;

    Writer &number(std::uint64_t v) {
        for (unsigned i = 0; i < 8U; ++i) out.push_back(static_cast<char>((v >> (8U * i)) & 0xFFU));
        return *this;
    }
    Writer &yes(bool v) {
        out.push_back(v ? '\1' : '\0');
        return *this;
    }
    Writer &text(std::string_view v) {
        number(v.size());
        out.append(v);
        return *this;
    }
    Writer &texts(const std::vector<std::string> &all) {
        number(all.size());
        for (const auto &one : all) text(one);
        return *this;
    }
    Writer &bytes(const std::vector<std::uint8_t> &v) { return text({reinterpret_cast<const char *>(v.data()), v.size()}); }
};

struct Reader {
    std::string_view in;
    bool good = true;

    std::uint64_t number() {
        if (!has(8U)) return 0U;
        std::uint64_t v = 0;
        for (unsigned i = 0; i < 8U; ++i) v |= static_cast<std::uint64_t>(static_cast<unsigned char>(in[i])) << (8U * i);
        in.remove_prefix(8U);
        return v;
    }
    bool yes() {
        if (!has(1U)) return false;
        const bool v = in.front() != '\0';
        in.remove_prefix(1U);
        return v;
    }
    std::string_view view() {
        const auto size = number();
        if (!has(size)) return {};
        const auto v = in.substr(0, static_cast<std::size_t>(size));
        in.remove_prefix(v.size());
        return v;
    }
    std::string text() { return std::string(view()); }
    std::vector<std::string> texts() {
        std::vector<std::string> out;
        for (auto count = number(); count > 0U && good; --count) out.push_back(text());
        return out;
    }
    bool has(std::uint64_t count) {
        good = good && in.size() >= count;
        return good;
    }
    [[nodiscard]] bool ended() const { return good && in.empty(); }
};

} // namespace ugarit::dbms::cluster
