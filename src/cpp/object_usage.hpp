#pragma once

// Tables, views, indexes, routines and packages with their size, their last use and what still needs them

#include "ugarit/framework/use_log.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace ugarit::dbms {

struct ObjectUsage {
    std::string key; // In the log of uses
    std::string type, name, table; // table: of an index
    std::optional<std::uint64_t> bytes;
    framework::Use use;
    std::string needed_for;
};

namespace object_usage {

inline constexpr std::string_view root = "__sys/used/";
inline constexpr std::int64_t day = std::int64_t{86'400} * 1'000'000;
inline constexpr std::int64_t long_unused = 90; // Days, for SHOW HEALTH

inline std::string table_key(std::string_view name) { return "t/" + std::string(name); }
inline std::string view_key(std::string_view name) { return "v/" + std::string(name); }
inline std::string index_key(std::string_view table, std::string_view index) { return "i/" + std::string(table) + "/" + std::string(index); }
inline std::string routine_key(bool function, std::string_view name) { return (function ? "f/" : "p/") + std::string(name); }
inline std::string package_key(std::string_view name) { return "k/" + std::string(name); }

// Days since the last use, or since it is watched. Nothing for an object that is not watched yet
inline std::optional<std::int64_t> unused_days(const framework::Use &use, std::int64_t now) {
    const auto last = use.last() > use.since ? use.last() : use.since;
    if (last == 0) return std::nullopt;
    return now > last ? (now - last) / day : 0;
}

} // namespace object_usage
} // namespace ugarit::dbms
