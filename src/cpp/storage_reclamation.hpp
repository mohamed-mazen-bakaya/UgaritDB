#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace ugarit::dbms::storage {

inline constexpr std::string_view retired_tables = "__sys/dbms/retired_tables/";
inline constexpr std::string_view retired_indexes = "__sys/dbms/retired_indexes/";
inline constexpr std::string_view retired_streams = "__sys/dbms/retired_streams/";

inline constexpr std::string_view retired_models = "__sys/dbms/retired_models/";

inline std::string retired_index_key(std::uint64_t table_id, std::string_view physical_name) {
    return std::string(retired_indexes) + std::to_string(table_id) + "/" + std::string(physical_name);
}

inline bool valid_number(std::string_view name) {
    return !name.empty() && name.size() <= 20U && name.front() != '0' &&
           name.find_first_not_of("0123456789") == std::string_view::npos;
}

} // namespace ugarit::dbms::storage
