#pragma once

#include "driver.hpp"

#include <optional>

namespace ugarit::odbc {

using Info = std::variant<std::string, SQLUSMALLINT, SQLUINTEGER, SQLULEN>;

// An answer of SQLGetInfo, or nothing if the item is unknown.
std::optional<Info> information(const Connection &connection, SQLUSMALLINT item);

} // namespace ugarit::odbc
