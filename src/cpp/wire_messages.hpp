#pragma once

// Messages of UgaritDB beside those of the Framework (wire_frame.h).

#include <cstdint>

namespace ugarit::dbms {

// Client to server, without a payload: stop the statement that runs. The server
// still sends one answer for each query. A cancel that arrives after the
// statement has ended changes nothing.
inline constexpr std::uint16_t wire_cancel = 18U;

// Each column of a result has a byte with flags: 1 for nullable, 2 for a part of the primary key.
// The six bits above say what the texts of the column are. Clients from before that ignore them.
inline constexpr unsigned wire_kind_decimal = 32U; // And more, up to 31: the digits after the point

} // namespace ugarit::dbms
