#pragma once

// Messages of UgaritDB beside those of the Framework (wire_frame.h).

#include <cstdint>

namespace ugarit::dbms {

// Client to server, without a payload: stop the statement that runs. The server
// still sends one answer for each query. A cancel that arrives after the
// statement has ended changes nothing.
inline constexpr std::uint16_t wire_cancel = 18U;

} // namespace ugarit::dbms
