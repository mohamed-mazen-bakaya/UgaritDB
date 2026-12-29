#pragma once

// Lengths of the passwords of users

#include <cstddef>

namespace ugarit::dbms {

inline constexpr std::size_t min_password_bytes = 12;
inline constexpr std::size_t max_password_bytes = 1024;

} // namespace ugarit::dbms
