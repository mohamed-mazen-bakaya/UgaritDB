#pragma once

// BIGINT arithmetic that reports overflow instead of wrapping around or, for
// the smallest value divided by -1, raising a processor exception.

#include <cstdint>
#include <limits>

namespace ugarit::dbms {

inline constexpr std::int64_t bigint_min = std::numeric_limits<std::int64_t>::min();
inline constexpr std::int64_t bigint_max = std::numeric_limits<std::int64_t>::max();

[[nodiscard]] inline bool checked_add(std::int64_t a, std::int64_t b, std::int64_t &out) {
    if ((b > 0 && a > bigint_max - b) || (b < 0 && a < bigint_min - b)) return false;
    out = a + b;
    return true;
}

[[nodiscard]] inline bool checked_sub(std::int64_t a, std::int64_t b, std::int64_t &out) {
    if ((b < 0 && a > bigint_max + b) || (b > 0 && a < bigint_min + b)) return false;
    out = a - b;
    return true;
}

[[nodiscard]] inline bool checked_mul(std::int64_t a, std::int64_t b, std::int64_t &out) {
    if (a > 0) {
        if (b > 0 ? a > bigint_max / b : b < bigint_min / a) return false;
    } else if (a < 0) {
        if (b > 0 ? a < bigint_min / b : (b < 0 && a < bigint_max / b)) return false;
    }
    out = a * b;
    return true;
}

// The caller has already rejected a zero divisor.
[[nodiscard]] inline bool checked_div(std::int64_t a, std::int64_t b, std::int64_t &out) {
    if (a == bigint_min && b == -1) return false;
    out = a / b;
    return true;
}

[[nodiscard]] inline bool checked_mod(std::int64_t a, std::int64_t b, std::int64_t &out) {
    if (a == bigint_min && b == -1) return false;
    out = a % b;
    return true;
}

[[nodiscard]] inline bool checked_from_double(double value, std::int64_t &out) {
    // 2^63 is exact in DOUBLE. The comparison also rejects NaN.
    if (!(value >= -9223372036854775808.0 && value < 9223372036854775808.0)) return false;
    out = static_cast<std::int64_t>(value);
    return true;
}

} // namespace ugarit::dbms
