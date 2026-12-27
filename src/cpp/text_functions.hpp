#pragma once

// Text functions that SQL, constant folding and UgaritScript share. Positions
// and lengths count characters of UTF-8 text. A byte that is not valid UTF-8
// counts as one character.

#include "statement_context.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace ugarit::dbms::text {

// The longest text that a function may build.
inline constexpr std::size_t max_bytes = 16U * 1024U * 1024U;

inline framework::Status too_long() {
    return framework::Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, framework::StatusDetail::NONE,
                                    "Text result exceeds the limit of 16 MiB");
}

// Bytes of the character at pos.
inline std::size_t char_size(std::string_view s, std::size_t pos) {
    const auto byte = [&](std::size_t i) { return static_cast<unsigned char>(s[i]); };
    const unsigned char lead = byte(pos);
    const std::size_t size = lead < 0x80U ? 1U : lead < 0xC2U ? 1U : lead < 0xE0U ? 2U : lead < 0xF0U ? 3U : lead < 0xF5U ? 4U : 1U;
    if (size > s.size() - pos) return 1U;
    for (std::size_t i = 1; i < size; ++i) {
        if ((byte(pos + i) & 0xC0U) != 0x80U) return 1U;
    }
    if ((lead == 0xE0U && byte(pos + 1U) < 0xA0U) || (lead == 0xEDU && byte(pos + 1U) > 0x9FU) ||
        (lead == 0xF0U && byte(pos + 1U) < 0x90U) || (lead == 0xF4U && byte(pos + 1U) > 0x8FU)) {
        return 1U;
    }
    return size;
}

inline std::int64_t length(std::string_view s) {
    std::int64_t count = 0;
    for (std::size_t pos = 0; pos < s.size(); pos += char_size(s, pos)) ++count;
    return count;
}

inline bool valid_utf8(std::string_view s) {
    for (std::size_t pos = 0; pos < s.size();) {
        const auto size = char_size(s, pos);
        if (size == 1U && static_cast<unsigned char>(s[pos]) >= 0x80U) return false;
        pos += size;
    }
    return true;
}

inline constexpr std::string_view base64_digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

inline std::string to_base64(std::string_view bytes) {
    std::string out;
    out.reserve((bytes.size() + 2U) / 3U * 4U);
    for (std::size_t i = 0; i < bytes.size(); i += 3U) {
        std::uint32_t group = 0;
        const auto count = std::min<std::size_t>(3U, bytes.size() - i);
        for (std::size_t b = 0; b < 3U; ++b) group = group << 8U | (b < count ? static_cast<unsigned char>(bytes[i + b]) : 0U);
        for (std::size_t d = 0; d < 4U; ++d) out += d <= count ? base64_digits[group >> (18U - 6U * d) & 63U] : '=';
    }
    return out;
}

inline bool from_base64(std::string_view text, std::string &out) {
    if (text.empty() || text.size() % 4U != 0U) return false;
    std::size_t padding = text.ends_with("==") ? 2U : text.ends_with('=') ? 1U : 0U;
    text.remove_suffix(padding);
    std::uint32_t group = 0;
    unsigned bits = 0;
    out.reserve(text.size());
    for (const char c : text) {
        const auto digit = base64_digits.find(c);
        if (digit == std::string_view::npos) return false;
        group = (group << 6U | static_cast<std::uint32_t>(digit)) & 0xFFFFFFU;
        bits += 6U;
        if (bits < 8U) continue;
        bits -= 8U;
        out.push_back(static_cast<char>(group >> bits & 0xFFU));
    }
    return true;
}

inline std::string to_hex(std::string_view bytes) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2U);
    for (const char c : bytes) {
        const auto byte = static_cast<unsigned char>(c);
        out.push_back(digits[byte >> 4U]);
        out.push_back(digits[byte & 15U]);
    }
    return out;
}

inline bool from_hex(std::string_view hex, std::string &out) {
    if (hex.size() % 2U != 0U) return false;
    std::string bytes;
    bytes.reserve(hex.size() / 2U);
    unsigned byte = 0;
    for (std::size_t i = 0; i < hex.size(); ++i) {
        const char c = hex[i];
        unsigned digit = 0;
        if (c >= '0' && c <= '9') digit = static_cast<unsigned>(c - '0');
        else if (c >= 'a' && c <= 'f') digit = static_cast<unsigned>(c - 'a') + 10U;
        else if (c >= 'A' && c <= 'F') digit = static_cast<unsigned>(c - 'A') + 10U;
        else return false;
        byte = (byte << 4U) | digit;
        if (i % 2U == 1U) {
            bytes.push_back(static_cast<char>(byte));
            byte = 0;
        }
    }
    out = std::move(bytes);
    return true;
}

// The byte at which the character with this index starts, or the end of s.
inline std::size_t offset(std::string_view s, std::int64_t index) {
    std::size_t pos = 0;
    for (; index > 0 && pos < s.size(); --index) pos += char_size(s, pos);
    return pos;
}

inline std::string left(std::string_view s, std::int64_t count) { return std::string(s.substr(0, offset(s, count))); }

inline std::string right(std::string_view s, std::int64_t count) {
    if (count <= 0) return {};
    return std::string(s.substr(offset(s, length(s) - count)));
}

// position starts at 1; a smaller one means the start.
inline std::string substr(std::string_view s, std::int64_t position) {
    return std::string(s.substr(offset(s, position <= 1 ? 0 : position - 1)));
}

inline std::string substr(std::string_view s, std::int64_t position, std::int64_t count) {
    s.remove_prefix(offset(s, position <= 1 ? 0 : position - 1));
    return left(s, count);
}

inline std::string reverse(std::string_view s) {
    std::string out(s.size(), '\0');
    for (std::size_t pos = 0; pos < s.size();) {
        const auto size = char_size(s, pos);
        std::copy_n(s.data() + pos, size, out.data() + (s.size() - pos - size));
        pos += size;
    }
    return out;
}

// The byte at which needle starts at or after pos, or npos. Stops with npos when
// the statement runs out of time; the caller's next limit check reports it.
inline std::size_t find(std::string_view s, std::string_view needle, std::size_t pos = 0) {
    if (needle.size() < 64U || s.size() < 65536U) return s.find(needle, pos);
    std::size_t compared = 0;
    while (pos < s.size() && needle.size() <= s.size() - pos) {
        const auto *hit = static_cast<const char *>(
            std::memchr(s.data() + pos, needle.front(), s.size() - pos - needle.size() + 1U));
        if (!hit) break;
        pos = static_cast<std::size_t>(hit - s.data());
        if (std::memcmp(hit, needle.data(), needle.size()) == 0) return pos;
        ++pos;
        if ((compared += needle.size()) > max_bytes) {
            compared = 0;
            if (statement_limits.must_stop()) break;
        }
    }
    return std::string_view::npos;
}

// Character position of needle, starting at 1, or 0.
inline std::int64_t position(std::string_view s, std::string_view needle) {
    const auto pos = find(s, needle);
    return pos == std::string_view::npos ? 0 : length(s.substr(0, pos)) + 1;
}

inline framework::Status append(std::string &out, std::string_view more) {
    if (more.size() > max_bytes || out.size() > max_bytes - more.size()) return too_long();
    out += more;
    return framework::Status::Ok();
}

inline framework::Status concat(std::string_view a, std::string_view b, std::string &out) {
    std::string built;
    if (a.size() <= max_bytes && b.size() <= max_bytes - a.size()) built.reserve(a.size() + b.size());
    auto status = append(built, a);
    if (status.ok()) status = append(built, b);
    if (status.ok()) out = std::move(built);
    return status;
}

inline framework::Status repeat(std::string_view s, std::int64_t count, std::string &out) {
    out.clear();
    if (count <= 0 || s.empty()) return framework::Status::Ok();
    if (static_cast<std::uint64_t>(count) > max_bytes / s.size()) return too_long();
    out.reserve(s.size() * static_cast<std::size_t>(count));
    for (std::int64_t i = 0; i < count; ++i) out += s;
    return framework::Status::Ok();
}

inline framework::Status replace(std::string_view s, std::string_view from, std::string_view to, std::string &out) {
    std::string built;
    std::size_t pos = 0;
    while (!from.empty()) {
        const auto hit = find(s, from, pos);
        if (hit == std::string_view::npos) break;
        auto status = append(built, s.substr(pos, hit - pos));
        if (status.ok()) status = append(built, to);
        if (!status.ok()) return status;
        pos = hit + from.size();
    }
    const auto status = append(built, s.substr(pos));
    if (status.ok()) out = std::move(built);
    return status;
}

inline framework::Status pad(std::string_view s, std::int64_t target, std::string_view fill, bool at_left, std::string &out) {
    const auto have = length(s);
    if (target <= have || fill.empty()) {
        out = target <= 0 ? std::string{} : left(s, target);
        return framework::Status::Ok();
    }
    const auto missing = target - have;
    const auto fill_length = length(fill);
    std::string extra;
    auto status = repeat(fill, missing / fill_length, extra);
    if (status.ok()) status = append(extra, left(fill, missing % fill_length));
    if (status.ok()) status = at_left ? concat(extra, s, out) : concat(s, extra, out);
    return status;
}

// Lower case for the letters of the Latin, Greek and Cyrillic blocks that have
// one counterpart of the same size in UTF-8. Other text stays as it is.
inline char32_t lower_letter(char32_t c) {
    if (c >= U'A' && c <= U'Z') return c + 32U;
    if ((c >= 0xC0U && c <= 0xDEU && c != 0xD7U) || (c >= 0x391U && c <= 0x3ABU && c != 0x3A2U) ||
        (c >= 0x410U && c <= 0x42FU)) {
        return c + 32U;
    }
    if (c >= 0x400U && c <= 0x40FU) return c + 80U;
    if (c == 0x386U) return 0x3ACU;
    if (c >= 0x388U && c <= 0x38AU) return c + 37U;
    if (c == 0x38CU) return 0x3CCU;
    if (c == 0x38EU || c == 0x38FU) return c + 63U;
    if (c == 0x178U) return 0xFFU;
    const bool even_upper = (c >= 0x100U && c <= 0x137U && c != 0x130U && c != 0x131U) || (c >= 0x14AU && c <= 0x177U) ||
                            (c >= 0x460U && c <= 0x481U) || (c >= 0x48AU && c <= 0x4BFU) || (c >= 0x4D0U && c <= 0x52FU);
    if (even_upper && c % 2U == 0U) return c + 1U;
    const bool odd_upper = (c >= 0x139U && c <= 0x148U) || (c >= 0x179U && c <= 0x17EU) || (c >= 0x4C1U && c <= 0x4CEU);
    if (odd_upper && c % 2U == 1U) return c + 1U;
    return c;
}

inline char32_t upper_letter(char32_t c) {
    if (c >= U'a' && c <= U'z') return c - 32U;
    if (c == 0x3C2U) return 0x3A3U; // Final sigma
    for (const char32_t step : {32U, 80U, 1U, 37U, 38U, 63U, 64U}) {
        if (c > step && lower_letter(c - step) == c) return c - step;
    }
    return c == 0xFFU ? 0x178U : c;
}

inline std::string change_case(std::string_view s, bool upper) {
    std::string out(s);
    for (std::size_t pos = 0; pos < s.size();) {
        const auto size = char_size(s, pos);
        const auto lead = static_cast<unsigned char>(s[pos]);
        if (size == 1U && lead < 0x80U) {
            out[pos] = static_cast<char>(upper ? upper_letter(lead) : lower_letter(lead));
        } else if (size == 2U) {
            const char32_t c = ((lead & 0x1FU) << 6U) | (static_cast<unsigned char>(s[pos + 1U]) & 0x3FU);
            const char32_t changed = upper ? upper_letter(c) : lower_letter(c);
            out[pos] = static_cast<char>(0xC0U | (changed >> 6U));
            out[pos + 1U] = static_cast<char>(0x80U | (changed & 0x3FU));
        }
        pos += size;
    }
    return out;
}

// LIKE: % matches any text and _ one character. Gives up when the statement runs
// out of time; the caller's next limit check reports it.
inline bool like(std::string_view s, std::string_view pattern) {
    std::size_t si = 0;
    std::size_t pi = 0;
    std::size_t star = std::string_view::npos;
    std::size_t star_si = 0;
    for (std::uint32_t steps = 1; si < s.size(); ++steps) {
        if ((steps & 0xFFFFFU) == 0U && statement_limits.must_stop()) return false;
        if (pi < pattern.size() && pattern[pi] == '%') {
            star = pi++;
            star_si = si;
        } else if (pi < pattern.size() && pattern[pi] == '_') {
            si += char_size(s, si);
            ++pi;
        } else if (pi < pattern.size() && pattern[pi] == s[si]) {
            ++si;
            ++pi;
        } else if (star != std::string_view::npos) {
            pi = star + 1U;
            star_si += char_size(s, star_si);
            si = star_si;
        } else {
            return false;
        }
    }
    while (pi < pattern.size() && pattern[pi] == '%') ++pi;
    return pi == pattern.size();
}

} // namespace ugarit::dbms::text
