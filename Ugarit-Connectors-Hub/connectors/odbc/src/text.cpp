#include "text.hpp"

#ifdef _WIN32
#include <windows.h>
#endif

namespace ugarit::odbc {
namespace {

bool word_character(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

bool space(char c) { return c == ' ' || (c >= '\t' && c <= '\r'); }

// The end of the quoted text or comment that starts at pos, or pos if there is none.
std::size_t skip_quoted(std::string_view sql, std::size_t pos) {
    const char c = sql[pos];
    if (c == '\'' || c == '"') {
        for (std::size_t i = pos + 1U; i < sql.size(); ++i) {
            if (sql[i] != c) continue;
            if (i + 1U < sql.size() && sql[i + 1U] == c) ++i;
            else return i + 1U;
        }
        return sql.size();
    }
    if (sql.substr(pos).starts_with("--")) {
        const auto end = sql.find_first_of("\r\n", pos);
        return end == std::string_view::npos ? sql.size() : end;
    }
    if (sql.substr(pos).starts_with("/*")) {
        const auto end = sql.find("*/", pos + 2U);
        return end == std::string_view::npos ? sql.size() : end + 2U;
    }
    return pos;
}

} // namespace

std::u16string to_utf16(std::string_view text) {
    std::u16string out;
    out.reserve(text.size());
    for (std::size_t i = 0; i < text.size();) {
        const auto first = static_cast<std::uint8_t>(text[i]);
        const std::size_t width = first < 0x80U ? 1U : first < 0xC2U ? 0U : first < 0xE0U ? 2U : first < 0xF0U ? 3U : first < 0xF5U ? 4U : 0U;
        std::uint32_t value = width == 1U ? first : first & (0x7FU >> width);
        bool valid = width != 0U && text.size() - i >= width;
        for (std::size_t k = 1; valid && k < width; ++k) {
            const auto next = static_cast<std::uint8_t>(text[i + k]);
            valid = (next & 0xC0U) == 0x80U;
            value = (value << 6U) | (next & 0x3FU);
        }
        valid = valid && !(width == 3U && value < 0x800U) && !(width == 4U && value < 0x10000U) && value <= 0x10FFFFU &&
                !(value >= 0xD800U && value <= 0xDFFFU);
        if (!valid) {
            out.push_back(u'\uFFFD');
            ++i;
            continue;
        }
        if (value >= 0x10000U) {
            out.push_back(static_cast<char16_t>(0xD7C0U + (value >> 10U)));
            out.push_back(static_cast<char16_t>(0xDC00U + (value & 0x3FFU)));
        } else {
            out.push_back(static_cast<char16_t>(value));
        }
        i += width;
    }
    return out;
}

std::string to_utf8(std::u16string_view text) {
    std::string out;
    out.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        std::uint32_t value = text[i];
        if (value >= 0xD800U && value <= 0xDFFFU) {
            const bool pair = value < 0xDC00U && i + 1U < text.size() && text[i + 1U] >= 0xDC00U && text[i + 1U] <= 0xDFFFU;
            value = pair ? 0x10000U + ((value - 0xD800U) << 10U) + (text[++i] - 0xDC00U) : 0xFFFDU;
        }
        if (value < 0x80U) {
            out.push_back(static_cast<char>(value));
            continue;
        }
        const unsigned tail = value < 0x800U ? 1U : value < 0x10000U ? 2U : 3U;
        const std::uint32_t lead = tail == 1U ? 0xC0U : tail == 2U ? 0xE0U : 0xF0U;
        out.push_back(static_cast<char>(lead | (value >> (6U * tail))));
        for (unsigned k = tail; k-- > 0U;) out.push_back(static_cast<char>(0x80U | ((value >> (6U * k)) & 0x3FU)));
    }
    return out;
}

#ifdef _WIN32
std::string to_narrow(std::string_view utf8) {
    const auto wide = to_utf16(utf8);
    if (wide.empty()) return {};
    const auto *data = reinterpret_cast<const wchar_t *>(wide.data());
    const int size = WideCharToMultiByte(CP_ACP, 0, data, static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<std::size_t>(size), '\0');
    (void)WideCharToMultiByte(CP_ACP, 0, data, static_cast<int>(wide.size()), out.data(), size, nullptr, nullptr);
    return out;
}

std::string from_narrow(std::string_view narrow) {
    if (narrow.empty()) return {};
    const int size = MultiByteToWideChar(CP_ACP, 0, narrow.data(), static_cast<int>(narrow.size()), nullptr, 0);
    std::u16string wide(static_cast<std::size_t>(size), u'\0');
    (void)MultiByteToWideChar(CP_ACP, 0, narrow.data(), static_cast<int>(narrow.size()), reinterpret_cast<wchar_t *>(wide.data()), size);
    return to_utf8(wide);
}
#else
std::string to_narrow(std::string_view utf8) { return std::string(utf8); }
std::string from_narrow(std::string_view narrow) { return std::string(narrow); }
#endif

std::string lower(std::string_view text) {
    std::string out(text);
    for (char &c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
    }
    return out;
}

bool like(std::string_view text, std::string_view pattern) {
    std::size_t t = 0, p = 0, star = std::string_view::npos, retry = 0;
    while (t < text.size()) {
        if (p < pattern.size() && pattern[p] == '%') {
            star = p++;
            retry = t;
            continue;
        }
        const bool escaped = p + 1U < pattern.size() && pattern[p] == '\\';
        if (p < pattern.size() && (escaped ? pattern[p + 1U] == text[t] : pattern[p] == '_' || pattern[p] == text[t])) {
            p += escaped ? 2U : 1U;
            ++t;
            continue;
        }
        if (star == std::string_view::npos) return false;
        p = star + 1U;
        t = ++retry;
    }
    while (p < pattern.size() && pattern[p] == '%') ++p;
    return p == pattern.size();
}

std::string quote_literal(std::string_view text) {
    std::string out = "'";
    for (const char c : text) out.append(c == '\'' ? 2U : 1U, c);
    return out + "'";
}

std::vector<std::size_t> parameter_positions(std::string_view sql) {
    std::vector<std::size_t> out;
    for (std::size_t i = 0; i < sql.size();) {
        if (const auto end = skip_quoted(sql, i); end != i) {
            i = end;
            continue;
        }
        if (sql[i] == '?') out.push_back(i);
        ++i;
    }
    return out;
}

std::string first_word(std::string_view sql, std::size_t *end) {
    std::size_t i = 0;
    while (i < sql.size()) {
        if (space(sql[i])) {
            ++i;
        } else if (const auto next = sql[i] == '-' || sql[i] == '/' ? skip_quoted(sql, i) : i; next != i) {
            i = next;
        } else {
            break;
        }
    }
    const auto start = i;
    while (i < sql.size() && word_character(sql[i])) ++i;
    if (end) *end = i;
    return lower(sql.substr(start, i - start));
}

std::string replace_escapes(std::string_view sql) {
    if (sql.find('{') == std::string_view::npos) return std::string(sql);
    std::string out;
    std::vector<std::size_t> calls; // Per open brace: where its CALL starts in out, or npos.
    for (std::size_t i = 0; i < sql.size();) {
        if (const auto end = skip_quoted(sql, i); end != i) {
            out.append(sql.substr(i, end - i));
            i = end;
        } else if (sql[i] == '{') {
            std::size_t k = i + 1U;
            while (k < sql.size() && (space(sql[k]) || sql[k] == '?' || sql[k] == '=')) ++k;
            const auto start = k;
            while (k < sql.size() && word_character(sql[k])) ++k;
            const auto word = lower(sql.substr(start, k - start));
            calls.push_back(word == "call" ? out.size() : std::string::npos);
            if (word == "call") out += "CALL ";
            else if (word == "escape") out += "ESCAPE ";
            i = k;
        } else if (sql[i] == '}' && !calls.empty()) {
            if (calls.back() != std::string::npos && out.find('(', calls.back()) == std::string::npos) out += "()";
            calls.pop_back();
            out += ' ';
            ++i;
        } else {
            out.push_back(sql[i++]);
        }
    }
    return out;
}

std::string to_hex(std::string_view bytes) {
    std::string out;
    out.reserve(bytes.size() * 2U);
    for (const char c : bytes) {
        const auto byte = static_cast<unsigned char>(c);
        out += "0123456789ABCDEF"[byte >> 4U];
        out += "0123456789ABCDEF"[byte & 15U];
    }
    return out;
}

} // namespace ugarit::odbc