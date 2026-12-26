#include "driver.hpp"
#include "text.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstring>
#include <limits>

namespace ugarit::odbc {
namespace {

[[noreturn]] void refuse(const Column &column) {
    fail("07006", "Column " + column.name + " cannot be converted to the requested type");
}

std::string format_double(double value) {
    char text[64];
    const auto end = std::to_chars(text, text + sizeof(text), value);
    return {text, end.ptr};
}

std::string text_of(const Cell &cell) {
    if (const auto *text = std::get_if<std::string>(&cell)) return *text;
    if (const auto *flag = std::get_if<bool>(&cell)) return *flag ? "1" : "0";
    if (const auto *value = std::get_if<std::int64_t>(&cell)) return std::to_string(*value);
    return format_double(std::get<double>(cell));
}

std::string_view trim(std::string_view text) {
    while (!text.empty() && text.front() == ' ') text.remove_prefix(1);
    while (!text.empty() && text.back() == ' ') text.remove_suffix(1);
    return text;
}

double double_of(const Cell &cell) {
    if (const auto *value = std::get_if<double>(&cell)) return *value;
    if (const auto *value = std::get_if<std::int64_t>(&cell)) return static_cast<double>(*value);
    if (const auto *flag = std::get_if<bool>(&cell)) return *flag ? 1 : 0;
    const auto text = trim(std::get<std::string>(cell));
    double value = 0;
    const auto [end, code] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (code != std::errc{} || end != text.data() + text.size()) fail("22018", "The text is not a number");
    return value;
}

// The whole part, and whether a fraction was lost.
std::int64_t int_of(const Cell &cell, bool &lost) {
    if (const auto *value = std::get_if<std::int64_t>(&cell)) return *value;
    if (const auto *flag = std::get_if<bool>(&cell)) return *flag ? 1 : 0;
    if (const auto *source = std::get_if<std::string>(&cell)) {
        const auto text = trim(*source);
        std::int64_t value = 0;
        const auto [end, code] = std::from_chars(text.data(), text.data() + text.size(), value);
        const std::string_view rest(end, static_cast<std::size_t>(text.data() + text.size() - end));
        if (code == std::errc{} && (rest.empty() || (rest[0] == '.' && rest.find_first_not_of("0123456789", 1) == std::string_view::npos))) {
            lost = rest.find_first_not_of(".0") != std::string_view::npos;
            return value;
        }
        if (code == std::errc::result_out_of_range) fail("22003", "The number is out of range");
    }
    const double value = double_of(cell);
    if (!(value >= -9223372036854775808.0 && value < 9223372036854775808.0)) fail("22003", "The number is out of range");
    lost = value != std::trunc(value);
    return static_cast<std::int64_t>(value);
}

template <class T>
SQLRETURN put_integer(Handle &handle, const Cell &cell, SQLPOINTER data, SQLLEN *octets) {
    bool lost = false;
    const auto value = int_of(cell, lost);
    if constexpr (std::is_unsigned_v<T> && sizeof(T) == 8U) {
        if (value < 0) fail("22003", "The number is out of range");
    } else if (value < static_cast<std::int64_t>(std::numeric_limits<T>::min()) || value > static_cast<std::int64_t>(std::numeric_limits<T>::max())) {
        fail("22003", "The number is out of range");
    }
    const T out = static_cast<T>(value);
    if (data) std::memcpy(data, &out, sizeof(out));
    if (octets) *octets = sizeof(out);
    if (lost) handle.warn("01S07", "The fraction was cut off");
    return lost ? SQL_SUCCESS_WITH_INFO : SQL_SUCCESS;
}

template <class T>
SQLRETURN put(const T &value, SQLPOINTER data, SQLLEN *octets) {
    if (data) std::memcpy(data, &value, sizeof(value));
    if (octets) *octets = sizeof(value);
    return SQL_SUCCESS;
}

SQL_TIMESTAMP_STRUCT timestamp_of(const Cell &cell, const Column &column) {
    const auto *source = std::get_if<std::string>(&cell);
    if (!source) refuse(column);
    const auto text = trim(*source);
    SQL_TIMESTAMP_STRUCT out{};
    const auto part = [&](std::size_t at, std::size_t size, auto &value) {
        const char *end = text.data() + at + size;
        unsigned parsed = 0;
        const auto result = text.size() >= at + size ? std::from_chars(text.data() + at, end, parsed) : std::from_chars_result{nullptr, std::errc::invalid_argument};
        if (result.ec != std::errc{} || result.ptr != end) fail("22018", "The text is not a date");
        value = static_cast<std::remove_reference_t<decltype(value)>>(parsed);
    };
    part(0, 4, out.year);
    part(5, 2, out.month);
    part(8, 2, out.day);
    if (text[4] != '-' || text[7] != '-' || out.month < 1 || out.month > 12 || out.day < 1 || out.day > 31) fail("22018", "The text is not a date");
    if (text.size() > 10U) {
        part(11, 2, out.hour);
        part(14, 2, out.minute);
        part(17, 2, out.second);
        if (text.size() > 20U && text[19] == '.') {
            SQLUINTEGER unit = 100000000U;
            for (std::size_t i = 20; i < text.size() && text[i] >= '0' && text[i] <= '9' && unit != 0U; ++i, unit /= 10U)
                out.fraction += static_cast<SQLUINTEGER>(text[i] - '0') * unit;
        }
    }
    return out;
}

SQL_NUMERIC_STRUCT numeric_of(const Cell &cell, const Binding *binding, bool &lost) {
    std::string text(trim(text_of(cell)));
    if (text.find_first_of("eE") != std::string::npos) {
        char fixed[400];
        const auto end = std::to_chars(fixed, fixed + sizeof(fixed), double_of(cell), std::chars_format::fixed);
        text.assign(fixed, end.ptr);
    }
    SQL_NUMERIC_STRUCT out{};
    out.sign = text.starts_with('-') ? 0 : 1;
    const auto dot = text.find('.');
    const int digits = dot == std::string::npos ? 0 : static_cast<int>(text.size() - dot - 1U);
    const int scale = binding && binding->scale != 0 ? binding->scale : digits;
    out.precision = static_cast<SQLCHAR>(binding && binding->precision != 0 ? binding->precision : 38);
    out.scale = static_cast<SQLSCHAR>(scale);
    const auto append = [&](unsigned digit) {
        unsigned carry = digit;
        for (auto &byte : out.val) {
            const unsigned value = byte * 10U + carry;
            byte = static_cast<SQLCHAR>(value & 0xFFU);
            carry = value >> 8U;
        }
        if (carry != 0U) fail("22003", "The number is out of range");
    };
    int seen = 0;
    bool fraction = false;
    for (const char c : text) {
        if (c == '-' || c == '+') continue;
        if (c == '.') { fraction = true; continue; }
        if (c < '0' || c > '9') fail("22018", "The text is not a number");
        if (fraction && seen++ >= scale) { lost = lost || c != '0'; continue; }
        append(static_cast<unsigned>(c - '0'));
    }
    for (; seen < scale; ++seen) append(0);
    return out;
}

// Text of the program's kind, in parts if it does not fit.
template <class Text>
SQLRETURN put_text(Handle &handle, const Text &text, SQLPOINTER data, SQLLEN size, SQLLEN *octets, std::size_t *read, bool terminate) {
    using Char = typename Text::value_type;
    const std::size_t from = read ? *read : 0U;
    const std::size_t left = text.size() - std::min(from, text.size());
    if (octets) *octets = static_cast<SQLLEN>(left * sizeof(Char));
    const std::size_t room = data && size > 0 ? static_cast<std::size_t>(size) / sizeof(Char) : 0U;
    const std::size_t extra = terminate ? 1U : 0U;
    const std::size_t count = room > extra ? std::min(left, room - extra) : 0U;
    if (data && room >= extra && room != 0U) {
        if (count != 0U) std::memcpy(data, text.data() + from, count * sizeof(Char));
        if (terminate) {
            const Char end{};
            std::memcpy(static_cast<char *>(data) + count * sizeof(Char), &end, sizeof(end));
        }
    }
    if (read) *read = from + count;
    if (count == left && (room >= extra || !data)) return SQL_SUCCESS;
    handle.warn("01004", "The value was cut off");
    return SQL_SUCCESS_WITH_INFO;
}

SQLSMALLINT default_type(SQLSMALLINT sql_type) {
    switch (sql_type) {
    case SQL_BIT: return SQL_C_BIT;
    case SQL_SMALLINT: return SQL_C_SSHORT;
    case SQL_INTEGER: return SQL_C_SLONG;
    case SQL_BIGINT: return SQL_C_SBIGINT;
    case SQL_DOUBLE: return SQL_C_DOUBLE;
    case SQL_TYPE_DATE: return SQL_C_TYPE_DATE;
    case SQL_TYPE_TIMESTAMP: return SQL_C_TYPE_TIMESTAMP;
    case SQL_DECIMAL: return SQL_C_CHAR;
    case SQL_LONGVARBINARY: return SQL_C_BINARY;
    default: return SQL_C_WCHAR;
    }
}

} // namespace

SQLRETURN store(Handle &handle, const Cell &cell, const Column &column, SQLSMALLINT c_type, SQLPOINTER data, SQLLEN size,
                SQLLEN *indicator, SQLLEN *octets, std::size_t *read, const Binding *numeric) {
    if (std::holds_alternative<std::monostate>(cell)) {
        if (!indicator) fail("22002", "Column " + column.name + " is NULL, and no indicator was given");
        *indicator = SQL_NULL_DATA;
        return SQL_SUCCESS;
    }
    if (indicator && indicator != octets) *indicator = 0;
    if (c_type == SQL_C_DEFAULT) c_type = default_type(column.type);
    bool lost = false;
    const auto shown = [&] { return column.type == SQL_LONGVARBINARY ? to_hex(text_of(cell)) : text_of(cell); };
    switch (c_type) {
    case SQL_C_CHAR: return put_text(handle, to_narrow(shown()), data, size, octets, read, true);
    case SQL_C_WCHAR: return put_text(handle, to_utf16(shown()), data, size, octets, read, true);
    case SQL_C_BINARY: {
        const auto *text = std::get_if<std::string>(&cell);
        if (!text) refuse(column);
        return put_text(handle, *text, data, size, octets, read, false);
    }
    case SQL_C_BIT: {
        const double value = double_of(cell);
        if (value < 0 || value >= 2) fail("22003", "The number is out of range");
        if (value != 0 && value != 1) handle.warn("01S07", "The fraction was cut off");
        (void)put(static_cast<SQLCHAR>(value >= 1 ? 1 : 0), data, octets);
        return value != 0 && value != 1 ? SQL_SUCCESS_WITH_INFO : SQL_SUCCESS;
    }
    case SQL_C_TINYINT: case SQL_C_STINYINT: return put_integer<signed char>(handle, cell, data, octets);
    case SQL_C_UTINYINT: return put_integer<unsigned char>(handle, cell, data, octets);
    case SQL_C_SHORT: case SQL_C_SSHORT: return put_integer<std::int16_t>(handle, cell, data, octets);
    case SQL_C_USHORT: return put_integer<std::uint16_t>(handle, cell, data, octets);
    case SQL_C_LONG: case SQL_C_SLONG: return put_integer<std::int32_t>(handle, cell, data, octets);
    case SQL_C_ULONG: return put_integer<std::uint32_t>(handle, cell, data, octets);
    case SQL_C_SBIGINT: return put_integer<std::int64_t>(handle, cell, data, octets);
    case SQL_C_UBIGINT: return put_integer<std::uint64_t>(handle, cell, data, octets);
    case SQL_C_DOUBLE: return put(double_of(cell), data, octets);
    case SQL_C_FLOAT: {
        const double value = double_of(cell);
        if (std::fabs(value) > static_cast<double>(std::numeric_limits<float>::max())) fail("22003", "The number is out of range");
        return put(static_cast<float>(value), data, octets);
    }
    case SQL_C_NUMERIC: {
        const auto value = numeric_of(cell, numeric, lost);
        (void)put(value, data, octets);
        if (lost) handle.warn("01S07", "The fraction was cut off");
        return lost ? SQL_SUCCESS_WITH_INFO : SQL_SUCCESS;
    }
    case SQL_C_DATE: case SQL_C_TYPE_DATE: {
        const auto value = timestamp_of(cell, column);
        return put(SQL_DATE_STRUCT{value.year, value.month, value.day}, data, octets);
    }
    case SQL_C_TIME: case SQL_C_TYPE_TIME: {
        const auto value = timestamp_of(cell, column);
        return put(SQL_TIME_STRUCT{value.hour, value.minute, value.second}, data, octets);
    }
    case SQL_C_TIMESTAMP: case SQL_C_TYPE_TIMESTAMP: return put(timestamp_of(cell, column), data, octets);
    default: refuse(column);
    }
}

} // namespace ugarit::odbc