#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::odbc {

// Text inside the driver is UTF-8. Malformed input becomes U+FFFD.
std::u16string to_utf16(std::string_view text);
std::string to_utf8(std::u16string_view text);

// Text of SQL_C_CHAR: the ANSI code page on Windows, UTF-8 elsewhere.
std::string to_narrow(std::string_view utf8);
std::string from_narrow(std::string_view narrow);

std::string lower(std::string_view text);
bool like(std::string_view text, std::string_view pattern); // % _ and backslash as escape
std::string quote_literal(std::string_view text);

// Replaces ODBC escapes such as {d '...'}, {fn ...} and {call ...}.
std::string replace_escapes(std::string_view sql);

// Positions of the ? parameters, without those in text, names and comments.
std::vector<std::size_t> parameter_positions(std::string_view sql);

// The first word of a statement in lower case, after comments.
std::string first_word(std::string_view sql, std::size_t *end = nullptr);


std::string to_hex(std::string_view bytes); // As 00FF

} // namespace ugarit::odbc