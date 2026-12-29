#pragma once

// Statements with $1, $2 and so on in place of values

#include "statement_context.hpp"
#include "text_functions.hpp"
#include "ugarit/dbms/sql.hpp"

#include <array>
#include <charconv>
#include <cmath>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms {

inline std::string literal_text(const sql::Literal &literal) {
    if (std::holds_alternative<std::monostate>(literal.value)) return "NULL";
    if (const auto *b = std::get_if<bool>(&literal.value)) return *b ? "TRUE" : "FALSE";
    // The space keeps a minus sign in the template and a negative value
    // from forming a comment.
    if (const auto *i = std::get_if<std::int64_t>(&literal.value)) return (*i < 0 ? " " : "") + std::to_string(*i);
    if (const auto *d = std::get_if<double>(&literal.value)) {
        // The shortest text that reads back as the same DOUBLE.
        std::array<char, 32> digits{};
        const auto end = std::to_chars(digits.data(), digits.data() + digits.size(), *d).ptr;
        std::string number(digits.data(), end);
        if (number.find_first_of(".e") == std::string::npos) number += ".0";
        return (std::signbit(*d) ? " " : "") + number;
    }
    const auto &s = std::get<std::string>(literal.value);
    if (literal.binary) return "X'" + framework::text::to_hex(s) + "'";
    std::string out = "'";
    for (const char c : s) out.append(c == '\'' ? 2U : 1U, c);
    return out + "'";
}

// Puts values in the places of the parameters. A $ in a text, a quoted name or a comment stays.
inline framework::Status fill_parameters(std::string_view statement, const std::vector<sql::Literal> &values, std::string &out) {
    out.clear();
    for (std::size_t i = 0; i < statement.size();) {
        const char c = statement[i];
        std::size_t end = i + 1U;
        if (c == '\'' || c == '"') {
            // A doubled quote ends one quoted part and begins the next, which is the same here.
            end = statement.find(c, end);
            end = end == std::string_view::npos ? statement.size() : end + 1U;
        } else if (statement.substr(i).starts_with("--")) {
            end = std::min(statement.find_first_of("\r\n", i), statement.size());
        } else if (statement.substr(i).starts_with("/*")) {
            end = statement.find("*/", i + 2U);
            end = end == std::string_view::npos ? statement.size() : end + 2U;
        } else if (c == '$' && end < statement.size() && statement[end] >= '1' && statement[end] <= '9') {
            std::size_t number = 0;
            for (; end < statement.size() && statement[end] >= '0' && statement[end] <= '9'; ++end) {
                number = std::min<std::size_t>(number * 10U + static_cast<std::size_t>(statement[end] - '0'), 1'000'000U);
            }
            if (number > values.size()) {
                return framework::Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, "Missing parameter $" + std::to_string(number));
            }
            out += literal_text(values[number - 1U]);
            i = end;
            continue;
        }
        out += statement.substr(i, end - i);
        i = end;
    }
    return framework::Status::Ok();
}

} // namespace ugarit::dbms
