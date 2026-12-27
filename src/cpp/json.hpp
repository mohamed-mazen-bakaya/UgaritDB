#pragma once

// JSON documents of SQL functions and of the REST interface

#include "ugarit/dbms/sql.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ugarit::dbms::json {

struct Node {
    enum class Kind { Null, Bool, Int, Double, String, Array, Object };

    Kind kind = Kind::Null;
    bool bval = false;
    std::int64_t ival = 0;
    double dval = 0.0;
    std::string sval;
    std::vector<Node> arr;
    std::vector<std::pair<std::string, std::shared_ptr<Node>>> obj;

    // The first member with this name, or null
    [[nodiscard]] const Node *member(std::string_view name) const;
};

[[nodiscard]] bool parse(std::string_view text, Node &out);

// A JSON string. Bytes that are not UTF-8 become U+FFFD.
[[nodiscard]] std::string quote(std::string_view text);

// Appends a value of SQL. Binary data is base64.
void add_value(std::string &out, const sql::Value &value, bool binary);

} // namespace ugarit::dbms::json
