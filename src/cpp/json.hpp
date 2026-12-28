#pragma once

// JSON documents of SQL functions and of the REST interface

#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/status.hpp"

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

    // sval has the digits of a number as they were written.

    // The first member with this name, or null
    [[nodiscard]] const Node *member(std::string_view name) const;
};

[[nodiscard]] bool parse(std::string_view text, Node &out);

[[nodiscard]] std::string write(const Node &node);

// For a column of type JSON: without spaces, and of members with the same name only the last one
[[nodiscard]] framework::Status normalize(std::string_view text, std::string &out);

// A path such as $.items[0].name, $."two words", $.list[last] or $.list[*]
struct Step {
    enum class Kind { Member, Index, FromEnd, AllMembers, AllItems };
    Kind kind = Kind::Member;
    std::string name{};
    std::size_t index = 0;
};
using Path = std::vector<Step>;
[[nodiscard]] framework::Status parse_path(std::string_view text, Path &out);
[[nodiscard]] std::vector<const Node *> find(const Node &root, const Path &path);
[[nodiscard]] inline bool one_value(const Path &path) {
    for (const auto &step : path) {
        if (step.kind == Step::Kind::AllMembers || step.kind == Step::Kind::AllItems) return false;
    }
    return true;
}
[[nodiscard]] sql::Value to_value(const Node *node); // Of a number, a text or a boolean. Arrays and objects are JSON.

// What the text of a value of SQL is in a document
enum class Content { Plain, Json, Number, Binary };
void add_value(std::string &out, const sql::Value &value, Content content);

// The functions of SQL that build, change and search documents
[[nodiscard]] bool is_function(std::string_view name);
[[nodiscard]] bool gives_json(std::string_view name);
[[nodiscard]] framework::ColumnType type_of(std::string_view name);
[[nodiscard]] framework::Status call(std::string_view name, const std::vector<sql::Value> &args, const std::vector<Content> &contents, sql::Value &out);

// A JSON string. Bytes that are not UTF-8 become U+FFFD.
[[nodiscard]] std::string quote(std::string_view text);

// Appends a value of SQL. Binary data is base64.
void add_value(std::string &out, const sql::Value &value, bool binary);

} // namespace ugarit::dbms::json
