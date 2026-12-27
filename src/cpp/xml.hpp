#pragma once

// XML, and XPath 1.0 to search in it.
// A document never loads anything: a DOCTYPE, with its entities and links to files, is an error.

#include "statement_context.hpp"
#include "ugarit/dbms/sql.hpp"

#include <cstdint>
#include <deque>
#include <memory>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace ugarit::dbms::xml {

struct Node {
    enum class Kind : std::uint8_t { Root, Element, Attribute, Text, Comment, Instruction };
    Kind kind = Kind::Root;
    std::uint32_t parent = 0;
    std::uint32_t next = 0;  // Sibling, or 0
    std::uint32_t before = 0; // Sibling, or 0
    std::uint32_t last = 0;  // The last node inside of this one, or itself
    std::uint32_t attributes = 0; // They follow their element.
    std::size_t begin = 0, end = 0; // In the text
    std::string_view name;   // As written, with its prefix
    std::string_view space;  // The address of its namespace
    std::string value;       // Not of a root or an element

    [[nodiscard]] std::string_view local() const { return name.substr(name.find(':') + 1U); }
};

// The nodes are in the order of the text, so a number says what comes first.
class Document {
public:
    // whole: exactly one element at the top. Otherwise texts and any number of elements.
    [[nodiscard]] framework::Status parse(std::string text, bool whole);
    [[nodiscard]] const std::vector<Node> &nodes() const { return nodes_; }
    [[nodiscard]] std::string value_of(std::uint32_t node) const;
    // The node as XML that stands alone, with the namespaces that it needs
    [[nodiscard]] std::string to_xml(std::uint32_t node) const;
    [[nodiscard]] std::size_t content_begin() const { return content_; } // Behind the XML declaration

private:
    friend class Reader;
    struct Space {
        std::uint32_t element = 0;
        std::string_view prefix;
        std::string_view address;
    };
    std::string text_;
    std::size_t content_ = 0;
    std::vector<Node> nodes_;
    std::vector<Space> spaces_;
    std::deque<std::string> decoded_; // Addresses with references
    MemoryHold held_;
};

using Nodes = std::vector<std::uint32_t>; // Sorted, each once
using Result = std::variant<Nodes, double, std::string, bool>;

struct Step;
class Path {
public:
    Path();
    ~Path();
    Path(Path &&) noexcept;
    Path &operator=(Path &&) noexcept;
    // Can begin with: declare namespace p = "address"; and declare default element namespace "address";
    [[nodiscard]] framework::Status parse(std::string_view text);
    [[nodiscard]] framework::Status run(const Document &document, std::uint32_t from, Result &out) const;

    struct Expression;

private:
    std::unique_ptr<Expression> root_;
};

[[nodiscard]] std::string to_text(const Document &document, const Result &result);
[[nodiscard]] double to_number(std::string_view text); // As XPath reads it
[[nodiscard]] std::string to_text(double number);
[[nodiscard]] bool to_bool(const Result &result);
[[nodiscard]] std::string to_xml(const Document &document, const Result &result);

[[nodiscard]] framework::Status check(const std::string &text, bool whole);
[[nodiscard]] bool is_name(std::string_view text, bool with_prefix);
[[nodiscard]] std::string name_of(std::string_view text); // Of a column: what a name cannot have becomes _x0020_
void escape(std::string_view text, bool attribute, std::string &out);

// ---- Functions of SQL ----
// xmlparse, xmlelement and the like, as the parser writes them. is_xml: the arguments that are XML already.
[[nodiscard]] bool is_function(std::string_view name);
[[nodiscard]] framework::ColumnType type_of(std::string_view name);
[[nodiscard]] bool gives_xml(std::string_view name);
[[nodiscard]] framework::Status call(std::string_view name, const std::vector<sql::Value> &args, const std::vector<std::string> &texts, const std::vector<bool> &is_xml, sql::Value &out);

} // namespace ugarit::dbms::xml
