#include "xml.hpp"

#include "text_functions.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <functional>
#include <limits>
#include <optional>
#include <unordered_map>
#include <unordered_set>

namespace ugarit::dbms::xml {
namespace {

using framework::ColumnType;
using framework::Status;
using sql::Value;

constexpr std::size_t max_depth = 1000U; // Of elements in elements
constexpr std::size_t max_nesting = 200U; // Of an XPath expression
constexpr std::string_view xml_space = "http://www.w3.org/XML/1998/namespace";
constexpr std::string_view xmlns_space = "http://www.w3.org/2000/xmlns/";

Status invalid(std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, std::move(message)); }

bool is_space(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }

// The character at a place of valid UTF-8, and its length
char32_t character_at(std::string_view text, std::size_t at, std::size_t &length) {
    const auto byte = [&](std::size_t i) { return static_cast<unsigned char>(text[at + i]); };
    const auto first = byte(0);
    length = first < 0x80U ? 1U : first < 0xE0U ? 2U : first < 0xF0U ? 3U : 4U;
    char32_t out = length == 1U ? first : first & (0xFFU >> (length + 1U));
    for (std::size_t i = 1; i < length; ++i) out = (out << 6U) | (byte(i) & 0x3FU);
    return out;
}

void append(char32_t c, std::string &out) {
    if (c < 0x80U) {
        out += static_cast<char>(c);
    } else if (c < 0x800U) {
        out += static_cast<char>(0xC0U | (c >> 6U));
        out += static_cast<char>(0x80U | (c & 0x3FU));
    } else if (c < 0x10000U) {
        out += static_cast<char>(0xE0U | (c >> 12U));
        out += static_cast<char>(0x80U | ((c >> 6U) & 0x3FU));
        out += static_cast<char>(0x80U | (c & 0x3FU));
    } else {
        out += static_cast<char>(0xF0U | (c >> 18U));
        out += static_cast<char>(0x80U | ((c >> 12U) & 0x3FU));
        out += static_cast<char>(0x80U | ((c >> 6U) & 0x3FU));
        out += static_cast<char>(0x80U | (c & 0x3FU));
    }
}

bool is_character(char32_t c) {
    return c == 0x9U || c == 0xAU || c == 0xDU || (c >= 0x20U && c <= 0xD7FFU) || (c >= 0xE000U && c <= 0xFFFDU) || (c >= 0x10000U && c <= 0x10FFFFU);
}

bool starts_name(char32_t c) {
    if (c < 0x80U) return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
    static constexpr std::array<std::pair<char32_t, char32_t>, 13> ranges{{{0xC0, 0xD6}, {0xD8, 0xF6}, {0xF8, 0x2FF}, {0x370, 0x37D}, {0x37F, 0x1FFF}, {0x200C, 0x200D}, {0x2070, 0x218F},
                                                                         {0x2C00, 0x2FEF}, {0x3001, 0xD7FF}, {0xF900, 0xFDCF}, {0xFDF0, 0xFFFD}, {0x10000, 0xEFFFF}, {0, 0}}};
    return std::any_of(ranges.begin(), ranges.end(), [&](const auto &range) { return c >= range.first && c <= range.second; });
}

bool in_name(char32_t c) {
    return starts_name(c) || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == 0xB7U || (c >= 0x300U && c <= 0x36FU) || (c >= 0x203FU && c <= 0x2040U);
}

// The length of the name without a colon that begins there, or 0
std::size_t name_length(std::string_view text, std::size_t at) {
    std::size_t length = 0, here = at;
    while (here < text.size()) {
        const auto c = character_at(text, here, length);
        if (here == at ? !starts_name(c) : !in_name(c)) break;
        here += length;
    }
    return here - at;
}

bool only_characters(std::string_view text) {
    if (!framework::text::valid_utf8(text)) return false;
    for (std::size_t i = 0, length = 0; i < text.size(); i += length) {
        if (!is_character(character_at(text, i, length))) return false;
    }
    return true;
}

bool only_space(std::string_view text) { return std::all_of(text.begin(), text.end(), is_space); }

} // namespace

bool is_name(std::string_view text, bool with_prefix) {
    if (!framework::text::valid_utf8(text)) return false;
    const auto first = name_length(text, 0);
    if (first == 0U || first == text.size()) return first != 0U;
    return with_prefix && text[first] == ':' && first + 1U < text.size() && name_length(text, first + 1U) == text.size() - first - 1U;
}

std::string name_of(std::string_view text) {
    std::string out;
    const auto code = [&](char32_t c) {
        static constexpr char digits[] = "0123456789ABCDEF";
        out += "_x";
        for (int shift = c > 0xFFFFU ? 20 : 12; shift >= 0; shift -= 4) out += digits[(c >> static_cast<unsigned>(shift)) & 15U];
        out += '_';
    };
    for (std::size_t i = 0, length = 0; i < text.size(); i += length) {
        const auto c = character_at(text, i, length);
        const bool looks_coded = c == '_' && text.substr(i).starts_with("_x");
        if ((i == 0U ? starts_name(c) : in_name(c)) && !looks_coded) out.append(text.substr(i, length));
        else code(c);
    }
    return out;
}

void escape(std::string_view text, bool attribute, std::string &out) {
    for (const char c : text) {
        switch (c) {
        case '&': out += "&amp;"; break;
        case '<': out += "&lt;"; break;
        case '>': out += "&gt;"; break;
        case '\r': out += "&#13;"; break;
        case '"': out += attribute ? "&quot;" : "\""; break;
        case '\n': out += attribute ? "&#10;" : "\n"; break;
        case '\t': out += attribute ? "&#9;" : "\t"; break;
        default: out += c;
        }
    }
}

// ---- Reading -----------------------------------------------------------

class Reader {
public:
    explicit Reader(Document &out) : d_(out), text_(out.text_) {}

    Status run(bool whole) {
        if (text_.size() > std::numeric_limits<std::uint32_t>::max() / 2U) return invalid("The XML is too large");
        if (!framework::text::valid_utf8(text_)) return invalid("XML must be UTF-8 text");
        if (text_.starts_with("\xEF\xBB\xBF")) at_ = 3U;
        if (rest().starts_with("<?xml") && text_.size() > at_ + 5U && is_space(text_[at_ + 5U])) {
            const auto end = text_.find("?>", at_);
            if (end == std::string_view::npos) return wrong("The XML declaration has no end");
            const auto declaration = text_.substr(at_ + 5U, end - at_ - 5U);
            if (declaration.find("version") == std::string_view::npos || declaration.find('<') != std::string_view::npos) return wrong("The XML declaration is not valid");
            at_ = end + 2U;
        }
        d_.content_ = at_;
        d_.nodes_.emplace_back().end = text_.size();
        open_.push_back({0U, 0U, 0U});
        while (at_ < text_.size()) {
            const auto status = text_[at_] == '<' ? markup() : characters();
            if (!status.ok()) return status;
        }
        if (open_.size() != 1U) return wrong("The element " + std::string(d_.nodes_[open_.back().node].name) + " has no end");
        d_.nodes_[0].last = static_cast<std::uint32_t>(d_.nodes_.size() - 1U);
        if (whole) {
            std::size_t elements = 0;
            for (auto n = d_.nodes_.size() > 1U ? 1U : 0U; n != 0U; n = d_.nodes_[n].next) {
                const auto &node = d_.nodes_[n];
                elements += node.kind == Node::Kind::Element ? 1U : 0U;
                if (node.kind == Node::Kind::Text && !only_space(node.value)) return invalid("An XML document has no text outside of its element");
            }
            if (elements != 1U) return invalid("An XML document has exactly one element at the top");
        }
        return d_.held_.add(uncounted_ + d_.nodes_.capacity() * sizeof(Node) - counted_nodes_ * sizeof(Node));
    }

private:
    struct Open {
        std::uint32_t node = 0;
        std::uint32_t last_child = 0;
        std::size_t spaces = 0; // Declared before it
    };

    [[nodiscard]] std::string_view rest() const { return text_.substr(at_); }
    Status wrong(std::string message) const { return invalid(std::move(message) + ", at byte " + std::to_string(at_ + 1U) + " of the XML"); }

    Status add(Node::Kind kind, std::size_t begin, std::uint32_t &number) {
        number = static_cast<std::uint32_t>(d_.nodes_.size());
        auto &node = d_.nodes_.emplace_back();
        node.kind = kind;
        node.begin = begin;
        node.parent = open_.back().node;
        node.last = number;
        if (kind != Node::Kind::Attribute) {
            node.before = open_.back().last_child;
            if (node.before != 0U) d_.nodes_[node.before].next = number;
            open_.back().last_child = number;
        }
        constexpr std::size_t step = 1024U;
        if (d_.nodes_.size() - counted_nodes_ < step) return Status::Ok();
        counted_nodes_ += step;
        return d_.held_.add(step * sizeof(Node) + std::exchange(uncounted_, 0U));
    }

    // Takes the text up to end, with its references replaced
    Status decode(std::size_t end, bool attribute, std::string &out) {
        while (at_ < end) {
            const char c = text_[at_];
            if (c == '&') {
                const auto close = text_.find(';', at_);
                if (close == std::string_view::npos || close >= end) return wrong("& must be written as &amp;");
                const auto name = text_.substr(at_ + 1U, close - at_ - 1U);
                if (name == "lt") out += '<';
                else if (name == "gt") out += '>';
                else if (name == "amp") out += '&';
                else if (name == "quot") out += '"';
                else if (name == "apos") out += '\'';
                else if (name.starts_with('#')) {
                    const bool hex = name.starts_with("#x");
                    const auto digits = name.substr(hex ? 2U : 1U);
                    std::uint32_t code = 0;
                    const auto read = std::from_chars(digits.data(), digits.data() + digits.size(), code, hex ? 16 : 10);
                    if (read.ec != std::errc{} || read.ptr != digits.data() + digits.size() || !is_character(code)) return wrong("Not a character: &" + std::string(name.substr(0, 20)) + ";");
                    append(code, out);
                } else {
                    return wrong("Unknown entity &" + std::string(name.substr(0, 40)) + ";. XML here has no DOCTYPE that could define it");
                }
                at_ = close + 1U;
                continue;
            }
            if (attribute && c == '<') return wrong("< in an attribute must be written as &lt;");
            std::size_t length = 0;
            if (!is_character(character_at(text_, at_, length))) return wrong("A control character cannot be in XML");
            if (c == '\r') { // A line ends with one \n.
                if (at_ + 1U >= text_.size() || text_[at_ + 1U] != '\n') out += attribute ? ' ' : '\n';
            } else if (attribute && is_space(c)) out += ' ';
            else out.append(text_.substr(at_, length));
            at_ += length;
        }
        return Status::Ok();
    }

    // Text and CDATA next to each other are one node.
    Status characters(bool cdata = false) {
        const auto begin = at_;
        std::uint32_t number = open_.back().last_child;
        auto status = Status::Ok();
        if (number == 0U || d_.nodes_[number].kind != Node::Kind::Text) status = add(Node::Kind::Text, begin, number);
        if (!status.ok()) return status;
        auto &node = d_.nodes_[number];
        const auto size = node.value.size();
        if (cdata) {
            const auto end = text_.find("]]>", at_ + 9U);
            if (end == std::string_view::npos) return wrong("CDATA has no end");
            const auto data = text_.substr(at_ + 9U, end - at_ - 9U);
            if (!only_characters(data)) return wrong("A control character cannot be in XML");
            for (std::size_t i = 0; i < data.size(); ++i) {
                if (data[i] != '\r') node.value += data[i];
                else if (i + 1U == data.size() || data[i + 1U] != '\n') node.value += '\n';
            }
            at_ = end + 3U;
        } else {
            const auto end = std::min(text_.find('<', at_), text_.size());
            if (text_.substr(at_, end - at_).find("]]>") != std::string_view::npos) return wrong("]]> in a text must be written as ]]&gt;");
            status = decode(end, false, node.value);
            if (!status.ok()) return status;
        }
        node.end = at_;
        uncounted_ += node.value.size() - size;
        return Status::Ok();
    }

    Status markup() {
        const auto begin = at_;
        std::uint32_t number = 0;
        if (rest().starts_with("<!--")) {
            const auto end = text_.find("--", at_ + 4U);
            if (end == std::string_view::npos || !text_.substr(end).starts_with("-->")) return wrong("A comment ends with --> and has no -- before");
            const auto comment = text_.substr(at_ + 4U, end - at_ - 4U);
            if (!only_characters(comment)) return wrong("A control character cannot be in XML");
            const auto status = add(Node::Kind::Comment, begin, number);
            if (!status.ok()) return status;
            at_ = end + 3U;
            d_.nodes_[number].value = comment;
            uncounted_ += comment.size();
            d_.nodes_[number].end = at_;
            return status;
        }
        if (rest().starts_with("<![CDATA[")) return open_.size() == 1U ? wrong("CDATA is only possible inside of an element") : characters(true);
        if (rest().starts_with("<!")) return wrong("XML with a DOCTYPE is not accepted, because it can load files and grow without end");
        if (rest().starts_with("<?")) {
            const auto length = name_length(text_, at_ + 2U);
            const auto end = text_.find("?>", at_ + 2U);
            const auto name = text_.substr(at_ + 2U, length);
            const bool reserved = name.size() == 3U && (name[0] | 0x20) == 'x' && (name[1] | 0x20) == 'm' && (name[2] | 0x20) == 'l';
            if (length == 0U || end == std::string_view::npos || reserved) return wrong("Not a processing instruction");
            auto data = text_.substr(at_ + 2U + length, end - at_ - 2U - length);
            if ((!data.empty() && !is_space(data[0])) || !only_characters(data)) return wrong("Not a processing instruction");
            while (!data.empty() && is_space(data[0])) data.remove_prefix(1);
            const auto status = add(Node::Kind::Instruction, begin, number);
            if (!status.ok()) return status;
            at_ = end + 2U;
            d_.nodes_[number].name = name;
            d_.nodes_[number].value = data;
            uncounted_ += data.size();
            d_.nodes_[number].end = at_;
            return status;
        }
        if (rest().starts_with("</")) return close();
        return element();
    }

    bool name(std::string_view &out) {
        auto length = name_length(text_, at_);
        if (length != 0U && at_ + length < text_.size() && text_[at_ + length] == ':') {
            const auto second = name_length(text_, at_ + length + 1U);
            length = second == 0U ? 0U : length + 1U + second;
        }
        out = text_.substr(at_, length);
        at_ += length;
        return length != 0U;
    }
    void skip() {
        while (at_ < text_.size() && is_space(text_[at_])) ++at_;
    }

    void finish(const Open &open) {
        d_.nodes_[open.node].end = at_;
        d_.nodes_[open.node].last = static_cast<std::uint32_t>(d_.nodes_.size() - 1U);
        while (known_.size() > open.spaces) {
            known_of_[d_.spaces_[known_.back()].prefix].pop_back();
            known_.pop_back();
        }
    }

    Status close() {
        at_ += 2U;
        std::string_view found;
        const auto open = open_.back();
        if (!name(found) || open_.size() == 1U || d_.nodes_[open.node].name != found) {
            return wrong("</" + std::string(found.substr(0, 60)) + "> ends no element that is open here");
        }
        skip();
        if (!rest().starts_with('>')) return wrong("> is missing");
        ++at_;
        finish(open);
        open_.pop_back();
        return Status::Ok();
    }

    Status resolve(std::string_view name, bool element, std::string_view &space) const {
        const auto colon = name.find(':');
        const auto prefix = colon == std::string_view::npos ? std::string_view{} : name.substr(0, colon);
        if (prefix == "xml") {
            space = xml_space;
            return Status::Ok();
        }
        if (prefix.empty() && !element) return Status::Ok();
        const auto found = known_of_.find(prefix);
        if (found != known_of_.end() && !found->second.empty()) space = d_.spaces_[found->second.back()].address;
        else if (!prefix.empty()) return wrong("The prefix " + std::string(prefix.substr(0, 60)) + " has no namespace");
        return Status::Ok();
    }

    Status element() {
        const auto begin = at_++;
        std::string_view tag;
        if (!name(tag)) return wrong("Not the beginning of an element");
        if (open_.size() > max_depth) return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, framework::StatusDetail::NONE, "XML has more than " + std::to_string(max_depth) + " elements in each other");
        std::uint32_t number = 0;
        auto status = add(Node::Kind::Element, begin, number);
        if (!status.ok()) return status;
        d_.nodes_[number].name = tag;
        open_.push_back({number, 0U, known_.size()});
        for (;;) {
            const auto before = at_;
            skip();
            if (rest().starts_with('>') || rest().starts_with("/>")) break;
            std::string_view attribute;
            if (before == at_ || !name(attribute)) return wrong("Not an attribute, > or />");
            skip();
            if (!rest().starts_with('=')) return wrong("An attribute needs a value");
            ++at_;
            skip();
            const char quote = at_ < text_.size() ? text_[at_] : '\0';
            if (quote != '"' && quote != '\'') return wrong("The value of an attribute needs quotes");
            const auto end = text_.find(quote, ++at_);
            if (end == std::string_view::npos) return wrong("The value of an attribute has no end");
            std::string value;
            const auto value_begin = at_;
            status = decode(end, true, value);
            if (!status.ok()) return status;
            ++at_;
            uncounted_ += value.size();
            if (attribute == "xmlns" || attribute.starts_with("xmlns:")) {
                const auto prefix = attribute == "xmlns" ? std::string_view{} : attribute.substr(6U);
                if (prefix == "xmlns" || value == xmlns_space || (prefix == "xml") != (value == xml_space) || (value.empty() && !prefix.empty())) {
                    return wrong("Not a valid namespace");
                }
                const auto raw = text_.substr(value_begin, end - value_begin);
                const auto address = raw == value ? raw : std::string_view(d_.decoded_.emplace_back(std::move(value)));
                auto &known = known_of_[prefix];
                if (!known.empty() && d_.spaces_[known.back()].element == number) return wrong("An attribute is there twice");
                known.push_back(static_cast<std::uint32_t>(d_.spaces_.size()));
                known_.push_back(known.back());
                d_.spaces_.push_back({number, prefix, address});
                uncounted_ += sizeof(Document::Space) + 100U;
                continue;
            }
            std::uint32_t place = 0;
            status = add(Node::Kind::Attribute, before, place);
            if (!status.ok()) return status;
            d_.nodes_[place].name = attribute;
            d_.nodes_[place].value = std::move(value);
            ++d_.nodes_[number].attributes;
        }
        auto &nodes = d_.nodes_;
        status = resolve(tag, true, nodes[number].space);
        std::vector<std::pair<std::string_view, std::string_view>> names;
        for (std::uint32_t i = number + 1U; i <= number + nodes[number].attributes && status.ok(); ++i) {
            status = resolve(nodes[i].name, false, nodes[i].space);
            names.emplace_back(nodes[i].space, nodes[i].local());
        }
        if (!status.ok()) return status;
        std::sort(names.begin(), names.end());
        if (std::adjacent_find(names.begin(), names.end()) != names.end()) return wrong("An attribute is there twice");
        if (rest().starts_with('>')) {
            ++at_;
            return status;
        }
        at_ += 2U;
        finish(open_.back());
        open_.pop_back();
        return status;
    }

    Document &d_;
    std::string_view text_;
    std::size_t at_ = 0;
    std::vector<Open> open_;
    std::vector<std::uint32_t> known_; // Namespaces of the open elements
    std::unordered_map<std::string_view, std::vector<std::uint32_t>> known_of_;
    std::size_t counted_nodes_ = 0, uncounted_ = 0;
};

Status Document::parse(std::string text, bool whole) {
    const auto status = held_.add(text.size());
    if (!status.ok()) return status;
    text_ = std::move(text);
    return Reader(*this).run(whole);
}

std::string Document::value_of(std::uint32_t node) const {
    const auto &from = nodes_[node];
    if (from.kind != Node::Kind::Root && from.kind != Node::Kind::Element) return from.value;
    std::string out;
    for (auto i = node + 1U; i <= from.last; ++i) {
        if (nodes_[i].kind == Node::Kind::Text) out += nodes_[i].value;
    }
    return out;
}

std::string Document::to_xml(std::uint32_t node) const {
    const auto &from = nodes_[node];
    if (from.kind == Node::Kind::Root) return text_.substr(content_);
    if (from.kind == Node::Kind::Attribute) {
        std::string out;
        escape(from.value, false, out);
        return out;
    }
    auto out = text_.substr(from.begin, from.end - from.begin);
    if (from.kind != Node::Kind::Element) return out;
    std::string added;
    std::unordered_set<std::string_view> seen;
    for (auto element = node;; element = nodes_[element].parent) {
        for (auto space = std::lower_bound(spaces_.begin(), spaces_.end(), element, [](const Space &a, std::uint32_t b) { return a.element < b; });
             space != spaces_.end() && space->element == element; ++space) {
            if (!seen.insert(space->prefix).second || element == node || space->address.empty()) continue;
            added += space->prefix.empty() ? " xmlns=\"" : " xmlns:" + std::string(space->prefix) + "=\"";
            escape(space->address, true, added);
            added += '"';
        }
        if (element == 0U) break;
    }
    return out.insert(1U + from.name.size(), added);
}

Status check(const std::string &text, bool whole) {
    Document document;
    return document.parse(text, whole);
}

// ---- XPath -------------------------------------------------------------

enum class Axis { Child, Descendant, DescendantOrSelf, Self, Parent, Ancestor, AncestorOrSelf, Following, FollowingSibling, Preceding, PrecedingSibling, Attribute };
enum class Test { Name, AnyName, AnyLocal, Node, Text, Comment, Instruction };

struct Path::Expression {
    enum class Kind { Or, And, Equal, NotEqual, Less, LessEqual, Greater, GreaterEqual, Add, Subtract, Multiply, Divide, Modulo, Negate, Union, Number, String, Function, Path };
    Kind kind = Kind::Number;
    double number = 0.0;
    std::string text;
    std::vector<std::unique_ptr<Expression>> args;
    // Of a path: it begins with args, with the root, or where the context is.
    bool absolute = false;
    std::vector<std::unique_ptr<Expression>> filters; // Of args
    std::vector<Step> steps;
};

struct Step {
    Axis axis = Axis::Child;
    Test test = Test::Name;
    std::string space, local;
    std::vector<std::unique_ptr<Path::Expression>> filters;
};

namespace {

using Expression = Path::Expression;
using Pointer = std::unique_ptr<Expression>;

struct Wrong {
    std::string message;
};

class PathReader {
public:
    explicit PathReader(std::string_view text) : text_(text) {
        spaces_["xml"] = xml_space;
        while (word("declare")) {
            const bool usual = word("default");
            if (usual && !word("element")) wrong();
            if (!word("namespace")) wrong();
            std::string prefix;
            if (!usual) {
                prefix = name();
                need("=");
            }
            auto address = string();
            need(";");
            if (usual) default_ = std::move(address);
            else spaces_[prefix] = std::move(address);
        }
    }

    Pointer run() {
        auto out = expression();
        skip();
        if (at_ != text_.size()) wrong();
        return out;
    }

private:
    using Kind = Expression::Kind;

    [[noreturn]] void wrong(const std::string &what = "Not a valid XPath expression") const { throw Wrong{what + ", at byte " + std::to_string(at_ + 1U) + " of '" + std::string(text_.substr(0, 200)) + "'"}; }
    void skip() {
        while (at_ < text_.size() && is_space(text_[at_])) ++at_;
    }
    bool sign(std::string_view wanted) {
        skip();
        if (!text_.substr(at_).starts_with(wanted)) return false;
        at_ += wanted.size();
        return true;
    }
    void need(std::string_view wanted) {
        if (!sign(wanted)) wrong(std::string(wanted) + " is missing");
    }
    bool word(std::string_view wanted) {
        skip();
        if (text_.substr(at_, name_length(text_, at_)) != wanted) return false;
        at_ += wanted.size();
        return true;
    }
    std::string name() {
        skip();
        const auto length = name_length(text_, at_);
        if (length == 0U) wrong("A name is missing");
        at_ += length;
        return std::string(text_.substr(at_ - length, length));
    }
    std::string string() {
        skip();
        const char quote = at_ < text_.size() ? text_[at_] : '\0';
        const auto end = quote == '"' || quote == '\'' ? text_.find(quote, at_ + 1U) : std::string_view::npos;
        if (end == std::string_view::npos) wrong("A text in quotes is missing");
        const auto begin = std::exchange(at_, end + 1U) + 1U;
        return std::string(text_.substr(begin, end - begin));
    }

    static Pointer make(Kind kind, Pointer a = nullptr, Pointer b = nullptr) {
        auto out = std::make_unique<Expression>();
        out->kind = kind;
        if (a) out->args.push_back(std::move(a));
        if (b) out->args.push_back(std::move(b));
        return out;
    }

    Pointer expression() {
        // Long chains of operators nest in the tree too.
        if (++depth_ > max_nesting) wrong("The expression is too long or has too many brackets");
        auto out = either();
        --depth_;
        return out;
    }
    template <typename Next, typename Operator>
    Pointer chain(const Next &next, const Operator &which) {
        auto left = next();
        std::size_t count = 0;
        while (const auto kind = which()) {
            if (++count > max_nesting) wrong("The expression is too long or has too many brackets");
            left = make(*kind, std::move(left), next());
        }
        return left;
    }
    using Found = std::optional<Kind>;
    Pointer either() {
        return chain([&] { return both(); }, [&]() -> Found { return word("or") ? Found{Kind::Or} : std::nullopt; });
    }
    Pointer both() {
        return chain([&] { return equality(); }, [&]() -> Found { return word("and") ? Found{Kind::And} : std::nullopt; });
    }
    Pointer equality() {
        return chain([&] { return relation(); }, [&]() -> Found { return sign("!=") ? Found{Kind::NotEqual} : sign("=") ? Found{Kind::Equal} : std::nullopt; });
    }
    Pointer relation() {
        return chain([&] { return sum(); }, [&]() -> Found {
            return sign("<=") ? Found{Kind::LessEqual} : sign(">=") ? Found{Kind::GreaterEqual} : sign("<") ? Found{Kind::Less} : sign(">") ? Found{Kind::Greater} : std::nullopt;
        });
    }
    Pointer sum() {
        return chain([&] { return product(); }, [&]() -> Found { return sign("+") ? Found{Kind::Add} : sign("-") ? Found{Kind::Subtract} : std::nullopt; });
    }
    Pointer product() {
        return chain([&] { return negated(); }, [&]() -> Found { return sign("*") ? Found{Kind::Multiply} : word("div") ? Found{Kind::Divide} : word("mod") ? Found{Kind::Modulo} : std::nullopt; });
    }
    Pointer negated() {
        std::size_t minus = 0;
        while (sign("-")) ++minus;
        auto out = chain([&] { return path(); }, [&]() -> Found { return sign("|") ? Found{Kind::Union} : std::nullopt; });
        // Two signs still make a number of it.
        if (minus != 0U) out = make(Kind::Negate, std::move(out));
        if (minus != 0U && minus % 2U == 0U) out = make(Kind::Negate, std::move(out));
        return out;
    }

    bool at_step() {
        skip();
        return at_ < text_.size() && (text_[at_] == '.' || text_[at_] == '@' || text_[at_] == '*' || name_length(text_, at_) != 0U);
    }
    // Whether a number, a text, brackets or a function begin here
    bool at_primary() {
        skip();
        if (at_ == text_.size()) return false;
        const char c = text_[at_];
        const auto digit = [&](std::size_t i) { return i < text_.size() && text_[i] >= '0' && text_[i] <= '9'; };
        if (c == '(' || c == '"' || c == '\'' || digit(at_) || (c == '.' && digit(at_ + 1U))) return true;
        const auto length = name_length(text_, at_);
        if (length == 0U) return false;
        auto behind = at_ + length;
        while (behind < text_.size() && is_space(text_[behind])) ++behind;
        const auto word = text_.substr(at_, length);
        return behind < text_.size() && text_[behind] == '(' && word != "node" && word != "text" && word != "comment" && word != "processing-instruction";
    }

    Pointer path() {
        Pointer out;
        const auto relative = [&](bool deep) {
            for (;;) {
                if (deep) {
                    auto &all = out->steps.emplace_back();
                    all.axis = Axis::DescendantOrSelf;
                    all.test = Test::Node;
                }
                step(*out);
                if (out->steps.size() > max_nesting) wrong("The path is too long");
                deep = sign("//");
                if (!deep && !sign("/")) return;
            }
        };
        if (at_primary()) {
            out = primary();
            std::vector<Pointer> filters;
            while (sign("[")) filters.push_back(filter());
            const bool deep = sign("//"), further = deep || sign("/");
            if (filters.empty() && !further) return out;
            out = make(Kind::Path, std::move(out));
            out->filters = std::move(filters);
            if (further) relative(deep);
            return out;
        }
        out = make(Kind::Path);
        const bool deep = sign("//");
        out->absolute = deep || sign("/");
        if (!out->absolute || deep || at_step()) relative(deep);
        return out;
    }

    Pointer filter() {
        auto out = expression();
        need("]");
        return out;
    }

    void step(Expression &path) {
        Step out;
        if (sign("..")) {
            out.axis = Axis::Parent;
            out.test = Test::Node;
        } else if (sign(".")) {
            out.axis = Axis::Self;
            out.test = Test::Node;
        } else {
            if (sign("@")) out.axis = Axis::Attribute;
            else {
                skip();
                const auto length = name_length(text_, at_);
                auto behind = at_ + length;
                while (behind < text_.size() && is_space(text_[behind])) ++behind;
                if (length != 0U && text_.substr(behind).starts_with("::")) {
                    static constexpr std::array<std::pair<std::string_view, Axis>, 12> axes{{{"child", Axis::Child}, {"descendant", Axis::Descendant}, {"descendant-or-self", Axis::DescendantOrSelf},
                        {"self", Axis::Self}, {"parent", Axis::Parent}, {"ancestor", Axis::Ancestor}, {"ancestor-or-self", Axis::AncestorOrSelf}, {"following", Axis::Following},
                        {"following-sibling", Axis::FollowingSibling}, {"preceding", Axis::Preceding}, {"preceding-sibling", Axis::PrecedingSibling}, {"attribute", Axis::Attribute}}};
                    const auto wanted = text_.substr(at_, length);
                    const auto found = std::find_if(axes.begin(), axes.end(), [&](const auto &one) { return one.first == wanted; });
                    if (found == axes.end()) wrong("Not an axis of XPath");
                    out.axis = found->second;
                    at_ = behind + 2U;
                }
            }
            node_test(out);
        }
        while (sign("[")) out.filters.push_back(filter());
        // Everything below, at once, unless a position counts for each parent
        if (out.axis == Axis::Child && out.filters.empty() && !path.steps.empty() && path.steps.back().axis == Axis::DescendantOrSelf && path.steps.back().test == Test::Node &&
            path.steps.back().filters.empty()) {
            path.steps.pop_back();
            out.axis = Axis::Descendant;
        }
        path.steps.push_back(std::move(out));
    }

    void node_test(Step &out) {
        if (sign("*")) {
            out.test = Test::AnyName;
            return;
        }
        out.local = name();
        if (at_ < text_.size() && text_[at_] == ':' && !text_.substr(at_).starts_with("::")) {
            ++at_;
            const auto space = spaces_.find(out.local);
            if (space == spaces_.end()) wrong("The prefix " + out.local + " has no namespace. Write declare namespace " + out.local + " = \"address\"; before the path");
            out.space = space->second;
            if (at_ < text_.size() && text_[at_] == '*') {
                ++at_;
                out.test = Test::AnyLocal;
            } else {
                const auto length = name_length(text_, at_);
                if (length == 0U) wrong("A name is missing");
                out.local = text_.substr(at_, length);
                at_ += length;
            }
            return;
        }
        if (sign("(")) {
            if (out.local == "node") out.test = Test::Node;
            else if (out.local == "text") out.test = Test::Text;
            else if (out.local == "comment") out.test = Test::Comment;
            else if (out.local == "processing-instruction") out.test = Test::Instruction;
            else wrong("Not a kind of node");
            out.local.clear();
            skip();
            if (out.test == Test::Instruction && !text_.substr(at_).starts_with(")")) out.local = string();
            need(")");
            return;
        }
        if (out.axis != Axis::Attribute) out.space = default_;
    }

    Pointer primary() {
        if (sign("(")) {
            auto out = expression();
            need(")");
            return out;
        }
        const char c = text_[at_];
        if (c == '"' || c == '\'') {
            auto out = make(Kind::String);
            out->text = string();
            return out;
        }
        if ((c >= '0' && c <= '9') || c == '.') {
            const auto begin = at_;
            while (at_ < text_.size() && text_[at_] >= '0' && text_[at_] <= '9') ++at_;
            if (at_ < text_.size() && text_[at_] == '.') ++at_;
            while (at_ < text_.size() && text_[at_] >= '0' && text_[at_] <= '9') ++at_;
            auto out = make(Kind::Number);
            out->number = to_number(text_.substr(begin, at_ - begin));
            return out;
        }
        auto out = make(Kind::Function);
        const auto begin = at_;
        out->text = name();
        need("(");
        if (!sign(")")) {
            do {
                out->args.push_back(expression());
            } while (sign(","));
            need(")");
        }
        struct Known {
            std::string_view name;
            std::size_t least, most;
        };
        static constexpr std::array functions{Known{"last", 0, 0}, Known{"position", 0, 0}, Known{"count", 1, 1}, Known{"local-name", 0, 1}, Known{"namespace-uri", 0, 1}, Known{"name", 0, 1},
            Known{"string", 0, 1}, Known{"concat", 2, 1000}, Known{"starts-with", 2, 2}, Known{"contains", 2, 2}, Known{"substring-before", 2, 2}, Known{"substring-after", 2, 2}, Known{"substring", 2, 3},
            Known{"string-length", 0, 1}, Known{"normalize-space", 0, 1}, Known{"translate", 3, 3}, Known{"boolean", 1, 1}, Known{"not", 1, 1}, Known{"true", 0, 0}, Known{"false", 0, 0},
            Known{"lang", 1, 1}, Known{"number", 0, 1}, Known{"sum", 1, 1}, Known{"floor", 1, 1}, Known{"ceiling", 1, 1}, Known{"round", 1, 1}};
        const auto known = std::find_if(functions.begin(), functions.end(), [&](const Known &one) { return one.name == out->text; });
        if (known == functions.end() || out->args.size() < known->least || out->args.size() > known->most) {
            at_ = begin;
            wrong(known == functions.end() ? "Unknown function " + out->text : out->text + " has another number of arguments");
        }
        return out;
    }

    std::string_view text_;
    std::size_t at_ = 0, depth_ = 0;
    std::unordered_map<std::string, std::string> spaces_;
    std::string default_;
};

struct Stopped {
    Status status;
};

class Evaluator {
public:
    explicit Evaluator(const Document &document) : d_(document), nodes_(document.nodes()) {}

    struct Context {
        std::uint32_t node = 0;
        std::size_t position = 1, size = 1;
    };

    Result eval(const Expression &e, const Context &context) {
        using Kind = Expression::Kind;
        work(1U);
        switch (e.kind) {
        case Kind::Number: return e.number;
        case Kind::String: return e.text;
        case Kind::Or: return to_bool(eval(*e.args[0], context)) || to_bool(eval(*e.args[1], context));
        case Kind::And: return to_bool(eval(*e.args[0], context)) && to_bool(eval(*e.args[1], context));
        case Kind::Negate: return -number(eval(*e.args[0], context));
        case Kind::Add: return number(eval(*e.args[0], context)) + number(eval(*e.args[1], context));
        case Kind::Subtract: return number(eval(*e.args[0], context)) - number(eval(*e.args[1], context));
        case Kind::Multiply: return number(eval(*e.args[0], context)) * number(eval(*e.args[1], context));
        case Kind::Divide: return number(eval(*e.args[0], context)) / number(eval(*e.args[1], context));
        case Kind::Modulo: return std::fmod(number(eval(*e.args[0], context)), number(eval(*e.args[1], context)));
        case Kind::Union: {
            auto a = set(eval(*e.args[0], context));
            const auto b = set(eval(*e.args[1], context));
            a.insert(a.end(), b.begin(), b.end());
            in_order(a);
            return a;
        }
        case Kind::Function: return function(e, context);
        case Kind::Path: return path(e, context);
        default: return compare(e.kind, eval(*e.args[0], context), eval(*e.args[1], context));
        }
    }

private:
    void work(std::size_t amount) {
        if ((done_ += amount) < 4096U) return;
        done_ = 0;
        auto status = statement_limits.check();
        if (!status.ok()) throw Stopped{std::move(status)};
    }
    std::string value(std::uint32_t node) {
        work(1U + nodes_[node].last - node);
        return d_.value_of(node);
    }
    std::string text(const Result &result) {
        if (const auto *found = std::get_if<Nodes>(&result)) return found->empty() ? std::string{} : value(found->front());
        return to_text(d_, result);
    }
    double number(const Result &result) {
        if (const auto *known = std::get_if<double>(&result)) return *known;
        if (const auto *yes = std::get_if<bool>(&result)) return *yes ? 1.0 : 0.0;
        return to_number(text(result));
    }
    static Nodes set(Result &&result) {
        if (auto *found = std::get_if<Nodes>(&result)) return std::move(*found);
        throw Wrong{"XPath needs nodes here, and not a number or a text"};
    }
    static void in_order(Nodes &found) {
        std::sort(found.begin(), found.end());
        found.erase(std::unique(found.begin(), found.end()), found.end());
    }

    Result compare(Expression::Kind kind, const Result &a, const Result &b) {
        using Kind = Expression::Kind;
        const bool equality = kind == Kind::Equal || kind == Kind::NotEqual;
        const auto holds = [&](double x, double y) {
            switch (kind) {
            case Kind::Equal: return x == y;
            case Kind::NotEqual: return x != y;
            case Kind::Less: return x < y;
            case Kind::LessEqual: return x <= y;
            case Kind::Greater: return x > y;
            default: return x >= y;
            }
        };
        const auto *many_a = std::get_if<Nodes>(&a);
        const auto *many_b = std::get_if<Nodes>(&b);
        if ((many_a && std::holds_alternative<bool>(b)) || (many_b && std::holds_alternative<bool>(a))) {
            return holds(to_bool(a) ? 1.0 : 0.0, to_bool(b) ? 1.0 : 0.0);
        }
        if (many_a && many_b) {
            if (many_a->empty() || many_b->empty()) return false;
            if (!equality) {
                // Only the outermost numbers matter.
                const bool less = kind == Kind::Less || kind == Kind::LessEqual;
                const auto outermost = [&](const Nodes &all, bool least) {
                    double best = std::numeric_limits<double>::quiet_NaN();
                    for (const auto node : all) {
                        const double x = to_number(value(node));
                        if (std::isnan(best) || (least ? x < best : x > best)) best = std::isnan(x) ? best : x;
                    }
                    return best;
                };
                return holds(outermost(*many_a, less), outermost(*many_b, !less));
            }
            std::unordered_set<std::string> values;
            for (const auto node : *many_a) values.insert(value(node));
            for (const auto node : *many_b) {
                const bool there = values.contains(value(node));
                if (kind == Kind::Equal ? there : (!there || values.size() > 1U)) return true;
            }
            return false;
        }
        if (many_a || many_b) {
            const auto &other = many_a ? b : a;
            const auto *wanted = std::get_if<std::string>(&other);
            const double limit = number(other);
            for (const auto node : many_a ? *many_a : *many_b) {
                const auto here = value(node);
                if (equality && wanted) {
                    if ((here == *wanted) == (kind == Kind::Equal)) return true;
                } else if (const double x = to_number(here); many_a ? holds(x, limit) : holds(limit, x)) {
                    return true;
                }
            }
            return false;
        }
        if (equality && (std::holds_alternative<bool>(a) || std::holds_alternative<bool>(b))) return holds(to_bool(a) ? 1.0 : 0.0, to_bool(b) ? 1.0 : 0.0);
        if (equality && std::holds_alternative<std::string>(a) && std::holds_alternative<std::string>(b)) return (std::get<std::string>(a) == std::get<std::string>(b)) == (kind == Kind::Equal);
        return holds(number(a), number(b));
    }

    // found: in the order in which their positions count
    void filter(const std::vector<Pointer> &filters, Nodes &found) {
        for (const auto &one : filters) {
            Nodes kept;
            for (std::size_t i = 0; i < found.size(); ++i) {
                const auto result = eval(*one, {found[i], i + 1U, found.size()});
                const auto *place = std::get_if<double>(&result);
                if (place ? *place == static_cast<double>(i + 1U) : to_bool(result)) kept.push_back(found[i]);
            }
            found = std::move(kept);
        }
    }

    Result path(const Expression &e, const Context &context) {
        Nodes from{e.absolute ? 0U : context.node};
        if (!e.args.empty()) {
            from = set(eval(*e.args[0], context));
            filter(e.filters, from);
        }
        for (const auto &step : e.steps) {
            Nodes next, some;
            std::size_t limit = 4096U;
            for (const auto node : from) {
                some.clear();
                collect(step, node, some);
                filter(step.filters, some);
                next.insert(next.end(), some.begin(), some.end());
                if (next.size() > limit) {
                    in_order(next);
                    limit = std::max<std::size_t>(4096U, 2U * next.size());
                }
            }
            in_order(next);
            from = std::move(next);
        }
        return from;
    }

    bool fits(const Step &step, std::uint32_t number) const {
        const auto &node = nodes_[number];
        const auto usual = step.axis == Axis::Attribute ? Node::Kind::Attribute : Node::Kind::Element;
        switch (step.test) {
        case Test::Node: return true;
        case Test::Text: return node.kind == Node::Kind::Text;
        case Test::Comment: return node.kind == Node::Kind::Comment;
        case Test::Instruction: return node.kind == Node::Kind::Instruction && (step.local.empty() || node.name == step.local);
        case Test::AnyName: return node.kind == usual;
        case Test::AnyLocal: return node.kind == usual && node.space == step.space;
        case Test::Name: return node.kind == usual && node.local() == step.local && node.space == step.space;
        }
        return false;
    }

    // The nodes on the axis, the nearest first
    void collect(const Step &step, std::uint32_t from, Nodes &out) {
        const auto &node = nodes_[from];
        const bool attribute = node.kind == Node::Kind::Attribute;
        const auto take = [&](std::uint32_t number) {
            work(1U);
            if (fits(step, number)) out.push_back(number);
        };
        const auto below = [&](std::uint32_t first, std::uint32_t last) {
            for (auto i = first; i <= last; ++i) {
                if (nodes_[i].kind != Node::Kind::Attribute) take(i);
                else work(1U);
            }
        };
        const auto first_child = [&](std::uint32_t parent) {
            const auto first = parent + nodes_[parent].attributes + 1U;
            return first <= nodes_[parent].last ? first : 0U;
        };
        switch (step.axis) {
        case Axis::Self: return take(from);
        case Axis::Child:
            for (auto i = attribute ? 0U : first_child(from); i != 0U; i = nodes_[i].next) take(i);
            return;
        case Axis::DescendantOrSelf: take(from); [[fallthrough]];
        case Axis::Descendant: return below(from + 1U, attribute ? from : node.last);
        case Axis::Attribute:
            for (std::uint32_t i = 1; i <= node.attributes; ++i) take(from + i);
            return;
        case Axis::Parent:
            if (from != 0U) take(node.parent);
            return;
        case Axis::AncestorOrSelf: take(from); [[fallthrough]];
        case Axis::Ancestor:
            for (auto i = from; i != 0U;) take(i = nodes_[i].parent);
            return;
        case Axis::FollowingSibling:
            for (auto i = node.next; i != 0U; i = nodes_[i].next) take(i);
            return;
        case Axis::PrecedingSibling:
            for (auto i = node.before; i != 0U; i = nodes_[i].before) take(i);
            return;
        case Axis::Following: return below((attribute ? from : node.last) + 1U, nodes_[0].last);
        case Axis::Preceding: {
            auto up = from == 0U ? 0U : node.parent; // Those around it do not count.
            for (auto i = from; i-- > 1U;) {
                if (i == up) up = nodes_[i].parent;
                else if (nodes_[i].kind != Node::Kind::Attribute) take(i);
                else work(1U);
            }
            return;
        }
        }
    }

    static std::vector<char32_t> characters(std::string_view text) {
        std::vector<char32_t> out;
        for (std::size_t i = 0, length = 0; i < text.size(); i += length) out.push_back(character_at(text, i, length));
        return out;
    }

    Result function(const Expression &e, const Context &context) {
        const auto &name = e.text;
        const auto arg = [&](std::size_t i) { return eval(*e.args[i], context); };
        const auto text_of = [&](std::size_t i) { return e.args.size() > i ? text(arg(i)) : value(context.node); };
        if (name == "last") return static_cast<double>(context.size);
        if (name == "position") return static_cast<double>(context.position);
        if (name == "count") return static_cast<double>(set(arg(0)).size());
        if (name == "local-name" || name == "namespace-uri" || name == "name") {
            const auto of = e.args.empty() ? Nodes{context.node} : set(arg(0));
            if (of.empty()) return std::string{};
            const auto &node = nodes_[of.front()];
            return std::string(name == "name" ? node.name : name == "local-name" ? node.local() : node.space);
        }
        if (name == "string") return text_of(0);
        if (name == "concat") {
            std::string out;
            for (std::size_t i = 0; i < e.args.size(); ++i) {
                out += text_of(i);
                work(1U + out.size() / 64U);
            }
            return out;
        }
        if (name == "starts-with") return text_of(0).starts_with(text_of(1));
        if (name == "contains") return text_of(0).find(text_of(1)) != std::string::npos;
        if (name == "substring-before" || name == "substring-after") {
            const auto whole = text_of(0), part = text_of(1);
            const auto found = whole.find(part);
            if (found == std::string::npos) return std::string{};
            return name == "substring-before" ? whole.substr(0, found) : whole.substr(found + part.size());
        }
        if (name == "substring") {
            const auto all = characters(text_of(0));
            const auto round = [](double x) { return std::floor(x + 0.5); };
            const double first = round(number(arg(1)));
            const double end = e.args.size() == 3U ? first + round(number(arg(2))) : std::numeric_limits<double>::infinity();
            std::string out;
            for (std::size_t i = 0; i < all.size(); ++i) {
                const auto place = static_cast<double>(i + 1U);
                if (place >= first && place < end) append(all[i], out);
            }
            return out;
        }
        if (name == "string-length") return static_cast<double>(characters(text_of(0)).size());
        if (name == "normalize-space") {
            std::string out;
            bool gap = false;
            for (const char c : text_of(0)) {
                if (is_space(c)) {
                    gap = !out.empty();
                    continue;
                }
                if (std::exchange(gap, false)) out += ' ';
                out += c;
            }
            return out;
        }
        if (name == "translate") {
            const auto from = characters(text_of(1)), to = characters(text_of(2));
            std::unordered_map<char32_t, std::optional<char32_t>> change;
            for (std::size_t i = 0; i < from.size(); ++i) change.emplace(from[i], i < to.size() ? std::optional{to[i]} : std::nullopt);
            std::string out;
            for (const auto c : characters(text_of(0))) {
                const auto found = change.find(c);
                if (found == change.end()) append(c, out);
                else if (found->second) append(*found->second, out);
            }
            return out;
        }
        if (name == "boolean") return to_bool(arg(0));
        if (name == "not") return !to_bool(arg(0));
        if (name == "true") return true;
        if (name == "false") return false;
        if (name == "lang") {
            const auto lower = [](std::string text) {
                for (char &c : text) c = c >= 'A' && c <= 'Z' ? static_cast<char>(c | 0x20) : c;
                return text;
            };
            const auto wanted = lower(text_of(0));
            for (auto i = context.node; i != 0U; i = nodes_[i].parent) {
                for (std::uint32_t a = 1; a <= nodes_[i].attributes; ++a) {
                    if (nodes_[i + a].name != "xml:lang") continue;
                    const auto found = lower(nodes_[i + a].value);
                    return found == wanted || found.starts_with(wanted + "-");
                }
            }
            return false;
        }
        if (name == "number") return e.args.empty() ? to_number(value(context.node)) : number(arg(0));
        if (name == "sum") {
            double out = 0.0;
            for (const auto node : set(arg(0))) out += to_number(value(node));
            return out;
        }
        const double x = number(arg(0));
        return name == "floor" ? std::floor(x) : name == "ceiling" ? std::ceil(x) : std::floor(x + 0.5);
    }

    const Document &d_;
    const std::vector<Node> &nodes_;
    std::size_t done_ = 0;
};

} // namespace

Path::Path() = default;
Path::~Path() = default;
Path::Path(Path &&) noexcept = default;
Path &Path::operator=(Path &&) noexcept = default;

Status Path::parse(std::string_view text) {
    if (!framework::text::valid_utf8(text)) return invalid("XPath must be UTF-8 text");
    try {
        root_ = PathReader(text).run();
    } catch (const Wrong &wrong) {
        return invalid(wrong.message);
    }
    return Status::Ok();
}

Status Path::run(const Document &document, std::uint32_t from, Result &out) const {
    try {
        out = Evaluator(document).eval(*root_, {from, 1U, 1U});
    } catch (const Wrong &wrong) {
        return invalid(wrong.message);
    } catch (Stopped &stopped) {
        return std::move(stopped.status);
    }
    return Status::Ok();
}

double to_number(std::string_view text) {
    while (!text.empty() && is_space(text.front())) text.remove_prefix(1);
    while (!text.empty() && is_space(text.back())) text.remove_suffix(1);
    const auto digits = text.starts_with('-') ? text.substr(1) : text;
    double out = 0.0;
    const bool plain = std::all_of(digits.begin(), digits.end(), [](char c) { return (c >= '0' && c <= '9') || c == '.'; }) && digits.size() > (digits.find('.') != std::string_view::npos ? 1U : 0U);
    if (!plain) return std::numeric_limits<double>::quiet_NaN();
    const auto read = std::from_chars(text.data(), text.data() + text.size(), out, std::chars_format::fixed);
    if (read.ptr != text.data() + text.size()) return std::numeric_limits<double>::quiet_NaN();
    if (read.ec != std::errc::result_out_of_range) return out;
    // Too large, or too small to be more than 0
    const bool large = digits.substr(0, digits.find('.')).find_first_not_of('0') != std::string_view::npos;
    return (text.starts_with('-') ? -1.0 : 1.0) * (large ? std::numeric_limits<double>::infinity() : 0.0);
}

std::string to_text(double number) {
    if (std::isnan(number)) return "NaN";
    if (std::isinf(number)) return number > 0.0 ? "Infinity" : "-Infinity";
    if (number == 0.0) return "0";
    std::array<char, 1100> buffer{};
    const auto written = std::to_chars(buffer.data(), buffer.data() + buffer.size(), number, std::chars_format::fixed);
    return {buffer.data(), written.ptr};
}

std::string to_text(const Document &document, const Result &result) {
    if (const auto *found = std::get_if<Nodes>(&result)) return found->empty() ? std::string{} : document.value_of(found->front());
    if (const auto *number = std::get_if<double>(&result)) return to_text(*number);
    if (const auto *yes = std::get_if<bool>(&result)) return *yes ? "true" : "false";
    return std::get<std::string>(result);
}

bool to_bool(const Result &result) {
    if (const auto *found = std::get_if<Nodes>(&result)) return !found->empty();
    if (const auto *number = std::get_if<double>(&result)) return *number != 0.0 && !std::isnan(*number);
    if (const auto *yes = std::get_if<bool>(&result)) return *yes;
    return !std::get<std::string>(result).empty();
}

std::string to_xml(const Document &document, const Result &result) {
    std::string out;
    if (const auto *found = std::get_if<Nodes>(&result)) {
        for (const auto node : *found) out += document.to_xml(node);
    } else {
        escape(to_text(document, result), false, out);
    }
    return out;
}

// ---- Functions of SQL --------------------------------------------------

namespace {

struct Function {
    std::string_view name;
    ColumnType type;
    bool xml;
};
constexpr std::array sql_functions{Function{"xmlparse", ColumnType::TEXT, true},      Function{"xmlelement", ColumnType::TEXT, true},      Function{"xmlforest", ColumnType::TEXT, true},
                                   Function{"xmlconcat", ColumnType::TEXT, true},     Function{"xmlcomment", ColumnType::TEXT, true},      Function{"xmlpi", ColumnType::TEXT, true},
                                   Function{"xmlquery", ColumnType::TEXT, true},      Function{"xmlserialize", ColumnType::TEXT, false},   Function{"xmlexists", ColumnType::BOOL, false},
                                   Function{"xpath_string", ColumnType::TEXT, false}, Function{"xpath_number", ColumnType::DOUBLE, false}, Function{"xpath_boolean", ColumnType::BOOL, false},
                                   Function{"xml_is_well_formed", ColumnType::BOOL, false}, Function{"xml_is_well_formed_document", ColumnType::BOOL, false}};

const Function *find(std::string_view name) {
    const auto found = std::find_if(sql_functions.begin(), sql_functions.end(), [&](const Function &one) { return one.name == name; });
    return found == sql_functions.end() ? nullptr : &*found;
}

// Without the declaration, which can only be at the beginning of all
Status add_content(const std::string &text, bool is_xml, std::string &out) {
    if (!is_xml) {
        if (!only_characters(text)) return invalid("The value has a character that cannot be in XML");
        escape(text, false, out);
        return Status::Ok();
    }
    const bool declared = text.starts_with("<?xml") && text.size() > 5U && is_space(text[5]);
    out.append(text, declared ? text.find("?>") + 2U : 0U);
    return Status::Ok();
}

} // namespace

bool is_function(std::string_view name) { return find(name) != nullptr; }
ColumnType type_of(std::string_view name) { return find(name)->type; }
bool gives_xml(std::string_view name) {
    const auto *found = find(name);
    return name == "xmlagg" || (found != nullptr && found->xml);
}

Status call(std::string_view name, const std::vector<Value> &args, const std::vector<std::string> &texts, const std::vector<bool> &is_xml, Value &out) {
    const auto is_null = [&](std::size_t i) { return std::holds_alternative<std::monostate>(args[i]); };
    out = std::monostate{};
    auto status = Status::Ok();
    std::string result;
    if (name == "xmlelement") {
        // The name, the number of attributes, their names and values, and the content
        const auto attributes = static_cast<std::size_t>(std::get<std::int64_t>(args[1]));
        result = "<" + texts[0];
        std::size_t i = 2;
        for (; i < 2U + 2U * attributes; i += 2U) {
            if (is_null(i + 1U)) continue;
            if (!only_characters(texts[i + 1U])) return invalid("The value has a character that cannot be in XML");
            result += " " + texts[i] + "=\"";
            escape(texts[i + 1U], true, result);
            result += '"';
        }
        const auto begin = result.size();
        result += '>';
        for (; i < args.size() && status.ok(); ++i) {
            if (!is_null(i)) status = add_content(texts[i], is_xml[i], result);
        }
        if (result.size() == begin + 1U) result.replace(begin, 1U, "/>");
        else result += "</" + texts[0] + ">";
        // A prefix can have its namespace only outside of this element, so that this is no test of it.
        if (status.ok()) out = std::move(result);
        return status;
    }
    if (name == "xmlforest") {
        bool any = false;
        for (std::size_t i = 0; i < args.size() && status.ok(); i += 2U) {
            if (is_null(i + 1U)) continue;
            any = true;
            result += "<" + texts[i] + ">";
            status = add_content(texts[i + 1U], is_xml[i + 1U], result);
            result += "</" + texts[i] + ">";
        }
        if (status.ok() && any) out = std::move(result);
        return status;
    }
    if (name == "xmlconcat") {
        bool any = false;
        for (std::size_t i = 0; i < args.size() && status.ok(); ++i) {
            if (is_null(i)) continue;
            any = true;
            if (!is_xml[i]) status = check(texts[i], false);
            if (status.ok()) status = add_content(texts[i], true, result);
        }
        if (status.ok() && any) out = std::move(result);
        return status;
    }
    const std::size_t least = name == "xmlcomment" || name.starts_with("xml_is") || name == "xmlpi" ? 1U : 2U;
    if (args.size() < least || args.size() > (name == "xmlpi" ? 2U : least)) return invalid(std::string(name) + " has another number of arguments");
    if (std::any_of(args.begin(), args.end(), [](const Value &value) { return std::holds_alternative<std::monostate>(value); })) return status;
    if (name == "xmlparse") { // Also of XMLSERIALIZE(DOCUMENT ...)
        status = check(texts[0], texts[1] == "document");
        if (status.ok()) out = texts[0];
        return status;
    }
    if (name == "xmlserialize") {
        status = is_xml[0] && texts[1] != "document" ? Status::Ok() : check(texts[0], texts[1] == "document");
        if (status.ok()) out = texts[0];
        return status;
    }
    if (name.starts_with("xml_is")) {
        status = check(texts[0], name.ends_with("document"));
        if (!status.ok() && status.code != UGARIT_ERR_INVALID_ARG) return status;
        out = status.ok();
        return Status::Ok();
    }
    if (name == "xmlcomment") {
        if (!only_characters(texts[0]) || texts[0].find("--") != std::string::npos || texts[0].ends_with('-')) return invalid("A comment of XML has no -- and no - at its end");
        out = "<!--" + texts[0] + "-->";
        return status;
    }
    if (name == "xmlpi") {
        result = "<?" + texts[0];
        if (texts.size() == 2U && !texts[1].empty()) result += " " + texts[1];
        result += "?>";
        status = check(result, false);
        if (status.ok() && texts.size() == 2U && texts[1].find("?>") != std::string::npos) status = invalid("A processing instruction has no ?> inside");
        if (status.ok()) out = std::move(result);
        return status;
    }
    // XMLEXISTS(path PASSING document), and XPATH_STRING(document, path) as in other databases
    const bool path_first = name.starts_with("xml");
    Path path;
    Document document;
    Result found;
    status = path.parse(texts[path_first ? 0U : 1U]);
    if (status.ok()) status = document.parse(texts[path_first ? 1U : 0U], false);
    if (status.ok()) status = path.run(document, 0U, found);
    if (!status.ok()) return status;
    if (name == "xmlquery") {
        const auto *nodes = std::get_if<Nodes>(&found);
        if (nodes == nullptr || !nodes->empty()) out = to_xml(document, found);
    }
    else if (name == "xmlexists") out = std::holds_alternative<Nodes>(found) ? to_bool(found) : true; // Also the value false exists.
    else if (name == "xpath_boolean") out = to_bool(found);
    else if (name == "xpath_string") out = to_text(document, found);
    else if (const auto *number = std::get_if<double>(&found)) out = *number;
    else out = to_number(to_text(document, std::holds_alternative<bool>(found) ? Result{std::get<bool>(found) ? 1.0 : 0.0} : found));
    return status;
}

} // namespace ugarit::dbms::xml
