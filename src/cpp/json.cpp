#include "json.hpp"

#include "text_functions.hpp"

#include <cctype>
#include <charconv>
#include <cmath>
#include <functional>

namespace ugarit::dbms::json {
namespace {

void append_utf8(std::string &out, std::uint32_t code) {
    const auto tail = [&](std::uint32_t shift) { out.push_back(static_cast<char>(0x80U | ((code >> shift) & 0x3FU))); };
    if (code < 0x80U) {
        out.push_back(static_cast<char>(code));
    } else if (code < 0x800U) {
        out.push_back(static_cast<char>(0xC0U | (code >> 6U)));
        tail(0U);
    } else if (code < 0x10000U) {
        out.push_back(static_cast<char>(0xE0U | (code >> 12U)));
        tail(6U);
        tail(0U);
    } else {
        out.push_back(static_cast<char>(0xF0U | (code >> 18U)));
        tail(12U);
        tail(6U);
        tail(0U);
    }
}

} // namespace

const Node *Node::member(std::string_view name) const {
    for (const auto &[key, value] : obj) {
        if (key == name) return value.get();
    }
    return nullptr;
}

std::string quote(std::string_view value) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out = "\"";
    out.reserve(value.size() + 2U);
    for (std::size_t i = 0; i < value.size();) {
        const char c = value[i];
        const auto byte = static_cast<unsigned char>(c);
        const auto size = text::char_size(value, i);
        if (c == '"' || c == '\\') {
            out += '\\';
            out += c;
        } else if (byte < 0x20U) {
            out += "\\u00";
            out += digits[byte >> 4U];
            out += digits[byte & 15U];
        } else if (byte >= 0x80U && size == 1U) {
            append_utf8(out, 0xFFFDU);
        } else {
            out += value.substr(i, size);
        }
        i += size;
    }
    return out + '"';
}

bool parse(std::string_view src, Node &root) {
    std::size_t pos = 0;
    auto skip_ws = [&]() {
        while (pos < src.size() && (src[pos] == ' ' || src[pos] == '\t' || src[pos] == '\n' || src[pos] == '\r')) ++pos;
    };
    auto parse_hex4 = [&](std::uint32_t &value) -> bool {
        if (src.size() - pos < 4U) return false;
        const auto rc = std::from_chars(src.data() + pos, src.data() + pos + 4, value, 16);
        pos += 4;
        return rc.ec == std::errc{} && rc.ptr == src.data() + pos;
    };
    auto parse_str = [&](std::string &out_s) -> bool {
        if (pos >= src.size() || src[pos] != '"') return false;
        ++pos;
        out_s.clear();
        while (pos < src.size()) {
            char c = src[pos++];
            if (c == '"') return true;
            if (c == '\\') {
                if (pos >= src.size()) return false;
                char esc = src[pos++];
                if (esc == '"' || esc == '\\' || esc == '/') out_s.push_back(esc);
                else if (esc == 'n') out_s.push_back('\n');
                else if (esc == 'r') out_s.push_back('\r');
                else if (esc == 't') out_s.push_back('\t');
                else if (esc == 'b') out_s.push_back('\b');
                else if (esc == 'f') out_s.push_back('\f');
                else if (esc == 'u') {
                    std::uint32_t code = 0;
                    if (!parse_hex4(code)) return false;
                    if (code >= 0xD800U && code < 0xDC00U && src.substr(pos, 2) == "\\u") {
                        const auto after_first = pos;
                        pos += 2;
                        std::uint32_t low = 0;
                        if (!parse_hex4(low)) return false;
                        if (low >= 0xDC00U && low < 0xE000U) code = 0x10000U + ((code - 0xD800U) << 10U) + (low - 0xDC00U);
                        else pos = after_first;
                    }
                    // Half a pair stands for no character.
                    if (code >= 0xD800U && code < 0xE000U) code = 0xFFFDU;
                    append_utf8(out_s, code);
                } else return false;
            } else if (static_cast<unsigned char>(c) < 0x20U) {
                return false;
            } else {
                out_s.push_back(c);
            }
        }
        return false;
    };
    std::function<bool(Node &, int)> parse_val = [&](Node &node, int depth) -> bool {
        if (depth > 64) return false;
        skip_ws();
        if (pos >= src.size()) return false;
        char c = src[pos];
        if (c == 'n' && src.substr(pos, 4) == "null") { pos += 4; node.kind = Node::Kind::Null; return true; }
        if (c == 't' && src.substr(pos, 4) == "true") { pos += 4; node.kind = Node::Kind::Bool; node.bval = true; return true; }
        if (c == 'f' && src.substr(pos, 5) == "false") { pos += 5; node.kind = Node::Kind::Bool; node.bval = false; return true; }
        if (c == '"') { node.kind = Node::Kind::String; return parse_str(node.sval); }
        if (c == '[') {
            ++pos;
            node.kind = Node::Kind::Array;
            skip_ws();
            if (pos < src.size() && src[pos] == ']') { ++pos; return true; }
            while (true) {
                Node el;
                if (!parse_val(el, depth + 1)) return false;
                node.arr.push_back(std::move(el));
                skip_ws();
                if (pos >= src.size()) return false;
                if (src[pos] == ']') { ++pos; return true; }
                if (src[pos] != ',') return false;
                ++pos;
            }
        }
        if (c == '{') {
            ++pos;
            node.kind = Node::Kind::Object;
            skip_ws();
            if (pos < src.size() && src[pos] == '}') { ++pos; return true; }
            while (true) {
                skip_ws();
                std::string k;
                if (!parse_str(k)) return false;
                skip_ws();
                if (pos >= src.size() || src[pos] != ':') return false;
                ++pos;
                auto v = std::make_shared<Node>();
                if (!parse_val(*v, depth + 1)) return false;
                node.obj.emplace_back(std::move(k), std::move(v));
                skip_ws();
                if (pos >= src.size()) return false;
                if (src[pos] == '}') { ++pos; return true; }
                if (src[pos] != ',') return false;
                ++pos;
            }
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
            const std::size_t nstart = pos;
            if (src[pos] == '-') ++pos;
            if (pos >= src.size() || !std::isdigit(static_cast<unsigned char>(src[pos]))) return false;
            if (src[pos] == '0' && pos + 1U < src.size() && std::isdigit(static_cast<unsigned char>(src[pos + 1U]))) return false;
            while (pos < src.size() && std::isdigit(static_cast<unsigned char>(src[pos]))) ++pos;
            bool is_float = false;
            if (pos < src.size() && src[pos] == '.') {
                is_float = true; ++pos;
                if (pos >= src.size() || !std::isdigit(static_cast<unsigned char>(src[pos]))) return false;
                while (pos < src.size() && std::isdigit(static_cast<unsigned char>(src[pos]))) ++pos;
            }
            if (pos < src.size() && (src[pos] == 'e' || src[pos] == 'E')) {
                is_float = true; ++pos;
                if (pos < src.size() && (src[pos] == '+' || src[pos] == '-')) ++pos;
                if (pos >= src.size() || !std::isdigit(static_cast<unsigned char>(src[pos]))) return false;
                while (pos < src.size() && std::isdigit(static_cast<unsigned char>(src[pos]))) ++pos;
            }
            std::string num_s(src.substr(nstart, pos - nstart));
            if (is_float) {
                node.kind = Node::Kind::Double;
                auto rc = std::from_chars(num_s.data(), num_s.data() + num_s.size(), node.dval);
                return rc.ec == std::errc{};
            }
            node.kind = Node::Kind::Int;
            if (std::from_chars(num_s.data(), num_s.data() + num_s.size(), node.ival).ec == std::errc{}) return true;
            // Valid JSON, but too large for BIGINT.
            node.kind = Node::Kind::Double;
            return std::from_chars(num_s.data(), num_s.data() + num_s.size(), node.dval).ec == std::errc{};
        }
        return false;
    };
    if (!parse_val(root, 0)) return false;
    skip_ws();
    return pos == src.size();
}

void add_value(std::string &out, const sql::Value &value, bool binary) {
    if (std::holds_alternative<std::monostate>(value)) {
        out += "null";
    } else if (const auto *b = std::get_if<bool>(&value)) {
        out += *b ? "true" : "false";
    } else if (const auto *i = std::get_if<std::int64_t>(&value)) {
        out += std::to_string(*i);
    } else if (const auto *d = std::get_if<double>(&value)) {
        if (std::isfinite(*d)) {
            std::array<char, 32> digits{};
            out.append(digits.data(), std::to_chars(digits.data(), digits.data() + digits.size(), *d).ptr);
        } else {
            out += std::isnan(*d) ? "\"NaN\"" : *d > 0.0 ? "\"Infinity\"" : "\"-Infinity\"";
        }
    } else {
        const auto &text = std::get<std::string>(value);
        out += quote(binary ? text::to_base64(text) : text);
    }
}

} // namespace ugarit::dbms::json
