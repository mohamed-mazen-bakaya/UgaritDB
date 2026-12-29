#include "json.hpp"

#include "text_functions.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cmath>
#include <functional>
#include <unordered_map>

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
            node.sval = num_s;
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

namespace {

using framework::Status;
using sql::Value;

Status invalid(std::string text) { return Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, std::move(text)); }

void write_to(std::string &out, const Node &node) {
    switch (node.kind) {
    case Node::Kind::Null: out += "null"; break;
    case Node::Kind::Bool: out += node.bval ? "true" : "false"; break;
    case Node::Kind::Int:
    case Node::Kind::Double: out += node.sval; break;
    case Node::Kind::String: out += quote(node.sval); break;
    case Node::Kind::Array:
        out += '[';
        for (std::size_t i = 0; i < node.arr.size(); ++i) {
            if (i > 0U) out += ',';
            write_to(out, node.arr[i]);
        }
        out += ']';
        break;
    case Node::Kind::Object:
        out += '{';
        for (std::size_t i = 0; i < node.obj.size(); ++i) {
            if (i > 0U) out += ',';
            out += quote(node.obj[i].first) + ':';
            write_to(out, *node.obj[i].second);
        }
        out += '}';
        break;
    }
}

void write_wide(std::string &out, const Node &node, std::size_t level) {
    const auto line = [&](std::size_t by) { out += '\n' + std::string(2U * by, ' '); };
    if (node.kind == Node::Kind::Array && !node.arr.empty()) {
        out += '[';
        for (std::size_t i = 0; i < node.arr.size(); ++i) {
            if (i > 0U) out += ',';
            line(level + 1U);
            write_wide(out, node.arr[i], level + 1U);
        }
        line(level);
        out += ']';
    } else if (node.kind == Node::Kind::Object && !node.obj.empty()) {
        out += '{';
        for (std::size_t i = 0; i < node.obj.size(); ++i) {
            if (i > 0U) out += ',';
            line(level + 1U);
            out += quote(node.obj[i].first) + ": ";
            write_wide(out, *node.obj[i].second, level + 1U);
        }
        line(level);
        out += '}';
    } else {
        write_to(out, node);
    }
}

// Of members with the same name the last one stays, at the place of the first one.
void only_last(Node &node) {
    for (auto &item : node.arr) only_last(item);
    std::unordered_map<std::string_view, std::size_t> places;
    std::vector<std::pair<std::string, std::shared_ptr<Node>>> kept;
    bool twice = false;
    for (std::size_t i = 0; i < node.obj.size(); ++i) {
        only_last(*node.obj[i].second);
        twice = !places.emplace(node.obj[i].first, i).second || twice;
    }
    if (!twice) return;
    for (auto &[name, value] : node.obj) {
        const auto same = std::find_if(kept.begin(), kept.end(), [&](const auto &one) { return one.first == name; });
        if (same == kept.end()) kept.emplace_back(name, value);
        else same->second = value;
    }
    node.obj = std::move(kept);
}

Node *member_of(Node &node, std::string_view name) {
    const auto found = std::find_if(node.obj.begin(), node.obj.end(), [&](const auto &one) { return one.first == name; });
    return found == node.obj.end() ? nullptr : found->second.get();
}

Status one_place(const Value &path, Path &out) {
    const auto *text = std::get_if<std::string>(&path);
    if (text == nullptr) return invalid("A JSON path is a text");
    const auto status = parse_path(*text, out);
    if (status.ok() && !one_value(out)) return invalid("This function needs a JSON path to one value, without *");
    return status;
}

Node *step_to(Node &node, const Step &step) {
    if (step.kind == Step::Kind::Member) return node.kind == Node::Kind::Object ? member_of(node, step.name) : nullptr;
    if (node.kind != Node::Kind::Array) return nullptr;
    const auto size = node.arr.size();
    if (step.kind == Step::Kind::FromEnd) return step.index < size ? &node.arr[size - 1U - step.index] : nullptr;
    return step.index < size ? &node.arr[step.index] : nullptr;
}

enum class Change { Set, Insert, Replace, Append };

void change(Node &root, const Path &path, Node value, Change how) {
    Node *at = &root;
    for (std::size_t i = 0; i < path.size(); ++i) {
        auto *next = step_to(*at, path[i]);
        if (next == nullptr) {
            // Only the last step can make something new.
            if (i + 1U != path.size() || how == Change::Replace || how == Change::Append) return;
            if (path[i].kind == Step::Kind::Member && at->kind == Node::Kind::Object) at->obj.emplace_back(path[i].name, std::make_shared<Node>(std::move(value)));
            else if (path[i].kind == Step::Kind::Index && at->kind == Node::Kind::Array) at->arr.push_back(std::move(value));
            return;
        }
        at = next;
    }
    if (how == Change::Append) {
        if (at->kind != Node::Kind::Array) {
            Node list;
            list.kind = Node::Kind::Array;
            list.arr.push_back(std::move(*at));
            *at = std::move(list);
        }
        at->arr.push_back(std::move(value));
    } else if (how != Change::Insert) {
        *at = std::move(value);
    }
}

void remove(Node &root, const Path &path) {
    Node *at = &root;
    for (std::size_t i = 0; i + 1U < path.size() && at != nullptr; ++i) at = step_to(*at, path[i]);
    if (at == nullptr) return;
    const auto &last = path.back();
    if (step_to(*at, last) == nullptr) return;
    if (last.kind == Step::Kind::Member) std::erase_if(at->obj, [&](const auto &one) { return one.first == last.name; });
    else at->arr.erase(at->arr.begin() + static_cast<std::ptrdiff_t>(last.kind == Step::Kind::Index ? last.index : at->arr.size() - 1U - last.index));
}

// RFC 7396
void merge(Node &target, const Node &patch) {
    if (patch.kind != Node::Kind::Object) {
        target = patch;
        return;
    }
    if (target.kind != Node::Kind::Object) {
        target = {};
        target.kind = Node::Kind::Object;
    }
    for (const auto &[name, value] : patch.obj) {
        auto *known = member_of(target, name);
        if (value->kind == Node::Kind::Null) {
            std::erase_if(target.obj, [&](const auto &one) { return one.first == name; });
        } else if (known != nullptr) {
            merge(*known, *value);
        } else {
            Node fresh;
            merge(fresh, *value);
            target.obj.emplace_back(name, std::make_shared<Node>(std::move(fresh)));
        }
    }
}

bool equal(const Node &a, const Node &b) {
    const auto number = [](const Node &n) { return n.kind == Node::Kind::Int || n.kind == Node::Kind::Double; };
    if (number(a) && number(b)) {
        if (a.kind == Node::Kind::Int && b.kind == Node::Kind::Int) return a.ival == b.ival;
        return (a.kind == Node::Kind::Int ? static_cast<double>(a.ival) : a.dval) == (b.kind == Node::Kind::Int ? static_cast<double>(b.ival) : b.dval);
    }
    if (a.kind != b.kind) return false;
    switch (a.kind) {
    case Node::Kind::Bool: return a.bval == b.bval;
    case Node::Kind::String: return a.sval == b.sval;
    case Node::Kind::Array: return std::equal(a.arr.begin(), a.arr.end(), b.arr.begin(), b.arr.end(), equal);
    case Node::Kind::Object:
        return a.obj.size() == b.obj.size() && std::all_of(a.obj.begin(), a.obj.end(), [&](const auto &one) {
            const auto *other = b.member(one.first);
            return other != nullptr && equal(*one.second, *other);
        });
    default: return true;
    }
}

// Each part of the wanted document is in the other one. The order of an array does not matter.
bool contains(const Node &in, const Node &wanted) {
    if (wanted.kind == Node::Kind::Object) {
        return in.kind == Node::Kind::Object && std::all_of(wanted.obj.begin(), wanted.obj.end(), [&](const auto &one) {
            const auto *own = in.member(one.first);
            return own != nullptr && contains(*own, *one.second);
        });
    }
    if (in.kind == Node::Kind::Array) {
        const auto has = [&](const Node &one) { return std::any_of(in.arr.begin(), in.arr.end(), [&](const auto &own) { return contains(own, one); }); };
        return wanted.kind == Node::Kind::Array ? std::all_of(wanted.arr.begin(), wanted.arr.end(), has) : has(wanted);
    }
    return equal(in, wanted);
}

Status document(const Value &value, Node &out) {
    const auto *text = std::get_if<std::string>(&value);
    if (text == nullptr || !parse(*text, out)) return invalid("Invalid JSON document");
    only_last(out);
    return Status::Ok();
}

struct Function {
    std::string_view name;
    bool json; // The result
    framework::ColumnType type = framework::ColumnType::TEXT;
    std::size_t least = 1, most = 1;
};
constexpr std::size_t any_number = 100000U;
constexpr std::array functions{
    Function{"json_object", true, framework::ColumnType::TEXT, 1U, any_number}, Function{"json_array", true, framework::ColumnType::TEXT, 1U, any_number},
    Function{"json_set", true, framework::ColumnType::TEXT, 3U, any_number}, Function{"json_insert", true, framework::ColumnType::TEXT, 3U, any_number},
    Function{"json_replace", true, framework::ColumnType::TEXT, 3U, any_number}, Function{"json_array_append", true, framework::ColumnType::TEXT, 3U, any_number},
    Function{"json_remove", true, framework::ColumnType::TEXT, 2U, any_number}, Function{"json_merge_patch", true, framework::ColumnType::TEXT, 2U, any_number},
    Function{"json_query", true, framework::ColumnType::TEXT, 2U, 2U}, Function{"json_parse", true},
    Function{"json_value", false, framework::ColumnType::TEXT, 2U, 2U}, Function{"json_pretty", false},
    Function{"json_exists", false, framework::ColumnType::BOOL, 2U, 2U}, Function{"json_contains", false, framework::ColumnType::BOOL, 2U, 3U}};

const Function *function_of(std::string_view name) {
    const auto *found = std::find_if(functions.begin(), functions.end(), [&](const auto &f) { return f.name == name; });
    return found == functions.end() ? nullptr : found;
}

} // namespace

std::string write(const Node &node) {
    std::string out;
    write_to(out, node);
    return out;
}

Status normalize(std::string_view text, std::string &out) {
    Node root;
    if (!parse(text, root)) return invalid("Invalid JSON document");
    only_last(root);
    out = write(root);
    return Status::Ok();
}

Status parse_path(std::string_view text, Path &out) {
    out.clear();
    if (text.empty() || text[0] != '$') return invalid("JSON path must start with '$'");
    for (std::size_t at = 1; at < text.size();) {
        Step step;
        if (text[at] == '.') {
            ++at;
            if (at < text.size() && text[at] == '"') {
                auto end = at + 1U;
                while (end < text.size() && text[end] != '"') end += text[end] == '\\' ? 2U : 1U;
                Node name;
                if (end >= text.size() || !parse(text.substr(at, end + 1U - at), name)) return invalid("Invalid JSON path syntax");
                step.name = std::move(name.sval);
                at = end + 1U;
            } else {
                const auto end = std::min(text.find_first_of(".[", at), text.size());
                step.name = std::string(text.substr(at, end - at));
                if (step.name.empty()) return invalid("Invalid JSON path syntax");
                if (step.name == "*") step.kind = Step::Kind::AllMembers;
                at = end;
            }
        } else if (text[at] == '[') {
            const auto end = text.find(']', at);
            if (end == std::string_view::npos) return invalid("Unterminated JSON array index");
            auto inside = text.substr(at + 1U, end - at - 1U);
            const auto number = [&] {
                while (!inside.empty() && inside.front() == ' ') inside.remove_prefix(1U);
                while (!inside.empty() && inside.back() == ' ') inside.remove_suffix(1U);
                const auto got = std::from_chars(inside.data(), inside.data() + inside.size(), step.index);
                return got.ec == std::errc{} && got.ptr == inside.data() + inside.size();
            };
            step.kind = Step::Kind::Index;
            if (inside == "*") {
                step.kind = Step::Kind::AllItems;
            } else if (inside.starts_with("last")) {
                step.kind = Step::Kind::FromEnd;
                inside.remove_prefix(4U);
                while (!inside.empty() && inside.front() == ' ') inside.remove_prefix(1U);
                if (!inside.empty()) {
                    if (inside.front() != '-') return invalid("Invalid JSON array index");
                    inside.remove_prefix(1U);
                    if (!number()) return invalid("Invalid JSON array index");
                }
            } else if (!number()) {
                return invalid("Invalid JSON array index");
            }
            at = end + 1U;
        } else {
            return invalid("Invalid JSON path syntax");
        }
        out.push_back(std::move(step));
    }
    return Status::Ok();
}

std::vector<const Node *> find(const Node &root, const Path &path) {
    std::vector<const Node *> now{&root};
    for (const auto &step : path) {
        std::vector<const Node *> next;
        for (const auto *node : now) {
            if (step.kind == Step::Kind::Member) {
                if (node->kind == Node::Kind::Object) {
                    if (const auto *member = node->member(step.name)) next.push_back(member);
                }
            } else if (step.kind == Step::Kind::AllMembers) {
                for (const auto &[_, member] : node->obj) next.push_back(member.get());
            } else if (node->kind == Node::Kind::Array) {
                const auto size = node->arr.size();
                if (step.kind == Step::Kind::AllItems) {
                    for (const auto &item : node->arr) next.push_back(&item);
                } else if (step.index < size) {
                    next.push_back(&node->arr[step.kind == Step::Kind::Index ? step.index : size - 1U - step.index]);
                }
            }
        }
        now = std::move(next);
    }
    return now;
}

Value to_value(const Node *node) {
    if (node == nullptr || node->kind == Node::Kind::Null) return {};
    if (node->kind == Node::Kind::Bool) return node->bval;
    if (node->kind == Node::Kind::Int) return node->ival;
    if (node->kind == Node::Kind::Double) return node->dval;
    if (node->kind == Node::Kind::String) return node->sval;
    return write(*node);
}

void add_value(std::string &out, const Value &value, Content content) {
    const auto *text = std::get_if<std::string>(&value);
    if (text != nullptr && (content == Content::Json || content == Content::Number)) out += *text;
    else add_value(out, value, content == Content::Binary);
}

bool is_function(std::string_view name) { return function_of(name) != nullptr; }
bool gives_json(std::string_view name) {
    const auto *found = function_of(name);
    return name == "json_arrayagg" || name == "json_objectagg" || (found != nullptr && found->json);
}
framework::ColumnType type_of(std::string_view name) { return function_of(name)->type; }

Status call(std::string_view name, const std::vector<Value> &args, const std::vector<Content> &contents, Value &out) {
    const auto &function = *function_of(name);
    if (args.size() < function.least || args.size() > function.most) return invalid("The function " + std::string(name) + " has other arguments");
    const auto null = [&](std::size_t i) { return std::holds_alternative<std::monostate>(args[i]); };
    out = Value{};
    if (name == "json_object" || name == "json_array") {
        // The first one says whether NULL is left out.
        const bool object = name == "json_object", absent = args[0] == Value{true};
        const std::size_t step = object ? 2U : 1U;
        if ((args.size() - 1U) % step != 0U) return invalid("JSON_OBJECT needs a value for each key");
        std::string text(1U, object ? '{' : '[');
        std::unordered_map<std::string, bool> names;
        for (std::size_t i = 1; i < args.size(); i += step) {
            if (object) {
                const auto *key = std::get_if<std::string>(&args[i]);
                if (key == nullptr) return invalid(null(i) ? "A key of JSON_OBJECT is NULL" : "A key of JSON_OBJECT is a text");
                if (absent && null(i + 1U)) continue;
                if (!names.emplace(*key, true).second) return invalid("JSON_OBJECT has the key " + *key + " more than once");
                if (text.size() > 1U) text += ',';
                text += quote(*key) + ':';
            } else {
                if (absent && null(i)) continue;
                if (text.size() > 1U) text += ',';
            }
            add_value(text, args[i + step - 1U], contents[i + step - 1U]);
        }
        out = text + (object ? '}' : ']');
        return Status::Ok();
    }
    if (null(0U)) return Status::Ok();
    if (name == "json_parse" && contents[0] == Content::Plain && !std::holds_alternative<std::string>(args[0])) {
        std::string text;
        add_value(text, args[0], Content::Plain);
        out = std::move(text);
        return Status::Ok();
    }
    Node root;
    auto status = document(args[0], root);
    if (!status.ok()) return status;
    if (name == "json_parse") {
        out = write(root);
    } else if (name == "json_pretty") {
        std::string text;
        write_wide(text, root, 0U);
        out = std::move(text);
    } else if (name == "json_query" || name == "json_value" || name == "json_exists") {
        if (null(1U)) return status;
        const auto *text = std::get_if<std::string>(&args[1]);
        Path path;
        status = text != nullptr ? parse_path(*text, path) : invalid("A JSON path is a text");
        if (!status.ok()) return status;
        const auto found = find(root, path);
        if (name == "json_exists") {
            out = !found.empty();
        } else if (name == "json_value") {
            if (!one_value(path)) return invalid("JSON_VALUE needs a path to one value, without *");
            if (found.empty() || found[0]->kind == Node::Kind::Null) return status;
            out = found[0]->kind == Node::Kind::String ? found[0]->sval : write(*found[0]);
        } else if (one_value(path)) {
            if (!found.empty()) out = write(*found[0]);
        } else { // Several values make an array.
            std::string all = "[";
            for (const auto *node : found) all += (all.size() > 1U ? "," : "") + write(*node);
            out = all + ']';
        }
    } else if (name == "json_contains") {
        if (null(1U) || (args.size() == 3U && null(2U))) return status;
        std::string wanted;
        Node other;
        const auto *in = &root;
        const bool text = contents[1] == Content::Plain && std::holds_alternative<std::string>(args[1]);
        if (!text) add_value(wanted, args[1], contents[1]);
        if (!parse(text ? std::get<std::string>(args[1]) : wanted, other)) return invalid("The second document of JSON_CONTAINS is no JSON");
        if (args.size() == 3U) {
            Path path;
            status = one_place(args[2], path);
            if (!status.ok()) return status;
            const auto found = find(root, path);
            if (found.empty()) return status;
            in = found[0];
        }
        out = contains(*in, other);
    } else if (name == "json_merge_patch") {
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (null(i)) return status;
            Node patch;
            status = document(args[i], patch);
            if (!status.ok()) return status;
            merge(root, patch);
        }
        out = write(root);
    } else if (name == "json_remove") {
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (null(i)) return status;
            Path path;
            status = one_place(args[i], path);
            if (status.ok() && path.empty()) status = invalid("JSON_REMOVE cannot remove the whole document");
            if (!status.ok()) return status;
            remove(root, path);
        }
        out = write(root);
    } else {
        if (args.size() % 2U == 0U) return invalid("The function " + std::string(name) + " needs a value for each path");
        const auto how = name == "json_set" ? Change::Set : name == "json_insert" ? Change::Insert : name == "json_replace" ? Change::Replace : Change::Append;
        for (std::size_t i = 1; i < args.size(); i += 2U) {
            if (null(i)) return status;
            Path path;
            status = one_place(args[i], path);
            if (!status.ok()) return status;
            std::string text;
            Node value;
            add_value(text, args[i + 1U], contents[i + 1U]);
            if (!parse(text, value)) return invalid("Invalid JSON document");
            change(root, path, std::move(value), how);
        }
        out = write(root);
    }
    return status;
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
        out += quote(binary ? framework::text::to_base64(text) : text);
    }
}

} // namespace ugarit::dbms::json
