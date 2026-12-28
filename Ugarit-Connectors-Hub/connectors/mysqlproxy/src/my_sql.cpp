#include "my_sql.hpp"

#include <algorithm>
#include <cctype>
#include <utility>

namespace ugarit::connectors::mysqlproxy {

namespace {

bool letter(char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '$' || static_cast<unsigned char>(c) >= 0x80; }
bool digit(char c) { return c >= '0' && c <= '9'; }

std::string from_hex(std::string_view digits) {
    const auto value = [](char c) { return static_cast<unsigned>(digit(c) ? c - '0' : (c | 0x20) - 'a' + 10); };
    std::string out;
    std::string even(digits.size() % 2, '0');
    even += digits;
    for (std::size_t i = 0; i + 1 < even.size(); i += 2) out += static_cast<char>((value(even[i]) << 4U) | value(even[i + 1]));
    return out;
}

std::string from_bits(std::string_view digits) {
    std::string even((8 - digits.size() % 8) % 8, '0');
    even += digits;
    std::string out;
    for (std::size_t i = 0; i < even.size(); i += 8) {
        unsigned v = 0;
        for (std::size_t k = i; k < i + 8; ++k) v = v * 2 + (even[k] == '1' ? 1U : 0U);
        out += static_cast<char>(v);
    }
    return out;
}

class Lexer {
public:
    Lexer(std::string_view sql, const SqlMode &mode) : sql_(sql), mode_(mode) {}

    Tokens run() {
        Tokens out;
        while (next(out)) {}
        return out;
    }

private:
    [[nodiscard]] char at(std::size_t k) const { return k < sql_.size() ? sql_[k] : '\0'; }

    void add(Tokens &out, Kind kind, std::string s, std::size_t begin) const {
        std::string low = kind == Kind::word || kind == Kind::variable || kind == Kind::symbol ? lower(s) : std::string();
        out.push_back({kind, std::move(s), std::move(low), false, begin, pos_});
    }

    // The text or name in quotes at pos_
    std::string quoted(bool escapes) {
        const std::size_t begin = pos_;
        const char q = sql_[pos_++];
        std::string s;
        for (;;) {
            if (pos_ >= sql_.size()) throw SqlError{"The quotes that begin at position " + std::to_string(begin + 1) + " do not end"};
            const char c = sql_[pos_++];
            if (c == q) {
                if (at(pos_) != q) return s;
                s += q;
                ++pos_;
            } else if (c == '\\' && escapes && pos_ < sql_.size()) {
                const char e = sql_[pos_++];
                switch (e) {
                case 'n': s += '\n'; break;
                case 't': s += '\t'; break;
                case 'r': s += '\r'; break;
                case 'b': s += '\b'; break;
                case '0': s += '\0'; break;
                case 'Z': s += '\x1a'; break;
                case '%':
                case '_': // stays as it is, because it means something in LIKE
                    s += '\\';
                    s += e;
                    break;
                default: s += e;
                }
            } else {
                s += c;
            }
        }
    }

    std::string_view digits_in_quotes(std::string_view allowed) {
        const std::size_t begin = pos_ + 1;
        const std::size_t end = sql_.find('\'', begin);
        if (end == std::string_view::npos || sql_.substr(begin, end - begin).find_first_not_of(allowed) != std::string_view::npos)
            throw SqlError{"The digits at position " + std::to_string(begin) + " are not right"};
        pos_ = end + 1;
        return sql_.substr(begin, end - begin);
    }

    bool next(Tokens &out) {
        static constexpr std::string_view kHex = "0123456789abcdefABCDEF";
        for (;;) { // blanks and comments
            while (pos_ < sql_.size() && (std::isspace(static_cast<unsigned char>(sql_[pos_])) || sql_[pos_] == '\0')) ++pos_;
            if (at(pos_) == '#' || (at(pos_) == '-' && at(pos_ + 1) == '-' && (pos_ + 2 >= sql_.size() || std::isspace(static_cast<unsigned char>(sql_[pos_ + 2]))))) {
                pos_ = std::min(sql_.find('\n', pos_), sql_.size());
            } else if (at(pos_) == '/' && at(pos_ + 1) == '*') {
                if (at(pos_ + 2) == '!' && !in_version_) { // /*!40101 SET … */ is SQL for MySQL.
                    pos_ += 3;
                    while (digit(at(pos_))) ++pos_;
                    in_version_ = true;
                    continue;
                }
                const std::size_t end = sql_.find("*/", pos_ + 2);
                if (end == std::string_view::npos) throw SqlError{"The comment that begins at position " + std::to_string(pos_ + 1) + " does not end"};
                pos_ = end + 2;
            } else if (in_version_ && at(pos_) == '*' && at(pos_ + 1) == '/') {
                in_version_ = false;
                pos_ += 2;
            } else {
                break;
            }
        }
        if (pos_ >= sql_.size()) return false;
        const std::size_t begin = pos_;
        const char c = sql_[pos_];
        const char second = at(pos_ + 1);
        const bool after_dot = !out.empty() && out.back().low == "." && out.back().end == begin;
        if (c == '\'' || (c == '"' && !mode_.ansi_quotes)) {
            std::string s = quoted(!mode_.no_backslash_escapes);
            if (!out.empty() && out.back().kind == Kind::text) { // 'a' 'b' is 'ab'.
                out.back().s += s;
                out.back().end = pos_;
            } else {
                add(out, Kind::text, std::move(s), begin);
            }
        } else if (c == '`' || c == '"') {
            add(out, Kind::quoted, quoted(false), begin);
        } else if ((c == 'x' || c == 'X') && second == '\'') {
            ++pos_;
            add(out, Kind::blob, from_hex(digits_in_quotes(kHex)), begin);
        } else if ((c == 'b' || c == 'B') && second == '\'') {
            ++pos_;
            add(out, Kind::blob, from_bits(digits_in_quotes("01")), begin);
        } else if ((c == 'n' || c == 'N') && second == '\'') {
            ++pos_;
            add(out, Kind::text, quoted(!mode_.no_backslash_escapes), begin);
        } else if (c == '0' && second == 'x' && !after_dot && kHex.find(at(pos_ + 2)) != std::string_view::npos && at(pos_ + 2) != '\0') {
            pos_ += 2;
            const std::size_t from = pos_;
            while (pos_ < sql_.size() && kHex.find(sql_[pos_]) != std::string_view::npos) ++pos_;
            add(out, Kind::blob, from_hex(sql_.substr(from, pos_ - from)), begin);
        } else if ((digit(c) || (c == '.' && digit(second) && !(begin > 0 && letter(sql_[begin - 1])) && !(begin > 0 && sql_[begin - 1] == '`'))) && !after_dot) {
            while (digit(at(pos_))) ++pos_;
            if (at(pos_) == '.') {
                ++pos_;
                while (digit(at(pos_))) ++pos_;
            }
            if ((at(pos_) | 0x20) == 'e' && (digit(at(pos_ + 1)) || ((at(pos_ + 1) == '-' || at(pos_ + 1) == '+') && digit(at(pos_ + 2))))) {
                pos_ += 2;
                while (digit(at(pos_))) ++pos_;
            }
            if (letter(at(pos_)) && sql_.substr(begin, pos_ - begin).find('.') == std::string_view::npos) { // a name such as 2fa
                while (letter(at(pos_))) ++pos_;
                add(out, Kind::word, std::string(sql_.substr(begin, pos_ - begin)), begin);
            } else {
                add(out, Kind::number, std::string(sql_.substr(begin, pos_ - begin)), begin);
            }
        } else if (letter(c)) {
            while (letter(at(pos_))) ++pos_;
            add(out, Kind::word, std::string(sql_.substr(begin, pos_ - begin)), begin);
            // _utf8mb4'text'
            if (c == '_' && (at(pos_) == '\'' || (at(pos_) == '"' && !mode_.ansi_quotes) || std::isspace(static_cast<unsigned char>(at(pos_)))) && charset(out.back().low)) {
                std::size_t p = pos_;
                while (std::isspace(static_cast<unsigned char>(at(p)))) ++p;
                const std::string set = out.back().low;
                if (at(p) == '\'' || at(p) == '"') {
                    out.pop_back();
                    pos_ = p;
                    std::string s = quoted(!mode_.no_backslash_escapes);
                    add(out, set == "_binary" ? Kind::blob : Kind::text, std::move(s), begin);
                }
            }
        } else if (c == '?') {
            ++pos_;
            add(out, Kind::param, "?", begin);
        } else if (c == '@') {
            pos_ += second == '@' ? 2 : 1;
            std::string s(second == '@' ? "@@" : "@");
            if (at(pos_) == '\'' || at(pos_) == '"' || at(pos_) == '`') {
                s += quoted(false);
            } else {
                while (letter(at(pos_)) || (at(pos_) == '.' && letter(at(pos_ + 1))) || (at(pos_) == '`' && second == '@')) {
                    if (at(pos_) != '`') s += at(pos_);
                    ++pos_;
                }
            }
            add(out, Kind::variable, std::move(s), begin);
        } else {
            std::size_t n = 1;
            for (const std::string_view op : {"<=>", "->>", "<=", ">=", "<>", "!=", "&&", "||", ":=", "<<", ">>", "->"}) {
                if (sql_.substr(pos_).starts_with(op)) {
                    n = op.size();
                    break;
                }
            }
            pos_ += n;
            add(out, Kind::symbol, std::string(sql_.substr(begin, n)), begin);
        }
        return true;
    }

    static bool charset(const std::string &w) {
        static const std::unordered_set<std::string> sets{"_utf8mb4", "_utf8mb3", "_utf8", "_latin1", "_ascii", "_binary"};
        return sets.contains(w);
    }

    std::string_view sql_;
    const SqlMode &mode_;
    std::size_t pos_ = 0;
    bool in_version_ = false;
};

} // namespace

std::string lower(std::string_view s) {
    std::string out(s);
    for (char &c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

bool same(std::string_view a, std::string_view b) {
    return std::equal(a.begin(), a.end(), b.begin(), b.end(), [](unsigned char x, unsigned char y) { return std::tolower(x) == std::tolower(y); });
}

Token symbol(std::string s) { return {Kind::symbol, s, s, false, 0, 0}; }
Token word(std::string s) { return {Kind::word, s, lower(s), false, 0, 0}; }
Token text(std::string s) { return {Kind::text, std::move(s), {}, false, 0, 0}; }
Token number(std::string s) { return {Kind::number, std::move(s), {}, false, 0, 0}; }
Token name(std::string s) { return {Kind::quoted, std::move(s), {}, false, 0, 0}; }

Tokens tokenize(std::string_view sql, const SqlMode &mode) { return Lexer(sql, mode).run(); }

std::vector<Statement> read_statements(std::string_view sql, const SqlMode &mode) {
    std::vector<Statement> out;
    Tokens all = tokenize(sql, mode);
    Tokens now;
    int body = 0; // BEGIN … END of a procedure, a function or a trigger
    const auto finish = [&] {
        if (!now.empty()) {
            const std::size_t begin = now.front().begin;
            const std::string_view source = sql.substr(begin, now.back().end - begin);
            for (Token &t : now) {
                t.begin -= begin;
                t.end -= begin;
            }
            out.push_back({source, std::move(now)});
        }
        now.clear();
        body = 0;
    };
    for (std::size_t i = 0; i < all.size(); ++i) {
        const std::string &s = all[i].low;
        if (all[i].kind == Kind::word && !now.empty()) {
            const bool ends = now.back().low == "end";
            if ((s == "begin" && now.front().low == "create") || (s == "case" && body > 0 && !ends)) ++body;
            else if (s == "end" && body > 0 && !is(all, i + 1, "if") && !is(all, i + 1, "loop") && !is(all, i + 1, "while") && !is(all, i + 1, "for") && !is(all, i + 1, "repeat")) --body;
        }
        if (s == ";" && body == 0) finish();
        else now.push_back(std::move(all[i]));
    }
    finish();
    return out;
}

bool is(const Tokens &t, std::size_t i, std::string_view s) { return i < t.size() && t[i].low == s; }
bool is_name(const Tokens &t, std::size_t i) { return i < t.size() && (t[i].kind == Kind::word || t[i].kind == Kind::quoted); }
bool is_literal(const Tokens &t, std::size_t i) {
    return i < t.size() && (t[i].kind == Kind::text || t[i].kind == Kind::number || t[i].kind == Kind::blob || t[i].low == "true" || t[i].low == "false" || t[i].low == "null");
}

bool reserved(const Token &t) {
    static const std::unordered_set<std::string> words{
        "select", "from",  "where",   "and",    "or",     "not",    "in",     "is",      "like",   "as",     "on",       "case",   "when",   "then",      "else",
        "end",    "by",    "having",  "union",  "all",    "distinct", "between", "exists", "values", "join",  "left",     "right",  "inner",  "outer",     "cross",
        "limit",  "offset", "regexp", "rlike",  "with",   "group",  "order",  "asc",     "desc",   "null",   "true",     "false",  "interval", "set",     "into",
        "update", "insert", "delete", "using",  "natural", "for",   "div",    "mod",     "xor",    "binary", "collate",  "default", "straight_join", "lock", "use",
        "force",  "ignore", "except", "intersect", "over", "partition", "window", "create", "table", "primary", "foreign", "references", "check", "constraint"};
    return t.kind == Kind::word && words.contains(t.low);
}

std::size_t closing(const Tokens &t, std::size_t i) {
    int depth = 0;
    for (; i < t.size(); ++i) {
        if (t[i].kind != Kind::symbol) continue;
        if (t[i].low == "(") ++depth;
        else if (t[i].low == ")" && --depth == 0) return i;
    }
    return t.size();
}

Tokens part(const Tokens &t, std::size_t from, std::size_t to) {
    to = std::min(to, t.size());
    from = std::min(from, to);
    return {t.begin() + static_cast<std::ptrdiff_t>(from), t.begin() + static_cast<std::ptrdiff_t>(to)};
}

void append(Tokens &out, const Tokens &more) { out.insert(out.end(), more.begin(), more.end()); }

std::vector<Tokens> split(const Tokens &t, std::size_t from, std::size_t to, std::string_view by) {
    std::vector<Tokens> out;
    int depth = 0;
    std::size_t begin = from;
    to = std::min(to, t.size());
    for (std::size_t i = from; i < to; ++i) {
        if (t[i].low == "(") ++depth;
        else if (t[i].low == ")") --depth;
        else if (depth == 0 && t[i].low == by) {
            out.push_back(part(t, begin, i));
            begin = i + 1;
        }
    }
    if (begin < to || !out.empty()) out.push_back(part(t, begin, to));
    return out;
}

std::string quote(std::string_view s) {
    std::string out = "'";
    for (const char c : s) {
        if (c == '\'') out += '\'';
        out += c;
    }
    return out + "'";
}

std::string quote_name(std::string_view s) {
    std::string out = "\"";
    for (const char c : s) {
        if (c == '"') out += '"';
        out += c;
    }
    return out + "\"";
}

std::string hex(std::string_view bytes) {
    std::string out;
    for (const unsigned char c : bytes) {
        out += "0123456789abcdef"[c >> 4U];
        out += "0123456789abcdef"[c & 15U];
    }
    return out;
}

std::string to_sql(const Tokens &t) {
    std::string out;
    for (std::size_t i = 0; i < t.size(); ++i) {
        const Token &tok = t[i];
        const bool tight = tok.low == "." || tok.low == ")" || tok.low == "," || (i > 0 && (t[i - 1].low == "." || t[i - 1].low == "(")) ||
                           (tok.low == "(" && i > 0 && t[i - 1].kind == Kind::word && !reserved(t[i - 1]));
        if (i > 0 && !tight) out += ' ';
        switch (tok.kind) {
        case Kind::text: out += quote(tok.s); break;
        case Kind::quoted: out += quote_name(tok.s); break;
        case Kind::blob: out += "X'" + hex(tok.s) + "'"; break;
        default: out += tok.s;
        }
    }
    return out;
}

} // namespace ugarit::connectors::mysqlproxy
