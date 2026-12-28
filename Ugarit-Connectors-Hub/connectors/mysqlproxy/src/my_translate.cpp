#include "my_translate.hpp"

#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <unordered_map>
#include <utility>

namespace ugarit::connectors::mysqlproxy {

namespace {

bool digits(std::string_view s) { return !s.empty() && s.find_first_not_of("0123456789") == std::string_view::npos; }

std::string trimmed(std::string_view s) {
    const std::size_t from = s.find_first_not_of(" \t\r\n");
    if (from == std::string_view::npos) return {};
    return std::string(s.substr(from, s.find_last_not_of(" \t\r\n") - from + 1));
}

// ---------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------

// A decimal number: its sign, the digits before the point and those behind it
struct Decimal {
    bool minus = false;
    std::string whole;
    std::string fraction;

    [[nodiscard]] std::string str() const { return (minus ? "-" : "") + whole + (fraction.empty() ? "" : "." + fraction); }
};

std::optional<Decimal> read_decimal(std::string_view raw) {
    std::string s = trimmed(raw);
    Decimal out;
    if (s.starts_with('-') || s.starts_with('+')) {
        out.minus = s[0] == '-';
        s.erase(0, 1);
    }
    if (const std::size_t e = s.find_first_of("eE"); e != std::string::npos) {
        const std::string_view power = std::string_view(s).substr(e + 1);
        const std::string_view plain = power.starts_with('-') || power.starts_with('+') ? power.substr(1) : power;
        if (!digits(plain) || plain.size() > 3 || !read_decimal(s.substr(0, e))) return std::nullopt;
        const double v = std::strtod(s.c_str(), nullptr);
        if (!std::isfinite(v)) return std::nullopt;
        std::array<char, 1200> buf{};
        const auto end = std::to_chars(buf.data(), buf.data() + buf.size(), v, std::chars_format::fixed).ptr;
        s.assign(buf.data(), end);
    }
    const std::size_t dot = s.find('.');
    out.whole = s.substr(0, dot);
    if (dot != std::string::npos) out.fraction = s.substr(dot + 1);
    if ((out.whole.empty() && out.fraction.empty()) || (!out.whole.empty() && !digits(out.whole)) || (!out.fraction.empty() && !digits(out.fraction))) return std::nullopt;
    out.whole.erase(0, std::min(out.whole.find_first_not_of('0'), out.whole.size()));
    if (out.whole.empty()) out.whole = "0";
    return out;
}

// Rounds to so many digits behind the point, a half away from zero, as MySQL does.
Decimal rounded(Decimal d, std::size_t scale) {
    if (d.fraction.size() <= scale) {
        d.fraction.resize(scale, '0');
        return d;
    }
    const bool up = d.fraction[scale] >= '5';
    d.fraction.resize(scale);
    std::string all = d.whole + d.fraction;
    if (up) {
        std::size_t i = all.size();
        while (i > 0 && all[i - 1] == '9') all[--i] = '0';
        if (i > 0) ++all[i - 1];
        else all.insert(all.begin(), '1');
    }
    d.whole = all.substr(0, all.size() - scale);
    d.fraction = all.substr(all.size() - scale);
    return d;
}

bool zero(const std::string &s) { return s.find_first_not_of('0') == std::string::npos; }

struct Moment {
    std::string date;
    std::string clock; // empty at midnight
};

// 2026-1-2, 2026-01-02T10:20:30.500 and 20260102102030
std::optional<Moment> read_moment(std::string_view raw) {
    const std::string s = trimmed(raw);
    std::array<int, 6> v{};
    std::size_t n = 0;
    std::string fraction;
    if (digits(s) && (s.size() == 8 || s.size() == 14)) {
        v[0] = std::stoi(s.substr(0, 4));
        for (std::size_t at = 4; at < s.size(); at += 2) v[++n] = std::stoi(s.substr(at, 2));
        ++n;
    } else {
        std::size_t i = 0;
        while (n < 6) {
            const std::size_t from = i;
            while (i < s.size() && s[i] >= '0' && s[i] <= '9' && i - from < 4) ++i;
            if (i == from || (n == 0 && i - from != 4) || (n > 0 && i - from > 2)) return std::nullopt;
            v[n++] = std::stoi(s.substr(from, i - from));
            if (i == s.size()) break;
            const char c = s[i];
            const bool fits = n < 3 ? c == '-' || c == '/' || c == '.' : n == 3 ? c == ' ' || c == 'T' : n < 6 ? c == ':' : c == '.' || c == 'Z';
            if (!fits) return std::nullopt;
            ++i;
        }
        if (i > 0 && i <= s.size() && s[i - 1] == '.') fraction = s.substr(i);
        else if (i < s.size()) return std::nullopt;
        if (fraction.ends_with('Z')) fraction.pop_back();
        if (!fraction.empty() && !digits(fraction)) return std::nullopt;
        if (n < 3) return std::nullopt;
    }
    if (v[1] < 1 || v[1] > 12 || v[2] < 1 || v[2] > 31 || v[3] > 23 || v[4] > 59 || v[5] > 59) return std::nullopt;
    fraction.resize(std::min<std::size_t>(fraction.size(), 6));
    while (fraction.ends_with('0')) fraction.pop_back();
    std::array<char, 80> buf{};
    Moment out;
    std::snprintf(buf.data(), buf.size(), "%04d-%02d-%02d", v[0], v[1], v[2]);
    out.date = buf.data();
    std::snprintf(buf.data(), buf.size(), "%02d:%02d:%02d", v[3], v[4], v[5]);
    out.clock = buf.data();
    if (!fraction.empty()) out.clock += "." + fraction;
    if (out.clock == "00:00:00") out.clock.clear();
    return out;
}

// A literal at i, also with a sign. Its end is written to end.
bool literal_at(const Tokens &t, std::size_t i, std::size_t &end) {
    if ((is(t, i, "-") || is(t, i, "+")) && i + 1 < t.size() && t[i + 1].kind == Kind::number) {
        end = i + 2;
        return true;
    }
    end = i + 1;
    return is_literal(t, i);
}

bool is_null(const Tokens &v) { return v.size() == 1 && v[0].low == "null"; }

// The value as MySQL would show it: 12 for 12, '12' and TRUE gives 1.
std::string plain(const Tokens &v) {
    if (v.size() == 2) return (v[0].low == "-" ? "-" : "") + v[1].s;
    if (v[0].low == "true") return "1";
    if (v[0].low == "false") return "0";
    return v[0].s;
}

std::size_t characters(std::string_view s) {
    return static_cast<std::size_t>(std::count_if(s.begin(), s.end(), [](char c) { return (static_cast<unsigned char>(c) & 0xC0U) != 0x80U; }));
}

Tokens signed_number(const std::string &s) {
    if (s.starts_with('-')) return {symbol("-"), number(s.substr(1))};
    return {number(s)};
}

[[noreturn]] void wrong_value(const char *kind, const std::string &value, const ColumnInfo &c) {
    throw SqlError{std::string("Incorrect ") + kind + " value: '" + value.substr(0, 100) + "' for column '" + c.name + "'", 1366, "HY000"};
}

[[noreturn]] void wrong_time(const char *kind, const std::string &value, const ColumnInfo &c) {
    throw SqlError{std::string("Incorrect ") + kind + " value: '" + value.substr(0, 100) + "' for column '" + c.name + "'", 1292, "22007"};
}

// The number of a value for a column of numbers. Bytes such as b'1' and x'0f' count as a number.
std::optional<Decimal> number_of(const Tokens &v) {
    if (v.size() == 1 && v[0].kind == Kind::blob && v[0].s.size() <= 7) {
        std::uint64_t n = 0;
        for (const unsigned char c : v[0].s) n = (n << 8U) | c;
        return read_decimal(std::to_string(n));
    }
    return read_decimal(plain(v));
}

std::string time_text(const Moment &m) { return m.date + " " + (m.clock.empty() ? "00:00:00" : m.clock); }

} // namespace

Tokens value_for(const ColumnInfo &c, const Tokens &v) {
    if (is_null(v)) return v;
    const std::string s = plain(v);
    switch (c.type) {
    case Type::bigint: {
        const auto d = number_of(v);
        if (!d) wrong_value("integer", s, c);
        return signed_number(rounded(*d, 0).str());
    }
    case Type::real: {
        const auto d = number_of(v);
        if (!d) wrong_value("DOUBLE", s, c);
        return signed_number(v[0].kind == Kind::blob ? d->str() : trimmed(s));
    }
    case Type::decimal: {
        const auto d = number_of(v);
        if (!d) wrong_value("decimal", s, c);
        return {text(rounded(*d, static_cast<std::size_t>(c.scale)).str())};
    }
    case Type::boolean: {
        if (same(s, "true") || same(s, "false")) return {word(same(s, "true") ? "TRUE" : "FALSE")};
        const auto d = number_of(v);
        if (!d) wrong_value("integer", s, c);
        return {word(zero(d->whole) && zero(d->fraction) ? "FALSE" : "TRUE")};
    }
    case Type::date: {
        const auto m = read_moment(s);
        if (!m) wrong_time("date", s, c);
        return {text(m->date)};
    }
    case Type::timestamp: {
        const auto m = read_moment(s);
        if (!m) wrong_time("datetime", s, c);
        return {text(time_text(*m))};
    }
    case Type::text:
        if (c.length > 0 && characters(s) > static_cast<std::size_t>(c.length)) throw SqlError{"Data too long for column '" + c.name + "'", 1406, "22001"};
        return {text(s)};
    case Type::blob: {
        Token b = text(s);
        b.kind = Kind::blob;
        return {b};
    }
    case Type::geometry:
    case Type::xml: return v;
    }
    return v;
}

namespace {

// ---------------------------------------------------------------------------
// Which tables and columns a statement names
// ---------------------------------------------------------------------------

struct Source {
    std::string alias; // how the statement names it
    Tokens shown;      // how the translated statement names it
    const TableInfo *table = nullptr;
    int depth = 0;
    std::size_t at = 0;
    bool has_alias = false;
};

using Sources = std::vector<Source>;

Token fixed(std::string s) {
    Token out = name(std::move(s));
    out.fixed = true;
    return out;
}

// The names after FROM, JOIN, UPDATE and INTO become those of the server.
Sources read_sources(Tokens &t, const Env &env) {
    struct Level {
        bool from = false;
        bool expects = false;
        bool derived = false;
        bool function = false;
    };
    Sources out;
    std::vector<Level> levels(1);
    const bool changes = is(t, 0, "update") || is(t, 0, "delete");
    const auto read_alias = [&](std::size_t &i) -> std::string { // i is behind the table; moves behind the alias
        const std::size_t as = is(t, i, "as") ? i + 1 : i;
        if (as >= t.size() || (t[as].kind != Kind::quoted && t[as].kind != Kind::text && (t[as].kind != Kind::word || reserved(t[as]))) || (as == i && is(t, as + 1, "("))) return {};
        i = as + 1;
        return t[as].s;
    };
    for (std::size_t i = 0; i < t.size(); ++i) {
        const std::string s = t[i].low;
        Level &level = levels.back();
        if (s == "(") {
            const bool query = is(t, i + 1, "select") || is(t, i + 1, "with");
            Level inner;
            if (level.expects) {
                inner.derived = query;
                inner.from = inner.expects = !query;
                level.expects = false;
            }
            inner.function = !query && i > 0 && t[i - 1].kind == Kind::word && !reserved(t[i - 1]);
            levels.push_back(inner);
            if (levels.size() > 200) throw SqlError{"The brackets are nested too deeply"};
            continue;
        }
        if (s == ")") {
            const bool derived = level.derived;
            if (levels.size() == 1) throw SqlError{"There is a ) without its ("};
            levels.pop_back();
            if (derived) {
                std::size_t next = i + 1;
                if (const std::string alias = read_alias(next); !alias.empty()) {
                    out.push_back({alias, {fixed(alias)}, nullptr, static_cast<int>(levels.size()) - 1, i, true});
                    t[next - 1] = fixed(alias);
                    i = next - 1;
                }
            }
            continue;
        }
        if (t[i].kind == Kind::word) {
            if (s == "from" && !level.function) {
                level.from = level.expects = true;
                continue;
            }
            if ((s == "update" && i == 0) || (s == "into" && !level.from)) {
                level.from = level.expects = true;
                continue;
            }
            if ((s == "join" || s == "straight_join") && level.from) {
                level.expects = true;
                continue;
            }
            if (s == "where" || s == "group" || s == "order" || s == "having" || s == "limit" || s == "union" || s == "set" || s == "for" || s == "window" || s == "select" || s == "values") {
                level.from = level.expects = false;
                continue;
            }
            if (s == "using" && level.from && is(t, i + 1, "(") && out.size() > 1) { // USING (a, b) becomes ON.
                const std::size_t end = closing(t, i + 1);
                Tokens on{word("ON")};
                for (const Tokens &c : split(t, i + 2, end)) {
                    const auto left = std::find_if(out.begin(), out.end() - 1, [&](const Source &x) { return c.size() == 1 && x.depth == out.back().depth && x.table != nullptr && x.table->column(c[0].s) != nullptr; });
                    if (left == out.end() - 1) throw SqlError{"The column of USING is not known in the table on the left", 1054, "42S22"};
                    if (on.size() > 1) on.push_back(word("AND"));
                    append(on, left->shown);
                    append(on, {symbol("."), fixed(left->table->column(c[0].s)->name), symbol("=")});
                    append(on, out.back().shown);
                    const ColumnInfo *right = out.back().table != nullptr ? out.back().table->column(c[0].s) : nullptr;
                    append(on, {symbol("."), fixed(right != nullptr ? right->name : c[0].s)});
                }
                t.erase(t.begin() + static_cast<std::ptrdiff_t>(i), t.begin() + static_cast<std::ptrdiff_t>(std::min(end + 1, t.size())));
                t.insert(t.begin() + static_cast<std::ptrdiff_t>(i), on.begin(), on.end());
                i += on.size() - 1;
                continue;
            }
        }
        if (s == "," && level.from) {
            level.expects = true;
            continue;
        }
        if (!level.expects || !is_name(t, i) || (t[i].kind == Kind::word && (reserved(t[i]) || s == "dual"))) continue;
        level.expects = false;
        const bool into = i > 0 && t[i - 1].low == "into";
        const TableName n = read_table_name(t, i);
        const TableInfo *table = find_table(n, env);
        const Tokens real = server_name(n, t[i], env);
        std::copy(real.begin(), real.end(), t.begin() + static_cast<std::ptrdiff_t>(i));
        std::size_t next = n.end;
        const std::string alias = into || is(t, next, "(") ? std::string() : read_alias(next);
        Source source{alias.empty() ? n.name : alias, {}, table, static_cast<int>(levels.size()) - 1, i, !alias.empty()};
        if (!alias.empty() && changes && levels.size() == 1) { // UPDATE and DELETE of the server know no alias.
            t.erase(t.begin() + static_cast<std::ptrdiff_t>(n.end), t.begin() + static_cast<std::ptrdiff_t>(next));
            next = n.end;
            source.shown = {real.back()};
        } else if (!alias.empty()) {
            t[next - 1] = fixed(alias);
            source.shown = {t[next - 1]};
        } else {
            source.shown = {real.back()};
        }
        out.push_back(std::move(source));
        i = next - 1;
    }
    if (levels.size() > 1) throw SqlError{"There is a ( without its )"};
    return out;
}

const ColumnInfo *find_column(const Sources &sources, std::string_view qualifier, std::string_view column, const TableInfo **table = nullptr) {
    const ColumnInfo *found = nullptr;
    for (const Source &s : sources) {
        if (s.table == nullptr || (!qualifier.empty() && !same(s.alias, qualifier) && !same(s.shown.back().s, qualifier))) continue;
        const ColumnInfo *c = s.table->column(column);
        if (c == nullptr) continue;
        if (found != nullptr && (found->type != c->type || found->scale != c->scale)) return nullptr; // Which one is meant?
        if (found == nullptr && table != nullptr) *table = s.table;
        found = c;
    }
    return found;
}

// The column at i, with its table and schema in front. Its end is written to end.
const ColumnInfo *column_at(const Tokens &t, std::size_t i, std::size_t &end, const Sources &sources) {
    if (!is_name(t, i) || (t[i].kind == Kind::word && reserved(t[i])) || (i > 0 && t[i - 1].low == ".")) return nullptr;
    end = i + 1;
    while (is(t, end, ".") && is_name(t, end + 1)) end += 2;
    if (is(t, end, "(") || is(t, end, ".") || end - i > 5) return nullptr;
    return find_column(sources, end - i > 1 ? std::string_view(t[end - 3].s) : std::string_view(), t[end - 1].s);
}

bool sets(const std::string &s) { return s == "union" || s == "except" || s == "intersect"; }

// (SELECT …) UNION (SELECT …): the server wants no brackets there.
void open_unions(Tokens &t) {
    int n = 0;
    for (std::size_t i = 0; i < t.size(); ++i) {
        if (!is(t, i, "(") || !is(t, i + 1, "select")) continue;
        const std::size_t end = closing(t, i);
        const std::size_t before = i > 0 && (is(t, i - 1, "all") || is(t, i - 1, "distinct")) ? i - 1 : i;
        const bool second = before > 0 && sets(t[before - 1].low);
        const bool first = (i == 0 || is(t, i - 1, "(") || is(t, i - 1, "as")) && end + 1 < t.size() && sets(t[end + 1].low);
        if (!first && !second) continue;
        const Tokens tail{word("AS"), fixed("part" + std::to_string(++n))};
        t.insert(t.begin() + static_cast<std::ptrdiff_t>(end) + 1, tail.begin(), tail.end());
        const Tokens head{word("SELECT"), symbol("*"), word("FROM")};
        t.insert(t.begin() + static_cast<std::ptrdiff_t>(i), head.begin(), head.end());
        i += 3;
    }
}

bool time_unit(const std::string &s) {
    static const std::unordered_set<std::string> units{"microsecond", "second", "minute", "hour", "day", "week", "month", "quarter", "year"};
    return units.contains(s);
}

// Where the value of a column of SELECT ends. Behind it is its alias, with or without AS.
std::size_t value_end(const Tokens &item) {
    const std::size_t n = item.size();
    if (n > 2 && item[n - 2].low == "as" && item[n - 1].kind != Kind::symbol) return n - 2;
    if (n < 2) return n;
    const Token &before = item[n - 2];
    const Token &last = item[n - 1];
    const bool operand = (before.kind != Kind::word && before.kind != Kind::symbol) || before.low == ")" || before.low == "end" || before.low == "null" || before.low == "true" || before.low == "false" ||
                         (before.kind == Kind::word && !reserved(before));
    const bool alias = last.kind == Kind::quoted || last.kind == Kind::text || (last.kind == Kind::word && !reserved(last));
    if (!operand || !alias || (n > 2 && ((time_unit(last.low) && item[n - 3].low == "interval") || item[n - 3].low == "collate"))) return n;
    return n - 1;
}

const std::unordered_set<std::string> &select_modifiers() {
    static const std::unordered_set<std::string> words{"distinct", "distinctrow", "all", "sql_no_cache", "sql_cache", "high_priority", "sql_small_result", "sql_big_result", "sql_buffer_result", "straight_join"};
    return words;
}

// MySQL lets GROUP BY, HAVING and the expressions of ORDER BY use the aliases of the SELECT, and an alias can be a text.
void expand_aliases(Tokens &t, const Sources &sources) {
    for (std::size_t i = 0; i < t.size(); ++i) {
        if (!is(t, i, "select")) continue;
        std::size_t begin = i + 1;
        while (begin < t.size() && t[begin].kind == Kind::word && select_modifiers().contains(t[begin].low)) ++begin;
        std::size_t end = begin;
        std::map<std::string, std::size_t> at; // the clauses of this SELECT
        for (int depth = 0; end < t.size(); ++end) {
            const std::string &s = t[end].low;
            if (s == "(") ++depth;
            else if (s == ")" && --depth < 0) break;
            if (depth != 0 || t[end].kind != Kind::word) continue;
            if (sets(s)) break;
            if (s == "from" || s == "where" || s == "group" || s == "having" || s == "window" || s == "order" || s == "limit" || s == "for" || s == "lock") at.emplace(s, end);
        }
        const auto next = [&](std::size_t from) {
            std::size_t out = end;
            for (const auto &[clause, place] : at)
                if (place > from) out = std::min(out, place);
            return out;
        };
        std::map<std::string, Tokens> aliases;
        std::vector<std::size_t> texts; // aliases that are texts
        std::size_t place = begin;
        for (const Tokens &item : split(t, begin, next(i))) {
            const std::size_t n = value_end(item);
            if (n < item.size()) {
                aliases[lower(item.back().s)] = part(item, 0, n);
                if (item.back().kind == Kind::text) texts.push_back(place + item.size() - 1);
            }
            place += item.size() + 1;
        }
        for (const char *clause : {"order", "having", "group"}) { // from the back, so that the places stay right
            const auto found = at.find(clause);
            if (found == at.end()) continue;
            const std::size_t from = found->second + (found->first == "having" ? 1 : 2);
            for (std::size_t k = std::min(next(found->second), t.size()); k-- > from;) {
                if (!is_name(t, k) || t[k].fixed || t[k - 1].low == "." || is(t, k + 1, ".") || is(t, k + 1, "(")) continue;
                const auto alias = aliases.find(lower(t[k].s));
                if (alias == aliases.end()) continue;
                const Tokens &value = alias->second;
                if (value.size() == 1 && same(value[0].s, t[k].s)) continue;
                if (found->first == "group" && find_column(sources, "", t[k].s) != nullptr) continue;
                const bool alone = (k == from || is(t, k - 1, ",")) && (k + 1 >= next(found->second) || is(t, k + 1, ",") || is(t, k + 1, "asc") || is(t, k + 1, "desc"));
                if (found->first == "order" && alone) continue;
                Tokens inner = value;
                if (inner.size() > 1) {
                    inner.insert(inner.begin(), symbol("("));
                    inner.push_back(symbol(")"));
                }
                t.erase(t.begin() + static_cast<std::ptrdiff_t>(k));
                t.insert(t.begin() + static_cast<std::ptrdiff_t>(k), inner.begin(), inner.end());
            }
        }
        for (std::size_t k = texts.size(); k-- > 0;) {
            t[texts[k]] = fixed(t[texts[k]].s);
            if (!is(t, texts[k] - 1, "as")) t.insert(t.begin() + static_cast<std::ptrdiff_t>(texts[k]), word("AS"));
        }
    }
}

// WHERE 1 and WHERE stock: the server wants conditions there and not numbers.
void fix_conditions(Tokens &t, const Sources &sources) {
    static const std::unordered_set<std::string> before{"where", "and", "or", "not", "having", "when", "on", "&&", "||", "!"};
    static const std::unordered_set<std::string> after{"and", "or", "&&", "||", "then", "where", "group", "having", "order", "limit", "union", "for", "lock", "join", "left", "right", "inner", "cross"};
    for (std::size_t i = 1; i < t.size(); ++i) {
        std::size_t end = i + 1;
        const bool is_number = t[i].kind == Kind::number;
        const ColumnInfo *c = is_number ? nullptr : column_at(t, i, end, sources);
        if (!is_number && (c == nullptr || (c->type != Type::bigint && c->type != Type::real && c->type != Type::decimal))) continue;
        std::size_t left = i - 1;
        while (left > 0 && is(t, left, "(")) --left;
        std::size_t right = end;
        while (is(t, right, ")")) ++right;
        if (!before.contains(t[left].low) || t[left].kind == Kind::text || (right < t.size() && !after.contains(t[right].low))) continue;
        if (is(t, left, "and")) { // BETWEEN 1 AND 5
            std::size_t k = left;
            int depth = 0;
            while (k > 0 && !is(t, --k, "between")) {
                if (is(t, k, ")")) ++depth;
                else if (is(t, k, "(") && --depth < 0) break;
                else if (depth == 0 && (before.contains(t[k].low) || t[k].low == "select")) break;
            }
            if (is(t, k, "between")) continue;
        }
        if (is_number) {
            t[i] = word(zero(t[i].s) || t[i].s == "0.0" ? "FALSE" : "TRUE");
        } else {
            const Tokens test{symbol("<>"), number("0")};
            t.insert(t.begin() + static_cast<std::ptrdiff_t>(end), test.begin(), test.end());
        }
    }
}

// The names of columns become those of the server, in quotes.
void fix_columns(Tokens &t, const Sources &sources) {
    std::map<std::string, std::string> aliases; // of the SELECT, those with capital letters
    for (std::size_t i = 1; i + 1 <= t.size(); ++i)
        if (t[i - 1].low == "as" && is_name(t, i) && !t[i].fixed && !is(t, i + 1, "(") && !is(t, i + 1, ")") && t[i].s != lower(t[i].s)) aliases[lower(t[i].s)] = t[i].s;
    for (std::size_t i = 0; i < t.size(); ++i) {
        if (t[i].fixed || !is_name(t, i) || (t[i].kind == Kind::word && reserved(t[i])) || (i > 0 && (t[i - 1].low == "." || t[i - 1].low == "collate" || t[i - 1].low == "as"))) {
            if (i > 0 && t[i - 1].low == "as" && is_name(t, i) && !t[i].fixed && aliases.contains(lower(t[i].s)) && !is(t, i + 1, "(") && !is(t, i + 1, ")")) t[i] = fixed(aliases[lower(t[i].s)]);
            continue;
        }
        if (is(t, i + 1, "(") || (i + 1 < t.size() && t[i + 1].kind == Kind::text && t[i].kind == Kind::word)) continue;
        if (time_unit(t[i].low) && i >= 2 && (t[i - 2].low == "interval" || t[i - 1].low == ")")) continue;
        std::size_t end = i + 1;
        while (is(t, end, ".") && (is_name(t, end + 1) || is(t, end + 1, "*"))) end += 2;
        if (is(t, end, "(")) {
            i = end;
            continue;
        }
        if (end - i == 1) {
            const ColumnInfo *c = nullptr;
            for (const Source &s : sources)
                if (c == nullptr && s.table != nullptr) c = s.table->column(t[i].s);
            if (c != nullptr) t[i] = fixed(c->name);
            else if (const auto a = aliases.find(lower(t[i].s)); a != aliases.end()) t[i] = fixed(a->second);
            continue;
        }
        const std::size_t last = end - 1;
        const std::string_view schema = end - i == 5 ? std::string_view(t[i].s) : std::string_view();
        const auto it = std::find_if(sources.begin(), sources.end(), [&](const Source &s) {
            return same(s.alias, t[last - 2].s) && (schema.empty() || (s.table != nullptr && same(s.table->schema, schema)));
        });
        if (it != sources.end()) {
            if (it->table != nullptr && t[last].low != "*") {
                const ColumnInfo *c = it->table->column(t[last].s);
                if (c != nullptr) t[last] = fixed(c->name);
            }
            t[last - 2] = it->shown.back();
            if (!schema.empty()) t[i] = fixed(it->table->schema);
        }
        i = last;
    }
}

// ---------------------------------------------------------------------------
// Values beside columns: id = '1' and active = 1 need the type of the column.
// ---------------------------------------------------------------------------

bool compares(const std::string &s) { return s == "=" || s == "<>" || s == "!=" || s == "<" || s == ">" || s == "<=" || s == ">=" || s == "<=>"; }

bool calculates(const Token &t) {
    static const std::unordered_set<std::string> signs{"+", "-", "*", "/", "%", "&", "|", "^", "~", "<<", ">>", "||", ".", "div", "mod", "interval", "->", "->>"};
    return (t.kind == Kind::symbol || t.kind == Kind::word) && signs.contains(t.low);
}

bool simple_before(const Tokens &out) { return out.empty() || (!calculates(out.back()) && !compares(out.back().low)); }
bool simple_after(const Tokens &t, std::size_t i) { return i >= t.size() || (!calculates(t[i]) && !is(t, i, "(")); }

std::string mirrored(const std::string &op) { return op == "<" ? ">" : op == ">" ? "<" : op == "<=" ? ">=" : op == ">=" ? "<=" : op; }

Tokens cast_to(Tokens value, const char *type) {
    Tokens out{word("CAST"), symbol("(")};
    append(out, value);
    append(out, {word("AS"), word(type), symbol(")")});
    return out;
}

// column op value, in a form in which the server can compare them
Tokens comparison(const Tokens &column, const ColumnInfo &c, const std::string &op, const Tokens &v) {
    Tokens left = column;
    Tokens right = v;
    if (!is_null(v)) {
        const std::string s = plain(v);
        const auto d = c.type == Type::bigint || c.type == Type::real || c.type == Type::decimal || c.type == Type::boolean ? number_of(v) : std::nullopt;
        if (c.type == Type::bigint && d && !zero(d->fraction)) {
            left = cast_to(column, "DOUBLE");
            right = signed_number(d->str());
        } else if (c.type == Type::decimal && d) {
            // The server compares a DECIMAL with a number by its value, and with a text by its letters.
            const bool exact = d->whole.size() + d->fraction.size() <= 15;
            right = exact ? signed_number(d->str()) : Tokens{text(rounded(*d, static_cast<std::size_t>(c.scale)).str())};
        } else if (c.type == Type::boolean && d && !(zero(d->fraction) && (d->whole == "0" || d->whole == "1"))) {
            left = cast_to(column, "BIGINT");
            right = signed_number(d->str());
        } else if (c.type == Type::date) {
            const auto m = read_moment(s);
            if (!m) wrong_time("DATE", s, c);
            right = {text(m->clock.empty() ? m->date : time_text(*m))};
        } else if (c.type == Type::text) {
            right = {text(s)};
        } else {
            right = value_for(c, v);
        }
    }
    append(left, {symbol(op)});
    append(left, right);
    return left;
}

Tokens fix_values(const Tokens &t, const Sources &sources) {
    Tokens out;
    for (std::size_t i = 0; i < t.size(); ++i) {
        std::size_t end = 0;
        std::size_t last = 0;
        if (const ColumnInfo *c = column_at(t, i, end, sources); c != nullptr && simple_before(out)) {
            const Tokens column = part(t, i, end);
            if (end < t.size() && compares(t[end].low) && literal_at(t, end + 1, last) && simple_after(t, last)) {
                append(out, comparison(column, *c, t[end].low, part(t, end + 1, last)));
                i = last - 1;
                continue;
            }
            const std::size_t op = is(t, end, "not") ? end + 1 : end;
            const bool negated = op != end;
            if (is(t, op, "in") && is(t, op + 1, "(")) {
                const std::size_t close = closing(t, op + 1);
                const std::vector<Tokens> items = split(t, op + 2, close);
                const bool all = !items.empty() && std::all_of(items.begin(), items.end(), [](const Tokens &v) {
                    std::size_t e = 0;
                    return literal_at(v, 0, e) && e == v.size();
                });
                if (all) {
                    Tokens list;
                    bool whole = true;
                    if (c->type == Type::bigint)
                        for (const Tokens &v : items)
                            if (const auto d = number_of(v); d && !zero(d->fraction)) whole = false;
                    for (const Tokens &v : items) {
                        if (!list.empty()) list.push_back(symbol(","));
                        const auto d = number_of(v);
                        if (is_null(v)) append(list, v);
                        else if (c->type == Type::bigint && !whole && d) append(list, signed_number(d->fraction.empty() ? d->whole + ".0" : d->str()));
                        else if (c->type == Type::decimal && d && d->fraction.size() > static_cast<std::size_t>(c->scale) && !zero(d->fraction.substr(static_cast<std::size_t>(c->scale)))) append(list, {text(d->str())});
                        else if (c->type == Type::date) append(list, part(comparison(column, *c, "=", v), column.size() + 1, 99));
                        else if (c->type == Type::text) append(list, {text(plain(v))});
                        else append(list, value_for(*c, v));
                    }
                    append(out, whole ? column : cast_to(column, "DOUBLE"));
                    if (negated) out.push_back(word("NOT"));
                    append(out, {word("IN"), symbol("(")});
                    append(out, list);
                    out.push_back(symbol(")"));
                    i = close;
                    continue;
                }
            }
            if (is(t, op, "between") && literal_at(t, op + 1, last) && is(t, last, "and")) {
                std::size_t second = 0;
                if (literal_at(t, last + 1, second) && simple_after(t, second)) {
                    if (negated) out.push_back(word("NOT"));
                    out.push_back(symbol("("));
                    append(out, comparison(column, *c, ">=", part(t, op + 1, last)));
                    out.push_back(word("AND"));
                    append(out, comparison(column, *c, "<=", part(t, last + 1, second)));
                    out.push_back(symbol(")"));
                    i = second - 1;
                    continue;
                }
            }
            if (is(t, op, "like") && c->type != Type::text) {
                append(out, cast_to(column, "TEXT"));
                i = end - 1;
                continue;
            }
            append(out, column);
            i = end - 1;
            continue;
        }
        if (literal_at(t, i, end) && end < t.size() && compares(t[end].low) && simple_before(out)) {
            if (const ColumnInfo *c = column_at(t, end + 1, last, sources); c != nullptr && simple_after(t, last)) {
                append(out, comparison(part(t, end + 1, last), *c, mirrored(t[end].low), part(t, i, end)));
                i = last - 1;
                continue;
            }
        }
        out.push_back(t[i]);
    }
    return out;
}

// ---------------------------------------------------------------------------
// Operators and functions
// ---------------------------------------------------------------------------

struct Context {
    const Env *env;
    const Sources *sources;
};

Tokens rewrite(const Tokens &t, const Context &c, bool inside);

// Where the operand that ends at the end of t begins: a name, a value, a function or a bracket.
std::size_t operand_begin(const Tokens &t) {
    if (t.empty()) return 0;
    std::size_t i = t.size() - 1;
    if (t[i].low == ")") {
        int depth = 0;
        for (;; --i) {
            if (t[i].low == ")") ++depth;
            else if (t[i].low == "(" && --depth == 0) break;
            if (i == 0) return 0;
        }
        if (i == 0 || !is_name(t, i - 1) || reserved(t[i - 1])) return i;
        --i;
    } else if (t[i].low == "end") {
        int depth = 0;
        for (;; --i) {
            if (t[i].low == "end") ++depth;
            else if (t[i].low == "case" && --depth == 0) return i;
            if (i == 0) return 0;
        }
    }
    while (i >= 2 && t[i - 1].low == "." && is_name(t, i - 2)) i -= 2;
    return i;
}

// The end of the operand that begins at i
std::size_t operand_end(const Tokens &t, std::size_t i) {
    while (is(t, i, "-") || is(t, i, "+") || is(t, i, "binary")) ++i;
    if (is(t, i, "case")) {
        int depth = 0;
        for (; i < t.size(); ++i) {
            if (t[i].low == "case") ++depth;
            else if (t[i].low == "end" && --depth == 0) return i + 1;
        }
        return i;
    }
    if (is(t, i, "(")) return std::min(closing(t, i) + 1, t.size());
    ++i;
    while (is(t, i, ".")) i += 2;
    if (is(t, i, "(")) i = closing(t, i) + 1;
    return std::min(i, t.size());
}

Tokens call(const char *function, const std::vector<Tokens> &args) {
    Tokens out{word(function), symbol("(")};
    for (std::size_t i = 0; i < args.size(); ++i) {
        if (i > 0) out.push_back(symbol(","));
        append(out, args[i]);
    }
    out.push_back(symbol(")"));
    return out;
}

Tokens brackets(Tokens t) {
    t.insert(t.begin(), symbol("("));
    t.push_back(symbol(")"));
    return t;
}

Tokens joined(std::initializer_list<Tokens> parts) {
    Tokens out;
    for (const Tokens &p : parts) append(out, p);
    return out;
}

Tokens piece(const Tokens &time, int from, int length) {
    return call("SUBSTRING", {cast_to(time, "TEXT"), {number(std::to_string(from))}, {number(std::to_string(length))}});
}

// The part of a time as a number. A date has no hours, so they are 0.
Tokens time_part(const Tokens &time, const std::string &unit) {
    const auto digits_at = [&](int from, int length) { return cast_to(call("COALESCE", {call("NULLIF", {piece(time, from, length), {text("")}}), {text("0")}}), "BIGINT"); };
    if (unit == "year") return cast_to(piece(time, 1, 4), "BIGINT");
    if (unit == "month") return cast_to(piece(time, 6, 2), "BIGINT");
    if (unit == "quarter") return brackets(joined({brackets(joined({cast_to(piece(time, 6, 2), "BIGINT"), {symbol("+"), number("2")}})), {symbol("/"), number("3")}}));
    if (unit == "day") return cast_to(piece(time, 9, 2), "BIGINT");
    if (unit == "hour") return digits_at(12, 2);
    if (unit == "minute") return digits_at(15, 2);
    if (unit == "second") return digits_at(18, 2);
    throw SqlError{"The time unit " + unit + " is not supported here", 1235, "42000"};
}

// INTERVAL n unit as the text that the server takes
Tokens interval_text(const Tokens &t, const Context &c, bool minus) {
    if (t.size() < 3 || t[0].low != "interval") throw SqlError{"An INTERVAL such as INTERVAL 1 DAY is needed"};
    std::string unit = t.back().low;
    if (!time_unit(unit) || unit == "microsecond") throw SqlError{"INTERVAL with " + t.back().s + " is not supported", 1235, "42000"};
    const Tokens amount = part(t, 1, t.size() - 1);
    std::int64_t times = unit == "quarter" ? 3 : 1;
    if (unit == "quarter") unit = "month";
    std::size_t end = 0;
    if (literal_at(amount, 0, end) && end == amount.size()) {
        const auto d = number_of(amount);
        if (!d) throw SqlError{"INTERVAL needs a number"};
        const std::int64_t n = std::strtoll(rounded(*d, 0).str().c_str(), nullptr, 10) * times * (minus ? -1 : 1);
        return {text(std::to_string(n) + " " + unit)};
    }
    Tokens n = brackets(rewrite(amount, c, true));
    if (minus) times = -times;
    if (times != 1) n = joined({n, {symbol("*")}, brackets(signed_number(std::to_string(times)))});
    return joined({cast_to(n, "TEXT"), {symbol("||"), text(" " + unit)}});
}

Tokens date_format(const Tokens &time, const std::string &format) {
    Tokens out;
    std::string plain_part;
    const auto add = [&](Tokens t) {
        if (!out.empty()) out.push_back(symbol("||"));
        append(out, t);
    };
    const auto flush = [&] {
        if (!plain_part.empty()) add({text(std::exchange(plain_part, {}))});
    };
    const auto clock = [&](int from, int length) {
        flush();
        add(call("COALESCE", {call("NULLIF", {piece(time, from, length), {text("")}}), {text(length == 8 ? "00:00:00" : "00")}}));
    };
    const auto date = [&](int from, int length) {
        flush();
        add(piece(time, from, length));
    };
    for (std::size_t i = 0; i < format.size(); ++i) {
        if (format[i] != '%' || i + 1 == format.size()) {
            plain_part += format[i];
            continue;
        }
        switch (format[++i]) {
        case 'Y': date(1, 4); break;
        case 'y': date(3, 2); break;
        case 'm': date(6, 2); break;
        case 'd': date(9, 2); break;
        case 'H': clock(12, 2); break;
        case 'i': clock(15, 2); break;
        case 's':
        case 'S': clock(18, 2); break;
        case 'T': clock(12, 8); break;
        case 'e':
        case 'c':
            flush();
            add(cast_to(cast_to(piece(time, format[i] == 'e' ? 9 : 6, 2), "BIGINT"), "TEXT"));
            break;
        case '%': plain_part += '%'; break;
        default: throw SqlError{std::string("DATE_FORMAT with %") + format[i] + " is not supported. %Y %y %m %c %d %e %H %i %s and %T are", 1235, "42000"};
        }
    }
    flush();
    return out.empty() ? Tokens{text("")} : brackets(out);
}

Tokens cast_function(const Tokens &value, const Tokens &type) {
    const std::string t = type.empty() ? "" : type[0].low;
    const std::vector<Tokens> sizes = is(type, 1, "(") ? split(type, 2, closing(type, 1)) : std::vector<Tokens>{};
    if (t == "signed" || t == "unsigned" || t == "bigint" || t == "int" || t == "integer" || t == "year") return cast_to(value, "BIGINT");
    if (t == "double" || t == "float" || t == "real") return cast_to(value, "DOUBLE");
    if (t == "decimal" || t == "numeric") return call("ROUND", {cast_to(value, "DOUBLE"), sizes.size() > 1 ? sizes[1] : Tokens{number("0")}});
    if (t == "char" || t == "varchar" || t == "nchar" || t == "text" || t == "json") return sizes.empty() ? cast_to(value, "TEXT") : call("LEFT", {cast_to(value, "TEXT"), sizes[0]});
    if (t == "date") return piece(value, 1, 10);
    if (t == "datetime" || t == "timestamp") return cast_to(value, "TEXT");
    if (t == "time") return piece(value, 12, 8);
    if (t == "binary" || t == "blob") return cast_to(value, "BLOB");
    if (t == "boolean" || t == "bool") return cast_to(value, "BOOLEAN");
    throw SqlError{"CAST to " + (type.empty() ? std::string("nothing") : type[0].s) + " is not supported", 1235, "42000"};
}

bool is_condition(const Tokens &t, const Context &c) {
    std::size_t end = 0;
    if (const ColumnInfo *column = column_at(t, 0, end, *c.sources); column != nullptr && end == t.size()) return column->type == Type::boolean;
    int depth = 0;
    for (std::size_t i = 0; i < t.size(); ++i) {
        const Token &tok = t[i];
        if (tok.low == "case") return false;
        if (tok.low == "(") ++depth;
        else if (tok.low == ")") --depth;
        else if (depth == 0 && (compares(tok.low) || tok.low == "is" || tok.low == "in" || tok.low == "like" || tok.low == "and" || tok.low == "or" || tok.low == "between" || tok.low == "not")) return true;
    }
    return false;
}

Tokens function(const Token &f, const Tokens &inner, const Context &c) {
    const std::string &n = f.low;
    const std::vector<Tokens> raw = split(inner, 0, inner.size());
    const auto find = [&](std::string_view w) { // at depth 0
        int depth = 0;
        for (std::size_t i = 0; i < inner.size(); ++i) {
            if (inner[i].low == "(") ++depth;
            else if (inner[i].low == ")") --depth;
            else if (depth == 0 && inner[i].low == w) return i;
        }
        return inner.size();
    };
    const auto r = [&](const Tokens &t) { return rewrite(t, c, true); };
    std::vector<Tokens> args;
    const auto need = [&](std::size_t least, std::size_t most) {
        if (raw.size() < least || raw.size() > most) throw SqlError{"Incorrect parameter count in the call to native function '" + f.s + "'", 1582, "42000"};
        for (const Tokens &a : raw) args.push_back(r(a));
    };
    if (n == "if") {
        need(3, 3);
        return joined({{word("CASE"), word("WHEN")}, args[0], {word("THEN")}, args[1], {word("ELSE")}, args[2], {word("END")}});
    }
    if (n == "isnull") {
        need(1, 1);
        return brackets(joined({args[0], {word("IS"), word("NULL")}}));
    }
    if (n == "length") return need(1, 1), call("OCTET_LENGTH", args);
    if (n == "character_length") return need(1, 1), call("CHAR_LENGTH", args);
    if (n == "mid" || n == "substring" || n == "substr") {
        if (const std::size_t from = find("from"); from < inner.size()) {
            const std::size_t last = find("for");
            args = {r(part(inner, 0, from)), r(part(inner, from + 1, last))};
            if (last < inner.size()) args.push_back(r(part(inner, last + 1, inner.size())));
        } else {
            need(2, 3);
        }
        return call("SUBSTRING", args);
    }
    if (n == "trim" && find("from") < inner.size()) {
        const std::size_t from = find("from");
        const bool side = is(inner, 0, "both") || is(inner, 0, "leading") || is(inner, 0, "trailing");
        if (from > (side ? 1U : 0U)) throw SqlError{"TRIM of other characters than blanks is not supported", 1235, "42000"};
        return call(is(inner, 0, "leading") ? "LTRIM" : is(inner, 0, "trailing") ? "RTRIM" : "TRIM", {r(part(inner, from + 1, inner.size()))});
    }
    if (n == "locate") return need(2, 2), call("INSTR", {args[1], args[0]});
    if (n == "position" && find("in") < inner.size()) return call("INSTR", {r(part(inner, find("in") + 1, inner.size())), r(part(inner, 0, find("in")))});
    if (n == "concat") { // One NULL makes the whole text NULL.
        need(1, 10000);
        if (args.size() == 1) return cast_to(args[0], "TEXT");
        Tokens out;
        for (const Tokens &a : args) {
            if (!out.empty()) out.push_back(symbol("||"));
            append(out, a.size() == 1 && a[0].kind == Kind::text ? a : cast_to(a, "TEXT"));
        }
        return brackets(out);
    }
    if (n == "space") return need(1, 1), call("REPEAT", {{text(" ")}, args[0]});
    if (n == "curdate" || n == "current_date") return {word("CURRENT_DATE")};
    if (n == "now" || n == "sysdate" || n == "localtime" || n == "localtimestamp" || n == "current_timestamp" || n == "utc_timestamp") return call("NOW", {});
    if (n == "utc_date") return {word("CURRENT_DATE")};
    if (n == "curtime" || n == "current_time" || n == "utc_time") return piece(call("NOW", {}), 12, 8);
    if (n == "year" || n == "month" || n == "day" || n == "hour" || n == "minute" || n == "second" || n == "quarter") return need(1, 1), time_part(args[0], n);
    if (n == "dayofmonth") return need(1, 1), time_part(args[0], "day");
    if (n == "extract" && find("from") == 1) return time_part(r(part(inner, 2, inner.size())), inner[0].low);
    if (n == "date") return need(1, 1), piece(args[0], 1, 10);
    if (n == "time") return need(1, 1), piece(args[0], 12, 8);
    if (n == "date_format") {
        if (raw.size() != 2 || raw[1].size() != 1 || raw[1][0].kind != Kind::text) throw SqlError{"DATE_FORMAT needs a time and a format in quotes", 1235, "42000"};
        return date_format(r(raw[0]), raw[1][0].s);
    }
    if ((n == "date_add" || n == "adddate" || n == "date_sub" || n == "subdate") && raw.size() == 2) {
        const bool minus = n == "date_sub" || n == "subdate";
        if (is(raw[1], 0, "interval")) return call("DATE_ADD", {r(raw[0]), interval_text(raw[1], c, minus)});
        if (n == "adddate" || n == "subdate") return call("DATE_ADD", {r(raw[0]), interval_text(joined({{word("INTERVAL")}, raw[1], {word("DAY")}}), c, minus)});
    }
    if (n == "datediff") {
        need(2, 2);
        return brackets(joined({brackets(joined({call("EPOCH_SECONDS", {piece(args[0], 1, 10)}), {symbol("-")}, call("EPOCH_SECONDS", {piece(args[1], 1, 10)})})), {symbol("/"), number("86400")}}));
    }
    if (n == "timestampdiff") {
        static const std::unordered_map<std::string, const char *> seconds{{"second", "1"}, {"minute", "60"}, {"hour", "3600"}, {"day", "86400"}, {"week", "604800"}};
        const auto it = raw.size() == 3 && raw[0].size() == 1 ? seconds.find(raw[0][0].low) : seconds.end();
        if (it == seconds.end()) throw SqlError{"TIMESTAMPDIFF works with SECOND, MINUTE, HOUR, DAY and WEEK", 1235, "42000"};
        return brackets(joined({brackets(joined({call("EPOCH_SECONDS", {r(raw[2])}), {symbol("-")}, call("EPOCH_SECONDS", {r(raw[1])})})), {symbol("/"), number(it->second)}}));
    }
    if (n == "unix_timestamp") return need(0, 1), call("EPOCH_SECONDS", args);
    if (n == "from_unixtime" && raw.size() == 1) return call("DATE_ADD", {{text("1970-01-01 00:00:00")}, joined({cast_to(r(raw[0]), "TEXT"), {symbol("||"), text(" second")}})});
    if (n == "cast" && find("as") < inner.size()) return cast_function(r(part(inner, 0, find("as"))), part(inner, find("as") + 1, inner.size()));
    if (n == "convert") {
        if (find("using") < inner.size()) return brackets(r(part(inner, 0, find("using"))));
        if (raw.size() == 2) return cast_function(r(raw[0]), raw[1]);
    }
    if ((n == "sum" || n == "avg") && raw.size() == 1 && !is(raw[0], 0, "distinct") && is_condition(raw[0], c)) // The server adds no conditions.
        return call(n == "sum" ? "SUM" : "AVG", {joined({{word("CASE"), word("WHEN")}, r(raw[0]), {word("THEN"), number("1"), word("WHEN"), word("NOT")}, brackets(r(raw[0])), {word("THEN"), number("0"), word("END")}})});
    if (n == "json_unquote") return need(1, 1), brackets(args[0]);
    if (n == "group_concat" || n == "json_arrayagg" || n == "json_objectagg") throw SqlError{"UgaritDB has no " + f.s, 1235, "42000"};
    Tokens out{word(f.s), symbol("(")};
    append(out, rewrite(inner, c, true));
    out.push_back(symbol(")"));
    return out;
}

// LIKE of the server has no character that takes the meaning from % and _.
Tokens like(const std::string &pattern, bool negated) {
    std::string out;
    bool open = false;
    bool taken = false;
    for (std::size_t i = 0; i < pattern.size(); ++i) {
        if (pattern[i] == '\\' && i + 1 < pattern.size()) {
            ++i;
            taken = taken || pattern[i] == '%' || pattern[i] == '_';
        } else {
            open = open || pattern[i] == '%' || pattern[i] == '_';
        }
        out += pattern[i];
    }
    if (taken && open) throw SqlError{"LIKE with \\% or \\_ beside % or _ is not supported", 1235, "42000"};
    if (taken) return {symbol(negated ? "<>" : "="), text(out)};
    return negated ? Tokens{word("NOT"), word("LIKE"), text(out)} : Tokens{word("LIKE"), text(out)};
}

Tokens nonzero(const Tokens &operand, bool real) {
    if (operand.size() == 1 && operand[0].kind == Kind::number && !zero(operand[0].s)) return operand;
    if (real) return call("NULLIF", {joined({operand, {symbol("*"), number("1.0")}}), {number("0.0")}});
    return call("NULLIF", {operand, {number("0")}});
}

Tokens rewrite(const Tokens &t, const Context &c, bool inside) {
    static const std::unordered_set<std::string> hints{"sql_no_cache", "sql_cache", "high_priority", "sql_small_result", "sql_big_result", "sql_buffer_result", "straight_join", "all"};
    if (is(t, 0, "select") || is(t, 0, "with")) inside = false;
    Tokens out;
    const auto left_operand = [&] { // takes the operand before an operator from out
        const std::size_t from = operand_begin(out);
        Tokens left = part(out, from, out.size());
        out.resize(from);
        return left;
    };
    for (std::size_t i = 0; i < t.size(); ++i) {
        const Token &tok = t[i];
        const std::string &s = tok.low;
        if (tok.kind != Kind::word && tok.kind != Kind::symbol) {
            out.push_back(tok);
            continue;
        }
        if (i > 0 && t[i - 1].low == ".") {
            out.push_back(tok);
            continue;
        }
        const auto right_operand = [&](std::size_t from) { // moves i to its end
            const std::size_t end = operand_end(t, from);
            Tokens right = rewrite(part(t, from, end), c, true);
            i = end - 1;
            return right;
        };
        if (tok.kind == Kind::word && is(t, i + 1, "(") && (!reserved(tok) || s == "left" || s == "right" || s == "mod") && !tok.fixed) {
            const bool is_mod = s == "mod" && !out.empty() && !reserved(out.back()) && out.back().kind != Kind::symbol;
            if (!is_mod && s != "index" && s != "key") {
                const std::size_t end = closing(t, i + 1);
                append(out, function(tok, part(t, i + 2, end), c));
                i = end;
                continue;
            }
        }
        if (s == "select") {
            out.push_back(tok);
            while (i + 1 < t.size() && t[i + 1].kind == Kind::word && hints.contains(t[i + 1].low)) ++i;
            if (is(t, i + 1, "sql_calc_found_rows")) throw SqlError{"SQL_CALC_FOUND_ROWS is not supported. Use SELECT COUNT(*)", 1235, "42000"};
            continue;
        }
        if (s == "from" && is(t, i + 1, "dual")) {
            ++i;
            continue;
        }
        if (s == "straight_join") {
            out.push_back(word("JOIN"));
            continue;
        }
        if ((s == "use" || s == "force" || s == "ignore") && (is(t, i + 1, "index") || is(t, i + 1, "key"))) {
            std::size_t k = i + 2;
            while (k < t.size() && t[k].low != "(") ++k;
            i = closing(t, k);
            continue;
        }
        if (s == "lock" && is(t, i + 1, "in") && is(t, i + 2, "share")) {
            append(out, {word("FOR"), word("SHARE")});
            i += 3;
            continue;
        }
        if (s == "collate") {
            ++i;
            continue;
        }
        if (s == "binary" && i + 1 < t.size() && !is(t, i + 1, ")") && !is(t, i + 1, ",")) continue;
        if (s == "limit" && is(t, i + 2, ",")) {
            append(out, {tok, t[std::min(i + 3, t.size() - 1)], word("OFFSET"), t[i + 1]});
            i += 3;
            continue;
        }
        if (s == "over" && is(t, i + 1, "(")) {
            const std::size_t end = closing(t, i + 1);
            append(out, {tok, symbol("(")});
            append(out, rewrite(part(t, i + 2, end), c, true));
            out.push_back(symbol(")"));
            i = end;
            continue;
        }
        if (s == "(" && (is(t, i + 1, "select") || is(t, i + 1, "with"))) {
            const std::size_t end = closing(t, i);
            out.push_back(tok);
            append(out, rewrite(part(t, i + 1, end), c, false));
            out.push_back(symbol(")"));
            i = end;
            continue;
        }
        if (s == "order" && is(t, i + 1, "by") && !inside) {
            // MySQL puts NULL first, the server last.
            std::size_t end = i + 2;
            int depth = 0;
            for (; end < t.size(); ++end) {
                const std::string &w = t[end].low;
                if (w == "(") ++depth;
                else if (w == ")" && --depth < 0) break;
                else if (depth == 0 && t[end].kind == Kind::word && (w == "limit" || w == "for" || w == "lock" || w == "union" || w == "into" || w == "offset")) break;
            }
            append(out, {tok, t[i + 1]});
            bool first = true;
            for (Tokens item : split(t, i + 2, end)) {
                if (!first) out.push_back(symbol(","));
                first = false;
                const bool down = !item.empty() && item.back().low == "desc";
                if (!item.empty() && (down || item.back().low == "asc")) item.pop_back();
                std::size_t column_end = 0;
                const ColumnInfo *column = column_at(item, 0, column_end, *c.sources);
                append(out, rewrite(item, c, true));
                if (down) out.push_back(word("DESC"));
                if (column == nullptr || column_end != item.size() || column->nullable) append(out, {word("NULLS"), word(down ? "LAST" : "FIRST")});
            }
            i = end - 1;
            continue;
        }
        if (s == "&&") {
            out.push_back(word("AND"));
        } else if (s == "||" && !c.env->mode.pipes_as_concat) {
            out.push_back(word("OR"));
        } else if (s == "!") {
            out.push_back(word("NOT"));
        } else if (s == "/") { // 5 / 2 is 2.5, and a division by zero gives NULL.
            append(out, {symbol("*"), number("1.0"), symbol("/")});
            append(out, nonzero(right_operand(i + 1), true));
        } else if (s == "%" || (s == "mod" && !out.empty())) {
            out.push_back(symbol("%"));
            append(out, nonzero(right_operand(i + 1), false));
        } else if (s == "div") {
            const Tokens left = left_operand();
            append(out, cast_to(call("TRUNC", {joined({left, {symbol("*"), number("1.0"), symbol("/")}, nonzero(right_operand(i + 1), true)})}), "BIGINT"));
        } else if (s == "<=>") {
            const Tokens left = left_operand();
            const Tokens right = right_operand(i + 1);
            if (is_null(right)) append(out, brackets(joined({left, {word("IS"), word("NULL")}})));
            else if (is_literal(right, 0)) append(out, call("COALESCE", {joined({left, {symbol("=")}, right}), {word("FALSE")}}));
            else append(out, call("COALESCE", {joined({left, {symbol("=")}, right}), joined({left, {word("IS"), word("NULL"), word("AND")}, right, {word("IS"), word("NULL")}})}));
        } else if (s == "is" && (is(t, i + 1, "true") || is(t, i + 1, "false") || is(t, i + 1, "unknown") || (is(t, i + 1, "not") && (is(t, i + 2, "true") || is(t, i + 2, "false") || is(t, i + 2, "unknown"))))) {
            const bool negated = is(t, i + 1, "not");
            i += negated ? 2 : 1;
            if (is(t, i, "unknown")) {
                out.push_back(word("IS"));
                if (negated) out.push_back(word("NOT"));
                out.push_back(word("NULL"));
                continue;
            }
            const Tokens left = left_operand();
            Tokens test = call("COALESCE", {is(t, i, "true") ? left : joined({{word("NOT")}, left}), {word("FALSE")}});
            append(out, negated ? brackets(joined({{word("NOT")}, test})) : test);
        } else if ((s == "+" || s == "-") && is(t, i + 1, "interval")) {
            const std::size_t unit = operand_end(t, i + 2);
            const Tokens left = left_operand();
            append(out, call("DATE_ADD", {left, interval_text(part(t, i + 1, unit + 1), c, s == "-")}));
            i = unit;
        } else if (s == "xor") {
            throw SqlError{"XOR is not supported. Use (a) <> (b)", 1235, "42000"};
        } else if (s == "regexp" || s == "rlike") {
            throw SqlError{"UgaritDB has no regular expressions", 1235, "42000"};
        } else if (s == "like" && i + 1 < t.size() && t[i + 1].kind == Kind::text) {
            std::string pattern = t[i + 1].s;
            ++i;
            if (is(t, i + 1, "escape") && i + 2 < t.size() && t[i + 2].kind == Kind::text) {
                const std::string e = t[i + 2].s;
                i += 2;
                std::string changed;
                for (const char ch : pattern) {
                    if (e.size() == 1 && ch == e[0]) changed += '\\';
                    else if (ch == '\\' && e != "\\") changed += "\\\\";
                    else changed += ch;
                }
                pattern = changed;
            }
            const bool negated = !out.empty() && out.back().low == "not";
            if (negated) out.pop_back();
            append(out, like(pattern, negated));
        } else {
            out.push_back(tok);
        }
    }
    return out;
}

void check_brackets(const Tokens &t) {
    int depth = 0;
    for (const Token &tok : t) {
        if (tok.kind != Kind::symbol) continue;
        if (tok.low == "(" && ++depth > 200) throw SqlError{"The brackets are nested too deeply"};
        if (tok.low == ")" && --depth < 0) throw SqlError{"There is a ) without its ("};
    }
    if (depth != 0) throw SqlError{"There is a ( without its )"};
}

// Names, values, functions and operators of a part whose tables are known
Tokens finish(Tokens t, const Sources &sources, const Env &env) {
    fix_conditions(t, sources);
    fix_columns(t, sources);
    return rewrite(fix_values(t, sources), {&env, &sources}, false);
}

Tokens default_of(const ColumnInfo &c) { return c.def ? value_for(c, {text(*c.def)}) : Tokens{word("NULL")}; }

// The value of an expression for a column. Without cast_values the server gets it as it is.
Tokens expression_for(const ColumnInfo *c, const Tokens &v, const Sources &sources, const Env &env) {
    Tokens out = finish(v, sources, env);
    if (c == nullptr) return out;
    std::size_t end = 0;
    const ColumnInfo *from = column_at(v, 0, end, sources);
    if (c->type == Type::date && (from == nullptr || end != v.size() || from->type != Type::date)) return piece(brackets(out), 1, 10); // The server takes no time for a DATE.
    if (!env.cast_values) return out;
    switch (c->type) {
    case Type::bigint: return cast_to(call("ROUND", {cast_to(out, "DOUBLE")}), "BIGINT");
    case Type::real: return cast_to(out, "DOUBLE");
    case Type::decimal: return call("ROUND", {cast_to(out, "DOUBLE"), {number(std::to_string(c->scale))}});
    case Type::boolean: return brackets(joined({cast_to(out, "DOUBLE"), {symbol("<>"), number("0.0")}}));
    case Type::text:
    case Type::timestamp: return cast_to(out, "TEXT");
    default: return out;
    }
}

std::size_t find_word(const Tokens &t, std::size_t from, std::initializer_list<std::string_view> words) {
    int depth = 0;
    for (std::size_t i = from; i < t.size(); ++i) {
        if (t[i].low == "(") ++depth;
        else if (t[i].low == ")") --depth;
        else if (depth == 0 && t[i].kind == Kind::word && std::find(words.begin(), words.end(), t[i].low) != words.end()) return i;
    }
    return t.size();
}

Translated translate_insert(Tokens t, const Env &env) {
    Translated out;
    if (is(t, 0, "replace")) throw SqlError{"REPLACE is not supported. Use DELETE and INSERT", 1235, "42000"};
    std::size_t i = 1;
    while (is(t, i, "low_priority") || is(t, i, "delayed") || is(t, i, "high_priority")) ++i;
    if (is(t, i, "ignore")) throw SqlError{"INSERT IGNORE is not supported", 1235, "42000"};
    if (is(t, i, "into")) ++i;
    if (!is_name(t, i)) throw SqlError{"INSERT needs the name of a table"};
    const TableName n = read_table_name(t, i);
    const TableInfo *table = find_table(n, env);
    const Tokens target = server_name(n, t[i], env);
    i = n.end;
    if (const std::size_t d = find_word(t, i, {"duplicate"}); d < t.size() && t[d - 1].low == "on") throw SqlError{"INSERT … ON DUPLICATE KEY UPDATE is not supported", 1235, "42000"};

    std::vector<std::string> names;
    std::vector<std::vector<Tokens>> rows;
    bool named = false;
    if (is(t, i, "(") && !is(t, i + 1, "select") && !is(t, i + 1, "with")) {
        const std::size_t end = closing(t, i);
        for (const Tokens &c : split(t, i + 1, end)) {
            if (c.empty() || !is_name(c, c.size() - 1)) throw SqlError{"The names of the columns are not right"};
            names.push_back(c.back().s);
        }
        named = !names.empty();
        i = end + 1;
    }
    const bool as_set = is(t, i, "set");
    if (as_set) {
        rows.emplace_back();
        for (const Tokens &a : split(t, i + 1, t.size())) {
            const std::size_t eq = static_cast<std::size_t>(std::find_if(a.begin(), a.end(), [](const Token &x) { return x.low == "=" || x.low == ":="; }) - a.begin());
            if (eq == 0 || eq >= a.size()) throw SqlError{"SET needs column = value"};
            names.push_back(a[eq - 1].s);
            rows[0].push_back(part(a, eq + 1, a.size()));
        }
        named = true;
    }
    if (!named && table != nullptr)
        for (const ColumnInfo &c : table->columns) names.push_back(c.name);

    std::vector<const ColumnInfo *> columns;
    for (std::string &name : names) {
        columns.push_back(table != nullptr ? table->column(name) : nullptr);
        if (columns.back() != nullptr) name = columns.back()->name;
        else if (table != nullptr) throw SqlError{"Unknown column '" + name + "' in 'field list'", 1054, "42S22"};
    }
    const ColumnInfo *counter = nullptr;
    if (table != nullptr)
        for (const ColumnInfo &c : table->columns)
            if (!c.sequence.empty()) counter = &c;
    auto place = static_cast<std::size_t>(std::find(columns.begin(), columns.end(), counter) - columns.begin());

    Tokens sql{word("INSERT"), word("INTO")};
    append(sql, target);
    const auto put_names = [&] {
        if (names.empty()) return;
        sql.push_back(symbol("("));
        for (std::size_t k = 0; k < names.size(); ++k) {
            if (k > 0) sql.push_back(symbol(","));
            sql.push_back(name(names[k]));
        }
        sql.push_back(symbol(")"));
    };
    if (!as_set && !is(t, i, "values") && !is(t, i, "value")) { // INSERT … SELECT
        Tokens query = part(t, i, t.size());
        const bool boxed = is(query, 0, "(") && closing(query, 0) == query.size() - 1;
        if (boxed) query = part(query, 1, query.size() - 1);
        query = translate_query(query, env);
        if (counter != nullptr && place == columns.size() && is(query, 0, "select")) {
            names.insert(names.begin(), counter->name);
            const Tokens next{word("nextval"), symbol("("), text(counter->sequence), symbol(")"), symbol(",")};
            query.insert(query.begin() + 1, next.begin(), next.end());
        }
        if (named || counter != nullptr) put_names();
        append(sql, query);
        out.sql.push_back(to_sql(sql));
        return out;
    }
    if (!as_set) {
        ++i;
        while (i < t.size()) {
            if (is(t, i, "row")) ++i;
            if (!is(t, i, "(")) throw SqlError{"VALUES needs a list in brackets"};
            const std::size_t end = closing(t, i);
            rows.push_back(split(t, i + 1, end));
            i = end + 1;
            if (is(t, i, ",")) ++i;
            else if (i < t.size()) throw SqlError{"There is more behind the values than expected, at " + t[i].s.substr(0, 40)};
        }
    }
    if (table != nullptr && rows.size() == 1 && rows[0].empty()) { // VALUES (): every column gets its default.
        for (std::size_t k = 0; k < columns.size(); ++k) rows[0].push_back({word("DEFAULT")});
    }
    for (std::size_t r = 0; r < rows.size(); ++r)
        if (!names.empty() && rows[r].size() != names.size()) throw SqlError{"Column count doesn't match value count at row " + std::to_string(r + 1), 1136, "21S01"};
    if (counter != nullptr) {
        if (place == columns.size()) {
            columns.push_back(counter);
            names.push_back(counter->name);
            for (auto &row : rows) row.push_back({word("DEFAULT")});
        }
        const auto wants = [&](const Tokens &v) {
            return v.size() == 1 && (v[0].low == "default" || v[0].low == "null" || ((v[0].kind == Kind::number || v[0].kind == Kind::text) && !v[0].s.empty() && zero(v[0].s)));
        };
        const auto wanted = static_cast<std::size_t>(std::count_if(rows.begin(), rows.end(), [&](const auto &row) { return wants(row[place]); }));
        if (wanted > 0) {
            const std::vector<std::int64_t> ids = env.next_ids(counter->sequence, wanted);
            std::size_t used = 0;
            for (auto &row : rows)
                if (wants(row[place]) && used < ids.size()) row[place] = {number(std::to_string(ids[used++]))};
            if (!ids.empty()) out.last_id = static_cast<std::uint64_t>(ids[0]);
        }
    }
    put_names();
    sql.push_back(word("VALUES"));
    const Sources none;
    for (std::size_t r = 0; r < rows.size(); ++r) {
        sql.push_back(symbol(r == 0 ? "(" : ","));
        if (r > 0) sql.push_back(symbol("("));
        for (std::size_t k = 0; k < rows[r].size(); ++k) {
            if (k > 0) sql.push_back(symbol(","));
            const Tokens &v = rows[r][k];
            const ColumnInfo *c = k < columns.size() ? columns[k] : nullptr;
            std::size_t end = 0;
            if (c != nullptr && v.size() == 1 && v[0].low == "default") {
                if (!c->nullable && !c->def) throw SqlError{"Field '" + c->name + "' doesn't have a default value", 1364, "HY000"};
                append(sql, default_of(*c));
            } else if (c != nullptr && literal_at(v, 0, end) && end == v.size()) {
                append(sql, value_for(*c, v));
            } else {
                append(sql, expression_for(c, v, none, env));
            }
        }
        sql.push_back(symbol(")"));
    }
    out.sql.push_back(to_sql(sql));
    return out;
}

std::int64_t limit_value(const Tokens &t, std::size_t i) {
    std::int64_t n = -1;
    if (i < t.size() && (t[i].kind == Kind::number || t[i].kind == Kind::text)) std::from_chars(t[i].s.data(), t[i].s.data() + t[i].s.size(), n);
    if (n < 0 || i + 1 < t.size()) throw SqlError{"LIMIT needs a number"};
    return n;
}

Translated translate_change(Tokens t, const Env &env) { // UPDATE and DELETE
    Translated out;
    const bool update = is(t, 0, "update");
    std::size_t begin = 1;
    while (is(t, begin, "low_priority") || is(t, begin, "quick")) t.erase(t.begin() + 1);
    if (is(t, begin, "ignore")) throw SqlError{(update ? "UPDATE" : "DELETE") + std::string(" IGNORE is not supported"), 1235, "42000"};
    const Sources sources = read_sources(t, env);
    if (sources.empty()) throw SqlError{"The name of a table is missing"};
    const std::size_t order = find_word(t, 0, {"order", "limit"});
    const std::size_t limit = find_word(t, order, {"limit"});
    const std::size_t where = find_word(t, 0, {"where"});
    const Tokens condition = finish(part(t, where, order), sources, env);
    Tokens sql;
    if (update) {
        const std::size_t set = find_word(t, 0, {"set"});
        if (set == t.size()) throw SqlError{"UPDATE needs SET"};
        sql = part(t, 0, set + 1);
        bool first = true;
        for (Tokens a : split(t, set + 1, std::min(where, order))) {
            const auto eq = static_cast<std::size_t>(std::find_if(a.begin(), a.end(), [](const Token &x) { return x.low == "=" || x.low == ":="; }) - a.begin());
            if (eq == 0 || eq + 1 >= a.size()) throw SqlError{"SET needs column = value"};
            std::size_t end = 0;
            const ColumnInfo *c = column_at(a, 0, end, sources);
            if (!first) sql.push_back(symbol(","));
            first = false;
            append(sql, {name(c != nullptr ? c->name : a[eq - 1].kind == Kind::word ? lower(a[eq - 1].s) : a[eq - 1].s), symbol("=")});
            const Tokens v = part(a, eq + 1, a.size());
            if (c != nullptr && literal_at(v, 0, end) && end == v.size()) append(sql, value_for(*c, v));
            else if (c != nullptr && v.size() == 1 && v[0].low == "default") append(sql, default_of(*c));
            else append(sql, expression_for(c, v, sources, env));
        }
    } else {
        sql = part(t, 0, std::min(where, order));
    }
    append(sql, condition);
    if (limit < t.size()) {
        const std::int64_t n = limit_value(t, limit + 1);
        if (!update && limit == order) {
            append(sql, {word("LIMIT"), number(std::to_string(n))});
        } else {
            Tokens count{word("SELECT"), word("COUNT"), symbol("("), symbol("*"), symbol(")"), word("FROM")};
            append(count, part(t, sources[0].at, std::min(update ? find_word(t, 0, {"set"}) : where, order)));
            append(count, condition);
            out.count = to_sql(count);
            out.limit = n;
        }
    }
    out.sql.push_back(to_sql(sql));
    return out;
}

} // namespace

const ColumnInfo *TableInfo::column(std::string_view wanted) const {
    const ColumnInfo *found = nullptr;
    for (const ColumnInfo &c : columns) {
        if (c.name == wanted) return &c;
        if (found == nullptr && same(c.name, wanted)) found = &c;
    }
    return found;
}

std::string TableInfo::sql_name() const { return quote_name(schema) + "." + quote_name(name); }

const TableInfo *Model::table(std::string_view schema_name, std::string_view name) const {
    const std::string key = std::string(schema_name) + "." + std::string(name);
    if (const auto it = tables.find(key); it != tables.end()) return &it->second;
    for (const auto &[known, info] : tables)
        if (same(known, key)) return &info;
    return nullptr;
}

std::optional<std::string> Model::schema(std::string_view name) const {
    if (schemas.contains(std::string(name))) return std::string(name);
    for (const std::string &s : schemas)
        if (same(s, name)) return s;
    return std::nullopt;
}

TableName read_table_name(const Tokens &t, std::size_t i) {
    TableName out;
    if (!is_name(t, i)) throw SqlError{"The name of a table is missing"};
    out.name = t[i].s;
    out.end = i + 1;
    if (is(t, i + 1, ".") && is_name(t, i + 2)) {
        out.schema = out.name;
        out.name = t[i + 2].s;
        out.end = i + 3;
    }
    return out;
}

const TableInfo *find_table(const TableName &n, const Env &env) {
    return env.model->table(!n.schema.empty() ? n.schema : env.database.empty() ? "public" : env.database, n.name);
}

Tokens server_name(const TableName &n, const Token &written, const Env &env) {
    const TableInfo *table = find_table(n, env);
    const auto as_written = [&](const std::string &s) { return written.kind == Kind::word ? lower(s) : s; };
    Tokens out;
    if (!n.schema.empty()) {
        out.push_back(fixed(env.model->schema(n.schema).value_or(as_written(n.schema))));
        out.push_back(symbol("."));
    }
    out.push_back(fixed(table != nullptr ? table->name : as_written(n.name)));
    return out;
}

namespace {
std::string random_uuid() {
    std::string bytes(16, '\0');
    if (RAND_bytes(reinterpret_cast<unsigned char *>(bytes.data()), 16) != 1) throw SqlError{"There are no random numbers", 1105, "HY000"};
    bytes[6] = static_cast<char>((static_cast<unsigned char>(bytes[6]) & 0x0FU) | 0x40U);
    bytes[8] = static_cast<char>((static_cast<unsigned char>(bytes[8]) & 0x3FU) | 0x80U);
    std::string out = hex(bytes);
    for (const std::size_t at : {8U, 13U, 18U, 23U}) out.insert(at, "-");
    return out;
}
} // namespace

void put_values(Tokens &t, const Env &env) {
    const bool changes = is(t, 0, "create") || is(t, 0, "alter") || is(t, 0, "grant") || is(t, 0, "revoke") || is(t, 0, "drop");
    const bool reads = std::any_of(t.begin(), t.end(), [](const Token &x) { return x.low == "from"; }); // UUID() must differ in each row.
    for (std::size_t i = 0; i < t.size(); ++i) {
        if (t[i].kind == Kind::variable) {
            if (is(t, i + 1, ":=")) throw SqlError{"@name := value works only in SET", 1235, "42000"};
            t[i] = env.variable(t[i].low);
            continue;
        }
        if (t[i].kind != Kind::word || (i > 0 && t[i - 1].low == ".")) continue;
        const std::string &s = t[i].low;
        const bool called = is(t, i + 1, "(") && is(t, i + 2, ")");
        std::optional<Token> v;
        if (s == "current_user" && !changes) v = text(env.user);
        else if (!called) continue;
        else if (s == "database" || s == "schema") v = env.database.empty() ? word("NULL") : text(env.database);
        else if (s == "user" || s == "session_user" || s == "system_user") v = text(env.user);
        else if (s == "uuid" && !reads) v = text(random_uuid());
        else if (s == "version") v = env.variable("@@version");
        else if (s == "connection_id") v = number(std::to_string(env.connection_id));
        else if (s == "last_insert_id") v = number(std::to_string(env.last_insert_id));
        else if (s == "row_count") v = env.row_count < 0 ? text("-1") : number(std::to_string(env.row_count));
        else if (s == "found_rows") v = number(std::to_string(env.found_rows));
        if (!v) continue;
        if (called) t.erase(t.begin() + static_cast<std::ptrdiff_t>(i) + 1, t.begin() + static_cast<std::ptrdiff_t>(i) + 3);
        t[i] = *v;
    }
}

std::vector<Item> select_items(const Statement &statement, const Env &env) {
    Tokens t = statement.tokens;
    std::vector<Item> out;
    std::size_t i = 0;
    if (is(t, 0, "with")) i = find_word(t, 0, {"select"});
    while (is(t, i, "(")) ++i;
    if (!is(t, i, "select")) return out;
    t = part(t, i, t.size());
    const std::size_t end_of_first = find_word(t, 1, {"union", "except", "intersect"});
    t.resize(end_of_first);
    int depth = 0;
    for (std::size_t k = 0; k < t.size(); ++k) { // (SELECT …) UNION …: only up to its own bracket
        depth += t[k].low == "(" ? 1 : t[k].low == ")" ? -1 : 0;
        if (depth < 0) t.resize(k);
    }
    const std::size_t from = find_word(t, 1, {"from", "limit", "where", "order", "into", "for", "having"});
    Tokens changed = t;
    const Sources sources = read_sources(changed, env);
    std::size_t begin = 1;
    while (begin < t.size() && t[begin].kind == Kind::word && select_modifiers().contains(t[begin].low)) ++begin;
    for (const Tokens &item : split(t, begin, from)) {
        if (item.empty()) throw SqlError{"A column of SELECT is missing"};
        if (item.back().low == "*" && (item.size() == 1 || item[item.size() - 2].low == ".")) {
            bool any = false;
            for (const Source &s : sources) {
                if (s.depth != 0 || (item.size() > 1 && !same(s.alias, item[item.size() - 3].s))) continue;
                any = true;
                if (s.table == nullptr) out.push_back({"*", nullptr, nullptr, true});
                else
                    for (const ColumnInfo &c : s.table->columns) out.push_back({c.name, s.table, &c});
            }
            if (!any) out.push_back({"*", nullptr, nullptr, true});
            continue;
        }
        const std::size_t n = item.size();
        Tokens value = item;
        Item found;
        const std::size_t end = value_end(item);
        const bool named = end < n;
        if (named) {
            found.name = item[n - 1].s;
            value.resize(end);
        }
        const bool chain = is_name(value, 0) && value.back().kind != Kind::symbol && value.size() % 2 == 1 && 
                           std::all_of(value.begin(), value.end(), [](const Token &x) { return x.low == "." || x.kind == Kind::word || x.kind == Kind::quoted; });
        if (chain && value.size() <= 5 && (value.size() == 1 || value[1].low == ".")) {
            const std::string_view qualifier = value.size() > 1 ? std::string_view(value[value.size() - 3].s) : std::string_view();
            found.column = find_column(sources, qualifier, value.back().s, &found.table);
            if (!named) found.name = value.back().s;
        } else if (!named) {
            found.name = value.size() == 1 && value[0].kind == Kind::text ? value[0].s : std::string(statement.source.substr(value.front().begin, value.back().end - value.front().begin));
        }
        out.push_back(std::move(found));
    }
    return out;
}

Tokens translate_query(const Tokens &tokens, const Env &env) {
    Tokens t = tokens;
    check_brackets(t);
    open_unions(t);
    const Sources sources = read_sources(t, env);
    expand_aliases(t, sources);
    return finish(std::move(t), sources, env);
}

Tokens translate_expression(const Tokens &t, const TableInfo &table, const Env &env) {
    check_brackets(t);
    return finish(t, {{table.name, {fixed(table.name)}, &table}}, env);
}

Translated translate(const Statement &s, const Env &env) {
    Translated out;
    Tokens t = s.tokens;
    check_brackets(t);
    if (is(t, 0, "select") || is(t, 0, "with") || is(t, 0, "(")) out.items = select_items(s, env);
    put_values(t, env);
    if (is(t, 0, "insert") || is(t, 0, "replace")) return translate_insert(std::move(t), env);
    if (is(t, 0, "update") || is(t, 0, "delete")) return translate_change(std::move(t), env);
    if (is(t, 0, "(") && closing(t, 0) == t.size() - 1) t = part(t, 1, t.size() - 1);
    if (const std::size_t into = find_word(t, 0, {"into"}); is(t, 0, "select") && into < t.size()) throw SqlError{"SELECT … INTO is not supported", 1235, "42000"};
    out.sql.push_back(to_sql(translate_query(t, env)));
    return out;
}

} // namespace ugarit::connectors::mysqlproxy
