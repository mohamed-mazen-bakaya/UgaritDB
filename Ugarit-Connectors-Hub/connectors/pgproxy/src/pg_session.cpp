#include "pg_session.hpp"

#include "pg_catalog.hpp"
#include "pg_commands.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <random>
#include <unordered_map>

namespace ugarit::connectors::pgproxy {

namespace {

std::string trim_copy(std::string_view sv) {
    std::size_t b = 0;
    while (b < sv.size() && std::isspace(static_cast<unsigned char>(sv[b]))) ++b;
    std::size_t e = sv.size();
    while (e > b && std::isspace(static_cast<unsigned char>(sv[e - 1]))) --e;
    return std::string(sv.substr(b, e - b));
}

std::string lower_copy(std::string_view sv) {
    std::string out(sv);
    for (char &c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

std::string strip_leading_comments(std::string_view sv) {
    std::size_t pos = 0;
    while (pos < sv.size()) {
        while (pos < sv.size() && std::isspace(static_cast<unsigned char>(sv[pos]))) ++pos;
        if (pos + 1 < sv.size() && sv[pos] == '-' && sv[pos + 1] == '-') {
            pos += 2;
            while (pos < sv.size() && sv[pos] != '\n') ++pos;
            continue;
        }
        if (pos + 1 < sv.size() && sv[pos] == '/' && sv[pos + 1] == '*') {
            pos += 2;
            while (pos + 1 < sv.size() && !(sv[pos] == '*' && sv[pos + 1] == '/')) ++pos;
            pos = (pos + 1 < sv.size()) ? (pos + 2) : sv.size();
            continue;
        }
        break;
    }
    return trim_copy(sv.substr(pos));
}

std::vector<std::string> split_sql_statements(std::string_view sql) {
    std::vector<std::string> out;
    std::string cur;
    bool in_sq = false;
    bool in_dq = false;
    int begin_depth = 0;

    auto upper_word_at = [&](std::size_t i) -> std::string {
        if (i > 0 && (std::isalnum(static_cast<unsigned char>(sql[i - 1])) || sql[i - 1] == '_')) return "";
        std::size_t j = i;
        while (j < sql.size() && (std::isalnum(static_cast<unsigned char>(sql[j])) || sql[j] == '_')) ++j;
        if (j == i) return "";
        std::string w(sql.substr(i, j - i));
        for (char &c : w) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        return w;
    };

    for (std::size_t i = 0; i < sql.size(); ++i) {
        const char ch = sql[i];
        if (in_sq) {
            cur.push_back(ch);
            if (ch == '\'' && i + 1 < sql.size() && sql[i + 1] == '\'') {
                cur.push_back(sql[++i]);
            } else if (ch == '\'') {
                in_sq = false;
            }
            continue;
        }
        if (in_dq) {
            cur.push_back(ch);
            if (ch == '"') in_dq = false;
            continue;
        }
        if (ch == '\'') {
            in_sq = true;
            cur.push_back(ch);
            continue;
        }
        if (ch == '"') {
            in_dq = true;
            cur.push_back(ch);
            continue;
        }
        if (std::isalpha(static_cast<unsigned char>(ch))) {
            const std::string w = upper_word_at(i);
            // BEGIN as the first word starts a transaction, not the body of a procedure.
            if ((w == "BEGIN" && !strip_leading_comments(cur).empty()) || (w == "CASE" && begin_depth > 0)) {
                ++begin_depth;
            } else if (w == "END" && begin_depth > 0) {
                std::size_t next = i + 3;
                while (next < sql.size() && std::isspace(static_cast<unsigned char>(sql[next]))) ++next;
                const std::string after = upper_word_at(next);
                if (after != "IF" && after != "LOOP" && after != "WHILE" && after != "FOR") --begin_depth;
                if (after == "CASE") {
                    cur.append(sql.substr(i, next + 4 - i));
                    i = next + 3;
                    continue;
                }
            }
        }
        if (ch == ';' && begin_depth == 0) {
            std::string trimmed = strip_leading_comments(cur);
            if (!trimmed.empty()) out.push_back(std::move(trimmed));
            cur.clear();
            continue;
        }
        cur.push_back(ch);
    }
    std::string tail = strip_leading_comments(cur);
    if (!tail.empty()) out.push_back(std::move(tail));
    return out;
}


std::string sql_text(std::string_view s) {
    std::string out = "'";
    for (const char ch : s) {
        if (ch == '\'') out += '\'';
        out += ch;
    }
    return out + "'";
}

// -12 or 3.50, written the way a number is: 007 and +5 are texts.
bool is_number(std::string_view s) {
    if (!s.empty() && s.front() == '-') s.remove_prefix(1);
    const std::size_t dot = s.find('.');
    const std::string_view whole = s.substr(0, dot);
    const auto digits = [](std::string_view d) { return !d.empty() && std::all_of(d.begin(), d.end(), [](unsigned char c) { return std::isdigit(c); }); };
    return digits(whole) && (whole.size() == 1 || whole.front() != '0') && (dot == std::string_view::npos || digits(s.substr(dot + 1)));
}

std::string number_text(double v) {
    if (std::isnan(v)) return "NaN";
    if (std::isinf(v)) return v > 0 ? "Infinity" : "-Infinity";
    std::array<char, 400> buf{};
    const auto end = std::to_chars(buf.data(), buf.data() + buf.size(), v, std::chars_format::fixed).ptr;
    return {buf.data(), end};
}

std::string hex_text(std::string_view bytes) {
    std::string out = "\\x";
    for (const unsigned char c : bytes) {
        out += "0123456789abcdef"[c >> 4U];
        out += "0123456789abcdef"[c & 15U];
    }
    return out;
}

// The types that a client can send or ask for in binary form.
enum Oid : std::uint32_t {
    kBool = 16, kBytea = 17, kChar = 18, kName = 19, kInt8 = 20, kInt2 = 21, kInt4 = 23, kText = 25, kOid = 26, kFloat4 = 700, kFloat8 = 701, kUnknown = 705,
    kInt2Array = 1005, kTextArray = 1009, kOidArray = 1028, kBpchar = 1042, kVarchar = 1043, kDate = 1082, kTimestamp = 1114, kTimestamptz = 1184, kNumeric = 1700
};

std::uint64_t read_big_endian(std::string_view b) {
    std::uint64_t v = 0;
    for (const unsigned char c : b) v = (v << 8U) | c;
    return v;
}

void append_big_endian(std::string &out, std::uint64_t v, int bytes) {
    for (int i = bytes - 1; i >= 0; --i) out += static_cast<char>((v >> (8 * i)) & 0xFFU);
}

std::string date_text(std::int64_t days_from_2000) {
    // Days to year, month and day in the Gregorian calendar.
    const std::int64_t z = days_from_2000 + 10957 + 719468;
    const std::int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const std::int64_t doe = z - era * 146097;
    const std::int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const std::int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const std::int64_t mp = (5 * doy + 2) / 153;
    const std::int64_t month = mp < 10 ? mp + 3 : mp - 9;
    std::array<char, 80> buf{};
    std::snprintf(buf.data(), buf.size(), "%04lld-%02lld-%02lld", static_cast<long long>(yoe + era * 400 + (month <= 2 ? 1 : 0)), static_cast<long long>(month),
                  static_cast<long long>(doy - (153 * mp + 2) / 5 + 1));
    return buf.data();
}

// A binary parameter as text. Empty when the type or its length is not known.
std::optional<std::string> from_binary(std::uint32_t oid, std::string_view b) {
    const std::uint64_t raw = b.size() <= 8 ? read_big_endian(b) : 0;
    switch (oid) {
    case kText:
    case kVarchar:
    case kBpchar:
    case kName:
    case kUnknown:
        return std::string(b);
    case kBytea:
        return hex_text(b);
    case kBool:
        if (b.size() == 1) return raw != 0 ? "t" : "f";
        break;
    case kInt2:
        if (b.size() == 2) return std::to_string(static_cast<std::int16_t>(raw));
        break;
    case kInt4:
        if (b.size() == 4) return std::to_string(static_cast<std::int32_t>(raw));
        break;
    case kOid:
        if (b.size() == 4) return std::to_string(raw);
        break;
    case kInt8:
        if (b.size() == 8) return std::to_string(static_cast<std::int64_t>(raw));
        break;
    case kFloat4:
        if (b.size() == 4) {
            float f = 0;
            const auto bits = static_cast<std::uint32_t>(raw);
            std::memcpy(&f, &bits, sizeof(f));
            return number_text(f);
        }
        break;
    case kFloat8:
        if (b.size() == 8) {
            double d = 0;
            std::memcpy(&d, &raw, sizeof(d));
            return number_text(d);
        }
        break;
    case kDate:
        if (b.size() == 4) return date_text(static_cast<std::int32_t>(raw));
        break;
    case kTimestamp:
    case kTimestamptz:
        if (b.size() == 8) {
            const auto us = static_cast<std::int64_t>(raw);
            constexpr std::int64_t day = 86400000000;
            const std::int64_t days = us >= 0 ? us / day : -((-us + day - 1) / day);
            const std::int64_t rest = us - days * day;
            std::array<char, 80> buf{};
            std::snprintf(buf.data(), buf.size(), " %02lld:%02lld:%02lld", static_cast<long long>(rest / 3600000000), static_cast<long long>(rest / 60000000 % 60),
                          static_cast<long long>(rest / 1000000 % 60));
            std::string out = date_text(days) + buf.data();
            if (rest % 1000000 != 0) {
                std::snprintf(buf.data(), buf.size(), ".%06lld", static_cast<long long>(rest % 1000000));
                out += buf.data();
            }
            return out;
        }
        break;
    case kNumeric:
        if (b.size() >= 8) {
            const auto part = [&](std::size_t i) { return static_cast<std::int16_t>(read_big_endian(b.substr(i * 2, 2))); };
            const int digits = part(0);
            const int weight = part(1);
            const int sign = static_cast<std::uint16_t>(part(2));
            const int scale = part(3);
            if (digits < 0 || scale < 0 || b.size() != 8 + static_cast<std::size_t>(digits) * 2 || (sign != 0 && sign != 0x4000)) break;
            const auto group = [&](int i) { return i >= 0 && i < digits ? static_cast<int>(part(static_cast<std::size_t>(4 + i))) : 0; };
            std::string whole;
            for (int i = 0; i <= weight; ++i) {
                std::string g = std::to_string(group(i));
                whole += whole.empty() ? (g == "0" ? "" : g) : std::string(4 - std::min<std::size_t>(4, g.size()), '0') + g;
            }
            std::string fraction;
            for (int i = weight + 1; static_cast<int>(fraction.size()) < scale; ++i) {
                const std::string g = std::to_string(group(i));
                fraction += std::string(4 - std::min<std::size_t>(4, g.size()), '0') + g;
            }
            fraction.resize(static_cast<std::size_t>(scale));
            return (sign != 0 ? "-" : "") + (whole.empty() ? "0" : whole) + (scale > 0 ? "." + fraction : "");
        }
        break;
    default:
        break;
    }
    return std::nullopt;
}

std::int64_t days_from_2000(std::int64_t year, std::int64_t month, std::int64_t day) {
    if (month <= 2) --year;
    const std::int64_t era = year / 400;
    const std::int64_t yoe = year - era * 400;
    const std::int64_t doy = (153 * (month > 2 ? month - 3 : month + 9) + 2) / 5 + day - 1;
    return era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468 - 10957;
}

// The binary form of a numeric: groups of four decimal digits.
std::string numeric_bytes(std::string text) {
    if (text.find_first_of("eE") != std::string::npos) {
        std::array<char, 800> fixed{};
        const auto end = std::to_chars(fixed.data(), fixed.data() + fixed.size(), std::strtod(text.c_str(), nullptr), std::chars_format::fixed);
        text.assign(fixed.data(), end.ptr);
    }
    const bool minus = text.starts_with('-');
    if (minus || text.starts_with('+')) text.erase(0, 1);
    const std::size_t point = std::min(text.find('.'), text.size());
    const std::size_t scale = text.size() - point - (point < text.size() ? 1 : 0);
    std::string digits((4 - point % 4) % 4, '0');
    digits += text.substr(0, point);
    int weight = static_cast<int>(digits.size() / 4) - 1;
    if (scale != 0) digits += text.substr(point + 1);
    digits.append((4 - digits.size() % 4) % 4, '0');
    while (digits.starts_with("0000")) {
        digits.erase(0, 4);
        --weight;
    }
    while (digits.ends_with("0000")) digits.resize(digits.size() - 4);
    std::string out;
    append_big_endian(out, digits.size() / 4, 2);
    append_big_endian(out, static_cast<std::uint64_t>(digits.empty() ? 0 : weight), 2);
    append_big_endian(out, minus && !digits.empty() ? 0x4000U : 0U, 2);
    append_big_endian(out, scale, 2);
    for (std::size_t i = 0; i < digits.size(); i += 4) append_big_endian(out, static_cast<std::uint64_t>(std::stoi(digits.substr(i, 4))), 2);
    return out;
}

// A value of a result in binary form. Empty when the type has none here.
std::optional<std::string> to_binary(std::uint32_t oid, const std::string &text) {
    std::string out;
    const auto integer = [&](int bytes) {
        append_big_endian(out, static_cast<std::uint64_t>(std::strtoll(text.c_str(), nullptr, 10)), bytes);
        return out;
    };
    switch (oid) {
    case kText:
    case kVarchar:
    case kBpchar:
    case kName:
    case kChar:
        return text;
    case kBool:
        return std::string(1, text == "t" ? '\1' : '\0');
    case kInt2:
        return integer(2);
    case kInt4:
    case kOid:
        return integer(4);
    case kInt8:
        return integer(8);
    case kFloat4: {
        const float f = std::strtof(text.c_str(), nullptr);
        std::uint32_t bits = 0;
        std::memcpy(&bits, &f, sizeof(bits));
        append_big_endian(out, bits, 4);
        return out;
    }
    case kFloat8: {
        const double d = std::strtod(text.c_str(), nullptr);
        std::uint64_t bits = 0;
        std::memcpy(&bits, &d, sizeof(bits));
        append_big_endian(out, bits, 8);
        return out;
    }
    case kBytea: {
        const auto digit = [](char c) { return static_cast<unsigned>(c <= '9' ? c - '0' : c - 'a' + 10); };
        for (std::size_t i = 2; i + 1 < text.size(); i += 2) out += static_cast<char>((digit(text[i]) << 4U) | digit(text[i + 1]));
        return out;
    }
    case kDate:
    case kTimestamp: {
        const auto part = [&](std::size_t at) { return at + 2 <= text.size() ? (text[at] - '0') * 10 + (text[at + 1] - '0') : 0; };
        const std::int64_t days = days_from_2000(part(0) * 100 + part(2), part(5), part(8));
        if (oid == kDate) {
            append_big_endian(out, static_cast<std::uint64_t>(days), 4);
            return out;
        }
        std::int64_t us = ((days * 24 + part(11)) * 60 + part(14)) * 60 + part(17);
        for (std::size_t i = 20; i < 26; ++i) us = us * 10 + (i < text.size() ? text[i] - '0' : 0);
        append_big_endian(out, static_cast<std::uint64_t>(us), 8);
        return out;
    }
    case kNumeric:
        return numeric_bytes(text);
    case kInt2Array:
    case kTextArray:
    case kOidArray: {
        const std::uint32_t item = oid == kInt2Array ? kInt2 : oid == kTextArray ? kText : kOid;
        const std::vector<std::string> items = pg_array_items(text);
        append_big_endian(out, items.empty() ? 0 : 1, 4);
        append_big_endian(out, 0, 4);
        append_big_endian(out, item, 4);
        if (items.empty()) return out;
        append_big_endian(out, items.size(), 4);
        append_big_endian(out, 1, 4);
        for (const std::string &i : items) {
            const std::string value = to_binary(item, i).value_or("");
            append_big_endian(out, value.size(), 4);
            out += value;
        }
        return out;
    }
    default:
        return std::nullopt;
    }
}

// The bytes of a bytea value in text form: \\x00ff, or the older form with \\000.
std::string bytes_of(const std::string &text) {
    if (text.rfind("\\x", 0) == 0) return *to_binary(kBytea, lower_copy(text));
    std::string out;
    const auto octal = [&](std::size_t i) { return i < text.size() && text[i] >= '0' && text[i] <= '7'; };
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '\\' && octal(i + 1) && octal(i + 2) && octal(i + 3)) {
            out += static_cast<char>((text[i + 1] - '0') * 64 + (text[i + 2] - '0') * 8 + (text[i + 3] - '0'));
            i += 3;
        } else {
            if (text[i] == '\\' && i + 1 < text.size()) ++i;
            out += text[i];
        }
    }
    return out;
}

struct Param {
    std::optional<std::string> value;
    std::uint32_t oid = 0;
};

// A date or a time without the time zone behind it: 2026-01-31 +02, 2026-01-31 10:20:30.5+02:00.
// As in PostgreSQL, a column without a time zone takes the time as it is written.
std::string without_zone(const std::string &text) {
    std::size_t at = 0;
    const auto matches = [&](std::string_view shape) { // 0 stands for a digit.
        if (text.size() - at < shape.size()) return false;
        for (std::size_t i = 0; i < shape.size(); ++i)
            if (shape[i] == '0' ? std::isdigit(static_cast<unsigned char>(text[at + i])) == 0 : text[at + i] != shape[i]) return false;
        at += shape.size();
        return true;
    };
    if (!matches("0000-00-00")) return text;
    if (matches(" 00:00:00") && matches(".0"))
        while (matches("0")) {}
    const std::size_t end = at;
    (void)matches(" ");
    if (!matches("+00") && !matches("-00")) return text;
    while (matches(":00")) {}
    return at == text.size() ? text.substr(0, end) : text;
}

bool is_time(std::uint32_t oid) { return oid == kDate || oid == kTimestamp || oid == kTimestamptz; }

// A number that the server may want as a text, because the client did not name its type.
bool is_open(const Param &p) { return (p.oid == 0 || p.oid == kUnknown) && p.value && is_number(*p.value); }

// The value as it is written in the SQL.
std::string literal(const Param &p, bool as_text) {
    if (!p.value) return "NULL";
    if (is_open(p)) return as_text ? sql_text(*p.value) : *p.value;
    switch (p.oid) {
    case kInt2:
    case kInt4:
    case kInt8:
    case kOid:
    case kFloat4:
    case kFloat8:
        return is_number(*p.value) ? *p.value : sql_text(*p.value);
    case kNumeric: { // Only a DECIMAL column has more digits than a DOUBLE, and it takes them as a text.
        const auto digits = std::count_if(p.value->begin(), p.value->end(), [](char c) { return c >= '0' && c <= '9'; });
        return is_number(*p.value) && digits <= 15 ? *p.value : sql_text(*p.value);
    }
    case kBool: {
        const std::string low = lower_copy(*p.value);
        return low == "t" || low == "true" || low == "1" || low == "on" || low == "yes" ? "TRUE" : "FALSE";
    }
    case kBytea:
        return "X'" + hex_text(bytes_of(*p.value)).substr(2) + "'";
    default:
        return sql_text(*p.value);
    }
}

// Calls found(begin, end, number) for each $1, $2, … outside texts, names and comments.
template <typename Found> void each_placeholder(std::string_view sql, Found found) {
    for (std::size_t i = 0; i < sql.size(); ++i) {
        const char ch = sql[i];
        if (ch == '\'' || ch == '"') {
            i = std::min(sql.find(ch, i + 1), sql.size());
        } else if (sql.substr(i, 2) == "--") {
            i = std::min(sql.find('\n', i), sql.size());
        } else if (sql.substr(i, 2) == "/*") {
            i = std::min(sql.find("*/", i + 2), sql.size());
        } else if (ch == '$' && i + 1 < sql.size() && std::isdigit(static_cast<unsigned char>(sql[i + 1]))) {
            std::size_t end = i + 1;
            std::size_t number = 0;
            while (end < sql.size() && end < i + 7 && std::isdigit(static_cast<unsigned char>(sql[end]))) number = number * 10 + static_cast<std::size_t>(sql[end++] - '0');
            found(i, end, number);
            i = end - 1;
        }
    }
}

// Bit n of as_text decides for the n-th open value.
std::string with_params(std::string_view sql, const std::vector<Param> &params, unsigned as_text) {
    std::vector<std::string> values;
    unsigned open = 0;
    for (const Param &p : params) {
        values.push_back(literal(p, ((as_text >> std::min(open, 4U)) & 1U) != 0));
        if (is_open(p)) ++open;
    }
    std::string out;
    std::size_t done = 0;
    each_placeholder(sql, [&](std::size_t begin, std::size_t end, std::size_t number) {
        if (number < 1 || number > values.size()) return;
        out += sql.substr(done, begin - done);
        out += values[number - 1];
        done = end;
    });
    return out + std::string(sql.substr(done));
}

struct PreparedStmt {
    std::string sql;
    std::vector<std::uint32_t> param_oids;
};

struct Portal {
    std::string sql;
    std::vector<Param> params;
    std::vector<std::uint16_t> formats;
    std::optional<PgResult> result; // filled by Describe or by the first Execute
    std::size_t next_row = 0;
};

// The open sessions, so that a CancelRequest on another connection finds its own.
class Sessions {
public:
    // The secret that the client must send to cancel.
    std::uint32_t add(std::uint32_t id, ugarit_client_t *client) {
        const std::uint32_t secret = std::random_device{}();
        const std::lock_guard lock(mutex_);
        open_[id] = {secret, client};
        return secret;
    }
    void remove(std::uint32_t id) {
        const std::lock_guard lock(mutex_);
        open_.erase(id);
    }
    void cancel(std::uint32_t id, std::uint32_t secret) {
        const std::lock_guard lock(mutex_);
        const auto it = open_.find(id);
        if (it != open_.end() && it->second.first == secret) (void)ugarit_client_cancel(it->second.second);
    }

private:
    std::mutex mutex_;
    std::unordered_map<std::uint32_t, std::pair<std::uint32_t, ugarit_client_t *>> open_;
};

Sessions &sessions() {
    static Sessions all;
    return all;
}

// The search_path in the options of a connection: -c search_path=sales,public
std::optional<std::string> path_option(const std::string &options) {
    std::vector<std::string> words(1);
    for (std::size_t i = 0; i < options.size(); ++i) {
        if (options[i] == '\\' && i + 1 < options.size()) words.back() += options[++i];
        else if (std::isspace(static_cast<unsigned char>(options[i]))) words.emplace_back();
        else words.back() += options[i];
    }
    std::optional<std::string> out;
    for (const std::string &word : words) {
        const std::size_t from = word.rfind("-c", 0) == 0 || word.rfind("--", 0) == 0 ? 2 : 0;
        if (lower_copy(word.substr(from, 12)) == "search_path=") out = word.substr(from + 12);
    }
    return out;
}

bool read_startup_packet(SocketHandle sock, std::map<std::string, std::string> &params) {
    for (;;) {
        std::uint8_t len_buf[4]{};
        if (!recv_all(sock, len_buf, 4)) return false;
        const std::uint32_t len = read_u32_be(len_buf);
        if (len < 8 || len > kMaxPgMessageBytes) return false;
        std::vector<std::uint8_t> body(len - 4);
        if (!recv_all(sock, body.data(), body.size())) return false;
        const std::uint32_t code = read_u32_be(body.data());
        if (code == 80877103U) { // SSLRequest
            const std::uint8_t no_ssl = 'N';
            if (!send_all(sock, &no_ssl, 1)) return false;
            continue;
        }
        if (code == 80877102U) { // CancelRequest
            if (body.size() == 12) sessions().cancel(read_u32_be(body.data() + 4), read_u32_be(body.data() + 8));
            return false;
        }
        if (code != 196608U) { // Protocol 3.0
            return false;
        }
        std::size_t pos = 4;
        while (pos < body.size()) {
            const char *k = reinterpret_cast<const char *>(body.data() + pos);
            const std::size_t klen = strnlen(k, body.size() - pos);
            pos += klen + 1;
            if (klen == 0 || pos >= body.size()) break;
            const char *v = reinterpret_cast<const char *>(body.data() + pos);
            const std::size_t vlen = strnlen(v, body.size() - pos);
            pos += vlen + 1;
            params[std::string(k, klen)] = std::string(v, vlen);
        }
        return true;
    }
}

bool read_frontend_message(SocketHandle sock, char &out_tag, std::vector<std::uint8_t> &out_body) {
    std::uint8_t hdr[5]{};
    if (!recv_all(sock, hdr, 5)) return false;
    out_tag = static_cast<char>(hdr[0]);
    const std::uint32_t len = read_u32_be(hdr + 1);
    if (len < 4 || len > kMaxPgMessageBytes) return false;
    out_body.resize(len - 4);
    if (!out_body.empty() && !recv_all(sock, out_body.data(), out_body.size())) return false;
    return true;
}

std::string read_cstr_at(const std::vector<std::uint8_t> &buf, std::size_t &pos) {
    if (pos >= buf.size()) return {};
    const char *p = reinterpret_cast<const char *>(buf.data() + pos);
    const std::size_t n = strnlen(p, buf.size() - pos);
    std::string s(p, n);
    pos += (n < buf.size() - pos) ? (n + 1) : n;
    return s;
}


bool wrong_type(const std::string &error) {
    for (const char *text : {"Literal type does not match", "Expression type does not match", "Incompatible types"})
        if (error.find(text) != std::string::npos) return true;
    return false;
}

// The words in front of a statement that returns rows.
bool returns_rows(std::string_view sql) {
    const std::string low = lower_copy(strip_leading_comments(sql));
    const std::string command = low.substr(0, low.find_first_not_of("abcdefghijklmnopqrstuvwxyz_"));
    return command == "select" || command == "with" || command == "show" || command == "explain" || command == "call";
}

class SessionRunner {
public:
    SessionRunner(SocketHandle sock, ugarit_client_t *client, std::string user, std::string db)
        : sock_(sock), client_(client), user_(user), catalog_(client, std::move(user), std::move(db)) {}

    PgResult set_path(std::vector<std::string> schemas) {
        for (std::string &schema : schemas)
            if (schema == "$user") schema = user_;
        PgResult out = run_upstream(client_, path_sql(schemas));
        if (out.error.empty()) {
            catalog_.path().schemas = std::move(schemas);
            catalog_.invalidate();
        }
        out.tag = "SET";
        return out;
    }

    PgResult run(std::string_view raw_stmt) {
        PgResult out = run_statement(raw_stmt);
        if (tx_status_ == 'I' && path_after_) {
            const std::vector<std::string> before = std::move(*path_after_);
            path_after_.reset();
            if (PgResult r = set_path(before); !r.error.empty() && out.error.empty()) out = std::move(r);
        }
        return out;
    }

private:
    PgResult set_path(PathCommand command) {
        if (command.local) {
            if (tx_status_ == 'I') { // It would end with this statement.
                PgResult out;
                out.tag = "SET";
                return out;
            }
            if (!path_after_) path_after_ = catalog_.path().schemas;
        } else {
            path_after_.reset();
        }
        return set_path(std::move(command.schemas));
    }

    PgResult run_statement(std::string_view raw_stmt) {
        PgResult out;
        const std::string stmt = strip_leading_comments(raw_stmt);
        if (stmt.empty()) return out;
        const std::string low = lower_copy(stmt);
        const std::string command = low.substr(0, low.find_first_not_of("abcdefghijklmnopqrstuvwxyz_"));

        if (command == "set" || command == "reset" || command == "discard" || command == "deallocate" || command == "unlisten") {
            const auto after = [&](std::string_view word) { // The rest behind SET [SESSION] or RESET
                std::string rest = trim_copy(low.substr(word.size()));
                if (rest.starts_with("session ")) rest = trim_copy(rest.substr(8));
                return rest;
            };
            const std::string rest = after(command);
            if (rest.starts_with("lock_timeout")) {
                out = run_upstream(client_, stmt);
                out.tag = "SET";
                return out;
            }
            if ((command == "discard" || command == "reset") && rest.starts_with("all")) {
                if (out = run_upstream(client_, "RESET lock_timeout"); !out.error.empty()) return out;
            }
            if (auto path = parse_path_command(stmt)) return set_path(std::move(*path));
            out.tag = "SET";
            return out;
        }
        if (command == "copy") {
            if (const auto copy = parse_copy_out(stmt)) {
                if (!copy->error.empty()) {
                    out.error = copy->error;
                    out.sqlstate = "0A000";
                    return out;
                }
                out = run_statement(copy->query);
                if (!out.error.empty()) return out;
                out.tag = "COPY " + std::to_string(out.rows.size());
                out.copy = copy_lines(*copy, out);
                out.rows.clear();
                out.has_rows = false;
                return out;
            }
        }
        if (command == "show") {
            std::string name = trim_copy(low.substr(4));
            while (!name.empty() && name.back() == ';') name.pop_back();
            if (name == "transaction isolation level") name = "transaction_isolation";
            const auto value = is_role_setting(name) ? std::optional<std::string>(is_standby(client_) ? "on" : "off") : name == "search_path" ? path_text(catalog_.path().schemas) : name == "lock_timeout" ? std::nullopt : pg_setting(name);
            if (value) {
                out.has_rows = true;
                out.cols = {{name, kText, -1}};
                out.rows = {{*value}};
                out.tag = "SHOW";
                return out;
            }
        }
        if (PgCatalog::handles(stmt)) {
            if (low.find("pg_prepared_xacts") != std::string::npos) catalog_.invalidate(); // Other sessions change it.
            SearchPath &path = catalog_.path();
            path.wanted.reset();
            out = catalog_.query(stmt);
            if (out.error.empty() && path.wanted) {
                if (PgResult r = set_path({parse_path(*path.wanted), path.wanted_local}); !r.error.empty()) return r;
            }
            return out;
        }

        const bool is_begin = (command == "begin" || command == "start");
        const auto second = [&](std::string_view word) { // The word after the command
            const auto at = low.find_first_not_of(" \t\r\n", low.find(command) + command.size());
            return at != std::string::npos && low.compare(at, word.size(), word) == 0;
        };
        if (command == "prepare" && second("transaction")) {
            out = run_upstream(client_, stmt);
            tx_status_ = 'I'; // The server rolls it back when it cannot prepare it.
            catalog_.invalidate();
            if (out.error.empty()) out.tag = "PREPARE TRANSACTION";
            return out;
        }
        if ((command == "commit" || command == "rollback") && second("prepared")) {
            out = run_upstream(client_, stmt);
            catalog_.invalidate();
            if (out.error.empty()) out.tag = command == "commit" ? "COMMIT PREPARED" : "ROLLBACK PREPARED";
            else if (tx_status_ == 'T') tx_status_ = 'E';
            return out;
        }
        const bool is_commit = (command == "commit" || command == "end");
        const bool is_rollback_to = (command == "rollback" && low.find(" to ") != std::string::npos);
        const bool is_rollback = (!is_rollback_to && (command == "rollback" || command == "abort"));

        if ((is_commit || is_rollback) && tx_status_ == 'I') { // PostgreSQL only warns when no transaction is open.
            out.tag = is_commit ? "COMMIT" : "ROLLBACK";
            return out;
        }

        out = run_upstream(client_, command == "end" ? "COMMIT" : command == "abort" ? "ROLLBACK" : stmt);
        if (!out.error.empty()) {
            if (is_commit || is_rollback) tx_status_ = 'I';
            else if (tx_status_ == 'T') tx_status_ = 'E';
            return out;
        }
        if (is_begin || is_rollback_to) tx_status_ = 'T';
        else if (is_commit || is_rollback) tx_status_ = 'I';
        if (command != "select" && command != "insert" && command != "update" && command != "delete" && command != "merge") catalog_.invalidate();

        if (out.has_rows) {
            out.tag = "SELECT " + std::to_string(out.rows.size());
        } else {
            const std::string affected = out.tag;
            if (is_begin) out.tag = "BEGIN";
            else if (is_commit) out.tag = "COMMIT";
            else if (is_rollback || is_rollback_to) out.tag = "ROLLBACK";
            else if (command == "insert") out.tag = "INSERT 0 " + affected;
            else if (command == "update") out.tag = "UPDATE " + affected;
            else if (command == "delete") out.tag = "DELETE " + affected;
            else if (command == "merge") out.tag = "MERGE " + affected;
            else if (command == "savepoint" || command == "release" || command == "create" || command == "drop" || command == "alter" || command == "call") {
                out.tag = command;
                for (char &c : out.tag) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            } else {
                out.tag = "OK";
            }
        }
        return out;
    }

public:
    // Runs a statement with its values. When the server says that the type of a value does
    // not fit, the open values are tried as texts.
    PgResult run(std::string_view sql, const std::vector<Param> &params) {
        unsigned open = 0;
        for (const Param &p : params)
            if (is_open(p)) ++open;
        const char before = tx_status_;
        // An error ends the transaction of the client, so each new try starts from here.
        const bool marked = open != 0 && before == 'T' && run_upstream(client_, "SAVEPOINT ugarit_pgproxy_try").error.empty();
        PgResult out = run(with_params(sql, params, 0));
        for (unsigned as_text = 1; as_text < (1U << std::min(open, 5U)) && wrong_type(out.error); ++as_text) {
            if (marked && !run_upstream(client_, "ROLLBACK TO SAVEPOINT ugarit_pgproxy_try").error.empty()) break;
            tx_status_ = before;
            out = run(with_params(sql, params, as_text));
        }
        if (marked && tx_status_ == 'T') (void)run_upstream(client_, "RELEASE SAVEPOINT ugarit_pgproxy_try");
        return out;
    }

    // Without the server behind it, the connection of the client ends too, so that the client opens a new one.
    bool send_error(const PgResult &r) {
        const bool open = ugarit_client_is_open(client_) != 0;
        return send_error_response(sock_, open ? "ERROR" : "FATAL", r.sqlstate, r.error) && open;
    }

    bool send_description(const PgResult &r, const std::vector<std::uint16_t> &formats) {
        if (!r.has_rows) return send_no_data(sock_);
        std::vector<PgColumnDesc> cols = r.cols;
        for (std::size_t i = 0; i < cols.size(); ++i) cols[i].format = format_of(formats, i);
        return send_row_description(sock_, cols);
    }

    // Sends the next rows, all of them when limit is 0.
    bool send_rows(const PgResult &r, const std::vector<std::uint16_t> &formats, std::size_t &next, std::size_t limit) {
        if (r.copy && !send_copy_out(sock_, r.cols.size(), *r.copy)) return false;
        const std::size_t end = limit == 0 ? r.rows.size() : std::min(r.rows.size(), next + limit);
        for (; next < end; ++next) {
            PgRow row = r.rows[next];
            for (std::size_t i = 0; i < row.size(); ++i) {
                if (!row[i] || format_of(formats, i) == 0) continue;
                row[i] = to_binary(r.cols[i].type_oid, *row[i]);
                if (!row[i]) return send_error_response(sock_, "ERROR", "0A000", "Column " + r.cols[i].name + " has no binary format");
            }
            if (!send_data_row(sock_, row)) return false;
        }
        if (next < r.rows.size()) return send_portal_suspended(sock_);
        return r.tag.empty() ? send_empty_query(sock_) : send_command_complete(sock_, r.tag);
    }

    [[nodiscard]] char tx_status() const noexcept { return tx_status_; }

private:
    static std::uint16_t format_of(const std::vector<std::uint16_t> &formats, std::size_t i) {
        return formats.empty() ? 0 : formats.size() == 1 ? formats[0] : i < formats.size() ? formats[i] : 0;
    }

    SocketHandle sock_;
    ugarit_client_t *client_;
    std::string user_;
    PgCatalog catalog_;
    std::optional<std::vector<std::string>> path_after_; // SET LOCAL: the search_path when the transaction ends
    char tx_status_ = 'I';
};

} // namespace

PgResult run_upstream(ugarit_client_t *client, const std::string &sql) {
    PgResult out;
    ugarit_result_t *res = nullptr;
    const ugarit_status_t st = ugarit_client_execute(client, sql.c_str(), sql.size(), &res);
    if (st != UGARIT_OK) {
        std::uint32_t detail = 0;
        std::array<char, 512> message{};
        ugarit_client_last_error(client, &detail, message.data(), message.size());
        out.error = message[0] != '\0' ? std::string(message.data()) : "Ugarit error code " + std::to_string(st);
        out.sqlstate = detail == UGARIT_DETAIL_CANCELLED ? "57014"
            : st == UGARIT_ERR_WRITE_BUSY && detail == UGARIT_DETAIL_DEADLOCK ? "40P01"
            : st == UGARIT_ERR_WRITE_BUSY && detail == UGARIT_DETAIL_LOCK_TIMEOUT ? "55P03" : map_ugarit_status_to_sqlstate(st);
        if (res != nullptr) ugarit_result_free(res);
        return out;
    }
    if (res == nullptr) return out;
    const std::size_t ncols = ugarit_result_column_count(res);
    const std::size_t nrows = ugarit_result_row_count(res);
    out.has_rows = ncols > 0;
    out.tag = std::to_string(ugarit_result_affected_rows(res));
    for (std::size_t c = 0; c < ncols; ++c) {
        const char *name = ugarit_result_column_name(res, c);
        const PgOidInfo type = map_ugarit_col_to_pg(ugarit_result_column_type(res, c), ugarit_result_column_logical_type(res, c));
        out.cols.push_back({name != nullptr ? name : "col_" + std::to_string(c), type.oid, type.size});
    }
    for (std::size_t r = 0; r < nrows; ++r) {
        PgRow row;
        row.reserve(ncols);
        for (std::size_t c = 0; c < ncols; ++c) {
            const std::uint8_t type = ugarit_result_value_type(res, r, c);
            if (type == UGARIT_VAL_NULL) {
                row.push_back(std::nullopt);
            } else if (type == UGARIT_VAL_INT64) {
                std::int64_t v = 0;
                ugarit_result_get_int64(res, r, c, &v);
                row.push_back(std::to_string(v));
            } else if (type == UGARIT_VAL_DOUBLE) {
                double v = 0.0;
                ugarit_result_get_double(res, r, c, &v);
                row.push_back(number_text(v));
            } else if (type == UGARIT_VAL_BOOL) {
                int v = 0;
                ugarit_result_get_bool(res, r, c, &v);
                row.push_back(v != 0 ? "t" : "f");
            } else {
                const char *text = nullptr;
                std::size_t len = 0;
                ugarit_result_get_text(res, r, c, &text, &len);
                const std::string_view value(text != nullptr ? text : "", text != nullptr ? len : 0);
                row.push_back(out.cols[c].type_oid == kBytea ? hex_text(value) : std::string(value));
                // Such as CASE WHEN a THEN 0 ELSE price END. A client could not read the text as a number.
                if (out.cols[c].type_oid == kInt8 || out.cols[c].type_oid == kFloat8 || out.cols[c].type_oid == kBool) {
                    out.cols[c].type_oid = kText;
                    out.cols[c].type_size = -1;
                }
            }
        }
        out.rows.push_back(std::move(row));
    }
    ugarit_result_free(res);
    return out;
}

void handle_pg_client(SocketHandle sock, const UpstreamConfig &upstream, std::uint32_t conn_id) {
    std::map<std::string, std::string> startup;
    if (!read_startup_packet(sock, startup)) {
        close_socket(sock);
        return;
    }
    static std::atomic<std::uint32_t> open_sessions{0};
    struct Count {
        std::uint32_t number = ++open_sessions;
        ~Count() { --open_sessions; }
    } const count;
    if (count.number > upstream.max_sessions) {
        send_error_response(sock, "FATAL", "53300", "Too many connections");
        close_socket(sock);
        return;
    }

    const std::string user = startup.count("user") ? startup["user"] : "operator";
    const std::string db = startup.count("database") ? startup["database"] : "ugarit";

    if (!send_auth_cleartext(sock)) {
        close_socket(sock);
        return;
    }

    char tag = 0;
    std::vector<std::uint8_t> body;
    if (!read_frontend_message(sock, tag, body) || tag != 'p') {
        send_error_response(sock, "FATAL", "28P01", "Expected PasswordMessage");
        close_socket(sock);
        return;
    }
    std::size_t ppos = 0;
    std::string password = read_cstr_at(body, ppos);

    ugarit_connect_options_t opts{};
    opts.host = upstream.host.c_str();
    opts.port = upstream.port;
    opts.ca_file = upstream.ca_file.c_str();
    opts.client_cert_file = upstream.client_cert_file.empty() ? nullptr : upstream.client_cert_file.c_str();
    opts.client_key_file = upstream.client_key_file.empty() ? nullptr : upstream.client_key_file.c_str();
    opts.username = user.c_str();
    opts.password = password.c_str();
    opts.alpn_protocol = upstream.alpn_protocol.c_str();

    ugarit_client_t *client = nullptr;
    const ugarit_status_t cst = upstream.target ? ugarit_client_connect_target(&opts, *upstream.target, &client) : ugarit_client_connect(&opts, &client);
    std::fill(password.begin(), password.end(), '\0');
    password.clear();

    if (cst != UGARIT_OK || client == nullptr) {
        std::string msg = "Authentication or TLS connection to Ugarit-DBMS failed (code=" + std::to_string(cst) + ")";
        if (client != nullptr) {
            std::uint32_t detail = 0;
            char err_buf[512]{};
            ugarit_client_last_error(client, &detail, err_buf, sizeof(err_buf));
            if (err_buf[0] != '\0') {
                msg += ": ";
                msg += err_buf;
            }
            ugarit_client_close(client);
        }
        send_error_response(sock, "FATAL", cst == UGARIT_ERR_PERMISSION_DENIED ? "28P01" : "08001", msg);
        close_socket(sock);
        return;
    }

    SessionRunner runner(sock, client, user, db);
    std::optional<std::string> path = startup.count("options") ? path_option(startup["options"]) : std::nullopt;
    if (startup.count("search_path")) path = startup["search_path"];
    PgResult start;
    if (path) start = runner.set_path(parse_path(*path));
    const std::uint32_t secret = sessions().add(conn_id, client);

    bool ok = send_auth_ok(sock) &&
              send_parameter_status(sock, "server_version", *pg_setting("server_version")) &&
              send_parameter_status(sock, "server_encoding", "UTF8") &&
              send_parameter_status(sock, "client_encoding", "UTF8") &&
              send_parameter_status(sock, "DateStyle", "ISO, MDY") &&
              send_parameter_status(sock, "TimeZone", "UTC") &&
              send_parameter_status(sock, "standard_conforming_strings", "on") &&
              send_parameter_status(sock, "integer_datetimes", "on") &&
              send_parameter_status(sock, "default_transaction_read_only", "off") &&
              send_parameter_status(sock, "in_hot_standby", is_standby(client) ? "on" : "off") && // For target_session_attrs
              send_backend_key_data(sock, conn_id, secret) &&
              (start.error.empty() || send_error_response(sock, "FATAL", start.sqlstate, start.error)) &&
              start.error.empty() && send_ready_for_query(sock, 'I');

    // The Java driver, also in DBeaver, names the type of its texts, but not that of java.sql.Date and java.sql.Timestamp.
    const bool java = startup.count("DateStyle") != 0 && startup.count("TimeZone") != 0;

    std::unordered_map<std::string, PreparedStmt> stmts;
    std::unordered_map<std::string, Portal> portals;

    bool discard_until_sync = false;
    while (ok && read_frontend_message(sock, tag, body)) {
        if (tag == 'X') {
            break;
        }
        if (discard_until_sync && tag != 'S') continue;
        // After an error, everything up to the next Sync is skipped.
        const auto refuse = [&](const char *sqlstate, const std::string &message) {
            discard_until_sync = true;
            return send_error_response(sock, "ERROR", sqlstate, message);
        };
        if (tag == 'Q') {
            std::size_t pos = 0;
            const auto parts = split_sql_statements(read_cstr_at(body, pos));
            if (parts.empty()) ok = send_empty_query(sock);
            for (const auto &part : parts) {
                const PgResult r = runner.run(part);
                std::size_t next = 0;
                if (!r.error.empty()) {
                    ok = runner.send_error(r);
                    break;
                }
                ok = (!r.has_rows || runner.send_description(r, {})) && runner.send_rows(r, {}, next, 0);
                if (!ok) break;
            }
            ok = ok && send_ready_for_query(sock, runner.tx_status());
        } else if (tag == 'P') {
            std::size_t pos = 0;
            const std::string sname = read_cstr_at(body, pos);
            PreparedStmt stmt{read_cstr_at(body, pos), {}};
            if (pos + 2 <= body.size()) {
                const std::uint16_t np = read_u16_be(body.data() + pos);
                pos += 2;
                for (std::uint16_t i = 0; i < np && pos + 4 <= body.size(); ++i, pos += 4) stmt.param_oids.push_back(read_u32_be(body.data() + pos));
            }
            each_placeholder(stmt.sql, [&](std::size_t, std::size_t, std::size_t number) {
                if (number <= 65535 && number > stmt.param_oids.size()) stmt.param_oids.resize(number, 0);
            });
            stmts[sname] = std::move(stmt);
            ok = send_parse_complete(sock);
        } else if (tag == 'B') {
            std::size_t pos = 0;
            const std::string pname = read_cstr_at(body, pos);
            const std::string sname = read_cstr_at(body, pos);
            bool complete = true;
            const auto number = [&]() -> std::uint16_t {
                if (pos + 2 > body.size()) {
                    complete = false;
                    return 0;
                }
                pos += 2;
                return read_u16_be(body.data() + pos - 2);
            };
            const auto it = stmts.find(sname);
            if (it == stmts.end()) {
                ok = refuse("26000", "Prepared statement not found: " + sname);
                continue;
            }
            Portal portal{it->second.sql, {}, {}, std::nullopt, 0};
            std::vector<std::uint16_t> param_formats(number());
            for (std::uint16_t &f : param_formats) f = number();
            const std::uint16_t np = number();
            std::string problem;
            for (std::uint16_t i = 0; i < np && complete; ++i) {
                if (pos + 4 > body.size()) {
                    complete = false;
                    break;
                }
                const std::int32_t len = read_i32_be(body.data() + pos);
                pos += 4;
                Param p{std::nullopt, i < it->second.param_oids.size() ? it->second.param_oids[i] : 0};
                if (len >= 0) {
                    if (static_cast<std::size_t>(len) > body.size() - pos) {
                        complete = false;
                        break;
                    }
                    const std::string_view bytes(reinterpret_cast<const char *>(body.data() + pos), static_cast<std::size_t>(len));
                    pos += static_cast<std::size_t>(len);
                    const std::uint16_t format = param_formats.size() == 1 ? param_formats[0] : i < param_formats.size() ? param_formats[i] : 0;
                    p.value = format == 0 ? std::string(bytes) : from_binary(p.oid, bytes);
                    if (!p.value) problem = "Parameter $" + std::to_string(i + 1) + " has a binary format that is not supported (type " + std::to_string(p.oid) + ")";
                }
                if (p.value && (is_time(p.oid) || (java && (p.oid == 0 || p.oid == kText)))) p.value = without_zone(*p.value);
                portal.params.push_back(std::move(p));
            }
            portal.formats.resize(complete ? number() : 0);
            for (std::uint16_t &f : portal.formats) f = number();
            if (!complete) {
                ok = refuse("08P01", "Incomplete Bind message");
            } else if (portal.params.size() < it->second.param_oids.size()) {
                ok = refuse("08P01", "The statement needs " + std::to_string(it->second.param_oids.size()) + " parameters");
            } else if (!problem.empty()) {
                ok = refuse("0A000", problem);
            } else {
                portals[pname] = std::move(portal);
                ok = send_bind_complete(sock);
            }
        } else if (tag == 'D') {
            std::size_t pos = 0;
            const char kind = (pos < body.size()) ? static_cast<char>(body[pos++]) : 'S';
            const std::string name = read_cstr_at(body, pos);
            if (kind == 'S') {
                const auto it = stmts.find(name);
                if (it == stmts.end()) {
                    ok = refuse("26000", "Prepared statement not found: " + name);
                    continue;
                }
                const auto &oids = it->second.param_oids;
                std::vector<std::uint32_t> shown = oids;
                std::replace(shown.begin(), shown.end(), 0U, static_cast<std::uint32_t>(kText));
                PgResult r;
                // CALL can change data, so its columns are only known when it runs.
                if (returns_rows(it->second.sql) && lower_copy(strip_leading_comments(it->second.sql)).rfind("call", 0) != 0) {
                    // The values are not known yet: NULL, and 1 where the server wants a value.
                    std::vector<Param> values(oids.size());
                    for (std::size_t i = 0; i < oids.size(); ++i) values[i].oid = oids[i];
                    const char *guess = "1";
                    r = runner.run(it->second.sql, values);
                    if (!r.error.empty() && !oids.empty() && runner.tx_status() != 'E') {
                        for (Param &p : values) p.value = guess;
                        r = runner.run(it->second.sql, values);
                    }
                }
                if (!r.error.empty()) {
                    discard_until_sync = true;
                    ok = runner.send_error(r);
                } else {
                    ok = send_parameter_description(sock, shown) && runner.send_description(r, {});
                }
            } else {
                const auto it = portals.find(name);
                if (it == portals.end()) {
                    ok = refuse("34000", "Portal not found: " + name);
                    continue;
                }
                Portal &portal = it->second;
                if (!portal.result && returns_rows(portal.sql)) portal.result = runner.run(portal.sql, portal.params);
                if (portal.result && !portal.result->error.empty()) {
                    discard_until_sync = true;
                    ok = runner.send_error(*portal.result);
                } else {
                    ok = portal.result ? runner.send_description(*portal.result, portal.formats) : send_no_data(sock);
                }
            }
        } else if (tag == 'E') {
            std::size_t pos = 0;
            const std::string pname = read_cstr_at(body, pos);
            const std::uint32_t limit = pos + 4 <= body.size() ? read_u32_be(body.data() + pos) : 0;
            const auto it = portals.find(pname);
            if (it == portals.end()) {
                ok = refuse("34000", "Portal not found: " + pname);
                continue;
            }
            Portal &portal = it->second;
            if (!portal.result) portal.result = runner.run(portal.sql, portal.params);
            if (!portal.result->error.empty()) {
                discard_until_sync = true;
                ok = runner.send_error(*portal.result);
            } else {
                ok = runner.send_rows(*portal.result, portal.formats, portal.next_row, limit);
            }
        } else if (tag == 'C') {
            std::size_t pos = 0;
            const char kind = (pos < body.size()) ? static_cast<char>(body[pos++]) : 'S';
            const std::string name = read_cstr_at(body, pos);
            if (kind == 'S') stmts.erase(name);
            else portals.erase(name);
            ok = send_close_complete(sock);
        } else if (tag == 'H') {
            // Flush: responses are already sent synchronously.
        } else if (tag == 'S') {
            discard_until_sync = false;
            // A portal lives until its transaction ends.
            if (runner.tx_status() == 'I') portals.clear();
            ok = send_ready_for_query(sock, runner.tx_status());
        } else {
            ok = refuse("0A000", "Unsupported PGWire frontend message");
        }
    }

    sessions().remove(conn_id);
    ugarit_client_close(client);
    close_socket(sock);
}

} // namespace ugarit::connectors::pgproxy
