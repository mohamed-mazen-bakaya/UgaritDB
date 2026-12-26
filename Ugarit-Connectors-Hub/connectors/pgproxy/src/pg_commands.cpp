#include "pg_commands.hpp"

#include <algorithm>
#include <cctype>

namespace ugarit::connectors::pgproxy {

namespace {

struct Word {
    enum Kind { end, name, quoted, text, symbol } kind = end;
    std::string value;
    std::size_t from = 0;
    std::size_t to = 0;
};

class Words {
public:
    explicit Words(std::string_view sql) : sql_(sql) { take(); }

    [[nodiscard]] const Word &now() const { return now_; }
    Word take() {
        Word old = std::move(now_);
        now_ = read();
        return old;
    }
    bool accept(std::string_view word) {
        if ((now_.kind != Word::name && now_.kind != Word::symbol) || now_.value != word) return false;
        take();
        return true;
    }
    // Moves behind the bracket that closes the one that was just taken and gives the text between them.
    std::string_view inside() {
        const std::size_t from = now_.from;
        for (int depth = 1; now_.kind != Word::end; take()) {
            if (now_.kind != Word::symbol) continue;
            if (now_.value == "(") ++depth;
            else if (now_.value == ")" && --depth == 0) return sql_.substr(from, take().from - from);
        }
        return {};
    }

private:
    static bool letter(char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '$' || (static_cast<unsigned char>(c) & 0x80U) != 0; }

    Word read() {
        for (;;) {
            while (at_ < sql_.size() && std::isspace(static_cast<unsigned char>(sql_[at_]))) ++at_;
            if (sql_.substr(at_, 2) == "--") at_ = std::min(sql_.find('\n', at_), sql_.size());
            else if (sql_.substr(at_, 2) == "/*") at_ = std::min(sql_.find("*/", at_ + 2), sql_.size() - 2) + 2;
            else break;
        }
        Word out;
        out.from = at_;
        if (at_ < sql_.size()) {
            const bool escapes = (sql_[at_] == 'e' || sql_[at_] == 'E') && sql_.substr(at_ + 1, 1) == "'";
            if (escapes) ++at_;
            const char c = sql_[at_];
            if (c == '\'' || c == '"') {
                out.kind = c == '"' ? Word::quoted : Word::text;
                for (++at_; at_ < sql_.size(); ++at_) {
                    if (sql_[at_] == c && sql_.substr(at_ + 1, 1) != std::string_view(&c, 1)) break;
                    if (sql_[at_] == c) ++at_;
                    else if (escapes && sql_[at_] == '\\' && at_ + 1 < sql_.size()) {
                        const char next = sql_[++at_];
                        out.value += next == 't' ? '\t' : next == 'n' ? '\n' : next == 'r' ? '\r' : next;
                        continue;
                    }
                    out.value += sql_[at_];
                }
                at_ = std::min(at_ + 1, sql_.size());
            } else if (letter(c)) {
                out.kind = Word::name;
                for (; at_ < sql_.size() && letter(sql_[at_]); ++at_) out.value += static_cast<char>(std::tolower(static_cast<unsigned char>(sql_[at_])));
            } else {
                out.kind = Word::symbol;
                out.value = sql_[at_++];
            }
        }
        out.to = at_;
        return out;
    }

    std::string_view sql_;
    std::size_t at_ = 0;
    Word now_;
};

std::vector<std::string> read_path(Words &words) {
    std::vector<std::string> out;
    do {
        const Word word = words.take();
        if (word.kind != Word::end && word.kind != Word::symbol && !word.value.empty()) out.push_back(word.value);
    } while (words.accept(","));
    return out;
}

std::string joined(const std::vector<std::string> &schemas, bool always_quoted) {
    std::string out;
    for (const std::string &schema : schemas) {
        const bool plain = !always_quoted && !std::isdigit(static_cast<unsigned char>(schema[0])) &&
                           std::all_of(schema.begin(), schema.end(), [](unsigned char c) { return std::islower(c) || std::isdigit(c) || c == '_'; });
        if (!out.empty()) out += ", ";
        if (!plain) out += '"';
        for (const char c : schema) out.append(c == '"' ? 2U : 1U, c);
        if (!plain) out += '"';
    }
    return out;
}

} // namespace

std::vector<std::string> parse_path(std::string_view value) {
    Words words(value);
    return read_path(words);
}

std::string path_text(const std::vector<std::string> &schemas) { return joined(schemas, false); }

std::string path_sql(const std::vector<std::string> &schemas) { return "SET search_path TO " + (schemas.empty() ? "''" : joined(schemas, true)); }

std::optional<PathCommand> parse_path_command(std::string_view sql) {
    Words words(sql);
    PathCommand out;
    if (words.accept("discard")) {
        if (!words.accept("all")) return std::nullopt;
        out.schemas = {"public"};
        return out;
    }
    if (words.accept("reset")) {
        if (!words.accept("search_path") && !words.accept("all")) return std::nullopt;
        out.schemas = {"public"};
        return out;
    }
    if (!words.accept("set")) return std::nullopt;
    if (words.accept("local")) out.local = true;
    else (void)words.accept("session");
    if (!words.accept("search_path") || (!words.accept("=") && !words.accept("to"))) return std::nullopt;
    if (words.accept("default")) out.schemas = {"public"};
    else out.schemas = read_path(words);
    return out;
}

std::optional<CopyOut> parse_copy_out(std::string_view sql) {
    Words words(sql);
    if (!words.accept("copy")) return std::nullopt;
    CopyOut out;
    if (words.accept("(")) {
        out.query = words.inside();
    } else {
        const std::size_t from = words.now().from;
        std::size_t to = words.take().to;
        while (words.accept(".")) to = words.take().to;
        std::string columns = "*";
        if (words.accept("(")) columns = words.inside();
        out.query = "SELECT " + columns + " FROM " + std::string(sql.substr(from, to - from));
    }
    if (!words.accept("to") || !words.accept("stdout")) return std::nullopt;

    std::optional<std::string> delimiter, null, quote, escape;
    (void)words.accept("with");
    const bool list = words.accept("(");
    while (words.now().kind != Word::end && out.error.empty()) {
        const Word option = words.take();
        if (option.value == ";" || (list && (option.value == ")" || option.value == ","))) continue;
        const auto text = [&](std::optional<std::string> &value, bool one_character) {
            (void)words.accept("as");
            if (words.now().kind != Word::text) out.error = "COPY needs a text after " + option.value;
            else value = words.take().value;
            if (value && one_character && value->size() != 1) out.error = "COPY " + option.value + " must be one character";
        };
        if (option.value == "format") {
            const std::string format = words.take().value;
            if (format == "csv" || format == "text") out.csv = format == "csv";
            else out.error = "COPY supports the formats text and csv";
        } else if (option.value == "csv") {
            out.csv = true;
        } else if (option.value == "header") {
            out.header = !words.accept("false") && !words.accept("off") && !words.accept("0");
            if (out.header) (void)(words.accept("true") || words.accept("on") || words.accept("1"));
        } else if (option.value == "delimiter") {
            text(delimiter, true);
        } else if (option.value == "null") {
            text(null, false);
        } else if (option.value == "quote") {
            text(quote, true);
        } else if (option.value == "escape") {
            text(escape, true);
        } else if (option.value == "encoding") {
            std::optional<std::string> encoding;
            text(encoding, false);
            std::string name;
            for (const char c : encoding.value_or("")) {
                if (c != '-' && c != '_') name += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            }
            if (encoding && name != "utf8") out.error = "COPY supports only the encoding UTF8";
        } else {
            out.error = "COPY does not support " + option.value;
        }
    }
    if (out.csv) {
        out.delimiter = ',';
        out.null.clear();
    }
    if (delimiter && !delimiter->empty()) out.delimiter = (*delimiter)[0];
    if (null) out.null = *null;
    if (quote && !quote->empty()) out.quote = (*quote)[0];
    out.escape = escape && !escape->empty() ? (*escape)[0] : out.quote;
    return out;
}

std::vector<std::string> copy_lines(const CopyOut &copy, const PgResult &result) {
    const auto field = [&](const std::string &value) {
        std::string out;
        if (copy.csv) {
            const bool plain = value != copy.null && value != "\\." &&
                               std::none_of(value.begin(), value.end(), [&](char c) { return c == copy.delimiter || c == copy.quote || c == '\n' || c == '\r'; });
            if (plain) return value;
            out += copy.quote;
            for (const char c : value) {
                if (c == copy.quote || c == copy.escape) out += copy.escape;
                out += c;
            }
            return out + copy.quote;
        }
        for (const char c : value) {
            if (c == '\n') out += "\\n";
            else if (c == '\r') out += "\\r";
            else if (c == '\t') out += "\\t";
            else {
                if (c == '\\' || c == copy.delimiter) out += '\\';
                out += c;
            }
        }
        return out;
    };
    std::vector<std::string> out;
    out.reserve(result.rows.size() + 1);
    if (copy.header) {
        std::string line;
        for (std::size_t i = 0; i < result.cols.size(); ++i) line += (i ? std::string(1, copy.delimiter) : "") + field(result.cols[i].name);
        out.push_back(line + "\n");
    }
    for (const PgRow &row : result.rows) {
        std::string line;
        for (std::size_t i = 0; i < row.size(); ++i) line += (i ? std::string(1, copy.delimiter) : "") + (row[i] ? field(*row[i]) : copy.null);
        out.push_back(line + "\n");
    }
    return out;
}

} // namespace ugarit::connectors::pgproxy
