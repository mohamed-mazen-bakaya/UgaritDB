#include "ugarit/dbms/sql.hpp"

#include "aggregates.hpp"
#include "change_streams.hpp"
#include "json.hpp"
#include "xml.hpp"
#include "recursion_guard.hpp"
#include "sql_table_meta.hpp"
#include "text_functions.hpp"
#include "ugaritscript/script.hpp"

#include <set>
#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <unordered_set>
#include <utility>

namespace ugarit::dbms::sql {
namespace {

using framework::ColumnType;
using framework::Status;
using framework::StatusDetail;

enum class Kind {
    End,
    Word,
    Identifier,
    String,
    Binary,
    Number,
    Left,
    Right,
    Comma,
    Star,
    Equal,
    NotEqual,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
    Plus,
    Minus,
    Slash,
    Percent,
    Concat,
    Semicolon,
    Dot,
    LeftBracket,
    RightBracket,
    LeftBrace,
    RightBrace,
    Bar,
    DoubleColon
};

struct Token {
    Kind kind;
    std::size_t offset;
    std::string text;
};

struct ParseError {
    std::size_t offset;
    std::string message;
};

bool digit(char c) {
    return c >= '0' && c <= '9';
}

bool name_start(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

bool whitespace(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

// The caller passes a nonempty suffix. Zero bytes consumed means malformed UTF-8.
std::size_t utf8_scalar(std::string_view input, std::uint32_t &value) {
    const auto first = static_cast<std::uint8_t>(input.front());
    if (first < 0x80U) {
        value = first;
        return 1;
    }
    const std::size_t width = first < 0xE0U ? 2 : first < 0xF0U ? 3 : 4;
    if (first < 0xC2U || first > 0xF4U || input.size() < width) return 0;
    value = first & (0x7FU >> width);
    for (std::size_t i = 1; i < width; ++i) {
        const auto next = static_cast<std::uint8_t>(input[i]);
        if ((next & 0xC0U) != 0x80U) return 0;
        value = (value << 6U) | (next & 0x3FU);
    }
    if ((width == 3 && value < 0x800U) || (width == 4 && value < 0x10000U) ||
        (value >= 0xD800U && value <= 0xDFFFU) || value > 0x10FFFFU) return 0;
    return width;
}

bool hidden_identifier_character(std::uint32_t value) {
    return value < 0x20U || (value >= 0x7FU && value <= 0x9FU) ||
           value == 0xADU || value == 0x34FU || value == 0x61CU || value == 0x180EU ||
           (value >= 0x200BU && value <= 0x200FU) ||
           (value >= 0x2028U && value <= 0x202EU) ||
           (value >= 0x2060U && value <= 0x206FU) || value == 0xFEFFU;
}

void require_utf8(std::string_view text, std::size_t offset) {
    for (std::size_t i = 0; i < text.size();) {
        std::uint32_t value = 0;
        const auto width = utf8_scalar(text.substr(i), value);
        if (width == 0) throw ParseError{offset + i, "Invalid UTF-8"};
        i += width;
    }
}

class Lexer {
public:
    explicit Lexer(std::string_view input) : input_(input) {}

    std::string_view input() const noexcept { return input_; }
    void reset_at(std::size_t pos) noexcept { pos_ = pos; }

    Token next() {
        skip_trivia();
        const auto start = pos_;
        if (pos_ == input_.size()) return {Kind::End, start, {}};

        const char c = input_[pos_++];
        switch (c) {
        case '(': return {Kind::Left, start, {}};
        case ')': return {Kind::Right, start, {}};
        case ',': return {Kind::Comma, start, {}};
        case '*': return {Kind::Star, start, {}};
        case '=': return {Kind::Equal, start, {}};
        case '+': return {Kind::Plus, start, {}};
        case '-': return {Kind::Minus, start, {}};
        case '/': return {Kind::Slash, start, {}};
        case '%': return {Kind::Percent, start, {}};
        case ';': return {Kind::Semicolon, start, {}};
        case '[': return {Kind::LeftBracket, start, {}};
        case ']': return {Kind::RightBracket, start, {}};
        case '{': return {Kind::LeftBrace, start, {}};
        case '}': return {Kind::RightBrace, start, {}};
        case '<':
            if (peek() == '>') { ++pos_; return {Kind::NotEqual, start, {}}; }
            if (peek() == '=') { ++pos_; return {Kind::LessEqual, start, {}}; }
            return {Kind::Less, start, {}};
        case '>':
            if (peek() == '=') { ++pos_; return {Kind::GreaterEqual, start, {}}; }
            return {Kind::Greater, start, {}};
        case '!':
            if (peek() == '=') { ++pos_; return {Kind::NotEqual, start, {}}; }
            throw ParseError{start, "Unexpected character"};
        case '|':
            if (peek() == '|') { ++pos_; return {Kind::Concat, start, {}}; }
            return {Kind::Bar, start, {}};
        case ':':
            if (peek() == ':') { ++pos_; return {Kind::DoubleColon, start, {}}; }
            throw ParseError{start, "Unexpected character"};
        case '.':
            if (!digit(peek())) return {Kind::Dot, start, {}};
            break;
        case '\'': return quoted(c, Kind::String, start);
        case '"': return quoted(c, Kind::Identifier, start);
        default: break;
        }
        if ((c == 'x' || c == 'X') && peek() == '\'') return binary(start);
        if (name_start(c)) {
            while (name_start(peek()) || digit(peek())) ++pos_;
            std::string word(input_.substr(start, pos_ - start));
            for (char &letter : word) {
                if (letter >= 'A' && letter <= 'Z') letter = static_cast<char>(letter + ('a' - 'A'));
            }
            return {Kind::Word, start, std::move(word)};
        }
        if (digit(c) || c == '.') return number(start);
        throw ParseError{start, "Unexpected character"};
    }

private:
    char peek() const {
        return pos_ < input_.size() ? input_[pos_] : '\0';
    }

    void skip_trivia() {
        while (pos_ < input_.size()) {
            if (whitespace(peek())) {
                ++pos_;
            } else if (input_.substr(pos_).starts_with("--")) {
                const auto start = pos_;
                pos_ = input_.find_first_of("\r\n", pos_ + 2);
                if (pos_ == std::string_view::npos) pos_ = input_.size();
                require_utf8(input_.substr(start, pos_ - start), start);
            } else if (input_.substr(pos_).starts_with("/*")) {
                const auto end = input_.find("*/", pos_ + 2);
                if (end == std::string_view::npos) throw ParseError{pos_, "Unterminated comment"};
                require_utf8(input_.substr(pos_, end + 2 - pos_), pos_);
                pos_ = end + 2;
            } else {
                return;
            }
        }
    }

    Token quoted(char quote, Kind kind, std::size_t start) {
        std::string decoded;
        while (pos_ < input_.size()) {
            const char c = input_[pos_++];
            if (c == quote) {
                if (peek() != quote) {
                    if (kind == Kind::String) require_utf8(input_.substr(start + 1, pos_ - start - 2), start + 1);
                    return {kind, start, std::move(decoded)};
                }
                ++pos_;
            }
            decoded.push_back(c);
        }
        throw ParseError{start, kind == Kind::String ? "Unterminated string" : "Unterminated identifier"};
    }

    Token binary(std::size_t start) {
        const auto digits = ++pos_;
        const auto end = input_.find('\'', digits);
        if (end == std::string_view::npos) throw ParseError{start, "Unterminated binary value"};
        pos_ = end + 1U;
        std::string bytes;
        if (!framework::text::from_hex(input_.substr(digits, end - digits), bytes)) {
            throw ParseError{digits, "A binary value needs pairs of hexadecimal digits"};
        }
        return {Kind::Binary, start, std::move(bytes)};
    }

    Token number(std::size_t start) {
        pos_ = start;
        const auto digits_start = pos_;
        while (digit(peek())) ++pos_;
        bool have_digits = pos_ != digits_start;
        if (peek() == '.') {
            ++pos_;
            const auto fraction = pos_;
            while (digit(peek())) ++pos_;
            have_digits = have_digits || pos_ != fraction;
        }
        if (!have_digits) throw ParseError{start, "Expected a number"};
        if (peek() == 'e' || peek() == 'E') {
            ++pos_;
            if (peek() == '+' || peek() == '-') ++pos_;
            const auto exponent = pos_;
            while (digit(peek())) ++pos_;
            if (pos_ == exponent) throw ParseError{exponent, "Expected exponent digits"};
        }
        return {Kind::Number, start, std::string(input_.substr(start, pos_ - start))};
    }

    std::string_view input_;
    std::size_t pos_ = 0;
};

class Parser {
public:
    explicit Parser(std::string_view input, std::map<std::size_t, BareTableName> *bare_names = nullptr)
        : lexer_(input), current_(lexer_.next()), bare_names_(bare_names) {}

    bool from_last() {
        if (accept("last")) return true;
        expect("first");
        return false;
    }

    Statement create_pipe() {
        CreatePipe create{declared_name(), {}, {}};
        expect("from");
        const bool sends = accept("stream");
        if (sends) {
            create.stream = name().text;
            expect("to");
        }
        expect("server");
        create.server = name();
        expect("topic");
        const auto topic = literal();
        if (!std::holds_alternative<std::string>(topic.value)) expected("the name of a topic in quotes");
        create.topic = std::get<std::string>(topic.value);
        if (accept("start")) create.from_last = from_last();
        if (accept("on")) {
            expect("error");
            create.skips_errors = accept("skip");
            if (!create.skips_errors) expect("stop");
        }
        if (sends) return create;
        expect("as");
        const auto start = current_.offset;
        cte_names_.emplace_back("messages"); // No table to look for
        const auto statement = this->statement();
        cte_names_.pop_back();
        const auto *insert = std::get_if<Insert>(&statement);
        if (insert == nullptr || !insert->select_source) throw ParseError{start, "A pipe does INSERT ... SELECT ... FROM messages"};
        create.statement = std::string(lexer_.input().substr(start, current_.offset - start));
        create.statement.erase(create.statement.find_last_not_of(" \t\r\n;") + 1U);
        return create;
    }

    Statement statement() {
        Statement result = start_statement();
        (void)accept(Kind::Semicolon);
        expect(Kind::End, "end of statement");
        return result;
    }

private:
    Token take() {
        Token previous = std::move(current_);
        current_ = lexer_.next();
        return previous;
    }

    [[noreturn]] void expected(std::string_view description) const {
        throw ParseError{current_.offset, "Expected " + std::string(description)};
    }

    bool accept(Kind kind) {
        if (current_.kind != kind) return false;
        (void)take();
        return true;
    }

    bool accept(std::string_view word) {
        if (current_.kind != Kind::Word || current_.text != word) return false;
        (void)take();
        return true;
    }

    void expect(Kind kind, std::string_view description) {
        if (!accept(kind)) expected(description);
    }

    void expect(std::string_view word) {
        if (!accept(word)) expected(word);
    }

    Name name() {
        constexpr std::string_view reserved[] =
            {"create", "drop", "select", "insert", "into", "values", "from",
             "where", "table", "primary", "key", "null", "not", "is", "true", "false"};
        if (current_.kind == Kind::Word) {
            for (const auto word : reserved) {
                if (current_.text == word) expected("an identifier (quote reserved words)");
            }
        } else if (current_.kind != Kind::Identifier || current_.text.empty()) {
            expected("an identifier");
        }
        auto token = take();
        if (token.text.size() > 128U) throw ParseError{token.offset, "Identifier exceeds 128 bytes"};
        return {std::move(token.text), token.offset};
    }

    // A table or view: name, or schema.name. The schema public holds the names without one.
    Name object_name(bool declared = false) {
        auto first = declared ? declared_name() : name();
        if (!accept(Kind::Dot)) {
            note_bare_name(first, declared);
            return first;
        }
        return in_schema(std::move(first), declared ? declared_name() : name());
    }

    void note_bare_name(const Name &table, bool declared) {
        if (!bare_names_ || std::find(cte_names_.begin(), cte_names_.end(), table.text) != cte_names_.end()) return;
        bare_names_->insert_or_assign(table.offset, BareTableName{table.text, declared});
    }

    static Name in_schema(Name schema, Name object) {
        if (schema.text == "public") return object;
        schema.text += "." + object.text;
        if (schema.text.size() > 128U) throw ParseError{schema.offset, "Schema and name exceed 128 bytes"};
        return schema;
    }

    // Columns of schema.name are found under name.
    std::optional<Name> source_alias(const Name &source) {
        if (auto alias = optional_alias(true)) return alias;
        const auto dot = source.text.find('.');
        if (dot == std::string::npos || source.text.starts_with("information_schema.")) return std::nullopt;
        return Name{source.text.substr(dot + 1U), source.offset};
    }

    Name declared_name() {
        auto result = name();
        // Existing quoted names retain their stored bytes. Only declarations
        // apply the new character policy.
        for (std::string_view text = result.text; !text.empty();) {
            std::uint32_t value = 0;
            const auto width = utf8_scalar(text, value);
            if (width == 0) throw ParseError{result.offset, "Invalid UTF-8 in new identifier"};
            if (hidden_identifier_character(value)) {
                throw ParseError{result.offset, "Identifier contains a control or invisible character"};
            }
            text.remove_prefix(width);
        }
        return result;
    }

    ColumnType parse_column_type(ColumnExtDef &ext) {
        if (accept("decimal") || accept("numeric")) {
            std::uint8_t prec = 18U;
            std::uint8_t sc = 2U;
            if (accept(Kind::Left)) {
                const auto p = row_count("DECIMAL precision");
                if (p < 1U || p > 18U) {
                    throw ParseError{current_.offset, "DECIMAL precision must be between 1 and 18"};
                }
                prec = static_cast<std::uint8_t>(p);
                if (accept(Kind::Comma)) {
                    const auto s = row_count("DECIMAL scale");
                    if (s > p) {
                        throw ParseError{current_.offset, "DECIMAL scale cannot exceed precision"};
                    }
                    sc = static_cast<std::uint8_t>(s);
                } else {
                    sc = 0U;
                }
                expect(Kind::Right, "')'");
            }
            ext.logical_type = LogicalType::Decimal;
            ext.precision = prec;
            ext.scale = sc;
            return ColumnType::TEXT;
        }
        if (accept("date")) {
            ext.logical_type = LogicalType::Date;
            return ColumnType::TEXT;
        }
        if (accept("timestamp")) {
            ext.logical_type = LogicalType::Timestamp;
            return ColumnType::TEXT;
        }
        if (accept("geometry")) {
            ext.logical_type = LogicalType::Geometry;
            return ColumnType::TEXT;
        }
        if (accept("xml")) {
            ext.logical_type = LogicalType::Xml;
            return ColumnType::TEXT;
        }
        if (accept("json")) {
            ext.logical_type = LogicalType::Json;
            return ColumnType::TEXT;
        }
        ext.logical_type = LogicalType::Native;
        return type();
    }

    ColumnType type() {
        if (accept("bigint") || accept("integer")) return ColumnType::INT64;
        if (accept("double")) {
            (void)accept("precision");
            return ColumnType::DOUBLE;
        }
        if (accept("text") || accept("varchar")) return ColumnType::TEXT;
        if (accept("boolean")) return ColumnType::BOOL;
        if (accept("blob")) return ColumnType::BLOB;
        expected("BIGINT, INTEGER, DOUBLE, TEXT, VARCHAR, BOOLEAN, or BLOB");
    }

    void move_to(std::size_t offset) {
        lexer_.reset_at(offset);
        current_ = lexer_.next();
    }

    RoutineType routine_type() {
        script::Type type;
        auto pos = current_.offset;
        const auto status = script::read_type(lexer_.input(), pos, type);
        if (!status.ok()) throw ParseError{current_.offset, status.message};
        move_to(pos);
        const auto plain = [](const script::ScalarType &scalar) { return scalar.logical == LogicalType::Native; };
        if (type.shape == script::Type::Shape::Scalar && type.like_table.empty() && plain(type.scalar)) return type.scalar.storage;
        if (type.shape != script::Type::Shape::Table || std::any_of(type.columns.begin(), type.columns.end(), [&](const auto &column) { return !plain(column.type); })) return type;
        TableType table;
        for (auto &column : type.columns) table.columns.push_back({std::move(column.name), column.type.storage, column.nullable, false});
        return table;
    }

    Literal parse_number_literal(std::size_t offset, bool negative, const Token &token) {
        std::string signed_text = negative ? ("-" + token.text) : token.text;
        std::string_view number(signed_text);
        const auto *const end = number.data() + number.size();
        if (number.find_first_of(".eE") == std::string_view::npos) {
            std::int64_t value = 0;
            const auto [last, error] = std::from_chars(number.data(), end, value);
            if (last == end && error == std::errc{}) return {value, offset};
            throw ParseError{offset, "Integer literal is outside BIGINT range"};
        }
        double value = 0;
        const auto [last, error] = std::from_chars(number.data(), end, value);
        if (last == end && error == std::errc{} && std::isfinite(value)) {
            std::size_t digits = 0; // Without zeros in front
            for (const char c : number) digits += (c >= '1' && c <= '9') || (c == '0' && digits != 0U) ? 1U : 0U;
            return {value, offset, false, digits > 15U};
        }
        throw ParseError{offset, "Numeric literal is outside DOUBLE range"};
    }

    Literal literal() {
        const auto offset = current_.offset;
        if (accept("null")) return {std::monostate{}, offset};
        if (accept("true")) return {true, offset};
        if (accept("false")) return {false, offset};
        if (current_.kind == Kind::String) return {take().text, offset};
        if (current_.kind == Kind::Binary) return {take().text, offset, true};
        bool negative = false;
        if (accept(Kind::Minus)) negative = true;
        else (void)accept(Kind::Plus);
        if (current_.kind != Kind::Number) expected("a literal");
        return parse_number_literal(offset, negative, take());
    }

    TxControl prepared_transaction(TxControlKind kind) {
        if (current_.kind != Kind::String) expected("the name of a transaction in quotes");
        return {kind, take().text};
    }

    Statement start_statement() {
        if (accept("begin")) {
            (void)accept("transaction");
            return TxControl{TxControlKind::Begin, {}};
        }
        if (accept("start")) {
            expect("transaction");
            return TxControl{TxControlKind::Begin, {}};
        }
        if (accept("commit")) {
            if (accept("prepared")) return prepared_transaction(TxControlKind::CommitPrepared);
            (void)accept("transaction");
            return TxControl{TxControlKind::Commit, {}};
        }
        if (accept("rollback")) {
            if (accept("prepared")) return prepared_transaction(TxControlKind::RollbackPrepared);
            (void)accept("transaction");
            if (accept("to")) {
                (void)accept("savepoint");
                return TxControl{TxControlKind::RollbackTo, name().text};
            }
            return TxControl{TxControlKind::Rollback, {}};
        }
        if (accept("abort")) {
            return TxControl{TxControlKind::Rollback, {}};
        }
        if (accept("savepoint")) {
            return TxControl{TxControlKind::Savepoint, name().text};
        }
        if (accept("release")) {
            (void)accept("savepoint");
            return TxControl{TxControlKind::Release, name().text};
        }
        if (accept("label")) {
            expect("on");
            if (accept("role")) {
                LabelColumn result{name(), {}, {}, true};
                expect("is");
                if (!accept("null")) {
                    if (current_.kind != Kind::String) expected("a level or NULL");
                    result.label = take().text;
                }
                return result;
            }
            expect("column");
            auto tbl = name();
            expect(Kind::Dot, "'.'");
            auto col = name();
            if (accept(Kind::Dot)) {
                tbl = in_schema(std::move(tbl), std::move(col));
                col = name();
            } else {
                note_bare_name(tbl, false);
            }
            expect("is");
            if (accept("null")) return LabelColumn{std::move(tbl), std::move(col), {}};
            if (current_.kind != Kind::String) expected("a level or NULL");
            return LabelColumn{std::move(tbl), std::move(col), take().text};
        }
        if (accept("grant")) return change_grant(false);
        if (accept("revoke")) return change_grant(true);
        if (accept("call")) return call_routine();
        if (accept("do")) return do_block();
        if (accept("profile")) return watched(CallRoutine::Watch::Profile);
        if (accept("debug")) {
            const bool traces = current_.kind == Kind::Word && (current_.text == "call" || current_.text == "do");
            return traces ? watched(CallRoutine::Watch::Debug) : debug_command();
        }
        if (accept("run")) {
            expect("tests");
            if (!accept("like")) return RunTests{};
            if (current_.kind != Kind::String) expected("a pattern in quotes");
            return RunTests{take().text};
        }
        if (accept("show")) {
            if (const auto limit = script_limit()) return ShowScriptLimit{*limit};
            if (accept("health")) return ShowHealth{};
            if (accept("search_path")) return ShowSearchPath{};
            if (accept("lock_timeout")) return ShowLockTimeout{};
            if (accept("parallel_workers")) return ShowParallelWorkers{};
            if (accept("server_role")) return ShowServerRole{};
            expect("tables");
            return ShowTables{};
        }
        if (accept("set")) {
            (void)accept("session");
            if (const auto limit = script_limit()) {
                if (!accept(Kind::Equal)) expect("to");
                if (accept("default")) return SetScriptLimit{*limit};
                const auto offset = current_.offset;
                const auto count = row_count("the limit");
                if (count == 0U) throw ParseError{offset, "The limit is a number from 1"};
                return SetScriptLimit{*limit, count};
            }
            if (accept("lock_timeout")) {
                if (!accept(Kind::Equal)) expect("to");
                return SetLockTimeout{accept("default") ? 0 : duration()};
            }
            if (accept("parallel_workers")) {
                if (!accept(Kind::Equal)) expect("to");
                if (accept("default")) return SetParallelWorkers{};
                const auto offset = current_.offset;
                const auto count = row_count("parallel_workers");
                if (count == 0U || count > 1024U) throw ParseError{offset, "parallel_workers is a number from 1 to 1024"};
                return SetParallelWorkers{count};
            }
            expect("search_path");
            if (!accept(Kind::Equal)) expect("to");
            SetSearchPath path;
            if (accept("default")) return path;
            do {
                path.schemas.push_back(current_.kind == Kind::String ? take().text : name().text);
            } while (accept(Kind::Comma));
            if (path.schemas.size() > 64U) throw ParseError{current_.offset, "search_path has more than 64 schemas"};
            return path;
        }
        if (accept("reset")) {
            if (const auto limit = script_limit()) return SetScriptLimit{*limit};
            if (accept("lock_timeout")) return SetLockTimeout{};
            if (accept("parallel_workers")) return SetParallelWorkers{};
            expect("search_path");
            return SetSearchPath{};
        }
        if (accept("lock")) {
            (void)accept("table");
            LockTable lock;
            do {
                lock.tables.push_back(object_name());
            } while (accept(Kind::Comma));
            if (accept("in")) {
                lock.exclusive = !accept("share");
                if (lock.exclusive) expect("exclusive");
                expect("mode");
            }
            lock.wait_ms = lock_wait();
            return lock;
        }
        if (accept("vacuum")) {
            VacuumStmt vacuum;
            if (current_.kind != Kind::End && current_.kind != Kind::Semicolon) vacuum.table = object_name();
            return vacuum;
        }
        const bool check = current_.kind == Kind::Word && current_.text == "check";
        if (check || (current_.kind == Kind::Word && current_.text == "reindex")) {
            (void)take();
            if (check && accept("quality")) return CheckQuality{current_.kind == Kind::End || current_.kind == Kind::Semicolon ? std::nullopt : std::optional(object_name())};
            if (check && accept("routines")) return CheckRoutines{};
            if (check && accept("procedure")) return CheckRoutines{CheckRoutines::Kind::Procedure, routine_name().text};
            if (check && accept("function")) return CheckRoutines{CheckRoutines::Kind::Function, routine_name().text};
            if (check && accept("package")) return CheckRoutines{CheckRoutines::Kind::Package, name().text};
            Reindex work;
            work.only_check = check;
            if (accept("index")) {
                work.index = name();
                expect("on");
            } else {
                expect("table");
            }
            work.table = object_name();
            return work;
        }
        if (accept("backup")) {
            expect("database");
            expect("to");
            if (current_.kind != Kind::String || current_.text.empty()) throw ParseError{current_.offset, "Expected the folder of the backup in quotes"};
            return BackupDatabase{take().text};
        }
        if (accept("analyze")) {
            (void)accept("table");
            return AnalyzeTable{object_name()};
        }
        if (accept("prepare")) {
            auto pname = declared_name();
            if (pname.text == "transaction" && current_.kind == Kind::String) return prepared_transaction(TxControlKind::Prepare);
            expect("as");
            if (current_.kind == Kind::End) expected("SQL statement");
            if (current_.kind == Kind::Word && (current_.text == "prepare" || current_.text == "execute" ||
                                                current_.text == "deallocate")) {
                throw ParseError{current_.offset, "PREPARE cannot contain PREPARE, EXECUTE, or DEALLOCATE"};
            }
            std::string_view rest = lexer_.input().substr(current_.offset);
            while (!rest.empty() && (rest.back() == ' ' || rest.back() == '\t' || rest.back() == '\n' || rest.back() == '\r')) {
                rest.remove_suffix(1);
            }
            if (!rest.empty() && rest.back() == ';') rest.remove_suffix(1);
            lexer_.reset_at(lexer_.input().size());
            current_ = {Kind::End, lexer_.input().size(), {}};
            return PrepareStmt{std::move(pname), std::string(rest)};
        }
        if (accept("execute")) {
            auto pname = name();
            std::vector<Literal> params;
            if (accept(Kind::Left)) {
                if (!accept(Kind::Right)) {
                    do {
                        params.push_back(literal());
                    } while (accept(Kind::Comma));
                    expect(Kind::Right, "')'");
                }
            }
            return ExecuteStmt{std::move(pname), std::move(params)};
        }
        if (accept("deallocate")) {
            (void)accept("prepare");
            return DeallocateStmt{name()};
        }
        if (accept("refresh")) {
            expect("materialized");
            expect("view");
            return RefreshMaterializedView{object_name()};
        }
        if (accept("copy")) return copy_table();
        if (accept("explain")) {
            const bool analyze = accept("analyze");
            const bool logical = !analyze && accept("logical");
            return Explain{std::make_shared<Select>(explain_target()), analyze, logical};
        }
        if (accept("with")) return with_locks(with_select());
        if (accept("select")) return with_locks(select());
        if (accept("insert")) {
            auto result = insert();
            if (accept("on")) result.on_conflict = on_conflict();
            return result;
        }
        if (accept("merge")) return merge();
        if (accept("update")) return update();
        if (accept("delete")) {
            expect("from");
            auto table = object_name();
            std::shared_ptr<Expr> where_ex;
            std::optional<Predicate> where_pred;
            if (accept("where")) {
                where_ex = parse_expr();
                extract_simple_predicate(where_ex, where_pred);
            }
            return Delete{std::move(table), std::move(where_pred), limit_clause(), std::move(where_ex)};
        }
        if (accept("drop")) {
            if (accept("user")) return DropUser{name()};
            if (accept("role")) return DropRole{name()};
            if (accept("package")) return DropPackage{name()};
            if (accept("job")) return DropJob{name()};
            if (accept("procedure")) return DropRoutine{RoutineKind::Procedure, name()};
            if (accept("function")) return DropRoutine{RoutineKind::Function, name()};
            if (accept("view")) return DropView{object_name()};
            if (accept("property")) {
                expect("graph");
                return DropGraph{object_name()};
            }
            if (accept("materialized")) {
                expect("view");
                auto mvname = object_name();
                const bool drop_views = accept("cascade");
                if (!drop_views) (void)accept("restrict");
                return DropMaterializedView{std::move(mvname), drop_views};
            }
            if (accept("quality")) {
                expect("rule");
                auto rule = name();
                expect("on");
                return DropQualityRule{std::move(rule), object_name()};
            }
            if (accept("data")) {
                expect("domain");
                return DropDomain{name()};
            }
            if (accept("schema")) return DropSchema{name()};
            if (accept("sequence")) return DropSequence{name()};
            if (accept("stream")) return DropStream{name()};
            if (accept("pipe")) return DropPipe{name()};
            if (accept("model")) return DropModel{name()};
            if (accept("server")) {
                DropServer drop{name()};
                drop.cascade = accept("cascade");
                if (!drop.cascade) (void)accept("restrict");
                return drop;
            }
            if (accept("policy")) {
                auto pname = name();
                expect("on");
                return DropPolicy{std::move(pname), object_name()};
            }
            if (accept("masking")) {
                expect("policy");
                auto pname = name();
                expect("on");
                return DropMaskingPolicy{std::move(pname), object_name()};
            }
            if (accept("audit")) {
                expect("policy");
                return DropAuditPolicy{name()};
            }
            if (accept("trigger")) {
                auto tname = name();
                std::optional<Name> tbl;
                bool of_database = false;
                if (accept("on")) {
                    of_database = current_.kind == Kind::Word && current_.text == "database";
                    tbl = object_name();
                    of_database = of_database && tbl->text == "database";
                }
                return DropTrigger{std::move(tname), std::move(tbl), of_database};
            }
            if (accept("index")) {
                auto index = name();
                expect("on");
                return DropIndex{std::move(index), object_name()};
            }
            const bool foreign = accept("foreign");
            expect("table");
            auto tname = object_name();
            bool cascade = false;
            if (accept("cascade")) cascade = true;
            else (void)accept("restrict");
            return DropTable{std::move(tname), cascade, foreign};
        }
        if (accept("create")) {
            bool replace = false;
            if (accept("or")) {
                expect("replace");
                replace = true;
            }
            if (accept("package")) return create_package(replace);
            if (accept("job")) return create_job(replace);
            if (accept("procedure")) return routine(RoutineKind::Procedure, replace);
            if (accept("function")) return routine(RoutineKind::Function, replace);
            if (accept("view")) return create_view(replace);
            if (accept("property")) {
                expect("graph");
                return create_graph(replace);
            }
            if (accept("materialized")) {
                expect("view");
                auto mvname = object_name(true);
                const bool continuous = accept("continuous");
                expect("as");
                if (current_.kind == Kind::End) expected("SELECT");
                const std::size_t qoff = current_.offset;
                Select sel = explain_target();
                std::string_view qsql = lexer_.input().substr(qoff, current_.offset - qoff);
                while (!qsql.empty() && (qsql.back() == ' ' || qsql.back() == '\t' || qsql.back() == '\n' || qsql.back() == '\r' || qsql.back() == ';')) {
                    qsql.remove_suffix(1);
                }
                return CreateMaterializedView{std::move(mvname), std::string(qsql), std::make_shared<Select>(std::move(sel)), replace, continuous};
            }
            if (accept("trigger")) return create_trigger(replace);
            if (accept("policy")) return create_policy(replace);
            if (accept("masking")) {
                expect("policy");
                return create_masking_policy(replace);
            }
            if (accept("quality")) return quality_rule(replace);
            if (accept("data")) return data_domain(false, replace);
            if (accept("model")) {
                CreateModel create{declared_name(), {}, {}, replace};
                if (accept("from")) {
                    const auto file = literal();
                    if (!std::holds_alternative<std::string>(file.value)) expected("the name of a file in quotes");
                    create.file = std::get<std::string>(file.value);
                    if (create.file.empty()) expected("the name of a file");
                } else {
                    if (accept("train")) {
                        auto &training = create.training.emplace();
                        training.kind = name().text;
                        if (accept(Kind::Left)) {
                            do {
                                auto option = name().text;
                                expect(Kind::Equal, "'='");
                                const auto value = literal().value;
                                double number = 0.0;
                                if (const auto *whole = std::get_if<std::int64_t>(&value)) number = static_cast<double>(*whole);
                                else if (const auto *real = std::get_if<double>(&value)) number = *real;
                                else if (const auto *flag = std::get_if<bool>(&value)) number = *flag ? 1.0 : 0.0;
                                else expected("a number");
                                training.options.emplace_back(std::move(option), number);
                            } while (accept(Kind::Comma));
                            expect(Kind::Right, "')'");
                        }
                        if (accept("target")) training.target = name().text;
                    }
                    expect("as");
                    create.query = std::make_shared<Select>(explain_target());
                }
                return create;
            }
            if (replace) {
                throw ParseError{current_.offset, "OR REPLACE is only supported for PROCEDURE, FUNCTION, VIEW, MATERIALIZED VIEW, MODEL, TRIGGER, POLICY, QUALITY RULE, and DATA DOMAIN"};
            }
            if (accept("schema")) return CreateSchema{declared_name()};
            if (accept("pipe")) return create_pipe();
            if (accept("stream")) {
                CreateStream create{declared_name(), {}};
                expect("on");
                do {
                    create.tables.push_back(object_name());
                } while (accept(Kind::Comma));
                if (accept("keep")) {
                    const auto keep = literal();
                    if (!std::holds_alternative<std::string>(keep.value)) expected("an interval such as '7 days'");
                    create.keep = std::get<std::string>(keep.value);
                }
                return create;
            }
            if (accept("server")) {
                CreateServer create{declared_name(), {}};
                expect("foreign");
                expect("data");
                expect("wrapper");
                create.source = name().text;
                create.options = foreign_options();
                return create;
            }
            if (accept("foreign")) {
                expect("table");
                return create_foreign_table();
            }
            if (accept("sequence")) {
                auto sqname = declared_name();
                std::int64_t start_with = 1;
                std::int64_t increment_by = 1;
                while (current_.kind == Kind::Word) {
                    if (accept("start")) {
                        (void)accept("with");
                        bool neg = accept(Kind::Minus);
                        const auto lit = literal();
                        if (!std::holds_alternative<std::int64_t>(lit.value)) expected("integer");
                        start_with = std::get<std::int64_t>(lit.value);
                        if (neg) start_with = -start_with;
                    } else if (accept("increment")) {
                        (void)accept("by");
                        bool neg = accept(Kind::Minus);
                        const auto lit = literal();
                        if (!std::holds_alternative<std::int64_t>(lit.value)) expected("integer");
                        increment_by = std::get<std::int64_t>(lit.value);
                        if (neg) increment_by = -increment_by;
                    } else {
                        break;
                    }
                }
                return CreateSequence{std::move(sqname), start_with, increment_by};
            }
            if (accept("audit")) {
                expect("policy");
                auto pname = declared_name();
                std::optional<Name> tbl;
                if (accept("on")) tbl = object_name();
                return CreateAuditPolicy{std::move(pname), std::move(tbl)};
            }
            if (accept("user")) {
                auto user = declared_name();
                const bool admin = accept("as");
                if (admin) expect("admin");
                return CreateUser{std::move(user), admin, accept("verifier") ? verifier() : std::string{}};
            }
            if (accept("role")) return CreateRole{declared_name()};
            const bool unique = accept("unique");
            if (unique || accept("index")) {
                if (unique) expect("index");
                auto index = declared_name();
                expect("on");
                auto table = object_name();
                CreateIndex create{std::move(index), std::move(table), {}, unique};
                const auto using_kind = [&] { // Before or after the columns
                    if (!accept("using")) return false;
                    const auto offset = current_.offset;
                    if (accept("btree")) create.kind = IndexKind::BTree;
                    else if (accept("hash")) create.kind = IndexKind::Hash;
                    else if (accept("bitmap")) create.kind = IndexKind::Bitmap;
                    else if (accept("fulltext")) create.kind = IndexKind::FullText;
                    else if (accept("spatial")) create.kind = IndexKind::Spatial;
                    else expected("BTREE, HASH, BITMAP, FULLTEXT or SPATIAL");
                    if (unique && create.kind != IndexKind::BTree) throw ParseError{offset, "Only a BTREE index can be UNIQUE"};
                    return true;
                };
                const bool chosen = using_kind();
                expect(Kind::Left, "'('");
                do {
                    create.columns.push_back(name());
                } while (accept(Kind::Comma));
                expect(Kind::Right, "')'");
                if (!chosen) (void)using_kind();
                if (create.kind == IndexKind::FullText) {
                    create.language = accept("language") ? (current_.kind == Kind::String ? take().text : name().text) : "simple";
                }
                if (create.columns.size() > 1U && create.kind != IndexKind::BTree && create.kind != IndexKind::Hash) {
                    throw ParseError{create.columns[1].offset, "A BITMAP, FULLTEXT or SPATIAL index has one column"};
                }
                create.column = create.columns.front();
                return create;
            }
            auto storage_kind = ugarit::dbms::TableStorageKind::Column;
            if (accept("row")) {
                storage_kind = ugarit::dbms::TableStorageKind::Row;
            } else {
                (void)accept("column");
            }
            expect("table");
            return create_table_or_partition(storage_kind);
        }
        if (accept("alter")) {
            if (accept("data")) return data_domain(true, false);
            if (accept("job")) {
                using Action = AlterJob::Action;
                auto job = name();
                if (accept("pause")) return AlterJob{std::move(job), Action::Pause};
                if (accept("resume")) return AlterJob{std::move(job), Action::Resume};
                expect("run");
                return AlterJob{std::move(job), Action::Run};
            }
            if (accept("pipe")) {
                using Action = AlterPipe::Action;
                auto pipe = name();
                if (accept("pause")) return AlterPipe{std::move(pipe), Action::Pause};
                if (accept("resume")) return AlterPipe{std::move(pipe), Action::Resume};
                expect("start");
                return AlterPipe{std::move(pipe), from_last() ? Action::StartLast : Action::StartFirst};
            }
            if (accept("table")) {
                auto table = object_name();
                if (accept("add")) {
                    if (accept("partition")) {
                        auto partition = object_name(true);
                        return partition_values(std::move(partition), std::move(table));
                    }
                    if (current_.kind == Kind::Word && (current_.text == "constraint" || current_.text == "primary" || current_.text == "foreign" || current_.text == "check" || current_.text == "unique")) {
                        return add_constraint(std::move(table));
                    }
                    (void)accept("column");
                    auto col = declared_name();
                    ColumnExtDef ext;
                    ext.name = col.text;
                    auto ctype = parse_column_type(ext);
                    framework::ColumnDef def{std::move(col.text), ctype};
                    std::optional<ForeignKeyDef> fk;
                    parse_column_modifiers(def, ext, fk, table.text);
                    return AlterTableAddColumn{std::move(table), std::move(def), std::move(ext), std::move(fk)};
                }
                if (accept("alter")) return alter_column(std::move(table));
                if (accept("rename")) {
                    AlterTableChange change{std::move(table)};
                    if (accept("to")) {
                        change.new_name = declared_name();
                        return change;
                    }
                    const bool constraint = accept("constraint");
                    change.kind = constraint ? AlterTableChange::Kind::RenameConstraint : AlterTableChange::Kind::RenameColumn;
                    if (!constraint) (void)accept("column");
                    change.name = name();
                    expect("to");
                    change.new_name = declared_name();
                    return change;
                }
                if (accept("set")) {
                    if (accept("data")) {
                        expect("domain");
                        return SetTableDomain{std::move(table), accept("null") ? std::nullopt : std::optional(name())};
                    }
                    if (accept("copies")) return AlterCopies{std::move(table), std::nullopt, copies()};
                    expect("retention");
                    if (accept("null")) return AlterRetention{std::move(table), {}};
                    if (current_.kind != Kind::String || current_.text.empty()) expected("an interval such as '30 days', or NULL");
                    return AlterRetention{std::move(table), take().text};
                }
                if (accept("partition")) {
                    auto partition = object_name();
                    expect("on");
                    Copies where;
                    if (accept("any")) expect("server");
                    else where.servers = server_names();
                    return AlterCopies{std::move(table), std::move(partition), std::move(where)};
                }
                if (accept("detach")) {
                    expect("partition");
                    return AlterPartition{std::move(table), object_name(), true};
                }
                if (accept("drop")) {
                    if (accept("partition")) return AlterPartition{std::move(table), object_name(), false};
                    if (accept("constraint")) {
                        AlterTableChange change{std::move(table), AlterTableChange::Kind::DropConstraint};
                        if (accept("if")) {
                            expect("exists");
                            change.if_exists = true;
                        }
                        change.name = name();
                        return change;
                    }
                    (void)accept("column");
                    return AlterTableDropColumn{std::move(table), name()};
                }
                expect("convert");
                expect("to");
                if (accept("row")) return AlterTableStorage{std::move(table), ugarit::dbms::TableStorageKind::Row};
                if (accept("column")) return AlterTableStorage{std::move(table), ugarit::dbms::TableStorageKind::Column};
                expected("ROW, COLUMN, ADD, DROP, ALTER, RENAME, DETACH, PARTITION, SET COPIES, or SET RETENTION");
            }
            if (accept("database")) {
                expect("change");
                expect("key");
                return ChangeKey{};
            }
            expect("user");
            auto user = name();
            if (accept("verifier")) return AlterUserPassword{std::move(user), verifier()};
            expect("password");
            return AlterUserPassword{std::move(user), {}};
        }
        expected("CREATE, ALTER, DROP, SELECT, INSERT, UPDATE, DELETE, GRANT, or REVOKE");
    }

    std::string verifier() {
        if (current_.kind != Kind::String || current_.text.empty()) expected("a verifier string");
        return take().text;
    }

    std::uint8_t table_privilege() {
        if (accept("select")) return static_cast<std::uint8_t>(TablePrivilege::Select);
        if (accept("insert")) return static_cast<std::uint8_t>(TablePrivilege::Insert);
        if (accept("update")) return static_cast<std::uint8_t>(TablePrivilege::Update);
        if (accept("delete")) return static_cast<std::uint8_t>(TablePrivilege::Delete);
        return 0;
    }

    Statement change_grant(bool revoke) {
        if (accept("execute")) {
            expect("on");
            RoutineKind kind = RoutineKind::Procedure;
            const bool package = accept("package");
            if (!package && accept("function")) kind = RoutineKind::Function;
            else if (!package) expect("procedure");
            auto routine_name = name();
            expect(revoke ? "from" : "to");
            return ChangeRoutinePrivilege{kind, std::move(routine_name), name(), revoke, package};
        }
        if (current_.kind == Kind::Word && current_.text == "usage") {
            const auto word = take();
            if (!accept("on")) { // A role with this name
                expect(revoke ? "from" : "to");
                return ChangeMembership{{word.text, word.offset}, name(), revoke};
            }
            if (accept("foreign")) {
                expect("server");
                auto server = name();
                expect(revoke ? "from" : "to");
                return ChangeServerPrivilege{std::move(server), name(), revoke};
            }
            if (accept("stream")) {
                auto stream = name();
                expect(revoke ? "from" : "to");
                return ChangeStreamPrivilege{std::move(stream), name(), revoke};
            }
            if (accept("model")) {
                auto model = name();
                expect(revoke ? "from" : "to");
                return ChangeModelPrivilege{std::move(model), name(), revoke};
            }
            expect("sequence");
            auto sequence = name();
            expect(revoke ? "from" : "to");
            return ChangeSequencePrivilege{std::move(sequence), name(), revoke};
        }
        const bool membership = accept("role");
        auto privileges = membership ? std::uint8_t{0} : table_privilege();
        if (privileges == 0) {
            auto role = name();
            expect(revoke ? "from" : "to");
            return ChangeMembership{std::move(role), name(), revoke};
        }
        std::vector<Name> grant_cols;
        if (privileges == static_cast<std::uint8_t>(TablePrivilege::Select) && accept(Kind::Left)) {
            do {
                grant_cols.push_back(name());
            } while (accept(Kind::Comma));
            expect(Kind::Right, "')'");
        } else {
            while (accept(Kind::Comma)) {
                const auto privilege = table_privilege();
                if (privilege == 0) expected("SELECT, INSERT, UPDATE, or DELETE");
                privileges = static_cast<std::uint8_t>(privileges | privilege);
            }
        }
        expect("on");
        (void)accept("table");
        auto table = object_name();
        expect(revoke ? "from" : "to");
        return ChangeTablePrivileges{std::move(table), name(), privileges, revoke, std::move(grant_cols)};
    }

    // The rest of FOREIGN KEY (...) REFERENCES ...
    ForeignKeyDef foreign_key(std::string constraint) {
        ForeignKeyDef fk;
        fk.name = std::move(constraint);
        expect(Kind::Left, "'('");
        do {
            fk.columns.push_back(name().text);
        } while (accept(Kind::Comma));
        expect(Kind::Right, "')'");
        expect("references");
        fk.ref_table = object_name().text;
        if (accept(Kind::Left)) {
            do {
                fk.ref_columns.push_back(name().text);
            } while (accept(Kind::Comma));
            expect(Kind::Right, "')'");
        }
        if (accept("on")) {
            expect("delete");
            if (accept("cascade")) fk.on_delete = OnDeleteAction::Cascade;
            else {
                expect("restrict");
                fk.on_delete = OnDeleteAction::Restrict;
            }
        }
        return fk;
    }

    // (expression), as it was written
    std::string check_text() {
        const auto start = current_.offset + 1U;
        expect(Kind::Left, "'('");
        (void)parse_expr();
        if (current_.kind != Kind::Right) expected("')'");
        const auto end = current_.offset;
        (void)take();
        return std::string(lexer_.input().substr(start, end - start));
    }

    // ALTER TABLE t ALTER COLUMN c ...
    AlterTableChange alter_column(Name table) {
        using Change = AlterTableChange::Kind;
        (void)accept("column");
        AlterTableChange out{std::move(table)};
        out.name = name();
        if (accept("drop")) {
            if (accept("default")) out.kind = Change::DropDefault;
            else {
                expect("not");
                expect("null");
                out.kind = Change::DropNotNull;
            }
            return out;
        }
        if (accept("set")) {
            if (accept("default")) {
                out.kind = Change::SetDefault;
                out.type_ext.default_value = literal();
                return out;
            }
            if (accept("not")) {
                expect("null");
                out.kind = Change::SetNotNull;
                return out;
            }
            expect("data");
        }
        expect("type");
        out.kind = Change::SetType;
        out.type.name = out.type_ext.name = out.name.text;
        const auto start = current_.offset;
        out.type.type = parse_column_type(out.type_ext);
        const auto type = std::string(lexer_.input().substr(start, current_.offset - start));
        out.using_sql = quoted_name(out.name.text);
        if (accept("using")) {
            const auto from = current_.offset;
            (void)parse_expr();
            out.using_sql = std::string(lexer_.input().substr(from, current_.offset - from));
        }
        // A comment can end the text.
        if (out.type_ext.logical_type == LogicalType::Native) out.using_sql = "CAST((" + out.using_sql + "\n) AS " + type + "\n)";
        return out;
    }

    std::vector<std::string> key_columns() {
        std::vector<std::string> out;
        expect(Kind::Left, "'('");
        do {
            const auto column = name();
            if (std::find(out.begin(), out.end(), column.text) != out.end()) throw ParseError{column.offset, "Duplicate column " + column.text};
            out.push_back(column.text);
        } while (accept(Kind::Comma));
        expect(Kind::Right, "')'");
        return out;
    }

    // ALTER TABLE t ADD [CONSTRAINT name] ...
    AlterTableChange add_constraint(Name table) {
        using Change = AlterTableChange::Kind;
        AlterTableChange out{std::move(table)};
        if (accept("constraint")) out.name = declared_name();
        if (accept("check")) {
            out.kind = Change::AddCheck;
            out.check = check_text();
        } else if (accept("foreign")) {
            expect("key");
            out.kind = Change::AddForeignKey;
            out.key = foreign_key(out.name.text);
        } else if (accept("unique")) {
            out.kind = Change::AddUnique;
            out.columns = key_columns();
        } else {
            expect("primary");
            expect("key");
            out.kind = Change::AddPrimaryKey;
            out.columns = key_columns();
        }
        return out;
    }

    void parse_column_modifiers(framework::ColumnDef &def,
                                ColumnExtDef &ext,
                                std::optional<ForeignKeyDef> &fk_out,
                                std::string_view /*table_name*/) {
        while (current_.kind == Kind::Word) {
            if (accept("not")) {
                expect("null");
                def.nullable = false;
            } else if (accept("primary")) {
                expect("key");
                def.primary_key = true;
                def.nullable = false;
            } else if (accept("default")) {
                ext.default_value = literal();
            } else if (accept("check")) {
                ext.check_sql = check_text();
            } else if (accept("references")) {
                ForeignKeyDef fk;
                fk.columns.push_back(def.name);
                fk.ref_table = object_name().text;
                if (accept(Kind::Left)) {
                    fk.ref_columns.push_back(name().text);
                    expect(Kind::Right, "')'");
                }
                if (accept("on")) {
                    expect("delete");
                    if (accept("cascade")) fk.on_delete = OnDeleteAction::Cascade;
                    else {
                        expect("restrict");
                        fk.on_delete = OnDeleteAction::Restrict;
                    }
                }
                fk_out = std::move(fk);
            } else {
                break;
            }
        }
    }

    // FOR VALUES FROM (value or MINVALUE) TO (value or MAXVALUE)
    CreatePartition partition_values(Name partition, Name table) {
        (void)accept("for");
        expect("values");
        const auto bound = [&](const char *word, const char *open) {
            expect(word);
            expect(Kind::Left, "'('");
            const auto offset = current_.offset;
            if (accept("null")) throw ParseError{offset, "A partition has no NULL bounds"};
            auto value = accept(open) ? Literal{std::monostate{}, offset} : literal();
            expect(Kind::Right, "')'");
            return value;
        };
        auto from = bound("from", "minvalue");
        auto to = bound("to", "maxvalue");
        return CreatePartition{std::move(partition), std::move(table), std::move(from), std::move(to)};
    }

    Statement create_table_or_partition(ugarit::dbms::TableStorageKind storage_kind) {
        auto tname = object_name(true);
        if (accept("partition")) {
            expect("of");
            auto parent = object_name();
            return partition_values(std::move(tname), std::move(parent));
        }
        CreateTable result{std::move(tname), {}, storage_kind};
        expect(Kind::Left, "'('");
        std::unordered_set<std::string> seen;
        bool have_primary_key = false;
        do {
            if (current_.kind == Kind::Word &&
                (current_.text == "constraint" || current_.text == "primary" ||
                 current_.text == "foreign" || current_.text == "check")) {
                std::string cname;
                if (accept("constraint")) cname = declared_name().text;
                if (accept("primary")) {
                    expect("key");
                    if (have_primary_key || !result.composite_pk.empty()) {
                        throw ParseError{current_.offset, "Multiple primary keys"};
                    }
                    expect(Kind::Left, "'('");
                    std::vector<std::string> pk_cols;
                    do {
                        pk_cols.push_back(name().text);
                    } while (accept(Kind::Comma));
                    expect(Kind::Right, "')'");
                    if (pk_cols.size() == 1U) {
                        bool matched = false;
                        for (auto &c : result.columns) {
                            if (c.name == pk_cols[0]) {
                                c.primary_key = true;
                                c.nullable = false;
                                matched = true;
                                break;
                            }
                        }
                        if (!matched) throw ParseError{current_.offset, "Unknown PRIMARY KEY column " + pk_cols[0]};
                        have_primary_key = true;
                    } else {
                        for (const auto &pkc : pk_cols) {
                            bool matched = false;
                            for (auto &c : result.columns) {
                                if (c.name == pkc) {
                                    c.nullable = false;
                                    matched = true;
                                    break;
                                }
                            }
                            if (!matched) throw ParseError{current_.offset, "Unknown PRIMARY KEY column " + pkc};
                        }
                        result.composite_pk = std::move(pk_cols);
                        have_primary_key = true;
                    }
                } else if (accept("foreign")) {
                    expect("key");
                    result.foreign_keys.push_back(foreign_key(std::move(cname)));
                } else if (accept("check")) {
                    result.table_checks.push_back(check_text());
                    result.check_names.push_back(std::move(cname));
                } else {
                    expected("PRIMARY KEY, FOREIGN KEY, or CHECK");
                }
                continue;
            }

            auto column = declared_name();
            if (!seen.insert(column.text).second) {
                throw ParseError{column.offset, "Duplicate column " + column.text};
            }
            ColumnExtDef ext;
            ext.name = column.text;
            const auto ctype = parse_column_type(ext);
            framework::ColumnDef definition{std::move(column.text), ctype};
            std::optional<ForeignKeyDef> col_fk;
            parse_column_modifiers(definition, ext, col_fk, result.table.text);
            if (definition.primary_key) {
                if (have_primary_key || !result.composite_pk.empty()) {
                    throw ParseError{column.offset, "Multiple primary keys"};
                }
                have_primary_key = true;
            }
            if (col_fk) result.foreign_keys.push_back(std::move(*col_fk));
            result.columns.push_back(std::move(definition));
            result.column_ext.push_back(std::move(ext));
        } while (accept(Kind::Comma));
        expect(Kind::Right, "')'");
        if (accept("partition")) {
            expect("by");
            PartitionSpec ps;
            if (accept("range")) ps.kind = PartitionKind::Range;
            else {
                expect("hash");
                ps.kind = PartitionKind::Hash;
            }
            expect(Kind::Left, "'('");
            ps.column = name().text;
            expect(Kind::Right, "')'");
            if (ps.kind == PartitionKind::Hash && accept("partitions")) {
                const auto nb = row_count("PARTITIONS");
                if (nb < 1U || nb > 1024U) throw ParseError{current_.offset, "PARTITIONS must be 1..1024"};
                ps.hash_buckets = static_cast<std::uint32_t>(nb);
            }
            if (accept("copies")) ps.copies = copies();
            result.partition_by = std::move(ps);
        }
        return result;
    }

    std::vector<std::string> server_names() {
        expect("servers");
        expect(Kind::Left, "'('");
        std::vector<std::string> names;
        do {
            if (current_.kind != Kind::Word && current_.kind != Kind::Identifier) expected("the name of a server");
            names.push_back(take().text);
        } while (accept(Kind::Comma));
        expect(Kind::Right, "')'");
        return names;
    }

    // What follows COPIES
    Copies copies() {
        Copies out;
        if (!accept("all")) {
            const auto count = row_count("COPIES");
            if (count < 1U || count > 1000U) throw ParseError{current_.offset, "COPIES must be 1..1000, or ALL"};
            out.count = static_cast<std::uint32_t>(count);
        }
        if (accept("on")) out.servers = server_names();
        return out;
    }

    ForeignOptions foreign_options() {
        ForeignOptions options;
        if (!accept("options")) return options;
        expect(Kind::Left, "'('");
        do {
            if (current_.kind != Kind::Word && current_.kind != Kind::Identifier) expected("the name of an option");
            auto option = take().text;
            if (current_.kind != Kind::String) expected("a text in single quotes");
            options.emplace_back(std::move(option), take().text);
        } while (accept(Kind::Comma));
        expect(Kind::Right, "')'");
        return options;
    }

    CreateForeignTable create_foreign_table() {
        CreateForeignTable create{CreateTable{object_name(true), {}, ugarit::dbms::TableStorageKind::Foreign}};
        if (accept(Kind::Left)) {
            std::unordered_set<std::string> seen;
            do {
                const auto column = declared_name();
                if (!seen.insert(column.text).second) throw ParseError{column.offset, "Duplicate column " + column.text};
                ColumnExtDef ext;
                ext.name = column.text;
                framework::ColumnDef definition{column.text, parse_column_type(ext)};
                auto at_source = column.text;
                const auto offset = current_.offset;
                for (const auto &[option, value] : foreign_options()) {
                    if (option != "column_name") throw ParseError{offset, "The option of a column is column_name, its name at the source"};
                    at_source = value;
                }
                if (accept("not")) {
                    expect("null");
                    definition.nullable = false;
                } else {
                    (void)accept("null");
                }
                create.table.columns.push_back(std::move(definition));
                create.table.column_ext.push_back(std::move(ext));
                create.source_columns.push_back(std::move(at_source));
            } while (accept(Kind::Comma));
            expect(Kind::Right, "')'");
        }
        expect("server");
        create.server = name().text;
        create.options = foreign_options();
        return create;
    }

    CreatePolicy create_policy(bool replace) {
        CreatePolicy pol;
        pol.name = declared_name();
        pol.replace = replace;
        expect("on");
        pol.table = object_name();
        if (accept("for")) expect("select");
        if (accept("to")) pol.role = name();
        expect("using");
        const auto lp = current_.offset;
        expect(Kind::Left, "'('");
        const std::size_t expr_start = lp + 1U;
        (void)parse_expr();
        if (current_.kind != Kind::Right) expected("')'");
        const std::size_t expr_end = current_.offset;
        (void)take();
        pol.using_sql = std::string(lexer_.input().substr(expr_start, expr_end - expr_start));
        return pol;
    }

    CreateMaskingPolicy create_masking_policy(bool replace) {
        CreateMaskingPolicy pol;
        pol.name = declared_name();
        pol.replace = replace;
        expect("on");
        pol.table = object_name();
        expect(Kind::Left, "'('");
        pol.column = name();
        expect(Kind::Right, "')'");
        if (accept("as")) {
            pol.mask_value = literal();
        } else {
            pol.mask_value = Literal{std::string("***"), current_.offset};
        }
        if (accept("exempt")) {
            pol.exempt_role = name();
        }
        return pol;
    }

    CreateView create_view(bool replace) {
        auto vname = object_name(true);
        expect("as");
        const std::size_t sel_start = current_.offset;
        if (accept("with")) (void)with_select();
        else {
            expect("select");
            (void)select();
        }
        const std::size_t sel_end = (current_.kind == Kind::Semicolon || current_.kind == Kind::End)
                                        ? current_.offset
                                        : lexer_.input().size();
        return CreateView{std::move(vname), std::string(lexer_.input().substr(sel_start, sel_end - sel_start)), replace};
    }

    std::vector<std::string> name_list() {
        std::vector<std::string> names;
        expect(Kind::Left, "'('");
        do {
            names.push_back(name().text);
        } while (accept(Kind::Comma));
        expect(Kind::Right, "')'");
        return names;
    }

    // What follows PROPERTIES, or NO PROPERTIES
    void graph_properties(GraphElement::Label &label) {
        if (accept("no")) {
            expect("properties");
            label.all_columns = false;
            return;
        }
        if (!accept("properties")) return;
        (void)accept("are");
        if (accept("all")) {
            expect("columns");
            if (accept("except")) label.except = name_list();
            return;
        }
        label.all_columns = false;
        expect(Kind::Left, "'('");
        do {
            auto column = name().text;
            auto property = accept("as") ? declared_name().text : column;
            label.properties.emplace_back(std::move(property), std::move(column));
        } while (accept(Kind::Comma));
        expect(Kind::Right, "')'");
    }

    GraphElement::End graph_end(std::string_view word) {
        expect(word);
        GraphElement::End end;
        if (accept("key")) {
            end.columns = name_list();
            expect("references");
        }
        end.vertex = name().text;
        if (!end.columns.empty() && current_.kind == Kind::Left) end.references = name_list();
        return end;
    }

    std::vector<GraphElement> graph_elements(bool edges) {
        std::vector<GraphElement> elements;
        expect("tables");
        expect(Kind::Left, "'('");
        do {
            GraphElement element;
            element.table = object_name();
            element.alias = accept("as") ? declared_name().text : element.table.text.substr(element.table.text.find('.') + 1U);
            if (accept("key")) element.key = name_list();
            if (edges) {
                element.source = graph_end("source");
                element.destination = graph_end("destination");
            }
            while (current_.kind == Kind::Word) {
                GraphElement::Label label{element.alias};
                if (accept("label")) label.name = declared_name().text;
                else if (accept("default")) expect("label");
                else if (!element.labels.empty() || (current_.text != "properties" && current_.text != "no")) expected("LABEL or ')'");
                graph_properties(label);
                element.labels.push_back(std::move(label));
            }
            elements.push_back(std::move(element));
            if (elements.size() > 1000U) throw ParseError{current_.offset, "Too many tables in the graph"};
        } while (accept(Kind::Comma));
        expect(Kind::Right, "')'");
        return elements;
    }

    CreateGraph create_graph(bool replace) {
        CreateGraph graph{object_name(true)};
        graph.replace = replace;
        if (!accept("vertex")) expect("node");
        graph.vertices = graph_elements(false);
        if (accept("edge") || accept("relationship")) graph.edges = graph_elements(true);
        return graph;
    }

    Statement create_trigger(bool replace) {
        CreateTrigger trig;
        trig.name = declared_name();
        trig.replace = replace;
        if (accept("before")) trig.timing = TriggerTiming::Before;
        else {
            expect("after");
            trig.timing = TriggerTiming::After;
        }
        CreateDdlTrigger ddl;
        do {
            DdlEvent event = DdlEvent::Create;
            if (accept("alter")) event = DdlEvent::Alter;
            else if (accept("drop")) event = DdlEvent::Drop;
            else if (!accept("create")) {
                if (ddl.events != 0U) expected("CREATE, ALTER or DROP");
                break;
            }
            ddl.events |= static_cast<std::uint8_t>(event);
        } while (accept("or"));
        if (ddl.events != 0U) {
            expect("on");
            expect("database");
            if (accept("language")) expect("ugaritscript");
            (void)accept("as");
            ddl.name = std::move(trig.name);
            ddl.timing = trig.timing;
            ddl.replace = replace;
            ddl.body = script_body(ddl.first_line);
            return ddl;
        }
        if (accept("insert")) trig.event = TriggerEvent::Insert;
        else if (accept("update")) trig.event = TriggerEvent::Update;
        else {
            expect("delete");
            trig.event = TriggerEvent::Delete;
        }
        expect("on");
        trig.table = object_name();
        if (accept("for")) {
            expect("each");
            trig.for_statement = accept("statement");
            if (!trig.for_statement) expect("row");
        }
        if (accept("language")) expect("ugaritscript");
        (void)accept("as");
        trig.body = script_body(trig.first_line);
        return trig;
    }

    CopyTable copy_table() {
        CopyTable cp;
        if (accept(Kind::Left)) {
            cp.query = parse_subquery_body();
            expect(Kind::Right, "')'");
        } else {
            cp.table = object_name();
            if (accept(Kind::Left)) {
                do {
                    cp.columns.push_back(name());
                } while (accept(Kind::Comma));
                expect(Kind::Right, "')'");
            }
        }
        if (cp.query || !accept("from")) {
            expect("to");
            cp.from_file = false;
            if (!cp.query) {
                cp.query = std::make_shared<Select>();
                cp.query->table = cp.table;
                cp.query->all_columns = cp.columns.empty();
                cp.query->columns = cp.columns;
                for (const auto &column : cp.columns) {
                    SelectItem item;
                    item.column = column;
                    item.expr = std::make_shared<Expr>();
                    item.expr->kind = Expr::Kind::ColumnRef;
                    item.expr->offset = column.offset;
                    item.expr->column = column;
                    cp.query->items.push_back(std::move(item));
                }
            }
        }
        if (cp.from_file || !accept("stdout")) {
            if (current_.kind != Kind::String) expected(cp.from_file ? "a file path string" : "a file path string or STDOUT");
            cp.path = take().text;
            if (cp.path.empty()) expected("a file path that is not empty");
        }
        (void)accept("with");
        if (accept(Kind::Left)) {
            do {
                if (accept("format")) expect("csv");
                else if (accept("csv")) {}
                else if (accept("header")) cp.header = header_value();
                else if (accept("delimiter")) cp.delimiter = delimiter();
                else if (accept("null")) cp.null_text = check_string("a text that means NULL");
                else if (cp.from_file && accept("on_error")) {
                    cp.skip_errors = accept("skip");
                    if (!cp.skip_errors) expect("stop");
                } else if (cp.from_file && accept("reject_table")) {
                    cp.reject_table = object_name();
                } else if (cp.from_file && accept("reject_limit")) {
                    cp.reject_limit = positive(true);
                } else if (cp.from_file && accept("batch")) {
                    cp.batch = positive(false);
                } else expected(cp.from_file ? "FORMAT CSV, HEADER, DELIMITER, NULL, ON_ERROR, REJECT_TABLE, REJECT_LIMIT or BATCH" : "FORMAT CSV, HEADER, DELIMITER or NULL");
            } while (accept(Kind::Comma));
            expect(Kind::Right, "')'");
        } else {
            (void)accept("csv");
            if (accept("header")) cp.header = header_value();
        }
        if (!cp.skip_errors && (cp.reject_table || cp.reject_limit)) throw ParseError{current_.offset, "REJECT_TABLE and REJECT_LIMIT need ON_ERROR SKIP"};
        if (cp.null_text && cp.null_text->find_first_of(std::string("\"\r\n") + cp.delimiter) != std::string::npos) throw ParseError{current_.offset, "The text for NULL cannot contain a quote, the delimiter or a new line"};
        return cp;
    }

    std::string check_string(const char *what) {
        if (current_.kind != Kind::String) expected(what);
        return take().text;
    }

    char delimiter() {
        const auto offset = current_.offset;
        const auto text = check_string("a delimiter of one character");
        if (text.size() != 1U || text == "\"" || text == "\n" || text == "\r" || static_cast<unsigned char>(text[0]) >= 0x80U) throw ParseError{offset, "DELIMITER must be one ASCII character, and no quote or new line"};
        return text[0];
    }

    std::uint64_t positive(bool or_zero) {
        const auto offset = current_.offset;
        const auto number = literal();
        const auto *count = std::get_if<std::int64_t>(&number.value);
        if (count == nullptr || *count < (or_zero ? 0 : 1)) throw ParseError{offset, or_zero ? "Expected a number from 0" : "Expected a number from 1"};
        return static_cast<std::uint64_t>(*count);
    }

    // HEADER alone, or with a value behind it as in PostgreSQL
    bool header_value() {
        if (accept("false") || accept("off")) return false;
        if (!accept("true")) (void)accept("on");
        return true;
    }

    std::pair<std::optional<Name>, Name> qualified_name() {
        auto first = name();
        if (accept(Kind::Dot)) {
            auto second = name();
            if (!accept(Kind::Dot)) return {std::move(first), std::move(second)};
            return {in_schema(std::move(first), std::move(second)), name()};
        }
        return {std::nullopt, std::move(first)};
    }

    // The name of a result column. Without AS, it cannot be a word that goes on with the statement.
    std::optional<Name> column_alias() {
        static constexpr std::array<std::string_view, 32> others = {
            "begin", "cross", "do", "else", "elsif", "end", "except", "fetch", "for", "from", "full", "group", "having", "inner", "intersect", "into",
            "join", "left", "limit", "loop", "natural", "offset", "on", "order", "returning", "right", "then", "union", "when", "where", "window", "with"};
        if (accept("as") || current_.kind == Kind::Identifier) return declared_name();
        if (current_.kind != Kind::Word || std::binary_search(others.begin(), others.end(), current_.text)) return std::nullopt;
        return declared_name();
    }

    std::optional<Name> optional_alias(bool is_from_table) {
        if (accept("as")) return declared_name();
        if (current_.kind == Kind::Identifier) return declared_name();
        if (current_.kind == Kind::Word) {
            if (current_.text == "where" || current_.text == "limit" || current_.text == "offset" ||
                current_.text == "inner" || current_.text == "left" || current_.text == "right" ||
                current_.text == "full" || current_.text == "cross" || current_.text == "join" ||
                current_.text == "on" || current_.text == "group" || current_.text == "having" ||
                current_.text == "order" || current_.text == "union" || current_.text == "set" ||
                current_.text == "values" || current_.text == "using" || current_.text == "into" ||
                current_.text == "returning") {
                return std::nullopt;
            }
            if (is_from_table && current_.text == "for") return std::nullopt;
            if (is_from_table || current_.text != "from") {
                return declared_name();
            }
        }
        return std::nullopt;
    }

    struct DepthGuard {
        std::size_t &depth;
        explicit DepthGuard(std::size_t &d, std::size_t max_d, std::size_t off, const char *msg) : depth(d) {
            if (depth >= max_d) throw ParseError{off, msg};
            ++depth;
        }
        ~DepthGuard() { --depth; }
    };

    static bool is_agg_name(std::string_view fn, AggregateFunc &out) {
        if (fn == "count") { out = AggregateFunc::Count; return true; }
        if (fn == "sum") { out = AggregateFunc::Sum; return true; }
        if (fn == "min") { out = AggregateFunc::Min; return true; }
        if (fn == "max") { out = AggregateFunc::Max; return true; }
        if (fn == "avg") { out = AggregateFunc::Avg; return true; }
        return false;
    }

    static void extract_simple_predicate(const std::shared_ptr<Expr> &e, std::optional<Predicate> &out_pred) {
        if (!e) return;
        if (e->kind == Expr::Kind::Unary &&
            (e->unary_op == UnaryOp::IsNull || e->unary_op == UnaryOp::IsNotNull) &&
            e->lhs && e->lhs->kind == Expr::Kind::ColumnRef) {
            out_pred = Predicate{e->lhs->column,
                                 e->unary_op == UnaryOp::IsNull ? PredicateOp::IsNull : PredicateOp::IsNotNull,
                                 {},
                                 e->lhs->qualifier};
            return;
        }
        if (e->kind == Expr::Kind::Binary && e->binary_op == BinaryOp::Eq && e->lhs && e->rhs) {
            if (e->lhs->kind == Expr::Kind::ColumnRef && e->rhs->kind == Expr::Kind::Literal) {
                out_pred = Predicate{e->lhs->column, PredicateOp::Equal, e->rhs->literal, e->lhs->qualifier};
            } else if (e->lhs->kind == Expr::Kind::Literal && e->rhs->kind == Expr::Kind::ColumnRef) {
                out_pred = Predicate{e->rhs->column, PredicateOp::Equal, e->lhs->literal, e->rhs->qualifier};
            }
        }
    }

    // Evaluating, copying, and even freeing a tree recurses once per level.
    // A chain such as 1+1+1 grows a level per operator without nesting in the
    // text, so the finished tree is measured as well as the parser's depth.
    std::shared_ptr<Expr> measured(std::shared_ptr<Expr> node) {
        std::uint32_t below = node->subquery ? subquery_height_ : 0U;
        const auto include = [&below](const std::shared_ptr<Expr> &child) {
            if (child) below = std::max(below, child->height);
        };
        include(node->lhs);
        include(node->rhs);
        include(node->third);
        for (const auto &arg : node->args) include(arg);
        for (const auto &branch : node->when_clauses) {
            include(branch.when_expr);
            include(branch.then_expr);
        }
        if (node->window) {
            for (const auto &key : node->window->partition_by) include(key);
            for (const auto &key : node->window->order_by) include(key.expr);
        }
        if (below >= max_expression_height) {
            throw ParseError{node->offset, "Expression exceeds " + std::to_string(max_expression_height) + " levels"};
        }
        node->height = below + 1U;
        tallest_expr_ = std::max(tallest_expr_, node->height);
        return node;
    }

    std::shared_ptr<Expr> parse_expr() {
        return parse_or();
    }

    std::shared_ptr<Expr> parse_or() {
        DepthGuard guard(expr_depth_, 64U, current_.offset, "Expression nesting exceeds limit");
        auto left = parse_and();
        while (accept("or")) {
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::Binary;
            node->offset = left->offset;
            node->binary_op = BinaryOp::Or;
            node->lhs = std::move(left);
            node->rhs = parse_and();
            left = measured(std::move(node));
        }
        return left;
    }

    std::shared_ptr<Expr> parse_and() {
        DepthGuard guard(expr_depth_, 64U, current_.offset, "Expression nesting exceeds limit");
        auto left = parse_not();
        while (accept("and")) {
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::Binary;
            node->offset = left->offset;
            node->binary_op = BinaryOp::And;
            node->lhs = std::move(left);
            node->rhs = parse_not();
            left = measured(std::move(node));
        }
        return left;
    }

    std::shared_ptr<Expr> parse_not() {
        DepthGuard guard(expr_depth_, 64U, current_.offset, "Expression nesting exceeds limit");
        if (accept("not")) {
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::Unary;
            node->offset = current_.offset;
            node->unary_op = UnaryOp::Not;
            node->lhs = parse_not();
            return measured(std::move(node));
        }
        return parse_comparison();
    }

    std::shared_ptr<Expr> parse_comparison() {
        DepthGuard guard(expr_depth_, 64U, current_.offset, "Expression nesting exceeds limit");
        auto left = parse_concat();

        if (accept("is")) {
            const bool neg = accept("not");
            if (accept("json")) {
                auto node = std::make_shared<Expr>();
                node->kind = Expr::Kind::FuncCall;
                node->offset = left->offset;
                node->func_name = "json_valid";
                node->args = {std::move(left)};
                node = measured(std::move(node));
                if (!neg) return node;
                auto no = std::make_shared<Expr>();
                no->kind = Expr::Kind::Unary;
                no->offset = node->offset;
                no->unary_op = UnaryOp::Not;
                no->lhs = std::move(node);
                return measured(std::move(no));
            }
            expect("null");
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::Unary;
            node->offset = left->offset;
            node->unary_op = neg ? UnaryOp::IsNotNull : UnaryOp::IsNull;
            node->lhs = std::move(left);
            return measured(std::move(node));
        }

        const bool neg = accept("not");
        if (accept("like")) {
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::Like;
            node->offset = left->offset;
            node->negated = neg;
            node->lhs = std::move(left);
            node->rhs = parse_concat();
            return measured(std::move(node));
        }
        if (accept("between")) {
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::Between;
            node->offset = left->offset;
            node->negated = neg;
            node->lhs = std::move(left);
            node->rhs = parse_concat();
            expect("and");
            node->third = parse_concat();
            return measured(std::move(node));
        }
        if (accept("in")) {
            expect(Kind::Left, "'('");
            if (current_.kind == Kind::Word && (current_.text == "select" || current_.text == "with")) {
                auto sub = parse_subquery_body();
                expect(Kind::Right, "')'");
                auto node = std::make_shared<Expr>();
                node->kind = Expr::Kind::InSubquery;
                node->offset = left->offset;
                node->negated = neg;
                node->lhs = std::move(left);
                node->subquery = std::move(sub);
                return measured(std::move(node));
            }
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::InList;
            node->offset = left->offset;
            node->negated = neg;
            node->lhs = std::move(left);
            do {
                node->args.push_back(parse_expr());
            } while (accept(Kind::Comma));
            expect(Kind::Right, "')'");
            return measured(std::move(node));
        }
        if (neg) {
            expected("LIKE, BETWEEN, or IN after NOT");
        }

        BinaryOp op{};
        if (accept(Kind::Equal)) op = BinaryOp::Eq;
        else if (accept(Kind::NotEqual)) op = BinaryOp::Ne;
        else if (accept(Kind::Less)) op = BinaryOp::Lt;
        else if (accept(Kind::LessEqual)) op = BinaryOp::Le;
        else if (accept(Kind::Greater)) op = BinaryOp::Gt;
        else if (accept(Kind::GreaterEqual)) op = BinaryOp::Ge;
        else return left;

        auto node = std::make_shared<Expr>();
        node->kind = Expr::Kind::Binary;
        node->offset = left->offset;
        node->binary_op = op;
        node->lhs = std::move(left);
        node->rhs = parse_concat();
        return measured(std::move(node));
    }

    std::shared_ptr<Expr> parse_concat() {
        DepthGuard guard(expr_depth_, 64U, current_.offset, "Expression nesting exceeds limit");
        auto left = parse_add();
        while (accept(Kind::Concat)) {
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::Binary;
            node->offset = left->offset;
            node->binary_op = BinaryOp::Concat;
            node->lhs = std::move(left);
            node->rhs = parse_add();
            left = measured(std::move(node));
        }
        return left;
    }

    std::shared_ptr<Expr> parse_add() {
        DepthGuard guard(expr_depth_, 64U, current_.offset, "Expression nesting exceeds limit");
        auto left = parse_mul();
        while (current_.kind == Kind::Plus || current_.kind == Kind::Minus) {
            const bool is_plus = accept(Kind::Plus);
            if (!is_plus) (void)accept(Kind::Minus);
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::Binary;
            node->offset = left->offset;
            node->binary_op = is_plus ? BinaryOp::Add : BinaryOp::Sub;
            node->lhs = std::move(left);
            node->rhs = parse_mul();
            left = measured(std::move(node));
        }
        return left;
    }

    std::shared_ptr<Expr> parse_mul() {
        DepthGuard guard(expr_depth_, 64U, current_.offset, "Expression nesting exceeds limit");
        auto left = parse_unary();
        while (current_.kind == Kind::Star || current_.kind == Kind::Slash || current_.kind == Kind::Percent) {
            BinaryOp op = BinaryOp::Mul;
            if (accept(Kind::Star)) op = BinaryOp::Mul;
            else if (accept(Kind::Slash)) op = BinaryOp::Div;
            else { (void)accept(Kind::Percent); op = BinaryOp::Mod; }
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::Binary;
            node->offset = left->offset;
            node->binary_op = op;
            node->lhs = std::move(left);
            node->rhs = parse_unary();
            left = measured(std::move(node));
        }
        return left;
    }

    std::shared_ptr<Expr> parse_unary() {
        DepthGuard guard(expr_depth_, 64U, current_.offset, "Expression nesting exceeds limit");
        const auto off = current_.offset;
        if (accept(Kind::Minus)) {
            if (current_.kind == Kind::Number) {
                auto node = std::make_shared<Expr>();
                node->kind = Expr::Kind::Literal;
                node->offset = off;
                node->literal = parse_number_literal(off, true, take());
                return parse_casts(measured(std::move(node)));
            }
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::Unary;
            node->offset = off;
            node->unary_op = UnaryOp::Neg;
            node->lhs = parse_unary();
            return measured(std::move(node));
        }
        if (accept(Kind::Plus)) {
            if (current_.kind == Kind::Number) {
                auto node = std::make_shared<Expr>();
                node->kind = Expr::Kind::Literal;
                node->offset = off;
                node->literal = parse_number_literal(off, false, take());
                return parse_casts(measured(std::move(node)));
            }
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::Unary;
            node->offset = off;
            node->unary_op = UnaryOp::Plus;
            node->lhs = parse_unary();
            return measured(std::move(node));
        }
        return parse_casts(parse_primary());
    }

    // The type of a cast, also with the short names of PostgreSQL
    ColumnType cast_type() {
        if (accept("int8") || accept("int4") || accept("int2") || accept("int") || accept("smallint")) return ColumnType::INT64;
        if (accept("float8") || accept("float4") || accept("real")) return ColumnType::DOUBLE;
        if (accept("bool")) return ColumnType::BOOL;
        if (accept("bytea")) return ColumnType::BLOB;
        return type();
    }

    // value::type is CAST(value AS type).
    std::shared_ptr<Expr> parse_casts(std::shared_ptr<Expr> value) {
        const auto arrow = [&] {
            const auto next = current_.offset + 1U;
            return current_.kind == Kind::Minus && next < lexer_.input().size() && lexer_.input()[next] == '>';
        };
        for (std::size_t casts = 0;; ++casts) {
            const auto off = value->offset;
            if (arrow()) { // document -> member, and ->> for its text
                if (casts == 16U) throw ParseError{current_.offset, "Too many steps into one document"};
                (void)take();
                expect(Kind::Greater, "'>'");
                const bool as_text = accept(Kind::Greater);
                const auto at = current_.offset;
                const bool back = accept(Kind::Minus);
                std::string path;
                if (!back && current_.kind == Kind::String) {
                    path = take().text;
                    if (!path.starts_with('$')) path = "$." + json::quote(path);
                } else if (current_.kind == Kind::Number) {
                    const auto number = row_count("The place in an array");
                    path = back ? "$[last-" + std::to_string(number == 0U ? 0U : number - 1U) + "]" : "$[" + std::to_string(number) + "]";
                } else {
                    throw ParseError{at, "Expected the name of a member in quotes, its path, or the place in an array"};
                }
                auto node = std::make_shared<Expr>();
                node->kind = Expr::Kind::FuncCall;
                node->offset = off;
                node->func_name = as_text ? "json_value" : "json_query";
                node->args = {std::move(value), text_literal(std::move(path), at)};
                value = measured(std::move(node));
                continue;
            }
            if (!accept(Kind::DoubleColon)) break;
            if (casts == 16U) throw ParseError{current_.offset, "Too many casts of one value"};
            value = cast_node(off, std::move(value));
        }
        return value;
    }

    std::shared_ptr<Expr> cast_node(std::size_t off, std::shared_ptr<Expr> inner) {
        auto node = std::make_shared<Expr>();
        node->offset = off;
        if (accept("xml")) {
            node->kind = Expr::Kind::FuncCall;
            node->func_name = "xmlparse";
            node->args = {std::move(inner), text_literal("content", off)};
        } else if (accept("json")) {
            node->kind = Expr::Kind::FuncCall;
            node->func_name = "json_parse";
            node->args = {std::move(inner)};
        } else {
            node->kind = Expr::Kind::Cast;
            node->cast_type = cast_type();
            node->lhs = std::move(inner);
        }
        return measured(std::move(node));
    }

    std::shared_ptr<Expr> parse_primary() {
        DepthGuard guard(expr_depth_, 64U, current_.offset, "Expression nesting exceeds limit");
        const auto off = current_.offset;
        if (accept("null")) {
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::Literal;
            node->offset = off;
            node->literal = {std::monostate{}, off};
            return measured(std::move(node));
        }
        if (accept("true")) {
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::Literal;
            node->offset = off;
            node->literal = {true, off};
            return measured(std::move(node));
        }
        if (accept("false")) {
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::Literal;
            node->offset = off;
            node->literal = {false, off};
            return measured(std::move(node));
        }
        if (current_.kind == Kind::String) {
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::Literal;
            node->offset = off;
            node->literal = {take().text, off};
            return measured(std::move(node));
        }
        if (current_.kind == Kind::Binary) {
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::Literal;
            node->offset = off;
            node->literal = {take().text, off, true};
            return measured(std::move(node));
        }
        if (current_.kind == Kind::Number) {
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::Literal;
            node->offset = off;
            node->literal = parse_number_literal(off, false, take());
            return measured(std::move(node));
        }
        if (accept("exists")) {
            expect(Kind::Left, "'('");
            auto sub = parse_subquery_body();
            expect(Kind::Right, "')'");
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::Exists;
            node->offset = off;
            node->subquery = std::move(sub);
            return measured(std::move(node));
        }
        if (accept("case")) {
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::Case;
            node->offset = off;
            if (!(current_.kind == Kind::Word && current_.text == "when")) {
                node->lhs = parse_expr();
            }
            while (accept("when")) {
                CaseWhen cw;
                cw.when_expr = parse_expr();
                expect("then");
                cw.then_expr = parse_expr();
                node->when_clauses.push_back(std::move(cw));
            }
            if (node->when_clauses.empty()) expected("WHEN");
            if (accept("else")) {
                node->third = parse_expr();
            }
            expect("end");
            return measured(std::move(node));
        }
        if (accept("cast")) {
            expect(Kind::Left, "'('");
            auto inner = parse_expr();
            expect("as");
            auto node = cast_node(off, std::move(inner));
            expect(Kind::Right, "')'");
            return node;
        }
        if (accept("position")) {
            expect(Kind::Left, "'('");
            auto sub = parse_expr();
            expect("in");
            auto str = parse_expr();
            expect(Kind::Right, "')'");
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::FuncCall;
            node->offset = off;
            node->func_name = "strpos";
            node->args.push_back(std::move(str));
            node->args.push_back(std::move(sub));
            return measured(std::move(node));
        }
        if (accept(Kind::Left)) {
            if (current_.kind == Kind::Word && (current_.text == "select" || current_.text == "with")) {
                auto sub = parse_subquery_body();
                expect(Kind::Right, "')'");
                auto node = std::make_shared<Expr>();
                node->kind = Expr::Kind::ScalarSubquery;
                node->offset = off;
                node->subquery = std::move(sub);
                return measured(std::move(node));
            }
            auto inner = parse_expr();
            expect(Kind::Right, "')'");
            return inner;
        }

        if (current_.kind == Kind::Word &&
            (current_.text == "current_date" || current_.text == "current_timestamp" ||
             current_.text == "current_user")) {
            std::string kw = take().text;
            if (accept(Kind::Left)) expect(Kind::Right, "')'");
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::FuncCall;
            node->offset = off;
            node->func_name = std::move(kw);
            return measured(std::move(node));
        }

        auto [q, c] = qualified_name();
        if (!q && current_.kind == Kind::String && (c.text == "date" || c.text == "timestamp")) { // DATE '2026-12-27'
            const auto text = literal();
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::Literal;
            node->offset = off;
            node->literal.offset = off;
            const auto status = c.text == "date" ? sql_meta::normalize_date(text.value, node->literal.value) : sql_meta::normalize_timestamp(text.value, node->literal.value);
            if (!status.ok()) throw ParseError{text.offset, status.message};
            return measured(std::move(node));
        }
        if (q && accept(Kind::Left)) { // package.function(...)
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::FuncCall;
            node->offset = off;
            node->func_name = q->text + "." + c.text;
            if (!accept(Kind::Right)) {
                do {
                    node->args.push_back(parse_expr());
                } while (accept(Kind::Comma));
                expect(Kind::Right, "')'");
            }
            return measured(std::move(node));
        }
        if (!q && accept(Kind::Left)) {
            auto node = std::make_shared<Expr>();
            node->kind = Expr::Kind::FuncCall;
            node->offset = off;
            node->func_name = c.text;
            if (c.text == "predict") predict_arguments(*node);
            if (c.text == "predict" || (c.text.starts_with("xml") && xml_arguments(*node))) {
                expect(Kind::Right, "')'");
                aggregate_end(*node);
                return measured(std::move(node));
            }
            if (accept("distinct")) node->distinct = true;
            if (c.text.starts_with("json_") && json_arguments(*node)) {
                expect(Kind::Right, "')'");
                aggregate_end(*node);
                if (c.text == "json_value" && node->third) { // RETURNING
                    auto cast = std::move(node->third);
                    cast->lhs = measured(std::move(node));
                    return measured(std::move(cast));
                }
                return measured(std::move(node));
            }
            if (aggregate_arguments(*node)) {
                expect(Kind::Right, "')'");
                aggregate_end(*node);
                return measured(std::move(node));
            }
            if (accept(Kind::Star)) {
                node->star_arg = true;
            } else if (!accept(Kind::Right)) {
                do {
                    node->args.push_back(parse_expr());
                } while (accept(Kind::Comma));
                const bool picks = c.text == "first_value" || c.text == "last_value";
                if (picks && accept("ignore")) {
                    expect("nulls");
                    node->ignore_nulls = true;
                } else if (picks && accept("respect")) {
                    expect("nulls");
                }
                expect(Kind::Right, "')'");
                goto parsed_func_args;
            } else {
                // Empty argument list ()
                if (c.text == "count") {
                    throw ParseError{off, "COUNT requires * or an argument"};
                }
                goto parsed_func_args;
            }
            expect(Kind::Right, "')'");
        parsed_func_args:
            aggregate_end(*node);
            if (accept("over")) {
                expect(Kind::Left, "'('");
                WindowSpec ws;
                if (accept("partition")) {
                    expect("by");
                    do {
                        ws.partition_by.push_back(parse_expr());
                    } while (accept(Kind::Comma));
                }
                if (accept("order")) {
                    expect("by");
                    parse_order_by_list(ws.order_by);
                }
                ws.frame = window_frame();
                expect(Kind::Right, "')'");
                node->kind = Expr::Kind::WindowCall;
                node->window = std::move(ws);
            }
            return measured(std::move(node));
        }

        auto node = std::make_shared<Expr>();
        node->kind = Expr::Kind::ColumnRef;
        node->offset = off;
        node->qualifier = std::move(q);
        node->column = std::move(c);
        return measured(std::move(node));
    }

    // The functions of SQL/JSON that have words between their arguments. False: call is another one.
    bool json_arguments(Expr &call) {
        auto &args = call.args;
        const auto &function = call.func_name;
        // Whether NULL is left out
        const auto on_null = [&](bool usual) {
            const auto offset = current_.offset;
            auto out = std::make_shared<Expr>();
            out->offset = offset;
            out->literal = Literal{usual, offset};
            const bool absent = accept("absent");
            if (absent || accept("null")) {
                expect("on");
                expect("null");
                out->literal.value = absent;
            }
            return out;
        };
        const auto pair = [&] { // KEY k VALUE v, k VALUE v, or k, v
            (void)accept("key");
            args.push_back(parse_expr());
            if (!accept("value")) expect(Kind::Comma, "VALUE");
            args.push_back(parse_expr());
        };
        const auto next_is_choice = [&] { return current_.kind == Kind::Word && (current_.text == "absent" || current_.text == "null"); };
        if (function == "json_object" || function == "json_array") {
            const bool object = function == "json_object";
            args.push_back(nullptr);
            if (current_.kind != Kind::Right && !(next_is_choice() && word_after("on"))) {
                do {
                    if (object) pair();
                    else args.push_back(parse_expr());
                } while (accept(Kind::Comma));
            }
            args.front() = on_null(!object);
        } else if (function == "json_arrayagg" || function == "json_objectagg") {
            if (function == "json_objectagg") pair();
            else args.push_back(parse_expr());
            if (accept("order")) {
                expect("by");
                parse_order_by_list(call.window.emplace().order_by);
            }
            args.push_back(on_null(function == "json_arrayagg"));
        } else if (function == "json_value") {
            args.push_back(parse_expr());
            expect(Kind::Comma, "','");
            args.push_back(parse_expr());
            if (accept("returning")) {
                call.third = std::make_shared<Expr>();
                call.third->kind = Expr::Kind::Cast;
                call.third->offset = call.offset;
                call.third->cast_type = type();
            }
        } else {
            return false;
        }
        return true;
    }

    // Whether the word behind the current one is this
    bool word_after(std::string_view word) const {
        const auto input = lexer_.input();
        auto at = input.find_first_not_of(" \t\r\n", current_.offset + current_.text.size());
        if (at == std::string_view::npos || input.size() - at < word.size()) return false;
        for (const char c : word) {
            if ((input[at] >= 'A' && input[at] <= 'Z' ? static_cast<char>(input[at] - 'A' + 'a') : input[at]) != c) return false;
            ++at;
        }
        return at == input.size() || !(name_start(input[at]) || digit(input[at]));
    }

    // The aggregate functions that can have words or an order between ( and ). False: call is another one.
    bool aggregate_arguments(Expr &call) {
        const auto function = aggregates::find(call.func_name);
        if (function != AggregateFunc::StringAgg) return false;
        call.args.push_back(parse_expr());
        if (accept(Kind::Comma)) call.args.push_back(parse_expr());
        else if (call.func_name == "string_agg") throw ParseError{current_.offset, "STRING_AGG needs a separator"};
        else call.args.push_back(text_literal({}, current_.offset));
        if (accept("order")) {
            expect("by");
            parse_order_by_list(call.window.emplace().order_by);
        }
        return true;
    }

    // WITHIN GROUP (ORDER BY ...) and FILTER (WHERE ...) behind an aggregate function
    void aggregate_end(Expr &call) {
        const auto function = aggregates::find(call.func_name);
        if (function == AggregateFunc::None) return;
        const bool percentile = call.func_name == "percentile_cont" || call.func_name == "percentile_disc";
        const auto offset = current_.offset;
        if ((percentile || (function == AggregateFunc::StringAgg && !call.window)) && accept("within")) {
            expect("group");
            expect(Kind::Left, "'('");
            expect("order");
            expect("by");
            WindowSpec order;
            parse_order_by_list(order.order_by);
            expect(Kind::Right, "')'");
            if (percentile) {
                if (order.order_by.size() != 1U || call.args.size() != 1U || call.distinct) throw ParseError{offset, "A percentile takes one number from 0 to 1, and one key in ORDER BY"};
                call.args.insert(call.args.begin(), order.order_by.front().expr);
            }
            call.window = std::move(order);
        } else if (percentile) {
            throw ParseError{offset, "A percentile needs WITHIN GROUP (ORDER BY value)"};
        } else if (call.func_name == "median" && call.args.size() == 1U) {
            auto half = std::make_shared<Expr>();
            half->offset = offset;
            half->literal = Literal{0.5, offset};
            call.args.push_back(std::move(half));
        }
        if (current_.kind != Kind::Word || current_.text != "filter") return;
        const auto next = lexer_.input().find_first_not_of(" \t\r\n", current_.offset + 6U);
        if (next == std::string_view::npos || lexer_.input()[next] != '(') return; // A name of the column
        (void)take();
        expect(Kind::Left, "'('");
        expect("where");
        const auto condition = parse_expr();
        expect(Kind::Right, "')'");
        if (function == AggregateFunc::JsonArrayAgg || function == AggregateFunc::JsonObjectAgg) throw ParseError{offset, "FILTER goes with aggregate functions that leave out NULL"};
        // All of them leave out NULL.
        auto value = std::make_shared<Expr>();
        value->kind = Expr::Kind::Case;
        value->offset = offset;
        CaseWhen when;
        when.when_expr = condition;
        if (call.star_arg) {
            when.then_expr = std::make_shared<Expr>();
            when.then_expr->offset = offset;
            when.then_expr->literal = Literal{std::int64_t{1}, offset};
            call.star_arg = false;
        } else if (!call.args.empty()) {
            when.then_expr = call.args.front();
        } else {
            throw ParseError{offset, "FILTER needs an aggregate function with a value"};
        }
        value->when_clauses.push_back(std::move(when));
        value = measured(std::move(value));
        if (call.args.empty()) call.args.push_back(std::move(value));
        else call.args.front() = std::move(value);
    }

    static std::shared_ptr<Expr> text_literal(std::string text, std::size_t offset) {
        auto out = std::make_shared<Expr>();
        out->offset = offset;
        out->literal = Literal{std::move(text), offset};
        return out;
    }

    // expression AS name, and without a name that of the column
    void xml_named(std::vector<std::shared_ptr<Expr>> &out) {
        const auto offset = current_.offset;
        auto value = parse_expr();
        std::string given;
        if (accept("as")) given = name().text;
        else if (value->kind == Expr::Kind::ColumnRef) given = value->column.text;
        else throw ParseError{offset, "The value needs a name: AS name"};
        out.push_back(text_literal(xml::name_of(given), offset));
        out.push_back(std::move(value));
    }

    void passing(std::vector<std::shared_ptr<Expr>> &out) {
        const auto way = [&] {
            if (accept("by") && !accept("ref")) expect("value");
        };
        expect("passing");
        way();
        out.push_back(parse_expr());
        way();
    }

    // PREDICT(model [, output [, class or position]] USING value, ...)
    void predict_arguments(Expr &call) {
        const auto model = name();
        call.args.push_back(text_literal(model.text, model.offset));
        for (std::size_t i = 0; i < 2U; ++i) {
            const auto offset = current_.offset;
            auto choice = text_literal({}, offset);
            choice->literal.value = std::monostate{};
            if (call.args.size() == i + 1U && accept(Kind::Comma)) {
                choice->literal = literal();
                const auto &value = choice->literal.value;
                if (i == 0U && std::holds_alternative<std::int64_t>(value)) throw ParseError{offset, "PREDICT needs the name of the output in quotes"};
                if (!std::holds_alternative<std::string>(value) && !std::holds_alternative<std::int64_t>(value) && !std::holds_alternative<std::monostate>(value)) throw ParseError{offset, "PREDICT needs the name of a class in quotes or a position"};
            }
            call.args.push_back(std::move(choice));
        }
        expect("using");
        do {
            call.args.push_back(parse_expr());
        } while (accept(Kind::Comma));
    }

    // The functions of SQL/XML that have words between their arguments. False: call is another one.
    bool xml_arguments(Expr &call) {
        auto &args = call.args;
        const auto &function = call.func_name;
        const auto element = [&] {
            expect("name");
            args.push_back(text_literal(xml::name_of(name().text), current_.offset));
        };
        const auto kind = [&] {
            const auto offset = current_.offset;
            const bool document = accept("document");
            if (!document) expect("content");
            return text_literal(document ? "document" : "content", offset);
        };
        if (function == "xmlelement") {
            element();
            auto count = text_literal({}, current_.offset);
            args.push_back(count);
            bool more = accept(Kind::Comma);
            if (more && accept("xmlattributes")) {
                expect(Kind::Left, "'('");
                do {
                    xml_named(args);
                } while (accept(Kind::Comma));
                expect(Kind::Right, "')'");
                more = accept(Kind::Comma);
            }
            count->literal.value = static_cast<std::int64_t>((args.size() - 2U) / 2U);
            while (more) {
                args.push_back(parse_expr());
                more = accept(Kind::Comma);
            }
        } else if (function == "xmlforest") {
            do {
                xml_named(args);
            } while (accept(Kind::Comma));
        } else if (function == "xmlpi") {
            element();
            if (accept(Kind::Comma)) args.push_back(parse_expr());
        } else if (function == "xmlparse") {
            auto what = kind();
            args = {parse_expr(), std::move(what)};
            if (accept("preserve")) expect("whitespace");
        } else if (function == "xmlserialize") {
            auto what = kind();
            args = {parse_expr(), std::move(what)};
            expect("as");
            const auto offset = current_.offset;
            if (type() != ColumnType::TEXT) throw ParseError{offset, "XMLSERIALIZE gives TEXT"};
        } else if (function == "xmlexists" || function == "xmlquery") {
            args.push_back(parse_expr());
            passing(args);
            if (function == "xmlquery" && accept("returning")) expect("content");
        } else if (function == "xmlagg") {
            args.push_back(parse_expr());
            if (accept("order")) {
                expect("by");
                parse_order_by_list(call.window.emplace().order_by);
            }
        } else {
            return false;
        }
        return true;
    }

    // XMLTABLE([XMLNAMESPACES(...),] rows PASSING document COLUMNS name type PATH '...', ...)
    // What is inside ( ) or [ ]
    void graph_element(GraphPattern::Element &element, Kind end) {
        element.offset = current_.offset;
        if (current_.kind == Kind::Identifier || (current_.kind == Kind::Word && current_.text != "is" && current_.text != "where")) {
            element.variable = declared_name().text;
        }
        if (accept("is")) {
            do {
                element.labels.push_back(name().text);
            } while (accept(Kind::Bar));
        }
        if (accept("where")) element.where = parse_expr();
        expect(end, end == Kind::Right ? "')'" : "']'");
    }

    std::uint32_t graph_number() {
        const auto offset = current_.offset;
        const auto number = row_count("A quantifier");
        if (number > 1000U) throw ParseError{offset, "A quantifier takes numbers up to 1000. Use * or + for paths of any length"};
        return static_cast<std::uint32_t>(number);
    }

    GraphPattern::Element graph_edge() {
        using Direction = GraphPattern::Direction;
        GraphPattern::Element edge;
        edge.edge = true;
        edge.offset = current_.offset;
        const bool left = accept(Kind::Less);
        expect(Kind::Minus, "'-'");
        const bool body = accept(Kind::LeftBracket);
        if (body) {
            graph_element(edge, Kind::RightBracket);
            expect(Kind::Minus, "'-'");
        }
        const bool right = (body || !left) && accept(Kind::Greater);
        edge.direction = left == right ? Direction::Any : left ? Direction::Left : Direction::Right;
        if (accept(Kind::Star)) {
            edge.repeated = true;
            edge.least = 0;
            edge.most.reset();
        } else if (accept(Kind::Plus)) {
            edge.repeated = true;
            edge.most.reset();
        } else if (accept(Kind::LeftBrace)) {
            const auto offset = current_.offset;
            edge.repeated = true;
            edge.least = current_.kind == Kind::Number ? graph_number() : 0U;
            edge.most = edge.least;
            if (accept(Kind::Comma)) {
                edge.most.reset();
                if (current_.kind == Kind::Number) edge.most = graph_number();
            } else if (edge.least == 0U) {
                throw ParseError{offset, "Expected a quantifier such as {1,3}"};
            }
            expect(Kind::RightBrace, "'}'");
            if (edge.most && *edge.most < edge.least) throw ParseError{offset, "The second number of a quantifier is less than the first one"};
        }
        return edge;
    }

    GraphPattern graph_pattern() {
        GraphPattern pattern;
        const auto offset = current_.offset;
        const auto prefix = [&] {
            if (accept("any")) {
                expect("shortest");
                pattern.shortest = true;
            }
            if (accept("walk")) pattern.mode = PathMode::Walk;
            else if (accept("trail")) pattern.mode = PathMode::Trail;
            else if (accept("acyclic")) pattern.mode = PathMode::Acyclic;
            else if (accept("simple")) pattern.mode = PathMode::Simple;
            if (accept("path")) return;
            (void)accept("paths");
        };
        if (current_.kind != Kind::Left) {
            if (current_.kind == Kind::Word && (current_.text == "any" || current_.text == "walk" || current_.text == "trail" ||
                                                current_.text == "acyclic" || current_.text == "simple")) {
                prefix();
            } else {
                pattern.name = declared_name().text;
                expect(Kind::Equal, "'='");
                prefix();
            }
        }
        const auto vertex = [&] {
            expect(Kind::Left, "'('");
            graph_element(pattern.elements.emplace_back(), Kind::Right);
        };
        vertex();
        while (current_.kind == Kind::Minus || current_.kind == Kind::Less) {
            if (pattern.elements.size() > 100U) throw ParseError{current_.offset, "The path is too long"};
            pattern.elements.push_back(graph_edge());
            vertex();
        }
        const bool single = pattern.elements.size() == 3U && pattern.elements[1].repeated;
        if ((pattern.shortest || pattern.mode != PathMode::Walk) && !single) {
            throw ParseError{offset, "ANY SHORTEST, TRAIL, ACYCLIC and SIMPLE take a path of two vertices and one edge with a quantifier"};
        }
        if (pattern.shortest && pattern.mode != PathMode::Walk) throw ParseError{offset, "ANY SHORTEST takes no TRAIL, ACYCLIC or SIMPLE"};
        for (const auto &element : pattern.elements) {
            if (element.edge && !element.most && !pattern.shortest && pattern.mode == PathMode::Walk) {
                throw ParseError{element.offset, "Paths of any length need ANY SHORTEST, TRAIL, ACYCLIC or SIMPLE before them"};
            }
        }
        return pattern;
    }

    GraphTable graph_table() {
        GraphTable result;
        expect(Kind::Left, "'('");
        result.graph = object_name();
        expect("match");
        do {
            result.patterns.push_back(graph_pattern());
            if (result.patterns.size() > 100U) throw ParseError{current_.offset, "Too many patterns"};
        } while (accept(Kind::Comma));
        if (accept("where")) result.where = parse_expr();
        expect("columns");
        expect(Kind::Left, "'('");
        do {
            auto &item = result.columns.emplace_back();
            const auto offset = current_.offset;
            item.expr = parse_expr();
            if (accept("as")) item.alias = declared_name();
            else if (item.expr->kind == Expr::Kind::ColumnRef) item.alias = item.expr->column;
            else throw ParseError{offset, "This column needs a name, as in expression AS name"};
        } while (accept(Kind::Comma));
        expect(Kind::Right, "')'");
        expect(Kind::Right, "')'");
        return result;
    }

    template <typename Argument>
    void xml_table(TableFunction &function, const Argument &argument) {
        function.kind = TableFunction::Kind::XmlTable;
        const auto text = [&](const char *what) {
            if (current_.kind != Kind::String) expected(what);
            return take().text;
        };
        if (accept("xmlnamespaces")) {
            expect(Kind::Left, "'('");
            do {
                const bool usual = accept("default");
                const auto address = text("the address of a namespace");
                const char quote = address.find('"') == std::string::npos ? '"' : '\'';
                function.spaces += usual ? "declare default element namespace " : "declare namespace ";
                if (!usual) {
                    expect("as");
                    function.spaces += name().text + " = ";
                }
                function.spaces += quote + address + quote + "; ";
            } while (accept(Kind::Comma));
            expect(Kind::Right, "')'");
            expect(Kind::Comma, "','");
        }
        argument(parse_expr());
        std::vector<std::shared_ptr<Expr>> document;
        passing(document);
        argument(std::move(document.front()));
        expect("columns");
        table_columns(function, argument, false);
    }

    // JSON_TABLE(document, path COLUMNS (name type PATH '...', ...))
    template <typename Argument>
    void json_table(TableFunction &function, const Argument &argument) {
        function.kind = TableFunction::Kind::JsonTable;
        argument(parse_expr());
        if (accept(Kind::Comma)) argument(parse_expr());
        else argument(text_literal("$[*]", current_.offset));
        expect("columns");
        expect(Kind::Left, "'('");
        table_columns(function, argument, true);
        expect(Kind::Right, "')'");
    }

    template <typename Argument>
    void table_columns(TableFunction &function, const Argument &argument, bool json) {
        const auto text = [&](const char *what) {
            if (current_.kind != Kind::String) expected(what);
            return take().text;
        };
        std::size_t items = 2;
        do {
            const auto column = declared_name();
            auto &def = function.columns.emplace_back(framework::ColumnDef{column.text, ColumnType::INT64, true, false});
            auto &type = function.types.emplace_back();
            auto &xml = function.xml.emplace_back();
            if (accept("for")) {
                expect("ordinality");
                xml.number = true;
                continue;
            }
            const auto offset = current_.offset;
            def.type = parse_column_type(type);
            if (def.type == ColumnType::BLOB) throw ParseError{offset, std::string("A column of ") + (json ? "JSON_TABLE" : "XMLTABLE") + " cannot be a BLOB"};
            xml.path = json ? "$." + json::quote(column.text) : column.text;
            if (json && accept("exists")) xml.exists = true;
            for (;;) {
                if (accept("path")) {
                    const auto at = current_.offset;
                    xml.path = text(json ? "a JSON path in quotes" : "an XPath expression in quotes");
                    json::Path path;
                    if (const auto good = json ? json::parse_path(xml.path, path) : framework::Status::Ok(); !good.ok()) throw ParseError{at, good.message};
                } else if (accept("default")) {
                    argument(parse_expr());
                    xml.default_item = items++;
                } else if (accept("not")) {
                    expect("null");
                    xml.required = true;
                } else if (!accept("null")) {
                    break;
                }
            }
        } while (accept(Kind::Comma));
        std::set<std::string> names;
        for (const auto &column : function.columns) {
            if (!names.insert(column.name).second) throw ParseError{current_.offset, "Duplicate column " + column.name};
        }
    }

    // ROWS or RANGE BETWEEN ... AND ..., or only the start
    std::optional<WindowFrame> window_frame() {
        WindowFrame frame;
        frame.rows = accept("rows");
        if (!frame.rows && !accept("range")) return std::nullopt;
        const auto offset = current_.offset;
        const auto bound = [&](FrameBound::Kind unbounded) {
            FrameBound out;
            if (accept("current")) {
                expect("row");
                return out;
            }
            if (accept("unbounded")) {
                expect(unbounded == FrameBound::Kind::UnboundedPreceding ? "preceding" : "following");
                out.kind = unbounded;
                return out;
            }
            const auto at = current_.offset;
            (void)accept("interval");
            out.distance = literal().value;
            const auto *steps = std::get_if<std::int64_t>(&out.distance);
            if (frame.rows && (!steps || *steps < 0)) throw ParseError{at, "The distance of ROWS is a number of 0 or more"};
            if (!accept("preceding")) {
                expect("following");
                out.kind = FrameBound::Kind::Following;
            } else {
                out.kind = FrameBound::Kind::Preceding;
            }
            return out;
        };
        const bool between = accept("between");
        frame.start = bound(FrameBound::Kind::UnboundedPreceding);
        if (between) {
            expect("and");
            frame.end = bound(FrameBound::Kind::UnboundedFollowing);
        }
        if (frame.end.kind < frame.start.kind) throw ParseError{offset, "The frame of a window ends before it starts"};
        return frame;
    }

    static bool depends_on_columns(const Expr *expr) {
        if (expr == nullptr) return false;
        if (expr->kind == Expr::Kind::ColumnRef || expr->subquery) return true;
        const auto any = [](const auto &list) { return std::any_of(list.begin(), list.end(), [](const auto &one) { return depends_on_columns(one.get()); }); };
        return depends_on_columns(expr->lhs.get()) || depends_on_columns(expr->rhs.get()) || depends_on_columns(expr->third.get()) || any(expr->args) ||
               std::any_of(expr->when_clauses.begin(), expr->when_clauses.end(), [](const auto &branch) {
                   return depends_on_columns(branch.when_expr.get()) || depends_on_columns(branch.then_expr.get());
               });
    }

    // The rows of a query with two columns as one JSON text, for FORECAST. So the query has the rights and rules of every subquery.
    std::shared_ptr<Expr> points_of(std::shared_ptr<Select> query, std::size_t offset) {
        if (query->all_columns || query->items.size() != 2U || query->items[0].is_star || query->items[1].is_star) {
            throw ParseError{offset, "The query of a forecast must name two columns: a time and a number"};
        }
        const auto call = [&](std::string name, std::vector<std::shared_ptr<Expr>> args) {
            auto out = std::make_shared<Expr>();
            out->kind = Expr::Kind::FuncCall;
            out->offset = offset;
            out->func_name = std::move(name);
            out->args = std::move(args);
            return measured(std::move(out));
        };
        const auto keep_null = [&] { // Whether NULL is left out: no
            auto out = std::make_shared<Expr>();
            out->offset = offset;
            out->literal = Literal{false, offset};
            return out;
        };
        std::vector<std::shared_ptr<Expr>> pair{keep_null()};
        for (std::size_t i = 0; i < 2U; ++i) {
            auto &item = query->items[i];
            const bool column = item.expr->kind == Expr::Kind::ColumnRef;
            if (!item.alias && !column) item.alias = Name{i == 0U ? "__forecast_time" : "__forecast_value", offset};
            auto value = std::make_shared<Expr>();
            value->kind = Expr::Kind::ColumnRef;
            value->offset = offset;
            value->column = Name{item.alias ? item.alias->text : item.expr->column.text, offset};
            pair.push_back(std::move(value));
        }
        if (pair[1]->column.text == pair[2]->column.text) throw ParseError{offset, "The two columns of a forecast need different names"};
        auto all = std::make_shared<Select>();
        all->table = Name{"__forecast", offset};
        all->table_alias = all->table;
        all->from_subquery = std::move(query);
        auto &item = all->items.emplace_back();
        item.expr = call("json_arrayagg", {call("json_array", std::move(pair)), keep_null()});
        item.column = Name{item.expr->func_name, offset};
        auto out = std::make_shared<Expr>();
        out->kind = Expr::Kind::ScalarSubquery;
        out->offset = offset;
        out->subquery = std::move(all);
        return measured(std::move(out));
    }

    // What a FROM or JOIN reads
    void from_source(Name &table, std::optional<Name> &alias, std::shared_ptr<Select> &derived) {
        if (accept(Kind::Left)) {
            derived = parse_subquery_body();
            expect(Kind::Right, "')'");
            alias = optional_alias(true);
            table = alias ? *alias : Name{"__subquery", current_.offset};
            return;
        }
        table = object_name();
        if (current_.kind != Kind::Left) {
            alias = source_alias(table);
            return;
        }
        const auto function_name = table;
        if (bare_names_) bare_names_->erase(table.offset); // No table to look for
        if (table.text == "graph_table") {
            derived = std::make_shared<Select>();
            derived->has_from = false;
            derived->graph = std::make_shared<const GraphTable>(graph_table());
            alias = optional_alias(true);
            table = alias ? *alias : function_name;
            if (!alias) alias = table;
            return;
        }
        TableFunction function;
        derived = std::make_shared<Select>();
        derived->has_from = false;
        const auto argument = [&](std::shared_ptr<Expr> expr) {
            function.lateral = function.lateral || depends_on_columns(expr.get());
            derived->items.emplace_back().expr = std::move(expr);
        };
        expect(Kind::Left, "'('");
        if (table.text == "generate_series") {
            do {
                argument(parse_expr());
            } while (accept(Kind::Comma));
            const auto count = derived->items.size();
            if (count != 2U && count != 3U) throw ParseError{table.offset, "GENERATE_SERIES takes a start, an end and optionally a step"};
            function.of_times = std::any_of(derived->items.begin(), derived->items.end(), [](const auto &item) {
                return item.expr->kind == Expr::Kind::Literal && std::holds_alternative<std::string>(item.expr->literal.value);
            });
            function.columns = {{table.text, function.of_times ? ColumnType::TEXT : ColumnType::INT64, false, false}};
        } else if (table.text == "xmltable") {
            xml_table(function, argument);
        } else if (table.text == "json_table") {
            json_table(function, argument);
        } else if (table.text == "forecast" || table.text == "forecast_check") {
            const bool check = table.text == "forecast_check";
            function.kind = check ? TableFunction::Kind::ForecastCheck : TableFunction::Kind::Forecast;
            const auto offset = current_.offset;
            expect(Kind::Left, "'(' and the query with the past values");
            auto query = parse_subquery_body();
            expect(Kind::Right, "')'");
            argument(points_of(std::move(query), offset));
            while (accept(Kind::Comma)) argument(parse_expr());
            const auto count = derived->items.size();
            if (count < 2U || count > 4U) throw ParseError{table.offset, "A forecast takes a query in parentheses, a number of steps, and optionally the season and the confidence in percent"};
            const auto real = ColumnType::DOUBLE;
            if (check) function.columns = {{"at", ColumnType::TEXT}, {"actual", real}, {"value", real}, {"low", real}, {"high", real}, {"simple", real}};
            else function.columns = {{"at", ColumnType::TEXT}, {"value", real}, {"low", real}, {"high", real}, {"method", ColumnType::TEXT}};
        } else if (table.text == "stream_changes") {
            function.kind = TableFunction::Kind::Changes;
            function.stream = name().text;
            while (accept(Kind::Comma)) argument(parse_expr());
            if (derived->items.size() > 2U) throw ParseError{table.offset, "STREAM_CHANGES takes a stream, and optionally a change_id and a number of changes"};
            function.columns = streams::columns();
            function.types = streams::types();
        } else {
            function.kind = TableFunction::Kind::Routine;
            function.routine = table.text;
            if (current_.kind != Kind::Right) {
                do {
                    argument(parse_expr());
                } while (accept(Kind::Comma));
            }
        }
        expect(Kind::Right, "')'");
        alias = optional_alias(true);
        if (!alias) alias = function_name;
        if (function.kind == TableFunction::Kind::Routine && alias->text == function.routine) alias->text.erase(0U, alias->text.rfind('.') + 1U);
        if (alias && accept(Kind::Left)) {
            std::size_t number = 0;
            do {
                const auto column = declared_name();
                if (function.kind == TableFunction::Kind::Routine) {
                    function.names.push_back(column.text);
                    continue;
                }
                if (number == function.columns.size()) throw ParseError{column.offset, "More names than columns"};
                function.columns[number++].name = column.text;
            } while (accept(Kind::Comma));
            expect(Kind::Right, "')'");
        } else if (function.kind == TableFunction::Kind::Series) {
            function.columns.front().name = alias->text;
        }
        table = *alias;
        derived->function = std::make_shared<const TableFunction>(std::move(function));
    }

    void parse_order_by_list(std::vector<OrderByItem> &out) {
        do {
            OrderByItem ob;
            ob.expr = parse_expr();
            if (accept("desc")) ob.desc = true;
            else (void)accept("asc");
            if (accept("nulls")) {
                if (accept("first")) ob.nulls_first = true;
                else {
                    expect("last");
                    ob.nulls_first = false;
                }
            }
            out.push_back(std::move(ob));
        } while (accept(Kind::Comma));
    }

    SelectItem select_item() {
        // Support t.* (qualified star)
        if (current_.kind == Kind::Word || current_.kind == Kind::Identifier) {
            // An expression can start with a reserved word, such as TRUE.
            const auto saved_pos = current_.offset;
            (void)take();
            bool star = false;
            bool schema = false;
            while (!star && accept(Kind::Dot)) {
                star = accept(Kind::Star);
                if (star) break;
                if (schema || (current_.kind != Kind::Word && current_.kind != Kind::Identifier)) break;
                schema = true;
                (void)take();
            }
            lexer_.reset_at(saved_pos);
            current_ = lexer_.next();
            if (star) {
                SelectItem item;
                item.is_star = true;
                item.qualifier = schema ? object_name() : name();
                (void)take();
                (void)take();
                item.column = Name{"*", current_.offset};
                return item;
            }
        }

        auto ex = parse_expr();
        auto alias = column_alias();

        SelectItem item;
        item.expr = ex;
        item.alias = std::move(alias);

        if (ex->kind == Expr::Kind::ColumnRef) {
            item.qualifier = ex->qualifier;
            item.column = ex->column;
        } else if (ex->kind == Expr::Kind::FuncCall) {
            AggregateFunc fn = AggregateFunc::None;
            if (!ex->distinct && is_agg_name(ex->func_name, fn)) {
                if (fn == AggregateFunc::Count && ex->star_arg) {
                    item.agg = AggregateFunc::CountStar;
                    item.column = Name{"*", ex->offset};
                } else if (ex->args.size() == 1 && ex->args[0]->kind == Expr::Kind::ColumnRef) {
                    item.agg = fn;
                    item.qualifier = ex->args[0]->qualifier;
                    item.column = ex->args[0]->column;
                } else {
                    item.column = Name{ex->func_name, ex->offset};
                }
            } else {
                item.column = Name{ex->func_name, ex->offset};
                bool simple_args = true;
                std::vector<SelectArg> legacy_args;
                for (const auto &a : ex->args) {
                    SelectArg sa;
                    if (a->kind == Expr::Kind::Literal) {
                        sa.is_column = false;
                        sa.literal = a->literal;
                    } else if (a->kind == Expr::Kind::ColumnRef) {
                        sa.is_column = true;
                        sa.qualifier = a->qualifier;
                        sa.column = a->column;
                    } else {
                        simple_args = false;
                        break;
                    }
                    legacy_args.push_back(std::move(sa));
                }
                if (simple_args) {
                    item.is_func_call = true;
                    item.func_args = std::move(legacy_args);
                }
            }
        } else {
            item.column = Name{"expr", ex->offset};
        }
        return item;
    }

    std::shared_ptr<Select> parse_subquery_body() {
        DepthGuard guard(select_depth_, 16U, current_.offset, "Subquery nesting exceeds limit");
        const auto outside = std::exchange(tallest_expr_, 0U);
        std::shared_ptr<Select> result;
        if (accept("with")) {
            result = std::make_shared<Select>(with_select());
        } else {
            expect("select");
            result = std::make_shared<Select>(select());
        }
        subquery_height_ = tallest_expr_;
        tallest_expr_ = std::max(outside, subquery_height_);
        return result;
    }

    Select explain_target() {
        if (accept("with")) return with_select();
        expect("select");
        return select();
    }

    Select with_select() {
        std::vector<CteDef> ctes;
        const bool recursive = accept("recursive");
        const auto outer_names = cte_names_.size();
        do {
            CteDef cte;
            cte.recursive = recursive;
            cte.name = declared_name();
            if (accept(Kind::Left)) {
                do {
                    cte.column_aliases.push_back(declared_name());
                } while (accept(Kind::Comma));
                expect(Kind::Right, "')'");
            }
            expect("as");
            expect(Kind::Left, "'('");
            if (recursive) cte_names_.push_back(cte.name.text);
            cte.query = parse_subquery_body();
            if (!recursive) cte_names_.push_back(cte.name.text);
            expect(Kind::Right, "')'");
            ctes.push_back(std::move(cte));
        } while (accept(Kind::Comma));
        expect("select");
        auto result = select();
        cte_names_.resize(outer_names);
        result.ctes = std::move(ctes);
        return result;
    }

    std::optional<std::size_t> limit_clause() {
        if (!accept("limit")) return std::nullopt;
        return row_count("LIMIT");
    }

    std::size_t row_count(std::string_view clause) {
        if (current_.kind != Kind::Number) expected("a nonnegative integer");
        const auto token = take();
        const auto *const end = token.text.data() + token.text.size();
        std::size_t value = 0;
        const auto [last, error] = std::from_chars(token.text.data(), end, value);
        if (last == end && error == std::errc{}) return value;
        throw ParseError{token.offset, std::string(clause) + " requires a nonnegative integer in range"};
    }

    std::uint32_t group_key(Select &result) {
        auto gex = parse_expr();
        const auto *number = gex->kind == Expr::Kind::Literal ? std::get_if<std::int64_t>(&gex->literal.value) : nullptr;
        if (number != nullptr) { // The number of an output column
            const auto offset = gex->offset;
            if (*number < 1 || static_cast<std::uint64_t>(*number) > result.items.size() || !result.items[static_cast<std::size_t>(*number) - 1U].expr) {
                throw ParseError{offset, "GROUP BY has no such output column"};
            }
            gex = result.items[static_cast<std::size_t>(*number) - 1U].expr;
        }
        if (gex->kind == Expr::Kind::ColumnRef) {
            SelectItem gi;
            gi.qualifier = gex->qualifier;
            gi.column = gex->column;
            result.group_by.push_back(std::move(gi));
        }
        result.group_by_exprs.push_back(std::move(gex));
        return static_cast<std::uint32_t>(result.group_by_exprs.size() - 1U);
    }

    using KeySet = std::vector<std::uint32_t>;

    // Whether the word is followed by (. ROLLUP and CUBE can also be names.
    bool calls(std::string_view word) const {
        if (current_.kind != Kind::Word || current_.text != word) return false;
        const auto next = lexer_.input().find_first_not_of(" \t\r\n", current_.offset + word.size());
        return next != std::string_view::npos && lexer_.input()[next] == '(';
    }

    // Several keys in ( ), or one
    KeySet key_set(Select &result) {
        KeySet out;
        if (current_.kind != Kind::Left) return {group_key(result)};
        // (a + b) * 2 begins with ( too.
        const auto start = current_.offset;
        const auto keys = result.group_by_exprs.size(), columns = result.group_by.size();
        (void)take();
        if (accept(Kind::Right)) return out;
        do {
            out.push_back(group_key(result));
        } while (accept(Kind::Comma));
        expect(Kind::Right, "')'");
        static const std::set<std::string_view> goes_on{"and", "or", "not", "is", "like", "between", "in"};
        if (current_.kind == Kind::Comma || current_.kind == Kind::Right || current_.kind == Kind::End || current_.kind == Kind::Semicolon ||
            (current_.kind == Kind::Word && !goes_on.contains(current_.text))) return out;
        result.group_by_exprs.resize(keys);
        result.group_by.resize(columns);
        lexer_.reset_at(start);
        current_ = lexer_.next();
        return {group_key(result)};
    }

    static constexpr std::size_t max_group_sets = 4096U;

    std::vector<KeySet> group_element(Select &result, std::size_t depth = 0U) {
        const auto offset = current_.offset;
        if (depth > 16U) throw ParseError{offset, "GROUPING SETS are nested too deeply"};
        std::vector<KeySet> out;
        const auto add = [&](const KeySet &one, KeySet &to) { to.insert(to.end(), one.begin(), one.end()); };
        if (calls("rollup") || calls("cube")) {
            const bool cube = take().text == "cube";
            expect(Kind::Left, "'('");
            std::vector<KeySet> parts;
            do {
                parts.push_back(key_set(result));
            } while (accept(Kind::Comma));
            expect(Kind::Right, "')'");
            if (cube && parts.size() > 12U) throw ParseError{offset, "CUBE takes up to 12 keys"};
            const std::size_t count = cube ? std::size_t{1} << parts.size() : parts.size() + 1U;
            for (std::size_t i = 0; i < count; ++i) {
                KeySet set;
                for (std::size_t k = 0; k < parts.size(); ++k) {
                    // The sets with more keys come first.
                    if (cube ? ((i >> (parts.size() - 1U - k)) & 1U) == 0U : k + i < parts.size()) add(parts[k], set);
                }
                out.push_back(std::move(set));
            }
            return out;
        }
        if (current_.kind == Kind::Word && current_.text == "grouping") {
            const auto rest = lexer_.input().find_first_not_of(" \t\r\n", offset + 8U);
            if (rest != std::string_view::npos && (lexer_.input()[rest] == 's' || lexer_.input()[rest] == 'S')) {
                (void)take();
                expect("sets");
                expect(Kind::Left, "'('");
                do {
                    auto more = group_element(result, depth + 1U);
                    std::move(more.begin(), more.end(), std::back_inserter(out));
                    if (out.size() > max_group_sets) throw ParseError{offset, "GROUP BY has more than " + std::to_string(max_group_sets) + " sets"};
                } while (accept(Kind::Comma));
                expect(Kind::Right, "')'");
                return out;
            }
        }
        return {key_set(result)};
    }

    void group_by(Select &result) {
        std::vector<KeySet> sets{{}};
        do { // Each set of one element goes with each of the others.
            const auto offset = current_.offset;
            const auto more = group_element(result);
            std::vector<KeySet> next;
            if (sets.size() * more.size() > max_group_sets) throw ParseError{offset, "GROUP BY has more than " + std::to_string(max_group_sets) + " sets"};
            for (const auto &a : sets) {
                for (const auto &b : more) {
                    next.push_back(a);
                    next.back().insert(next.back().end(), b.begin(), b.end());
                }
            }
            sets = std::move(next);
        } while (accept(Kind::Comma));
        if (accept("with")) { // As MySQL writes it
            expect("rollup");
            if (sets.size() != 1U) throw ParseError{current_.offset, "WITH ROLLUP goes with plain keys"};
            while (!sets.back().empty()) {
                sets.push_back(sets.back());
                sets.back().pop_back();
            }
        }
        if (sets.size() > 1U || sets.front().empty()) result.group_sets = std::move(sets);
    }

    Select select_core() {
        Select result;
        result.distinct = accept("distinct");
        result.all_columns = accept(Kind::Star);
        if (!result.all_columns) {
            do {
                auto item = select_item();
                if (item.agg == AggregateFunc::None && !item.qualifier && !item.alias &&
                    item.expr && item.expr->kind == Expr::Kind::ColumnRef) {
                    result.columns.push_back(item.column);
                }
                result.items.push_back(std::move(item));
            } while (accept(Kind::Comma));
        }
        if (accept("from")) {
            result.has_from = true;
            from_source(result.table, result.table_alias, result.from_subquery);

            constexpr std::size_t kMaxJoinedTables = 73U;
            while (current_.kind == Kind::Comma ||
                   (current_.kind == Kind::Word &&
                    (current_.text == "inner" || current_.text == "left" || current_.text == "right" ||
                    current_.text == "full" || current_.text == "cross" || current_.text == "join"))) {
                if (result.joins.size() >= kMaxJoinedTables - 1U) {
                    throw ParseError{current_.offset,
                                     "Query exceeds maximum of " + std::to_string(kMaxJoinedTables) + " joined tables"};
                }
                JoinClause jc;
                const bool comma = accept(Kind::Comma);
                if (comma) {
                    jc.kind = JoinKind::Cross;
                } else if (accept("inner")) {
                    jc.kind = JoinKind::Inner;
                } else if (accept("left")) {
                    jc.kind = JoinKind::Left;
                    (void)accept("outer");
                } else if (accept("right")) {
                    jc.kind = JoinKind::Right;
                    (void)accept("outer");
                } else if (accept("full")) {
                    jc.kind = JoinKind::Full;
                    (void)accept("outer");
                } else if (accept("cross")) {
                    jc.kind = JoinKind::Cross;
                }
                if (!comma) expect("join");
                const auto offset = current_.offset;
                from_source(jc.table, jc.alias, jc.derived_subquery);
                if (jc.derived_subquery && jc.derived_subquery->function && jc.derived_subquery->function->lateral &&
                    (jc.kind == JoinKind::Right || jc.kind == JoinKind::Full)) {
                    throw ParseError{offset, "A function with values of other tables cannot be on the side of RIGHT or FULL JOIN that keeps all rows"};
                }
                if (jc.kind != JoinKind::Cross) {
                    expect("on");
                    jc.on_expr = parse_expr();
                    if (jc.on_expr && jc.on_expr->kind == Expr::Kind::Binary &&
                        jc.on_expr->binary_op == BinaryOp::Eq &&
                        jc.on_expr->lhs && jc.on_expr->rhs &&
                        jc.on_expr->lhs->kind == Expr::Kind::ColumnRef &&
                        jc.on_expr->rhs->kind == Expr::Kind::ColumnRef) {
                        jc.left_qualifier = jc.on_expr->lhs->qualifier;
                        jc.left_column = jc.on_expr->lhs->column;
                        jc.right_qualifier = jc.on_expr->rhs->qualifier;
                        jc.right_column = jc.on_expr->rhs->column;
                    }
                }
                result.joins.push_back(std::move(jc));
            }
            if (!result.joins.empty()) {
                result.join = result.joins.front();
            }

            if (accept("where")) {
                result.where_expr = parse_expr();
                extract_simple_predicate(result.where_expr, result.where);
            }
            if (accept("group")) {
                expect("by");
                group_by(result);
            }
            if (accept("having")) {
                result.having_expr = parse_expr();
            }
        } else {
            if (result.all_columns || result.items.empty()) expected("FROM");
            result.has_from = false;
        }
        return result;
    }

    Select select() {
        Select result = select_core();
        while (accept("union")) {
            SetOp sop;
            sop.all = accept("all");
            expect("select");
            sop.right = std::make_shared<Select>(select_core());
            result.unions.push_back(std::move(sop));
        }
        if (accept("order")) {
            expect("by");
            parse_order_by_list(result.order_by);
        }
        result.limit = limit_clause();
        if (result.limit && accept("offset")) result.offset = row_count("OFFSET");
        return result;
    }

    Select with_locks(Select query) {
        if (!accept("for")) return query;
        RowLocks locks;
        locks.exclusive = !accept("share");
        if (locks.exclusive) expect("update");
        if (accept("of")) {
            do {
                locks.of.push_back(name());
            } while (accept(Kind::Comma));
        }
        locks.wait_ms = lock_wait();
        query.locks = std::move(locks);
        return query;
    }

    std::optional<std::int64_t> lock_wait() {
        if (accept("nowait")) return 0;
        if (!accept("wait")) return std::nullopt;
        const auto offset = current_.offset;
        const auto seconds = row_count("WAIT");
        if (seconds > max_wait_ms / 1000U) throw ParseError{offset, "WAIT is longer than 24 days"};
        return static_cast<std::int64_t>(seconds * 1000U);
    }

    // Milliseconds, or a text with a unit: '500ms', '5s' or '2min'
    std::int64_t duration() {
        const auto offset = current_.offset;
        std::size_t number = 0;
        std::size_t unit = 1;
        if (current_.kind == Kind::String) {
            const auto text = take().text;
            const auto [end, code] = std::from_chars(text.data(), text.data() + text.size(), number);
            const auto name = std::string_view(text).substr(static_cast<std::size_t>(end - text.data()));
            if (name == "s") unit = 1000U;
            else if (name == "min") unit = 60000U;
            else if (!name.empty() && name != "ms") number = max_wait_ms + 1U;
            if (code != std::errc{}) number = max_wait_ms + 1U;
        } else {
            number = row_count("lock_timeout");
        }
        if (number > max_wait_ms / unit) {
            throw ParseError{offset, "lock_timeout is a number of milliseconds, or a text such as '500ms', '5s' or '2min'"};
        }
        return static_cast<std::int64_t>(number * unit);
    }

    static constexpr std::size_t max_wait_ms = std::numeric_limits<std::int32_t>::max();

    std::vector<Assignment> assignments() {
        std::vector<Assignment> out;
        expect("set");
        do {
            auto column = name();
            expect(Kind::Equal, "'='");
            auto ex = parse_expr();
            Literal lit{};
            if (ex->kind == Expr::Kind::Literal) lit = ex->literal;
            out.push_back({std::move(column), std::move(lit), std::move(ex)});
        } while (accept(Kind::Comma));
        return out;
    }

    double percent() {
        const auto offset = current_.offset;
        const auto value = literal().value;
        const auto *whole = std::get_if<std::int64_t>(&value);
        const auto *real = std::get_if<double>(&value);
        const double number = whole != nullptr ? static_cast<double>(*whole) : real != nullptr ? *real : -1.0;
        if (!(number >= 0.0 && number <= 100.0)) throw ParseError{offset, "Expected a number from 0 to 100"};
        return number;
    }

    CreateQualityRule quality_rule(bool replace) {
        expect("rule");
        CreateQualityRule rule;
        rule.name = declared_name();
        rule.replace = replace;
        expect("on");
        rule.table = object_name();
        if (accept("unique")) {
            expect(Kind::Left, "'('");
            do {
                rule.columns.push_back(name());
            } while (accept(Kind::Comma));
            expect(Kind::Right, "')'");
        } else {
            expect("check");
            rule.condition = check_text();
        }
        if (accept("on")) {
            expect("failure");
            rule.refuse = accept("refuse");
            if (!rule.refuse) expect("warn");
        }
        if (accept("at")) {
            expect("least");
            rule.at_least = percent();
            expect("percent");
        }
        if (accept("every")) rule.every = check_string("an interval such as '1 day'");
        return rule;
    }

    DefineDomain data_domain(bool alter, bool replace) {
        expect("domain");
        DefineDomain out{alter ? name() : declared_name()};
        out.alter = alter;
        out.replace = replace;
        const auto part = [&](const char *word) { return accept(word); };
        const auto list = [&](const auto &one) {
            if (accept("none")) return;
            expect(Kind::Left, "'('");
            do {
                one();
            } while (accept(Kind::Comma));
            expect(Kind::Right, "')'");
        };
        for (bool any = false;; any = true) {
            const auto offset = current_.offset;
            const auto again = [&](bool there) {
                if (there) throw ParseError{offset, "Each part of a data domain can be there once"};
            };
            if (part("owner")) {
                again(out.owner.has_value());
                out.owner = name();
            } else if (part("purpose")) {
                again(out.purpose.has_value());
                out.purpose = check_string("the purpose in quotes");
            } else if (part("require")) {
                again(out.requirements.has_value());
                auto &wanted = out.requirements.emplace();
                list([&] {
                    if (accept("key")) wanted.key = true;
                    else if (accept("labels")) wanted.labels = true;
                    else if (accept("audit")) wanted.audit = true;
                    else if (accept("retention")) wanted.retention = true;
                    else if (accept("quality")) wanted.quality = percent();
                    else expected("KEY, QUALITY with a number, LABELS, AUDIT or RETENTION");
                });
            } else if (part("guard")) {
                again(out.guard.has_value());
                auto &guard = out.guard.emplace();
                list([&] {
                    if (accept("requirements")) guard.requirements = true;
                    else if (accept("drop")) guard.drops = true;
                    else if (accept("where")) guard.where = true;
                    else if (accept("rows")) guard.rows = positive(true);
                    else expected("REQUIREMENTS, DROP, WHERE or ROWS with a number");
                });
            } else if (any && (alter || out.owner)) {
                return out;
            } else {
                expected(alter ? "OWNER, PURPOSE, REQUIRE or GUARD" : "OWNER and a role");
            }
        }
    }

    std::shared_ptr<OnConflict> on_conflict() {
        auto out = std::make_shared<OnConflict>();
        expect("conflict");
        if (accept(Kind::Left)) {
            do {
                out->columns.push_back(name());
            } while (accept(Kind::Comma));
            expect(Kind::Right, "')'");
        }
        expect("do");
        if (accept("nothing")) return out;
        const auto offset = current_.offset;
        expect("update");
        if (out->columns.empty()) throw ParseError{offset, "ON CONFLICT DO UPDATE needs the columns of the key, as in ON CONFLICT (id)"};
        out->update = true;
        out->assignments = assignments();
        if (accept("where")) out->where = parse_expr();
        return out;
    }

    Merge merge() {
        expect("into");
        Merge out;
        out.table = object_name();
        out.alias = optional_alias(true);
        expect("using");
        out.source = std::make_shared<Select>();
        out.source->all_columns = true;
        from_source(out.source->table, out.source->table_alias, out.source->from_subquery);
        out.source_name = out.source->table_alias ? out.source->table_alias->text : out.source->table.text.substr(out.source->table.text.find('.') + 1U);
        expect("on");
        out.on = parse_expr();
        while (accept("when")) {
            auto &when = out.whens.emplace_back();
            when.matched = !accept("not");
            expect("matched");
            if (!when.matched && accept("by")) expect("target");
            if (accept("and")) when.condition = parse_expr();
            expect("then");
            if (accept("do")) {
                expect("nothing");
            } else if (when.matched && accept("delete")) {
                when.action = MergeAction::Delete;
            } else if (when.matched && accept("update")) {
                when.action = MergeAction::Update;
                when.assignments = assignments();
            } else if (!when.matched && accept("insert")) {
                when.action = MergeAction::Insert;
                if (accept(Kind::Left)) {
                    do {
                        when.columns.push_back(name());
                    } while (accept(Kind::Comma));
                    expect(Kind::Right, "')'");
                }
                expect("values");
                expect(Kind::Left, "'('");
                do {
                    when.values.push_back(parse_expr());
                } while (accept(Kind::Comma));
                expect(Kind::Right, "')'");
            } else {
                expected(when.matched ? "UPDATE, DELETE or DO NOTHING" : "INSERT or DO NOTHING");
            }
        }
        if (out.whens.empty()) expected("WHEN MATCHED or WHEN NOT MATCHED");
        return out;
    }

    Update update() {
        Update result{object_name(), {}, {}, {}};
        result.assignments = assignments();
        if (accept("where")) {
            result.where_expr = parse_expr();
            extract_simple_predicate(result.where_expr, result.where);
        }
        return result;
    }

    Insert insert() {
        expect("into");
        Insert result{object_name(), {}, {}, {}};
        if (accept(Kind::Left)) {
            do {
                result.columns.push_back(name());
            } while (accept(Kind::Comma));
            expect(Kind::Right, "')'");
        }
        if (accept("with")) {
            result.select_source = std::make_shared<Select>(with_select());
            return result;
        }
        if (accept("select")) {
            result.select_source = std::make_shared<Select>(select());
            return result;
        }
        expect("values");
        bool calculated = false;
        std::vector<std::vector<std::shared_ptr<Expr>>> rows; // Used from the first calculation on
        do {
            expect(Kind::Left, "'('");
            auto &row = result.rows.emplace_back();
            if (calculated) rows.emplace_back();
            do {
                auto expr = insert_value(row.emplace_back());
                if (!expr && !calculated) continue;
                if (!calculated) {
                    calculated = true;
                    for (const auto &before : result.rows) {
                        auto &values = rows.emplace_back();
                        for (const auto &value : before) values.push_back(literal_expr(value));
                    }
                    rows.back().pop_back();
                }
                rows.back().push_back(expr ? std::move(expr) : literal_expr(row.back()));
            } while (accept(Kind::Comma));
            expect(Kind::Right, "')'");
        } while (accept(Kind::Comma));
        if (calculated) {
            // The same as INSERT ... SELECT without FROM, one SELECT for each row.
            for (auto &values : rows) {
                Select one;
                one.has_from = false;
                for (auto &value : values) {
                    SelectItem item;
                    item.column = Name{"expr", value->offset};
                    item.expr = std::move(value);
                    one.items.push_back(std::move(item));
                }
                if (!result.select_source) result.select_source = std::make_shared<Select>(std::move(one));
                else result.select_source->unions.push_back({true, std::make_shared<Select>(std::move(one))});
            }
            result.rows.clear();
        }
        return result;
    }

    static std::shared_ptr<Expr> literal_expr(const Literal &value) {
        auto node = std::make_shared<Expr>();
        node->kind = Expr::Kind::Literal;
        node->offset = value.offset;
        node->literal = value;
        return node;
    }

    // Reads a plain value into out, or returns the calculation that stands there.
    std::shared_ptr<Expr> insert_value(Literal &out) {
        const auto start = current_.offset;
        const bool plain = current_.kind == Kind::String || current_.kind == Kind::Binary || current_.kind == Kind::Number ||
                           current_.kind == Kind::Plus || current_.kind == Kind::Minus ||
                           (current_.kind == Kind::Word &&
                            (current_.text == "null" || current_.text == "true" || current_.text == "false"));
        if (plain) {
            const bool sign = current_.kind == Kind::Plus || current_.kind == Kind::Minus;
            if (sign) (void)take();
            const bool simple = !sign || current_.kind == Kind::Number;
            lexer_.reset_at(start);
            current_ = lexer_.next();
            if (simple) {
                out = literal();
                if (current_.kind == Kind::Comma || current_.kind == Kind::Right) return nullptr;
                lexer_.reset_at(start);
                current_ = lexer_.next();
            }
        }
        return parse_expr();
    }

    // Of a routine, which can be a part of a package
    Name routine_name() {
        auto result = name();
        if (accept(Kind::Dot)) result.text += "." + name().text;
        return result;
    }

    CallRoutine call_routine(CallRoutine::Watch watch = CallRoutine::Watch::None) {
        CallRoutine result{routine_name(), {}, {}, watch};
        expect(Kind::Left, "'('");
        if (!accept(Kind::Right)) {
            do {
                const auto start = current_.offset;
                const auto kind = current_.kind;
                const bool number = kind == Kind::Number || kind == Kind::Minus || kind == Kind::Plus;
                if (number || kind == Kind::String || kind == Kind::Binary || (kind == Kind::Word && (current_.text == "null" || current_.text == "true" || current_.text == "false"))) {
                    try {
                        result.args.push_back(literal());
                        result.expressions.emplace_back();
                        if (current_.kind == Kind::Comma || current_.kind == Kind::Right) continue;
                        result.args.pop_back();
                        result.expressions.pop_back();
                    } catch (const ParseError &) {
                        if (!number || kind == Kind::Number) throw; // Else it is an expression such as -f(1)
                    }
                    move_to(start);
                }
                auto end = start;
                const auto status = script::skip_expression(lexer_.input(), end);
                if (!status.ok()) throw ParseError{start, status.message};
                result.args.push_back({{}, start});
                result.expressions.emplace_back(lexer_.input().substr(start, end - start));
                move_to(end);
            } while (accept(Kind::Comma));
            expect(Kind::Right, "')'");
        }
        return result;
    }

    // BEGIN ... END, without these words
    std::string script_body(std::size_t &first_line) {
        if (current_.kind != Kind::Word || current_.text != "begin") expected("BEGIN");
        const auto input = lexer_.input();
        const auto start = current_.offset + 5U;
        std::size_t end = 0, after = 0;
        const auto status = script::find_end(input, start, end, after);
        if (!status.ok()) throw ParseError{start, status.message};
        first_line = 1U + static_cast<std::size_t>(std::count(input.begin(), input.begin() + static_cast<std::ptrdiff_t>(start), '\n'));
        move_to(after);
        return std::string(input.substr(start, end - start));
    }

    RoutineSecurity security() {
        if (!accept("sql")) return RoutineSecurity::Invoker;
        expect("security");
        if (accept("definer")) return RoutineSecurity::Definer;
        expect("invoker");
        return RoutineSecurity::Invoker;
    }

    CreatePackage create_package(bool replace) {
        CreatePackage result{declared_name(), {}, {}, {}, 1U, replace};
        if (accept("language")) expect("ugaritscript");
        result.security = security();
        (void)accept("as");
        result.body = script_body(result.first_line);
        return result;
    }

    CreateJob create_job(bool replace) {
        CreateJob job{declared_name(), {}, {}, {}, replace};
        const auto text = [&](std::string_view what) {
            if (current_.kind != Kind::String || current_.text.empty()) expected(what);
            return take().text;
        };
        expect("schedule");
        expect("every");
        job.every = text("an interval in quotes");
        if (accept("starting")) {
            (void)accept("at");
            (void)accept("timestamp");
            job.first = text("a time in quotes");
        }
        expect("as");
        const auto start = current_.offset;
        const auto statement = start_statement();
        if (!std::holds_alternative<CallRoutine>(statement) && !std::holds_alternative<DoBlock>(statement)) throw ParseError{start, "A job does CALL or DO"};
        job.statement = std::string(lexer_.input().substr(start, current_.offset - start));
        job.statement.erase(job.statement.find_last_not_of(" \t\r\n;") + 1U);
        return job;
    }

    DoBlock do_block(CallRoutine::Watch watch = CallRoutine::Watch::None) {
        DoBlock block;
        block.watch = watch;
        if (accept("language")) expect("ugaritscript");
        block.body = script_body(block.first_line);
        return block;
    }

    // An expression of UgaritScript, as it is written
    std::string script_expression() {
        const auto start = current_.offset;
        auto end = start;
        const auto status = script::skip_expression(lexer_.input(), end);
        if (!status.ok()) throw ParseError{start, status.message};
        move_to(end);
        return std::string(lexer_.input().substr(start, end - start));
    }

    std::size_t counted(std::string_view what) {
        const auto start = current_.offset;
        const auto value = current_.kind == Kind::Number ? literal().value : Value{};
        const auto *number = std::get_if<std::int64_t>(&value);
        if (number == nullptr || *number < 1) throw ParseError{start, "Expected " + std::string(what)};
        return static_cast<std::size_t>(*number);
    }

    Statement debug_command() {
        using Do = DebugCommand::Kind;
        DebugCommand out;
        if (accept("start")) {
            out.kind = Do::Start;
            const auto input = lexer_.input();
            const auto start = current_.offset;
            (void)watched(CallRoutine::Watch::None);
            // The lines keep their numbers.
            for (const char c : input.substr(0, start)) out.text += c == '\n' ? '\n' : ' ';
            out.text += input.substr(start, current_.offset - start);
        } else if (accept("step")) {
            out.kind = accept("over") ? Do::Over : accept("out") ? Do::Out : Do::Into;
            if (out.kind == Do::Into) (void)accept("into");
        } else if (accept("continue")) {
            out.kind = Do::Continue;
        } else if (accept("show")) {
            out.kind = Do::Show;
        } else if (accept("end")) {
            out.kind = Do::End;
        } else if (accept("print")) {
            out.kind = Do::Print;
            out.text = script_expression();
        } else if (accept("set")) {
            out.kind = Do::Set;
            const auto input = lexer_.input();
            const auto start = current_.offset;
            const auto sign = input.find(":=", start);
            if (sign == std::string_view::npos) throw ParseError{start, "Expected DEBUG SET variable := value"};
            out.target = std::string(input.substr(start, sign - start));
            move_to(sign + 2U);
            out.text = script_expression();
        } else if (accept("break")) {
            if (accept("list")) {
                out.kind = Do::BreakList;
            } else if (accept("drop")) {
                out.kind = Do::BreakDrop;
                if (!accept("all")) out.number = counted("the number of a breakpoint or ALL");
            } else {
                expect("at");
                out.kind = Do::BreakAt;
                out.number = counted("the number of a line");
                if (accept("in")) out.routine = accept("do") ? "DO" : routine_name().text;
                if (accept("when")) out.text = script_expression();
            }
        } else {
            expected("CALL, DO, START, STEP, CONTINUE, SHOW, PRINT, SET, BREAK or END");
        }
        return out;
    }

    // Behind PROFILE and DEBUG
    Statement watched(CallRoutine::Watch watch) {
        if (accept("do")) return do_block(watch);
        expect("call");
        return call_routine(watch);
    }

    std::optional<SetScriptLimit::Limit> script_limit() {
        if (accept("script_max_steps")) return SetScriptLimit::Limit::Steps;
        if (accept("script_max_iterations")) return SetScriptLimit::Limit::Iterations;
        return std::nullopt;
    }

    RoutineSignature routine(RoutineKind kind, bool replace = false) {
        RoutineSignature result{kind, declared_name(), {}, {}, RoutineSecurity::Invoker, {}, {}, replace};
        expect(Kind::Left, "'('");
        if (!accept(Kind::Right)) {
            std::unordered_set<std::string> seen;
            do {
                ParameterMode mode = ParameterMode::In;
                if (accept("out")) mode = ParameterMode::Out;
                else if (accept("inout")) mode = ParameterMode::InOut;
                else (void)accept("in");
                auto parameter = declared_name();
                if (!seen.insert(parameter.text).second) {
                    throw ParseError{parameter.offset, "Duplicate parameter " + parameter.text};
                }
                result.parameters.push_back({std::move(parameter), mode, routine_type()});
                if (accept("default")) {
                    const auto start = current_.offset;
                    auto end = start;
                    const auto status = script::skip_expression(lexer_.input(), end);
                    if (!status.ok()) throw ParseError{start, status.message};
                    result.parameters.back().default_value = std::string(lexer_.input().substr(start, end - start));
                    move_to(end);
                }
            } while (accept(Kind::Comma));
            expect(Kind::Right, "')'");
        }
        if (kind == RoutineKind::Function) {
            expect("returns");
            result.returns = routine_type();
        }
        expect("language");
        if (accept("python")) result.language = script::Language::Python;
        else expect("ugaritscript");
        result.security = security();
        if (result.language == script::Language::Python) {
            if (current_.kind != Kind::Word || current_.text != "as") expected("AS");
            auto end = current_.offset + 2U;
            const auto status = script::read_text(lexer_.input(), end, result.body, result.first_line);
            if (!status.ok()) throw ParseError{current_.offset, status.message};
            if (result.body.find_first_not_of(" \t\r\n") == std::string::npos) throw ParseError{current_.offset, "There is no Python between the quotes"};
            move_to(end);
        } else if (accept("as") || (current_.kind == Kind::Word && current_.text == "begin")) result.body = script_body(result.first_line);
        return result;
    }

    Lexer lexer_;
    Token current_;
    std::map<std::size_t, BareTableName> *bare_names_;
    std::vector<std::string> cte_names_; // In scope
    std::size_t expr_depth_ = 0;
    std::size_t select_depth_ = 0;
    std::uint32_t tallest_expr_ = 0;    // In the innermost open subquery
    std::uint32_t subquery_height_ = 0; // Of the subquery parsed last
};

} // namespace

std::string quoted_name(std::string_view name) {
    std::string out = "\"";
    for (const char c : name) out += c == '"' ? std::string("\"\"") : std::string(1U, c);
    return out + '"';
}

namespace {

// Calls found with the places of the name in the text, which are not names of functions.
void find_name(std::string_view text, std::string_view name, const std::function<void(std::size_t, std::size_t)> &found) {
    Lexer lexer(text);
    try {
        for (auto token = lexer.next(); token.kind != Kind::End;) {
            auto next = lexer.next();
            const bool word = token.kind == Kind::Word;
            if ((word || token.kind == Kind::Identifier) && token.text == name && (!word || next.kind != Kind::Left)) {
                auto end = token.offset + token.text.size();
                if (!word) {
                    for (end = token.offset + 1U; text[end] != '"' || (end + 1U < text.size() && text[end + 1U] == '"'); ++end) end += text[end] == '"' ? 1U : 0U;
                    ++end;
                }
                found(token.offset, end);
            }
            token = std::move(next);
        }
    } catch (const ParseError &) { // It was accepted once, so this is the text of something that no longer runs.
    }
}

} // namespace

bool mentions(std::string_view text, std::string_view name) {
    bool out = false;
    find_name(text, name, [&](std::size_t, std::size_t) { out = true; });
    return out;
}

std::string rename_column(std::string_view text, std::string_view column, std::string_view new_name) {
    std::string out;
    std::size_t done = 0;
    find_name(text, column, [&](std::size_t start, std::size_t end) {
        out += std::string(text.substr(done, start - done)) + quoted_name(new_name);
        done = end;
    });
    return out + std::string(text.substr(done));
}

Status parse(std::string_view input, Statement &out, std::map<std::size_t, BareTableName> *bare_names) {
    constexpr std::size_t max_statement_bytes = 1024U * 1024U;
    if (input.size() > max_statement_bytes) {
        return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE, "SQL statement exceeds 1 MiB");
    }
    if (const auto nul = input.find('\0'); nul != std::string_view::npos) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "SQL at byte " + std::to_string(nul) + ": NUL is not allowed");
    }
    try {
        out = Parser(input, bare_names).statement();
    } catch (const ParseError &error) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "SQL at byte " + std::to_string(error.offset) + ": " + error.message);
    }
    return Status::Ok();
}

} // namespace ugarit::dbms::sql
