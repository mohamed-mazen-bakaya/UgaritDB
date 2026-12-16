#include "ugarit/dbms/sql.hpp"

#include <charconv>
#include <cmath>
#include <unordered_set>
#include <utility>

namespace ugarit::dbms::sql {
namespace {

using framework::ColumnType;
using framework::Status;
using framework::StatusDetail;

enum class Kind { End, Word, Identifier, String, Number, Left, Right, Comma, Star, Equal, Semicolon };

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
        case ';': return {Kind::Semicolon, start, {}};
        case '\'': return quoted(c, Kind::String, start);
        case '"': return quoted(c, Kind::Identifier, start);
        default: break;
        }
        if (name_start(c)) {
            while (name_start(peek()) || digit(peek())) ++pos_;
            std::string word(input_.substr(start, pos_ - start));
            for (char &letter : word) {
                if (letter >= 'A' && letter <= 'Z') letter = static_cast<char>(letter + ('a' - 'A'));
            }
            return {Kind::Word, start, std::move(word)};
        }
        if (digit(c) || c == '+' || c == '-' || c == '.') return number(start);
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

    Token number(std::size_t start) {
        pos_ = start;
        if (peek() == '+' || peek() == '-') ++pos_;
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
    explicit Parser(std::string_view input) : lexer_(input), current_(lexer_.next()) {}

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

    RoutineType routine_type() {
        if (!accept("table")) return type();

        TableType table;
        std::unordered_set<std::string> seen;
        expect(Kind::Left, "'('");
        do {
            auto column = declared_name();
            if (!seen.insert(column.text).second) {
                throw ParseError{column.offset, "Duplicate table type column " + column.text};
            }
            framework::ColumnDef definition{std::move(column.text), type()};
            if (accept("not")) {
                expect("null");
                definition.nullable = false;
            }
            table.columns.push_back(std::move(definition));
        } while (accept(Kind::Comma));
        expect(Kind::Right, "')'");
        return table;
    }

    Literal literal() {
        const auto offset = current_.offset;
        if (accept("null")) return {std::monostate{}, offset};
        if (accept("true")) return {true, offset};
        if (accept("false")) return {false, offset};
        if (current_.kind == Kind::String) return {take().text, offset};
        if (current_.kind != Kind::Number) expected("a literal");

        const auto token = take();
        std::string_view number(token.text);
        if (number.starts_with('+')) number.remove_prefix(1);
        const auto *const end = number.data() + number.size();
        if (number.find_first_of(".eE") == std::string_view::npos) {
            std::int64_t value = 0;
            const auto [last, error] = std::from_chars(number.data(), end, value);
            if (last == end && error == std::errc{}) return {value, offset};
            throw ParseError{offset, "Integer literal is outside BIGINT range"};
        }
        double value = 0;
        const auto [last, error] = std::from_chars(number.data(), end, value);
        if (last == end && error == std::errc{} && std::isfinite(value)) return {value, offset};
        throw ParseError{offset, "Numeric literal is outside DOUBLE range"};
    }

    Statement start_statement() {
        if (accept("grant")) return change_grant(false);
        if (accept("revoke")) return change_grant(true);
        if (accept("select")) return select();
        if (accept("insert")) return insert();
        if (accept("update")) return update();
        if (accept("delete")) {
            expect("from");
            auto table = name();
            return Delete{std::move(table), where_clause(), limit_clause()};
        }
        if (accept("drop")) {
            if (accept("user")) return DropUser{name()};
            if (accept("role")) return DropRole{name()};
            if (accept("procedure")) return DropRoutine{RoutineKind::Procedure, name()};
            if (accept("function")) return DropRoutine{RoutineKind::Function, name()};
            if (accept("index")) {
                auto index = name();
                expect("on");
                return DropIndex{std::move(index), name()};
            }
            expect("table");
            return DropTable{name()};
        }
        if (accept("create")) {
            if (accept("user")) {
                auto user = declared_name();
                const bool admin = accept("as");
                if (admin) expect("admin");
                return CreateUser{std::move(user), admin};
            }
            if (accept("role")) return CreateRole{declared_name()};
            if (accept("procedure")) return routine(RoutineKind::Procedure);
            if (accept("function")) return routine(RoutineKind::Function);
            const bool unique = accept("unique");
            if (unique || accept("index")) {
                if (unique) expect("index");
                auto index = declared_name();
                expect("on");
                auto table = name();
                expect(Kind::Left, "'('");
                auto column = name();
                expect(Kind::Right, "')'");
                return CreateIndex{std::move(index), std::move(table), std::move(column), unique};
            }
            (void)accept("row");
            expect("table");
            return create_table();
        }
        if (accept("alter")) {
            expect("user");
            auto user = name();
            expect("password");
            return AlterUserPassword{std::move(user)};
        }
        expected("CREATE, ALTER, DROP, SELECT, INSERT, UPDATE, DELETE, GRANT, or REVOKE");
    }

    std::uint8_t table_privilege() {
        if (accept("select")) return static_cast<std::uint8_t>(TablePrivilege::Select);
        if (accept("insert")) return static_cast<std::uint8_t>(TablePrivilege::Insert);
        if (accept("update")) return static_cast<std::uint8_t>(TablePrivilege::Update);
        if (accept("delete")) return static_cast<std::uint8_t>(TablePrivilege::Delete);
        return 0;
    }

    Statement change_grant(bool revoke) {
        const bool membership = accept("role");
        auto privileges = membership ? std::uint8_t{0} : table_privilege();
        if (privileges == 0) {
            auto role = name();
            expect(revoke ? "from" : "to");
            return ChangeMembership{std::move(role), name(), revoke};
        }
        while (accept(Kind::Comma)) {
            const auto privilege = table_privilege();
            if (privilege == 0) expected("SELECT, INSERT, UPDATE, or DELETE");
            privileges = static_cast<std::uint8_t>(privileges | privilege);
        }
        expect("on");
        (void)accept("table");
        auto table = name();
        expect(revoke ? "from" : "to");
        return ChangeTablePrivileges{std::move(table), name(), privileges, revoke};
    }

    CreateTable create_table() {
        CreateTable result{declared_name(), {}};
        expect(Kind::Left, "'('");
        std::unordered_set<std::string> seen;
        bool have_primary_key = false;
        do {
            auto column = declared_name();
            if (!seen.insert(column.text).second) {
                throw ParseError{column.offset, "Duplicate column " + column.text};
            }
            framework::ColumnDef definition{std::move(column.text), type()};
            if (accept("not")) {
                expect("null");
                definition.nullable = false;
            }
            if (accept("primary")) {
                expect("key");
                if (have_primary_key) throw ParseError{column.offset, "Multiple primary keys"};
                have_primary_key = true;
                definition.primary_key = true;
                definition.nullable = false;
            }
            result.columns.push_back(std::move(definition));
        } while (accept(Kind::Comma));
        expect(Kind::Right, "')'");
        return result;
    }

    std::optional<Predicate> where_clause() {
        if (!accept("where")) return std::nullopt;
        auto column = name();
        if (accept(Kind::Equal)) {
            return Predicate{std::move(column), PredicateOp::Equal, literal()};
        }
        expect("is");
        const bool negated = accept("not");
        expect("null");
        return Predicate{std::move(column), negated ? PredicateOp::IsNotNull : PredicateOp::IsNull, {}};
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

    Select select() {
        Select result;
        result.all_columns = accept(Kind::Star);
        if (!result.all_columns) {
            do {
                result.columns.push_back(name());
            } while (accept(Kind::Comma));
        }
        expect("from");
        result.table = name();
        result.where = where_clause();
        result.limit = limit_clause();
        if (result.limit && accept("offset")) result.offset = row_count("OFFSET");
        return result;
    }

    Update update() {
        Update result{name(), {}, {}};
        expect("set");
        do {
            auto column = name();
            expect(Kind::Equal, "'='");
            result.assignments.push_back({std::move(column), literal()});
        } while (accept(Kind::Comma));
        result.where = where_clause();
        return result;
    }

    Insert insert() {
        expect("into");
        Insert result{name(), {}, {}};
        if (accept(Kind::Left)) {
            do {
                result.columns.push_back(name());
            } while (accept(Kind::Comma));
            expect(Kind::Right, "')'");
        }
        expect("values");
        do {
            expect(Kind::Left, "'('");
            auto &row = result.rows.emplace_back();
            do {
                row.push_back(literal());
            } while (accept(Kind::Comma));
            expect(Kind::Right, "')'");
        } while (accept(Kind::Comma));
        return result;
    }

    RoutineSignature routine(RoutineKind kind) {
        RoutineSignature result{kind, declared_name(), {}, {}};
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
            } while (accept(Kind::Comma));
            expect(Kind::Right, "')'");
        }
        if (kind == RoutineKind::Function) {
            expect("returns");
            result.returns = routine_type();
        }
        expect("language");
        expect("ugaritscript");
        return result;
    }

    Lexer lexer_;
    Token current_;
};

} // namespace

Status parse(std::string_view input, Statement &out) {
    constexpr std::size_t max_statement_bytes = 1024U * 1024U;
    if (input.size() > max_statement_bytes) {
        return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE, "SQL statement exceeds 1 MiB");
    }
    if (const auto nul = input.find('\0'); nul != std::string_view::npos) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "SQL at byte " + std::to_string(nul) + ": NUL is not allowed");
    }
    try {
        out = Parser(input).statement();
    } catch (const ParseError &error) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "SQL at byte " + std::to_string(error.offset) + ": " + error.message);
    }
    return Status::Ok();
}

} // namespace ugarit::dbms::sql
