#include "ugarit/dbms/ugaritscript.hpp"
#include "ugarit/dbms/database.hpp"
#include "checked_arithmetic.hpp"
#include "recursion_guard.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <unordered_map>
#include <utility>

namespace ugarit::dbms {
namespace {

using framework::ColumnType;
using framework::Status;
using framework::StatusDetail;
using sql::ParameterMode;
using sql::QueryResult;
using sql::RoutineKind;
using sql::RoutineSignature;
using sql::RoutineType;
using sql::TableType;
using sql::Value;

Status make_error(ugarit_status_t code, std::string message) {
    return Status::Error(code, StatusDetail::NONE, std::move(message));
}

bool ascii_digit(char c) { return c >= '0' && c <= '9'; }
bool ascii_alpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
bool ascii_space(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'; }

std::string lower_ascii(std::string_view sv) {
    std::string out(sv);
    for (char &c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
    }
    return out;
}

std::string upper_ascii(std::string_view sv) {
    std::string out(sv);
    for (char &c : out) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - ('a' - 'A'));
    }
    return out;
}

std::string format_sql_literal(const Value &val) {
    if (std::holds_alternative<std::monostate>(val)) return "NULL";
    if (const auto *b = std::get_if<bool>(&val)) return *b ? "TRUE" : "FALSE";
    if (const auto *i = std::get_if<std::int64_t>(&val)) return std::to_string(*i);
    if (const auto *d = std::get_if<double>(&val)) {
        char buf[64]{};
        auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), *d);
        if (ec == std::errc{}) return std::string(buf, static_cast<std::size_t>(ptr - buf));
        return std::to_string(*d);
    }
    if (const auto *s = std::get_if<std::string>(&val)) {
        std::string out = "'";
        for (char c : *s) {
            if (c == '\'') out += "''";
            else out.push_back(c);
        }
        out.push_back('\'');
        return out;
    }
    return "NULL";
}

bool match_sql_like(std::string_view text, std::string_view pat) {
    const std::size_t n = text.size();
    const std::size_t m = pat.size();
    std::vector<bool> prev(n + 1U, false);
    std::vector<bool> curr(n + 1U, false);
    prev[0] = true;
    for (std::size_t j = 1; j <= m; ++j) {
        std::fill(curr.begin(), curr.end(), false);
        const char pc = pat[j - 1U];
        if (pc == '%') {
            curr[0] = prev[0];
            for (std::size_t i = 1; i <= n; ++i) {
                curr[i] = prev[i] || curr[i - 1U];
            }
        } else {
            for (std::size_t i = 1; i <= n; ++i) {
                if (prev[i - 1U] && (pc == '_' || pc == text[i - 1U])) {
                    curr[i] = true;
                }
            }
        }
        std::swap(prev, curr);
    }
    return prev[n];
}

std::string format_utc_now(bool date_only) {
    const auto now = std::chrono::system_clock::now();
    const std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tm_utc{};
#ifdef _WIN32
    gmtime_s(&tm_utc, &tt);
#else
    gmtime_r(&tt, &tm_utc);
#endif
    char buf[80]{};
    if (date_only) {
        std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d",
                      tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday);
    } else {
        std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d",
                      tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                      tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);
    }
    return std::string(buf);
}

enum class TokKind {
    End, Word, Ident, String, Number,
    LParen, RParen, Comma, Semi, Colon, Assign, Dot, DotDot,
    Plus, Minus, Star, Slash, Percent, Concat,
    Eq, Ne, Lt, Le, Gt, Ge
};

struct Tok {
    TokKind kind = TokKind::End;
    std::size_t offset = 0;
    std::size_t end_offset = 0;
    std::string text;
};

struct ScriptError : std::runtime_error {
    ugarit_status_t code;
    bool catchable;
    ScriptError(ugarit_status_t c, std::string msg, bool is_catchable = true)
        : std::runtime_error(std::move(msg)), code(c), catchable(is_catchable) {}
};

struct LoopBreak {};
struct LoopContinue {};

class ScriptLexer {
public:
    explicit ScriptLexer(std::string_view input) : input_(input) {}

    std::string_view input() const noexcept { return input_; }

    Tok next() {
        skip_trivia();
        const std::size_t start = pos_;
        if (pos_ >= input_.size()) return {TokKind::End, start, start, {}};
        const char c = input_[pos_++];
        switch (c) {
        case '(': return {TokKind::LParen, start, pos_, "("};
        case ')': return {TokKind::RParen, start, pos_, ")"};
        case ',': return {TokKind::Comma, start, pos_, ","};
        case ';': return {TokKind::Semi, start, pos_, ";"};
        case '+': return {TokKind::Plus, start, pos_, "+"};
        case '-': return {TokKind::Minus, start, pos_, "-"};
        case '*': return {TokKind::Star, start, pos_, "*"};
        case '/': return {TokKind::Slash, start, pos_, "/"};
        case '%': return {TokKind::Percent, start, pos_, "%"};
        case '=': return {TokKind::Eq, start, pos_, "="};
        case ':':
            if (peek() == '=') { ++pos_; return {TokKind::Assign, start, pos_, ":="}; }
            return {TokKind::Colon, start, pos_, ":"};
        case '.':
            if (peek() == '.') { ++pos_; return {TokKind::DotDot, start, pos_, ".."}; }
            return {TokKind::Dot, start, pos_, "."};
        case '|':
            if (peek() == '|') { ++pos_; return {TokKind::Concat, start, pos_, "||"}; }
            throw ScriptError(UGARIT_ERR_INVALID_ARG, "Unexpected '|' in UgaritScript", false);
        case '<':
            if (peek() == '=') { ++pos_; return {TokKind::Le, start, pos_, "<="}; }
            if (peek() == '>') { ++pos_; return {TokKind::Ne, start, pos_, "<>"}; }
            return {TokKind::Lt, start, pos_, "<"};
        case '>':
            if (peek() == '=') { ++pos_; return {TokKind::Ge, start, pos_, ">="}; }
            return {TokKind::Gt, start, pos_, ">"};
        case '!':
            if (peek() == '=') { ++pos_; return {TokKind::Ne, start, pos_, "!="}; }
            throw ScriptError(UGARIT_ERR_INVALID_ARG, "Unexpected '!' in UgaritScript", false);
        case '\'': return read_quoted('\'', TokKind::String, start);
        case '"': return read_quoted('"', TokKind::Ident, start);
        default: break;
        }
        if (ascii_alpha(c)) {
            while (pos_ < input_.size() && (ascii_alpha(input_[pos_]) || ascii_digit(input_[pos_]))) ++pos_;
            return {TokKind::Word, start, pos_, lower_ascii(input_.substr(start, pos_ - start))};
        }
        if (ascii_digit(c)) {
            while (pos_ < input_.size() && ascii_digit(input_[pos_])) ++pos_;
            if (peek() == '.' && pos_ + 1 < input_.size() && ascii_digit(input_[pos_ + 1])) {
                ++pos_;
                while (pos_ < input_.size() && ascii_digit(input_[pos_])) ++pos_;
            }
            if (peek() == 'e' || peek() == 'E') {
                ++pos_;
                if (peek() == '+' || peek() == '-') ++pos_;
                const std::size_t exp_start = pos_;
                while (pos_ < input_.size() && ascii_digit(input_[pos_])) ++pos_;
                if (pos_ == exp_start) throw ScriptError(UGARIT_ERR_INVALID_ARG, "Invalid exponent in number", false);
            }
            return {TokKind::Number, start, pos_, std::string(input_.substr(start, pos_ - start))};
        }
        throw ScriptError(UGARIT_ERR_INVALID_ARG, "Unexpected character in UgaritScript", false);
    }

    void reset_at(std::size_t p) noexcept { pos_ = p; }

private:
    char peek() const noexcept { return pos_ < input_.size() ? input_[pos_] : '\0'; }

    void skip_trivia() {
        while (pos_ < input_.size()) {
            if (ascii_space(input_[pos_])) {
                ++pos_;
            } else if (input_.substr(pos_).starts_with("--")) {
                pos_ = input_.find_first_of("\r\n", pos_ + 2);
                if (pos_ == std::string_view::npos) pos_ = input_.size();
            } else if (input_.substr(pos_).starts_with("/*")) {
                const auto end = input_.find("*/", pos_ + 2);
                if (end == std::string_view::npos) throw ScriptError(UGARIT_ERR_INVALID_ARG, "Unterminated comment", false);
                pos_ = end + 2;
            } else {
                break;
            }
        }
    }

    Tok read_quoted(char q, TokKind kind, std::size_t start) {
        std::string out;
        while (pos_ < input_.size()) {
            const char c = input_[pos_++];
            if (c == q) {
                if (peek() == q) {
                    out.push_back(q);
                    ++pos_;
                } else {
                    return {kind, start, pos_, std::move(out)};
                }
            } else {
                out.push_back(c);
            }
        }
        throw ScriptError(UGARIT_ERR_INVALID_ARG, "Unterminated literal in UgaritScript", false);
    }

    std::string_view input_;
    std::size_t pos_ = 0;
};

struct Expr {
    enum class Op {
        Literal, Var, FieldAccess, Neg, Not,
        Add, Sub, Mul, Div, Mod, Concat,
        Eq, Ne, Lt, Le, Gt, Ge, Like, NotLike,
        IsNull, IsNotNull, And, Or, Cast,
        CallFunc, Case, TableFunc
    };
    Op op = Op::Literal;
    Value literal{};
    std::string name;
    std::string field;
    ColumnType cast_type = ColumnType::INT64;
    std::shared_ptr<Expr> lhs;
    std::shared_ptr<Expr> rhs;
    std::vector<std::shared_ptr<Expr>> args;
    std::vector<std::pair<std::shared_ptr<Expr>, std::shared_ptr<Expr>>> case_whens;
    std::shared_ptr<Expr> case_else;
    std::size_t height = 1;
};

struct VarSlot {
    bool is_table = false;
    ColumnType scalar_type = ColumnType::INT64;
    TableType table_type{};
    Value scalar_val{};
    QueryResult table_val{};
};

struct Stmt;
using StmtPtr = std::shared_ptr<Stmt>;

struct Stmt {
    enum class Kind {
        DeclareVar, DeclareHandler, AssignScalar, AssignSelect,
        ExecSql, SelectInto, If, While, For, ForCursor, Break, Continue,
        Call, Signal, Return, Block
    };
    Kind kind = Kind::ExecSql;
    std::string name;
    RoutineType decl_type{ColumnType::INT64};
    std::shared_ptr<Expr> expr;
    std::shared_ptr<Expr> expr2;
    std::string raw_sql;
    std::vector<std::string> into_vars;
    std::vector<std::pair<std::shared_ptr<Expr>, std::vector<StmtPtr>>> branches;
    std::vector<StmtPtr> body;
    std::vector<std::shared_ptr<Expr>> args;
    std::vector<std::string> arg_var_names;
    std::string sqlstate;
};

class ScriptParser {
public:
    explicit ScriptParser(std::string_view input) : lexer_(input), cur_(lexer_.next()) {}

    std::vector<StmtPtr> parse_block_until_end(bool top_level) {
        std::vector<StmtPtr> stmts;
        while (cur_.kind != TokKind::End) {
            if (!top_level && (is_word("end") || is_word("elseif") || is_word("else"))) break;
            stmts.push_back(parse_stmt());
        }
        return stmts;
    }

private:
    Tok take() {
        Tok t = std::move(cur_);
        cur_ = lexer_.next();
        return t;
    }

    bool is_word(std::string_view w) const { return cur_.kind == TokKind::Word && cur_.text == w; }

    bool accept(TokKind k) {
        if (cur_.kind != k) return false;
        (void)take();
        return true;
    }

    bool accept_word(std::string_view w) {
        if (!is_word(w)) return false;
        (void)take();
        return true;
    }

    void expect(TokKind k, const char *msg) {
        if (!accept(k)) throw ScriptError(UGARIT_ERR_INVALID_ARG, std::string("Expected ") + msg, false);
    }

    void expect_word(std::string_view w) {
        if (!accept_word(w)) throw ScriptError(UGARIT_ERR_INVALID_ARG, "Expected '" + std::string(w) + "'", false);
    }

    std::string parse_ident() {
        if (cur_.kind == TokKind::Word || cur_.kind == TokKind::Ident) return take().text;
        throw ScriptError(UGARIT_ERR_INVALID_ARG, "Expected identifier in UgaritScript", false);
    }

    ColumnType parse_scalar_type() {
        if (accept_word("bigint") || accept_word("int64") || accept_word("integer") || accept_word("int")) return ColumnType::INT64;
        if (accept_word("double") || accept_word("float")) { (void)accept_word("precision"); return ColumnType::DOUBLE; }
        if (accept_word("text") || accept_word("varchar") || accept_word("string")) return ColumnType::TEXT;
        if (accept_word("blob")) return ColumnType::BLOB;
        if (accept_word("boolean") || accept_word("bool")) return ColumnType::BOOL;
        throw ScriptError(UGARIT_ERR_INVALID_ARG, "Expected scalar type in UgaritScript", false);
    }

    RoutineType parse_routine_type() {
        if (accept_word("table")) {
            TableType tt;
            expect(TokKind::LParen, "'('");
            do {
                auto cname = parse_ident();
                auto ctype = parse_scalar_type();
                bool nullable = true;
                if (accept_word("not")) { expect_word("null"); nullable = false; }
                tt.columns.push_back({std::move(cname), ctype, nullable, false});
            } while (accept(TokKind::Comma));
            expect(TokKind::RParen, "')'");
            return tt;
        }
        return parse_scalar_type();
    }

    std::string capture_raw_until_semi() {
        const std::size_t start = cur_.offset;
        while (cur_.kind != TokKind::End && cur_.kind != TokKind::Semi) {
            (void)take();
        }
        if (cur_.kind != TokKind::Semi) {
            throw ScriptError(UGARIT_ERR_INVALID_ARG, "Expected ';' after SQL statement in UgaritScript", false);
        }
        const std::size_t end = cur_.offset;
        (void)take();
        return std::string(lexer_.input().substr(start, end - start));
    }

    std::string capture_raw_until_do() {
        const std::size_t start = cur_.offset;
        while (cur_.kind != TokKind::End && !is_word("do")) {
            (void)take();
        }
        if (!is_word("do")) {
            throw ScriptError(UGARIT_ERR_INVALID_ARG, "Expected 'DO' in FOR cursor loop", false);
        }
        const std::size_t end = cur_.offset;
        (void)take();
        return std::string(lexer_.input().substr(start, end - start));
    }

    StmtPtr parse_select_or_into() {
        const std::size_t sql_start = cur_.offset;
        int paren_depth = 0;
        std::optional<std::size_t> into_start;
        std::optional<std::size_t> into_end;
        std::vector<std::string> into_vars;

        while (cur_.kind != TokKind::End && cur_.kind != TokKind::Semi) {
            if (cur_.kind == TokKind::LParen) {
                ++paren_depth;
                (void)take();
                continue;
            }
            if (cur_.kind == TokKind::RParen) {
                if (paren_depth > 0) --paren_depth;
                (void)take();
                continue;
            }
            if (paren_depth == 0 && is_word("into") && !into_start) {
                into_start = cur_.offset;
                (void)take();
                do {
                    (void)accept(TokKind::Colon);
                    into_vars.push_back(parse_ident());
                } while (accept(TokKind::Comma));
                into_end = cur_.offset;
                continue;
            }
            (void)take();
        }
        if (cur_.kind != TokKind::Semi) {
            throw ScriptError(UGARIT_ERR_INVALID_ARG, "Expected ';' after SELECT statement in UgaritScript", false);
        }
        const std::size_t sql_end = cur_.offset;
        (void)take();

        auto s = std::make_shared<Stmt>();
        if (into_start) {
            s->kind = Stmt::Kind::SelectInto;
            s->into_vars = std::move(into_vars);
            const std::string_view full = lexer_.input();
            s->raw_sql = std::string(full.substr(sql_start, *into_start - sql_start)) + " " +
                         std::string(full.substr(*into_end, sql_end - *into_end));
        } else {
            s->kind = Stmt::Kind::ExecSql;
            s->raw_sql = std::string(lexer_.input().substr(sql_start, sql_end - sql_start));
        }
        return s;
    }

    StmtPtr parse_stmt() {
        const auto nesting = enter();
        if (accept_word("declare")) {
            if (accept_word("exit")) {
                expect_word("handler");
                expect_word("for");
                expect_word("sqlexception");
                auto s = std::make_shared<Stmt>();
                s->kind = Stmt::Kind::DeclareHandler;
                if (accept_word("begin")) {
                    s->body = parse_block_until_end(false);
                    expect_word("end");
                    (void)accept(TokKind::Semi);
                } else {
                    s->body.push_back(parse_stmt());
                }
                return s;
            }
            auto s = std::make_shared<Stmt>();
            s->kind = Stmt::Kind::DeclareVar;
            s->name = parse_ident();
            s->decl_type = parse_routine_type();
            if (accept(TokKind::Assign)) {
                s->expr = parse_expr();
            }
            expect(TokKind::Semi, "';'");
            return s;
        }
        if (accept_word("begin")) {
            auto s = std::make_shared<Stmt>();
            s->kind = Stmt::Kind::Block;
            s->body = parse_block_until_end(false);
            expect_word("end");
            (void)accept(TokKind::Semi);
            return s;
        }
        if (accept_word("if")) {
            auto s = std::make_shared<Stmt>();
            s->kind = Stmt::Kind::If;
            auto cond = parse_expr();
            expect_word("then");
            s->branches.push_back({std::move(cond), parse_block_until_end(false)});
            while (accept_word("elseif")) {
                auto econd = parse_expr();
                expect_word("then");
                s->branches.push_back({std::move(econd), parse_block_until_end(false)});
            }
            if (accept_word("else")) {
                s->body = parse_block_until_end(false);
            }
            expect_word("end");
            expect_word("if");
            expect(TokKind::Semi, "';'");
            return s;
        }
        if (accept_word("while")) {
            auto s = std::make_shared<Stmt>();
            s->kind = Stmt::Kind::While;
            s->expr = parse_expr();
            expect_word("do");
            s->body = parse_block_until_end(false);
            expect_word("end");
            expect_word("while");
            expect(TokKind::Semi, "';'");
            return s;
        }
        if (accept_word("for")) {
            auto s = std::make_shared<Stmt>();
            s->name = parse_ident();
            if (accept_word("as")) {
                s->kind = Stmt::Kind::ForCursor;
                s->raw_sql = capture_raw_until_do();
                s->body = parse_block_until_end(false);
                expect_word("end");
                expect_word("for");
                expect(TokKind::Semi, "';'");
                return s;
            }
            s->kind = Stmt::Kind::For;
            expect_word("in");
            s->expr = parse_expr();
            expect(TokKind::DotDot, "'..'");
            s->expr2 = parse_expr();
            expect_word("do");
            s->body = parse_block_until_end(false);
            expect_word("end");
            expect_word("for");
            expect(TokKind::Semi, "';'");
            return s;
        }
        if (accept_word("break")) {
            expect(TokKind::Semi, "';'");
            auto s = std::make_shared<Stmt>();
            s->kind = Stmt::Kind::Break;
            return s;
        }
        if (accept_word("continue")) {
            expect(TokKind::Semi, "';'");
            auto s = std::make_shared<Stmt>();
            s->kind = Stmt::Kind::Continue;
            return s;
        }
        if (accept_word("call")) {
            auto s = std::make_shared<Stmt>();
            s->kind = Stmt::Kind::Call;
            s->name = parse_ident();
            expect(TokKind::LParen, "'('");
            if (!accept(TokKind::RParen)) {
                do {
                    if (cur_.kind == TokKind::Colon) {
                        (void)take();
                        auto vname = parse_ident();
                        auto ex = std::make_shared<Expr>();
                        ex->op = Expr::Op::Var;
                        ex->name = vname;
                        s->args.push_back(std::move(ex));
                        s->arg_var_names.push_back(std::move(vname));
                    } else if ((cur_.kind == TokKind::Word || cur_.kind == TokKind::Ident) &&
                               !(is_word("true") || is_word("false") || is_word("null") || is_word("not") ||
                                 is_word("cast") || is_word("case"))) {
                        auto ex = parse_expr();
                        std::string vname = (ex->op == Expr::Op::Var) ? ex->name : std::string{};
                        s->args.push_back(std::move(ex));
                        s->arg_var_names.push_back(std::move(vname));
                    } else {
                        s->args.push_back(parse_expr());
                        s->arg_var_names.emplace_back();
                    }
                } while (accept(TokKind::Comma));
                expect(TokKind::RParen, "')'");
            }
            expect(TokKind::Semi, "';'");
            return s;
        }
        if (accept_word("signal")) {
            auto s = std::make_shared<Stmt>();
            s->kind = Stmt::Kind::Signal;
            if (accept_word("sqlstate")) {
                if (cur_.kind != TokKind::String) throw ScriptError(UGARIT_ERR_INVALID_ARG, "Expected SQLSTATE string", false);
                s->sqlstate = take().text;
                if (accept_word("set")) {
                    expect_word("message_text");
                    expect(TokKind::Eq, "'='");
                    s->expr = parse_expr();
                }
            } else {
                s->sqlstate = "45000";
                s->expr = parse_expr();
            }
            expect(TokKind::Semi, "';'");
            return s;
        }
        if (accept_word("return")) {
            auto s = std::make_shared<Stmt>();
            s->kind = Stmt::Kind::Return;
            if (!accept(TokKind::Semi)) {
                s->expr = parse_expr();
                expect(TokKind::Semi, "';'");
            }
            return s;
        }
        if (is_word("select")) {
            return parse_select_or_into();
        }
        if (is_word("insert") || is_word("update") || is_word("delete")) {
            auto s = std::make_shared<Stmt>();
            s->kind = Stmt::Kind::ExecSql;
            s->raw_sql = capture_raw_until_semi();
            return s;
        }

        const auto target = parse_ident();
        if (accept(TokKind::Assign)) {
            auto s = std::make_shared<Stmt>();
            s->kind = Stmt::Kind::AssignScalar;
            s->name = target;
            s->expr = parse_expr();
            expect(TokKind::Semi, "';'");
            return s;
        }
        if (accept(TokKind::Eq)) {
            auto s = std::make_shared<Stmt>();
            s->kind = Stmt::Kind::AssignSelect;
            s->name = target;
            s->raw_sql = capture_raw_until_semi();
            return s;
        }
        throw ScriptError(UGARIT_ERR_INVALID_ARG, "Unexpected statement near '" + target + "' in UgaritScript", false);
    }

    // Nesting in the text; measured() covers chains such as 1+1+1.
    RecursionScope enter() {
        if (nesting_ >= max_nesting) {
            throw ScriptError(UGARIT_ERR_INVALID_ARG, "UgaritScript nesting exceeds limit", false);
        }
        return RecursionScope(nesting_, max_nesting);
    }

    static std::shared_ptr<Expr> measured(std::shared_ptr<Expr> node) {
        std::size_t below = 0;
        const auto include = [&below](const std::shared_ptr<Expr> &child) {
            if (child) below = std::max(below, child->height);
        };
        include(node->lhs);
        include(node->rhs);
        for (const auto &arg : node->args) include(arg);
        for (const auto &[when, then] : node->case_whens) {
            include(when);
            include(then);
        }
        include(node->case_else);
        if (below >= max_expression_height) {
            throw ScriptError(UGARIT_ERR_INVALID_ARG, "UgaritScript expression exceeds " +
                              std::to_string(max_expression_height) + " levels", false);
        }
        node->height = below + 1U;
        return node;
    }

    std::shared_ptr<Expr> parse_expr() { return parse_or(); }

    std::shared_ptr<Expr> parse_or() {
        const auto nesting = enter();
        auto left = parse_and();
        while (accept_word("or")) {
            auto node = std::make_shared<Expr>();
            node->op = Expr::Op::Or;
            node->lhs = std::move(left);
            node->rhs = parse_and();
            left = measured(std::move(node));
        }
        return left;
    }

    std::shared_ptr<Expr> parse_and() {
        auto left = parse_not();
        while (accept_word("and")) {
            auto node = std::make_shared<Expr>();
            node->op = Expr::Op::And;
            node->lhs = std::move(left);
            node->rhs = parse_not();
            left = measured(std::move(node));
        }
        return left;
    }

    std::shared_ptr<Expr> parse_not() {
        const auto nesting = enter();
        if (accept_word("not")) {
            auto node = std::make_shared<Expr>();
            node->op = Expr::Op::Not;
            node->lhs = parse_not();
            return measured(std::move(node));
        }
        return parse_cmp();
    }

    std::shared_ptr<Expr> parse_cmp() {
        auto left = parse_add();
        if (accept_word("is")) {
            const bool is_not = accept_word("not");
            expect_word("null");
            auto node = std::make_shared<Expr>();
            node->op = is_not ? Expr::Op::IsNotNull : Expr::Op::IsNull;
            node->lhs = std::move(left);
            return measured(std::move(node));
        }
        if (accept_word("not")) {
            expect_word("like");
            auto node = std::make_shared<Expr>();
            node->op = Expr::Op::NotLike;
            node->lhs = std::move(left);
            node->rhs = parse_add();
            return measured(std::move(node));
        }
        if (accept_word("like")) {
            auto node = std::make_shared<Expr>();
            node->op = Expr::Op::Like;
            node->lhs = std::move(left);
            node->rhs = parse_add();
            return measured(std::move(node));
        }
        std::optional<Expr::Op> op;
        if (accept(TokKind::Eq)) op = Expr::Op::Eq;
        else if (accept(TokKind::Ne)) op = Expr::Op::Ne;
        else if (accept(TokKind::Lt)) op = Expr::Op::Lt;
        else if (accept(TokKind::Le)) op = Expr::Op::Le;
        else if (accept(TokKind::Gt)) op = Expr::Op::Gt;
        else if (accept(TokKind::Ge)) op = Expr::Op::Ge;
        if (op) {
            auto node = std::make_shared<Expr>();
            node->op = *op;
            node->lhs = std::move(left);
            node->rhs = parse_add();
            return measured(std::move(node));
        }
        return left;
    }

    std::shared_ptr<Expr> parse_add() {
        auto left = parse_mul();
        while (true) {
            Expr::Op op;
            if (accept(TokKind::Plus)) op = Expr::Op::Add;
            else if (accept(TokKind::Minus)) op = Expr::Op::Sub;
            else if (accept(TokKind::Concat)) op = Expr::Op::Concat;
            else break;
            auto node = std::make_shared<Expr>();
            node->op = op;
            node->lhs = std::move(left);
            node->rhs = parse_mul();
            left = measured(std::move(node));
        }
        return left;
    }

    std::shared_ptr<Expr> parse_mul() {
        auto left = parse_unary();
        while (true) {
            Expr::Op op;
            if (accept(TokKind::Star)) op = Expr::Op::Mul;
            else if (accept(TokKind::Slash)) op = Expr::Op::Div;
            else if (accept(TokKind::Percent)) op = Expr::Op::Mod;
            else break;
            auto node = std::make_shared<Expr>();
            node->op = op;
            node->lhs = std::move(left);
            node->rhs = parse_unary();
            left = measured(std::move(node));
        }
        return left;
    }

    std::shared_ptr<Expr> parse_unary() {
        const auto nesting = enter();
        if (accept(TokKind::Minus)) {
            auto node = std::make_shared<Expr>();
            node->op = Expr::Op::Neg;
            node->lhs = parse_unary();
            return measured(std::move(node));
        }
        (void)accept(TokKind::Plus);
        return parse_primary();
    }

    std::shared_ptr<Expr> parse_case_expr() {
        auto node = std::make_shared<Expr>();
        node->op = Expr::Op::Case;
        if (!is_word("when")) {
            node->lhs = parse_expr();
        }
        while (accept_word("when")) {
            auto w = parse_expr();
            expect_word("then");
            auto t = parse_expr();
            node->case_whens.push_back({std::move(w), std::move(t)});
        }
        if (node->case_whens.empty()) {
            throw ScriptError(UGARIT_ERR_INVALID_ARG, "CASE requires at least one WHEN clause", false);
        }
        if (accept_word("else")) {
            node->case_else = parse_expr();
        }
        expect_word("end");
        (void)accept_word("case");
        return measured(std::move(node));
    }

    std::shared_ptr<Expr> parse_primary() {
        if (accept(TokKind::LParen)) {
            auto inner = parse_expr();
            expect(TokKind::RParen, "')'");
            return inner;
        }
        if (accept_word("null")) {
            auto node = std::make_shared<Expr>();
            node->op = Expr::Op::Literal;
            node->literal = std::monostate{};
            return measured(std::move(node));
        }
        if (accept_word("true")) {
            auto node = std::make_shared<Expr>();
            node->op = Expr::Op::Literal;
            node->literal = true;
            return measured(std::move(node));
        }
        if (accept_word("false")) {
            auto node = std::make_shared<Expr>();
            node->op = Expr::Op::Literal;
            node->literal = false;
            return measured(std::move(node));
        }
        if (accept_word("case")) {
            return parse_case_expr();
        }
        if (accept_word("cast")) {
            expect(TokKind::LParen, "'('");
            auto inner = parse_expr();
            expect_word("as");
            auto target_type = parse_scalar_type();
            expect(TokKind::RParen, "')'");
            auto node = std::make_shared<Expr>();
            node->op = Expr::Op::Cast;
            node->cast_type = target_type;
            node->lhs = std::move(inner);
            return measured(std::move(node));
        }
        if (cur_.kind == TokKind::String) {
            auto node = std::make_shared<Expr>();
            node->op = Expr::Op::Literal;
            node->literal = take().text;
            return measured(std::move(node));
        }
        if (cur_.kind == TokKind::Number) {
            const auto t = take();
            auto node = std::make_shared<Expr>();
            node->op = Expr::Op::Literal;
            if (t.text.find_first_of(".eE") == std::string::npos) {
                std::int64_t v = 0;
                const auto [ptr, ec] = std::from_chars(t.text.data(), t.text.data() + t.text.size(), v);
                if (ec != std::errc{} || ptr != t.text.data() + t.text.size()) {
                    throw ScriptError(UGARIT_ERR_INVALID_ARG, "Integer literal out of range", false);
                }
                node->literal = v;
            } else {
                double v = 0;
                const auto [ptr, ec] = std::from_chars(t.text.data(), t.text.data() + t.text.size(), v);
                if (ec != std::errc{} || ptr != t.text.data() + t.text.size() || !std::isfinite(v)) {
                    throw ScriptError(UGARIT_ERR_INVALID_ARG, "Numeric literal out of range", false);
                }
                node->literal = v;
            }
            return measured(std::move(node));
        }
        if (accept(TokKind::Colon)) {
            auto node = std::make_shared<Expr>();
            node->op = Expr::Op::Var;
            node->name = parse_ident();
            if (accept(TokKind::Dot)) {
                node->op = Expr::Op::FieldAccess;
                node->field = parse_ident();
            }
            return measured(std::move(node));
        }
        if (cur_.kind == TokKind::Word || cur_.kind == TokKind::Ident) {
            const bool was_word = (cur_.kind == TokKind::Word);
            const std::string ident = take().text;
            if (was_word && (ident == "current_timestamp" || ident == "current_date" || ident == "current_user")) {
                if (accept(TokKind::LParen)) expect(TokKind::RParen, "')'");
                auto node = std::make_shared<Expr>();
                node->op = Expr::Op::CallFunc;
                node->name = ident;
                return measured(std::move(node));
            }
            if (accept(TokKind::LParen)) {
                if (was_word && (ident == "is_empty" || ident == "record_count")) {
                    (void)accept(TokKind::Colon);
                    std::string tname = parse_ident();
                    expect(TokKind::RParen, "')'");
                    auto node = std::make_shared<Expr>();
                    node->op = Expr::Op::TableFunc;
                    node->name = ident;
                    node->field = std::move(tname);
                    return measured(std::move(node));
                }
                if (was_word && ident == "position") {
                    auto sub = parse_expr();
                    expect_word("in");
                    auto str = parse_expr();
                    expect(TokKind::RParen, "')'");
                    auto node = std::make_shared<Expr>();
                    node->op = Expr::Op::CallFunc;
                    node->name = "position";
                    node->args.push_back(std::move(sub));
                    node->args.push_back(std::move(str));
                    return measured(std::move(node));
                }
                auto node = std::make_shared<Expr>();
                node->op = Expr::Op::CallFunc;
                node->name = ident;
                if (!accept(TokKind::RParen)) {
                    do {
                        node->args.push_back(parse_expr());
                    } while (accept(TokKind::Comma));
                    expect(TokKind::RParen, "')'");
                }
                return measured(std::move(node));
            }
            auto node = std::make_shared<Expr>();
            node->op = Expr::Op::Var;
            node->name = ident;
            if (accept(TokKind::Dot)) {
                node->op = Expr::Op::FieldAccess;
                node->field = parse_ident();
            }
            return measured(std::move(node));
        }
        throw ScriptError(UGARIT_ERR_INVALID_ARG, "Expected expression in UgaritScript", false);
    }

    static constexpr std::size_t max_nesting = 256U;
    std::size_t nesting_ = 0;
    ScriptLexer lexer_;
    Tok cur_;
};

class ScriptRunner {
public:
    ScriptRunner(ScriptContext &ctx, const RoutineSignature &routine)
        : ctx_(ctx), routine_(routine) {}

    Status run(const std::vector<Value> &args, QueryResult &out) {
        const RecursionScope recursion(script_nesting, max_script_nesting);
        if (!recursion.within_limit() || ctx_.depth >= ctx_.limits.max_call_depth) {
            return make_error(UGARIT_ERR_LIMIT_EXCEEDED, "UgaritScript call depth limit exceeded");
        }
        if (routine_.body.empty()) {
            return make_error(UGARIT_ERR_INVALID_ARG, "Routine has no UgaritScript body: " + routine_.name.text);
        }
        for (const auto &[rec_name, fields] : ctx_.initial_records) {
            for (const auto &[col_name, val] : fields) {
                VarSlot slot;
                slot.is_table = false;
                if (std::holds_alternative<std::int64_t>(val)) slot.scalar_type = ColumnType::INT64;
                else if (std::holds_alternative<double>(val)) slot.scalar_type = ColumnType::DOUBLE;
                else if (std::holds_alternative<bool>(val)) slot.scalar_type = ColumnType::BOOL;
                else slot.scalar_type = ColumnType::TEXT;
                slot.scalar_val = val;
                vars_[rec_name + "." + col_name] = std::move(slot);
            }
        }

        if (args.size() > routine_.parameters.size()) {
            return make_error(UGARIT_ERR_INVALID_ARG, "Too many arguments for routine " + routine_.name.text);
        }
        for (std::size_t i = 0; i < routine_.parameters.size(); ++i) {
            const auto &p = routine_.parameters[i];
            VarSlot slot;
            if (const auto *tt = std::get_if<TableType>(&p.type)) {
                slot.is_table = true;
                slot.table_type = *tt;
                slot.table_val.columns = tt->columns;
            } else {
                slot.scalar_type = std::get<ColumnType>(p.type);
                if (p.mode != ParameterMode::Out) {
                    if (i >= args.size()) {
                        return make_error(UGARIT_ERR_INVALID_ARG, "Missing argument for parameter " + p.name.text);
                    }
                    slot.scalar_val = coerce_to_type(args[i], slot.scalar_type);
                } else if (i < args.size()) {
                    slot.scalar_val = coerce_to_type(args[i], slot.scalar_type);
                }
            }
            vars_[p.name.text] = std::move(slot);
        }

        try {
            ScriptParser parser(routine_.body);
            auto stmts = parser.parse_block_until_end(true);
            exec_block(stmts);
        } catch (const LoopBreak &) {
            return make_error(UGARIT_ERR_INVALID_ARG, "BREAK used outside of loop in UgaritScript");
        } catch (const LoopContinue &) {
            return make_error(UGARIT_ERR_INVALID_ARG, "CONTINUE used outside of loop in UgaritScript");
        } catch (const ScriptError &err) {
            return make_error(err.code, err.what());
        }

        if (routine_.kind == RoutineKind::Function) {
            if (!returned_) {
                return make_error(UGARIT_ERR_INVALID_ARG, "Function did not execute RETURN: " + routine_.name.text);
            }
            if (std::holds_alternative<TableType>(*routine_.returns)) {
                out = std::move(return_table_);
            } else {
                out = QueryResult{};
                out.columns.push_back({"return_value", std::get<ColumnType>(*routine_.returns), true, false});
                out.rows.push_back({return_scalar_});
            }
            return Status::Ok();
        }

        std::vector<std::size_t> out_scalars;
        std::optional<std::size_t> out_table;
        for (std::size_t i = 0; i < routine_.parameters.size(); ++i) {
            if (routine_.parameters[i].mode == ParameterMode::In) continue;
            if (std::holds_alternative<TableType>(routine_.parameters[i].type)) {
                out_table = i;
            } else {
                out_scalars.push_back(i);
            }
        }
        if (out_table && out_scalars.empty()) {
            out = vars_[routine_.parameters[*out_table].name.text].table_val;
        } else if (!out_scalars.empty()) {
            out = QueryResult{};
            std::vector<Value> row;
            for (const auto idx : out_scalars) {
                const auto &p = routine_.parameters[idx];
                out.columns.push_back({p.name.text, std::get<ColumnType>(p.type), true, false});
                row.push_back(vars_[p.name.text].scalar_val);
            }
            out.rows.push_back(std::move(row));
        } else {
            out = QueryResult{};
        }
        return Status::Ok();
    }

private:
    void tick() {
        if (++ctx_.steps > ctx_.limits.max_steps) {
            throw ScriptError(UGARIT_ERR_LIMIT_EXCEEDED, "UgaritScript step limit exceeded", false);
        }
    }

    Value coerce_to_type(const Value &val, ColumnType type) {
        if (std::holds_alternative<std::monostate>(val)) return val;
        switch (type) {
        case ColumnType::INT64:
            if (const auto *i = std::get_if<std::int64_t>(&val)) return *i;
            if (const auto *d = std::get_if<double>(&val)) {
                std::int64_t whole = 0;
                if (!checked_from_double(*d, whole)) {
                    throw ScriptError(UGARIT_ERR_INVALID_ARG, "DOUBLE value is outside BIGINT range");
                }
                return whole;
            }
            if (const auto *b = std::get_if<bool>(&val)) return std::int64_t{*b ? 1 : 0};
            if (const auto *s = std::get_if<std::string>(&val)) {
                std::int64_t out_v = 0;
                const auto [ptr, ec] = std::from_chars(s->data(), s->data() + s->size(), out_v);
                if (ec == std::errc{} && ptr == s->data() + s->size()) return out_v;
            }
            throw ScriptError(UGARIT_ERR_INVALID_ARG, "Cannot coerce value to BIGINT");
        case ColumnType::DOUBLE:
            if (const auto *d = std::get_if<double>(&val)) return *d;
            if (const auto *i = std::get_if<std::int64_t>(&val)) return static_cast<double>(*i);
            if (const auto *s = std::get_if<std::string>(&val)) {
                double out_v = 0.0;
                const auto [ptr, ec] = std::from_chars(s->data(), s->data() + s->size(), out_v);
                if (ec == std::errc{} && ptr == s->data() + s->size() && std::isfinite(out_v)) return out_v;
            }
            throw ScriptError(UGARIT_ERR_INVALID_ARG, "Cannot coerce value to DOUBLE");
        case ColumnType::TEXT:
            if (const auto *s = std::get_if<std::string>(&val)) return *s;
            if (const auto *i = std::get_if<std::int64_t>(&val)) return std::to_string(*i);
            if (const auto *d = std::get_if<double>(&val)) {
                char buf[64]{};
                auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), *d);
                if (ec == std::errc{}) return std::string(buf, static_cast<std::size_t>(ptr - buf));
                return std::to_string(*d);
            }
            if (const auto *b = std::get_if<bool>(&val)) return std::string(*b ? "TRUE" : "FALSE");
            throw ScriptError(UGARIT_ERR_INVALID_ARG, "Cannot coerce value to TEXT");
        case ColumnType::BOOL:
            if (const auto *b = std::get_if<bool>(&val)) return *b;
            if (const auto *i = std::get_if<std::int64_t>(&val)) return *i != 0;
            throw ScriptError(UGARIT_ERR_INVALID_ARG, "Cannot coerce value to BOOLEAN");
        case ColumnType::BLOB:
            if (const auto *s = std::get_if<std::string>(&val)) return *s;
            throw ScriptError(UGARIT_ERR_INVALID_ARG, "Cannot coerce value to BLOB");
        }
        return val;
    }

    int compare_values(Value lv, Value rv) {
        if (lv.index() != rv.index() &&
            ((std::holds_alternative<std::int64_t>(lv) && std::holds_alternative<double>(rv)) ||
             (std::holds_alternative<double>(lv) && std::holds_alternative<std::int64_t>(rv)))) {
            lv = coerce_to_type(lv, ColumnType::DOUBLE);
            rv = coerce_to_type(rv, ColumnType::DOUBLE);
        }
        if (std::holds_alternative<std::int64_t>(lv) && std::holds_alternative<std::int64_t>(rv)) {
            const auto a = std::get<std::int64_t>(lv), b = std::get<std::int64_t>(rv);
            return (a < b) ? -1 : (a > b ? 1 : 0);
        }
        if (std::holds_alternative<double>(lv) && std::holds_alternative<double>(rv)) {
            const auto a = std::get<double>(lv), b = std::get<double>(rv);
            return (a < b) ? -1 : (a > b ? 1 : 0);
        }
        if (std::holds_alternative<std::string>(lv) && std::holds_alternative<std::string>(rv)) {
            const auto &a = std::get<std::string>(lv), &b = std::get<std::string>(rv);
            return (a < b) ? -1 : (a > b ? 1 : 0);
        }
        if (std::holds_alternative<bool>(lv) && std::holds_alternative<bool>(rv)) {
            const auto a = std::get<bool>(lv), b = std::get<bool>(rv);
            return (a == b) ? 0 : (a ? 1 : -1);
        }
        throw ScriptError(UGARIT_ERR_INVALID_ARG, "Incompatible types in comparison");
    }

    Value eval_builtin_or_udf(const Expr &e) {
        const std::string &fn = e.name;
        auto require_args = [&](std::size_t min_a, std::size_t max_a) {
            if (e.args.size() < min_a || e.args.size() > max_a) {
                throw ScriptError(UGARIT_ERR_INVALID_ARG, "Invalid argument count for function " + fn);
            }
        };
        auto as_str = [&](const Value &v) -> std::string {
            return std::get<std::string>(coerce_to_type(v, ColumnType::TEXT));
        };
        auto as_i64 = [&](const Value &v) -> std::int64_t {
            return std::get<std::int64_t>(coerce_to_type(v, ColumnType::INT64));
        };
        auto as_f64 = [&](const Value &v) -> double {
            return std::get<double>(coerce_to_type(v, ColumnType::DOUBLE));
        };

        // NULL / Conditional functions (special NULL handling)
        if (fn == "coalesce") {
            require_args(1, 64);
            for (const auto &a : e.args) {
                auto v = eval_expr(*a);
                if (!std::holds_alternative<std::monostate>(v)) return v;
            }
            return std::monostate{};
        }
        if (fn == "ifnull" || fn == "nvl") {
            require_args(2, 2);
            auto v0 = eval_expr(*e.args[0]);
            if (!std::holds_alternative<std::monostate>(v0)) return v0;
            return eval_expr(*e.args[1]);
        }
        if (fn == "nullif") {
            require_args(2, 2);
            auto v0 = eval_expr(*e.args[0]);
            auto v1 = eval_expr(*e.args[1]);
            if (std::holds_alternative<std::monostate>(v0)) return std::monostate{};
            if (std::holds_alternative<std::monostate>(v1)) return v0;
            return compare_values(v0, v1) == 0 ? Value{std::monostate{}} : v0;
        }

        // Evaluate all arguments eagerly for remaining functions
        std::vector<Value> av;
        av.reserve(e.args.size());
        for (const auto &a : e.args) av.push_back(eval_expr(*a));

        if (fn == "concat") {
            std::string out;
            for (const auto &v : av) {
                if (!std::holds_alternative<std::monostate>(v)) out += as_str(v);
            }
            return out;
        }
        if (fn == "concat_ws") {
            require_args(1, 64);
            if (std::holds_alternative<std::monostate>(av[0])) return std::monostate{};
            const std::string sep = as_str(av[0]);
            std::string out;
            bool first = true;
            for (std::size_t i = 1; i < av.size(); ++i) {
                if (std::holds_alternative<std::monostate>(av[i])) continue;
                if (!first) out += sep;
                out += as_str(av[i]);
                first = false;
            }
            return out;
        }
        if (fn == "least" || fn == "greatest") {
            require_args(1, 64);
            for (const auto &v : av) {
                if (std::holds_alternative<std::monostate>(v)) return std::monostate{};
            }
            Value best = av[0];
            for (std::size_t i = 1; i < av.size(); ++i) {
                const int cmp = compare_values(av[i], best);
                if ((fn == "least" && cmp < 0) || (fn == "greatest" && cmp > 0)) best = av[i];
            }
            return best;
        }

        // Zero-arg system/date/math constants
        if (fn == "current_timestamp" || fn == "now") {
            require_args(0, 0);
            return format_utc_now(false);
        }
        if (fn == "current_date") {
            require_args(0, 0);
            return format_utc_now(true);
        }
        if (fn == "unix_timestamp" || fn == "epoch_seconds") {
            require_args(0, 0);
            const auto s = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            return static_cast<std::int64_t>(s);
        }
        if (fn == "current_user") {
            require_args(0, 0);
            return ctx_.effective_user;
        }
        if (fn == "version") {
            require_args(0, 0);
            return std::string("Ugarit-DBMS 1.0.0");
        }
        if (fn == "pi") {
            require_args(0, 0);
            return 3.14159265358979323846;
        }

        // Helper for standard NULL-propagating scalar built-ins
        auto any_null = [&]() {
            for (const auto &v : av) {
                if (std::holds_alternative<std::monostate>(v)) return true;
            }
            return false;
        };

        // String functions
        if (fn == "length" || fn == "char_length" || fn == "character_length") {
            require_args(1, 1);
            if (any_null()) return std::monostate{};
            return static_cast<std::int64_t>(as_str(av[0]).size());
        }
        if (fn == "upper" || fn == "ucase") {
            require_args(1, 1);
            if (any_null()) return std::monostate{};
            return upper_ascii(as_str(av[0]));
        }
        if (fn == "lower" || fn == "lcase") {
            require_args(1, 1);
            if (any_null()) return std::monostate{};
            return lower_ascii(as_str(av[0]));
        }
        if (fn == "trim" || fn == "ltrim" || fn == "rtrim") {
            require_args(1, 2);
            if (any_null()) return std::monostate{};
            std::string s = as_str(av[0]);
            std::string chars = (av.size() == 2) ? as_str(av[1]) : std::string(" \t\r\n");
            if (fn == "trim" || fn == "ltrim") {
                const auto p = s.find_first_not_of(chars);
                s = (p == std::string::npos) ? std::string{} : s.substr(p);
            }
            if (fn == "trim" || fn == "rtrim") {
                const auto p = s.find_last_not_of(chars);
                s = (p == std::string::npos) ? std::string{} : s.substr(0, p + 1U);
            }
            return s;
        }
        if (fn == "substring" || fn == "substr") {
            require_args(2, 3);
            if (any_null()) return std::monostate{};
            const std::string s = as_str(av[0]);
            const std::int64_t pos1 = as_i64(av[1]);
            std::size_t idx = (pos1 <= 1) ? 0U : static_cast<std::size_t>(pos1 - 1);
            if (idx >= s.size()) return std::string{};
            if (av.size() == 2) return s.substr(idx);
            const std::int64_t len = as_i64(av[2]);
            if (len <= 0) return std::string{};
            return s.substr(idx, static_cast<std::size_t>(len));
        }
        if (fn == "replace") {
            require_args(3, 3);
            if (any_null()) return std::monostate{};
            std::string s = as_str(av[0]);
            const std::string from = as_str(av[1]);
            const std::string to = as_str(av[2]);
            if (from.empty()) return s;
            std::size_t p = 0;
            while ((p = s.find(from, p)) != std::string::npos) {
                s.replace(p, from.size(), to);
                p += to.size();
            }
            return s;
        }
        if (fn == "instr" || fn == "strpos" || fn == "position") {
            require_args(2, 2);
            if (any_null()) return std::monostate{};
            const std::string hay = (fn == "position") ? as_str(av[1]) : as_str(av[0]);
            const std::string needle = (fn == "position") ? as_str(av[0]) : as_str(av[1]);
            if (needle.empty()) return std::int64_t{1};
            const auto p = hay.find(needle);
            return (p == std::string::npos) ? std::int64_t{0} : static_cast<std::int64_t>(p + 1U);
        }
        if (fn == "left" || fn == "right") {
            require_args(2, 2);
            if (any_null()) return std::monostate{};
            const std::string s = as_str(av[0]);
            const std::int64_t n = as_i64(av[1]);
            if (n <= 0) return std::string{};
            const auto un = static_cast<std::size_t>(n);
            if (un >= s.size()) return s;
            return (fn == "left") ? s.substr(0, un) : s.substr(s.size() - un);
        }
        if (fn == "reverse") {
            require_args(1, 1);
            if (any_null()) return std::monostate{};
            std::string s = as_str(av[0]);
            std::reverse(s.begin(), s.end());
            return s;
        }
        if (fn == "lpad" || fn == "rpad") {
            require_args(2, 3);
            if (any_null()) return std::monostate{};
            const std::string s = as_str(av[0]);
            const std::int64_t target = as_i64(av[1]);
            if (target <= 0) return std::string{};
            const auto utarget = static_cast<std::size_t>(target);
            if (s.size() >= utarget) return s.substr(0, utarget);
            std::string pad = (av.size() == 3) ? as_str(av[2]) : std::string(" ");
            if (pad.empty()) return s;
            const std::size_t need = utarget - s.size();
            std::string fill;
            fill.reserve(need);
            while (fill.size() < need) {
                const std::size_t take_n = std::min(pad.size(), need - fill.size());
                fill.append(pad.data(), take_n);
            }
            return (fn == "lpad") ? (fill + s) : (s + fill);
        }
        if (fn == "repeat") {
            require_args(2, 2);
            if (any_null()) return std::monostate{};
            const std::string s = as_str(av[0]);
            const std::int64_t cnt = as_i64(av[1]);
            if (cnt <= 0 || s.empty()) return std::string{};
            if (static_cast<std::size_t>(cnt) > 1024U * 1024U / std::max<std::size_t>(1U, s.size())) {
                throw ScriptError(UGARIT_ERR_LIMIT_EXCEEDED, "REPEAT result exceeds size limit", false);
            }
            std::string out;
            out.reserve(s.size() * static_cast<std::size_t>(cnt));
            for (std::int64_t i = 0; i < cnt; ++i) out += s;
            return out;
        }
        if (fn == "ascii") {
            require_args(1, 1);
            if (any_null()) return std::monostate{};
            const std::string s = as_str(av[0]);
            if (s.empty()) return std::int64_t{0};
            return static_cast<std::int64_t>(static_cast<unsigned char>(s[0]));
        }
        if (fn == "chr") {
            require_args(1, 1);
            if (any_null()) return std::monostate{};
            const std::int64_t code = as_i64(av[0]);
            if (code < 0 || code > 255) throw ScriptError(UGARIT_ERR_INVALID_ARG, "CHR argument out of 0..255 range");
            return std::string(1U, static_cast<char>(static_cast<unsigned char>(code)));
        }

        // Math functions
        if (fn == "abs") {
            require_args(1, 1);
            if (any_null()) return std::monostate{};
            if (const auto *iv = std::get_if<std::int64_t>(&av[0])) {
                if (*iv == std::numeric_limits<std::int64_t>::min()) {
                    throw ScriptError(UGARIT_ERR_INVALID_ARG, "Integer overflow in ABS");
                }
                return static_cast<std::int64_t>(*iv < 0 ? -*iv : *iv);
            }
            return std::fabs(as_f64(av[0]));
        }
        if (fn == "round") {
            require_args(1, 2);
            if (any_null()) return std::monostate{};
            const double x = as_f64(av[0]);
            const std::int64_t dec = (av.size() == 2) ? as_i64(av[1]) : 0;
            if (dec == 0) return std::round(x);
            const double scale = std::pow(10.0, static_cast<double>(dec));
            if (!std::isfinite(scale) || scale == 0.0) return x;
            return std::round(x * scale) / scale;
        }
        if (fn == "floor") {
            require_args(1, 1);
            if (any_null()) return std::monostate{};
            return std::floor(as_f64(av[0]));
        }
        if (fn == "ceil" || fn == "ceiling") {
            require_args(1, 1);
            if (any_null()) return std::monostate{};
            return std::ceil(as_f64(av[0]));
        }
        if (fn == "trunc" || fn == "truncate") {
            require_args(1, 2);
            if (any_null()) return std::monostate{};
            const double x = as_f64(av[0]);
            const std::int64_t dec = (av.size() == 2) ? as_i64(av[1]) : 0;
            if (dec == 0) return std::trunc(x);
            const double scale = std::pow(10.0, static_cast<double>(dec));
            if (!std::isfinite(scale) || scale == 0.0) return x;
            return std::trunc(x * scale) / scale;
        }
        if (fn == "sqrt") {
            require_args(1, 1);
            if (any_null()) return std::monostate{};
            const double x = as_f64(av[0]);
            if (x < 0.0) throw ScriptError(UGARIT_ERR_INVALID_ARG, "SQRT domain error");
            return std::sqrt(x);
        }
        if (fn == "power" || fn == "pow") {
            require_args(2, 2);
            if (any_null()) return std::monostate{};
            return std::pow(as_f64(av[0]), as_f64(av[1]));
        }
        if (fn == "mod") {
            require_args(2, 2);
            if (any_null()) return std::monostate{};
            if (std::holds_alternative<std::int64_t>(av[0]) && std::holds_alternative<std::int64_t>(av[1])) {
                const auto b = std::get<std::int64_t>(av[1]);
                if (b == 0) throw ScriptError(UGARIT_ERR_INVALID_ARG, "Division by zero in MOD");
                std::int64_t remainder = 0;
                if (!checked_mod(std::get<std::int64_t>(av[0]), b, remainder)) {
                    throw ScriptError(UGARIT_ERR_INVALID_ARG, "Integer overflow in MOD");
                }
                return remainder;
            }
            const double b = as_f64(av[1]);
            if (b == 0.0) throw ScriptError(UGARIT_ERR_INVALID_ARG, "Division by zero in MOD");
            return std::fmod(as_f64(av[0]), b);
        }
        if (fn == "sign") {
            require_args(1, 1);
            if (any_null()) return std::monostate{};
            if (const auto *iv = std::get_if<std::int64_t>(&av[0])) {
                return std::int64_t{*iv > 0 ? 1 : (*iv < 0 ? -1 : 0)};
            }
            const double x = as_f64(av[0]);
            return std::int64_t{x > 0.0 ? 1 : (x < 0.0 ? -1 : 0)};
        }
        if (fn == "ln") {
            require_args(1, 1);
            if (any_null()) return std::monostate{};
            const double x = as_f64(av[0]);
            if (x <= 0.0) throw ScriptError(UGARIT_ERR_INVALID_ARG, "LN domain error");
            return std::log(x);
        }
        if (fn == "log10") {
            require_args(1, 1);
            if (any_null()) return std::monostate{};
            const double x = as_f64(av[0]);
            if (x <= 0.0) throw ScriptError(UGARIT_ERR_INVALID_ARG, "LOG10 domain error");
            return std::log10(x);
        }
        if (fn == "log") {
            require_args(1, 2);
            if (any_null()) return std::monostate{};
            if (av.size() == 1) {
                const double x = as_f64(av[0]);
                if (x <= 0.0) throw ScriptError(UGARIT_ERR_INVALID_ARG, "LOG domain error");
                return std::log(x);
            }
            const double base = as_f64(av[0]);
            const double x = as_f64(av[1]);
            if (base <= 0.0 || base == 1.0 || x <= 0.0) throw ScriptError(UGARIT_ERR_INVALID_ARG, "LOG domain error");
            return std::log(x) / std::log(base);
        }
        if (fn == "exp") {
            require_args(1, 1);
            if (any_null()) return std::monostate{};
            return std::exp(as_f64(av[0]));
        }

        // Fall back to stored user-defined UgaritScript scalar FUNCTION
        if (!ctx_.call_nested) {
            throw ScriptError(UGARIT_ERR_NOT_FOUND, "Unknown function: " + fn);
        }
        QueryResult fn_out;
        auto st = ctx_.call_nested(RoutineKind::Function, fn, av, fn_out, ctx_.depth + 1U);
        if (!st.ok()) {
            const bool catchable = (st.code != UGARIT_ERR_PERMISSION_DENIED && st.code != UGARIT_ERR_LIMIT_EXCEEDED);
            throw ScriptError(st.code, st.message, catchable);
        }
        if (fn_out.rows.empty() || fn_out.rows[0].empty()) return std::monostate{};
        return fn_out.rows[0][0];
    }

    Value eval_expr(const Expr &e) {
        const RecursionScope recursion(evaluation_depth, max_evaluation_depth);
        if (!recursion.within_limit()) {
            throw ScriptError(UGARIT_ERR_LIMIT_EXCEEDED, "UgaritScript expression depth exceeded", false);
        }
        switch (e.op) {
        case Expr::Op::Literal: return e.literal;
        case Expr::Op::Var: {
            const auto it = vars_.find(e.name);
            if (it == vars_.end() || it->second.is_table) {
                throw ScriptError(UGARIT_ERR_NOT_FOUND, "Unknown scalar variable: " + e.name);
            }
            return it->second.scalar_val;
        }
        case Expr::Op::FieldAccess: {
            const std::string key = e.name + "." + e.field;
            const auto it = vars_.find(key);
            if (it == vars_.end() || it->second.is_table) {
                throw ScriptError(UGARIT_ERR_NOT_FOUND, "Unknown record field: " + key);
            }
            return it->second.scalar_val;
        }
        case Expr::Op::TableFunc: {
            const auto it = vars_.find(e.field);
            if (it == vars_.end() || !it->second.is_table) {
                throw ScriptError(UGARIT_ERR_NOT_FOUND, "Unknown table variable: " + e.field);
            }
            const auto cnt = static_cast<std::int64_t>(it->second.table_val.rows.size());
            if (e.name == "is_empty") return cnt == 0;
            return cnt;
        }
        case Expr::Op::CallFunc:
            return eval_builtin_or_udf(e);
        case Expr::Op::Case: {
            if (e.lhs) {
                const auto target = eval_expr(*e.lhs);
                if (!std::holds_alternative<std::monostate>(target)) {
                    for (const auto &[w, t] : e.case_whens) {
                        const auto wv = eval_expr(*w);
                        if (!std::holds_alternative<std::monostate>(wv) && compare_values(target, wv) == 0) {
                            return eval_expr(*t);
                        }
                    }
                }
            } else {
                for (const auto &[w, t] : e.case_whens) {
                    if (eval_cond(*w)) return eval_expr(*t);
                }
            }
            return e.case_else ? eval_expr(*e.case_else) : Value{std::monostate{}};
        }
        case Expr::Op::Neg: {
            auto v = eval_expr(*e.lhs);
            if (std::holds_alternative<std::monostate>(v)) return v;
            if (const auto *i = std::get_if<std::int64_t>(&v)) {
                if (*i == std::numeric_limits<std::int64_t>::min()) {
                    throw ScriptError(UGARIT_ERR_INVALID_ARG, "Integer overflow in unary '-'");
                }
                return static_cast<std::int64_t>(-*i);
            }
            if (const auto *d = std::get_if<double>(&v)) return -*d;
            throw ScriptError(UGARIT_ERR_INVALID_ARG, "Unary '-' requires numeric operand");
        }
        case Expr::Op::Not: {
            auto v = eval_expr(*e.lhs);
            if (std::holds_alternative<std::monostate>(v)) return v;
            if (const auto *b = std::get_if<bool>(&v)) return !*b;
            throw ScriptError(UGARIT_ERR_INVALID_ARG, "NOT requires boolean operand");
        }
        case Expr::Op::IsNull: return std::holds_alternative<std::monostate>(eval_expr(*e.lhs));
        case Expr::Op::IsNotNull: return !std::holds_alternative<std::monostate>(eval_expr(*e.lhs));
        case Expr::Op::Cast: return coerce_to_type(eval_expr(*e.lhs), e.cast_type);
        case Expr::Op::And: {
            auto lv = eval_expr(*e.lhs);
            if (const auto *lb = std::get_if<bool>(&lv); lb && !*lb) return false;
            auto rv = eval_expr(*e.rhs);
            if (const auto *rb = std::get_if<bool>(&rv); rb && !*rb) return false;
            if (std::holds_alternative<std::monostate>(lv) || std::holds_alternative<std::monostate>(rv)) return std::monostate{};
            if (std::holds_alternative<bool>(lv) && std::holds_alternative<bool>(rv)) return true;
            throw ScriptError(UGARIT_ERR_INVALID_ARG, "AND requires boolean operands");
        }
        case Expr::Op::Or: {
            auto lv = eval_expr(*e.lhs);
            if (const auto *lb = std::get_if<bool>(&lv); lb && *lb) return true;
            auto rv = eval_expr(*e.rhs);
            if (const auto *rb = std::get_if<bool>(&rv); rb && *rb) return true;
            if (std::holds_alternative<std::monostate>(lv) || std::holds_alternative<std::monostate>(rv)) return std::monostate{};
            if (std::holds_alternative<bool>(lv) && std::holds_alternative<bool>(rv)) return false;
            throw ScriptError(UGARIT_ERR_INVALID_ARG, "OR requires boolean operands");
        }
        default: break;
        }

        auto lv = eval_expr(*e.lhs);
        auto rv = eval_expr(*e.rhs);
        if (std::holds_alternative<std::monostate>(lv) || std::holds_alternative<std::monostate>(rv)) {
            return std::monostate{};
        }
        if (e.op == Expr::Op::Like || e.op == Expr::Op::NotLike) {
            const auto ls = std::get<std::string>(coerce_to_type(lv, ColumnType::TEXT));
            const auto rs = std::get<std::string>(coerce_to_type(rv, ColumnType::TEXT));
            const bool matched = match_sql_like(ls, rs);
            return (e.op == Expr::Op::Like) ? matched : !matched;
        }
        if (e.op == Expr::Op::Concat) {
            return std::get<std::string>(coerce_to_type(lv, ColumnType::TEXT)) +
                   std::get<std::string>(coerce_to_type(rv, ColumnType::TEXT));
        }
        if (e.op == Expr::Op::Add || e.op == Expr::Op::Sub || e.op == Expr::Op::Mul ||
            e.op == Expr::Op::Div || e.op == Expr::Op::Mod) {
            if (std::holds_alternative<std::int64_t>(lv) && std::holds_alternative<std::int64_t>(rv)) {
                const auto a = std::get<std::int64_t>(lv);
                const auto b = std::get<std::int64_t>(rv);
                if (b == 0 && (e.op == Expr::Op::Div || e.op == Expr::Op::Mod)) {
                    throw ScriptError(UGARIT_ERR_INVALID_ARG, "Division by zero in UgaritScript");
                }
                std::int64_t exact = 0;
                const bool fits = e.op == Expr::Op::Add ? checked_add(a, b, exact) :
                                  e.op == Expr::Op::Sub ? checked_sub(a, b, exact) :
                                  e.op == Expr::Op::Mul ? checked_mul(a, b, exact) :
                                  e.op == Expr::Op::Div ? checked_div(a, b, exact) : checked_mod(a, b, exact);
                if (!fits) throw ScriptError(UGARIT_ERR_INVALID_ARG, "Integer overflow in UgaritScript arithmetic");
                return exact;
            }
            const double a = std::get<double>(coerce_to_type(lv, ColumnType::DOUBLE));
            const double b = std::get<double>(coerce_to_type(rv, ColumnType::DOUBLE));
            if (e.op == Expr::Op::Add) return a + b;
            if (e.op == Expr::Op::Sub) return a - b;
            if (e.op == Expr::Op::Mul) return a * b;
            if (b == 0.0) throw ScriptError(UGARIT_ERR_INVALID_ARG, "Division by zero in UgaritScript");
            if (e.op == Expr::Op::Div) return a / b;
            return std::fmod(a, b);
        }

        const int cmp = compare_values(std::move(lv), std::move(rv));
        switch (e.op) {
        case Expr::Op::Eq: return cmp == 0;
        case Expr::Op::Ne: return cmp != 0;
        case Expr::Op::Lt: return cmp < 0;
        case Expr::Op::Le: return cmp <= 0;
        case Expr::Op::Gt: return cmp > 0;
        case Expr::Op::Ge: return cmp >= 0;
        default: break;
        }
        return std::monostate{};
    }

    bool eval_cond(const Expr &e) {
        auto v = eval_expr(e);
        if (const auto *b = std::get_if<bool>(&v)) return *b;
        return false;
    }

    std::string substitute_vars_in_sql(std::string_view raw) {
        std::string out;
        out.reserve(raw.size() + 32U);
        std::size_t pos = 0;
        while (pos < raw.size()) {
            const char c = raw[pos];
            if (c == '\'' || c == '"') {
                out.push_back(c);
                ++pos;
                while (pos < raw.size()) {
                    out.push_back(raw[pos]);
                    if (raw[pos++] == c) {
                        if (pos < raw.size() && raw[pos] == c) {
                            out.push_back(raw[pos++]);
                        } else {
                            break;
                        }
                    }
                }
                continue;
            }
            if (c == ':' && pos + 1 < raw.size() && ascii_alpha(raw[pos + 1])) {
                const std::size_t start = pos + 1;
                std::size_t end = start + 1;
                while (end < raw.size() && (ascii_alpha(raw[end]) || ascii_digit(raw[end]))) ++end;
                std::string vname = lower_ascii(raw.substr(start, end - start));
                if (end < raw.size() && raw[end] == '.' && end + 1 < raw.size() && ascii_alpha(raw[end + 1])) {
                    const std::size_t fstart = end + 1;
                    std::size_t fend = fstart + 1;
                    while (fend < raw.size() && (ascii_alpha(raw[fend]) || ascii_digit(raw[fend]))) ++fend;
                    vname += "." + lower_ascii(raw.substr(fstart, fend - fstart));
                    end = fend;
                }
                const auto it = vars_.find(vname);
                if (it == vars_.end() || it->second.is_table) {
                    throw ScriptError(UGARIT_ERR_NOT_FOUND, "Unknown SQL bind variable :" + vname);
                }
                out += format_sql_literal(it->second.scalar_val);
                pos = end;
                continue;
            }
            if (ascii_alpha(c) && (pos == 0 || (!ascii_alpha(raw[pos - 1]) && !ascii_digit(raw[pos - 1])))) {
                const std::size_t start = pos;
                std::size_t end = start + 1;
                while (end < raw.size() && (ascii_alpha(raw[end]) || ascii_digit(raw[end]))) ++end;
                std::string ident = lower_ascii(raw.substr(start, end - start));
                if ((ident == "new" || ident == "old") && end < raw.size() && raw[end] == '.' &&
                    end + 1 < raw.size() && ascii_alpha(raw[end + 1])) {
                    const std::size_t fstart = end + 1;
                    std::size_t fend = fstart + 1;
                    while (fend < raw.size() && (ascii_alpha(raw[fend]) || ascii_digit(raw[fend]))) ++fend;
                    const std::string key = ident + "." + lower_ascii(raw.substr(fstart, fend - fstart));
                    const auto it = vars_.find(key);
                    if (it != vars_.end() && !it->second.is_table) {
                        out += format_sql_literal(it->second.scalar_val);
                        pos = fend;
                        continue;
                    }
                }
            }
            out.push_back(c);
            ++pos;
        }
        return out;
    }

    QueryResult run_select_query(std::string_view raw_sql) {
        if (auto local = try_eval_local_table_select(raw_sql)) {
            return std::move(*local);
        }
        const auto resolved_sql = substitute_vars_in_sql(raw_sql);
        QueryResult qres;
        auto st = ctx_.exec_sql(resolved_sql, qres);
        if (!st.ok()) {
            const bool catchable = (st.code != UGARIT_ERR_PERMISSION_DENIED && st.code != UGARIT_ERR_LIMIT_EXCEEDED);
            throw ScriptError(st.code, st.message, catchable);
        }
        return qres;
    }

    std::optional<QueryResult> try_eval_local_table_select(std::string_view raw) {
        ScriptLexer lex(raw);
        Tok t = lex.next();
        if (t.kind != TokKind::Word || t.text != "select") return std::nullopt;
        std::vector<std::string> proj_cols;
        bool star = false;
        t = lex.next();
        if (t.kind == TokKind::Star) {
            star = true;
            t = lex.next();
        } else {
            while (true) {
                if (t.kind != TokKind::Word && t.kind != TokKind::Ident) return std::nullopt;
                proj_cols.push_back(t.text);
                t = lex.next();
                if (t.kind == TokKind::Comma) { t = lex.next(); continue; }
                break;
            }
        }
        if (t.kind != TokKind::Word || t.text != "from") return std::nullopt;
        t = lex.next();
        if (t.kind != TokKind::Colon) return std::nullopt;
        t = lex.next();
        if (t.kind != TokKind::Word && t.kind != TokKind::Ident) return std::nullopt;
        const auto tv_it = vars_.find(t.text);
        if (tv_it == vars_.end() || !tv_it->second.is_table) {
            throw ScriptError(UGARIT_ERR_NOT_FOUND, "Unknown table variable :" + t.text);
        }
        const auto &src = tv_it->second.table_val;

        t = lex.next();
        std::optional<std::size_t> where_col;
        TokKind where_op = TokKind::Eq;
        bool where_is_null = false;
        bool where_is_not_null = false;
        Value where_val{};
        if (t.kind == TokKind::Word && t.text == "where") {
            t = lex.next();
            if (t.kind != TokKind::Word && t.kind != TokKind::Ident) return std::nullopt;
            for (std::size_t i = 0; i < src.columns.size(); ++i) {
                if (src.columns[i].name == t.text) { where_col = i; break; }
            }
            if (!where_col) throw ScriptError(UGARIT_ERR_INVALID_ARG, "Unknown column in table variable WHERE: " + t.text);
            t = lex.next();
            if (t.kind == TokKind::Word && t.text == "is") {
                t = lex.next();
                if (t.kind == TokKind::Word && t.text == "not") {
                    t = lex.next();
                    if (t.kind != TokKind::Word || t.text != "null") return std::nullopt;
                    where_is_not_null = true;
                } else if (t.kind == TokKind::Word && t.text == "null") {
                    where_is_null = true;
                } else return std::nullopt;
                t = lex.next();
            } else {
                where_op = t.kind;
                if (where_op != TokKind::Eq && where_op != TokKind::Ne &&
                    where_op != TokKind::Lt && where_op != TokKind::Le &&
                    where_op != TokKind::Gt && where_op != TokKind::Ge) return std::nullopt;
                t = lex.next();
                if (t.kind == TokKind::Colon) {
                    t = lex.next();
                    const auto vit = vars_.find(t.text);
                    if (vit == vars_.end() || vit->second.is_table) {
                        throw ScriptError(UGARIT_ERR_NOT_FOUND, "Unknown bind variable :" + t.text);
                    }
                    where_val = vit->second.scalar_val;
                } else if (t.kind == TokKind::String) {
                    where_val = t.text;
                } else if (t.kind == TokKind::Number) {
                    std::int64_t iv = 0;
                    const auto [p, ec] = std::from_chars(t.text.data(), t.text.data() + t.text.size(), iv);
                    if (ec == std::errc{} && p == t.text.data() + t.text.size()) where_val = iv;
                    else {
                        double dv = 0;
                        std::from_chars(t.text.data(), t.text.data() + t.text.size(), dv);
                        where_val = dv;
                    }
                } else if (t.kind == TokKind::Word && t.text == "true") where_val = true;
                else if (t.kind == TokKind::Word && t.text == "false") where_val = false;
                else return std::nullopt;
                t = lex.next();
            }
        }

        std::optional<std::size_t> limit;
        std::size_t offset = 0;
        if (t.kind == TokKind::Word && t.text == "limit") {
            t = lex.next();
            if (t.kind != TokKind::Number) return std::nullopt;
            std::size_t lv = 0;
            std::from_chars(t.text.data(), t.text.data() + t.text.size(), lv);
            limit = lv;
            t = lex.next();
            if (t.kind == TokKind::Word && t.text == "offset") {
                t = lex.next();
                if (t.kind != TokKind::Number) return std::nullopt;
                std::from_chars(t.text.data(), t.text.data() + t.text.size(), offset);
                t = lex.next();
            }
        }
        if (t.kind != TokKind::End) return std::nullopt;

        QueryResult out;
        std::vector<std::size_t> col_idx;
        if (star) {
            out.columns = src.columns;
            for (std::size_t i = 0; i < src.columns.size(); ++i) col_idx.push_back(i);
        } else {
            for (const auto &cn : proj_cols) {
                bool found = false;
                for (std::size_t i = 0; i < src.columns.size(); ++i) {
                    if (src.columns[i].name == cn) {
                        out.columns.push_back(src.columns[i]);
                        col_idx.push_back(i);
                        found = true;
                        break;
                    }
                }
                if (!found) throw ScriptError(UGARIT_ERR_INVALID_ARG, "Unknown column in table variable SELECT: " + cn);
            }
        }

        std::size_t skipped = 0;
        for (const auto &r : src.rows) {
            if (where_col) {
                const auto &cv = r[*where_col];
                const bool is_n = std::holds_alternative<std::monostate>(cv);
                if (where_is_null) { if (!is_n) continue; }
                else if (where_is_not_null) { if (is_n) continue; }
                else {
                    if (is_n || std::holds_alternative<std::monostate>(where_val)) continue;
                    Expr lhs_e{Expr::Op::Literal, cv, {}, {}, ColumnType::INT64, nullptr, nullptr, {}, {}, nullptr};
                    Expr rhs_e{Expr::Op::Literal, where_val, {}, {}, ColumnType::INT64, nullptr, nullptr, {}, {}, nullptr};
                    Expr cmp_e{Expr::Op::Eq, {}, {}, {}, ColumnType::INT64,
                               std::make_shared<Expr>(lhs_e), std::make_shared<Expr>(rhs_e), {}, {}, nullptr};
                    if (where_op == TokKind::Ne) cmp_e.op = Expr::Op::Ne;
                    else if (where_op == TokKind::Lt) cmp_e.op = Expr::Op::Lt;
                    else if (where_op == TokKind::Le) cmp_e.op = Expr::Op::Le;
                    else if (where_op == TokKind::Gt) cmp_e.op = Expr::Op::Gt;
                    else if (where_op == TokKind::Ge) cmp_e.op = Expr::Op::Ge;
                    if (!eval_cond(cmp_e)) continue;
                }
            }
            if (skipped < offset) { ++skipped; continue; }
            if (limit && out.rows.size() >= *limit) break;
            std::vector<Value> projected;
            projected.reserve(col_idx.size());
            for (const auto ci : col_idx) projected.push_back(r[ci]);
            out.rows.push_back(std::move(projected));
        }
        return out;
    }

    void exec_block(const std::vector<StmtPtr> &stmts) {
        std::vector<StmtPtr> handlers;
        for (const auto &s : stmts) {
            if (s->kind == Stmt::Kind::DeclareHandler) {
                handlers.push_back(s);
            }
        }
        try {
            for (const auto &s : stmts) {
                if (returned_) return;
                if (s->kind == Stmt::Kind::DeclareHandler) continue;
                exec_stmt(*s);
            }
        } catch (const ScriptError &err) {
            if (!err.catchable || handlers.empty()) throw;
            for (const auto &hs : handlers.back()->body) {
                if (returned_) return;
                exec_stmt(*hs);
            }
        }
    }

    void exec_stmt(const Stmt &s) {
        tick();
        switch (s.kind) {
        case Stmt::Kind::DeclareHandler:
            return;
        case Stmt::Kind::DeclareVar: {
            VarSlot slot;
            if (const auto *tt = std::get_if<TableType>(&s.decl_type)) {
                slot.is_table = true;
                slot.table_type = *tt;
                slot.table_val.columns = tt->columns;
            } else {
                slot.scalar_type = std::get<ColumnType>(s.decl_type);
                slot.scalar_val = s.expr ? coerce_to_type(eval_expr(*s.expr), slot.scalar_type) : Value{std::monostate{}};
            }
            vars_[s.name] = std::move(slot);
            return;
        }
        case Stmt::Kind::AssignScalar: {
            auto it = vars_.find(s.name);
            if (it == vars_.end() || it->second.is_table) {
                throw ScriptError(UGARIT_ERR_NOT_FOUND, "Unknown scalar variable: " + s.name);
            }
            it->second.scalar_val = coerce_to_type(eval_expr(*s.expr), it->second.scalar_type);
            return;
        }
        case Stmt::Kind::AssignSelect: {
            auto it = vars_.find(s.name);
            if (it == vars_.end() || !it->second.is_table) {
                throw ScriptError(UGARIT_ERR_NOT_FOUND, "Unknown table variable: " + s.name);
            }
            it->second.table_val = run_select_query(s.raw_sql);
            return;
        }
        case Stmt::Kind::SelectInto: {
            auto qres = run_select_query(s.raw_sql);
            if (qres.rows.empty()) {
                throw ScriptError(UGARIT_ERR_NOT_FOUND, "SELECT INTO returned no rows", true);
            }
            if (qres.rows.size() > 1U) {
                throw ScriptError(UGARIT_ERR_INVALID_ARG, "SELECT INTO returned more than one row", true);
            }
            if (qres.rows[0].size() != s.into_vars.size()) {
                throw ScriptError(UGARIT_ERR_INVALID_ARG, "SELECT INTO column count does not match variable count", true);
            }
            for (std::size_t i = 0; i < s.into_vars.size(); ++i) {
                auto it = vars_.find(s.into_vars[i]);
                if (it == vars_.end() || it->second.is_table) {
                    throw ScriptError(UGARIT_ERR_NOT_FOUND, "Unknown scalar variable in SELECT INTO: " + s.into_vars[i]);
                }
                it->second.scalar_val = coerce_to_type(qres.rows[0][i], it->second.scalar_type);
            }
            return;
        }
        case Stmt::Kind::ExecSql: {
            const auto resolved_sql = substitute_vars_in_sql(s.raw_sql);
            QueryResult qres;
            auto st = ctx_.exec_sql(resolved_sql, qres);
            if (!st.ok()) {
                const bool catchable = (st.code != UGARIT_ERR_PERMISSION_DENIED && st.code != UGARIT_ERR_LIMIT_EXCEEDED);
                throw ScriptError(st.code, st.message, catchable);
            }
            return;
        }
        case Stmt::Kind::Block:
            exec_block(s.body);
            return;
        case Stmt::Kind::If:
            for (const auto &[cond, branch] : s.branches) {
                if (eval_cond(*cond)) {
                    exec_block(branch);
                    return;
                }
            }
            exec_block(s.body);
            return;
        case Stmt::Kind::While: {
            std::size_t iters = 0;
            while (!returned_ && eval_cond(*s.expr)) {
                if (++iters > ctx_.limits.max_loop_iterations) {
                    throw ScriptError(UGARIT_ERR_LIMIT_EXCEEDED, "UgaritScript loop iteration limit exceeded", false);
                }
                try {
                    exec_block(s.body);
                } catch (const LoopContinue &) {
                    continue;
                } catch (const LoopBreak &) {
                    break;
                }
            }
            return;
        }
        case Stmt::Kind::For: {
            const auto start_v = std::get<std::int64_t>(coerce_to_type(eval_expr(*s.expr), ColumnType::INT64));
            const auto end_v = std::get<std::int64_t>(coerce_to_type(eval_expr(*s.expr2), ColumnType::INT64));
            VarSlot loop_slot;
            loop_slot.scalar_type = ColumnType::INT64;
            loop_slot.scalar_val = start_v;
            vars_[s.name] = loop_slot;
            std::size_t iters = 0;
            for (std::int64_t i = start_v; !returned_ && i <= end_v; ++i) {
                if (++iters > ctx_.limits.max_loop_iterations) {
                    throw ScriptError(UGARIT_ERR_LIMIT_EXCEEDED, "UgaritScript FOR loop iteration limit exceeded", false);
                }
                vars_[s.name].scalar_val = i;
                try {
                    exec_block(s.body);
                } catch (const LoopContinue &) {
                    continue;
                } catch (const LoopBreak &) {
                    break;
                }
            }
            return;
        }
        case Stmt::Kind::ForCursor: {
            auto qres = run_select_query(s.raw_sql);
            std::size_t iters = 0;
            std::vector<std::string> field_keys;
            field_keys.reserve(qres.columns.size());
            for (const auto &c : qres.columns) {
                field_keys.push_back(s.name + "." + c.name);
            }
            for (const auto &row : qres.rows) {
                if (returned_) break;
                if (++iters > ctx_.limits.max_loop_iterations) {
                    throw ScriptError(UGARIT_ERR_LIMIT_EXCEEDED, "UgaritScript cursor loop iteration limit exceeded", false);
                }
                for (std::size_t ci = 0; ci < qres.columns.size(); ++ci) {
                    VarSlot fs;
                    fs.scalar_type = qres.columns[ci].type;
                    fs.scalar_val = row[ci];
                    vars_[field_keys[ci]] = std::move(fs);
                }
                try {
                    exec_block(s.body);
                } catch (const LoopContinue &) {
                    continue;
                } catch (const LoopBreak &) {
                    break;
                }
            }
            for (const auto &fk : field_keys) vars_.erase(fk);
            return;
        }
        case Stmt::Kind::Break:
            throw LoopBreak{};
        case Stmt::Kind::Continue:
            throw LoopContinue{};
        case Stmt::Kind::Call: {
            if (!ctx_.call_nested) {
                throw ScriptError(UGARIT_ERR_INVALID_ARG, "Nested CALL not configured", false);
            }
            std::vector<Value> arg_vals;
            arg_vals.reserve(s.args.size());
            for (const auto &a : s.args) arg_vals.push_back(eval_expr(*a));
            QueryResult nested_out;
            auto st = ctx_.call_nested(RoutineKind::Procedure, s.name, arg_vals, nested_out, ctx_.depth + 1U);
            if (!st.ok()) {
                const bool catchable = (st.code != UGARIT_ERR_PERMISSION_DENIED && st.code != UGARIT_ERR_LIMIT_EXCEEDED);
                throw ScriptError(st.code, st.message, catchable);
            }
            if (!nested_out.rows.empty()) {
                RoutineSignature callee_sig;
                const bool have_sig = ctx_.get_routine_sig &&
                                      ctx_.get_routine_sig(RoutineKind::Procedure, s.name, callee_sig).ok();
                std::size_t out_col = 0;
                for (std::size_t i = 0; i < s.arg_var_names.size() && out_col < nested_out.rows[0].size(); ++i) {
                    if (have_sig && i < callee_sig.parameters.size()) {
                        if (callee_sig.parameters[i].mode == ParameterMode::In) continue;
                        if (std::holds_alternative<TableType>(callee_sig.parameters[i].type)) continue;
                    }
                    const auto &vn = s.arg_var_names[i];
                    if (vn.empty()) {
                        if (have_sig) ++out_col;
                        continue;
                    }
                    auto vit = vars_.find(vn);
                    if (vit != vars_.end() && !vit->second.is_table) {
                        vit->second.scalar_val = coerce_to_type(nested_out.rows[0][out_col++], vit->second.scalar_type);
                    }
                }
            }
            return;
        }
        case Stmt::Kind::Signal: {
            std::string msg = "SIGNAL SQLSTATE " + s.sqlstate;
            if (s.expr) {
                auto mv = coerce_to_type(eval_expr(*s.expr), ColumnType::TEXT);
                msg += ": " + std::get<std::string>(mv);
            }
            throw ScriptError(UGARIT_ERR_INVALID_ARG, std::move(msg), true);
        }
        case Stmt::Kind::Return:
            if (routine_.kind == RoutineKind::Function) {
                if (!s.expr) throw ScriptError(UGARIT_ERR_INVALID_ARG, "FUNCTION RETURN requires a value");
                if (std::holds_alternative<TableType>(*routine_.returns)) {
                    if (s.expr->op != Expr::Op::Var) {
                        throw ScriptError(UGARIT_ERR_INVALID_ARG, "Table-returning FUNCTION must return a table variable");
                    }
                    auto it = vars_.find(s.expr->name);
                    if (it == vars_.end() || !it->second.is_table) {
                        throw ScriptError(UGARIT_ERR_NOT_FOUND, "Unknown table variable in RETURN: " + s.expr->name);
                    }
                    return_table_ = it->second.table_val;
                } else {
                    return_scalar_ = coerce_to_type(eval_expr(*s.expr), std::get<ColumnType>(*routine_.returns));
                }
            }
            returned_ = true;
            return;
        }
    }

    ScriptContext &ctx_;
    const RoutineSignature &routine_;
    std::unordered_map<std::string, VarSlot> vars_;
    bool returned_ = false;
    Value return_scalar_{};
    QueryResult return_table_{};
};

} // namespace

Status execute_ugaritscript(ScriptContext &ctx,
                            const sql::RoutineSignature &routine,
                            const std::vector<sql::Value> &args,
                            sql::QueryResult &out) {
    ScriptRunner runner(ctx, routine);
    return runner.run(args, out);
}

} // namespace ugarit::dbms
