#pragma once

#include <cstddef>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace ugarit::connectors::mysqlproxy {

// The parts of sql_mode that change how SQL is read
struct SqlMode {
    bool ansi_quotes = false;
    bool pipes_as_concat = false;
    bool no_backslash_escapes = false;
};

enum class Kind {
    word,
    quoted,   // `name`, or "name" with ANSI_QUOTES
    text,
    number,
    blob,     // x'00ff', 0x00ff or b'01'
    param,    // ?
    variable, // @name or @@name
    symbol
};

struct Token {
    Kind kind = Kind::symbol;
    std::string s;   // the value: of a text without quotes and escapes, of a blob its bytes, of a name without quotes
    std::string low; // words, variables and symbols in lower case
    bool fixed = false; // a name that is already the one of the server
    std::size_t begin = 0; // the place in the source
    std::size_t end = 0;
};

using Tokens = std::vector<Token>;

struct Statement {
    std::string_view source;
    Tokens tokens;
};

struct SqlError {
    std::string message;
    unsigned short code = 1064;
    const char *sqlstate = "42000";
};

std::string lower(std::string_view s);
bool same(std::string_view a, std::string_view b); // without regard to capital letters

Token symbol(std::string s);
Token word(std::string s);
Token text(std::string s);
Token number(std::string s);
Token name(std::string s);

// Cuts a request into its statements. Throws SqlError.
std::vector<Statement> read_statements(std::string_view sql, const SqlMode &mode);
Tokens tokenize(std::string_view sql, const SqlMode &mode = {});

bool is(const Tokens &t, std::size_t i, std::string_view s);
bool is_name(const Tokens &t, std::size_t i);
bool is_literal(const Tokens &t, std::size_t i);
// Words that cannot be the name of a column or of an alias
bool reserved(const Token &t);
std::size_t closing(const Tokens &t, std::size_t i);
Tokens part(const Tokens &t, std::size_t from, std::size_t to);
void append(Tokens &out, const Tokens &more);
// The parts of a list between from and to, without the commas inside brackets.
std::vector<Tokens> split(const Tokens &t, std::size_t from, std::size_t to, std::string_view by = ",");

std::string quote(std::string_view s);
std::string quote_name(std::string_view s);
std::string hex(std::string_view bytes);
// The SQL for UgaritDB
std::string to_sql(const Tokens &t);

} // namespace ugarit::connectors::mysqlproxy
