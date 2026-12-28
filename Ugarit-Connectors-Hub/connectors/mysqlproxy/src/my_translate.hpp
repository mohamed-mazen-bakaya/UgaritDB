#pragma once

#include "my_model.hpp"
#include "my_sql.hpp"

#include <functional>

namespace ugarit::connectors::mysqlproxy {

// What a statement means depends on the session.
struct Env {
    const Model *model = nullptr;
    std::string database; // empty when none is chosen
    SqlMode mode;
    std::string user;     // name@host
    // The value of @name or @@name. Throws SqlError for a name that is not known.
    std::function<Token(const std::string &)> variable;
    // New numbers of a sequence
    std::function<std::vector<std::int64_t>(const std::string &, std::size_t)> next_ids;
    std::int64_t connection_id = 0;
    std::uint64_t last_insert_id = 0;
    std::int64_t row_count = -1;
    std::uint64_t found_rows = 0;
    bool cast_values = false; // expressions get the type of the column that they are written to
};

// A column that a SELECT gives
struct Item {
    std::string name;
    const TableInfo *table = nullptr;
    const ColumnInfo *column = nullptr;
    bool open = false; // * of a table whose columns are not known
};

struct Translated {
    std::vector<std::string> sql; // run one after the other, all or none
    std::vector<Item> items;
    std::uint64_t last_id = 0;    // the first new number of an AUTO_INCREMENT column
    // UPDATE … LIMIT 5 works when this query counts no more rows than that.
    std::string count;
    std::int64_t limit = 0;
};

// @variables, DATABASE(), LAST_INSERT_ID() and the like as values
void put_values(Tokens &t, const Env &env);
// The columns of a SELECT with the names that MySQL gives them
std::vector<Item> select_items(const Statement &s, const Env &env);
// SELECT, INSERT, UPDATE and DELETE
Translated translate(const Statement &s, const Env &env);
// CREATE, ALTER, DROP, RENAME and TRUNCATE. Empty when the statement goes to the server as it is.
std::optional<Translated> translate_definition(const Statement &s, const Env &env);
// One expression, for CHECK
Tokens translate_expression(const Tokens &t, const TableInfo &table, const Env &env);
Tokens translate_query(const Tokens &t, const Env &env);

struct TableName {
    std::string schema; // as written, empty without one
    std::string name;
    std::size_t end = 0;
};
// The name of a table at i. Its words can be in backticks.
TableName read_table_name(const Tokens &t, std::size_t i);
// The table as the server names it: found without regard to capital letters, otherwise as written
Tokens server_name(const TableName &n, const Token &written, const Env &env);
const TableInfo *find_table(const TableName &n, const Env &env);

// A value in the form that a column takes. Throws SqlError when it does not fit.
Tokens value_for(const ColumnInfo &c, const Tokens &value);

} // namespace ugarit::connectors::mysqlproxy
