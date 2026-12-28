// CREATE, ALTER, DROP and TRUNCATE of MySQL in the words of the server

#include "my_translate.hpp"

#include <algorithm>
#include <cstdlib>
#include <utility>

namespace ugarit::connectors::mysqlproxy {

namespace {

[[noreturn]] void unsupported(const std::string &what) { throw SqlError{what + " is not supported by UgaritDB", 1235, "42000"}; }

struct Definition {
    std::vector<std::string> parts;   // the columns and constraints of CREATE TABLE
    std::vector<std::string> after;   // indexes, which the server makes in statements of their own
    std::vector<std::string> before;  // sequences for AUTO_INCREMENT
    std::vector<std::string> primary; // the columns with PRIMARY KEY
};

struct Target {
    std::string schema;
    std::string name;
    std::string sql;
    std::vector<std::string> columns; // to find a name that is written with other capital letters
};

std::string plain_name(const Token &t) { return t.s; } // MySQL keeps the capital letters of a name.

Target target_at(const Tokens &t, std::size_t &i, const Env &env) {
    const TableName n = read_table_name(t, i);
    const Tokens real = server_name(n, t[i], env);
    i = n.end;
    Target out{n.schema.empty() ? (env.database.empty() ? "public" : env.database) : real.front().s, real.back().s, to_sql(real), {}};
    if (const TableInfo *table = find_table(n, env))
        for (const ColumnInfo &c : table->columns) out.columns.push_back(c.name);
    return out;
}

TableInfo as_table(const Target &t) {
    TableInfo out;
    out.schema = t.schema;
    out.name = t.name;
    for (const std::string &c : t.columns) out.columns.push_back(column_of_type(c, "xml")); // Values stay as they are written.
    return out;
}

bool skip(const Tokens &t, std::size_t &i, std::initializer_list<const char *> words) {
    std::size_t k = i;
    for (const char *w : words)
        if (!is(t, k++, w)) return false;
    i = k;
    return true;
}

// (a, b(10) DESC): the names only. The server indexes whole values.
std::vector<std::string> column_list(const Tokens &t, std::size_t &i, const std::vector<std::string> &known = {}) {
    if (!is(t, i, "(")) throw SqlError{"A list of columns in brackets is missing"};
    const std::size_t end = closing(t, i);
    std::vector<std::string> out;
    for (const Tokens &c : split(t, i + 1, end)) {
        if (!is_name(c, 0)) unsupported("An index on an expression");
        const auto it = std::find_if(known.begin(), known.end(), [&](const std::string &n) { return same(n, c[0].s); });
        out.push_back(it != known.end() ? *it : plain_name(c[0]));
    }
    i = end + 1;
    return out;
}

std::string names_of(const std::vector<std::string> &names) {
    std::string out;
    for (const std::string &n : names) out += (out.empty() ? "" : ", ") + quote_name(n);
    return out;
}

std::string joined(const std::vector<std::string> &names, const char *between) {
    std::string out;
    for (const std::string &n : names) out += (out.empty() ? "" : between) + n;
    return out;
}

// KEY name (a, b), and the same behind ADD
std::string index_sql(const Tokens &t, std::size_t i, bool unique, const char *kind, const Target &table) {
    std::string name;
    if (is_name(t, i) && t[i].low != "using") name = plain_name(t[i++]);
    if (is(t, i, "using")) i += 2;
    const std::vector<std::string> cols = column_list(t, i, table.columns);
    if (name.empty()) name = table.name + "_" + joined(cols, "_");
    return std::string("CREATE ") + (unique ? "UNIQUE " : "") + "INDEX " + quote_name(name) + " ON " + table.sql + (*kind != '\0' ? std::string(" USING ") + kind : "") + " (" + names_of(cols) + ")";
}

std::string foreign_key(const Tokens &t, std::size_t i, const Target &table, const Env &env) { // behind FOREIGN KEY or, in a column, at REFERENCES
    std::string rule;
    if (!skip(t, i, {"references"})) throw SqlError{"FOREIGN KEY needs REFERENCES"};
    const Target other = target_at(t, i, env);
    std::vector<std::string> others;
    if (is(t, i, "(")) others = column_list(t, i, other.sql == table.sql ? table.columns : other.columns);
    else unsupported("REFERENCES without the names of the columns");
    while (i < t.size()) {
        if (skip(t, i, {"match"})) {
            ++i;
        } else if (is(t, i, "on") && (is(t, i + 1, "delete") || is(t, i + 1, "update"))) {
            const bool update = is(t, i + 1, "update");
            i += 2;
            std::string action = i < t.size() ? t[i].low : "";
            if (action == "set" || action == "no") action += " " + (i + 1 < t.size() ? t[++i].low : "");
            ++i;
            if (action == "no action") action = "restrict";
            if (update && action != "restrict") unsupported("ON UPDATE " + action + " of a foreign key");
            if (!update) rule = action == "cascade" ? " ON DELETE CASCADE" : action == "set null" ? " ON DELETE SET NULL" : action == "restrict" ? " ON DELETE RESTRICT" : throw SqlError{"ON DELETE " + action + " is not supported", 1235, "42000"};
        } else {
            break;
        }
    }
    return " REFERENCES " + other.sql + " (" + names_of(others) + ")" + rule;
}

struct ColumnType {
    std::string sql;
    std::string check; // of values that the type of MySQL limits, with $ for the name
    ColumnInfo info;   // to read the default
};

ColumnType read_type(const Tokens &t, std::size_t &i) {
    if (!is_name(t, i)) throw SqlError{"The type of a column is missing"};
    const std::string type = t[i++].low;
    std::vector<Tokens> sizes;
    if (is(t, i, "(")) {
        const std::size_t end = closing(t, i);
        sizes = split(t, i + 1, end);
        i = end + 1;
    }
    const auto size = [&](std::size_t k, int otherwise) { return k < sizes.size() && sizes[k].size() == 1 ? std::atoi(sizes[k][0].s.c_str()) : otherwise; };
    ColumnType out;
    const auto of = [&](const std::string &server) {
        out.sql = server;
        out.info = column_of_type("", server);
    };
    if ((type == "tinyint" || type == "bit") && size(0, type == "bit" ? 1 : 4) == 1) of("BOOLEAN");
    else if (type == "bool" || type == "boolean") of("BOOLEAN");
    else if (type == "tinyint" || type == "smallint" || type == "mediumint" || type == "int" || type == "integer" || type == "bigint" || type == "year" || type == "bit" || type == "serial") of("BIGINT");
    else if (type == "double" || type == "float" || type == "real") {
        if (is(t, i, "precision")) ++i;
        of("DOUBLE");
    } else if (type == "decimal" || type == "numeric" || type == "dec" || type == "fixed") {
        of("DECIMAL(" + std::to_string(size(0, 10)) + "," + std::to_string(size(1, 0)) + ")");
    } else if (type == "char" || type == "varchar" || type == "nchar" || type == "nvarchar" || type == "character") {
        if (is(t, i, "varying")) {
            ++i;
            if (is(t, i, "(")) i = closing(t, i) + 1;
        }
        of("TEXT");
        out.info.length = size(0, type.find("var") == std::string::npos ? 1 : 0);
        if (out.info.length > 0) out.check = "CHAR_LENGTH($) <= " + std::to_string(out.info.length);
    } else if (type == "tinytext" || type == "text" || type == "mediumtext" || type == "longtext" || type == "json" || type == "time") {
        of("TEXT");
    } else if (type == "enum") {
        of("TEXT");
        std::string list;
        for (const Tokens &v : sizes)
            if (v.size() == 1) list += (list.empty() ? "" : ", ") + quote(v[0].s);
        out.check = "$ IN (" + list + ")";
    } else if (type == "date") of("DATE");
    else if (type == "datetime" || type == "timestamp") of("TIMESTAMP");
    else if (type == "binary" || type == "varbinary" || type == "tinyblob" || type == "blob" || type == "mediumblob" || type == "longblob") of("BLOB");
    else if (type == "geometry" || type == "point" || type == "linestring" || type == "polygon" || type == "multipoint" || type == "multilinestring" || type == "multipolygon" || type == "geometrycollection") of("GEOMETRY");
    else if (type == "xml") of("XML");
    else throw SqlError{"The type " + type + " is not known", 1235, "42000"};
    return out;
}

std::string with_name(std::string check, const std::string &column) {
    const std::size_t at = check.find('$');
    return check.substr(0, at) + quote_name(column) + check.substr(at + 1);
}

// name type … of CREATE TABLE and ADD COLUMN
std::string column_sql(const Tokens &t, const Target &table, const Env &env, bool inline_checks, Definition &to) {
    if (!is_name(t, 0)) throw SqlError{"The name of a column is missing"};
    const std::string column = plain_name(t[0]);
    std::size_t i = 1;
    ColumnType type = read_type(t, i);
    type.info.name = column;
    std::string sql = quote_name(column) + " " + type.sql;
    std::string def;
    std::string checks;
    bool not_null = is(t, 1, "serial");
    bool counts = is(t, 1, "serial");
    const auto check = [&](const std::string &condition) {
        if (inline_checks) checks += " CHECK (" + condition + ")";
        else to.after.push_back("CHECK (" + condition + ")");
    };
    std::vector<std::string> own_checks;
    if (!type.check.empty()) own_checks.push_back(with_name(type.check, column));
    while (i < t.size()) {
        const std::string &s = t[i].low;
        if (s == "unsigned" || s == "zerofill" || s == "signed" || s == "binary" || s == "ascii" || s == "unicode" || s == "visible" || s == "null") {
            ++i;
        } else if (skip(t, i, {"character", "set"}) || skip(t, i, {"charset"}) || skip(t, i, {"collate"}) || skip(t, i, {"comment"}) || skip(t, i, {"column_format"}) || skip(t, i, {"storage"}) || skip(t, i, {"srid"})) {
            ++i;
        } else if (skip(t, i, {"not", "null"})) {
            not_null = true;
        } else if (skip(t, i, {"auto_increment"})) {
            counts = true;
        } else if (skip(t, i, {"primary", "key"}) || (s == "key" && ++i > 0)) {
            to.primary.push_back(column);
        } else if (skip(t, i, {"unique"})) {
            (void)skip(t, i, {"key"});
            to.after.push_back("CREATE UNIQUE INDEX " + quote_name(table.name + "_" + column) + " ON " + table.sql + " (" + quote_name(column) + ")");
        } else if (skip(t, i, {"default"})) {
            const bool minus = is(t, i, "-") || is(t, i, "+");
            const Tokens value = part(t, i, i + (minus ? 2 : 1));
            if (value.empty() || !is_literal(value, value.size() - 1) || is(t, i + value.size(), "(")) unsupported("DEFAULT " + (value.empty() ? std::string() : value[0].s) + ", because a default must be a value,");
            i += value.size();
            if (value[0].low != "null") def = " DEFAULT " + to_sql(value_for(type.info, value));
        } else if (skip(t, i, {"on", "update"})) {
            unsupported("ON UPDATE CURRENT_TIMESTAMP");
        } else if (skip(t, i, {"constraint"})) {
            if (is_name(t, i) && t[i].low != "check") ++i;
        } else if (skip(t, i, {"check"})) {
            const std::size_t end = closing(t, i);
            own_checks.push_back(to_sql(translate_expression(part(t, i + 1, end), as_table(table), env)));
            i = end + 1;
        } else if (s == "references") { // MySQL reads this in a column and ignores it.
            i = t.size();
        } else if (skip(t, i, {"first"})) { // New columns are always the last ones.
        } else if (skip(t, i, {"after"})) {
            ++i;
        } else if (s == "generated" || s == "as") {
            unsupported("A generated column");
        } else {
            throw SqlError{"You have an error in your SQL syntax near '" + t[i].s.substr(0, 60) + "'"};
        }
    }
    if (counts) {
        if (type.info.type != Type::bigint) throw SqlError{"Incorrect column specifier for column '" + column + "'", 1063, "42000"};
        to.before.push_back(quote_name(sequence_name(table.schema, table.name, column)));
    }
    if (not_null) sql += " NOT NULL";
    sql += def;
    for (const std::string &c : own_checks) {
        if (inline_checks) check(c);
        else to.parts.push_back("CHECK (" + c + ")");
    }
    return sql + checks;
}

// A constraint or an index in CREATE TABLE and behind ADD. False when a column comes here.
bool constraint(const Tokens &t, const Target &table, const Env &env, Definition &to) {
    std::size_t i = 0;
    std::string named;
    if (skip(t, i, {"constraint"}) && is_name(t, i) && t[i].low != "primary" && t[i].low != "unique" && t[i].low != "foreign" && t[i].low != "check") named = plain_name(t[i++]);
    const std::string constraint_name = named.empty() ? "" : "CONSTRAINT " + quote_name(named) + " ";
    if (skip(t, i, {"primary", "key"})) {
        if (is(t, i, "using")) i += 2;
        for (const std::string &c : column_list(t, i, table.columns)) to.primary.push_back(c);
    } else if (skip(t, i, {"foreign", "key"})) {
        if (is_name(t, i) && !is(t, i, "(")) ++i;
        const std::vector<std::string> cols = column_list(t, i, table.columns);
        to.parts.push_back(constraint_name + "FOREIGN KEY (" + names_of(cols) + ")" + foreign_key(t, i, table, env));
    } else if (skip(t, i, {"check"})) {
        to.parts.push_back("CHECK (" + to_sql(translate_expression(part(t, i + 1, closing(t, i)), as_table(table), env)) + ")");
    } else if (skip(t, i, {"unique"})) {
        if (!skip(t, i, {"key"})) (void)skip(t, i, {"index"});
        Tokens rest = part(t, i, t.size());
        if (!named.empty() && is(rest, 0, "(")) rest.insert(rest.begin(), name(named));
        to.after.push_back(index_sql(rest, 0, true, "", table));
    } else if (skip(t, i, {"fulltext"}) || skip(t, i, {"spatial"})) {
        const char *kind = t[i - 1].low == "fulltext" ? "FULLTEXT" : "SPATIAL";
        if (!skip(t, i, {"key"})) (void)skip(t, i, {"index"});
        to.after.push_back(index_sql(t, i, false, kind, table));
    } else if ((is(t, 0, "key") || is(t, 0, "index")) && t[0].kind == Kind::word) {
        to.after.push_back(index_sql(t, 1, false, "", table));
    } else {
        if (i > 0) throw SqlError{"The constraint is not known"};
        return false;
    }
    return true;
}

Translated create_table(const Tokens &t, std::size_t i, const Env &env) {
    Translated out;
    const bool unless = skip(t, i, {"if", "not", "exists"});
    const TableName n = read_table_name(t, i);
    if (find_table(n, env) != nullptr) {
        if (unless) return out;
        throw SqlError{"Table '" + n.name + "' already exists", 1050, "42S01"};
    }
    Target table = target_at(t, i, env);
    if (is(t, i, "like") || (is(t, i, "(") && is(t, i + 1, "like"))) unsupported("CREATE TABLE … LIKE");
    if (!is(t, i, "(") || is(t, i + 1, "select")) unsupported("CREATE TABLE … SELECT");
    const std::size_t end = closing(t, i);
    Definition d;
    std::vector<std::string> columns;
    const std::vector<Tokens> parts = split(t, i + 1, end);
    for (const Tokens &p : parts)
        if (is_name(p, 0)) table.columns.push_back(plain_name(p[0]));
    for (const Tokens &p : parts)
        if (!constraint(p, table, env, d)) columns.push_back(column_sql(p, table, env, false, d));
    std::string start;
    bool by_column = false;
    for (std::size_t k = end + 1; k < t.size(); ++k) {
        if (is(t, k, "partition")) unsupported("PARTITION BY in the way of MySQL");
        if (is(t, k, "select") || is(t, k, "as")) unsupported("CREATE TABLE … SELECT");
        const std::size_t v = is(t, k + 1, "=") ? k + 2 : k + 1;
        if (is(t, k, "auto_increment") && v < t.size() && t[v].kind == Kind::number) start = t[v].s;
        if (is(t, k, "engine") && v < t.size() && same(t[v].s, "columnstore")) by_column = true;
    }
    for (const std::string &s : d.before) out.sql.push_back("CREATE SEQUENCE " + s + (start.empty() ? "" : " START WITH " + start));
    if (!d.primary.empty()) columns.push_back("PRIMARY KEY (" + names_of(d.primary) + ")");
    columns.insert(columns.end(), d.parts.begin(), d.parts.end());
    out.sql.push_back(std::string("CREATE ") + (by_column ? "COLUMN" : "ROW") + " TABLE " + table.sql + " (" + joined(columns, ", ") + ")");
    out.sql.insert(out.sql.end(), d.after.begin(), d.after.end());
    return out;
}

// CREATE [UNIQUE | FULLTEXT | SPATIAL] INDEX name ON table (columns)
Translated create_index(const Tokens &t, std::size_t i, bool unique, const char *kind, const Env &env) {
    Translated out;
    if (!is_name(t, i)) throw SqlError{"The name of the index is missing"};
    const Token index = t[i++];
    if (is(t, i, "using")) i += 2;
    if (!skip(t, i, {"on"})) throw SqlError{"CREATE INDEX needs ON"};
    const Target table = target_at(t, i, env);
    Tokens rest = part(t, i, t.size());
    rest.insert(rest.begin(), name(plain_name(index)));
    out.sql.push_back(index_sql(rest, 0, unique, kind, table));
    return out;
}

std::string index_name(const Token &t, const TableInfo *table) {
    if (table != nullptr)
        for (const IndexInfo &x : table->indexes)
            if (same(x.name, t.s)) return x.name;
    return plain_name(t);
}

void drop_sequences(const TableInfo *table, const ColumnInfo *only, Translated &out) {
    if (table == nullptr) return;
    for (const ColumnInfo &c : table->columns)
        if (!c.sequence.empty() && (only == nullptr || only == &c)) out.sql.push_back("DROP SEQUENCE " + quote_name(c.sequence));
}

std::optional<Translated> alter_table(const Tokens &t, std::size_t i, const Env &env) {
    Translated out;
    const TableInfo *info = find_table(read_table_name(t, i), env);
    const Target table = target_at(t, i, env);
    if ((is(t, i, "disable") || is(t, i, "enable")) && is(t, i + 1, "keys")) return out; // from mysqldump
    static const std::vector<std::string> own{"set", "attach", "detach", "enable", "partition", "reset", "distribute"};
    if (i < t.size() && std::find(own.begin(), own.end(), t[i].low) != own.end()) return std::nullopt;
    for (const Tokens &p : split(t, i, t.size())) {
        std::size_t k = 0;
        if (p.empty()) throw SqlError{"ALTER TABLE has an empty part"};
        if (skip(p, k, {"add"})) {
            Definition d;
            const Tokens rest = part(p, k, p.size());
            if (constraint(rest, table, env, d)) {
                if (!d.primary.empty()) unsupported("Adding a primary key later");
                if (!d.parts.empty()) unsupported("Adding a foreign key or a CHECK later");
            } else {
                (void)skip(p, k, {"column"});
                std::vector<Tokens> added{part(p, k, p.size())};
                if (is(p, k, "(")) added = split(p, k + 1, closing(p, k));
                for (const Tokens &c : added) {
                    const std::string column = column_sql(c, table, env, true, d);
                    if (!d.before.empty()) unsupported("Adding a column with AUTO_INCREMENT later");
                    if (!d.primary.empty()) unsupported("Adding a primary key later");
                    out.sql.push_back("ALTER TABLE " + table.sql + " ADD COLUMN " + column);
                }
            }
            out.sql.insert(out.sql.end(), d.after.begin(), d.after.end());
        } else if (skip(p, k, {"drop"})) {
            if (is(p, k, "primary") || is(p, k, "foreign") || is(p, k, "constraint") || is(p, k, "check")) unsupported("Dropping a key or a constraint");
            if (skip(p, k, {"index"}) || skip(p, k, {"key"})) {
                if (!is_name(p, k)) throw SqlError{"The name of the index is missing"};
                out.sql.push_back("DROP INDEX " + quote_name(index_name(p[k], info)) + " ON " + table.sql);
            } else {
                (void)skip(p, k, {"column"});
                if (!is_name(p, k)) throw SqlError{"The name of the column is missing"};
                const ColumnInfo *c = info != nullptr ? info->column(p[k].s) : nullptr;
                out.sql.push_back("ALTER TABLE " + table.sql + " DROP COLUMN " + quote_name(c != nullptr ? c->name : plain_name(p[k])));
                if (c != nullptr) drop_sequences(info, c, out);
            }
        } else if (is(p, 0, "convert") && is(p, 1, "to") && !is(p, 2, "character") && !is(p, 2, "charset")) {
            return std::nullopt; // CONVERT TO COLUMN of the server
        } else if (is(p, 0, "convert") || is(p, 0, "engine") || is(p, 0, "comment") || is(p, 0, "default") || is(p, 0, "character") || is(p, 0, "charset") || is(p, 0, "collate") || is(p, 0, "algorithm") || is(p, 0, "lock") ||
                   is(p, 0, "row_format") || is(p, 0, "force") || is(p, 0, "auto_increment")) {
            // Without a meaning here
        } else if (is(p, 0, "modify") || is(p, 0, "change") || is(p, 0, "rename") || is(p, 0, "alter")) {
            unsupported("ALTER TABLE … " + p[0].s);
        } else {
            return std::nullopt;
        }
    }
    return out;
}

std::optional<Translated> drop(const Tokens &t, const Env &env) {
    Translated out;
    std::size_t i = 1;
    (void)skip(t, i, {"temporary"});
    if (is(t, i, "table") || is(t, i, "tables") || is(t, i, "view")) {
        const bool view = is(t, i++, "view");
        const bool unless = skip(t, i, {"if", "exists"});
        for (Tokens p : split(t, i, t.size())) {
            if (!p.empty() && (p.back().low == "cascade" || p.back().low == "restrict")) p.pop_back();
            std::size_t k = 0;
            const TableInfo *info = find_table(read_table_name(p, k), env);
            const Target table = target_at(p, k, env);
            if (info == nullptr || info->view != view) {
                if (unless) continue;
                throw SqlError{"Unknown table '" + table.schema + "." + table.name + "'", 1051, "42S02"};
            }
            out.sql.push_back(std::string("DROP ") + (view ? "VIEW " : "TABLE ") + table.sql);
            drop_sequences(info, nullptr, out);
        }
        return out;
    }
    if (is(t, i, "database") || is(t, i, "schema")) {
        ++i;
        const bool unless = skip(t, i, {"if", "exists"});
        if (!is_name(t, i)) throw SqlError{"The name of the database is missing"};
        const auto schema = env.model->schema(t[i].s);
        if (!schema && unless) return out;
        if (!schema) throw SqlError{"Can't drop database '" + t[i].s + "'; database doesn't exist", 1008, "HY000"};
        out.sql.push_back("DROP SCHEMA " + quote_name(*schema));
        return out;
    }
    if (is(t, i, "index") && is_name(t, i + 1) && is(t, i + 2, "on")) {
        std::size_t k = i + 3;
        const TableInfo *info = find_table(read_table_name(t, k), env);
        out.sql.push_back("DROP INDEX " + quote_name(index_name(t[i + 1], info)) + " ON " + target_at(t, k, env).sql);
        return out;
    }
    if ((is(t, i, "procedure") || is(t, i, "function") || is(t, i, "trigger")) && is(t, i + 1, "if") && is(t, i + 2, "exists") && is_name(t, i + 3)) {
        const std::string kind = t[i].low;
        const TableName n = read_table_name(t, i + 3);
        bool known = false;
        if (kind == "trigger") {
            for (const TriggerInfo &x : env.model->triggers) known = known || same(x.name, n.name);
        } else {
            for (const auto &[routine, procedure] : env.model->routines) known = known || (same(routine, n.name) && procedure == (kind == "procedure"));
        }
        if (!known) return out;
        Tokens sql = part(t, 0, i + 1);
        append(sql, part(t, i + 3, t.size()));
        out.sql.push_back(to_sql(sql));
        return out;
    }
    return std::nullopt;
}

} // namespace

std::optional<Translated> translate_definition(const Statement &s, const Env &env) {
    const Tokens &t = s.tokens;
    Translated out;
    if (is(t, 0, "truncate")) {
        std::size_t i = is(t, 1, "table") ? 2 : 1;
        out.sql.push_back("DELETE FROM " + target_at(t, i, env).sql);
        return out;
    }
    if (is(t, 0, "drop")) return drop(t, env);
    if (is(t, 0, "alter") && is(t, 1, "table")) return alter_table(t, 2, env);
    if (is(t, 0, "alter") && (is(t, 1, "database") || is(t, 1, "schema"))) return out; // Only its character set could change.
    if (is(t, 0, "rename")) unsupported("Renaming a table");
    if (!is(t, 0, "create")) return std::nullopt;

    std::size_t i = 1;
    if (is(t, 1, "temporary")) unsupported("A temporary table");
    if (skip(t, i, {"table"})) return create_table(t, i, env);
    if (skip(t, i, {"database"}) || skip(t, i, {"schema"})) {
        const bool unless = skip(t, i, {"if", "not", "exists"});
        if (!is_name(t, i)) throw SqlError{"The name of the database is missing"};
        if (env.model->schema(t[i].s)) {
            if (unless) return out;
            throw SqlError{"Can't create database '" + t[i].s + "'; database exists", 1007, "HY000"};
        }
        out.sql.push_back("CREATE SCHEMA " + quote_name(plain_name(t[i])));
        return out;
    }
    if (skip(t, i, {"index"})) return create_index(t, i, false, "", env);
    if (skip(t, i, {"unique", "index"})) return create_index(t, i, true, "", env);
    if (skip(t, i, {"fulltext", "index"})) return create_index(t, i, false, "FULLTEXT", env);
    if (skip(t, i, {"spatial", "index"})) return create_index(t, i, false, "SPATIAL", env);

    // CREATE [OR REPLACE] [ALGORITHM = …] [DEFINER = …] [SQL SECURITY …] VIEW
    const bool replace = skip(t, i, {"or", "replace"});
    while (i < t.size() && !is(t, i, "view")) {
        if (skip(t, i, {"algorithm", "="})) ++i;
        else if (skip(t, i, {"sql", "security"})) ++i;
        else if (skip(t, i, {"definer", "="})) {
            ++i;
            if (is(t, i, "(")) i = closing(t, i) + 1;
            else if (i < t.size() && t[i].kind == Kind::variable) ++i; // `user`@`host`
        } else {
            break;
        }
    }
    if (!skip(t, i, {"view"})) return std::nullopt;
    const Target view = target_at(t, i, env);
    std::string sql = std::string("CREATE ") + (replace ? "OR REPLACE " : "") + "VIEW " + view.sql;
    if (is(t, i, "(")) sql += " (" + names_of(column_list(t, i)) + ")";
    if (!skip(t, i, {"as"})) throw SqlError{"CREATE VIEW needs AS"};
    Tokens query = part(t, i, t.size());
    if (query.size() > 3 && query[query.size() - 2].low == "check" && query.back().low == "option") {
        std::size_t with = query.size();
        while (with > 0 && query[with - 1].low != "with") --with;
        query.resize(with > 0 ? with - 1 : 0);
    }
    if (is(query, 0, "(") && closing(query, 0) == query.size() - 1) query = part(query, 1, query.size() - 1);
    out.sql.push_back(sql + " AS " + to_sql(translate_query(query, env)));
    return out;
}

} // namespace ugarit::connectors::mysqlproxy
