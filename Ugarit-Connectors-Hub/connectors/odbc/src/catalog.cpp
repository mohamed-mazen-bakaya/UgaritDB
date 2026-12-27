#include "driver.hpp"
#include "text.hpp"

#include <algorithm>
#include <charconv>
#include <map>

namespace ugarit::odbc {
namespace {

using Key = std::pair<std::string, std::string>;

const Cell null_cell{};
Cell number(std::int64_t value) { return value; }

Column text_column(const char *name) { return {name, SQL_WVARCHAR, 128, 0, SQL_NULLABLE}; }
Column number_column(const char *name) { return {name, SQL_INTEGER, 10, 0, SQL_NULLABLE}; }

// A name that starts with # is a number.
Rows make(std::initializer_list<const char *> names) {
    Rows out;
    for (const char *name : names) out.columns.push_back(*name == '#' ? number_column(name + 1) : text_column(name));
    return out;
}

std::string text_of(const Cell &cell) {
    const auto *text = std::get_if<std::string>(&cell);
    return text ? *text : std::string();
}

std::int64_t int_of(const Cell &cell) {
    const auto *value = std::get_if<std::int64_t>(&cell);
    return value ? *value : 0;
}

// The server names an object of the schema public without a schema.
Key split(const std::string &name) {
    const auto dot = name.find('.');
    return dot == std::string::npos ? Key{"public", name} : Key{name.substr(0, dot), name.substr(dot + 1U)};
}

bool fits(const std::string *pattern, const std::string &value) { return !pattern || like(value, *pattern); }
bool equal(const std::string *wanted, const std::string &value) { return !wanted || *wanted == value; }

// information_schema.key_column_usage came after 1.0.0.
Rows key_columns(Connection &connection) {
    try {
        return connection.run("SELECT constraint_name, constraint_type, table_name, column_name, ordinal_position, "
                              "referenced_table_name, referenced_column_name, delete_rule FROM information_schema.key_column_usage");
    } catch (const Failure &failure) {
        if (failure.diagnostic.native != UGARIT_ERR_NOT_FOUND) throw;
    }
    Rows out;
    for (auto &row : connection.run("SELECT table_name, detail FROM information_schema.table_constraints WHERE constraint_type = 'PRIMARY KEY'").rows) {
        if (text_of(row[1]) == "COMPOSITE") continue;
        out.rows.push_back({null_cell, std::string("PRIMARY KEY"), row[0], row[1], number(1), null_cell, null_cell, null_cell});
    }
    return out;
}

struct Type {
    const char *name;
    SQLSMALLINT type;
    SQLINTEGER size;
    const char *prefix;
    const char *parameters;
    SQLSMALLINT scale;
    int radix;
};

constexpr Type types[] = {
    {"BOOLEAN", SQL_BIT, 1, nullptr, nullptr, 0, 0},
    {"BIGINT", SQL_BIGINT, 19, nullptr, nullptr, 0, 10},
    {"BLOB", SQL_LONGVARBINARY, 16777216, "X'", nullptr, 0, 0},
    {"TEXT", SQL_WLONGVARCHAR, 16777216, "'", nullptr, 0, 0},
    {"DECIMAL", SQL_DECIMAL, 18, "'", "precision,scale", 18, 10},
    {"INTEGER", SQL_INTEGER, 10, nullptr, nullptr, 0, 10},
    {"DOUBLE", SQL_DOUBLE, 15, nullptr, nullptr, 0, 10},
    {"VARCHAR", SQL_WVARCHAR, 16777216, "'", nullptr, 0, 0},
    {"DATE", SQL_TYPE_DATE, 10, "'", nullptr, 0, 0},
    {"TIMESTAMP", SQL_TYPE_TIMESTAMP, 26, "'", nullptr, 6, 0},
};

// The entry for a type of information_schema.columns, with the size of DECIMAL(p,s).
Type find_type(const std::string &name) {
    const auto paren = name.find('(');
    const auto base = name.substr(0, paren);
    for (const auto &entry : types) {
        if (base != entry.name) continue;
        Type out = entry;
        if (out.type == SQL_DECIMAL && paren != std::string::npos) {
            int precision = 18, scale = 0;
            const char *end = name.data() + name.size();
            const auto first = std::from_chars(name.data() + paren + 1U, end, precision);
            if (first.ptr != end && *first.ptr == ',') (void)std::from_chars(first.ptr + 1, end, scale);
            out.size = precision;
            out.scale = static_cast<SQLSMALLINT>(scale);
        }
        return out;
    }
    return {"TEXT", SQL_WLONGVARCHAR, 16777216, "'", nullptr, 0, 0};
}

SQLSMALLINT verbose(SQLSMALLINT type) {
    return type == SQL_TYPE_DATE || type == SQL_TYPE_TIMESTAMP ? SQL_DATETIME : type;
}

Cell datetime_code(SQLSMALLINT type) {
    return type == SQL_TYPE_DATE ? number(SQL_CODE_DATE) : type == SQL_TYPE_TIMESTAMP ? number(SQL_CODE_TIMESTAMP) : null_cell;
}

} // namespace

Rows no_rows(std::initializer_list<const char *> columns) { return make(columns); }

Rows list_tables(Connection &connection, const std::string *catalog, const std::string *schema, const std::string *table, const std::string *wanted) {
    auto out = make({"TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME", "TABLE_TYPE", "REMARKS"});
    const auto empty = [](const std::string *text) { return !text || text->empty(); };
    if (catalog && *catalog == SQL_ALL_CATALOGS && empty(schema) && empty(table)) return out;
    if (schema && *schema == SQL_ALL_SCHEMAS && catalog && catalog->empty() && table && table->empty()) {
        for (auto &row : connection.run("SELECT schema_name FROM information_schema.schemata ORDER BY schema_name").rows)
            out.rows.push_back({null_cell, row[0], null_cell, null_cell, null_cell});
        return out;
    }
    if (wanted && *wanted == SQL_ALL_TABLE_TYPES && catalog && catalog->empty() && schema && schema->empty() && table && table->empty()) {
        for (const char *type : {"TABLE", "VIEW"}) out.rows.push_back({null_cell, null_cell, null_cell, std::string(type), null_cell});
        return out;
    }
    std::vector<std::string> kinds;
    if (!empty(wanted) && *wanted != SQL_ALL_TABLE_TYPES) {
        std::string word;
        for (const char c : *wanted + ",") {
            if (c == ',') {
                if (!word.empty()) kinds.push_back(word);
                word.clear();
            } else if (c != '\'' && c != ' ') {
                word.push_back(static_cast<char>(c >= 'a' && c <= 'z' ? c - ('a' - 'A') : c));
            }
        }
    }
    for (auto &row : connection.run("SELECT table_name, table_type, storage_kind FROM information_schema.tables ORDER BY table_type, table_name").rows) {
        const auto [in, name] = split(text_of(row[0]));
        const std::string kind = text_of(row[1]) == "VIEW" ? "VIEW" : "TABLE";
        if (!fits(schema, in) || !fits(table, name)) continue;
        if (!kinds.empty() && std::find(kinds.begin(), kinds.end(), kind) == kinds.end()) continue;
        out.rows.push_back({null_cell, in, name, kind, kind == "TABLE" ? row[2] : null_cell});
    }
    return out;
}

Rows list_columns(Connection &connection, const std::string *schema, const std::string *table, const std::string *column) {
    auto out = make({"TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME", "COLUMN_NAME", "#DATA_TYPE", "TYPE_NAME", "#COLUMN_SIZE", "#BUFFER_LENGTH",
                     "#DECIMAL_DIGITS", "#NUM_PREC_RADIX", "#NULLABLE", "REMARKS", "COLUMN_DEF", "#SQL_DATA_TYPE", "#SQL_DATETIME_SUB",
                     "#CHAR_OCTET_LENGTH", "#ORDINAL_POSITION", "IS_NULLABLE"});
    const auto rows = connection.run("SELECT table_name, column_name, ordinal_position, data_type, is_nullable, column_default "
                                     "FROM information_schema.columns ORDER BY table_name, ordinal_position");
    for (const auto &row : rows.rows) {
        const auto [in, name] = split(text_of(row[0]));
        const auto column_name = text_of(row[1]);
        if (!fits(schema, in) || !fits(table, name) || !fits(column, column_name)) continue;
        const auto type = find_type(text_of(row[3]));
        const bool nullable = text_of(row[4]) == "YES";
        const bool exact = type.type == SQL_BIGINT || type.type == SQL_DECIMAL || type.type == SQL_TYPE_TIMESTAMP;
        const bool text = type.type == SQL_WLONGVARCHAR;
        out.rows.push_back({null_cell, in, name, column_name, number(type.type), std::string(type.name), number(type.size),
                            number(text ? type.size * 2LL : type.type == SQL_DECIMAL ? type.size + 2LL : type.type == SQL_TYPE_DATE ? 6 : type.type == SQL_TYPE_TIMESTAMP ? 16 : type.size > 19 ? type.size : 8),
                            exact ? number(type.scale) : null_cell, type.radix ? number(type.radix) : null_cell,
                            number(nullable ? SQL_NULLABLE : SQL_NO_NULLS), null_cell, row[5], number(verbose(type.type)),
                            datetime_code(type.type), text ? number(type.size * 2LL) : null_cell, row[2], std::string(nullable ? "YES" : "NO")});
    }
    return out;
}

Rows list_primary_keys(Connection &connection, const std::string *schema, const std::string *table) {
    auto out = make({"TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME", "COLUMN_NAME", "#KEY_SEQ", "PK_NAME"});
    for (const auto &row : key_columns(connection).rows) {
        const auto [in, name] = split(text_of(row[2]));
        if (text_of(row[1]) != "PRIMARY KEY" || !equal(schema, in) || !equal(table, name)) continue;
        out.rows.push_back({null_cell, in, name, row[3], row[4], row[0]});
    }
    return out;
}

Rows list_foreign_keys(Connection &connection, const std::string *parent_schema, const std::string *parent,
                       const std::string *child_schema, const std::string *child) {
    auto out = make({"PKTABLE_CAT", "PKTABLE_SCHEM", "PKTABLE_NAME", "PKCOLUMN_NAME", "FKTABLE_CAT", "FKTABLE_SCHEM", "FKTABLE_NAME",
                     "FKCOLUMN_NAME", "#KEY_SEQ", "#UPDATE_RULE", "#DELETE_RULE", "FK_NAME", "PK_NAME", "#DEFERRABILITY"});
    for (const auto &row : key_columns(connection).rows) {
        if (text_of(row[1]) != "FOREIGN KEY") continue;
        const auto [in, name] = split(text_of(row[2]));
        const auto [to_schema, to_name] = split(text_of(row[5]));
        if (!equal(parent_schema, to_schema) || !equal(parent, to_name) || !equal(child_schema, in) || !equal(child, name)) continue;
        out.rows.push_back({null_cell, to_schema, to_name, row[6], null_cell, in, name, row[3], row[4], number(SQL_RESTRICT),
                            number(text_of(row[7]) == "CASCADE" ? SQL_CASCADE : SQL_RESTRICT), row[0], null_cell, number(SQL_NOT_DEFERRABLE)});
    }
    return out;
}

Rows list_indexes(Connection &connection, const std::string *schema, const std::string *table, bool unique_only) {
    auto out = make({"TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME", "#NON_UNIQUE", "INDEX_QUALIFIER", "INDEX_NAME", "#TYPE", "#ORDINAL_POSITION",
                     "COLUMN_NAME", "ASC_OR_DESC", "#CARDINALITY", "#PAGES", "FILTER_CONDITION"});
    const auto add = [&](const Cell &on, bool unique, const Cell &index, const Cell &position, const Cell &column) {
        const auto [in, name] = split(text_of(on));
        if (!equal(schema, in) || !equal(table, name) || (unique_only && !unique)) return;
        out.rows.push_back({null_cell, in, name, number(unique ? SQL_FALSE : SQL_TRUE), null_cell, index, number(SQL_INDEX_OTHER), position,
                            column, std::string("A"), null_cell, null_cell, null_cell});
    };
    for (const auto &row : key_columns(connection).rows) {
        if (text_of(row[1]) == "PRIMARY KEY") add(row[2], true, std::string("PRIMARY"), row[4], row[3]);
    }
    try {
        for (const auto &row : connection.run("SELECT table_name, index_name, column_name, ordinal_position, is_unique FROM information_schema.indexes").rows) {
            const auto *unique = std::get_if<bool>(&row[4]);
            add(row[0], unique && *unique, row[1], row[3], row[2]);
        }
    } catch (const Failure &failure) {
        if (failure.diagnostic.native != UGARIT_ERR_NOT_FOUND) throw;
    }
    std::stable_sort(out.rows.begin(), out.rows.end(), [](const auto &left, const auto &right) { return int_of(left[3]) < int_of(right[3]); });
    return out;
}

Rows list_row_identifiers(Connection &connection, const std::string *schema, const std::string *table) {
    auto out = make({"#SCOPE", "COLUMN_NAME", "#DATA_TYPE", "TYPE_NAME", "#COLUMN_SIZE", "#BUFFER_LENGTH", "#DECIMAL_DIGITS", "#PSEUDO_COLUMN"});
    const auto columns = list_columns(connection, nullptr, nullptr, nullptr);
    for (const auto &key : list_primary_keys(connection, schema, table).rows) {
        for (const auto &row : columns.rows) {
            if (row[1] != key[1] || row[2] != key[2] || row[3] != key[3]) continue;
            out.rows.push_back({number(SQL_SCOPE_SESSION), row[3], row[4], row[5], row[6], row[7], row[8], number(SQL_PC_NOT_PSEUDO)});
        }
    }
    return out;
}

Rows list_procedures(Connection &connection, const std::string *schema, const std::string *wanted) {
    auto out = make({"PROCEDURE_CAT", "PROCEDURE_SCHEM", "PROCEDURE_NAME", "#NUM_INPUT_PARAMS", "#NUM_OUTPUT_PARAMS", "#NUM_RESULT_SETS",
                     "REMARKS", "#PROCEDURE_TYPE"});
    for (const auto &row : connection.run("SELECT routine_name, routine_type FROM information_schema.routines ORDER BY routine_name").rows) {
        const auto [in, name] = split(text_of(row[0]));
        if (!fits(schema, in) || !fits(wanted, name)) continue;
        out.rows.push_back({null_cell, in, name, number(-1), number(-1), number(-1), null_cell,
                            number(text_of(row[1]) == "FUNCTION" ? SQL_PT_FUNCTION : SQL_PT_PROCEDURE)});
    }
    return out;
}

Rows list_types(SQLSMALLINT wanted) {
    auto out = make({"TYPE_NAME", "#DATA_TYPE", "#COLUMN_SIZE", "LITERAL_PREFIX", "LITERAL_SUFFIX", "CREATE_PARAMS", "#NULLABLE",
                     "#CASE_SENSITIVE", "#SEARCHABLE", "#UNSIGNED_ATTRIBUTE", "#FIXED_PREC_SCALE", "#AUTO_UNIQUE_VALUE", "LOCAL_TYPE_NAME",
                     "#MINIMUM_SCALE", "#MAXIMUM_SCALE", "#SQL_DATA_TYPE", "#SQL_DATETIME_SUB", "#NUM_PREC_RADIX", "#INTERVAL_PRECISION"});
    std::vector<Type> sorted(std::begin(types), std::end(types));
    std::sort(sorted.begin(), sorted.end(), [](const auto &left, const auto &right) { return left.type < right.type; });
    for (const auto &type : sorted) {
        if (wanted != SQL_ALL_TYPES && wanted != type.type) continue;
        const Cell prefix = type.prefix ? Cell(std::string(type.prefix)) : null_cell;
        const Cell suffix = type.prefix ? Cell(std::string("'")) : null_cell;
        const bool numeric = type.radix != 0;
        out.rows.push_back({std::string(type.name), number(type.type), number(type.size), prefix, suffix,
                            type.parameters ? Cell(std::string(type.parameters)) : null_cell, number(SQL_NULLABLE),
                            number(type.type == SQL_WVARCHAR || type.type == SQL_WLONGVARCHAR ? SQL_TRUE : SQL_FALSE),
                            number(type.type == SQL_LONGVARBINARY ? SQL_PRED_NONE : SQL_SEARCHABLE), numeric ? number(SQL_FALSE) : null_cell,
                            number(SQL_FALSE), numeric ? number(SQL_FALSE) : null_cell, null_cell, type.type == SQL_DECIMAL ? number(0) : null_cell,
                            type.type == SQL_DECIMAL ? number(type.scale) : null_cell, number(verbose(type.type)), datetime_code(type.type),
                            numeric ? number(type.radix) : null_cell, null_cell});
    }
    return out;
}

} // namespace ugarit::odbc