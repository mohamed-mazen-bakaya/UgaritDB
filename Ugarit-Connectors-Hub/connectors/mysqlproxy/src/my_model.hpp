#pragma once

#include "my_wire.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::connectors::mysqlproxy {

// The tables of UgaritDB as the connected user sees them
enum class Type { bigint, real, text, boolean, blob, date, timestamp, decimal, geometry, xml };

struct ColumnInfo {
    std::string name;
    Type type = Type::text;
    int precision = 0; // of DECIMAL
    int scale = 0;
    int length = 0;    // of a text with a longest length, otherwise 0
    bool nullable = true;
    std::optional<std::string> def;
    bool primary = false;
    std::vector<std::string> choices; // of a text that takes only some values
    std::string sequence;             // gives the numbers of an AUTO_INCREMENT column
};

struct KeyInfo {
    std::string name;
    std::string type; // PRIMARY KEY, UNIQUE or FOREIGN KEY
    std::vector<std::string> cols;
    std::string other; // the table of a foreign key, with its schema
    std::vector<std::string> others;
    std::string rule;
};

struct IndexInfo {
    std::string name;
    bool unique = false;
    std::vector<std::string> cols;
};

struct TableInfo {
    std::string schema;
    std::string name;
    bool view = false;
    bool by_column = false;
    std::string definition; // of a view
    std::vector<ColumnInfo> columns;
    std::vector<KeyInfo> keys;
    std::vector<IndexInfo> indexes;
    std::vector<std::string> checks;

    [[nodiscard]] const ColumnInfo *column(std::string_view wanted) const;
    [[nodiscard]] std::string sql_name() const;
};

struct TriggerInfo {
    std::string name, table, timing, event;
};

struct Model {
    std::set<std::string> schemas;
    std::map<std::string, TableInfo> tables; // by schema.name
    std::vector<std::pair<std::string, bool>> routines; // name, and true for a procedure
    std::vector<TriggerInfo> triggers;
    std::map<std::string, std::int64_t> sequences; // with the last value

    // Names are found without regard to capital letters, unless two differ only in them.
    [[nodiscard]] const TableInfo *table(std::string_view schema, std::string_view name) const;
    [[nodiscard]] std::optional<std::string> schema(std::string_view name) const;
};

std::string schema_of(const std::string &server_name);
std::string base_of(const std::string &server_name);
// The sequence of a column with AUTO_INCREMENT. The server knows no such columns.
std::string sequence_name(const std::string &schema, const std::string &table, const std::string &column);
// The types of the server and of MySQL: DECIMAL(10,2) and decimal(10,2)
ColumnInfo column_of_type(std::string name, std::string_view server_type);
std::string mysql_type(const ColumnInfo &c);
// The description of a column of a result
Column result_column(const ColumnInfo &c, const TableInfo *table);

} // namespace ugarit::connectors::mysqlproxy
