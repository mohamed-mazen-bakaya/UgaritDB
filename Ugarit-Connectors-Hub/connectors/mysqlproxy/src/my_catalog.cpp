#include "my_catalog.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <regex>
#include <unordered_set>
#include <utility>

namespace ugarit::connectors::mysqlproxy {

namespace {

constexpr const char *kCollation = "utf8mb4_bin"; // UgaritDB tells capital letters from small ones.

// One line for each table: the name, then its columns. :i is a number, :d a time, all others are texts.
constexpr const char *kTables = R"(
information_schema.SCHEMATA CATALOG_NAME SCHEMA_NAME DEFAULT_CHARACTER_SET_NAME DEFAULT_COLLATION_NAME SQL_PATH DEFAULT_ENCRYPTION
information_schema.TABLES TABLE_CATALOG TABLE_SCHEMA TABLE_NAME TABLE_TYPE ENGINE VERSION:i ROW_FORMAT TABLE_ROWS:i AVG_ROW_LENGTH:i DATA_LENGTH:i MAX_DATA_LENGTH:i INDEX_LENGTH:i DATA_FREE:i AUTO_INCREMENT:i CREATE_TIME:d UPDATE_TIME:d CHECK_TIME:d TABLE_COLLATION CHECKSUM:i CREATE_OPTIONS TABLE_COMMENT
information_schema.COLUMNS TABLE_CATALOG TABLE_SCHEMA TABLE_NAME COLUMN_NAME ORDINAL_POSITION:i COLUMN_DEFAULT IS_NULLABLE DATA_TYPE CHARACTER_MAXIMUM_LENGTH:i CHARACTER_OCTET_LENGTH:i NUMERIC_PRECISION:i NUMERIC_SCALE:i DATETIME_PRECISION:i CHARACTER_SET_NAME COLLATION_NAME COLUMN_TYPE COLUMN_KEY EXTRA PRIVILEGES COLUMN_COMMENT GENERATION_EXPRESSION SRS_ID:i
information_schema.STATISTICS TABLE_CATALOG TABLE_SCHEMA TABLE_NAME NON_UNIQUE:i INDEX_SCHEMA INDEX_NAME SEQ_IN_INDEX:i COLUMN_NAME COLLATION CARDINALITY:i SUB_PART:i PACKED NULLABLE INDEX_TYPE COMMENT INDEX_COMMENT IS_VISIBLE EXPRESSION
information_schema.KEY_COLUMN_USAGE CONSTRAINT_CATALOG CONSTRAINT_SCHEMA CONSTRAINT_NAME TABLE_CATALOG TABLE_SCHEMA TABLE_NAME COLUMN_NAME ORDINAL_POSITION:i POSITION_IN_UNIQUE_CONSTRAINT:i REFERENCED_TABLE_SCHEMA REFERENCED_TABLE_NAME REFERENCED_COLUMN_NAME
information_schema.TABLE_CONSTRAINTS CONSTRAINT_CATALOG CONSTRAINT_SCHEMA CONSTRAINT_NAME TABLE_SCHEMA TABLE_NAME CONSTRAINT_TYPE ENFORCED
information_schema.REFERENTIAL_CONSTRAINTS CONSTRAINT_CATALOG CONSTRAINT_SCHEMA CONSTRAINT_NAME UNIQUE_CONSTRAINT_CATALOG UNIQUE_CONSTRAINT_SCHEMA UNIQUE_CONSTRAINT_NAME MATCH_OPTION UPDATE_RULE DELETE_RULE TABLE_NAME REFERENCED_TABLE_NAME
information_schema.CHECK_CONSTRAINTS CONSTRAINT_CATALOG CONSTRAINT_SCHEMA CONSTRAINT_NAME CHECK_CLAUSE
information_schema.VIEWS TABLE_CATALOG TABLE_SCHEMA TABLE_NAME VIEW_DEFINITION CHECK_OPTION IS_UPDATABLE DEFINER SECURITY_TYPE CHARACTER_SET_CLIENT COLLATION_CONNECTION
information_schema.ROUTINES SPECIFIC_NAME ROUTINE_CATALOG ROUTINE_SCHEMA ROUTINE_NAME ROUTINE_TYPE DATA_TYPE CHARACTER_MAXIMUM_LENGTH:i CHARACTER_OCTET_LENGTH:i NUMERIC_PRECISION:i NUMERIC_SCALE:i DATETIME_PRECISION:i CHARACTER_SET_NAME COLLATION_NAME DTD_IDENTIFIER ROUTINE_BODY ROUTINE_DEFINITION EXTERNAL_NAME EXTERNAL_LANGUAGE PARAMETER_STYLE IS_DETERMINISTIC SQL_DATA_ACCESS SQL_PATH SECURITY_TYPE CREATED:d LAST_ALTERED:d SQL_MODE ROUTINE_COMMENT DEFINER CHARACTER_SET_CLIENT COLLATION_CONNECTION DATABASE_COLLATION
information_schema.PARAMETERS SPECIFIC_CATALOG SPECIFIC_SCHEMA SPECIFIC_NAME ORDINAL_POSITION:i PARAMETER_MODE PARAMETER_NAME DATA_TYPE CHARACTER_MAXIMUM_LENGTH:i CHARACTER_OCTET_LENGTH:i NUMERIC_PRECISION:i NUMERIC_SCALE:i DATETIME_PRECISION:i CHARACTER_SET_NAME COLLATION_NAME DTD_IDENTIFIER ROUTINE_TYPE
information_schema.TRIGGERS TRIGGER_CATALOG TRIGGER_SCHEMA TRIGGER_NAME EVENT_MANIPULATION EVENT_OBJECT_CATALOG EVENT_OBJECT_SCHEMA EVENT_OBJECT_TABLE ACTION_ORDER:i ACTION_CONDITION ACTION_STATEMENT ACTION_ORIENTATION ACTION_TIMING ACTION_REFERENCE_OLD_TABLE ACTION_REFERENCE_NEW_TABLE ACTION_REFERENCE_OLD_ROW ACTION_REFERENCE_NEW_ROW CREATED:d SQL_MODE DEFINER CHARACTER_SET_CLIENT COLLATION_CONNECTION DATABASE_COLLATION
information_schema.EVENTS EVENT_CATALOG EVENT_SCHEMA EVENT_NAME DEFINER TIME_ZONE EVENT_BODY EVENT_DEFINITION EVENT_TYPE EXECUTE_AT:d INTERVAL_VALUE INTERVAL_FIELD SQL_MODE STARTS:d ENDS:d STATUS ON_COMPLETION CREATED:d LAST_ALTERED:d LAST_EXECUTED:d EVENT_COMMENT ORIGINATOR:i CHARACTER_SET_CLIENT COLLATION_CONNECTION DATABASE_COLLATION
information_schema.ENGINES ENGINE SUPPORT COMMENT TRANSACTIONS XA SAVEPOINTS
information_schema.PLUGINS PLUGIN_NAME PLUGIN_VERSION PLUGIN_STATUS PLUGIN_TYPE PLUGIN_TYPE_VERSION PLUGIN_LIBRARY PLUGIN_LIBRARY_VERSION PLUGIN_AUTHOR PLUGIN_DESCRIPTION PLUGIN_LICENSE LOAD_OPTION
information_schema.CHARACTER_SETS CHARACTER_SET_NAME DEFAULT_COLLATE_NAME DESCRIPTION MAXLEN:i
information_schema.COLLATIONS COLLATION_NAME CHARACTER_SET_NAME ID:i IS_DEFAULT IS_COMPILED SORTLEN:i PAD_ATTRIBUTE
information_schema.COLLATION_CHARACTER_SET_APPLICABILITY COLLATION_NAME CHARACTER_SET_NAME
information_schema.PROCESSLIST ID:i USER HOST DB COMMAND TIME:i STATE INFO
information_schema.PARTITIONS TABLE_CATALOG TABLE_SCHEMA TABLE_NAME PARTITION_NAME SUBPARTITION_NAME PARTITION_ORDINAL_POSITION:i SUBPARTITION_ORDINAL_POSITION:i PARTITION_METHOD SUBPARTITION_METHOD PARTITION_EXPRESSION SUBPARTITION_EXPRESSION PARTITION_DESCRIPTION TABLE_ROWS:i AVG_ROW_LENGTH:i DATA_LENGTH:i MAX_DATA_LENGTH:i INDEX_LENGTH:i DATA_FREE:i CREATE_TIME:d UPDATE_TIME:d CHECK_TIME:d CHECKSUM:i PARTITION_COMMENT NODEGROUP TABLESPACE_NAME
information_schema.USER_PRIVILEGES GRANTEE TABLE_CATALOG PRIVILEGE_TYPE IS_GRANTABLE
information_schema.SCHEMA_PRIVILEGES GRANTEE TABLE_CATALOG TABLE_SCHEMA PRIVILEGE_TYPE IS_GRANTABLE
information_schema.TABLE_PRIVILEGES GRANTEE TABLE_CATALOG TABLE_SCHEMA TABLE_NAME PRIVILEGE_TYPE IS_GRANTABLE
information_schema.COLUMN_PRIVILEGES GRANTEE TABLE_CATALOG TABLE_SCHEMA TABLE_NAME COLUMN_NAME PRIVILEGE_TYPE IS_GRANTABLE
information_schema.LIBRARIES LIBRARY_CATALOG LIBRARY_SCHEMA LIBRARY_NAME LIBRARY_DEFINITION LANGUAGE CREATED:d LAST_ALTERED:d SQL_MODE LIBRARY_COMMENT CREATOR
information_schema.KEYWORDS WORD RESERVED:i
information_schema.COLUMN_STATISTICS SCHEMA_NAME TABLE_NAME COLUMN_NAME HISTOGRAM
information_schema.FILES FILE_ID:i FILE_NAME FILE_TYPE TABLESPACE_NAME TABLE_CATALOG TABLE_SCHEMA TABLE_NAME LOGFILE_GROUP_NAME ENGINE
performance_schema.global_variables VARIABLE_NAME VARIABLE_VALUE
performance_schema.session_variables VARIABLE_NAME VARIABLE_VALUE
performance_schema.global_status VARIABLE_NAME VARIABLE_VALUE
performance_schema.session_status VARIABLE_NAME VARIABLE_VALUE
performance_schema.user_variables_by_thread THREAD_ID:i VARIABLE_NAME VARIABLE_VALUE
performance_schema.setup_instruments NAME ENABLED TIMED
performance_schema.setup_consumers NAME ENABLED
performance_schema.threads THREAD_ID:i NAME TYPE PROCESSLIST_ID:i PROCESSLIST_USER PROCESSLIST_HOST PROCESSLIST_DB PROCESSLIST_COMMAND PROCESSLIST_TIME:i PROCESSLIST_STATE PROCESSLIST_INFO PARENT_THREAD_ID:i INSTRUMENTED THREAD_OS_ID:i
mysql.user Host User plugin account_locked
mysql.proc db name type
mysql.event db name
mysql.help_topic help_topic_id:i name help_category_id:i description example url
)";

struct TableColumns {
    std::string name;
    std::vector<std::pair<std::string, char>> columns; // with t, i or d
};

const std::vector<TableColumns> &system_tables() {
    static const auto tables = [] {
        std::vector<TableColumns> out;
        std::string_view all = kTables;
        while (!all.empty()) {
            const std::size_t end = std::min(all.find('\n'), all.size());
            std::string_view line = all.substr(0, end);
            all.remove_prefix(std::min(end + 1, all.size()));
            for (bool first = true; !line.empty(); first = false) {
                const std::size_t space = std::min(line.find(' '), line.size());
                const std::string_view w = line.substr(0, space);
                line.remove_prefix(std::min(space + 1, line.size()));
                const std::size_t colon = w.find(':');
                if (first) out.push_back({std::string(w), {}});
                else out.back().columns.emplace_back(w.substr(0, colon), colon == std::string_view::npos ? 't' : w[colon + 1]);
            }
        }
        return out;
    }();
    return tables;
}

bool is_system_schema(std::string_view s) { return same(s, "information_schema") || same(s, "performance_schema") || same(s, "mysql") || same(s, "sys"); }

bool is_system_table(std::string_view schema, std::string_view table) {
    const std::string name = std::string(schema) + "." + std::string(table);
    return std::any_of(system_tables().begin(), system_tables().end(), [&](const TableColumns &t) { return same(t.name, name); });
}

// ---------------------------------------------------------------------------
// The SQL of MySQL for SQLite
// ---------------------------------------------------------------------------

[[noreturn]] void unknown_query(const std::string &why) { throw SqlError{"This query on the system tables is not supported: " + why, 1235, "42000"}; }

std::string sqlite_sql(const Tokens &t, std::size_t from, std::size_t to);

std::string sqlite_args(const std::vector<Tokens> &args, const char *between = ", ") {
    std::string out;
    for (const Tokens &a : args) out += (out.empty() ? "" : between) + sqlite_sql(a, 0, a.size());
    return out;
}

std::string sqlite_function(const Token &f, const Tokens &inner) {
    const std::vector<Tokens> args = split(inner, 0, inner.size());
    const std::string &n = f.low;
    const auto at = [&](std::string_view w) {
        for (std::size_t i = 0; i < inner.size(); ++i)
            if (inner[i].low == w) return i;
        return inner.size();
    };
    if (n == "concat") return "(" + sqlite_args(args, " || ") + ")";
    if (n == "if") return "iif(" + sqlite_args(args) + ")";
    if (n == "isnull") return "((" + sqlite_args(args) + ") IS NULL)";
    if (n == "locate" && args.size() == 2) return "instr(" + sqlite_sql(args[1], 0, args[1].size()) + ", " + sqlite_sql(args[0], 0, args[0].size()) + ")";
    if (n == "ucase") return "upper(" + sqlite_args(args) + ")";
    if (n == "lcase") return "lower(" + sqlite_args(args) + ")";
    if (n == "char_length" || n == "character_length") return "length(" + sqlite_args(args) + ")";
    if (n == "now" || n == "sysdate" || n == "current_timestamp") return "datetime('now')";
    if (n == "truncate" || n == "format") return "round(" + sqlite_args(args) + ")";
    if (n == "group_concat") {
        const std::size_t separator = at("separator");
        std::string sql = "group_concat(" + sqlite_sql(inner, 0, separator);
        if (separator + 1 < inner.size() && at("order") == inner.size() && at("distinct") == inner.size()) sql += ", " + quote(inner[separator + 1].s);
        return sql + ")";
    }
    if ((n == "cast" || n == "convert") && !inner.empty()) {
        const std::size_t end = std::min({n == "cast" ? at("as") : inner.size(), at("using"), n == "convert" && args.size() == 2 ? args[0].size() : inner.size()});
        const std::string type = end + 1 < inner.size() && at("using") == inner.size() ? inner[end + 1].low : "char";
        const char *target = type == "signed" || type == "unsigned" ? "INTEGER" : type == "decimal" || type == "double" ? "REAL" : "TEXT";
        return "CAST(" + sqlite_sql(inner, 0, end) + " AS " + target + ")";
    }
    return f.s + "(" + sqlite_sql(inner, 0, inner.size()) + ")";
}

std::string sqlite_sql(const Tokens &t, std::size_t from, std::size_t to) {
    static const std::unordered_set<std::string> dropped{"sql_no_cache", "sql_cache", "straight_join", "high_priority", "binary"};
    std::string out;
    for (std::size_t i = from; i < std::min(to, t.size()); ++i) {
        const Token &tok = t[i];
        const std::string &s = tok.low;
        out += ' ';
        if (tok.kind == Kind::text) out += quote(tok.s);
        else if (tok.kind == Kind::blob) out += "X'" + hex(tok.s) + "'";
        else if (tok.kind == Kind::quoted) out += quote_name(tok.s);
        else if (tok.kind == Kind::word && is(t, i + 1, "(") && (!reserved(tok) || s == "left" || s == "right") && (i == 0 || t[i - 1].low != ".")) {
            const std::size_t end = closing(t, i + 1);
            out += sqlite_function(tok, part(t, i + 2, end));
            i = end;
        } else if (s == "collate") ++i;
        else if (dropped.contains(s) && !is(t, i + 1, ")")) continue;
        else if (s == "from" && is(t, i + 1, "dual")) ++i;
        else if (s == "&&") out += "AND";
        else if (s == "||") out += "OR";
        else if (s == "!") out += "NOT";
        else if (s == "<=>") out += "IS";
        else if (s == "div") out += "/";
        else if (s == "rlike") out += "REGEXP";
        else if (s == "for" && (is(t, i + 1, "update") || is(t, i + 1, "share"))) ++i;
        else if (s == "like" && i + 1 < t.size() && t[i + 1].kind == Kind::text) {
            out += "LIKE " + quote(t[i + 1].s);
            ++i;
            if (!is(t, i + 1, "escape")) out += " ESCAPE '\\'";
        } else if ((tok.kind == Kind::word || tok.kind == Kind::number) && i > from && t[i - 1].low == ".") {
            out += quote_name(tok.s);
        } else {
            out += tok.s;
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// Functions that SQLite does not have
// ---------------------------------------------------------------------------

std::string arg(sqlite3_value *v) {
    const auto *p = reinterpret_cast<const char *>(sqlite3_value_text(v));
    return p != nullptr ? std::string(p, static_cast<std::size_t>(sqlite3_value_bytes(v))) : std::string();
}
bool null(sqlite3_value *v) { return sqlite3_value_type(v) == SQLITE_NULL; }
void give(sqlite3_context *c, const std::string &s) { sqlite3_result_text(c, s.data(), static_cast<int>(s.size()), SQLITE_TRANSIENT); }

void fn_left(sqlite3_context *c, int, sqlite3_value **v) {
    if (!null(v[0]) && !null(v[1])) give(c, arg(v[0]).substr(0, static_cast<std::size_t>(std::max(0, sqlite3_value_int(v[1])))));
}
void fn_right(sqlite3_context *c, int, sqlite3_value **v) {
    if (null(v[0]) || null(v[1])) return;
    const std::string s = arg(v[0]);
    give(c, s.substr(s.size() - std::min(s.size(), static_cast<std::size_t>(std::max(0, sqlite3_value_int(v[1]))))));
}
void fn_substring_index(sqlite3_context *c, int, sqlite3_value **v) {
    if (null(v[0]) || null(v[1]) || null(v[2])) return;
    const std::string s = arg(v[0]);
    const std::string by = arg(v[1]);
    int n = sqlite3_value_int(v[2]);
    if (by.empty() || n == 0) return give(c, "");
    if (n > 0) {
        std::size_t at = 0;
        for (;; at += by.size()) {
            at = s.find(by, at);
            if (at == std::string::npos) return give(c, s);
            if (--n == 0) return give(c, s.substr(0, at));
        }
    }
    std::size_t end = s.size();
    for (;;) {
        const std::size_t at = end == 0 ? std::string::npos : s.rfind(by, end - 1);
        if (at == std::string::npos) return give(c, s);
        if (++n == 0) return give(c, s.substr(at + by.size()));
        end = at;
    }
}
void fn_find_in_set(sqlite3_context *c, int, sqlite3_value **v) {
    if (null(v[0]) || null(v[1])) return;
    const std::string item = arg(v[0]);
    const std::string all = arg(v[1]) + ",";
    int n = 1;
    for (std::size_t from = 0; from < all.size(); ++n) {
        const std::size_t end = all.find(',', from);
        if (same(all.substr(from, end - from), item)) return sqlite3_result_int(c, n);
        from = end + 1;
    }
    sqlite3_result_int(c, 0);
}
void fn_regexp(sqlite3_context *c, int, sqlite3_value **v) {
    if (null(v[0]) || null(v[1])) return;
    const std::string pattern = arg(v[0]);
    const std::string s = arg(v[1]);
    // std::regex goes one call deeper for each character.
    if (pattern.size() > 2000 || s.size() > 4000) return sqlite3_result_error(c, "the text is too long for a regular expression", -1);
    try {
        sqlite3_result_int(c, std::regex_search(s, std::regex(pattern, std::regex::ECMAScript | std::regex::icase)) ? 1 : 0);
    } catch (const std::regex_error &e) {
        sqlite3_result_error(c, e.what(), -1);
    }
}

using Cells = std::vector<std::optional<std::string>>;
std::string num(std::int64_t v) { return std::to_string(v); }

// Fills one table. The columns that are not named stay empty.
class Writer {
public:
    explicit Writer(sqlite3 *db) : db_(db) {}
    ~Writer() { sqlite3_finalize(st_); }
    Writer(const Writer &) = delete;
    Writer &operator=(const Writer &) = delete;

    Writer &into(const std::string &table, const std::string &columns) {
        sqlite3_finalize(st_);
        st_ = nullptr;
        std::string sql = "INSERT INTO " + table + " (" + columns + ") VALUES (?";
        for (std::ptrdiff_t n = std::count(columns.begin(), columns.end(), ','); n > 0; --n) sql += ",?";
        if (sqlite3_prepare_v2(db_, (sql + ")").c_str(), -1, &st_, nullptr) != SQLITE_OK) fail();
        return *this;
    }
    Writer &row(const Cells &values) {
        sqlite3_reset(st_);
        sqlite3_clear_bindings(st_);
        for (std::size_t i = 0; i < values.size(); ++i)
            if (values[i]) sqlite3_bind_text(st_, static_cast<int>(i + 1), values[i]->data(), static_cast<int>(values[i]->size()), SQLITE_TRANSIENT);
        if (sqlite3_step(st_) != SQLITE_DONE) fail();
        return *this;
    }

private:
    [[noreturn]] void fail() { throw SqlError{std::string("The system tables could not be filled: ") + sqlite3_errmsg(db_), 1105, "HY000"}; }
    sqlite3 *db_;
    sqlite3_stmt *st_ = nullptr;
};

struct TypeNames {
    const char *data;
    std::optional<int> characters, bytes, precision, scale, fraction;
};

TypeNames type_names(const ColumnInfo &c) {
    switch (c.type) {
    case Type::bigint: return {"bigint", {}, {}, 19, 0, {}};
    case Type::real: return {"double", {}, {}, 22, {}, {}};
    case Type::boolean: return {"tinyint", {}, {}, 3, 0, {}};
    case Type::decimal: return {"decimal", {}, {}, c.precision, c.scale, {}};
    case Type::date: return {"date", {}, {}, {}, {}, {}};
    case Type::timestamp: return {"datetime", {}, {}, {}, {}, 6};
    case Type::blob: return {"longblob", 2147483647, 2147483647, {}, {}, {}};
    case Type::geometry: return {"geometry", {}, {}, {}, {}, {}};
    case Type::xml:
    case Type::text: break;
    }
    if (c.length > 0) return {"varchar", c.length, c.length * 4, {}, {}, {}};
    return {"longtext", 2147483647, 2147483647, {}, {}, {}};
}

std::string tick(const std::string &s) {
    std::string out = "`";
    for (const char c : s) out += c == '`' ? "``" : std::string(1, c);
    return out + "`";
}

std::string ticks(const std::vector<std::string> &names) {
    std::string out;
    for (const std::string &n : names) out += (out.empty() ? "" : ",") + tick(n);
    return out;
}

// "name" of the server becomes `name`, but not inside a text.
std::string backticks(std::string sql) {
    bool text = false;
    for (char &c : sql) {
        if (c == '\'') text = !text;
        else if (c == '"' && !text) c = '`';
    }
    return sql;
}

std::string default_text(const ColumnInfo &c) { return c.type == Type::boolean ? (same(*c.def, "true") ? "1" : "0") : *c.def; }

std::string mysql_text(const std::string &s) {
    std::string out = "'";
    for (const char c : s) {
        if (c == '\'' || c == '\\') out += c;
        out += c;
    }
    return out + "'";
}

std::string column_key(const TableInfo &t, const ColumnInfo &c) {
    if (c.primary) return "PRI";
    std::string out;
    for (const IndexInfo &x : t.indexes) {
        if (x.cols.empty() || x.cols[0] != c.name) continue;
        if (x.unique && x.cols.size() == 1) return "UNI";
        out = "MUL";
    }
    for (const KeyInfo &k : t.keys)
        if (k.type == "FOREIGN KEY" && !k.cols.empty() && k.cols[0] == c.name) out = "MUL";
    return out;
}

} // namespace

const Values &default_variables() {
    static const Values all{
        {"auto_increment_increment", "1"},
        {"auto_increment_offset", "1"},
        {"autocommit", "ON"},
        {"basedir", ""},
        {"big_tables", "OFF"},
        {"character_set_client", "utf8mb4"},
        {"character_set_connection", "utf8mb4"},
        {"character_set_database", "utf8mb4"},
        {"character_set_filesystem", "binary"},
        {"character_set_results", "utf8mb4"},
        {"character_set_server", "utf8mb4"},
        {"character_set_system", "utf8mb3"},
        {"collation_connection", "utf8mb4_0900_ai_ci"},
        {"collation_database", kCollation},
        {"collation_server", kCollation},
        {"datadir", ""},
        {"default_storage_engine", "InnoDB"},
        {"div_precision_increment", "4"},
        {"event_scheduler", "OFF"},
        {"explain_format", "TRADITIONAL"},
        {"explain_json_format_version", "1"},
        {"explicit_defaults_for_timestamp", "ON"},
        {"foreign_key_checks", "ON"},
        {"general_log", "OFF"},
        {"group_concat_max_len", "1024"},
        {"have_openssl", "YES"},
        {"have_ssl", "YES"},
        {"hostname", "ugaritdb"},
        {"init_connect", ""},
        {"innodb_file_per_table", "ON"},
        {"innodb_lock_wait_timeout", "50"},
        {"innodb_version", "8.4.0"},
        {"interactive_timeout", "28800"},
        {"license", "GPL"},
        {"local_infile", "OFF"},
        {"lock_wait_timeout", "31536000"},
        {"log_bin", "OFF"},
        {"log_error", ""},
        {"log_output", "NONE"},
        {"long_query_time", "10.000000"},
        {"lower_case_file_system", "ON"},
        {"lower_case_table_names", "2"},
        {"max_allowed_packet", "1048576"},
        {"max_connections", "32"},
        {"max_execution_time", "0"},
        {"max_join_size", "18446744073709551615"},
        {"net_buffer_length", "16384"},
        {"net_read_timeout", "30"},
        {"net_write_timeout", "60"},
        {"partial_revokes", "OFF"},
        {"performance_schema", "OFF"},
        {"pid_file", ""},
        {"port", "3306"},
        {"protocol_version", "10"},
        {"query_cache_size", "0"},
        {"query_cache_type", "OFF"},
        {"read_only", "OFF"},
        {"secure_file_priv", ""},
        {"server_id", "1"},
        {"server_uuid", "00000000-0000-0000-0000-000000000000"},
        {"skip_networking", "OFF"},
        {"slow_query_log", "OFF"},
        {"socket", ""},
        {"sql_auto_is_null", "OFF"},
        {"sql_big_selects", "ON"},
        {"sql_log_bin", "OFF"},
        {"sql_mode", "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION"},
        {"sql_notes", "ON"},
        {"sql_quote_show_create", "ON"},
        {"sql_safe_updates", "OFF"},
        {"sql_select_limit", "18446744073709551615"},
        {"sql_warnings", "OFF"},
        {"ssl_cipher", ""},
        {"super_read_only", "OFF"},
        {"system_time_zone", "UTC"},
        {"time_zone", "+00:00"},
        {"timestamp", "0"},
        {"tls_version", "TLSv1.2,TLSv1.3"},
        {"tmpdir", ""},
        {"transaction_isolation", "REPEATABLE-READ"},
        {"transaction_read_only", "OFF"},
        {"tx_isolation", "REPEATABLE-READ"},
        {"tx_read_only", "OFF"},
        {"unique_checks", "ON"},
        {"updatable_views_with_limit", "YES"},
        {"version", "8.4.0-UgaritDB-v1"},
        {"version_comment", "UgaritDB through ugarit-mysqlproxy"},
        {"version_compile_machine", "x86_64"},
        {"version_compile_os", "UgaritDB"},
        {"wait_timeout", "28800"},
    };
    return all;
}

std::string schema_of(const std::string &server_name) {
    const std::size_t dot = server_name.find('.');
    return dot == std::string::npos ? "public" : server_name.substr(0, dot);
}

std::string base_of(const std::string &server_name) {
    const std::size_t dot = server_name.find('.');
    return dot == std::string::npos ? server_name : server_name.substr(dot + 1);
}

std::string sequence_name(const std::string &schema, const std::string &table, const std::string &column) {
    return schema + "." + table + "." + column + ".auto_increment";
}

ColumnInfo column_of_type(std::string name, std::string_view server_type) {
    ColumnInfo out;
    out.name = std::move(name);
    const std::string t = lower(server_type);
    if (t.starts_with("decimal") || t.starts_with("numeric")) {
        out.type = Type::decimal;
        out.precision = 38;
        if (const std::size_t p = t.find('('); p != std::string::npos) std::sscanf(t.c_str() + p, "(%d,%d", &out.precision, &out.scale);
    } else if (t.starts_with("bigint") || t.starts_with("int")) out.type = Type::bigint;
    else if (t.starts_with("double")) out.type = Type::real;
    else if (t.starts_with("bool")) out.type = Type::boolean;
    else if (t.starts_with("blob")) out.type = Type::blob;
    else if (t.starts_with("timestamp")) out.type = Type::timestamp;
    else if (t.starts_with("date")) out.type = Type::date;
    else if (t.starts_with("geometry")) out.type = Type::geometry;
    else if (t.starts_with("xml")) out.type = Type::xml;
    return out;
}

std::string mysql_type(const ColumnInfo &c) {
    if (!c.choices.empty()) {
        std::string out;
        for (const std::string &v : c.choices) out += (out.empty() ? "enum(" : ",") + mysql_text(v);
        return out + ")";
    }
    switch (c.type) {
    case Type::boolean: return "tinyint(1)";
    case Type::decimal: return "decimal(" + std::to_string(c.precision) + "," + std::to_string(c.scale) + ")";
    case Type::timestamp: return "datetime(6)";
    case Type::text: return c.length > 0 ? "varchar(" + std::to_string(c.length) + ")" : "longtext";
    default: return type_names(c).data;
    }
}

Column result_column(const ColumnInfo &c, const TableInfo *table) {
    Column out;
    out.name = out.org_name = c.name;
    if (table != nullptr) {
        out.schema = table->schema;
        out.table = out.org_table = table->name;
        if (!c.nullable) out.flags |= kNotNull;
        const std::string key = column_key(*table, c);
        out.flags |= key == "PRI" ? kPrimaryKey : key == "UNI" ? kUniqueKey : key == "MUL" ? kMultipleKey : 0;
        if (!c.sequence.empty()) out.flags |= kAutoIncrement;
    }
    const auto as = [&](FieldType type, std::uint32_t length, std::uint8_t decimals) {
        out.type = type;
        out.charset = kBinaryCharset;
        out.length = length;
        out.decimals = decimals;
        out.flags |= kBinary;
    };
    switch (c.type) {
    case Type::bigint: as(kLongLong, 20, 0); break;
    case Type::real: as(kDouble, 22, 31); break;
    case Type::boolean: as(kTiny, 1, 0); break;
    case Type::decimal: as(kNewDecimal, static_cast<std::uint32_t>(c.precision + 2), static_cast<std::uint8_t>(c.scale)); break;
    case Type::date: as(kDate, 10, 0); break;
    case Type::timestamp: as(kDateTime, 26, 6); break;
    case Type::blob:
        as(kBlob, 0xFFFFFFFFU, 0);
        out.flags |= kBlobFlag;
        break;
    case Type::text:
        out.length = c.length > 0 ? static_cast<std::uint32_t>(c.length) * 4 : 0xFFFFU;
        break;
    case Type::geometry:
    case Type::xml: out.length = 0xFFFFU; break;
    }
    return out;
}

void name_columns(Result &r, const std::vector<Item> &items) {
    const auto open = static_cast<std::size_t>(std::count_if(items.begin(), items.end(), [](const Item &i) { return i.open; }));
    if (!r.has_rows || open > 1 || (open == 0 && items.size() != r.cols.size()) || items.size() - open > r.cols.size()) return;
    std::size_t at = 0;
    for (const Item &i : items) {
        if (i.open) {
            at += r.cols.size() - (items.size() - 1);
            continue;
        }
        Column &c = r.cols[at++];
        if (i.column != nullptr) {
            const Column known = result_column(*i.column, i.table);
            if (known.type == c.type) c = known;
        }
        c.name = i.name;
    }
}

Catalog::~Catalog() { sqlite3_close(db_); }

const Model &Catalog::model() {
    if (read_) return model_;
    const auto run = [&](const std::string &sql) {
        if (refused_.contains(sql)) return Result{};
        Result r = run_upstream(client_, sql);
        if (!r.ok()) refused_.insert(sql);
        return r;
    };
    const auto read = [&](const char *sql, bool needed) {
        Result r = run(sql);
        if (!r.ok() && needed) {
            refused_.erase(sql);
            throw SqlError{"The tables could not be read: " + r.message, r.code, "HY000"};
        }
        return std::move(r.rows);
    };
    const auto value = [](const Row &row, std::size_t i) { return i < row.size() && row[i] ? *row[i] : std::string(); };
    Model m;
    for (const Row &r : read("SELECT schema_name FROM information_schema.schemata", false))
        if (value(r, 0) != "information_schema") m.schemas.insert(value(r, 0));
    m.schemas.insert("public");
    for (const Row &r : read("SELECT table_name, table_type, storage_kind FROM information_schema.tables", true)) {
        TableInfo t;
        t.schema = schema_of(value(r, 0));
        t.name = base_of(value(r, 0));
        t.view = lower(value(r, 1)).find("view") != std::string::npos;
        t.by_column = lower(value(r, 2)) == "column";
        m.schemas.insert(t.schema);
        m.tables[t.schema + "." + t.name] = std::move(t);
    }
    const auto table = [&](const Row &r, std::size_t i) -> TableInfo * {
        const auto it = m.tables.find(schema_of(value(r, i)) + "." + base_of(value(r, i)));
        return it == m.tables.end() ? nullptr : &it->second;
    };
    for (const Row &r : read("SELECT table_name, column_name, data_type, is_nullable, column_default FROM information_schema.columns ORDER BY table_name, ordinal_position", true)) {
        TableInfo *t = table(r, 0);
        if (t == nullptr) continue;
        ColumnInfo c = column_of_type(value(r, 1), value(r, 2));
        c.nullable = lower(value(r, 3)) != "no";
        c.def = r[4];
        t->columns.push_back(std::move(c));
    }
    for (const Row &r : read("SELECT table_name, view_definition FROM information_schema.views", false))
        if (TableInfo *t = table(r, 0)) t->definition = value(r, 1);
    for (auto &[key, t] : m.tables) {
        if (!t.view || !t.columns.empty()) continue;
        // The server does not list the columns of views.
        for (const Column &c : run("SELECT * FROM " + t.sql_name() + " LIMIT 0").cols) {
            ColumnInfo info = column_of_type(c.name, c.type == kLongLong ? "bigint" : c.type == kDouble ? "double" : c.type == kTiny ? "boolean" : c.type == kDate ? "date" : c.type == kDateTime ? "timestamp"
                                                     : c.type == kNewDecimal ? "decimal(38," + std::to_string(c.decimals) + ")" : c.type == kBlob ? "blob" : "text");
            t.columns.push_back(std::move(info));
        }
    }
    for (const Row &r : read("SELECT table_name, constraint_name, constraint_type, column_name, referenced_table_name, referenced_column_name, delete_rule "
                             "FROM information_schema.key_column_usage ORDER BY table_name, constraint_name, ordinal_position", false)) {
        TableInfo *t = table(r, 0);
        if (t == nullptr) continue;
        if (t->keys.empty() || t->keys.back().name != value(r, 1)) t->keys.push_back({value(r, 1), value(r, 2), {}, value(r, 4), {}, value(r, 6)});
        t->keys.back().cols.push_back(value(r, 3));
        if (!value(r, 5).empty()) t->keys.back().others.push_back(value(r, 5));
        if (value(r, 2) == "PRIMARY KEY")
            for (ColumnInfo &c : t->columns)
                if (c.name == value(r, 3)) {
                    c.primary = true;
                    c.nullable = false;
                }
    }
    for (const Row &r : read("SELECT table_name, index_name, column_name, is_unique FROM information_schema.indexes ORDER BY table_name, index_name, ordinal_position", false)) {
        TableInfo *t = table(r, 0);
        if (t == nullptr) continue;
        if (t->indexes.empty() || t->indexes.back().name != value(r, 1)) t->indexes.push_back({value(r, 1), value(r, 3) == "1", {}});
        t->indexes.back().cols.push_back(value(r, 2));
    }
    for (const Row &r : read("SELECT table_name, detail FROM information_schema.table_constraints WHERE constraint_type = 'CHECK'", false)) {
        TableInfo *t = table(r, 0);
        if (t == nullptr) continue;
        const std::string check = value(r, 1);
        // CHAR_LENGTH("name") <= 20 is VARCHAR(20), and "name" IN ('a', 'b') is ENUM('a','b').
        try {
            SqlMode mode;
            mode.ansi_quotes = mode.no_backslash_escapes = true;
            const Tokens c = tokenize(check, mode);
            const bool length = c.size() == 6 && c[0].low == "char_length" && c[4].low == "<=" && c[5].kind == Kind::number;
            const bool choice = c.size() > 4 && is(c, 1, "in") && is(c, 2, "(") && closing(c, 2) == c.size() - 1 && c[3].kind == Kind::text;
            const auto it = std::find_if(t->columns.begin(), t->columns.end(), [&](const ColumnInfo &x) { return (length && x.name == c[2].s) || (choice && x.name == c[0].s); });
            if (it != t->columns.end() && it->type == Type::text) {
                if (length) it->length = std::atoi(c[5].s.c_str());
                else
                    for (const Tokens &v : split(c, 3, c.size() - 1)) it->choices.push_back(v.empty() ? "" : v[0].s);
                continue;
            }
        } catch (const SqlError &) {
            // Then it is only a CHECK.
        }
        t->checks.push_back(check);
    }
    for (const Row &r : read("SELECT routine_name, routine_type FROM information_schema.routines ORDER BY routine_name", false)) m.routines.emplace_back(value(r, 0), lower(value(r, 1)) == "procedure");
    for (const Row &r : read("SELECT trigger_name, event_object_table, action_timing, event_manipulation FROM information_schema.triggers", false))
        m.triggers.push_back({value(r, 0), value(r, 1), value(r, 2), value(r, 3)});
    for (const Row &r : read("SELECT sequence_name, current_value FROM information_schema.sequences", false)) m.sequences[value(r, 0)] = std::strtoll(value(r, 1).c_str(), nullptr, 10);
    for (auto &[key, t] : m.tables)
        for (ColumnInfo &c : t.columns)
            if (const std::string s = sequence_name(t.schema, t.name, c.name); m.sequences.contains(s)) c.sequence = s;
    rows_.clear();
    for (const Row &r : read("SELECT DISTINCT table_name, row_count FROM information_schema.table_statistics", false))
        rows_[schema_of(value(r, 0)) + "." + base_of(value(r, 0))] = std::strtoll(value(r, 1).c_str(), nullptr, 10);
    model_ = std::move(m);
    read_ = true;
    filled_ = false;
    read_at_ = std::chrono::steady_clock::now();
    return model_;
}

void Catalog::refresh() {
    if (old()) read_ = false;
    (void)model();
    open();
    if (!filled_) fill();
    fill_variables();
}

void Catalog::open() {
    if (db_ != nullptr) return;
    if (sqlite3_open(":memory:", &db_) != SQLITE_OK) {
        sqlite3_close(db_);
        db_ = nullptr;
        throw SqlError{"There is no memory for the system tables", 1105, "HY000"};
    }
    sqlite3_db_config(db_, SQLITE_DBCONFIG_DQS_DML, 0, nullptr);
    std::string sql;
    for (const char *s : {"information_schema", "performance_schema", "mysql", "sys"}) sql += std::string("ATTACH ':memory:' AS ") + s + ";";
    for (const TableColumns &t : system_tables()) {
        sql += "CREATE TABLE " + t.name + " (";
        bool first = true;
        for (const auto &[name, type] : t.columns) {
            sql += (first ? "" : ", ") + quote_name(name) + (type == 'i' ? " INTEGER" : type == 'd' ? " DATETIMETEXT COLLATE NOCASE" : " TEXT COLLATE NOCASE");
            first = false;
        }
        sql += ");";
    }
    bool ok = sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK;
    const auto add = [&](const char *name, int n, void (*f)(sqlite3_context *, int, sqlite3_value **)) {
        ok = ok && sqlite3_create_function_v2(db_, name, n, SQLITE_UTF8 | SQLITE_DETERMINISTIC, nullptr, f, nullptr, nullptr, nullptr) == SQLITE_OK;
    };
    add("left", 2, fn_left);
    add("right", 2, fn_right);
    add("substring_index", 3, fn_substring_index);
    add("find_in_set", 2, fn_find_in_set);
    add("regexp", 2, fn_regexp);
    if (!ok) {
        const std::string why = sqlite3_errmsg(db_);
        sqlite3_close(db_);
        db_ = nullptr;
        throw SqlError{"The system tables could not be made: " + why, 1105, "HY000"};
    }
}

void Catalog::fill_variables() {
    sqlite3_exec(db_, "BEGIN", nullptr, nullptr, nullptr);
    Writer w(db_);
    for (const char *table : {"performance_schema.global_variables", "performance_schema.session_variables", "performance_schema.global_status", "performance_schema.session_status"}) {
        sqlite3_exec(db_, (std::string("DELETE FROM ") + table).c_str(), nullptr, nullptr, nullptr);
        w.into(table, "VARIABLE_NAME,VARIABLE_VALUE");
        for (const auto &[name, value] : std::string_view(table).ends_with("status") ? status : variables) w.row({name, value});
    }
    sqlite3_exec(db_, "COMMIT", nullptr, nullptr, nullptr);
}

void Catalog::fill() {
    sqlite3_exec(db_, "BEGIN", nullptr, nullptr, nullptr);
    struct Rollback { // when a table cannot be filled
        sqlite3 *db;
        ~Rollback() {
            if (sqlite3_get_autocommit(db) == 0) sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
        }
    } const rollback{db_};
    for (const TableColumns &t : system_tables())
        if (!t.name.starts_with("performance_schema")) sqlite3_exec(db_, ("DELETE FROM " + t.name).c_str(), nullptr, nullptr, nullptr);
    Writer w(db_);
    const std::optional<std::string> none;
    const auto opt = [&](std::optional<int> v) { return v ? std::optional<std::string>(num(*v)) : none; };
    const std::string definer = user_ + "@%";
    const std::string grantee = "'" + user_ + "'@'%'";

    w.into("information_schema.SCHEMATA", "CATALOG_NAME,SCHEMA_NAME,DEFAULT_CHARACTER_SET_NAME,DEFAULT_COLLATION_NAME,DEFAULT_ENCRYPTION");
    w.row({"def", "information_schema", "utf8mb3", "utf8mb3_general_ci", "NO"});
    for (const std::string &s : model_.schemas) w.row({"def", s, "utf8mb4", kCollation, "NO"});

    w.into("information_schema.TABLES", "TABLE_CATALOG,TABLE_SCHEMA,TABLE_NAME,TABLE_TYPE,ENGINE,VERSION,ROW_FORMAT,TABLE_ROWS,AVG_ROW_LENGTH,DATA_LENGTH,MAX_DATA_LENGTH,INDEX_LENGTH,DATA_FREE,AUTO_INCREMENT,"
                                        "TABLE_COLLATION,CREATE_OPTIONS,TABLE_COMMENT");
    for (const TableColumns &t : system_tables())
        if (t.name.starts_with("information_schema.")) w.row({"def", "information_schema", t.name.substr(19), "SYSTEM VIEW", none, "10", none, "0", "0", "0", "0", "0", "0", none, none, "", ""});
    for (const auto &[key, t] : model_.tables) {
        if (t.view) {
            w.row({"def", t.schema, t.name, "VIEW", none, none, none, none, none, none, none, none, none, none, none, none, "VIEW"});
            continue;
        }
        std::optional<std::string> next;
        for (const ColumnInfo &c : t.columns)
            if (!c.sequence.empty()) next = num(model_.sequences.at(c.sequence) + 1);
        const auto rows = rows_.find(key);
        w.row({"def", t.schema, t.name, "BASE TABLE", t.by_column ? "ColumnStore" : "InnoDB", "10", "Dynamic", rows != rows_.end() ? std::optional<std::string>(num(rows->second)) : none, "0", "0", "0", "0", "0", next, kCollation, "", ""});
    }

    w.into("information_schema.COLUMNS", "TABLE_CATALOG,TABLE_SCHEMA,TABLE_NAME,COLUMN_NAME,ORDINAL_POSITION,COLUMN_DEFAULT,IS_NULLABLE,DATA_TYPE,CHARACTER_MAXIMUM_LENGTH,CHARACTER_OCTET_LENGTH,"
                                         "NUMERIC_PRECISION,NUMERIC_SCALE,DATETIME_PRECISION,CHARACTER_SET_NAME,COLLATION_NAME,COLUMN_TYPE,COLUMN_KEY,EXTRA,PRIVILEGES,COLUMN_COMMENT,GENERATION_EXPRESSION");
    for (const auto &[key, t] : model_.tables) {
        std::int64_t n = 0;
        for (const ColumnInfo &c : t.columns) {
            const TypeNames names = type_names(c);
            const bool letters = c.type == Type::text || c.type == Type::xml;
            w.row({"def", t.schema, t.name, c.name, num(++n), c.def ? std::optional<std::string>(default_text(c)) : none, c.nullable ? "YES" : "NO", c.choices.empty() ? names.data : "enum", opt(names.characters), opt(names.bytes),
                   opt(names.precision), opt(names.scale), opt(names.fraction), letters ? std::optional<std::string>("utf8mb4") : none, letters ? std::optional<std::string>(kCollation) : none, mysql_type(c), column_key(t, c),
                   c.sequence.empty() ? "" : "auto_increment", "select,insert,update,references", "", ""});
        }
    }
    for (const TableColumns &t : system_tables()) {
        if (!t.name.starts_with("information_schema.")) continue;
        std::int64_t n = 0;
        for (const auto &[name, type] : t.columns)
            w.row({"def", "information_schema", t.name.substr(19), name, num(++n), none, "YES", type == 'i' ? "bigint" : type == 'd' ? "datetime" : "varchar", none, none, none, none, none, none, none,
                   type == 'i' ? "bigint" : type == 'd' ? "datetime" : "varchar(1024)", "", "", "select", "", ""});
    }

    w.into("information_schema.STATISTICS", "TABLE_CATALOG,TABLE_SCHEMA,TABLE_NAME,NON_UNIQUE,INDEX_SCHEMA,INDEX_NAME,SEQ_IN_INDEX,COLUMN_NAME,COLLATION,CARDINALITY,NULLABLE,INDEX_TYPE,COMMENT,INDEX_COMMENT,IS_VISIBLE");
    const auto index_rows = [&](const TableInfo &t, const std::string &name, bool unique, const std::vector<std::string> &cols) {
        std::int64_t n = 0;
        for (const std::string &c : cols) {
            const ColumnInfo *info = t.column(c);
            w.row({"def", t.schema, t.name, unique ? "0" : "1", t.schema, name, num(++n), c, "A", "0", info != nullptr && info->nullable ? "YES" : "", "BTREE", "", "", "YES"});
        }
    };
    for (const auto &[key, t] : model_.tables) {
        for (const KeyInfo &k : t.keys)
            if (k.type != "FOREIGN KEY") index_rows(t, k.type == "PRIMARY KEY" ? "PRIMARY" : k.name, true, k.cols);
        for (const IndexInfo &x : t.indexes) index_rows(t, x.name, x.unique, x.cols);
    }

    const auto key_name = [](const TableInfo &t, const KeyInfo &k) { return k.type == "PRIMARY KEY" ? "PRIMARY" : k.name.starts_with("foreign_key_") ? t.name + "_ibfk_" + k.name.substr(12) : k.name; };
    w.into("information_schema.KEY_COLUMN_USAGE", "CONSTRAINT_CATALOG,CONSTRAINT_SCHEMA,CONSTRAINT_NAME,TABLE_CATALOG,TABLE_SCHEMA,TABLE_NAME,COLUMN_NAME,ORDINAL_POSITION,POSITION_IN_UNIQUE_CONSTRAINT,"
                                                  "REFERENCED_TABLE_SCHEMA,REFERENCED_TABLE_NAME,REFERENCED_COLUMN_NAME");
    for (const auto &[key, t] : model_.tables) {
        for (const KeyInfo &k : t.keys)
            for (std::size_t i = 0; i < k.cols.size(); ++i) {
                const std::string n = num(static_cast<std::int64_t>(i) + 1);
                const bool foreign = i < k.others.size();
                w.row({"def", t.schema, key_name(t, k), "def", t.schema, t.name, k.cols[i], n, foreign ? std::optional<std::string>(n) : none, foreign ? std::optional<std::string>(schema_of(k.other)) : none,
                       foreign ? std::optional<std::string>(base_of(k.other)) : none, foreign ? std::optional<std::string>(k.others[i]) : none});
            }
        for (const IndexInfo &x : t.indexes)
            for (std::size_t i = 0; x.unique && i < x.cols.size(); ++i)
                w.row({"def", t.schema, x.name, "def", t.schema, t.name, x.cols[i], num(static_cast<std::int64_t>(i) + 1), none, none, none, none});
    }
    w.into("information_schema.TABLE_CONSTRAINTS", "CONSTRAINT_CATALOG,CONSTRAINT_SCHEMA,CONSTRAINT_NAME,TABLE_SCHEMA,TABLE_NAME,CONSTRAINT_TYPE,ENFORCED");
    for (const auto &[key, t] : model_.tables) {
        for (const KeyInfo &k : t.keys) w.row({"def", t.schema, key_name(t, k), t.schema, t.name, k.type, "YES"});
        for (const IndexInfo &x : t.indexes)
            if (x.unique) w.row({"def", t.schema, x.name, t.schema, t.name, "UNIQUE", "YES"});
        for (std::size_t i = 0; i < t.checks.size(); ++i) w.row({"def", t.schema, t.name + "_chk_" + std::to_string(i + 1), t.schema, t.name, "CHECK", "YES"});
    }
    w.into("information_schema.CHECK_CONSTRAINTS", "CONSTRAINT_CATALOG,CONSTRAINT_SCHEMA,CONSTRAINT_NAME,CHECK_CLAUSE");
    for (const auto &[key, t] : model_.tables)
        for (std::size_t i = 0; i < t.checks.size(); ++i) w.row({"def", t.schema, t.name + "_chk_" + std::to_string(i + 1), t.checks[i]});
    w.into("information_schema.REFERENTIAL_CONSTRAINTS", "CONSTRAINT_CATALOG,CONSTRAINT_SCHEMA,CONSTRAINT_NAME,UNIQUE_CONSTRAINT_CATALOG,UNIQUE_CONSTRAINT_SCHEMA,UNIQUE_CONSTRAINT_NAME,MATCH_OPTION,UPDATE_RULE,DELETE_RULE,"
                                                         "TABLE_NAME,REFERENCED_TABLE_NAME");
    for (const auto &[key, t] : model_.tables)
        for (const KeyInfo &k : t.keys)
            if (k.type == "FOREIGN KEY") w.row({"def", t.schema, key_name(t, k), "def", schema_of(k.other), "PRIMARY", "NONE", "RESTRICT", k.rule.empty() ? "RESTRICT" : k.rule, t.name, base_of(k.other)});

    w.into("information_schema.VIEWS", "TABLE_CATALOG,TABLE_SCHEMA,TABLE_NAME,VIEW_DEFINITION,CHECK_OPTION,IS_UPDATABLE,DEFINER,SECURITY_TYPE,CHARACTER_SET_CLIENT,COLLATION_CONNECTION");
    for (const auto &[key, t] : model_.tables)
        if (t.view) w.row({"def", t.schema, t.name, t.definition, "NONE", "NO", definer, "DEFINER", "utf8mb4", "utf8mb4_0900_ai_ci"});
    w.into("information_schema.ROUTINES", "SPECIFIC_NAME,ROUTINE_CATALOG,ROUTINE_SCHEMA,ROUTINE_NAME,ROUTINE_TYPE,DATA_TYPE,ROUTINE_BODY,EXTERNAL_LANGUAGE,PARAMETER_STYLE,IS_DETERMINISTIC,SQL_DATA_ACCESS,SECURITY_TYPE,"
                                          "SQL_MODE,ROUTINE_COMMENT,DEFINER,CHARACTER_SET_CLIENT,COLLATION_CONNECTION,DATABASE_COLLATION");
    for (const auto &[name, procedure] : model_.routines)
        w.row({name, "def", "public", name, procedure ? "PROCEDURE" : "FUNCTION", "", "SQL", "SQL", "SQL", "NO", "CONTAINS SQL", "DEFINER", "", "", definer, "utf8mb4", "utf8mb4_0900_ai_ci", kCollation});
    w.into("information_schema.TRIGGERS", "TRIGGER_CATALOG,TRIGGER_SCHEMA,TRIGGER_NAME,EVENT_MANIPULATION,EVENT_OBJECT_CATALOG,EVENT_OBJECT_SCHEMA,EVENT_OBJECT_TABLE,ACTION_ORDER,ACTION_STATEMENT,ACTION_ORIENTATION,"
                                          "ACTION_TIMING,ACTION_REFERENCE_OLD_ROW,ACTION_REFERENCE_NEW_ROW,SQL_MODE,DEFINER,CHARACTER_SET_CLIENT,COLLATION_CONNECTION,DATABASE_COLLATION");
    for (const TriggerInfo &x : model_.triggers)
        w.row({"def", schema_of(x.table), x.name, x.event, "def", schema_of(x.table), base_of(x.table), "1", "", "ROW", x.timing, "OLD", "NEW", "", definer, "utf8mb4", "utf8mb4_0900_ai_ci", kCollation});

    w.into("information_schema.ENGINES", "ENGINE,SUPPORT,COMMENT,TRANSACTIONS,XA,SAVEPOINTS")
        .row({"InnoDB", "DEFAULT", "Row tables of UgaritDB", "YES", "NO", "YES"})
        .row({"ColumnStore", "YES", "Column tables of UgaritDB", "YES", "NO", "YES"});
    w.into("information_schema.PLUGINS", "PLUGIN_NAME,PLUGIN_VERSION,PLUGIN_STATUS,PLUGIN_TYPE,PLUGIN_TYPE_VERSION,PLUGIN_AUTHOR,PLUGIN_DESCRIPTION,PLUGIN_LICENSE,LOAD_OPTION")
        .row({"caching_sha2_password", "1.0", "ACTIVE", "AUTHENTICATION", "2.1", "UgaritDB", "Login with the users of UgaritDB", "PROPRIETARY", "FORCE"});
    w.into("information_schema.CHARACTER_SETS", "CHARACTER_SET_NAME,DEFAULT_COLLATE_NAME,DESCRIPTION,MAXLEN")
        .row({"utf8mb4", "utf8mb4_0900_ai_ci", "UTF-8 Unicode", "4"})
        .row({"binary", "binary", "Binary pseudo charset", "1"});
    w.into("information_schema.COLLATIONS", "COLLATION_NAME,CHARACTER_SET_NAME,ID,IS_DEFAULT,IS_COMPILED,SORTLEN,PAD_ATTRIBUTE");
    for (const auto &[name, set, id, standard] : {std::tuple{"utf8mb4_0900_ai_ci", "utf8mb4", "255", "Yes"}, std::tuple{"utf8mb4_bin", "utf8mb4", "46", ""}, std::tuple{"utf8mb4_general_ci", "utf8mb4", "45", ""},
                                                  std::tuple{"utf8mb4_unicode_ci", "utf8mb4", "224", ""}, std::tuple{"binary", "binary", "63", "Yes"}})
        w.row({name, set, id, standard, "Yes", "1", "NO PAD"});
    w.into("information_schema.COLLATION_CHARACTER_SET_APPLICABILITY", "COLLATION_NAME,CHARACTER_SET_NAME");
    for (const char *name : {"utf8mb4_0900_ai_ci", "utf8mb4_bin", "utf8mb4_general_ci", "utf8mb4_unicode_ci"}) w.row({name, "utf8mb4"});
    w.row({"binary", "binary"});
    w.into("information_schema.USER_PRIVILEGES", "GRANTEE,TABLE_CATALOG,PRIVILEGE_TYPE,IS_GRANTABLE").row({grantee, "def", "USAGE", "NO"});
    w.into("mysql.user", "Host,User,plugin,account_locked").row({"%", user_, "caching_sha2_password", "N"});
    sqlite3_exec(db_, "COMMIT", nullptr, nullptr, nullptr);
    filled_ = true;
}

bool Catalog::handles(const Tokens &t, const std::string &database) {
    if (!is(t, 0, "select") && !is(t, 0, "with") && !is(t, 0, "(")) return false;
    for (std::size_t i = 1; i < t.size(); ++i) {
        const std::string &before = t[i - 1].low;
        if ((before != "from" && before != "join" && before != "," && before != "(") || !is_name(t, i)) continue;
        if (!is(t, i + 1, ".") || !is_name(t, i + 2)) {
            if (is_system_schema(database) && before != "," && is_system_table(database, t[i].s)) return true;
            continue;
        }
        // The server has system tables of its own, such as information_schema.audit_log.
        if (is_system_schema(t[i].s) && (is_system_table(t[i].s, t[i + 2].s) || !same(t[i].s, "information_schema"))) return true;
    }
    return false;
}

Result Catalog::select(const std::string &sql) {
    Result out;
    sqlite3_stmt *st = nullptr;
    const auto check = [&](bool ok) {
        if (ok) return;
        const std::string why = sqlite3_errmsg(db_);
        sqlite3_finalize(st);
        unknown_query(why);
    };
    check(sqlite3_prepare_v2(db_, sql.c_str(), -1, &st, nullptr) == SQLITE_OK && st != nullptr);
    if (sqlite3_stmt_readonly(st) == 0) {
        sqlite3_finalize(st);
        unknown_query("it changes them");
    }
    out.has_rows = true;
    const int n = sqlite3_column_count(st);
    std::vector<bool> open_type;
    for (int i = 0; i < n; ++i) {
        const char *declared = sqlite3_column_decltype(st, i);
        const std::string_view type = declared != nullptr ? declared : "";
        Column c;
        c.name = sqlite3_column_name(st, i);
        if (type == "INTEGER") c = result_column(column_of_type(c.name, "bigint"), nullptr);
        else if (type.starts_with("DATETIME")) c = result_column(column_of_type(c.name, "timestamp"), nullptr);
        out.cols.push_back(c);
        open_type.push_back(declared == nullptr);
    }
    int step = 0;
    while ((step = sqlite3_step(st)) == SQLITE_ROW) {
        Row row;
        for (int i = 0; i < n; ++i) {
            const auto k = static_cast<std::size_t>(i);
            const int type = sqlite3_column_type(st, i);
            if (type == SQLITE_NULL) {
                row.emplace_back();
                continue;
            }
            const auto *p = reinterpret_cast<const char *>(sqlite3_column_text(st, i));
            row.emplace_back(std::string(p, static_cast<std::size_t>(sqlite3_column_bytes(st, i))));
            if (open_type[k] && type == SQLITE_INTEGER) out.cols[k] = result_column(column_of_type(out.cols[k].name, "bigint"), nullptr);
            else if (out.cols[k].type == kLongLong && type != SQLITE_INTEGER) out.cols[k] = result_column(column_of_type(out.cols[k].name, "text"), nullptr);
            open_type[k] = false;
        }
        out.rows.push_back(std::move(row));
    }
    check(step == SQLITE_DONE);
    sqlite3_finalize(st);
    return out;
}

Result Catalog::query(const Statement &s, const Env &env) {
    refresh();
    Tokens t = s.tokens;
    put_values(t, env);
    Result out = select(sqlite_sql(t, 0, t.size()));
    const Model none;
    Env names = env;
    names.model = &none;
    name_columns(out, select_items(s, names));
    return out;
}

std::string Catalog::create_table(const TableInfo &t) const {
    std::vector<std::string> lines;
    for (const ColumnInfo &c : t.columns) {
        std::string line = tick(c.name) + " " + mysql_type(c);
        if (!c.nullable) line += " NOT NULL";
        if (c.def) line += " DEFAULT " + (c.type == Type::bigint || c.type == Type::real || c.type == Type::boolean ? default_text(c) : mysql_text(default_text(c)));
        else if (c.nullable) line += " DEFAULT NULL";
        if (!c.sequence.empty()) line += " AUTO_INCREMENT";
        lines.push_back(line);
    }
    for (const KeyInfo &k : t.keys)
        if (k.type != "FOREIGN KEY") lines.push_back((k.type == "PRIMARY KEY" ? "PRIMARY KEY (" : "UNIQUE KEY " + tick(k.name) + " (") + ticks(k.cols) + ")");
    for (const IndexInfo &x : t.indexes) lines.push_back((x.unique ? "UNIQUE KEY " : "KEY ") + tick(x.name) + " (" + ticks(x.cols) + ")");
    for (const KeyInfo &k : t.keys) {
        if (k.type != "FOREIGN KEY") continue;
        const std::string name = k.name.starts_with("foreign_key_") ? t.name + "_ibfk_" + k.name.substr(12) : k.name;
        const std::string other = (schema_of(k.other) == t.schema ? "" : tick(schema_of(k.other)) + ".") + tick(base_of(k.other));
        lines.push_back("CONSTRAINT " + tick(name) + " FOREIGN KEY (" + ticks(k.cols) + ") REFERENCES " + other + " (" + ticks(k.others) + ")" + (k.rule.empty() || k.rule == "RESTRICT" ? "" : " ON DELETE " + k.rule));
    }
    for (std::size_t i = 0; i < t.checks.size(); ++i) {
        const std::string check = backticks(t.checks[i]);
        lines.push_back("CONSTRAINT " + tick(t.name + "_chk_" + std::to_string(i + 1)) + " CHECK (" + check + ")");
    }
    std::string out = "CREATE TABLE " + tick(t.name) + " (\n";
    for (std::size_t i = 0; i < lines.size(); ++i) out += "  " + lines[i] + (i + 1 < lines.size() ? ",\n" : "\n");
    return out + ") ENGINE=" + (t.by_column ? "ColumnStore" : "InnoDB") + " DEFAULT CHARSET=utf8mb4 COLLATE=" + kCollation;
}

std::optional<Result> Catalog::show(const Statement &statement, const Env &env) {
    Tokens t = statement.tokens;
    put_values(t, env);
    std::size_t i = 1;
    bool full = false;
    bool describe = false;
    if (!is(t, 0, "show")) { // DESCRIBE table [column]
        if (is(t, i, "table") || !is_name(t, i)) return std::nullopt;
        describe = true;
    }
    while (is(t, i, "full") || is(t, i, "extended") || is(t, i, "global") || is(t, i, "session") || is(t, i, "local")) {
        full = full || is(t, i, "full");
        ++i;
    }
    const std::string what = i < t.size() ? t[i].low : "";
    const auto row = [](std::vector<std::string> names, std::vector<Row> rows) {
        Result out;
        out.has_rows = true;
        for (std::string &n : names) {
            Column c;
            c.name = std::move(n);
            out.cols.push_back(c);
        }
        out.rows = std::move(rows);
        return out;
    };
    std::string schema = env.database;
    std::string table;
    const auto from = [&](bool with_table) { // [FROM table] [FROM database]
        if (with_table && (is(t, i, "from") || is(t, i, "in"))) {
            const TableName n = read_table_name(t, i + 1);
            table = n.name;
            if (!n.schema.empty()) schema = n.schema;
            i = n.end;
        }
        if ((is(t, i, "from") || is(t, i, "in")) && is_name(t, i + 1)) {
            schema = t[i + 1].s;
            i += 2;
        }
        if (schema.empty()) throw SqlError{"No database selected", 1046, "3D000"};
        if (!is_system_schema(schema)) {
            const auto real = model_.schema(schema);
            if (!real) throw SqlError{"Unknown database '" + schema + "'", 1049, "42000"};
            schema = *real;
        }
    };
    const auto filtered = [&](const std::string &sql, const std::string &like_column) {
        if (is(t, i, "like") && i + 1 < t.size() && t[i + 1].kind == Kind::text) return select("SELECT * FROM (" + sql + ") WHERE " + quote_name(like_column) + " LIKE " + quote(t[i + 1].s) + " ESCAPE '\\'");
        if (is(t, i, "where")) return select("SELECT * FROM (" + sql + ") " + sqlite_sql(t, i, t.size()));
        if (i < t.size()) throw SqlError{"You have an error in your SQL syntax near '" + t[i].s.substr(0, 60) + "'"};
        return select(sql);
    };
    const auto need_table = [&]() -> const TableInfo * {
        if (is_system_schema(schema)) return nullptr;
        const TableInfo *info = model_.table(schema, table);
        if (info == nullptr) throw SqlError{"Table '" + schema + "." + table + "' doesn't exist", 1146, "42S02"};
        table = info->name;
        return info;
    };
    const auto columns = [&](bool all) {
        (void)need_table();
        return std::string("SELECT COLUMN_NAME AS Field, COLUMN_TYPE AS Type, ") + (all ? "COLLATION_NAME AS Collation, " : "") + "IS_NULLABLE AS \"Null\", COLUMN_KEY AS \"Key\", COLUMN_DEFAULT AS \"Default\", EXTRA AS Extra" +
               (all ? ", PRIVILEGES AS Privileges, COLUMN_COMMENT AS Comment" : "") + " FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = " + quote(schema) + " AND TABLE_NAME = " + quote(table) + " ORDER BY ORDINAL_POSITION";
    };

    refresh();
    if (describe) {
        const TableName n = read_table_name(t, i);
        table = n.name;
        if (!n.schema.empty()) schema = n.schema;
        i = n.end;
        from(false);
        const std::string sql = columns(false);
        if (i < t.size() && (is_name(t, i) || t[i].kind == Kind::text)) return select("SELECT * FROM (" + sql + ") WHERE Field LIKE " + quote(t[i].s));
        return select(sql);
    }
    ++i;
    if (what == "databases" || what == "schemas") return filtered("SELECT SCHEMA_NAME AS \"Database\" FROM information_schema.SCHEMATA ORDER BY SCHEMA_NAME", "Database");
    if (what == "tables") {
        from(false);
        const std::string name = "Tables_in_" + schema;
        return filtered("SELECT TABLE_NAME AS " + quote_name(name) + (full ? ", TABLE_TYPE AS Table_type" : "") + " FROM information_schema.TABLES WHERE TABLE_SCHEMA = " + quote(schema) + " ORDER BY TABLE_NAME", name);
    }
    if (what == "table" && is(t, i, "status")) {
        ++i;
        from(false);
        return filtered("SELECT TABLE_NAME AS Name, ENGINE AS Engine, VERSION AS Version, ROW_FORMAT AS Row_format, TABLE_ROWS AS Rows, AVG_ROW_LENGTH AS Avg_row_length, DATA_LENGTH AS Data_length, MAX_DATA_LENGTH AS Max_data_length,"
                        " INDEX_LENGTH AS Index_length, DATA_FREE AS Data_free, AUTO_INCREMENT AS Auto_increment, CREATE_TIME AS Create_time, UPDATE_TIME AS Update_time, CHECK_TIME AS Check_time, TABLE_COLLATION AS Collation,"
                        " CHECKSUM AS Checksum, CREATE_OPTIONS AS Create_options, TABLE_COMMENT AS Comment FROM information_schema.TABLES WHERE TABLE_SCHEMA = " + quote(schema) + " ORDER BY TABLE_NAME", "Name");
    }
    if (what == "columns" || what == "fields") {
        from(true);
        return filtered(columns(full), "Field");
    }
    if (what == "index" || what == "indexes" || what == "keys") {
        from(true);
        (void)need_table();
        return filtered("SELECT TABLE_NAME AS \"Table\", NON_UNIQUE AS Non_unique, INDEX_NAME AS Key_name, SEQ_IN_INDEX AS Seq_in_index, COLUMN_NAME AS Column_name, COLLATION AS Collation, CARDINALITY AS Cardinality, SUB_PART AS Sub_part,"
                        " PACKED AS Packed, NULLABLE AS \"Null\", INDEX_TYPE AS Index_type, COMMENT AS Comment, INDEX_COMMENT AS Index_comment, IS_VISIBLE AS Visible, EXPRESSION AS Expression FROM information_schema.STATISTICS"
                        " WHERE TABLE_SCHEMA = " + quote(schema) + " AND TABLE_NAME = " + quote(table), "Key_name");
    }
    if (what == "create") {
        const std::string kind = i < t.size() ? t[i++].low : "";
        if (is(t, i, "if")) i += 3; // IF NOT EXISTS
        if (kind == "user") throw SqlError{"SHOW CREATE USER is not supported", 1235, "42000"};
        if (kind == "database" || kind == "schema") {
            if (!is_name(t, i)) throw SqlError{"The name of the database is missing"};
            const auto real = model_.schema(t[i].s);
            if (!real) throw SqlError{"Unknown database '" + t[i].s + "'", 1049, "42000"};
            return row({"Database", "Create Database"}, {{*real, "CREATE DATABASE " + tick(*real) + " /*!40100 DEFAULT CHARACTER SET utf8mb4 COLLATE " + kCollation + " */"}});
        }
        if (kind == "table" || kind == "view") {
            const TableName n = read_table_name(t, i);
            table = n.name;
            if (!n.schema.empty()) schema = n.schema;
            i = n.end;
            from(false);
            const TableInfo *info = need_table();
            if (info == nullptr) throw SqlError{"SHOW CREATE works only with tables of UgaritDB", 1235, "42000"};
            if (info->view) return row({"View", "Create View", "character_set_client", "collation_connection"}, {{info->name, "CREATE VIEW " + tick(info->name) + " AS " + backticks(info->definition), "utf8mb4", "utf8mb4_0900_ai_ci"}});
            if (kind == "view") throw SqlError{"'" + schema + "." + table + "' is not VIEW", 1347, "HY000"};
            return row({"Table", "Create Table"}, {{info->name, create_table(*info)}});
        }
        if (kind == "procedure" || kind == "function" || kind == "trigger") throw SqlError{"UgaritDB does not show the text of procedures, functions and triggers", 1235, "42000"};
        return std::nullopt;
    }
    if (what == "variables") return filtered("SELECT VARIABLE_NAME AS Variable_name, VARIABLE_VALUE AS Value FROM performance_schema.session_variables ORDER BY VARIABLE_NAME", "Variable_name");
    if (what == "status") return filtered("SELECT VARIABLE_NAME AS Variable_name, VARIABLE_VALUE AS Value FROM performance_schema.session_status ORDER BY VARIABLE_NAME", "Variable_name");
    if (what == "engines") return filtered("SELECT ENGINE AS Engine, SUPPORT AS Support, COMMENT AS Comment, TRANSACTIONS AS Transactions, XA, SAVEPOINTS AS Savepoints FROM information_schema.ENGINES", "Engine");
    if (what == "storage" && is(t, i, "engines")) return select("SELECT ENGINE AS Engine, SUPPORT AS Support, COMMENT AS Comment, TRANSACTIONS AS Transactions, XA, SAVEPOINTS AS Savepoints FROM information_schema.ENGINES");
    if (what == "plugins") return filtered("SELECT PLUGIN_NAME AS Name, PLUGIN_STATUS AS Status, PLUGIN_TYPE AS Type, PLUGIN_LIBRARY AS Library, PLUGIN_LICENSE AS License FROM information_schema.PLUGINS", "Name");
    if (what == "charset" || (what == "character" && is(t, i, "set"))) {
        if (what == "character") ++i;
        return filtered("SELECT CHARACTER_SET_NAME AS Charset, DESCRIPTION AS Description, DEFAULT_COLLATE_NAME AS \"Default collation\", MAXLEN AS Maxlen FROM information_schema.CHARACTER_SETS", "Charset");
    }
    if (what == "collation") return filtered("SELECT COLLATION_NAME AS Collation, CHARACTER_SET_NAME AS Charset, ID AS Id, IS_DEFAULT AS \"Default\", IS_COMPILED AS Compiled, SORTLEN AS Sortlen, PAD_ATTRIBUTE AS Pad_attribute FROM information_schema.COLLATIONS", "Collation");
    if ((what == "procedure" || what == "function") && is(t, i, "status")) {
        ++i;
        return filtered("SELECT ROUTINE_SCHEMA AS Db, ROUTINE_NAME AS Name, ROUTINE_TYPE AS Type, DEFINER AS Definer, LAST_ALTERED AS Modified, CREATED AS Created, SECURITY_TYPE AS Security_type, ROUTINE_COMMENT AS Comment,"
                        " CHARACTER_SET_CLIENT AS character_set_client, COLLATION_CONNECTION AS collation_connection, DATABASE_COLLATION AS \"Database Collation\" FROM information_schema.ROUTINES WHERE ROUTINE_TYPE = '" +
                            std::string(what == "procedure" ? "PROCEDURE" : "FUNCTION") + "'", "Name");
    }
    if (what == "triggers") {
        from(false);
        return filtered("SELECT TRIGGER_NAME AS \"Trigger\", EVENT_MANIPULATION AS Event, EVENT_OBJECT_TABLE AS \"Table\", ACTION_STATEMENT AS Statement, ACTION_TIMING AS Timing, CREATED AS Created, SQL_MODE AS sql_mode, DEFINER AS Definer,"
                        " CHARACTER_SET_CLIENT AS character_set_client, COLLATION_CONNECTION AS collation_connection, DATABASE_COLLATION AS \"Database Collation\" FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = " + quote(schema), "Table");
    }
    if (what == "events") {
        from(false);
        return filtered("SELECT EVENT_SCHEMA AS Db, EVENT_NAME AS Name, DEFINER AS Definer, TIME_ZONE AS \"Time zone\", EVENT_TYPE AS Type, EXECUTE_AT AS \"Execute at\", INTERVAL_VALUE AS \"Interval value\", INTERVAL_FIELD AS \"Interval field\","
                        " STARTS AS Starts, ENDS AS Ends, STATUS AS Status, ORIGINATOR AS Originator, CHARACTER_SET_CLIENT AS character_set_client, COLLATION_CONNECTION AS collation_connection, DATABASE_COLLATION AS \"Database Collation\""
                        " FROM information_schema.EVENTS WHERE EVENT_SCHEMA = " + quote(schema), "Name");
    }
    if (what == "warnings" || what == "errors") return row({"Level", "Code", "Message"}, {});
    if (what == "count") return row({"@@session.warning_count"}, {{"0"}});
    if (what == "processlist") {
        Result r = row({"Id", "User", "Host", "db", "Command", "Time", "State", "Info"}, {{num(env.connection_id), user_, "", env.database.empty() ? std::nullopt : std::optional<std::string>(env.database), "Query", "0", "executing", std::string(statement.source)}});
        r.cols[0] = r.cols[5] = result_column(column_of_type("Id", "bigint"), nullptr);
        r.cols[5].name = "Time";
        return r;
    }
    if (what == "grants") return row({"Grants for " + user_ + "@%"}, {{"GRANT USAGE ON *.* TO " + tick(user_) + "@`%`"}});
    if (what == "privileges") return row({"Privilege", "Context", "Comment"}, {{"Usage", "Server Admin", "No privileges - allow connect only"}});
    if (what == "open" && is(t, i, "tables")) return row({"Database", "Table", "In_use", "Name_locked"}, {});
    if (what == "profiles" || what == "profile") return row({"Query_ID", "Duration", "Query"}, {});
    if (what == "binary" || what == "master" || what == "slave" || what == "replica" || what == "replicas") return row({"File", "Position", "Binlog_Do_DB", "Binlog_Ignore_DB", "Executed_Gtid_Set"}, {});
    return std::nullopt;
}

} // namespace ugarit::connectors::mysqlproxy
