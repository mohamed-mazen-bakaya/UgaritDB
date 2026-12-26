#pragma once

#ifdef _WIN32
#include <windows.h>
#endif
#include <sql.h>
#include <sqlext.h>
#include <sqlucode.h>

#include "ugarit/libugarit.h"

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <variant>
#include <vector>

namespace ugarit::odbc {

static_assert(sizeof(SQLWCHAR) == 2, "The driver manager must use UTF-16");

using Cell = std::variant<std::monostate, bool, std::int64_t, double, std::string>;

struct Column {
    std::string name;
    SQLSMALLINT type = SQL_WVARCHAR;
    SQLULEN size = 255;
    SQLSMALLINT digits = 0;
    SQLSMALLINT nullable = SQL_NULLABLE_UNKNOWN;
};

struct Rows {
    std::vector<Column> columns;
    std::vector<std::vector<Cell>> rows;
};

struct Diagnostic {
    std::string state;
    std::string message;
    SQLINTEGER native = 0;
};

// Thrown by the driver and reported through the diagnostics of the handle.
struct Failure {
    Diagnostic diagnostic;
};

[[noreturn]] void fail(const char *state, std::string message, SQLINTEGER native = 0);

struct Handle {
    explicit Handle(SQLSMALLINT handle_type) : type(handle_type) {}
    virtual ~Handle() = default;
    void warn(const char *state, std::string message) { diagnostics.push_back({state, std::move(message), 0}); }

    const SQLSMALLINT type;
    std::vector<Diagnostic> diagnostics;
    std::recursive_mutex mutex;
};

struct Environment : Handle {
    Environment() : Handle(SQL_HANDLE_ENV) {}
    SQLINTEGER version = SQL_OV_ODBC3;
};

struct Statement;

struct Connection : Handle {
    explicit Connection(Environment &owner) : Handle(SQL_HANDLE_DBC), environment(owner) {}
    Rows run(const std::string &sql, SQLLEN *affected = nullptr, const Statement *owner = nullptr); // As given, without starting a transaction
    Rows execute(const std::string &sql, SQLLEN *affected, const Statement *owner);
    void cancel(const Statement &owner) noexcept; // Any thread may call this while the statement runs.
    void end_transaction(bool commit);

    Environment &environment;
    std::unique_ptr<ugarit_client_t, decltype(&ugarit_client_close)> client{nullptr, ugarit_client_close};
    bool autocommit = true;
    bool in_transaction = false;
    SQLUINTEGER login_timeout = 0;
    std::string dsn, server, user;

private:
    std::mutex running_mutex;
    const Statement *running = nullptr;
};

// Bound columns and parameters.
struct Binding {
    SQLSMALLINT c_type = SQL_C_DEFAULT;
    SQLSMALLINT sql_type = SQL_WVARCHAR;
    SQLPOINTER data = nullptr;
    SQLLEN length = 0;
    SQLLEN *indicator = nullptr; // SQL_NULL_DATA is written here
    SQLLEN *octets = nullptr;    // The length is written here
    SQLSMALLINT precision = 0, scale = 0;
    bool bound = false;
    std::string pieces; // From SQLPutData
    bool pieces_null = false;
};

struct Descriptor : Handle {
    enum class Kind { row, parameter, row_description, parameter_description };
    Descriptor(Statement &owner, Kind which) : Handle(SQL_HANDLE_DESC), statement(owner), kind(which) {}
    Binding &binding(SQLSMALLINT number);
    std::vector<Binding> bindings;
    SQLULEN array_size = 1;
    SQLULEN bind_type = SQL_BIND_BY_COLUMN;
    SQLLEN *offset = nullptr;
    SQLUSMALLINT *status = nullptr;
    SQLULEN *processed = nullptr;
    Statement &statement;
    const Kind kind;
};

struct Statement : Handle {
    explicit Statement(Connection &owner) : Handle(SQL_HANDLE_STMT), connection(owner) {}

    void prepare(std::string text);
    bool run(); // False if SQLPutData has to deliver parameters first
    void describe();
    void open(Rows result);
    void close_cursor();
    SQLRETURN fetch(SQLSMALLINT orientation, SQLLEN offset);
    void set_position(SQLULEN row); // Row of the rowset for SQLGetData, from 1
    bool next_data(SQLPOINTER *value); // Names the next parameter for SQLPutData, or runs the statement
    void add_data(SQLPOINTER data, SQLLEN length);
    void cancel_data() { waiting = 0; asked = false; }
    SQLRETURN get(SQLUSMALLINT column, SQLSMALLINT c_type, SQLPOINTER data, SQLLEN size, SQLLEN *indicator);

    Connection &connection;
    std::string sql;
    std::vector<std::size_t> parameters;
    bool prepared = false, described = false, is_open = false;
    Rows result;
    SQLLEN affected = -1;
    SQLLEN rowset = -1;       // First row of the rowset; -1 before the first
    SQLUSMALLINT read_column = 0; // For SQLGetData in parts
    std::size_t read_bytes = 0;
    bool read_done = false;
    std::size_t waiting = 0;  // Parameter that SQLPutData fills, from 1
    bool asked = false;       // SQLParamData has named it
    SQLULEN position = 0, extended_size = 1, max_rows = 0, time_limit = 0, cursor = SQL_CURSOR_STATIC;
    std::string cursor_name;
    Descriptor ard{*this, Descriptor::Kind::row}, apd{*this, Descriptor::Kind::parameter};
    Descriptor ird{*this, Descriptor::Kind::row_description}, ipd{*this, Descriptor::Kind::parameter_description};

private:
    std::string literal(const Binding &parameter, SQLULEN set) const;
    std::string with_parameters(SQLULEN set) const;
    bool needs_data(std::size_t index) const;
    void finish();
    Rows execute(const std::string &text, SQLLEN *count); // Within the time limit
};

// Writes a value in the C type of the program. For SQLGetData in parts, read
// holds how much was returned before.
SQLRETURN store(Handle &handle, const Cell &cell, const Column &column, SQLSMALLINT c_type, SQLPOINTER data, SQLLEN size,
                SQLLEN *indicator, SQLLEN *octets, std::size_t *read = nullptr, const Binding *numeric = nullptr);

// The rows of the ODBC catalog functions.
Rows list_tables(Connection &connection, const std::string *catalog, const std::string *schema, const std::string *table, const std::string *types);
Rows list_columns(Connection &connection, const std::string *schema, const std::string *table, const std::string *column);
Rows list_primary_keys(Connection &connection, const std::string *schema, const std::string *table);
Rows list_foreign_keys(Connection &connection, const std::string *parent_schema, const std::string *parent,
                       const std::string *child_schema, const std::string *child);
Rows list_indexes(Connection &connection, const std::string *schema, const std::string *table, bool unique_only);
Rows list_row_identifiers(Connection &connection, const std::string *schema, const std::string *table);
Rows list_procedures(Connection &connection, const std::string *schema, const std::string *name);
Rows list_types(SQLSMALLINT type);
Rows no_rows(std::initializer_list<const char *> columns);

} // namespace ugarit::odbc
