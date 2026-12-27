// The functions that the driver manager calls.
#include "info.hpp"
#include "text.hpp"

#include <odbcinst.h>

#include <algorithm>
#include <charconv>
#include <cstring>
#include <cwchar>
#include <map>
#include <new>
#include <optional>

#ifdef _WIN32
#define UGARIT_ODBC extern "C" SQLRETURN SQL_API // Exported by exports.def
#else
#define UGARIT_ODBC extern "C" __attribute__((visibility("default"))) SQLRETURN SQL_API
#endif

using namespace ugarit::odbc;

namespace {

template <class T> constexpr SQLSMALLINT kind_of = SQL_HANDLE_STMT;
template <> constexpr SQLSMALLINT kind_of<Environment> = SQL_HANDLE_ENV;
template <> constexpr SQLSMALLINT kind_of<Connection> = SQL_HANDLE_DBC;
template <> constexpr SQLSMALLINT kind_of<Descriptor> = SQL_HANDLE_DESC;

template <class F>
SQLRETURN guarded(Handle &handle, F &&body) noexcept {
    try {
        return body();
    } catch (const Failure &failure) {
        handle.diagnostics.push_back(failure.diagnostic);
    } catch (const std::bad_alloc &) {
        handle.diagnostics.push_back({"HY001", "Out of memory", 0});
    } catch (const std::exception &error) {
        handle.diagnostics.push_back({"HY000", error.what(), 0});
    }
    return SQL_ERROR;
}

// Runs a function on a handle: one at a time, with fresh diagnostics.
template <class T, class F>
SQLRETURN on(SQLHANDLE raw, F &&body) noexcept {
    auto *handle = static_cast<Handle *>(raw);
    if (!handle || handle->type != kind_of<T>) return SQL_INVALID_HANDLE;
    const std::lock_guard lock(handle->mutex);
    handle->diagnostics.clear();
    return guarded(*handle, [&] { return body(static_cast<T &>(*handle)); });
}

SQLHANDLE handle_of(Handle &handle) { return &handle; }

std::string text_in(const SQLWCHAR *text, SQLLEN length) {
    if (!text) return {};
    const auto *units = reinterpret_cast<const char16_t *>(text);
    if (length == SQL_NTS) return to_utf8(std::u16string_view(units));
    if (length < 0) fail("HY090", "The length of a text is not valid");
    return to_utf8({units, static_cast<std::size_t>(length)});
}

// size and *length are in bytes. The state is SQL_SUCCESS_WITH_INFO if the text was cut.
template <class Length>
SQLRETURN text_out(std::string_view text, SQLPOINTER buffer, SQLLEN size, Length *length) {
    const auto wide = to_utf16(text);
    if (length) *length = static_cast<Length>(wide.size() * 2U);
    if (!buffer) return SQL_SUCCESS;
    if (size < 0) fail("HY090", "The size of a buffer is not valid");
    const auto room = static_cast<std::size_t>(size) / 2U;
    if (room == 0U) return SQL_SUCCESS_WITH_INFO;
    const auto count = std::min(wide.size(), room - 1U);
    std::memcpy(buffer, wide.data(), count * 2U);
    std::memset(static_cast<char *>(buffer) + count * 2U, 0, 2U);
    return count == wide.size() ? SQL_SUCCESS : SQL_SUCCESS_WITH_INFO;
}

// size and *length are in characters.
template <class Length>
SQLRETURN characters_out(std::string_view text, SQLWCHAR *buffer, SQLLEN size, Length *length) {
    const auto code = text_out(text, buffer, size * 2, length);
    if (length) *length = static_cast<Length>(*length / 2);
    return code;
}

SQLRETURN report_cut(Handle &handle, SQLRETURN code) {
    if (code == SQL_SUCCESS_WITH_INFO) handle.warn("01004", "The text was cut off");
    return code;
}

template <class T>
SQLRETURN value_out(T value, SQLPOINTER buffer) {
    if (buffer) std::memcpy(buffer, &value, sizeof(value));
    return SQL_SUCCESS;
}

SQLULEN number_in(SQLPOINTER value) { return reinterpret_cast<SQLULEN>(value); }

// ---- Connection settings ----

using Settings = std::map<std::string, std::string>;

std::string setting_name(std::string_view name) {
    const auto key = lower(name);
    if (key == "host") return "server";
    if (key == "user" || key == "username") return "uid";
    if (key == "password") return "pwd";
    if (key == "ca" || key == "sslrootcert") return "cafile";
    if (key == "sslcert") return "certfile";
    if (key == "sslkey") return "keyfile";
    return key;
}

// name=value pairs that end with ; and may have values in braces.
Settings parse_settings(std::string_view text) {
    Settings out;
    std::size_t i = 0;
    while (i < text.size()) {
        const auto equals = text.find('=', i);
        if (equals == std::string_view::npos) break;
        auto name = text.substr(i, equals - i);
        while (!name.empty() && (name.front() == ' ' || name.front() == ';')) name.remove_prefix(1);
        while (!name.empty() && name.back() == ' ') name.remove_suffix(1);
        std::string value;
        i = equals + 1U;
        while (i < text.size() && text[i] == ' ') ++i;
        if (i < text.size() && text[i] == '{') {
            for (++i; i < text.size(); ++i) {
                if (text[i] == '}') {
                    if (i + 1U >= text.size() || text[i + 1U] != '}') break;
                    ++i;
                }
                value.push_back(text[i]);
            }
        } else {
            while (i < text.size() && text[i] != ';') value.push_back(text[i++]);
            while (!value.empty() && value.back() == ' ') value.pop_back();
        }
        const auto end = text.find(';', i);
        i = end == std::string_view::npos ? text.size() : end + 1U;
        out.emplace(setting_name(name), std::move(value)); // The first one counts.
    }
    return out;
}

std::string brace(const std::string &value) {
    if (value.find_first_of("[]{}(),;?*=!@ ") == std::string::npos) return value;
    std::string out = "{";
    for (const char c : value) out.append(c == '}' ? 2U : 1U, c);
    return out + "}";
}

constexpr const char *stored_settings[] = {"server", "port", "uid", "pwd", "cafile", "certfile", "keyfile", "timeout", "target"};

void add_data_source(Settings &settings, const std::string &name) {
    for (const char *key : stored_settings) {
#ifdef _WIN32
        const auto wide = [](std::string_view text) { const auto t = to_utf16(text); return std::wstring(t.begin(), t.end()); };
        wchar_t value[2048] = L"";
        const int size = SQLGetPrivateProfileStringW(wide(name).c_str(), wide(key).c_str(), L"", value, 2048, L"ODBC.INI");
        std::string text = size > 0 ? to_utf8(std::u16string(value, value + size)) : std::string();
#else
        char value[2048] = "";
        const int size = SQLGetPrivateProfileString(name.c_str(), key, "", value, sizeof(value), "odbc.ini");
        std::string text = size > 0 ? value : "";
#endif
        if (!text.empty()) settings.emplace(key, std::move(text));
    }
}

SQLRETURN open_connection(Connection &connection, Settings settings) {
    if (connection.client) fail("08002", "The connection is already open");
    if (const auto name = settings.find("dsn"); name != settings.end()) {
        connection.dsn = name->second;
        add_data_source(settings, name->second);
    }
    const auto get = [&](const char *key) { const auto it = settings.find(key); return it == settings.end() ? std::string() : it->second; };
    const auto number = [&](const char *key, unsigned fallback, unsigned limit) {
        const auto text = get(key);
        if (text.empty()) return fallback;
        unsigned value = 0;
        const auto [end, code] = std::from_chars(text.data(), text.data() + text.size(), value);
        if (code != std::errc{} || end != text.data() + text.size() || value == 0U || value > limit) fail("HY000", std::string(key) + " is not valid");
        return value;
    };
    const auto server = get("server").empty() ? std::string("127.0.0.1") : get("server");
    const auto user = get("uid"), password = get("pwd"), ca = get("cafile"), certificate = get("certfile"), key = get("keyfile");
    if (user.empty() || password.empty()) fail("28000", "UID and PWD are required");
    if (ca.empty()) fail("08001", "CAFile is required: the file with the certificate that the server is checked against");
    ugarit_connect_options_t options{};
    options.host = server.c_str();
    options.port = static_cast<std::uint16_t>(number("port", 5433U, 65535U));
    options.ca_file = ca.c_str();
    options.client_cert_file = certificate.empty() ? nullptr : certificate.c_str();
    options.client_key_file = key.empty() ? nullptr : key.c_str();
    options.username = user.c_str();
    options.password = password.c_str();
    options.io_timeout_ms = number("timeout", connection.login_timeout ? connection.login_timeout : 30U, 86400U) * 1000U;
    ugarit_client_t *client = nullptr;
    // Server can name the servers of a cluster: db1,db2:5433
    const auto target = lower(get("target"));
    const auto status = target.empty() ? ugarit_client_connect(&options, &client)
        : ugarit_client_connect_target(&options, target == "main" ? UGARIT_TARGET_MAIN : target == "standby" ? UGARIT_TARGET_STANDBY
            : target == "prefer-standby" ? UGARIT_TARGET_PREFER_STANDBY : target == "any" ? UGARIT_TARGET_ANY
            : (fail("HY000", "target is not valid. Use main, standby, prefer-standby or any"), UGARIT_TARGET_ANY), &client);
    connection.client.reset(client);
    switch (status) {
    case UGARIT_OK: break;
    case UGARIT_ERR_PERMISSION_DENIED: fail("28000", "The server refused the user name or the password", status);
    case UGARIT_ERR_TLS: fail("08001", "The TLS connection failed. Check CAFile and the name of the server", status);
    case UGARIT_ERR_INVALID_ARG: fail("08001", "A connection setting is not valid. Check CAFile", status);
    case UGARIT_ERR_READ_ONLY: fail("08001", "None of the servers takes changes at this moment: " + server, status);
    default: fail("08001", "Could not connect to " + server, status);
    }
    connection.server = server;
    connection.user = user;
    connection.in_transaction = false;
    return SQL_SUCCESS;
}

// ---- Results ----

const Column &column_at(Statement &statement, SQLUSMALLINT number) {
    statement.describe();
    if (statement.result.columns.empty()) fail("07005", "The statement returns no rows");
    if (number < 1 || number > statement.result.columns.size()) fail("07009", "There is no column " + std::to_string(number));
    return statement.result.columns[number - 1U];
}

bool is_text(SQLSMALLINT type) { return type == SQL_WVARCHAR || type == SQL_WLONGVARCHAR; }
bool is_number(SQLSMALLINT type) { return type == SQL_BIGINT || type == SQL_INTEGER || type == SQL_DOUBLE || type == SQL_DECIMAL; }

const char *type_name(SQLSMALLINT type) {
    switch (type) {
    case SQL_BIT: return "BOOLEAN";
    case SQL_BIGINT: return "BIGINT";
    case SQL_INTEGER: return "INTEGER";
    case SQL_DOUBLE: return "DOUBLE";
    case SQL_LONGVARBINARY: return "BLOB";
    case SQL_DECIMAL: return "DECIMAL";
    case SQL_TYPE_DATE: return "DATE";
    case SQL_TYPE_TIMESTAMP: return "TIMESTAMP";
    default: return "TEXT";
    }
}

bool is_time(SQLSMALLINT type) { return type == SQL_TYPE_DATE || type == SQL_TYPE_TIMESTAMP; }
const char *quote_of(SQLSMALLINT type) { return is_text(type) || is_time(type) || type == SQL_DECIMAL || type == SQL_LONGVARBINARY ? "'" : ""; }

SQLLEN display_size(const Column &column) {
    return column.type == SQL_BIT ? 1 : column.type == SQL_BIGINT ? 20 : column.type == SQL_INTEGER ? 11 : column.type == SQL_DOUBLE ? 24
         : column.type == SQL_DECIMAL ? static_cast<SQLLEN>(column.size) + 2 // With the sign and the point
         : static_cast<SQLLEN>(column.size) * (column.type == SQL_LONGVARBINARY ? 2 : 1); // As hexadecimal digits
}

SQLLEN octet_length(const Column &column) {
    return column.type == SQL_BIT ? 1 : column.type == SQL_INTEGER ? 4 : is_text(column.type) ? static_cast<SQLLEN>(column.size) * 2
         : column.type == SQL_LONGVARBINARY ? static_cast<SQLLEN>(column.size) : column.type == SQL_DECIMAL ? static_cast<SQLLEN>(column.size) + 2
         : column.type == SQL_TYPE_DATE ? 6 : column.type == SQL_TYPE_TIMESTAMP ? 16 : 8;
}

// A field of a column: a text, or a number.
std::variant<std::string, SQLLEN> column_field(const Column &column, SQLUSMALLINT field) {
    switch (field) {
    case SQL_COLUMN_NAME:
    case SQL_DESC_NAME:
    case SQL_DESC_LABEL:
    case SQL_DESC_BASE_COLUMN_NAME: return column.name;
    case SQL_DESC_CATALOG_NAME:
    case SQL_DESC_SCHEMA_NAME:
    case SQL_DESC_TABLE_NAME:
    case SQL_DESC_BASE_TABLE_NAME: return std::string();
    case SQL_DESC_TYPE_NAME:
    case SQL_DESC_LOCAL_TYPE_NAME: return std::string(type_name(column.type));
    case SQL_DESC_LITERAL_PREFIX: return std::string(column.type == SQL_LONGVARBINARY ? "X" : "") + quote_of(column.type);
    case SQL_DESC_LITERAL_SUFFIX: return std::string(quote_of(column.type));
    case SQL_DESC_CONCISE_TYPE: return SQLLEN{column.type};
    case SQL_DESC_TYPE: return SQLLEN{is_time(column.type) ? SQLSMALLINT{SQL_DATETIME} : column.type};
    case SQL_DESC_DATETIME_INTERVAL_CODE:
        return SQLLEN{column.type == SQL_TYPE_DATE ? SQL_CODE_DATE : column.type == SQL_TYPE_TIMESTAMP ? SQL_CODE_TIMESTAMP : 0};
    case SQL_DESC_LENGTH:
    case SQL_COLUMN_LENGTH: return field == SQL_COLUMN_LENGTH ? octet_length(column) : static_cast<SQLLEN>(column.size);
    case SQL_DESC_OCTET_LENGTH: return octet_length(column);
    case SQL_DESC_DISPLAY_SIZE: return display_size(column);
    case SQL_DESC_PRECISION:
    case SQL_COLUMN_PRECISION: return field == SQL_DESC_PRECISION && is_time(column.type) ? SQLLEN{column.digits} : static_cast<SQLLEN>(column.size);
    case SQL_DESC_SCALE:
    case SQL_COLUMN_SCALE: return SQLLEN{column.digits};
    case SQL_DESC_NULLABLE:
    case SQL_COLUMN_NULLABLE: return SQLLEN{column.nullable};
    case SQL_DESC_UNNAMED: return SQLLEN{column.name.empty() ? SQL_UNNAMED : SQL_NAMED};
    case SQL_DESC_UNSIGNED: return SQLLEN{is_number(column.type) ? SQL_FALSE : SQL_TRUE};
    case SQL_DESC_CASE_SENSITIVE: return SQLLEN{is_text(column.type) ? SQL_TRUE : SQL_FALSE};
    case SQL_DESC_SEARCHABLE: return SQLLEN{column.type == SQL_LONGVARBINARY ? SQL_PRED_NONE : SQL_PRED_SEARCHABLE};
    case SQL_DESC_UPDATABLE: return SQLLEN{SQL_ATTR_READONLY};
    case SQL_DESC_NUM_PREC_RADIX: return SQLLEN{is_number(column.type) ? 10 : 0};
    case SQL_DESC_AUTO_UNIQUE_VALUE:
    case SQL_DESC_FIXED_PREC_SCALE:
    case SQL_DESC_ROWVER: return SQLLEN{SQL_FALSE};
    default: fail("HY091", "The descriptor field is not supported");
    }
}

SQLRETURN show(Statement &statement, Rows rows) {
    if (statement.is_open) fail("24000", "The cursor is still open");
    statement.prepared = false;
    statement.open(std::move(rows));
    return SQL_SUCCESS;
}

struct Argument {
    Argument(const SQLWCHAR *source, SQLSMALLINT length) : given(source != nullptr), text(text_in(source, length)) {}
    const std::string *get() const { return given ? &text : nullptr; }
    bool given;
    std::string text;
};

// SQL_NO_DATA after an UPDATE or DELETE that changed nothing.
SQLRETURN outcome(const Statement &statement) {
    if (statement.is_open || statement.affected != 0) return SQL_SUCCESS;
    const auto word = first_word(statement.sql);
    return word == "update" || word == "delete" ? SQL_NO_DATA : SQL_SUCCESS;
}

SQLRETURN execute(Statement &statement) { return statement.run() ? outcome(statement) : SQL_NEED_DATA; }

} // namespace

// ---- Handles ----

UGARIT_ODBC SQLAllocHandle(SQLSMALLINT type, SQLHANDLE input, SQLHANDLE *output) {
    if (!output) return SQL_ERROR;
    *output = SQL_NULL_HANDLE;
    switch (type) {
    case SQL_HANDLE_ENV: {
        auto *environment = new (std::nothrow) Environment;
        if (!environment) return SQL_ERROR;
        *output = handle_of(*environment);
        return SQL_SUCCESS;
    }
    case SQL_HANDLE_DBC:
        return on<Environment>(input, [&](Environment &environment) {
            *output = handle_of(*new Connection(environment));
            return SQL_SUCCESS;
        });
    case SQL_HANDLE_STMT:
        return on<Connection>(input, [&](Connection &connection) {
            if (!connection.client) fail("08003", "The connection is not open");
            *output = handle_of(*new Statement(connection));
            return SQL_SUCCESS;
        });
    case SQL_HANDLE_DESC:
        return on<Connection>(input, [](Connection &) -> SQLRETURN { fail("HYC00", "Descriptors of the program are not supported"); });
    default: return SQL_ERROR;
    }
}

UGARIT_ODBC SQLFreeHandle(SQLSMALLINT type, SQLHANDLE raw) {
    auto *handle = static_cast<Handle *>(raw);
    if (!handle || handle->type != type) return SQL_INVALID_HANDLE;
    if (type == SQL_HANDLE_DESC) return on<Descriptor>(raw, [](Descriptor &) -> SQLRETURN { fail("HY017", "The descriptor belongs to its statement"); });
    { const std::lock_guard wait(handle->mutex); }
    delete handle;
    return SQL_SUCCESS;
}

UGARIT_ODBC SQLFreeStmt(SQLHSTMT raw, SQLUSMALLINT option) {
    return on<Statement>(raw, [&](Statement &statement) {
        switch (option) {
        case SQL_CLOSE: statement.close_cursor(); break;
        case SQL_UNBIND: statement.ard.bindings.clear(); break;
        case SQL_RESET_PARAMS: statement.apd.bindings.clear(); break;
        default: fail("HY092", "The option is not supported");
        }
        return SQL_SUCCESS;
    });
}

UGARIT_ODBC SQLGetDiagRecW(SQLSMALLINT type, SQLHANDLE raw, SQLSMALLINT number, SQLWCHAR *state, SQLINTEGER *native, SQLWCHAR *text,
                           SQLSMALLINT size, SQLSMALLINT *length) {
    auto *handle = static_cast<Handle *>(raw);
    if (!handle || handle->type != type) return SQL_INVALID_HANDLE;
    const std::lock_guard lock(handle->mutex);
    if (number < 1 || size < 0) return SQL_ERROR;
    if (static_cast<std::size_t>(number) > handle->diagnostics.size()) return SQL_NO_DATA;
    const auto &item = handle->diagnostics[static_cast<std::size_t>(number) - 1U];
    try {
        SQLSMALLINT ignored = 0;
        if (state) (void)characters_out(item.state, state, 6, &ignored);
        if (native) *native = item.native;
        return characters_out("[Ugarit][ODBC] " + item.message, text, size, length ? length : &ignored);
    } catch (...) {
        return SQL_ERROR;
    }
}

UGARIT_ODBC SQLGetDiagFieldW(SQLSMALLINT type, SQLHANDLE raw, SQLSMALLINT number, SQLSMALLINT field, SQLPOINTER data, SQLSMALLINT size, SQLSMALLINT *length) {
    auto *handle = static_cast<Handle *>(raw);
    if (!handle || handle->type != type) return SQL_INVALID_HANDLE;
    const std::lock_guard lock(handle->mutex);
    try {
        if (field == SQL_DIAG_NUMBER) return value_out(static_cast<SQLINTEGER>(handle->diagnostics.size()), data);
        if (field == SQL_DIAG_ROW_COUNT || field == SQL_DIAG_CURSOR_ROW_COUNT) {
            if (type != SQL_HANDLE_STMT) return SQL_ERROR;
            return value_out(static_cast<const Statement *>(handle)->affected, data);
        }
        if (field == SQL_DIAG_DYNAMIC_FUNCTION) return text_out("", data, size, length);
        if (field == SQL_DIAG_DYNAMIC_FUNCTION_CODE) return value_out(SQLINTEGER{SQL_DIAG_UNKNOWN_STATEMENT}, data);
        if (field == SQL_DIAG_RETURNCODE) return value_out(SQLRETURN{SQL_SUCCESS}, data);
        if (number < 1) return SQL_ERROR;
        if (static_cast<std::size_t>(number) > handle->diagnostics.size()) return SQL_NO_DATA;
        const auto &item = handle->diagnostics[static_cast<std::size_t>(number) - 1U];
        switch (field) {
        case SQL_DIAG_SQLSTATE: return text_out(item.state, data, size, length);
        case SQL_DIAG_MESSAGE_TEXT: return text_out("[Ugarit][ODBC] " + item.message, data, size, length);
        case SQL_DIAG_NATIVE: return value_out(item.native, data);
        case SQL_DIAG_CLASS_ORIGIN:
        case SQL_DIAG_SUBCLASS_ORIGIN: return text_out(item.state.starts_with("IM") ? "ODBC 3.0" : "ISO 9075", data, size, length);
        case SQL_DIAG_CONNECTION_NAME:
        case SQL_DIAG_SERVER_NAME: return text_out("", data, size, length);
        case SQL_DIAG_COLUMN_NUMBER: return value_out(SQLINTEGER{SQL_COLUMN_NUMBER_UNKNOWN}, data);
        case SQL_DIAG_ROW_NUMBER: return value_out(SQLLEN{SQL_ROW_NUMBER_UNKNOWN}, data);
        default: return SQL_ERROR;
        }
    } catch (...) {
        return SQL_ERROR;
    }
}

// ---- Environment and connection ----

UGARIT_ODBC SQLSetEnvAttr(SQLHENV raw, SQLINTEGER attribute, SQLPOINTER value, SQLINTEGER) {
    return on<Environment>(raw, [&](Environment &environment) {
        switch (attribute) {
        case SQL_ATTR_ODBC_VERSION: environment.version = static_cast<SQLINTEGER>(number_in(value)); return SQL_SUCCESS;
        case SQL_ATTR_CONNECTION_POOLING:
        case SQL_ATTR_CP_MATCH: return SQL_SUCCESS;
        case SQL_ATTR_OUTPUT_NTS:
            if (number_in(value) == SQL_TRUE) return SQL_SUCCESS;
            [[fallthrough]];
        default: fail("HYC00", "The attribute is not supported");
        }
    });
}

UGARIT_ODBC SQLGetEnvAttr(SQLHENV raw, SQLINTEGER attribute, SQLPOINTER value, SQLINTEGER, SQLINTEGER *) {
    return on<Environment>(raw, [&](Environment &environment) {
        switch (attribute) {
        case SQL_ATTR_ODBC_VERSION: return value_out(environment.version, value);
        case SQL_ATTR_OUTPUT_NTS: return value_out(SQLINTEGER{SQL_TRUE}, value);
        case SQL_ATTR_CONNECTION_POOLING:
        case SQL_ATTR_CP_MATCH: return value_out(SQLUINTEGER{0}, value);
        default: fail("HY092", "The attribute is not known");
        }
    });
}

UGARIT_ODBC SQLSetConnectAttrW(SQLHDBC raw, SQLINTEGER attribute, SQLPOINTER value, SQLINTEGER) {
    return on<Connection>(raw, [&](Connection &connection) {
        switch (attribute) {
        case SQL_ATTR_AUTOCOMMIT: {
            const bool wanted = number_in(value) == SQL_AUTOCOMMIT_ON;
            if (wanted && !connection.autocommit) connection.end_transaction(true);
            connection.autocommit = wanted;
            return SQL_SUCCESS;
        }
        case SQL_ATTR_LOGIN_TIMEOUT: connection.login_timeout = static_cast<SQLUINTEGER>(std::min<SQLULEN>(number_in(value), 86400U)); return SQL_SUCCESS;
        case SQL_ATTR_TXN_ISOLATION:
            if (number_in(value) == SQL_TXN_REPEATABLE_READ) return SQL_SUCCESS;
            if (number_in(value) != SQL_TXN_READ_UNCOMMITTED && number_in(value) != SQL_TXN_READ_COMMITTED) fail("HYC00", "UgaritDB offers snapshot isolation only");
            connection.warn("01S02", "Transactions use snapshot isolation, which is stricter");
            return SQL_SUCCESS_WITH_INFO;
        case SQL_ATTR_ACCESS_MODE:
        case SQL_ATTR_CONNECTION_TIMEOUT:
        case SQL_ATTR_QUIET_MODE:
        case SQL_ATTR_PACKET_SIZE:
        case SQL_ATTR_ODBC_CURSORS: return SQL_SUCCESS;
        case SQL_ATTR_ASYNC_ENABLE:
        case SQL_ATTR_METADATA_ID:
            if (number_in(value) == 0U) return SQL_SUCCESS;
            [[fallthrough]];
        default: fail("HYC00", "The attribute is not supported");
        }
    });
}

UGARIT_ODBC SQLGetConnectAttrW(SQLHDBC raw, SQLINTEGER attribute, SQLPOINTER value, SQLINTEGER size, SQLINTEGER *length) {
    return on<Connection>(raw, [&](Connection &connection) {
        switch (attribute) {
        case SQL_ATTR_AUTOCOMMIT: return value_out(static_cast<SQLUINTEGER>(connection.autocommit ? SQL_AUTOCOMMIT_ON : SQL_AUTOCOMMIT_OFF), value);
        case SQL_ATTR_TXN_ISOLATION: return value_out(SQLUINTEGER{SQL_TXN_REPEATABLE_READ}, value);
        case SQL_ATTR_LOGIN_TIMEOUT: return value_out(connection.login_timeout, value);
        case SQL_ATTR_ACCESS_MODE: return value_out(SQLUINTEGER{SQL_MODE_READ_WRITE}, value);
        case SQL_ATTR_CONNECTION_TIMEOUT:
        case SQL_ATTR_ASYNC_ENABLE:
        case SQL_ATTR_METADATA_ID:
        case SQL_ATTR_AUTO_IPD: return value_out(SQLUINTEGER{0}, value);
        case SQL_ATTR_CONNECTION_DEAD: return value_out(static_cast<SQLUINTEGER>(ugarit_client_is_open(connection.client.get()) != 0 ? SQL_CD_FALSE : SQL_CD_TRUE), value);
        case SQL_ATTR_CURRENT_CATALOG: return report_cut(connection, text_out("", value, size, length));
        default: fail("HY092", "The attribute is not known");
        }
    });
}

UGARIT_ODBC SQLConnectW(SQLHDBC raw, SQLWCHAR *dsn, SQLSMALLINT dsn_length, SQLWCHAR *user, SQLSMALLINT user_length, SQLWCHAR *password, SQLSMALLINT password_length) {
    return on<Connection>(raw, [&](Connection &connection) {
        Settings settings{{"dsn", text_in(dsn, dsn_length)}};
        if (auto text = text_in(user, user_length); !text.empty()) settings["uid"] = std::move(text);
        if (auto text = text_in(password, password_length); !text.empty()) settings["pwd"] = std::move(text);
        return open_connection(connection, std::move(settings));
    });
}

UGARIT_ODBC SQLDriverConnectW(SQLHDBC raw, SQLHWND, SQLWCHAR *input, SQLSMALLINT input_length, SQLWCHAR *output, SQLSMALLINT size,
                              SQLSMALLINT *length, SQLUSMALLINT) {
    return on<Connection>(raw, [&](Connection &connection) {
        const auto text = text_in(input, input_length);
        const auto settings = parse_settings(text);
        (void)open_connection(connection, settings);
        std::string complete;
        for (const char *key : {"driver", "dsn", "server", "port", "uid", "pwd", "cafile", "certfile", "keyfile", "timeout", "target"}) {
            if (const auto it = settings.find(key); it != settings.end()) complete += std::string(key) + "=" + brace(it->second) + ";";
        }
        return report_cut(connection, characters_out(complete, output, size, length));
    });
}

UGARIT_ODBC SQLDisconnect(SQLHDBC raw) {
    return on<Connection>(raw, [](Connection &connection) {
        if (!connection.client) fail("08003", "The connection is not open");
        connection.client.reset(); // The server rolls back an open transaction.
        connection.in_transaction = false;
        return SQL_SUCCESS;
    });
}

UGARIT_ODBC SQLEndTran(SQLSMALLINT type, SQLHANDLE raw, SQLSMALLINT completion) {
    if (type != SQL_HANDLE_DBC) return SQL_ERROR; // The driver manager asks for each connection.
    return on<Connection>(raw, [&](Connection &connection) {
        if (completion != SQL_COMMIT && completion != SQL_ROLLBACK) fail("HY012", "Neither commit nor rollback");
        connection.end_transaction(completion == SQL_COMMIT);
        return SQL_SUCCESS;
    });
}

UGARIT_ODBC SQLGetInfoW(SQLHDBC raw, SQLUSMALLINT item, SQLPOINTER value, SQLSMALLINT size, SQLSMALLINT *length) {
    return on<Connection>(raw, [&](Connection &connection) {
        const auto answer = information(connection, item);
        if (!answer) fail("HY096", "The information type is not known");
        if (const auto *text = std::get_if<std::string>(&*answer)) return report_cut(connection, text_out(*text, value, size, length));
        return std::visit([&](const auto &number) -> SQLRETURN {
            if constexpr (!std::is_same_v<std::decay_t<decltype(number)>, std::string>) {
                if (length) *length = sizeof(number);
                return value_out(number, value);
            } else {
                return SQL_ERROR;
            }
        }, *answer);
    });
}

UGARIT_ODBC SQLNativeSqlW(SQLHDBC raw, SQLWCHAR *input, SQLINTEGER input_length, SQLWCHAR *output, SQLINTEGER size, SQLINTEGER *length) {
    return on<Connection>(raw, [&](Connection &connection) {
        return report_cut(connection, characters_out(replace_escapes(text_in(input, input_length)), output, size, length));
    });
}

// ---- Statements ----

UGARIT_ODBC SQLPrepareW(SQLHSTMT raw, SQLWCHAR *text, SQLINTEGER length) {
    return on<Statement>(raw, [&](Statement &statement) {
        if (statement.is_open) fail("24000", "The cursor is still open");
        statement.prepare(text_in(text, length));
        return SQL_SUCCESS;
    });
}

UGARIT_ODBC SQLExecute(SQLHSTMT raw) { return on<Statement>(raw, execute); }

UGARIT_ODBC SQLExecDirectW(SQLHSTMT raw, SQLWCHAR *text, SQLINTEGER length) {
    return on<Statement>(raw, [&](Statement &statement) {
        if (statement.is_open) fail("24000", "The cursor is still open");
        statement.prepare(text_in(text, length));
        return execute(statement);
    });
}

UGARIT_ODBC SQLNumParams(SQLHSTMT raw, SQLSMALLINT *count) {
    return on<Statement>(raw, [&](Statement &statement) {
        if (!statement.prepared) fail("HY010", "No statement was prepared");
        return value_out(static_cast<SQLSMALLINT>(statement.parameters.size()), count);
    });
}

UGARIT_ODBC SQLBindParameter(SQLHSTMT raw, SQLUSMALLINT number, SQLSMALLINT direction, SQLSMALLINT c_type, SQLSMALLINT sql_type, SQLULEN size,
                             SQLSMALLINT digits, SQLPOINTER data, SQLLEN length, SQLLEN *indicator) {
    return on<Statement>(raw, [&](Statement &statement) {
        if (number < 1 || number > 32767) fail("07009", "Parameter numbers start at 1");
        if (direction != SQL_PARAM_INPUT) fail("HYC00", "Only input parameters are supported. A procedure returns its results as rows");
        Binding binding;
        binding.c_type = c_type;
        binding.sql_type = sql_type;
        binding.data = data;
        binding.length = length;
        binding.indicator = binding.octets = indicator;
        binding.precision = static_cast<SQLSMALLINT>(std::min<SQLULEN>(size, 32767U));
        binding.scale = digits;
        binding.bound = true;
        statement.apd.binding(static_cast<SQLSMALLINT>(number)) = std::move(binding);
        return SQL_SUCCESS;
    });
}

UGARIT_ODBC SQLParamData(SQLHSTMT raw, SQLPOINTER *value) {
    return on<Statement>(raw, [&](Statement &statement) { return statement.next_data(value) ? SQL_NEED_DATA : outcome(statement); });
}

UGARIT_ODBC SQLPutData(SQLHSTMT raw, SQLPOINTER data, SQLLEN length) {
    return on<Statement>(raw, [&](Statement &statement) {
        statement.add_data(data, length);
        return SQL_SUCCESS;
    });
}

UGARIT_ODBC SQLCancel(SQLHSTMT raw) {
    auto *handle = static_cast<Handle *>(raw);
    if (!handle || handle->type != SQL_HANDLE_STMT) return SQL_INVALID_HANDLE;
    auto &statement = *static_cast<Statement *>(handle);
    if (const std::unique_lock lock(handle->mutex, std::try_to_lock); lock) statement.cancel_data();
    else statement.connection.cancel(statement); // Another thread is running it.
    return SQL_SUCCESS;
}

UGARIT_ODBC SQLSetStmtAttrW(SQLHSTMT raw, SQLINTEGER attribute, SQLPOINTER value, SQLINTEGER) {
    return on<Statement>(raw, [&](Statement &statement) {
        const auto number = number_in(value);
        const auto count = [&] { if (number == 0U || number > 1000000U) fail("HY024", "The size of the array is not valid"); return number; };
        const auto only = [&](SQLULEN supported) {
            if (number == supported) return SQL_SUCCESS;
            statement.warn("01S02", "The option was changed to the one that is supported");
            return SQL_SUCCESS_WITH_INFO;
        };
        switch (attribute) {
        case SQL_ATTR_ROW_ARRAY_SIZE: statement.ard.array_size = count(); return SQL_SUCCESS;
        case SQL_ROWSET_SIZE: statement.extended_size = count(); return SQL_SUCCESS;
        case SQL_ATTR_ROW_BIND_TYPE: statement.ard.bind_type = number; return SQL_SUCCESS;
        case SQL_ATTR_ROW_BIND_OFFSET_PTR: statement.ard.offset = static_cast<SQLLEN *>(value); return SQL_SUCCESS;
        case SQL_ATTR_ROW_STATUS_PTR: statement.ird.status = static_cast<SQLUSMALLINT *>(value); return SQL_SUCCESS;
        case SQL_ATTR_ROWS_FETCHED_PTR: statement.ird.processed = static_cast<SQLULEN *>(value); return SQL_SUCCESS;
        case SQL_ATTR_PARAMSET_SIZE: statement.apd.array_size = count(); return SQL_SUCCESS;
        case SQL_ATTR_PARAM_BIND_TYPE: statement.apd.bind_type = number; return SQL_SUCCESS;
        case SQL_ATTR_PARAM_BIND_OFFSET_PTR: statement.apd.offset = static_cast<SQLLEN *>(value); return SQL_SUCCESS;
        case SQL_ATTR_PARAM_STATUS_PTR: statement.ipd.status = static_cast<SQLUSMALLINT *>(value); return SQL_SUCCESS;
        case SQL_ATTR_PARAMS_PROCESSED_PTR: statement.ipd.processed = static_cast<SQLULEN *>(value); return SQL_SUCCESS;
        case SQL_ATTR_ROW_OPERATION_PTR:
        case SQL_ATTR_PARAM_OPERATION_PTR:
            if (value) fail("HYC00", "Skipping rows of an array is not supported");
            return SQL_SUCCESS;
        case SQL_ATTR_MAX_ROWS: statement.max_rows = number; return SQL_SUCCESS;
        case SQL_ATTR_NOSCAN:
        case SQL_ATTR_RETRIEVE_DATA:
        case SQL_ATTR_KEYSET_SIZE: return SQL_SUCCESS;
        case SQL_ATTR_CURSOR_TYPE:
            statement.cursor = number == SQL_CURSOR_FORWARD_ONLY ? SQL_CURSOR_FORWARD_ONLY : SQL_CURSOR_STATIC;
            return only(statement.cursor);
        case SQL_ATTR_CURSOR_SCROLLABLE: statement.cursor = number == SQL_SCROLLABLE ? SQL_CURSOR_STATIC : SQL_CURSOR_FORWARD_ONLY; return SQL_SUCCESS;
        case SQL_ATTR_CURSOR_SENSITIVITY: return number == SQL_UNSPECIFIED ? SQL_SUCCESS : only(SQL_INSENSITIVE);
        case SQL_ATTR_CONCURRENCY: return only(SQL_CONCUR_READ_ONLY);
        case SQL_ATTR_QUERY_TIMEOUT: statement.time_limit = std::min<SQLULEN>(number, 31536000U); return SQL_SUCCESS;
        case SQL_ATTR_MAX_LENGTH: return only(0U);
        case SQL_ATTR_USE_BOOKMARKS:
        case SQL_ATTR_ASYNC_ENABLE:
        case SQL_ATTR_METADATA_ID:
        case SQL_ATTR_ENABLE_AUTO_IPD:
            if (number != 0U) fail("HYC00", "The option is not supported");
            return SQL_SUCCESS;
        case SQL_ATTR_APP_ROW_DESC:
        case SQL_ATTR_APP_PARAM_DESC:
            if (!value || value == handle_of(attribute == SQL_ATTR_APP_ROW_DESC ? statement.ard : statement.apd)) return SQL_SUCCESS;
            fail("HYC00", "Descriptors of the program are not supported");
        default: fail("HY092", "The attribute is not known");
        }
    });
}

UGARIT_ODBC SQLGetStmtAttrW(SQLHSTMT raw, SQLINTEGER attribute, SQLPOINTER value, SQLINTEGER, SQLINTEGER *) {
    return on<Statement>(raw, [&](Statement &statement) {
        switch (attribute) {
        case SQL_ATTR_APP_ROW_DESC: return value_out(handle_of(statement.ard), value);
        case SQL_ATTR_APP_PARAM_DESC: return value_out(handle_of(statement.apd), value);
        case SQL_ATTR_IMP_ROW_DESC: return value_out(handle_of(statement.ird), value);
        case SQL_ATTR_IMP_PARAM_DESC: return value_out(handle_of(statement.ipd), value);
        case SQL_ATTR_ROW_ARRAY_SIZE: return value_out(statement.ard.array_size, value);
        case SQL_ROWSET_SIZE: return value_out(statement.extended_size, value);
        case SQL_ATTR_ROW_BIND_TYPE: return value_out(statement.ard.bind_type, value);
        case SQL_ATTR_ROW_BIND_OFFSET_PTR: return value_out(statement.ard.offset, value);
        case SQL_ATTR_ROW_STATUS_PTR: return value_out(statement.ird.status, value);
        case SQL_ATTR_ROWS_FETCHED_PTR: return value_out(statement.ird.processed, value);
        case SQL_ATTR_PARAMSET_SIZE: return value_out(statement.apd.array_size, value);
        case SQL_ATTR_PARAM_BIND_TYPE: return value_out(statement.apd.bind_type, value);
        case SQL_ATTR_PARAM_BIND_OFFSET_PTR: return value_out(statement.apd.offset, value);
        case SQL_ATTR_PARAM_STATUS_PTR: return value_out(statement.ipd.status, value);
        case SQL_ATTR_PARAMS_PROCESSED_PTR: return value_out(statement.ipd.processed, value);
        case SQL_ATTR_MAX_ROWS: return value_out(statement.max_rows, value);
        case SQL_ATTR_QUERY_TIMEOUT: return value_out(statement.time_limit, value);
        case SQL_ATTR_ROW_NUMBER: return value_out(static_cast<SQLULEN>(statement.rowset + 1), value);
        case SQL_ATTR_CURSOR_TYPE: return value_out(statement.cursor, value);
        case SQL_ATTR_CURSOR_SCROLLABLE: return value_out(static_cast<SQLULEN>(statement.cursor == SQL_CURSOR_STATIC ? SQL_SCROLLABLE : SQL_NONSCROLLABLE), value);
        case SQL_ATTR_CURSOR_SENSITIVITY: return value_out(SQLULEN{SQL_INSENSITIVE}, value);
        case SQL_ATTR_CONCURRENCY: return value_out(SQLULEN{SQL_CONCUR_READ_ONLY}, value);
        case SQL_ATTR_RETRIEVE_DATA: return value_out(SQLULEN{SQL_RD_ON}, value);
        case SQL_ATTR_ROW_OPERATION_PTR:
        case SQL_ATTR_PARAM_OPERATION_PTR:
        case SQL_ATTR_MAX_LENGTH:
        case SQL_ATTR_KEYSET_SIZE:
        case SQL_ATTR_NOSCAN:
        case SQL_ATTR_USE_BOOKMARKS:
        case SQL_ATTR_ASYNC_ENABLE:
        case SQL_ATTR_METADATA_ID:
        case SQL_ATTR_ENABLE_AUTO_IPD: return value_out(SQLULEN{0}, value);
        default: fail("HY092", "The attribute is not known");
        }
    });
}

UGARIT_ODBC SQLGetCursorNameW(SQLHSTMT raw, SQLWCHAR *name, SQLSMALLINT size, SQLSMALLINT *length) {
    return on<Statement>(raw, [&](Statement &statement) {
        if (statement.cursor_name.empty()) statement.cursor_name = "SQL_CUR" + std::to_string(reinterpret_cast<std::uintptr_t>(&statement));
        return report_cut(statement, characters_out(statement.cursor_name, name, size, length));
    });
}

UGARIT_ODBC SQLSetCursorNameW(SQLHSTMT raw, SQLWCHAR *name, SQLSMALLINT length) {
    return on<Statement>(raw, [&](Statement &statement) {
        statement.cursor_name = text_in(name, length);
        return SQL_SUCCESS;
    });
}

// ---- Results ----

UGARIT_ODBC SQLRowCount(SQLHSTMT raw, SQLLEN *count) {
    return on<Statement>(raw, [&](Statement &statement) { return value_out(statement.affected, count); });
}

UGARIT_ODBC SQLNumResultCols(SQLHSTMT raw, SQLSMALLINT *count) {
    return on<Statement>(raw, [&](Statement &statement) {
        statement.describe();
        return value_out(static_cast<SQLSMALLINT>(statement.result.columns.size()), count);
    });
}

UGARIT_ODBC SQLDescribeColW(SQLHSTMT raw, SQLUSMALLINT number, SQLWCHAR *name, SQLSMALLINT size, SQLSMALLINT *length, SQLSMALLINT *type,
                            SQLULEN *column_size, SQLSMALLINT *digits, SQLSMALLINT *nullable) {
    return on<Statement>(raw, [&](Statement &statement) {
        const auto &column = column_at(statement, number);
        (void)value_out(column.type, type);
        (void)value_out(column.size, column_size);
        (void)value_out(column.digits, digits);
        (void)value_out(column.nullable, nullable);
        return report_cut(statement, characters_out(column.name, name, size, length));
    });
}

UGARIT_ODBC SQLColAttributeW(SQLHSTMT raw, SQLUSMALLINT number, SQLUSMALLINT field, SQLPOINTER text, SQLSMALLINT size, SQLSMALLINT *length,
                             SQLLEN *value) {
    return on<Statement>(raw, [&](Statement &statement) {
        if (field == SQL_DESC_COUNT || field == SQL_COLUMN_COUNT) {
            statement.describe();
            return value_out(static_cast<SQLLEN>(statement.result.columns.size()), value);
        }
        const auto answer = column_field(column_at(statement, number), field);
        if (const auto *word = std::get_if<std::string>(&answer)) return report_cut(statement, text_out(*word, text, size, length));
        return value_out(std::get<SQLLEN>(answer), value);
    });
}

UGARIT_ODBC SQLBindCol(SQLHSTMT raw, SQLUSMALLINT number, SQLSMALLINT c_type, SQLPOINTER data, SQLLEN size, SQLLEN *indicator) {
    return on<Statement>(raw, [&](Statement &statement) {
        if (number > 32767) fail("07009", "The column number is not valid");
        if (size < 0) fail("HY090", "The size of a buffer is not valid");
        Binding binding;
        binding.c_type = c_type;
        binding.data = data;
        binding.length = size;
        binding.indicator = binding.octets = indicator;
        binding.bound = data || indicator;
        statement.ard.binding(static_cast<SQLSMALLINT>(number)) = std::move(binding);
        return SQL_SUCCESS;
    });
}

UGARIT_ODBC SQLFetch(SQLHSTMT raw) {
    return on<Statement>(raw, [](Statement &statement) { return statement.fetch(SQL_FETCH_NEXT, 0); });
}

UGARIT_ODBC SQLFetchScroll(SQLHSTMT raw, SQLSMALLINT orientation, SQLLEN offset) {
    return on<Statement>(raw, [&](Statement &statement) {
        if (orientation != SQL_FETCH_NEXT && statement.cursor == SQL_CURSOR_FORWARD_ONLY) fail("HY106", "The cursor only moves forward");
        return statement.fetch(orientation, offset);
    });
}

UGARIT_ODBC SQLExtendedFetch(SQLHSTMT raw, SQLUSMALLINT orientation, SQLLEN offset, SQLULEN *count, SQLUSMALLINT *status) {
    return on<Statement>(raw, [&](Statement &statement) {
        struct Swap {
            Statement &at;
            SQLULEN size = at.ard.array_size;
            SQLULEN *processed = at.ird.processed;
            SQLUSMALLINT *status = at.ird.status;
            ~Swap() { at.ard.array_size = size; at.ird.processed = processed; at.ird.status = status; }
        } const restore{statement};
        statement.ard.array_size = statement.extended_size;
        statement.ird.processed = count;
        statement.ird.status = status;
        return statement.fetch(static_cast<SQLSMALLINT>(orientation), offset);
    });
}

UGARIT_ODBC SQLSetPos(SQLHSTMT raw, SQLSETPOSIROW row, SQLUSMALLINT operation, SQLUSMALLINT) {
    return on<Statement>(raw, [&](Statement &statement) {
        if (operation != SQL_POSITION) fail("HYC00", "Results are read only");
        statement.set_position(static_cast<SQLULEN>(row));
        return SQL_SUCCESS;
    });
}

UGARIT_ODBC SQLGetData(SQLHSTMT raw, SQLUSMALLINT number, SQLSMALLINT c_type, SQLPOINTER data, SQLLEN size, SQLLEN *indicator) {
    return on<Statement>(raw, [&](Statement &statement) { return statement.get(number, c_type, data, size, indicator); });
}

UGARIT_ODBC SQLMoreResults(SQLHSTMT raw) {
    return on<Statement>(raw, [](Statement &statement) {
        statement.close_cursor();
        return SQL_NO_DATA;
    });
}

UGARIT_ODBC SQLCloseCursor(SQLHSTMT raw) {
    return on<Statement>(raw, [](Statement &statement) {
        if (!statement.is_open) fail("24000", "There is no open cursor");
        statement.close_cursor();
        return SQL_SUCCESS;
    });
}

// ---- Descriptors ----

UGARIT_ODBC SQLSetDescFieldW(SQLHDESC raw, SQLSMALLINT number, SQLSMALLINT field, SQLPOINTER value, SQLINTEGER) {
    return on<Descriptor>(raw, [&](Descriptor &descriptor) {
        const auto numeric = number_in(value);
        const bool application = descriptor.kind == Descriptor::Kind::row || descriptor.kind == Descriptor::Kind::parameter;
        switch (field) {
        case SQL_DESC_ARRAY_SIZE: descriptor.array_size = std::max<SQLULEN>(numeric, 1U); return SQL_SUCCESS;
        case SQL_DESC_ARRAY_STATUS_PTR: descriptor.status = static_cast<SQLUSMALLINT *>(value); return SQL_SUCCESS;
        case SQL_DESC_ROWS_PROCESSED_PTR: descriptor.processed = static_cast<SQLULEN *>(value); return SQL_SUCCESS;
        case SQL_DESC_BIND_OFFSET_PTR: descriptor.offset = static_cast<SQLLEN *>(value); return SQL_SUCCESS;
        case SQL_DESC_BIND_TYPE: descriptor.bind_type = numeric; return SQL_SUCCESS;
        case SQL_DESC_COUNT:
            if (!application || numeric > 32767U) fail("HY091", "The number of columns cannot be set");
            descriptor.bindings.resize(numeric);
            return SQL_SUCCESS;
        default: break;
        }
        if (descriptor.kind == Descriptor::Kind::row_description) fail("HY016", "The description of a result cannot be changed");
        // The parameter's SQL type is kept with its binding.
        auto &binding = (application ? descriptor : descriptor.statement.apd).binding(number);
        switch (field) {
        case SQL_DESC_TYPE:
        case SQL_DESC_CONCISE_TYPE: (application ? binding.c_type : binding.sql_type) = static_cast<SQLSMALLINT>(numeric); break;
        case SQL_DESC_PRECISION: binding.precision = static_cast<SQLSMALLINT>(numeric); break;
        case SQL_DESC_SCALE: binding.scale = static_cast<SQLSMALLINT>(numeric); break;
        case SQL_DESC_LENGTH:
        case SQL_DESC_OCTET_LENGTH: if (application) binding.length = static_cast<SQLLEN>(numeric); break;
        case SQL_DESC_INDICATOR_PTR: binding.indicator = static_cast<SQLLEN *>(value); break;
        case SQL_DESC_OCTET_LENGTH_PTR: binding.octets = static_cast<SQLLEN *>(value); break;
        case SQL_DESC_DATA_PTR:
            if (!application) return SQL_SUCCESS;
            binding.data = value;
            binding.bound = value || binding.indicator;
            break;
        case SQL_DESC_NAME:
        case SQL_DESC_UNNAMED: break;
        case SQL_DESC_PARAMETER_TYPE:
            if (numeric != SQL_PARAM_INPUT) fail("HYC00", "Only input parameters are supported");
            break;
        default: fail("HY091", "The descriptor field is not supported");
        }
        return SQL_SUCCESS;
    });
}

UGARIT_ODBC SQLSetDescRec(SQLHDESC raw, SQLSMALLINT number, SQLSMALLINT type, SQLSMALLINT, SQLLEN length, SQLSMALLINT precision, SQLSMALLINT scale,
                          SQLPOINTER data, SQLLEN *octets, SQLLEN *indicator) {
    return on<Descriptor>(raw, [&](Descriptor &descriptor) {
        if (descriptor.kind != Descriptor::Kind::row && descriptor.kind != Descriptor::Kind::parameter) fail("HY016", "This descriptor cannot be changed");
        auto &binding = descriptor.binding(number);
        binding.c_type = type;
        binding.length = length;
        binding.precision = precision;
        binding.scale = scale;
        binding.data = data;
        binding.octets = octets;
        binding.indicator = indicator;
        binding.bound = data || indicator;
        return SQL_SUCCESS;
    });
}

UGARIT_ODBC SQLGetDescFieldW(SQLHDESC raw, SQLSMALLINT number, SQLSMALLINT field, SQLPOINTER value, SQLINTEGER size, SQLINTEGER *length) {
    return on<Descriptor>(raw, [&](Descriptor &descriptor) {
        const bool result = descriptor.kind == Descriptor::Kind::row_description;
        const auto &columns = descriptor.statement.result.columns;
        auto &bindings = descriptor.kind == Descriptor::Kind::parameter_description ? descriptor.statement.apd.bindings : descriptor.bindings;
        switch (field) {
        case SQL_DESC_COUNT: return value_out(static_cast<SQLSMALLINT>(result ? columns.size() : bindings.size()), value);
        case SQL_DESC_ALLOC_TYPE: return value_out(SQLSMALLINT{SQL_DESC_ALLOC_AUTO}, value);
        case SQL_DESC_ARRAY_SIZE: return value_out(descriptor.array_size, value);
        case SQL_DESC_ARRAY_STATUS_PTR: return value_out(descriptor.status, value);
        case SQL_DESC_ROWS_PROCESSED_PTR: return value_out(descriptor.processed, value);
        case SQL_DESC_BIND_OFFSET_PTR: return value_out(descriptor.offset, value);
        case SQL_DESC_BIND_TYPE: return value_out(static_cast<SQLINTEGER>(descriptor.bind_type), value);
        default: break;
        }
        if (number < 1) fail("07009", "Column and parameter numbers start at 1");
        const auto at = static_cast<std::size_t>(number) - 1U;
        if (at >= (result ? columns.size() : bindings.size())) return SQLRETURN{SQL_NO_DATA};
        if (result) {
            const auto answer = column_field(columns[at], static_cast<SQLUSMALLINT>(field));
            if (const auto *text = std::get_if<std::string>(&answer)) return report_cut(descriptor, text_out(*text, value, size, length));
            const auto numeric = std::get<SQLLEN>(answer);
            if (field == SQL_DESC_LENGTH || field == SQL_DESC_OCTET_LENGTH || field == SQL_DESC_DISPLAY_SIZE) return value_out(numeric, value);
            if (field == SQL_DESC_AUTO_UNIQUE_VALUE || field == SQL_DESC_CASE_SENSITIVE || field == SQL_DESC_NUM_PREC_RADIX)
                return value_out(static_cast<SQLINTEGER>(numeric), value);
            return value_out(static_cast<SQLSMALLINT>(numeric), value);
        }
        const auto &binding = bindings[at];
        switch (field) {
        case SQL_DESC_TYPE:
        case SQL_DESC_CONCISE_TYPE: return value_out(descriptor.kind == Descriptor::Kind::parameter_description ? binding.sql_type : binding.c_type, value);
        case SQL_DESC_PRECISION: return value_out(binding.precision, value);
        case SQL_DESC_SCALE: return value_out(binding.scale, value);
        case SQL_DESC_LENGTH:
        case SQL_DESC_OCTET_LENGTH: return value_out(binding.length, value);
        case SQL_DESC_DATA_PTR: return value_out(binding.data, value);
        case SQL_DESC_INDICATOR_PTR: return value_out(binding.indicator, value);
        case SQL_DESC_OCTET_LENGTH_PTR: return value_out(binding.octets, value);
        case SQL_DESC_PARAMETER_TYPE: return value_out(SQLSMALLINT{SQL_PARAM_INPUT}, value);
        default: fail("HY091", "The descriptor field is not supported");
        }
    });
}

// ---- Catalog ----

UGARIT_ODBC SQLTablesW(SQLHSTMT raw, SQLWCHAR *catalog, SQLSMALLINT catalog_length, SQLWCHAR *schema, SQLSMALLINT schema_length, SQLWCHAR *table,
                       SQLSMALLINT table_length, SQLWCHAR *types, SQLSMALLINT types_length) {
    return on<Statement>(raw, [&](Statement &statement) {
        const Argument c(catalog, catalog_length), s(schema, schema_length), t(table, table_length), k(types, types_length);
        return show(statement, list_tables(statement.connection, c.get(), s.get(), t.get(), k.get()));
    });
}

UGARIT_ODBC SQLColumnsW(SQLHSTMT raw, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *schema, SQLSMALLINT schema_length, SQLWCHAR *table, SQLSMALLINT table_length,
                        SQLWCHAR *column, SQLSMALLINT column_length) {
    return on<Statement>(raw, [&](Statement &statement) {
        const Argument s(schema, schema_length), t(table, table_length), c(column, column_length);
        return show(statement, list_columns(statement.connection, s.get(), t.get(), c.get()));
    });
}

UGARIT_ODBC SQLPrimaryKeysW(SQLHSTMT raw, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *schema, SQLSMALLINT schema_length, SQLWCHAR *table, SQLSMALLINT table_length) {
    return on<Statement>(raw, [&](Statement &statement) {
        const Argument s(schema, schema_length), t(table, table_length);
        return show(statement, list_primary_keys(statement.connection, s.get(), t.get()));
    });
}

UGARIT_ODBC SQLForeignKeysW(SQLHSTMT raw, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *parent_schema, SQLSMALLINT parent_schema_length, SQLWCHAR *parent,
                            SQLSMALLINT parent_length, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *child_schema, SQLSMALLINT child_schema_length,
                            SQLWCHAR *child, SQLSMALLINT child_length) {
    return on<Statement>(raw, [&](Statement &statement) {
        const Argument ps(parent_schema, parent_schema_length), p(parent, parent_length), cs(child_schema, child_schema_length), c(child, child_length);
        return show(statement, list_foreign_keys(statement.connection, ps.get(), p.get(), cs.get(), c.get()));
    });
}

UGARIT_ODBC SQLStatisticsW(SQLHSTMT raw, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *schema, SQLSMALLINT schema_length, SQLWCHAR *table, SQLSMALLINT table_length,
                           SQLUSMALLINT unique, SQLUSMALLINT) {
    return on<Statement>(raw, [&](Statement &statement) {
        const Argument s(schema, schema_length), t(table, table_length);
        return show(statement, list_indexes(statement.connection, s.get(), t.get(), unique == SQL_INDEX_UNIQUE));
    });
}

UGARIT_ODBC SQLSpecialColumnsW(SQLHSTMT raw, SQLUSMALLINT kind, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *schema, SQLSMALLINT schema_length, SQLWCHAR *table,
                               SQLSMALLINT table_length, SQLUSMALLINT, SQLUSMALLINT) {
    return on<Statement>(raw, [&](Statement &statement) {
        const Argument s(schema, schema_length), t(table, table_length);
        auto rows = list_row_identifiers(statement.connection, s.get(), t.get());
        if (kind != SQL_BEST_ROWID) rows.rows.clear(); // No column changes by itself.
        return show(statement, std::move(rows));
    });
}

UGARIT_ODBC SQLProceduresW(SQLHSTMT raw, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *schema, SQLSMALLINT schema_length, SQLWCHAR *name, SQLSMALLINT name_length) {
    return on<Statement>(raw, [&](Statement &statement) {
        const Argument s(schema, schema_length), n(name, name_length);
        return show(statement, list_procedures(statement.connection, s.get(), n.get()));
    });
}

// The server does not publish the parameters of procedures.
UGARIT_ODBC SQLProcedureColumnsW(SQLHSTMT raw, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT) {
    return on<Statement>(raw, [](Statement &statement) {
        return show(statement, no_rows({"PROCEDURE_CAT", "PROCEDURE_SCHEM", "PROCEDURE_NAME", "COLUMN_NAME", "#COLUMN_TYPE", "#DATA_TYPE", "TYPE_NAME",
                                        "#COLUMN_SIZE", "#BUFFER_LENGTH", "#DECIMAL_DIGITS", "#NUM_PREC_RADIX", "#NULLABLE", "REMARKS", "COLUMN_DEF",
                                        "#SQL_DATA_TYPE", "#SQL_DATETIME_SUB", "#CHAR_OCTET_LENGTH", "#ORDINAL_POSITION", "IS_NULLABLE"}));
    });
}

UGARIT_ODBC SQLTablePrivilegesW(SQLHSTMT raw, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT) {
    return on<Statement>(raw, [](Statement &statement) {
        return show(statement, no_rows({"TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME", "GRANTOR", "GRANTEE", "PRIVILEGE", "IS_GRANTABLE"}));
    });
}

UGARIT_ODBC SQLColumnPrivilegesW(SQLHSTMT raw, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT) {
    return on<Statement>(raw, [](Statement &statement) {
        return show(statement, no_rows({"TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME", "COLUMN_NAME", "GRANTOR", "GRANTEE", "PRIVILEGE", "IS_GRANTABLE"}));
    });
}

UGARIT_ODBC SQLGetTypeInfoW(SQLHSTMT raw, SQLSMALLINT type) {
    return on<Statement>(raw, [&](Statement &statement) { return show(statement, list_types(type)); });
}

#ifdef _WIN32
// Adds, changes or removes a data source for the ODBC administrator. The
// settings come from its caller: this driver has no window of its own.
extern "C" BOOL INSTAPI ConfigDSNW(HWND window, WORD request, LPCWSTR driver, LPCWSTR attributes) {
    try {
        std::string text;
        for (const wchar_t *part = attributes; part && *part; part += std::wcslen(part) + 1U) {
            text += to_utf8(std::u16string(part, part + std::wcslen(part))) + ";";
        }
        const auto settings = parse_settings(text);
        const auto wide = [](std::string_view value) { const auto t = to_utf16(value); return std::wstring(t.begin(), t.end()); };
        const auto name = settings.find("dsn");
        if (name == settings.end() || name->second.empty()) {
            const wchar_t *message = L"Add the data source in PowerShell with Add-OdbcDsn, as the README of the UgaritDB driver shows.";
            if (window) MessageBoxW(window, message, L"UgaritDB", MB_OK | MB_ICONINFORMATION);
            else (void)SQLPostInstallerErrorW(ODBC_ERROR_INVALID_KEYWORD_VALUE, message);
            return FALSE;
        }
        const auto dsn = wide(name->second);
        if (request == ODBC_REMOVE_DSN) return SQLRemoveDSNFromIniW(dsn.c_str());
        if (request == ODBC_ADD_DSN && !SQLWriteDSNToIniW(dsn.c_str(), driver)) return FALSE;
        for (const char *key : stored_settings) {
            const auto it = settings.find(key);
            if (it != settings.end() && !SQLWritePrivateProfileStringW(dsn.c_str(), wide(key).c_str(), wide(it->second).c_str(), L"ODBC.INI")) return FALSE;
        }
        return TRUE;
    } catch (...) {
        return FALSE;
    }
}
#endif
