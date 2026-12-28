// Uses the ODBC driver through the driver manager. The argument is the
// connection string; the server comes from tests/with_server.py.
#ifdef _WIN32
#include <windows.h>
#endif
#include <sql.h>
#include <sqlext.h>
#include <sqlucode.h>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

std::string problem(SQLSMALLINT type, SQLHANDLE handle, std::string *state = nullptr) {
    SQLCHAR code[6] = "", text[1024] = "";
    SQLINTEGER native = 0;
    SQLSMALLINT size = 0;
    (void)SQLGetDiagRecA(type, handle, 1, code, &native, text, sizeof(text), &size);
    if (state) *state = reinterpret_cast<const char *>(code);
    return std::string(reinterpret_cast<const char *>(code)) + " " + reinterpret_cast<const char *>(text);
}

#define CHECK(condition)                                                                      \
    do {                                                                                      \
        if (!(condition)) {                                                                   \
            std::cerr << __FILE__ << ":" << __LINE__ << ": " #condition "\n";                 \
            std::exit(1);                                                                     \
        }                                                                                     \
    } while (false)

#define OK(type, handle, call)                                                                \
    do {                                                                                      \
        const SQLRETURN code_ = (call);                                                       \
        if (!SQL_SUCCEEDED(code_)) {                                                          \
            std::cerr << __FILE__ << ":" << __LINE__ << ": " #call " gave " << code_ << " "   \
                      << problem(type, handle) << "\n";                                       \
            std::exit(1);                                                                     \
        }                                                                                     \
    } while (false)

SQLHDBC connection_handle(SQLHENV environment) {
    SQLHDBC handle = nullptr;
    OK(SQL_HANDLE_ENV, environment, SQLAllocHandle(SQL_HANDLE_DBC, environment, &handle));
    return handle;
}

SQLCHAR *text(const std::string &value) { return reinterpret_cast<SQLCHAR *>(const_cast<char *>(value.c_str())); }

struct Statement {
    explicit Statement(SQLHDBC connection) { OK(SQL_HANDLE_DBC, connection, SQLAllocHandle(SQL_HANDLE_STMT, connection, &handle)); }
    ~Statement() { (void)SQLFreeHandle(SQL_HANDLE_STMT, handle); }
    Statement(const Statement &) = delete;
    Statement &operator=(const Statement &) = delete;

    void run(const std::string &sql) {
        (void)SQLFreeStmt(handle, SQL_CLOSE);
        OK(SQL_HANDLE_STMT, handle, SQLExecDirectA(handle, text(sql), SQL_NTS));
    }
    std::string state(SQLRETURN code) {
        CHECK(code == SQL_ERROR);
        std::string out;
        (void)problem(SQL_HANDLE_STMT, handle, &out);
        return out;
    }
    std::string get(SQLUSMALLINT column) {
        char value[256] = "";
        SQLLEN length = 0;
        OK(SQL_HANDLE_STMT, handle, SQLGetData(handle, column, SQL_C_CHAR, value, sizeof(value), &length));
        return length == SQL_NULL_DATA ? "NULL" : value;
    }
    bool next() {
        const auto code = SQLFetch(handle);
        if (code != SQL_NO_DATA) OK(SQL_HANDLE_STMT, handle, code);
        return code != SQL_NO_DATA;
    }
    std::vector<std::string> column(SQLUSMALLINT number) {
        std::vector<std::string> out;
        while (next()) out.push_back(get(number));
        (void)SQLFreeStmt(handle, SQL_CLOSE);
        return out;
    }
    std::string value(const std::string &sql) {
        run(sql);
        const auto rows = column(1);
        CHECK(rows.size() == 1U);
        return rows[0];
    }

    SQLHSTMT handle = nullptr;
};

using Texts = std::vector<std::string>;

void values(SQLHDBC connection) {
    Statement s(connection);
    s.run("CREATE TABLE odbc_values (id BIGINT PRIMARY KEY, d DOUBLE, t TEXT, b BOOLEAN, m DECIMAL(10,2), dt DATE, ts TIMESTAMP)");
    OK(SQL_HANDLE_STMT, s.handle, SQLPrepareA(s.handle, text("INSERT INTO odbc_values VALUES (?, ?, ?, ?, ?, ?, ?) -- ?"), SQL_NTS));
    SQLSMALLINT count = 0;
    OK(SQL_HANDLE_STMT, s.handle, SQLNumParams(s.handle, &count));
    CHECK(count == 7);

    std::int64_t id = 1;
    double d = 1e-7;
    char16_t t[] = u"it's \"?\" \\ \u00e9\U0001F600";
    SQLCHAR b = 1;
    SQL_NUMERIC_STRUCT m{};
    m.precision = 10;
    m.scale = 2;
    m.sign = 0;
    m.val[0] = 0xCE; // 1230
    m.val[1] = 0x04;
    SQL_DATE_STRUCT dt{2026, 1, 2};
    SQL_TIMESTAMP_STRUCT ts{2026, 1, 2, 3, 4, 5, 0};
    SQLLEN present = 0, ends = SQL_NTS;
    const auto bind = [&](SQLUSMALLINT number, SQLSMALLINT c, SQLSMALLINT sql, void *data, SQLLEN *indicator) {
        OK(SQL_HANDLE_STMT, s.handle, SQLBindParameter(s.handle, number, SQL_PARAM_INPUT, c, sql, 100, 2, data, 0, indicator));
    };
    bind(1, SQL_C_SBIGINT, SQL_BIGINT, &id, &present);
    bind(2, SQL_C_DOUBLE, SQL_DOUBLE, &d, &present);
    bind(3, SQL_C_WCHAR, SQL_WVARCHAR, t, &ends);
    bind(4, SQL_C_BIT, SQL_BIT, &b, &present);
    bind(5, SQL_C_NUMERIC, SQL_DECIMAL, &m, &present);
    bind(6, SQL_C_TYPE_DATE, SQL_TYPE_DATE, &dt, &present);
    bind(7, SQL_C_TYPE_TIMESTAMP, SQL_TYPE_TIMESTAMP, &ts, &present);
    OK(SQL_HANDLE_STMT, s.handle, SQLExecute(s.handle));
    SQLLEN rows = 0;
    OK(SQL_HANDLE_STMT, s.handle, SQLRowCount(s.handle, &rows));
    CHECK(rows == 1);
    id = 2;
    d = 3;
    present = ends = SQL_NULL_DATA;
    SQLLEN has = 0;
    bind(1, SQL_C_SBIGINT, SQL_BIGINT, &id, &has);
    bind(2, SQL_C_DOUBLE, SQL_DOUBLE, &d, &has);
    OK(SQL_HANDLE_STMT, s.handle, SQLExecute(s.handle));

    OK(SQL_HANDLE_STMT, s.handle, SQLFreeStmt(s.handle, SQL_RESET_PARAMS));
    s.run("SELECT * FROM odbc_values ORDER BY id");
    SQLSMALLINT columns = 0, type = 0, digits = 0, nullable = 0, size = 0;
    SQLULEN width = 0;
    SQLCHAR name[32] = "";
    OK(SQL_HANDLE_STMT, s.handle, SQLNumResultCols(s.handle, &columns));
    CHECK(columns == 7);
    OK(SQL_HANDLE_STMT, s.handle, SQLDescribeCol(s.handle, 1, name, sizeof(name), &size, &type, &width, &digits, &nullable));
    CHECK(std::string(reinterpret_cast<char *>(name)) == "id" && size == 2 && type == SQL_BIGINT);
    const auto described = [&](SQLUSMALLINT number, SQLSMALLINT want_type, SQLULEN want_width, SQLSMALLINT want_digits, SQLLEN want_verbose) {
        OK(SQL_HANDLE_STMT, s.handle, SQLDescribeCol(s.handle, number, name, sizeof(name), &size, &type, &width, &digits, &nullable));
        SQLLEN verbose = 0;
        OK(SQL_HANDLE_STMT, s.handle, SQLColAttribute(s.handle, number, SQL_DESC_TYPE, nullptr, 0, nullptr, &verbose));
        CHECK(type == want_type && width == want_width && digits == want_digits && verbose == want_verbose);
    };
    described(5, SQL_DECIMAL, 38, 2, SQL_DECIMAL);
    described(6, SQL_TYPE_DATE, 10, 0, SQL_DATETIME);
    described(7, SQL_TYPE_TIMESTAMP, 26, 6, SQL_DATETIME);
    CHECK(s.next());
    std::int32_t small = 0;
    SQLLEN length = 0;
    OK(SQL_HANDLE_STMT, s.handle, SQLGetData(s.handle, 1, SQL_C_SLONG, &small, 0, &length));
    CHECK(small == 1 && length == 4);
    double back = 0;
    OK(SQL_HANDLE_STMT, s.handle, SQLGetData(s.handle, 2, SQL_C_DOUBLE, &back, 0, &length));
    CHECK(back == 1e-7);
    std::u16string joined; // In parts
    char16_t part[5];
    SQLRETURN code = SQL_SUCCESS;
    while ((code = SQLGetData(s.handle, 3, SQL_C_WCHAR, part, sizeof(part), &length)) != SQL_NO_DATA) {
        OK(SQL_HANDLE_STMT, s.handle, code);
        joined += part;
    }
    CHECK(joined == t);
    CHECK(s.get(4) == "1" && s.get(5) == "-12.30" && s.get(6) == "2026-01-02" && s.get(7) == "2026-01-02 03:04:05");
    CHECK(s.next());
    CHECK(s.get(3) == "NULL" && s.get(2) == "3");
    CHECK(!s.next());

    s.run("SELECT * FROM odbc_values WHERE id = 1");
    CHECK(s.next());
    SQL_NUMERIC_STRUCT number{};
    OK(SQL_HANDLE_STMT, s.handle, SQLGetData(s.handle, 5, SQL_C_NUMERIC, &number, sizeof(number), &length));
    CHECK(number.sign == 0 && number.scale == 2 && number.val[0] == 0xCE && number.val[1] == 0x04);
    SQL_TIMESTAMP_STRUCT when{};
    OK(SQL_HANDLE_STMT, s.handle, SQLGetData(s.handle, 7, SQL_C_TYPE_TIMESTAMP, &when, sizeof(when), &length));
    CHECK(when.year == 2026 && when.day == 2 && when.second == 5);
    CHECK(s.state(SQLGetData(s.handle, 1, SQL_C_TYPE_DATE, &when, sizeof(when), &length)) == "07006");
}

void injection(SQLHDBC connection) {
    Statement s(connection);
    s.run("CREATE TABLE odbc_text (id BIGINT PRIMARY KEY, t TEXT)");
    char evil[] = "'); DROP TABLE odbc_text; --";
    char bad[] = "1); DROP TABLE odbc_text; --";
    char good[] = "7";
    SQLLEN ends = SQL_NTS;
    const auto execute = [&](char *id) {
        OK(SQL_HANDLE_STMT, s.handle, SQLBindParameter(s.handle, 1, SQL_PARAM_INPUT, SQL_C_CHAR, SQL_BIGINT, 19, 0, id, 0, &ends));
        OK(SQL_HANDLE_STMT, s.handle, SQLBindParameter(s.handle, 2, SQL_PARAM_INPUT, SQL_C_CHAR, SQL_VARCHAR, 100, 0, evil, 0, &ends));
        return SQLExecDirectA(s.handle, text("INSERT INTO odbc_text VALUES (?, ?)"), SQL_NTS);
    };
    CHECK(s.state(execute(bad)) == "22018");
    OK(SQL_HANDLE_STMT, s.handle, execute(good));
    CHECK(s.value("SELECT t FROM odbc_text WHERE id = 7") == evil);
}

void arrays_and_pieces(SQLHDBC connection) {
    Statement s(connection);
    s.run("CREATE TABLE odbc_array (id BIGINT PRIMARY KEY, t TEXT)");
    struct Row { std::int32_t id; SQLLEN id_length; char t[8]; SQLLEN t_length; };
    Row in[3] = {{1, 0, "one", SQL_NTS}, {2, 0, "", SQL_NULL_DATA}, {3, 0, "three", 5}};
    SQLUSMALLINT status[3] = {};
    SQLULEN done = 0;
    const auto set = [&](SQLINTEGER attribute, SQLULEN value) {
        OK(SQL_HANDLE_STMT, s.handle, SQLSetStmtAttr(s.handle, attribute, reinterpret_cast<SQLPOINTER>(value), 0));
    };
    set(SQL_ATTR_PARAM_BIND_TYPE, sizeof(Row));
    set(SQL_ATTR_PARAMSET_SIZE, 3);
    OK(SQL_HANDLE_STMT, s.handle, SQLSetStmtAttr(s.handle, SQL_ATTR_PARAM_STATUS_PTR, status, 0));
    OK(SQL_HANDLE_STMT, s.handle, SQLSetStmtAttr(s.handle, SQL_ATTR_PARAMS_PROCESSED_PTR, &done, 0));
    OK(SQL_HANDLE_STMT, s.handle, SQLBindParameter(s.handle, 1, SQL_PARAM_INPUT, SQL_C_SLONG, SQL_INTEGER, 10, 0, &in[0].id, 0, &in[0].id_length));
    OK(SQL_HANDLE_STMT, s.handle, SQLBindParameter(s.handle, 2, SQL_PARAM_INPUT, SQL_C_CHAR, SQL_VARCHAR, 8, 0, in[0].t, 8, &in[0].t_length));
    OK(SQL_HANDLE_STMT, s.handle, SQLExecDirectA(s.handle, text("INSERT INTO odbc_array VALUES (?, ?)"), SQL_NTS));
    SQLLEN rows = 0;
    OK(SQL_HANDLE_STMT, s.handle, SQLRowCount(s.handle, &rows));
    CHECK(rows == 3 && done == 3U && status[2] == SQL_PARAM_SUCCESS);
    set(SQL_ATTR_PARAMSET_SIZE, 1);
    set(SQL_ATTR_PARAM_BIND_TYPE, SQL_PARAM_BIND_BY_COLUMN);
    OK(SQL_HANDLE_STMT, s.handle, SQLFreeStmt(s.handle, SQL_RESET_PARAMS));

    std::int64_t ids[2] = {};
    char texts[2][8] = {};
    SQLLEN id_lengths[2] = {}, text_lengths[2] = {};
    SQLULEN fetched = 0;
    OK(SQL_HANDLE_STMT, s.handle, SQLFreeStmt(s.handle, SQL_CLOSE));
    set(SQL_ATTR_CURSOR_TYPE, SQL_CURSOR_STATIC);
    set(SQL_ATTR_ROW_ARRAY_SIZE, 2);
    OK(SQL_HANDLE_STMT, s.handle, SQLSetStmtAttr(s.handle, SQL_ATTR_ROWS_FETCHED_PTR, &fetched, 0));
    s.run("SELECT id, t FROM odbc_array ORDER BY id");
    OK(SQL_HANDLE_STMT, s.handle, SQLBindCol(s.handle, 1, SQL_C_SBIGINT, ids, 8, id_lengths));
    OK(SQL_HANDLE_STMT, s.handle, SQLBindCol(s.handle, 2, SQL_C_CHAR, texts, 8, text_lengths));
    CHECK(s.next() && fetched == 2U && ids[1] == 2 && std::string(texts[0]) == "one" && text_lengths[1] == SQL_NULL_DATA);
    CHECK(s.next() && fetched == 1U && ids[0] == 3 && std::string(texts[0]) == "three");
    CHECK(!s.next());
    OK(SQL_HANDLE_STMT, s.handle, SQLFetchScroll(s.handle, SQL_FETCH_ABSOLUTE, 2));
    CHECK(ids[0] == 2 && ids[1] == 3);
    OK(SQL_HANDLE_STMT, s.handle, SQLFetchScroll(s.handle, SQL_FETCH_FIRST, 0));
    CHECK(ids[0] == 1);
    OK(SQL_HANDLE_STMT, s.handle, SQLFreeStmt(s.handle, SQL_UNBIND));
    set(SQL_ATTR_ROW_ARRAY_SIZE, 1);
    OK(SQL_HANDLE_STMT, s.handle, SQLFreeStmt(s.handle, SQL_CLOSE));

    SQLLEN later = SQL_LEN_DATA_AT_EXEC(0);
    int token = 0;
    OK(SQL_HANDLE_STMT, s.handle, SQLBindParameter(s.handle, 1, SQL_PARAM_INPUT, SQL_C_CHAR, SQL_LONGVARCHAR, 100, 0, &token, 0, &later));
    CHECK(SQLExecDirectA(s.handle, text("INSERT INTO odbc_array VALUES (4, ?)"), SQL_NTS) == SQL_NEED_DATA);
    SQLPOINTER asked = nullptr;
    CHECK(SQLParamData(s.handle, &asked) == SQL_NEED_DATA && asked == &token);
    char first[] = "in ", second[] = "parts";
    OK(SQL_HANDLE_STMT, s.handle, SQLPutData(s.handle, first, SQL_NTS));
    OK(SQL_HANDLE_STMT, s.handle, SQLPutData(s.handle, second, 5));
    OK(SQL_HANDLE_STMT, s.handle, SQLParamData(s.handle, &asked));
    CHECK(s.value("SELECT t FROM odbc_array WHERE id = 4") == "in parts");
}

void binary(SQLHDBC connection) {
    Statement s(connection);
    s.run("CREATE TABLE odbc_blob (id BIGINT PRIMARY KEY, b BLOB)");
    unsigned char bytes[] = {0, 255, 39, 92, 10};
    char digits[] = "00ff";
    SQLLEN size = sizeof(bytes), ends = SQL_NTS, later = SQL_LEN_DATA_AT_EXEC(0), length = 0;
    OK(SQL_HANDLE_STMT, s.handle, SQLBindParameter(s.handle, 1, SQL_PARAM_INPUT, SQL_C_BINARY, SQL_LONGVARBINARY, 100, 0, bytes, sizeof(bytes), &size));
    OK(SQL_HANDLE_STMT, s.handle, SQLExecDirectA(s.handle, text("INSERT INTO odbc_blob VALUES (1, ?)"), SQL_NTS));
    OK(SQL_HANDLE_STMT, s.handle, SQLBindParameter(s.handle, 1, SQL_PARAM_INPUT, SQL_C_CHAR, SQL_VARBINARY, 100, 0, digits, 0, &ends));
    OK(SQL_HANDLE_STMT, s.handle, SQLExecDirectA(s.handle, text("INSERT INTO odbc_blob VALUES (2, ?)"), SQL_NTS));
    digits[0] = 'x';
    CHECK(s.state(SQLExecDirectA(s.handle, text("INSERT INTO odbc_blob VALUES (3, ?)"), SQL_NTS)) == "22018");
    OK(SQL_HANDLE_STMT, s.handle, SQLBindParameter(s.handle, 1, SQL_PARAM_INPUT, SQL_C_BINARY, SQL_LONGVARBINARY, 100, 0, bytes, 0, &later));
    CHECK(SQLExecDirectA(s.handle, text("INSERT INTO odbc_blob VALUES (3, ?)"), SQL_NTS) == SQL_NEED_DATA);
    SQLPOINTER asked = nullptr;
    CHECK(SQLParamData(s.handle, &asked) == SQL_NEED_DATA);
    OK(SQL_HANDLE_STMT, s.handle, SQLPutData(s.handle, bytes, 2));
    OK(SQL_HANDLE_STMT, s.handle, SQLPutData(s.handle, bytes + 2, 3));
    OK(SQL_HANDLE_STMT, s.handle, SQLParamData(s.handle, &asked));
    OK(SQL_HANDLE_STMT, s.handle, SQLFreeStmt(s.handle, SQL_RESET_PARAMS));

    s.run("SELECT b FROM odbc_blob ORDER BY id");
    unsigned char back[8] = {};
    CHECK(s.next());
    CHECK(SQLGetData(s.handle, 1, SQL_C_BINARY, back, 3, &length) == SQL_SUCCESS_WITH_INFO && length == 5);
    OK(SQL_HANDLE_STMT, s.handle, SQLGetData(s.handle, 1, SQL_C_DEFAULT, back + 3, 5, &length));
    CHECK(length == 2 && std::memcmp(back, bytes, sizeof(bytes)) == 0);
    CHECK(s.next() && s.get(1) == "00FF");
    CHECK(s.next() && s.get(1) == "00FF275C0A");
}

void cancel(SQLHDBC connection) {
    Statement s(connection);
    s.run("CREATE TABLE odbc_many (id BIGINT PRIMARY KEY)");
    std::string many = "INSERT INTO odbc_many VALUES (0)";
    for (int i = 1; i < 300; ++i) many += ", (" + std::to_string(i) + ")";
    s.run(many);
    const std::string endless = "SELECT COUNT(*) FROM odbc_many a WHERE (SELECT COUNT(*) FROM odbc_many b JOIN odbc_many c ON b.id < c.id WHERE b.id > a.id) > 5";
    OK(SQL_HANDLE_STMT, s.handle, SQLCancel(s.handle)); // Nothing runs.
    const auto start = std::chrono::steady_clock::now();
    std::thread other([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        (void)SQLCancel(s.handle);
    });
    (void)SQLFreeStmt(s.handle, SQL_CLOSE);
    const auto code = SQLExecDirectA(s.handle, text(endless), SQL_NTS);
    other.join();
    CHECK(s.state(code) == "HY008");
    OK(SQL_HANDLE_STMT, s.handle, SQLSetStmtAttr(s.handle, SQL_ATTR_QUERY_TIMEOUT, reinterpret_cast<SQLPOINTER>(1), 0));
    CHECK(s.state(SQLExecDirectA(s.handle, text(endless), SQL_NTS)) == "HYT00");
    CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(10));
    CHECK(s.value("SELECT COUNT(*) FROM odbc_many") == "300");
}

void transactions(SQLHDBC connection) {
    Statement s(connection);
    s.run("CREATE TABLE odbc_tx (id BIGINT PRIMARY KEY)");
    const auto autocommit = [&](SQLULEN value) {
        OK(SQL_HANDLE_DBC, connection, SQLSetConnectAttr(connection, SQL_ATTR_AUTOCOMMIT, reinterpret_cast<SQLPOINTER>(value), 0));
    };
    autocommit(SQL_AUTOCOMMIT_OFF);
    s.run("INSERT INTO odbc_tx VALUES (1)");
    OK(SQL_HANDLE_DBC, connection, SQLEndTran(SQL_HANDLE_DBC, connection, SQL_ROLLBACK));
    CHECK(s.value("SELECT COUNT(*) FROM odbc_tx") == "0");
    s.run("INSERT INTO odbc_tx VALUES (2)");
    OK(SQL_HANDLE_DBC, connection, SQLEndTran(SQL_HANDLE_DBC, connection, SQL_COMMIT));
    OK(SQL_HANDLE_DBC, connection, SQLEndTran(SQL_HANDLE_DBC, connection, SQL_ROLLBACK));
    s.run("INSERT INTO odbc_tx VALUES (3)");
    s.run("PREPARE TRANSACTION 'odbc one'");
    s.run("ROLLBACK PREPARED 'odbc one'");
    autocommit(SQL_AUTOCOMMIT_ON);
    CHECK(s.value("SELECT id FROM odbc_tx") == "2");
    CHECK(SQLExecDirectA(s.handle, text("DELETE FROM odbc_tx WHERE id = 9"), SQL_NTS) == SQL_NO_DATA);
}

void catalog(SQLHDBC connection) {
    Statement s(connection);
    s.run("CREATE SCHEMA odbc");
    s.run("CREATE TABLE odbc.parent (id BIGINT PRIMARY KEY, code INTEGER NOT NULL, price DECIMAL(12,3))");
    s.run("CREATE UNIQUE INDEX parent_code ON odbc.parent (code, id)");
    s.run("CREATE TABLE odbc.child (a BIGINT, b BIGINT REFERENCES odbc.parent (id) ON DELETE CASCADE, PRIMARY KEY (b, a))");
    s.run("CREATE VIEW odbc.seen AS SELECT id FROM odbc.parent");
    const std::string schema = "odbc", parent = "parent", child = "child";
    OK(SQL_HANDLE_STMT, s.handle, SQLTablesA(s.handle, nullptr, 0, text(schema), SQL_NTS, nullptr, 0, nullptr, 0));
    CHECK(s.column(3) == (Texts{"child", "parent", "seen"}));
    OK(SQL_HANDLE_STMT, s.handle, SQLTablesA(s.handle, nullptr, 0, text(schema), SQL_NTS, text("%"), SQL_NTS, text("'VIEW'"), SQL_NTS));
    CHECK(s.column(3) == Texts{"seen"});
    OK(SQL_HANDLE_STMT, s.handle, SQLColumnsA(s.handle, nullptr, 0, text(schema), SQL_NTS, text(parent), SQL_NTS, nullptr, 0));
    CHECK(s.next() && s.get(4) == "id" && s.get(5) == "-5" && s.get(11) == "0");
    CHECK(s.next() && s.get(4) == "code");
    CHECK(s.next() && s.get(4) == "price" && s.get(5) == "3" && s.get(7) == "12" && s.get(9) == "3" && s.get(18) == "YES");
    CHECK(!s.next());
    OK(SQL_HANDLE_STMT, s.handle, SQLFreeStmt(s.handle, SQL_CLOSE));
    OK(SQL_HANDLE_STMT, s.handle, SQLPrimaryKeysA(s.handle, nullptr, 0, text(schema), SQL_NTS, text(child), SQL_NTS));
    CHECK(s.column(4) == (Texts{"b", "a"}));
    OK(SQL_HANDLE_STMT, s.handle, SQLForeignKeysA(s.handle, nullptr, 0, text(schema), SQL_NTS, text(parent), SQL_NTS, nullptr, 0, nullptr, 0, nullptr, 0));
    CHECK(s.next() && s.get(4) == "id" && s.get(7) == "child" && s.get(8) == "b" && s.get(11) == "0");
    CHECK(!s.next());
    OK(SQL_HANDLE_STMT, s.handle, SQLFreeStmt(s.handle, SQL_CLOSE));
    OK(SQL_HANDLE_STMT, s.handle, SQLStatisticsA(s.handle, nullptr, 0, text(schema), SQL_NTS, text(parent), SQL_NTS, SQL_INDEX_ALL, SQL_QUICK));
    CHECK(s.column(9) == (Texts{"id", "code", "id"}));
    OK(SQL_HANDLE_STMT, s.handle, SQLGetTypeInfoA(s.handle, SQL_BIGINT));
    CHECK(s.column(1) == Texts{"BIGINT"});
}

void information(SQLHDBC connection) {
    char name[64] = "";
    SQLSMALLINT size = 0;
    OK(SQL_HANDLE_DBC, connection, SQLGetInfoA(connection, SQL_DBMS_NAME, name, sizeof(name), &size));
    CHECK(std::string(name) == "UgaritDB" && size == 8);
    Statement s(connection);
    CHECK(s.state(SQLExecDirectA(s.handle, text("SELECT * FROM odbc_missing"), SQL_NTS)) == "42S02");
    s.run("CREATE TABLE odbc_key (id BIGINT PRIMARY KEY)");
    s.run("INSERT INTO odbc_key VALUES (1)");
    CHECK(s.state(SQLExecDirectA(s.handle, text("INSERT INTO odbc_key VALUES (1)"), SQL_NTS)) == "23000");
    // The columns are known before the query runs.
    OK(SQL_HANDLE_STMT, s.handle, SQLPrepareA(s.handle, text("SELECT id, {fn UCASE('a}')} AS u FROM odbc_key WHERE id = ?;"), SQL_NTS));
    SQLSMALLINT count = 0;
    OK(SQL_HANDLE_STMT, s.handle, SQLNumResultCols(s.handle, &count));
    CHECK(count == 2);
    std::int32_t id = 1;
    OK(SQL_HANDLE_STMT, s.handle, SQLBindParameter(s.handle, 1, SQL_PARAM_INPUT, SQL_C_SLONG, SQL_INTEGER, 10, 0, &id, 0, nullptr));
    OK(SQL_HANDLE_STMT, s.handle, SQLExecute(s.handle));
    CHECK(s.column(2) == Texts{"A}"});
    s.run("CREATE PROCEDURE odbc_pick (IN p BIGINT, OUT o TABLE (id BIGINT)) LANGUAGE UGARITSCRIPT AS BEGIN o = SELECT id FROM odbc_key WHERE id = :p; END");
    s.run("{call odbc_pick(?)}");
    CHECK(s.column(1) == Texts{"1"});
}

// With tests/with_cluster.py: three servers, and the main one stops.
void cluster(SQLHENV environment, const std::string &base) {
    const auto open = [&](const std::string &target, SQLRETURN expected = SQL_SUCCESS) {
        const auto connection = connection_handle(environment);
        const auto code = SQLDriverConnectA(connection, nullptr, text(base + target), SQL_NTS, nullptr, 0, nullptr, SQL_DRIVER_NOPROMPT);
        if (expected == SQL_SUCCESS) OK(SQL_HANDLE_DBC, connection, code);
        else CHECK(code == expected);
        return connection;
    };
    const auto close = [](SQLHDBC connection) {
        (void)SQLDisconnect(connection);
        OK(SQL_HANDLE_DBC, connection, SQLFreeHandle(SQL_HANDLE_DBC, connection));
    };
    const auto dead = [](SQLHDBC connection) {
        SQLUINTEGER value = 0;
        OK(SQL_HANDLE_DBC, connection, SQLGetConnectAttrA(connection, SQL_ATTR_CONNECTION_DEAD, &value, 0, nullptr));
        return value == SQL_CD_TRUE;
    };
    auto main = open("");
    const auto standby = open(";Target=standby");
    {
        Statement s(main), r(standby);
        s.run("CREATE TABLE odbc_cluster (id BIGINT PRIMARY KEY)");
        s.run("INSERT INTO odbc_cluster VALUES (1)");
        r.run("SELECT COUNT(*) FROM sales.orders");
        CHECK(r.column(1) == Texts{"1000"});
        CHECK(r.state(SQLExecDirectA(r.handle, text("INSERT INTO odbc_cluster VALUES (2)"), SQL_NTS)) == "25006");
        CHECK(!dead(standby) && !dead(main));
        close(open(";Target=all", SQL_ERROR));

        std::cout << "KILL" << std::endl;
        std::string line;
        CHECK(std::getline(std::cin, line) && line.starts_with("KILLED"));
        CHECK(s.state(SQLExecDirectA(s.handle, text("INSERT INTO odbc_cluster VALUES (3)"), SQL_NTS)) == "08S01");
        CHECK(dead(main)); // A pool sees this and opens a new one.
    }
    close(main);
    main = open("");
    {
        Statement s(main);
        s.run("INSERT INTO odbc_cluster VALUES (4)");
        s.run("SELECT SUM(id) FROM odbc_cluster");
        CHECK(s.column(1) == Texts{"5"});
    }
    close(main);
    close(standby);
    std::cout << "ODBC cluster test passed\n";
}

} // namespace

int main(int argc, char **argv) {
    CHECK(argc == 2);
    const auto setting = [](const char *name) { const char *value = std::getenv(name); CHECK(value); return std::string(value); };
    const std::string base = std::string(argv[1]) + ";Server=" + setting("UGARIT_TEST_HOST") + ";Port=" + setting("UGARIT_TEST_PORT") + ";UID=" +
                             setting("UGARIT_TEST_USER") + ";CAFile={" + setting("UGARIT_TEST_CA") + "};PWD=";
    SQLHENV environment = nullptr;
    CHECK(SQLAllocHandle(SQL_HANDLE_ENV, SQL_NULL_HANDLE, &environment) == SQL_SUCCESS);
    OK(SQL_HANDLE_ENV, environment, SQLSetEnvAttr(environment, SQL_ATTR_ODBC_VERSION, reinterpret_cast<SQLPOINTER>(SQL_OV_ODBC3_80), 0));
    if (const char *servers = std::getenv("UGARIT_TEST_CLUSTER")) {
        cluster(environment, std::string(argv[1]) + ";Server={" + servers + "};UID=" + setting("UGARIT_TEST_USER") + ";CAFile={" +
                             setting("UGARIT_TEST_CA") + "};PWD={" + setting("UGARIT_TEST_PASSWORD") + "}");
        return 0;
    }
    const auto connection = connection_handle(environment);
    OK(SQL_HANDLE_DBC, connection, SQLDriverConnectA(connection, nullptr, text(base + setting("UGARIT_TEST_PASSWORD")), SQL_NTS, nullptr, 0, nullptr, SQL_DRIVER_NOPROMPT));
    values(connection);
    injection(connection);
    arrays_and_pieces(connection);
    binary(connection);
    cancel(connection);
    transactions(connection);
    catalog(connection);
    information(connection);

    // Last, because the server then delays logins from this address.
    const auto refused = connection_handle(environment);
    CHECK(SQLDriverConnectA(refused, nullptr, text(base + "wrong-password-1"), SQL_NTS, nullptr, 0, nullptr, SQL_DRIVER_NOPROMPT) == SQL_ERROR);
    std::string state;
    (void)problem(SQL_HANDLE_DBC, refused, &state);
    CHECK(state == "28000");
    OK(SQL_HANDLE_DBC, refused, SQLFreeHandle(SQL_HANDLE_DBC, refused));
    OK(SQL_HANDLE_DBC, connection, SQLDisconnect(connection));
    OK(SQL_HANDLE_DBC, connection, SQLFreeHandle(SQL_HANDLE_DBC, connection));
    OK(SQL_HANDLE_ENV, environment, SQLFreeHandle(SQL_HANDLE_ENV, environment));
    std::cout << "ODBC driver test passed\n";
    return 0;
}
