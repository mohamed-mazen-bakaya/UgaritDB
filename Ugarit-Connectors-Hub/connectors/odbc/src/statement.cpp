#include "driver.hpp"
#include "text.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <thread>

namespace ugarit::odbc {
namespace {

constexpr SQLULEN long_text = 16777216;

const char *state_of(ugarit_status_t status, const std::string &message) {
    const auto text = lower(message);
    const auto has = [&](std::string_view part) { return text.find(part) != std::string::npos; };
    switch (status) {
    case UGARIT_ERR_INVALID_ARG: return has("constraint") || has("duplicate") || has("not null") ? "23000" : "42000";
    case UGARIT_ERR_NOT_FOUND: return has("table not found") ? "42S02" : has("unknown column") ? "42S22" : "42000";
    case UGARIT_ERR_ALREADY_EXISTS: return has("duplicate") || has("key") ? "23000" : "42S01";
    case UGARIT_ERR_PERMISSION_DENIED: return "42000";
    case UGARIT_ERR_WRITE_BUSY:
    case UGARIT_ERR_STALE_SNAPSHOT: return "40001";
    case UGARIT_ERR_READ_ONLY: return "25006";
    case UGARIT_ERR_IO:
    case UGARIT_ERR_POISONED:
    case UGARIT_ERR_TLS: return "08S01";
    default: return "HY000";
    }
}

Rows read_result(const ugarit_result_t *result) {
    Rows out;
    const auto columns = ugarit_result_column_count(result);
    const auto rows = ugarit_result_row_count(result);
    for (std::size_t c = 0; c < columns; ++c) {
        Column column{ugarit_result_column_name(result, c)};
        switch (ugarit_result_column_type(result, c)) {
        case UGARIT_COL_INT64: column.type = SQL_BIGINT; column.size = 19; break;
        case UGARIT_COL_DOUBLE: column.type = SQL_DOUBLE; column.size = 15; break;
        case UGARIT_COL_BOOL: column.type = SQL_BIT; column.size = 1; break;
        case UGARIT_COL_BLOB: column.type = SQL_LONGVARBINARY; column.size = long_text; break;
        default: break;
        }
        switch (ugarit_result_column_logical_type(result, c)) {
        case UGARIT_LOGICAL_DECIMAL:
            column.type = SQL_DECIMAL;
            column.size = 38;
            column.digits = ugarit_result_column_scale(result, c);
            break;
        case UGARIT_LOGICAL_DATE: column.type = SQL_TYPE_DATE; column.size = 10; break;
        case UGARIT_LOGICAL_TIMESTAMP: column.type = SQL_TYPE_TIMESTAMP; column.size = 26; column.digits = 6; break;
        default: break;
        }
        out.columns.push_back(std::move(column));
    }
    out.rows.reserve(rows);
    for (std::size_t r = 0; r < rows; ++r) {
        std::vector<Cell> row(columns);
        for (std::size_t c = 0; c < columns; ++c) {
            switch (ugarit_result_value_type(result, r, c)) {
            case UGARIT_VAL_BOOL: {
                int value = 0;
                (void)ugarit_result_get_bool(result, r, c, &value);
                row[c] = value != 0;
                break;
            }
            case UGARIT_VAL_INT64: {
                std::int64_t value = 0;
                (void)ugarit_result_get_int64(result, r, c, &value);
                row[c] = value;
                break;
            }
            case UGARIT_VAL_DOUBLE: {
                double value = 0;
                (void)ugarit_result_get_double(result, r, c, &value);
                row[c] = value;
                break;
            }
            case UGARIT_VAL_TEXT: {
                const char *text = nullptr;
                std::size_t size = 0;
                (void)ugarit_result_get_text(result, r, c, &text, &size);
                // A text cannot have more UTF-16 units than bytes.
                if (size > 4000U && out.columns[c].type == SQL_WVARCHAR) {
                    out.columns[c].type = SQL_WLONGVARCHAR;
                    out.columns[c].size = long_text;
                }
                row[c] = std::string(text, size);
                if (out.columns[c].type == SQL_DECIMAL) { // Calculated values can have more digits.
                    const auto point = std::string_view(text, size).find('.');
                    if (point != std::string_view::npos) out.columns[c].digits = std::max(out.columns[c].digits, static_cast<SQLSMALLINT>(size - point - 1U));
                } else {
                    out.columns[c].size = std::max<SQLULEN>(out.columns[c].size, size);
                }
                break;
            }
            default: break;
            }
        }
        out.rows.push_back(std::move(row));
    }
    return out;
}

SQLLEN c_size(const Binding &binding) {
    switch (binding.c_type) {
    case SQL_C_BIT: case SQL_C_TINYINT: case SQL_C_STINYINT: case SQL_C_UTINYINT: return 1;
    case SQL_C_SHORT: case SQL_C_SSHORT: case SQL_C_USHORT: return 2;
    case SQL_C_LONG: case SQL_C_SLONG: case SQL_C_ULONG: case SQL_C_FLOAT: return 4;
    case SQL_C_SBIGINT: case SQL_C_UBIGINT: case SQL_C_DOUBLE: return 8;
    case SQL_C_DATE: case SQL_C_TYPE_DATE: return sizeof(SQL_DATE_STRUCT);
    case SQL_C_TIME: case SQL_C_TYPE_TIME: return sizeof(SQL_TIME_STRUCT);
    case SQL_C_TIMESTAMP: case SQL_C_TYPE_TIMESTAMP: return sizeof(SQL_TIMESTAMP_STRUCT);
    case SQL_C_NUMERIC: return sizeof(SQL_NUMERIC_STRUCT);
    default: return binding.length;
    }
}

// Where the value or the length of one row of an array is.
template <class T>
T *element(T *base, const Descriptor &descriptor, SQLULEN row, SQLLEN stride) {
    if (!base) return nullptr;
    const SQLLEN offset = descriptor.offset ? *descriptor.offset : 0;
    const SQLLEN step = descriptor.bind_type == SQL_BIND_BY_COLUMN ? stride : static_cast<SQLLEN>(descriptor.bind_type);
    return reinterpret_cast<T *>(reinterpret_cast<char *>(base) + offset + static_cast<SQLLEN>(row) * step);
}

template <class T>
T load(const void *data) {
    T out;
    std::memcpy(&out, data, sizeof(out));
    return out;
}

bool binary_type(SQLSMALLINT type) { return type == SQL_BINARY || type == SQL_VARBINARY || type == SQL_LONGVARBINARY; }

bool number_type(SQLSMALLINT type) {
    return type == SQL_BIT || type == SQL_TINYINT || type == SQL_SMALLINT || type == SQL_INTEGER || type == SQL_BIGINT ||
           type == SQL_REAL || type == SQL_FLOAT || type == SQL_DOUBLE;
}

std::string double_literal(double value) {
    if (!std::isfinite(value)) fail("22003", "NaN and infinity cannot be stored");
    char text[64];
    const auto end = std::to_chars(text, text + sizeof(text), value);
    std::string out(text, end.ptr);
    // Without this, the server reads a whole DOUBLE as BIGINT.
    if (out.find_first_of(".e") == std::string::npos) out += ".0";
    return out;
}

std::string two(unsigned value) { return {static_cast<char>('0' + value / 10U % 10U), static_cast<char>('0' + value % 10U)}; }
std::string date_text(int year, unsigned month, unsigned day) {
    const auto y = static_cast<unsigned>(year);
    return two(y / 100U) + two(y) + "-" + two(month) + "-" + two(day);
}

bool returns_rows(const std::string &word) { return word == "select" || word == "with"; }

// Cancels a statement that runs longer than its time limit.
class Limit {
public:
    Limit(const Statement &statement, SQLULEN seconds) {
        if (seconds == 0U) return;
        thread_ = std::thread([this, &statement, seconds] {
            std::unique_lock lock(mutex_);
            if (changed_.wait_for(lock, std::chrono::seconds(seconds), [&] { return done_; })) return;
            late_ = true;
            // Again and again, because the statement may still wait for the connection.
            do statement.connection.cancel(statement);
            while (!changed_.wait_for(lock, std::chrono::milliseconds(50), [&] { return done_; }));
        });
    }
    ~Limit() { (void)stop(); }
    Limit(const Limit &) = delete;
    Limit &operator=(const Limit &) = delete;

    bool stop() { // True if the time was over
        if (thread_.joinable()) {
            {
                const std::lock_guard lock(mutex_);
                done_ = true;
            }
            changed_.notify_one();
            thread_.join();
        }
        return late_;
    }

private:
    std::mutex mutex_;
    std::condition_variable changed_;
    bool done_ = false, late_ = false;
    std::thread thread_;
};

} // namespace

void fail(const char *state, std::string message, SQLINTEGER native) { throw Failure{{state, std::move(message), native}}; }

void Connection::cancel(const Statement &owner) noexcept {
    const std::lock_guard lock(running_mutex);
    if (running == &owner) (void)ugarit_client_cancel(client.get());
}

Rows Connection::run(const std::string &sql, SQLLEN *affected, const Statement *owner) {
    const std::lock_guard lock(mutex); // Statements share the connection.
    if (!client) fail("08003", "The connection is not open");
    ugarit_result_t *raw = nullptr;
    const auto set_running = [&](const Statement *statement) {
        const std::lock_guard change(running_mutex);
        running = statement;
    };
    set_running(owner);
    const auto status = ugarit_client_execute(client.get(), sql.data(), sql.size(), &raw);
    set_running(nullptr);
    const std::unique_ptr<ugarit_result_t, decltype(&ugarit_result_free)> result(raw, ugarit_result_free);
    if (status != UGARIT_OK) {
        char text[4200];
        std::uint32_t detail = 0;
        (void)ugarit_client_last_error(client.get(), &detail, text, sizeof(text));
        const std::string message = text;
        if (detail == UGARIT_DETAIL_CANCELLED) fail("HY008", message, status);
        fail(state_of(status, message), message.empty() ? "The server refused the statement" : message, status);
    }
    if (affected) *affected = static_cast<SQLLEN>(ugarit_result_affected_rows(raw));
    return read_result(raw);
}

Rows Connection::execute(const std::string &sql, SQLLEN *affected, const Statement *owner) {
    const std::lock_guard lock(mutex);
    std::size_t end = 0;
    const auto word = first_word(sql, &end);
    const bool begins = word == "begin" || word == "start";
    const auto next = first_word(std::string_view(sql).substr(end));
    // These end the transaction of a session that is gone, and not this one.
    const bool outside = (word == "commit" || word == "rollback") && next == "prepared";
    const bool ends = !outside && (word == "commit" || (word == "rollback" && next != "to") || (word == "prepare" && next == "transaction"));
    if (!begins && !ends && !outside && !autocommit && !in_transaction) {
        (void)run("BEGIN");
        in_transaction = true;
    }
    if (begins && in_transaction && !autocommit) return {}; // The driver has already opened it.
    auto out = run(sql, affected, owner);
    if (begins || ends) in_transaction = begins;
    return out;
}

void Connection::end_transaction(bool commit) {
    if (!client) fail("08003", "The connection is not open");
    if (!in_transaction) return;
    in_transaction = false; // The server ends the transaction even if COMMIT fails.
    (void)run(commit ? "COMMIT" : "ROLLBACK");
}

Binding &Descriptor::binding(SQLSMALLINT number) {
    if (number < 1) fail("07009", "Column and parameter numbers start at 1");
    if (bindings.size() < static_cast<std::size_t>(number)) bindings.resize(static_cast<std::size_t>(number));
    return bindings[static_cast<std::size_t>(number) - 1U];
}

void Statement::prepare(std::string text) {
    close_cursor();
    sql = replace_escapes(text);
    parameters = parameter_positions(sql);
    if (first_word(sql).empty()) fail("42000", "The statement is empty");
    prepared = true;
    described = false;
    result = {};
}

void Statement::close_cursor() {
    is_open = false;
    rowset = -1;
    read_column = 0;
    cancel_data();
}

void Statement::open(Rows rows) {
    result = std::move(rows);
    if (max_rows != 0U && result.rows.size() > max_rows) result.rows.resize(max_rows);
    is_open = !result.columns.empty();
    described = true;
    rowset = -1;
    read_column = 0;
    if (is_open) affected = static_cast<SQLLEN>(result.rows.size());
}

Rows Statement::execute(const std::string &text, SQLLEN *count) {
    Limit limit(*this, time_limit);
    try {
        return connection.execute(text, count, this);
    } catch (const Failure &failure) {
        if (limit.stop() && failure.diagnostic.state == "HY008")
            fail("HYT00", "The statement was stopped after " + std::to_string(time_limit) + " seconds", failure.diagnostic.native);
        throw;
    }
}

// Columns of a prepared query that has not run yet.
void Statement::describe() {
    if (is_open || described) return;
    if (!prepared) fail("HY010", "No statement was prepared");
    if (returns_rows(first_word(sql))) {
        std::string text = sql;
        for (auto at = parameters.rbegin(); at != parameters.rend(); ++at) text.replace(*at, 1U, "NULL");
        while (!text.empty() && (text.back() == ';' || text.back() == ' ' || text.back() == '\n' || text.back() == '\r')) text.pop_back();
        auto rows = execute("SELECT * FROM (" + text + "\n) ugarit_columns LIMIT 0", nullptr);
        for (auto &column : rows.columns) {
            if (column.type != SQL_WVARCHAR) continue;
            column.type = SQL_WLONGVARCHAR; // Its longest text is not known yet.
            column.size = long_text;
        }
        result = std::move(rows);
    }
    described = true;
}

std::string Statement::literal(const Binding &parameter, SQLULEN set) const {
    const auto *indicator = element(parameter.indicator, apd, set, sizeof(SQLLEN));
    const auto *octets = element(parameter.octets, apd, set, sizeof(SQLLEN));
    if (indicator && *indicator == SQL_NULL_DATA) return "NULL";
    const bool pieces = octets && (*octets == SQL_DATA_AT_EXEC || *octets <= SQL_LEN_DATA_AT_EXEC_OFFSET);
    if (pieces && parameter.pieces_null) return "NULL";
    const char *data = pieces ? parameter.pieces.data() : element(static_cast<char *>(parameter.data), apd, set, c_size(parameter));
    if (!data) fail("HY009", "A parameter has no value");
    SQLSMALLINT c_type = parameter.c_type;
    const bool binary = binary_type(parameter.sql_type);
    if (c_type == SQL_C_DEFAULT) c_type = binary ? SQL_C_BINARY : SQL_C_CHAR;
    std::string text;
    switch (c_type) {
    case SQL_C_BINARY:
    case SQL_C_CHAR: {
        const std::size_t size = pieces ? parameter.pieces.size() : !octets || *octets == SQL_NTS ? std::strlen(data) : static_cast<std::size_t>(*octets);
        if (c_type == SQL_C_BINARY && binary) return "X'" + to_hex({data, size}) + "'";
        text = c_type == SQL_C_BINARY ? std::string(data, size) : from_narrow({data, size});
        break;
    }
    case SQL_C_WCHAR: {
        const auto *wide = reinterpret_cast<const char16_t *>(data);
        std::size_t size = 0;
        if (pieces) size = parameter.pieces.size() / 2U;
        else if (!octets || *octets == SQL_NTS) while (wide[size] != u'\0') ++size;
        else size = static_cast<std::size_t>(*octets) / 2U;
        std::u16string copy(size, u'\0');
        if (size != 0U) std::memcpy(copy.data(), data, size * 2U);
        text = to_utf8(copy);
        break;
    }
    case SQL_C_BIT:
        if (parameter.sql_type != SQL_BIT) return load<SQLCHAR>(data) ? "1" : "0";
        return load<SQLCHAR>(data) ? "TRUE" : "FALSE";
    case SQL_C_TINYINT: case SQL_C_STINYINT: text = std::to_string(load<signed char>(data)); break;
    case SQL_C_UTINYINT: text = std::to_string(load<unsigned char>(data)); break;
    case SQL_C_SHORT: case SQL_C_SSHORT: text = std::to_string(load<std::int16_t>(data)); break;
    case SQL_C_USHORT: text = std::to_string(load<std::uint16_t>(data)); break;
    case SQL_C_LONG: case SQL_C_SLONG: text = std::to_string(load<std::int32_t>(data)); break;
    case SQL_C_ULONG: text = std::to_string(load<std::uint32_t>(data)); break;
    case SQL_C_SBIGINT: text = std::to_string(load<std::int64_t>(data)); break;
    case SQL_C_UBIGINT: text = std::to_string(load<std::uint64_t>(data)); break;
    case SQL_C_DOUBLE: text = double_literal(load<double>(data)); break;
    case SQL_C_FLOAT: text = double_literal(static_cast<double>(load<float>(data))); break;
    case SQL_C_NUMERIC: {
        auto value = load<SQL_NUMERIC_STRUCT>(data);
        for (bool rest = true; rest;) {
            unsigned remainder = 0;
            rest = false;
            for (std::size_t i = sizeof(value.val); i-- > 0U;) {
                const unsigned part = remainder * 256U + value.val[i];
                value.val[i] = static_cast<SQLCHAR>(part / 10U);
                remainder = part % 10U;
                rest = rest || value.val[i] != 0;
            }
            text.push_back(static_cast<char>('0' + remainder));
        }
        const auto scale = static_cast<std::size_t>(std::max<int>(value.scale, 0));
        while (text.size() <= scale) text.push_back('0');
        if (scale != 0U) text.insert(scale, 1U, '.');
        if (value.sign == 0) text.push_back('-');
        std::reverse(text.begin(), text.end());
        break;
    }
    case SQL_C_DATE: case SQL_C_TYPE_DATE: {
        const auto value = load<SQL_DATE_STRUCT>(data);
        return quote_literal(date_text(value.year, value.month, value.day));
    }
    case SQL_C_TIME: case SQL_C_TYPE_TIME: {
        const auto value = load<SQL_TIME_STRUCT>(data);
        return quote_literal(two(value.hour) + ":" + two(value.minute) + ":" + two(value.second));
    }
    case SQL_C_TIMESTAMP: case SQL_C_TYPE_TIMESTAMP: {
        const auto value = load<SQL_TIMESTAMP_STRUCT>(data);
        const auto day = date_text(value.year, value.month, value.day);
        if (parameter.sql_type == SQL_TYPE_DATE) return quote_literal(day);
        return quote_literal(day + " " + two(value.hour) + ":" + two(value.minute) + ":" + two(value.second));
    }
    default: fail("HYC00", "UgaritDB cannot store parameters of this type yet");
    }
    if (binary) { // A text holds the bytes as hexadecimal digits.
        if (text.size() % 2U != 0U || text.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) fail("22018", "The parameter is not a hexadecimal text");
        return "X'" + text + "'";
    }
    if (!number_type(parameter.sql_type)) return quote_literal(text);
    if (parameter.sql_type == SQL_BIT) {
        const auto value = lower(text);
        if (value == "1" || value == "true") return "TRUE";
        if (value == "0" || value == "false") return "FALSE";
        fail("22018", "The parameter is not a BOOLEAN");
    }
    // Only a number may enter the statement without quotes.
    double check = 0;
    std::string_view digits(text);
    if (digits.starts_with('+')) digits.remove_prefix(1);
    const auto [end, code] = std::from_chars(digits.data(), digits.data() + digits.size(), check);
    if (digits.empty() || code != std::errc{} || end != digits.data() + digits.size() || !std::isfinite(check)) fail("22018", "The parameter is not a number");
    const bool approximate = parameter.sql_type == SQL_REAL || parameter.sql_type == SQL_FLOAT || parameter.sql_type == SQL_DOUBLE;
    std::string out(digits);
    if (approximate && out.find_first_of(".eE") == std::string::npos) out += ".0";
    return (out.starts_with('-') ? " " : "") + out;
}

std::string Statement::with_parameters(SQLULEN set) const {
    if (parameters.empty()) return sql;
    std::string out;
    std::size_t from = 0;
    for (std::size_t i = 0; i < parameters.size(); ++i) {
        if (i >= apd.bindings.size() || !apd.bindings[i].bound) fail("07002", "Parameter " + std::to_string(i + 1U) + " was not bound");
        out.append(sql, from, parameters[i] - from);
        out += literal(apd.bindings[i], set);
        from = parameters[i] + 1U;
    }
    return out.append(sql, from);
}

void Statement::finish() {
    const SQLULEN sets = parameters.empty() ? 1U : apd.array_size;
    SQLLEN total = 0;
    Rows rows;
    for (SQLULEN set = 0; set < sets; ++set) {
        if (ipd.processed) *ipd.processed = set + 1U;
        SQLLEN count = 0;
        try {
            rows = execute(with_parameters(set), &count);
        } catch (const Failure &) {
            if (ipd.status) {
                ipd.status[set] = SQL_PARAM_ERROR;
                std::fill(ipd.status + set + 1U, ipd.status + sets, static_cast<SQLUSMALLINT>(SQL_PARAM_UNUSED));
            }
            throw;
        }
        if (ipd.status) ipd.status[set] = SQL_PARAM_SUCCESS;
        total += count;
    }
    affected = total;
    open(std::move(rows));
}

bool Statement::run() {
    if (!prepared) fail("HY010", "No statement was prepared");
    if (is_open) fail("24000", "The cursor is still open");
    cancel_data();
    for (std::size_t i = 0; i < parameters.size() && i < apd.bindings.size(); ++i) {
        if (!needs_data(i)) continue;
        auto &parameter = apd.bindings[i];
        if (apd.array_size > 1U) fail("HYC00", "SQLPutData cannot be used with arrays of parameters");
        parameter.pieces.clear();
        parameter.pieces_null = false;
        if (waiting == 0U) waiting = i + 1U;
    }
    if (waiting != 0U) return false;
    finish();
    return true;
}

bool Statement::needs_data(std::size_t index) const {
    const auto *octets = element(apd.bindings[index].octets, apd, 0, sizeof(SQLLEN));
    return octets && (*octets == SQL_DATA_AT_EXEC || *octets <= SQL_LEN_DATA_AT_EXEC_OFFSET);
}

bool Statement::next_data(SQLPOINTER *value) {
    if (waiting == 0U) fail("HY010", "No parameter is waiting for data");
    if (asked) {
        do ++waiting;
        while (waiting <= parameters.size() && (waiting > apd.bindings.size() || !needs_data(waiting - 1U)));
    }
    if (waiting > parameters.size()) {
        cancel_data();
        finish();
        return false;
    }
    asked = true;
    if (value) *value = apd.bindings[waiting - 1U].data;
    return true;
}

void Statement::add_data(SQLPOINTER data, SQLLEN length) {
    if (waiting == 0U || !asked) fail("HY010", "No parameter is waiting for data");
    auto &parameter = apd.bindings[waiting - 1U];
    if (length == SQL_NULL_DATA) {
        parameter.pieces_null = true;
        return;
    }
    if (!data) fail("HY009", "There is no data");
    if (parameter.c_type == SQL_C_WCHAR) {
        if (length == SQL_NTS) length = static_cast<SQLLEN>(std::char_traits<char16_t>::length(static_cast<const char16_t *>(data)) * 2U);
    } else if (parameter.c_type != SQL_C_CHAR && parameter.c_type != SQL_C_BINARY && parameter.c_type != SQL_C_DEFAULT) {
        length = c_size(parameter);
    } else if (length == SQL_NTS) {
        length = static_cast<SQLLEN>(std::strlen(static_cast<const char *>(data)));
    }
    if (length < 0) fail("HY090", "The length of the data is not valid");
    parameter.pieces.append(static_cast<const char *>(data), static_cast<std::size_t>(length));
}

void Statement::set_position(SQLULEN row) {
    if (!is_open || rowset < 0) fail("24000", "There is no current row");
    if (row < 1U || row > ard.array_size || rowset + static_cast<SQLLEN>(row) > static_cast<SQLLEN>(result.rows.size())) fail("HY107", "The row is not in the rowset");
    position = row - 1U;
    read_column = 0;
}

SQLRETURN Statement::fetch(SQLSMALLINT orientation, SQLLEN offset) {
    if (!is_open) fail("24000", "There is no open cursor");
    const auto total = static_cast<SQLLEN>(result.rows.size());
    const auto size = static_cast<SQLLEN>(ard.array_size);
    SQLLEN next = 0;
    switch (orientation) {
    case SQL_FETCH_NEXT: next = rowset < 0 ? 0 : std::min(rowset, total) + size; break;
    case SQL_FETCH_FIRST: next = 0; break;
    case SQL_FETCH_LAST: next = std::max<SQLLEN>(total - size, 0); break;
    case SQL_FETCH_PRIOR: next = rowset <= 0 ? -1 : std::max<SQLLEN>(std::min(rowset, total) - size, 0); break;
    case SQL_FETCH_ABSOLUTE: next = offset > 0 ? offset - 1 : offset < 0 ? total + offset : -1; break;
    case SQL_FETCH_RELATIVE: next = rowset + offset; break;
    default: fail("HY106", "The fetch type is not supported");
    }
    read_column = 0;
    position = 0;
    rowset = std::clamp<SQLLEN>(next, -1, total);
    if (rowset < 0 || rowset >= total) {
        if (ird.processed) *ird.processed = 0;
        if (ird.status) std::fill_n(ird.status, size, static_cast<SQLUSMALLINT>(SQL_ROW_NOROW));
        return SQL_NO_DATA;
    }
    const auto count = std::min(size, total - rowset);
    if (ird.processed) *ird.processed = static_cast<SQLULEN>(count);
    bool warned = false;
    SQLLEN failed = 0;
    for (SQLLEN row = 0; row < size; ++row) {
        SQLUSMALLINT status = row < count ? SQL_ROW_SUCCESS : SQL_ROW_NOROW;
        try {
            for (std::size_t c = 0; row < count && c < std::min(ard.bindings.size(), result.columns.size()); ++c) {
                const auto &bound = ard.bindings[c];
                if (!bound.bound) continue;
                const auto at = static_cast<SQLULEN>(row);
                const auto code = store(*this, result.rows[static_cast<std::size_t>(rowset + row)][c], result.columns[c], bound.c_type,
                                        element(static_cast<char *>(bound.data), ard, at, c_size(bound)), bound.length,
                                        element(bound.indicator, ard, at, sizeof(SQLLEN)), element(bound.octets, ard, at, sizeof(SQLLEN)), nullptr, &bound);
                if (code == SQL_SUCCESS_WITH_INFO) status = SQL_ROW_SUCCESS_WITH_INFO;
            }
        } catch (const Failure &failure) {
            diagnostics.push_back(failure.diagnostic);
            status = SQL_ROW_ERROR;
            ++failed;
        }
        warned = warned || status == SQL_ROW_SUCCESS_WITH_INFO || status == SQL_ROW_ERROR;
        if (ird.status) ird.status[row] = status;
    }
    if (failed == count) return SQL_ERROR;
    return warned ? SQL_SUCCESS_WITH_INFO : SQL_SUCCESS;
}

SQLRETURN Statement::get(SQLUSMALLINT number, SQLSMALLINT c_type, SQLPOINTER data, SQLLEN size, SQLLEN *indicator) {
    if (!is_open || rowset < 0 || rowset >= static_cast<SQLLEN>(result.rows.size())) fail("24000", "There is no current row");
    if (number < 1 || number > result.columns.size()) fail("07009", "There is no column " + std::to_string(number));
    if (read_column != number) {
        read_column = number;
        read_bytes = 0;
        read_done = false;
    }
    if (read_done) return SQL_NO_DATA;
    Binding numeric;
    if (c_type == SQL_ARD_TYPE) {
        numeric = ard.binding(static_cast<SQLSMALLINT>(number));
        c_type = numeric.c_type;
    }
    const auto code = store(*this, result.rows[static_cast<std::size_t>(rowset) + position][number - 1U], result.columns[number - 1U], c_type, data, size,
                            indicator, indicator, &read_bytes, &numeric);
    const bool cut = code == SQL_SUCCESS_WITH_INFO && !diagnostics.empty() && diagnostics.back().state == "01004";
    read_done = !cut;
    return code;
}

} // namespace ugarit::odbc
