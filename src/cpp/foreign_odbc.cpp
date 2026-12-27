// Reads over ODBC. The driver manager of the system is loaded when it is needed first,
// so that the server also starts without one.

#include "foreign.hpp"

#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#include <algorithm>
#include <array>
#include <memory>

#ifdef _WIN32
#define UGARIT_ODBC_CALL __stdcall
#else
#define UGARIT_ODBC_CALL
#endif

namespace ugarit::dbms::foreign {
namespace {

using framework::ColumnType;
using framework::Status;
using sql::Value;

Status error(ugarit_status_t code, std::string message) { return Status::Error(code, framework::StatusDetail::NONE, std::move(message)); }

// The names and numbers of the ODBC 3 interface that are used here
using Return = short;
using Handle = void *;
using Length = std::intptr_t;
constexpr short handle_environment = 1, handle_connection = 2, handle_statement = 3;
constexpr short c_text = -8, c_binary = -2, c_bit = -7, c_bigint = -25, c_double = 8; // As the program gets it
constexpr Length null_data = -1;
constexpr int attribute_version = 200, attribute_login_time = 103, attribute_read_only = 101, attribute_query_time = 0;
constexpr unsigned short info_quote = 29;

bool good(Return result) { return result == 0 || result == 1; }

struct Manager {
    Return(UGARIT_ODBC_CALL *alloc)(short, Handle, Handle *) = nullptr;
    Return(UGARIT_ODBC_CALL *release)(short, Handle) = nullptr;
    Return(UGARIT_ODBC_CALL *set_environment)(Handle, int, void *, int) = nullptr;
    Return(UGARIT_ODBC_CALL *set_connection)(Handle, int, void *, int) = nullptr;
    Return(UGARIT_ODBC_CALL *set_statement)(Handle, int, void *, int) = nullptr;
    Return(UGARIT_ODBC_CALL *connect)(Handle, void *, char16_t *, short, char16_t *, short, short *, unsigned short) = nullptr;
    Return(UGARIT_ODBC_CALL *disconnect)(Handle) = nullptr;
    Return(UGARIT_ODBC_CALL *info)(Handle, unsigned short, void *, short, short *) = nullptr;
    Return(UGARIT_ODBC_CALL *execute)(Handle, char16_t *, int) = nullptr;
    Return(UGARIT_ODBC_CALL *fetch)(Handle) = nullptr;
    Return(UGARIT_ODBC_CALL *data)(Handle, unsigned short, short, void *, Length, Length *) = nullptr;
    Return(UGARIT_ODBC_CALL *problem)(short, Handle, short, char16_t *, int *, char16_t *, short, short *) = nullptr;
    bool ready = false;

    Manager() {
#ifdef _WIN32
        const auto library = LoadLibraryExW(L"odbc32.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (library == nullptr) return;
        const auto find = [&](const char *name) { return reinterpret_cast<void *>(GetProcAddress(library, name)); };
#else
        void *library = nullptr;
        for (const char *name : {"libodbc.so.2", "libodbc.so.1", "libodbc.2.dylib", "/opt/homebrew/lib/libodbc.2.dylib", "/usr/local/lib/libodbc.2.dylib"}) {
            if (library == nullptr) library = dlopen(name, RTLD_NOW | RTLD_LOCAL);
        }
        if (library == nullptr) return;
        const auto find = [&](const char *name) { return dlsym(library, name); };
#endif
        ready = true;
        const auto load = [&](auto &function, const char *name) {
            function = reinterpret_cast<std::remove_reference_t<decltype(function)>>(find(name));
            ready = ready && function != nullptr;
        };
        load(alloc, "SQLAllocHandle");
        load(release, "SQLFreeHandle");
        load(set_environment, "SQLSetEnvAttr");
        load(set_connection, "SQLSetConnectAttrW");
        load(set_statement, "SQLSetStmtAttrW");
        load(connect, "SQLDriverConnectW");
        load(disconnect, "SQLDisconnect");
        load(info, "SQLGetInfoW");
        load(execute, "SQLExecDirectW");
        load(fetch, "SQLFetch");
        load(data, "SQLGetData");
        load(problem, "SQLGetDiagRecW");
    }
};

const Manager &manager() {
    static const Manager loaded; // Drivers do not always survive that they are unloaded.
    return loaded;
}

std::u16string to_utf16(std::string_view text) {
    std::u16string out;
    for (std::size_t i = 0; i < text.size();) {
        const auto first = static_cast<unsigned char>(text[i]);
        const std::size_t more = first < 0x80U ? 0U : first < 0xE0U ? 1U : first < 0xF0U ? 2U : 3U;
        std::uint32_t code = more == 0U ? first : first & (0x3FU >> more);
        for (std::size_t k = 1; k <= more && i + k < text.size(); ++k) code = (code << 6U) | (static_cast<unsigned char>(text[i + k]) & 0x3FU);
        i += more + 1U;
        if (code >= 0x10000U) {
            code -= 0x10000U;
            out += static_cast<char16_t>(0xD800U + (code >> 10U));
            code = 0xDC00U + (code & 0x3FFU);
        }
        out += static_cast<char16_t>(code);
    }
    return out;
}

std::string to_utf8(std::u16string_view text) {
    std::string out;
    for (std::size_t i = 0; i < text.size(); ++i) {
        std::uint32_t code = text[i];
        if (code >= 0xD800U && code < 0xDC00U && i + 1U < text.size() && text[i + 1U] >= 0xDC00U && text[i + 1U] < 0xE000U) code = 0x10000U + ((code - 0xD800U) << 10U) + (text[++i] - 0xDC00U);
        else if (code >= 0xD800U && code < 0xE000U) code = 0xFFFDU;
        if (code < 0x80U) {
            out += static_cast<char>(code);
            continue;
        }
        const unsigned more = code < 0x800U ? 1U : code < 0x10000U ? 2U : 3U;
        out += static_cast<char>((0xFF00U >> (more + 1U)) | (code >> (6U * more)));
        for (unsigned k = more; k-- > 0U;) out += static_cast<char>(0x80U | ((code >> (6U * k)) & 0x3FU));
    }
    return out;
}

void *number(std::uintptr_t value) { return reinterpret_cast<void *>(value); } // Attributes are numbers in the place of a pointer.

class Connection {
public:
    ~Connection() {
        const auto &odbc = manager();
        if (statement_ != nullptr) (void)odbc.release(handle_statement, statement_);
        if (connected_) (void)odbc.disconnect(connection_);
        if (connection_ != nullptr) (void)odbc.release(handle_connection, connection_);
        if (environment_ != nullptr) (void)odbc.release(handle_environment, environment_);
    }

    Status open(const std::string &text) {
        const auto &odbc = manager();
        if (!odbc.ready) return error(UGARIT_ERR_IO, "The foreign server needs an ODBC driver manager on this computer, such as unixODBC");
        if (!good(odbc.alloc(handle_environment, nullptr, &environment_)) || !good(odbc.set_environment(environment_, attribute_version, number(3U), 0)) ||
            !good(odbc.alloc(handle_connection, environment_, &connection_))) return error(UGARIT_ERR_IO, "The foreign server cannot be read: ODBC does not start");
        (void)odbc.set_connection(connection_, attribute_login_time, number(15U), 0);
        (void)odbc.set_connection(connection_, attribute_read_only, number(1U), 0);
        auto words = to_utf16(text);
        if (!good(odbc.connect(connection_, nullptr, words.data(), static_cast<short>(words.size()), nullptr, 0, nullptr, 0))) return failed(handle_connection, connection_);
        connected_ = true;
        return good(odbc.alloc(handle_statement, connection_, &statement_)) ? Status::Ok() : failed(handle_connection, connection_);
    }

    std::string quote() const {
        std::array<char16_t, 8> text{};
        short size = 0;
        if (!good(manager().info(connection_, info_quote, text.data(), static_cast<short>(sizeof(text)), &size))) return "\"";
        const auto found = to_utf8(text.data());
        return found == " " ? std::string{} : found; // A space means that there is none.
    }

    Status execute(const std::string &query) {
        if (statement_limits.deadline != StatementLimits::Clock::time_point::max()) {
            const auto left = std::chrono::ceil<std::chrono::seconds>(statement_limits.deadline - StatementLimits::Clock::now()).count();
            (void)manager().set_statement(statement_, attribute_query_time, number(static_cast<std::uintptr_t>(std::max<long long>(left, 1))), 0);
        }
        auto words = to_utf16(query);
        return good(manager().execute(statement_, words.data(), static_cast<int>(words.size()))) ? Status::Ok() : failed(handle_statement, statement_);
    }

    Status fetch(bool &end) {
        const auto result = manager().fetch(statement_);
        end = result == 100;
        return end || good(result) ? Status::Ok() : failed(handle_statement, statement_);
    }

    // One value that has a fixed size
    template <typename T>
    Status fixed(std::size_t column, short type, T &value, bool &null) {
        Length size = 0;
        if (!good(manager().data(statement_, static_cast<unsigned short>(column), type, &value, sizeof(value), &size))) return failed(handle_statement, statement_);
        null = size == null_data;
        return Status::Ok();
    }

    // A text or bytes of any length, in parts
    template <typename Unit>
    Status parts(std::size_t column, short type, std::basic_string<Unit> &out, bool &null) {
        constexpr std::size_t end = type_has_end<Unit>; // A text ends with a zero.
        std::array<Unit, 4096> part{};
        out.clear();
        while (true) {
            Length size = 0;
            const auto result = manager().data(statement_, static_cast<unsigned short>(column), type, part.data(), static_cast<Length>(sizeof(part)), &size);
            if (result == 100) return Status::Ok();
            if (!good(result)) return failed(handle_statement, statement_);
            null = size == null_data;
            if (null) return Status::Ok();
            const auto room = part.size() - end;
            const bool more = size < 0 || static_cast<std::size_t>(size) > room * sizeof(Unit);
            out.append(part.data(), more ? room : static_cast<std::size_t>(size) / sizeof(Unit));
            if (out.size() > max_value) return error(UGARIT_ERR_LIMIT_EXCEEDED, "A value of the foreign table is larger than 256 MiB");
            if (!more) return Status::Ok();
        }
    }

private:
    static constexpr std::size_t max_value = 256U * 1024U * 1024U;
    template <typename Unit>
    static constexpr std::size_t type_has_end = std::is_same_v<Unit, char16_t> ? 1U : 0U;

    static Status failed(short kind, Handle handle) {
        std::array<char16_t, 6> state{};
        std::array<char16_t, 512> text{};
        int code = 0;
        short size = 0;
        if (!good(manager().problem(kind, handle, 1, state.data(), &code, text.data(), static_cast<short>(text.size()), &size))) return error(UGARIT_ERR_IO, "The foreign server cannot be read: the ODBC driver failed");
        const auto name = to_utf8(state.data());
        const auto status = name == "42S02" || name == "42S22" ? UGARIT_ERR_NOT_FOUND : name.starts_with("28") ? UGARIT_ERR_PERMISSION_DENIED : UGARIT_ERR_IO;
        return error(status, "The foreign server over ODBC: " + to_utf8(text.data()) + " (" + name + ")");
    }

    Handle environment_ = nullptr, connection_ = nullptr, statement_ = nullptr;
    bool connected_ = false;
};

} // namespace

Status read_odbc(const Request &request, const RowVisitor &visit) {
    Connection connection;
    auto status = connection.open(*find(request.server.options, "connection"));
    if (status.ok()) status = connection.execute(query(request, connection.quote(), true));
    for (bool done = false; status.ok() && !done;) {
        status = statement_limits.check_now();
        bool end = false;
        if (status.ok()) status = connection.fetch(end);
        if (!status.ok() || end) return status;
        Row row(request.table.columns.size());
        std::size_t at = 0;
        for (std::size_t c = 0; c < row.size() && status.ok(); ++c) {
            if (!request.wants(c)) continue;
            const auto &column = request.schema.columns[c];
            bool null = false;
            ++at;
            if (column.type == ColumnType::INT64) {
                std::int64_t value = 0;
                status = connection.fixed(at, c_bigint, value, null);
                row[c] = value;
            } else if (column.type == ColumnType::DOUBLE) {
                double value = 0.0;
                status = connection.fixed(at, c_double, value, null);
                row[c] = value;
            } else if (column.type == ColumnType::BOOL) {
                unsigned char value = 0;
                status = connection.fixed(at, c_bit, value, null);
                row[c] = value != 0U;
            } else if (column.type == ColumnType::BLOB) {
                std::string value;
                status = connection.parts(at, c_binary, value, null);
                row[c] = std::move(value);
            } else {
                std::u16string value;
                status = connection.parts(at, c_text, value, null);
                if (status.ok() && !null) status = from_text(request, c, to_utf8(value), row[c]);
            }
            if (null) {
                row[c] = std::monostate{};
                if (!column.nullable) status = error(UGARIT_ERR_INVALID_ARG, "The column " + column.name + " of the foreign table is NOT NULL, but its source has a NULL");
            }
        }
        if (status.ok()) status = visit(std::move(row), done);
    }
    return status;
}

} // namespace ugarit::dbms::foreign
