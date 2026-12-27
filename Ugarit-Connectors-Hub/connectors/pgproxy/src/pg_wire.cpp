#include "pg_wire.hpp"

#ifndef _WIN32
#include <unistd.h>
#endif

#include <cstring>

namespace ugarit::connectors::pgproxy {

void close_socket(SocketHandle sock) noexcept {
    if (sock == kInvalidSocket) return;
#ifdef _WIN32
    closesocket(sock);
#else
    ::close(sock);
#endif
}

bool recv_all(SocketHandle sock, std::uint8_t *buf, std::size_t len) noexcept {
    std::size_t off = 0;
    while (off < len) {
#ifdef _WIN32
        const int n = recv(sock, reinterpret_cast<char *>(buf + off), static_cast<int>(len - off), 0);
#else
        const ssize_t n = ::recv(sock, buf + off, len - off, 0);
#endif
        if (n <= 0) return false;
        off += static_cast<std::size_t>(n);
    }
    return true;
}

bool send_all(SocketHandle sock, const std::uint8_t *buf, std::size_t len) noexcept {
    std::size_t off = 0;
    while (off < len) {
#ifdef _WIN32
        const int n = send(sock, reinterpret_cast<const char *>(buf + off), static_cast<int>(len - off), 0);
#else
        const ssize_t n = ::send(sock, buf + off, len - off, 0);
#endif
        if (n <= 0) return false;
        off += static_cast<std::size_t>(n);
    }
    return true;
}

std::uint16_t read_u16_be(const std::uint8_t *p) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8U) | static_cast<std::uint16_t>(p[1]));
}

std::uint32_t read_u32_be(const std::uint8_t *p) noexcept {
    return (static_cast<std::uint32_t>(p[0]) << 24U) |
           (static_cast<std::uint32_t>(p[1]) << 16U) |
           (static_cast<std::uint32_t>(p[2]) << 8U) |
           static_cast<std::uint32_t>(p[3]);
}

std::int32_t read_i32_be(const std::uint8_t *p) noexcept {
    const std::uint32_t u = read_u32_be(p);
    std::int32_t out = 0;
    std::memcpy(&out, &u, sizeof(out));
    return out;
}

void append_u16_be(std::vector<std::uint8_t> &out, std::uint16_t v) {
    out.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>(v & 0xFFU));
}

void append_u32_be(std::vector<std::uint8_t> &out, std::uint32_t v) {
    out.push_back(static_cast<std::uint8_t>((v >> 24U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((v >> 16U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>(v & 0xFFU));
}

void append_i32_be(std::vector<std::uint8_t> &out, std::int32_t v) {
    std::uint32_t u = 0;
    std::memcpy(&u, &v, sizeof(u));
    append_u32_be(out, u);
}

void append_cstr(std::vector<std::uint8_t> &out, std::string_view s) {
    out.insert(out.end(), s.begin(), s.end());
    out.push_back(0);
}

PgOidInfo map_ugarit_col_to_pg(std::uint8_t col_type, std::uint8_t logical_type) noexcept {
    switch (logical_type) {
    case UGARIT_LOGICAL_DECIMAL:
        return {1700, -1};
    case UGARIT_LOGICAL_DATE:
        return {1082, 4};
    case UGARIT_LOGICAL_TIMESTAMP:
        return {1114, 8};
    default:
        break;
    }
    switch (col_type) {
    case UGARIT_COL_INT64:
        return {20, 8};
    case UGARIT_COL_DOUBLE:
        return {701, 8};
    case UGARIT_COL_BOOL:
        return {16, 1};
    case UGARIT_COL_BLOB:
        return {17, -1};
    case UGARIT_COL_TEXT:
    default:
        return {25, -1};
    }
}

const char *map_ugarit_status_to_sqlstate(ugarit_status_t st) noexcept {
    switch (st) {
    case UGARIT_OK:
        return "00000";
    case UGARIT_ERR_INVALID_ARG:
        return "42601";
    case UGARIT_ERR_NOT_FOUND:
        return "42P01";
    case UGARIT_ERR_ALREADY_EXISTS:
        return "42P07";
    case UGARIT_ERR_PERMISSION_DENIED:
        return "42501";
    case UGARIT_ERR_WRITE_BUSY:
    case UGARIT_ERR_STALE_SNAPSHOT:
        return "40001";
    case UGARIT_ERR_READ_ONLY:
        return "25006";
    case UGARIT_ERR_IO:
    case UGARIT_ERR_POISONED:
    case UGARIT_ERR_TLS:
        return "08006";
    default:
        return "XX000";
    }
}

bool send_pg_message(SocketHandle sock, char tag, const std::vector<std::uint8_t> &payload) {
    std::vector<std::uint8_t> frame;
    frame.reserve(5 + payload.size());
    frame.push_back(static_cast<std::uint8_t>(tag));
    append_u32_be(frame, static_cast<std::uint32_t>(4 + payload.size()));
    frame.insert(frame.end(), payload.begin(), payload.end());
    return send_all(sock, frame.data(), frame.size());
}

bool send_auth_ok(SocketHandle sock) {
    std::vector<std::uint8_t> p;
    append_u32_be(p, 0);
    return send_pg_message(sock, 'R', p);
}

bool send_auth_cleartext(SocketHandle sock) {
    std::vector<std::uint8_t> p;
    append_u32_be(p, 3);
    return send_pg_message(sock, 'R', p);
}

bool send_parameter_status(SocketHandle sock, std::string_view name, std::string_view val) {
    std::vector<std::uint8_t> p;
    append_cstr(p, name);
    append_cstr(p, val);
    return send_pg_message(sock, 'S', p);
}

bool send_backend_key_data(SocketHandle sock, std::uint32_t pid, std::uint32_t secret) {
    std::vector<std::uint8_t> p;
    append_u32_be(p, pid);
    append_u32_be(p, secret);
    return send_pg_message(sock, 'K', p);
}

bool send_ready_for_query(SocketHandle sock, char tx_status) {
    std::vector<std::uint8_t> p;
    p.push_back(static_cast<std::uint8_t>(tx_status));
    return send_pg_message(sock, 'Z', p);
}

bool send_row_description(SocketHandle sock, const std::vector<PgColumnDesc> &cols) {
    std::vector<std::uint8_t> p;
    append_u16_be(p, static_cast<std::uint16_t>(cols.size()));
    for (const auto &c : cols) {
        append_cstr(p, c.name);
        append_u32_be(p, 0);
        append_u16_be(p, 0);
        append_u32_be(p, c.type_oid);
        append_u16_be(p, static_cast<std::uint16_t>(c.type_size));
        append_i32_be(p, -1);
        append_u16_be(p, c.format);
    }
    return send_pg_message(sock, 'T', p);
}

bool send_data_row(SocketHandle sock, const std::vector<std::optional<std::string>> &fields) {
    std::vector<std::uint8_t> p;
    append_u16_be(p, static_cast<std::uint16_t>(fields.size()));
    for (const auto &f : fields) {
        if (!f.has_value()) {
            append_i32_be(p, -1);
        } else {
            append_i32_be(p, static_cast<std::int32_t>(f->size()));
            p.insert(p.end(), f->begin(), f->end());
        }
    }
    return send_pg_message(sock, 'D', p);
}

bool send_copy_out(SocketHandle sock, std::size_t columns, const std::vector<std::string> &lines) {
    std::vector<std::uint8_t> p;
    p.push_back(0); // Text
    append_u16_be(p, static_cast<std::uint16_t>(columns));
    for (std::size_t i = 0; i < columns; ++i) append_u16_be(p, 0);
    if (!send_pg_message(sock, 'H', p)) return false;
    for (const std::string &line : lines) {
        if (!send_pg_message(sock, 'd', std::vector<std::uint8_t>(line.begin(), line.end()))) return false;
    }
    return send_pg_message(sock, 'c', {});
}

bool send_command_complete(SocketHandle sock, std::string_view tag) {
    std::vector<std::uint8_t> p;
    append_cstr(p, tag);
    return send_pg_message(sock, 'C', p);
}

bool send_empty_query(SocketHandle sock) {
    return send_pg_message(sock, 'I', {});
}

bool send_portal_suspended(SocketHandle sock) {
    return send_pg_message(sock, 's', {});
}

bool send_no_data(SocketHandle sock) {
    return send_pg_message(sock, 'n', {});
}

bool send_parse_complete(SocketHandle sock) {
    return send_pg_message(sock, '1', {});
}

bool send_bind_complete(SocketHandle sock) {
    return send_pg_message(sock, '2', {});
}

bool send_close_complete(SocketHandle sock) {
    return send_pg_message(sock, '3', {});
}

bool send_parameter_description(SocketHandle sock, const std::vector<std::uint32_t> &param_oids) {
    std::vector<std::uint8_t> p;
    append_u16_be(p, static_cast<std::uint16_t>(param_oids.size()));
    for (const auto oid : param_oids) {
        append_u32_be(p, oid);
    }
    return send_pg_message(sock, 't', p);
}

bool send_error_response(SocketHandle sock, std::string_view severity, std::string_view sqlstate, std::string_view message) {
    std::vector<std::uint8_t> p;
    p.push_back('S');
    append_cstr(p, severity);
    p.push_back('V');
    append_cstr(p, severity);
    p.push_back('C');
    append_cstr(p, sqlstate);
    p.push_back('M');
    append_cstr(p, message);
    p.push_back(0);
    return send_pg_message(sock, 'E', p);
}

} // namespace ugarit::connectors::pgproxy
