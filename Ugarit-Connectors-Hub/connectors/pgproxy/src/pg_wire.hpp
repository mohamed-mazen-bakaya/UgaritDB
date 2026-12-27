#pragma once

#include "ugarit/libugarit.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using SocketHandle = SOCKET;
inline constexpr SocketHandle kInvalidSocket = INVALID_SOCKET;
#else
#include <sys/socket.h>
using SocketHandle = int;
inline constexpr SocketHandle kInvalidSocket = -1;
#endif

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::connectors::pgproxy {

inline constexpr std::uint32_t kMaxPgMessageBytes = 16U * 1024U * 1024U;

void close_socket(SocketHandle sock) noexcept;
bool recv_all(SocketHandle sock, std::uint8_t *buf, std::size_t len) noexcept;
bool send_all(SocketHandle sock, const std::uint8_t *buf, std::size_t len) noexcept;

std::uint16_t read_u16_be(const std::uint8_t *p) noexcept;
std::uint32_t read_u32_be(const std::uint8_t *p) noexcept;
std::int32_t read_i32_be(const std::uint8_t *p) noexcept;

void append_u16_be(std::vector<std::uint8_t> &out, std::uint16_t v);
void append_u32_be(std::vector<std::uint8_t> &out, std::uint32_t v);
void append_i32_be(std::vector<std::uint8_t> &out, std::int32_t v);
void append_cstr(std::vector<std::uint8_t> &out, std::string_view s);

struct PgColumnDesc {
    std::string name;
    std::uint32_t type_oid = 25;
    std::int16_t type_size = -1;
    std::uint16_t format = 0; // 0 text, 1 binary
};

struct PgOidInfo {
    std::uint32_t oid;
    std::int16_t size;
};

PgOidInfo map_ugarit_col_to_pg(std::uint8_t col_type, std::uint8_t logical_type) noexcept;
const char *map_ugarit_status_to_sqlstate(ugarit_status_t st) noexcept;

bool send_pg_message(SocketHandle sock, char tag, const std::vector<std::uint8_t> &payload);
bool send_auth_ok(SocketHandle sock);
bool send_auth_cleartext(SocketHandle sock);
bool send_parameter_status(SocketHandle sock, std::string_view name, std::string_view val);
bool send_backend_key_data(SocketHandle sock, std::uint32_t pid, std::uint32_t secret);
bool send_ready_for_query(SocketHandle sock, char tx_status);
bool send_row_description(SocketHandle sock, const std::vector<PgColumnDesc> &cols);
bool send_data_row(SocketHandle sock, const std::vector<std::optional<std::string>> &fields);
// All of COPY ... TO STDOUT up to the end of the data
bool send_copy_out(SocketHandle sock, std::size_t columns, const std::vector<std::string> &lines);
bool send_command_complete(SocketHandle sock, std::string_view tag);
bool send_empty_query(SocketHandle sock);
bool send_portal_suspended(SocketHandle sock);
bool send_no_data(SocketHandle sock);
bool send_parse_complete(SocketHandle sock);
bool send_bind_complete(SocketHandle sock);
bool send_close_complete(SocketHandle sock);
bool send_parameter_description(SocketHandle sock, const std::vector<std::uint32_t> &param_oids);
bool send_error_response(SocketHandle sock, std::string_view severity, std::string_view sqlstate, std::string_view message);

} // namespace ugarit::connectors::pgproxy
