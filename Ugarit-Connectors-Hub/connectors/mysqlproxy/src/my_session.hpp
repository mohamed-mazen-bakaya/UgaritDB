#pragma once

#include "my_tls.hpp"
#include "my_wire.hpp"

#include <cstdint>
#include <optional>
#include <string>

namespace ugarit::connectors::mysqlproxy {

struct ProxyConfig {
    std::string host = "127.0.0.1"; // Or the servers of a cluster: db1,db2:5433
    std::optional<ugarit_target_t> target; // Without one, the main server if there are several
    std::uint16_t port = 5433;
    std::string ca_file;
    std::string client_cert_file;
    std::string client_key_file;
    std::string alpn_protocol = "ugarit-dbms-v1";
    std::uint32_t max_sessions = 32;
    std::uint16_t listen_port = 3306;
    bool needs_tls = false; // when other computers can connect
};

// Serves one client until it leaves, and closes the socket.
void handle_client(SocketHandle sock, const std::string &host, const ProxyConfig &config, ServerKeys &keys, std::uint32_t id);
// Tells a client that there are too many.
void refuse_client(SocketHandle sock);
// Ends all connections, so that their threads end.
void end_all_clients();

} // namespace ugarit::connectors::mysqlproxy
