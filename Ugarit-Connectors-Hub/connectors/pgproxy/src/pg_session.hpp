#pragma once

#include "pg_wire.hpp"

#include <cstdint>
#include <optional>
#include <string>

namespace ugarit::connectors::pgproxy {

struct UpstreamConfig {
    std::string host = "127.0.0.1"; // Or the servers of a cluster: db1,db2:5433
    std::optional<ugarit_target_t> target; // Without one, the main server if there are several
    std::uint16_t port = 5433;
    std::string ca_file;
    std::string client_cert_file;
    std::string client_key_file;
    std::string alpn_protocol = "ugarit-dbms-v1";
    std::uint32_t max_sessions = 32;
};

void handle_pg_client(SocketHandle sock, const UpstreamConfig &upstream, std::uint32_t conn_id);

} // namespace ugarit::connectors::pgproxy
