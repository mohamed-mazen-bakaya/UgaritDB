#pragma once

#include "ugarit/framework/status.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace ugarit::dbms {

class Database;
class SqlSession;

enum class ClientCertificateMode { none, optional, required };

struct TlsServerConfig {
    std::string certificate_file;
    std::string private_key_file;
    std::uint16_t port = 0; // Zero requests an available port.
    std::size_t connection_workers = 8;  // Most sessions of logged-in clients
    std::size_t queued_connections = 16; // Most clients that log in or wait for a session
    std::chrono::seconds io_timeout{30};
    std::chrono::seconds session_timeout{0}; // Optional absolute lifetime.
    std::chrono::seconds handshake_timeout{10};
    std::chrono::seconds auth_timeout{15};
    std::chrono::seconds idle_timeout{300};
    std::size_t max_frame_payload_bytes = 16U * 1024U * 1024U;
    ClientCertificateMode client_certificates = ClientCertificateMode::none;
    std::string client_ca_file{};
};

// TLS 1.3 transport bound to one assigned IPv4 or IPv6 address. The database must outlive the server. Control methods
// are called by one owner thread. SQL on each connection uses authenticated sessions.
class TlsServer {
public:
    TlsServer();
    ~TlsServer();

    TlsServer(const TlsServer &) = delete;
    TlsServer &operator=(const TlsServer &) = delete;

    [[nodiscard]] framework::Status start(Database &db, const SqlSession &operator_session,
                                         const TlsServerConfig &config,
                                         std::string_view listen_address = "127.0.0.1");
    void stop() noexcept;
    [[nodiscard]] std::uint16_t port() const noexcept;

    // The highest connection_workers of this edition: 16 for Lite, 1024 for Enterprise.
    [[nodiscard]] static std::size_t session_limit() noexcept;

private:
    friend class LoopbackServer;
    [[nodiscard]] framework::Status start_on(Database &, const SqlSession &, const TlsServerConfig &,
                                             std::string_view listen_address, bool local_protocol_only);
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace ugarit::dbms
