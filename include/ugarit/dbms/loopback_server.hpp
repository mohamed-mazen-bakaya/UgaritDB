#pragma once

#include "ugarit/dbms/tls_server.hpp"

namespace ugarit::dbms {

using LoopbackServerConfig = TlsServerConfig;

// Compatibility entry point for the original D5 loopback protocol.
class LoopbackServer {
public:
    [[nodiscard]] framework::Status start(Database &db, const SqlSession &operator_session,
                                         const LoopbackServerConfig &config) {
        return server_.start_on(db, operator_session, config, "127.0.0.1", true);
    }
    void stop() noexcept { server_.stop(); }
    [[nodiscard]] std::uint16_t port() const noexcept { return server_.port(); }

private:
    TlsServer server_;
};

} // namespace ugarit::dbms
