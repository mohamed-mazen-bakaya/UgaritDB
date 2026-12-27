#pragma once

// A connection to another server, with or without TLS, that is given up after a time

#include "ugarit/framework/status.hpp"

#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

namespace ugarit::dbms::net {

struct Address {
    std::string host, port, path;
    [[nodiscard]] bool local() const { return host == "localhost" || host == "127.0.0.1" || host == "::1"; }
};

[[nodiscard]] bool printable(std::string_view text);
// host, host:port or [ipv6]:port, and a path
[[nodiscard]] bool parse_address(std::string_view text, const char *port, Address &out);

class Connection {
public:
    // name: who is at the other end, for messages. interrupted: asked while waiting, several times in a second
    Connection(std::string name, std::chrono::milliseconds limit, std::function<framework::Status()> interrupted = {});
    ~Connection();
    Connection(const Connection &) = delete;
    Connection &operator=(const Connection &) = delete;

    [[nodiscard]] framework::Status connect(const Address &address);
    // Trusts the certificates in ca_file, or else those of the system. The certificate must be for this host.
    [[nodiscard]] framework::Status secure(const std::string &host, const std::string &ca_file);
    [[nodiscard]] framework::Status send(std::string_view text);
    // Without the end of the line
    [[nodiscard]] framework::Status receive_line(std::string &line);
    [[nodiscard]] framework::Status receive(std::size_t count, std::string &bytes);
    // What came before TLS began is not part of it.
    [[nodiscard]] bool nothing_waits() const;
    void extend(std::chrono::milliseconds limit); // From now on
    [[nodiscard]] framework::Status failed(const std::string &why) const;

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace ugarit::dbms::net
