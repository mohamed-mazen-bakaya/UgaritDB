#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <csignal>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "ugarit/framework/auth.hpp"
#include "ugarit/framework/wire_frame.h"

#include <openssl/ssl.h>

#include <array>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <memory>
#include <span>
#include <stdexcept>
#include <string_view>

namespace {

namespace fw = ugarit::framework;

constexpr std::uint16_t wire_version = UGARIT_WIRE_PROTOCOL_V1 << 8U;

void require(bool accepted, const char *description) {
    if (!accepted) throw std::runtime_error(description);
}

#ifdef _WIN32
using SocketHandle = SOCKET;
constexpr auto invalid_socket = INVALID_SOCKET;
#else
using SocketHandle = int;
constexpr auto invalid_socket = -1;
#endif

class ClientSocket {
public:
    ClientSocket() {
#ifdef _WIN32
        WSADATA data{};
        require(WSAStartup(MAKEWORD(2, 2), &data) == 0, "could not initialize Winsock");
#else
        std::signal(SIGPIPE, SIG_IGN);
#endif
    }

    ~ClientSocket() {
#ifdef _WIN32
        if (socket_ != invalid_socket) closesocket(socket_);
        WSACleanup();
#else
        if (socket_ != invalid_socket) close(socket_);
#endif
    }

    int connect_to(std::uint16_t port, const char *address) {
        const bool ipv6 = std::string_view(address).find(':') != std::string_view::npos;
        socket_ = socket(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM, IPPROTO_TCP);
        require(socket_ != invalid_socket, "could not open socket");
        if (ipv6) {
            sockaddr_in6 target{};
            target.sin6_family = AF_INET6;
            target.sin6_port = htons(port);
            require(inet_pton(AF_INET6, address, &target.sin6_addr) == 1, "invalid IPv6 test address");
            require(connect(socket_, reinterpret_cast<const sockaddr *>(&target), sizeof(target)) == 0, "IPv6 connect failed");
        } else {
            sockaddr_in target{};
            target.sin_family = AF_INET;
            require(inet_pton(AF_INET, address, &target.sin_addr) == 1, "invalid test address");
            target.sin_port = htons(port);
            require(connect(socket_, reinterpret_cast<const sockaddr *>(&target), sizeof(target)) == 0,
                    "could not connect to loopback");
        }
        require(socket_ <= static_cast<SocketHandle>(std::numeric_limits<int>::max()), "invalid TLS socket");
        return static_cast<int>(socket_);
    }

private:
    SocketHandle socket_ = invalid_socket;
};

struct ReceivedFrame {
    std::uint16_t kind;
    std::string payload;
};

class Client {
public:
    Client(const char *ca_file, std::uint16_t port, const char *address, std::string_view protocol, const char *cert, const char *key) {
        require(context_ != nullptr, "could not create client TLS context");
        require(SSL_CTX_load_verify_locations(context_.get(), ca_file, nullptr) == 1, "could not load test CA");
        if (cert) {
            require(SSL_CTX_use_certificate_chain_file(context_.get(), cert) == 1, "invalid client certificate");
            require(SSL_CTX_use_PrivateKey_file(context_.get(), key, SSL_FILETYPE_PEM) == 1, "invalid client key");
        }
        SSL_CTX_set_verify(context_.get(), SSL_VERIFY_PEER, nullptr);
        require(SSL_CTX_set_min_proto_version(context_.get(), TLS1_3_VERSION) == 1, "could not require TLS 1.3");
        tls_.reset(SSL_new(context_.get()));
        require(tls_ != nullptr, "could not create client TLS session");
        require(X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(tls_.get()), address) == 1,
                "could not set expected peer IP");
        std::string alpn(1, static_cast<char>(protocol.size()));
        alpn += protocol;
        require(SSL_set_alpn_protos(tls_.get(), reinterpret_cast<const unsigned char *>(alpn.data()),
                                   static_cast<unsigned>(alpn.size())) == 0, "could not offer D5 protocol");
        require(SSL_set_fd(tls_.get(), socket_.connect_to(port, address)) == 1 && SSL_connect(tls_.get()) == 1,
                "TLS authentication or connection failed");
        const unsigned char *selected = nullptr;
        unsigned int size = 0;
        SSL_get0_alpn_selected(tls_.get(), &selected, &size);
        require(selected != nullptr && std::string_view(reinterpret_cast<const char *>(selected), size) == protocol,
                "server did not select D5 protocol");
    }

    std::vector<std::uint8_t> channel_binding() {
        std::vector<std::uint8_t> binding(32U);
        constexpr std::string_view label = "EXPORTER-Channel-Binding";
        require(SSL_export_keying_material(tls_.get(), binding.data(), binding.size(), label.data(),
                                           label.size(), nullptr, 0, 1) == 1, "TLS channel binding unavailable");
        return binding;
    }

    void send(std::uint16_t type, std::string_view body) {
        std::array<std::uint8_t, UGARIT_WIRE_HEADER_BYTES> header{};
        const ugarit_wire_header_t value{wire_version, type, static_cast<std::uint32_t>(body.size())};
        require(ugarit_wire_encode_header(&value, header.data()) == UGARIT_OK, "could not encode header");
        write(std::as_bytes(std::span(header)));
        write(std::as_bytes(std::span(body)));
    }

    ReceivedFrame receive() {
        std::array<std::uint8_t, UGARIT_WIRE_HEADER_BYTES> header{};
        read(std::as_writable_bytes(std::span(header)));
        ugarit_wire_header_t value{};
        require(ugarit_wire_decode_header(header.data(), &value) == UGARIT_OK &&
                value.version_flags == wire_version && value.payload_len <= 16U * 1024U * 1024U, "invalid response frame");
        std::string payload(value.payload_len, '\0');
        read(std::as_writable_bytes(std::span(payload)));
        return {value.msg_type, std::move(payload)};
    }

    bool closed() const {
        char byte = 0;
        std::size_t count = 0;
        return SSL_read_ex(tls_.get(), &byte, 1, &count) != 1;
    }

private:
    void write(std::span<const std::byte> bytes) {
        while (!bytes.empty()) {
            std::size_t count = 0;
            require(SSL_write_ex(tls_.get(), bytes.data(), bytes.size(), &count) == 1 && count != 0,
                    "TLS write failed");
            bytes = bytes.subspan(count);
        }
    }

    void read(std::span<std::byte> bytes) {
        while (!bytes.empty()) {
            std::size_t count = 0;
            require(SSL_read_ex(tls_.get(), bytes.data(), bytes.size(), &count) == 1 && count != 0,
                    "TLS read failed");
            bytes = bytes.subspan(count);
        }
    }

    ClientSocket socket_;
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context_{SSL_CTX_new(TLS_client_method()), SSL_CTX_free};
    std::unique_ptr<SSL, decltype(&SSL_free)> tls_{nullptr, SSL_free};
};

bool is_error_frame(const ReceivedFrame &frame, std::uint32_t expected_code) {
    if (frame.kind != UGARIT_WIRE_MSG_ERROR || frame.payload.size() < 8U) return false;
    const auto u32 = [&](std::size_t off) -> std::uint32_t {
        return (static_cast<std::uint32_t>(static_cast<unsigned char>(frame.payload[off])) << 24U) |
               (static_cast<std::uint32_t>(static_cast<unsigned char>(frame.payload[off + 1U])) << 16U) |
               (static_cast<std::uint32_t>(static_cast<unsigned char>(frame.payload[off + 2U])) << 8U) |
               static_cast<std::uint32_t>(static_cast<unsigned char>(frame.payload[off + 3U]));
    };
    if (u32(0) != expected_code || u32(4) != 0U) return false;
    if (frame.payload.size() == 8U) return true;
    if (frame.payload.size() < 12U) return false;
    return 12U + static_cast<std::size_t>(u32(8)) == frame.payload.size();
}

bool permission_denied(const ReceivedFrame &frame) {
    return is_error_frame(frame, 6U);
}

void check_account(Client &client, std::string_view mode, std::string password) {
    auto binding = client.channel_binding();
    if (mode == "wrong-binding") binding.front() ^= 1U;
    const bool plus = mode != "non-plus";
    fw::ScramClientSession scram(mode == "unknown" ? "unknown" : "employee",
                                std::move(password), std::move(binding), plus);
    std::string first;
    require(scram.start(&first).ok(), "could not start SCRAM");
    client.send(UGARIT_WIRE_MSG_AUTH_CLIENT_FIRST, first);
    const auto challenge = client.receive();
    if (!plus) {
        require(permission_denied(challenge), "server accepted a SCRAM downgrade");
        return;
    }
    require(challenge.kind == UGARIT_WIRE_MSG_AUTH_SERVER_FIRST, "expected SCRAM server-first");
    std::string proof;
    require(scram.process_server_first(challenge.payload, &proof).ok(), "invalid SCRAM server-first");
    if (mode == "stale") {
        std::cout << "proof ready" << std::endl;
        std::string proceed;
        require(static_cast<bool>(std::getline(std::cin, proceed)) && proceed == "continue",
                "expected fixture continuation");
    }
    client.send(UGARIT_WIRE_MSG_AUTH_CLIENT_FINAL, proof);
    const auto confirmation = client.receive();
    if (mode != "reader") {
        require(permission_denied(confirmation), "server accepted an invalid SCRAM proof");
        return;
    }
    require(confirmation.kind == UGARIT_WIRE_MSG_AUTH_SERVER_FINAL &&
            scram.verify_server_final(confirmation.payload).ok(), "server did not authenticate itself");
    std::cout << "authenticated" << std::endl;
    std::string input;
    while (std::getline(std::cin, input)) {
        if (input == "close") {
            require(client.closed(), "server kept the connection open");
            return;
        }
        client.send(UGARIT_WIRE_MSG_QUERY, input);
        auto result = client.receive();
        if (permission_denied(result)) {
            std::cout << "denied" << std::endl;
        } else if (is_error_frame(result, 10U)) {
            std::cout << "result limit" << std::endl;
        } else if (result.kind == UGARIT_WIRE_MSG_RESULT && input == "SELECT note FROM statements") {
            require(result.payload.size() > 1024U * 1024U, "expected a multi-megabyte query result");
            std::cout << "large result" << std::endl;
        } else {
            require(result.kind == UGARIT_WIRE_MSG_RESULT && result.payload.size() == 33 &&
                    result.payload.back() == 42, "query did not return the seeded account");
            std::cout << "42" << std::endl;
        }
    }
}

} // namespace

int main(int argc, char **argv) {
    try {
        require(argc == 4 || argc == 5 || argc == 7, "expected test CA, port, mode and optional deployment IP");
        const auto port = std::stoul(argv[2]);
        require(port > 0 && port <= std::numeric_limits<std::uint16_t>::max(), "invalid test port");
        std::string password;
        require(static_cast<bool>(std::getline(std::cin, password)), "missing fixture password");
        Client client(argv[1], static_cast<std::uint16_t>(port),
                      argc >= 5 ? argv[4] : "127.0.0.1", argc >= 5 ? "ugarit-dbms-v1" : "ugarit-d5-local",
                      argc == 7 ? argv[5] : nullptr, argc == 7 ? argv[6] : nullptr);
        check_account(client, argv[3], std::move(password));
    } catch (const std::exception &error) {
        std::cerr << "D5 client fixture: " << error.what() << '\n';
        return EXIT_FAILURE;
    }
}
