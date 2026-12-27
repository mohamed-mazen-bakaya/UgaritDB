#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <wincrypt.h>
#else
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "network.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <vector>

namespace ugarit::dbms::net {

using framework::Status;
using Clock = std::chrono::steady_clock;

namespace {

#ifdef _WIN32
using Socket = SOCKET;
constexpr Socket no_socket = INVALID_SOCKET;
void close_socket(Socket socket) { closesocket(socket); }
bool would_block() { return WSAGetLastError() == WSAEWOULDBLOCK; }
struct Sockets {
    Sockets() { WSADATA data{}; (void)WSAStartup(MAKEWORD(2, 2), &data); }
    ~Sockets() { WSACleanup(); }
};
#else
using Socket = int;
constexpr Socket no_socket = -1;
void close_socket(Socket socket) { ::close(socket); }
bool would_block() { return errno == EINPROGRESS || errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR; }
struct Sockets {};
#endif

// Around writes. When the other side has closed the connection, other systems than Windows send a signal that would end
// the program. OpenSSL also needs a queue without errors of earlier work to tell what has happened.
struct Quiet {
#ifdef _WIN32
    Quiet() { ERR_clear_error(); }
#else
    Quiet() {
        ERR_clear_error();
        sigemptyset(&pipe);
        sigaddset(&pipe, SIGPIPE);
        (void)pthread_sigmask(SIG_BLOCK, &pipe, &before);
        waited = waits();
    }
    ~Quiet() {
        const int code = errno;
        int ignored = 0;
        if (!waited && waits()) (void)sigwait(&pipe, &ignored);
        (void)pthread_sigmask(SIG_SETMASK, &before, nullptr);
        errno = code;
    }
    static bool waits() {
        sigset_t now;
        sigemptyset(&now);
        return sigpending(&now) == 0 && sigismember(&now, SIGPIPE) == 1;
    }
    sigset_t pipe{}, before{};
    bool waited = false;
#endif
    Quiet(const Quiet &) = delete;
    Quiet &operator=(const Quiet &) = delete;
};

// Waiting never blocks, and small messages leave at once.
bool prepare(Socket socket) {
    const int on = 1;
    const auto *value = reinterpret_cast<const char *>(&on);
    (void)setsockopt(socket, IPPROTO_TCP, TCP_NODELAY, value, sizeof(on));
    (void)setsockopt(socket, SOL_SOCKET, SO_KEEPALIVE, value, sizeof(on));
#ifdef _WIN32
    u_long yes = 1;
    return ioctlsocket(socket, FIONBIO, &yes) == 0;
#else
    return fcntl(socket, F_SETFL, fcntl(socket, F_GETFL) | O_NONBLOCK) == 0 && fcntl(socket, F_SETFD, FD_CLOEXEC) == 0;
#endif
}

constexpr std::string_view psk_name = "ugarit-cluster";

SSL_SESSION *key_session(SSL *ssl) {
    const auto *key = static_cast<const SharedKey *>(SSL_get_app_data(ssl));
    constexpr unsigned char suite[] = {0x13, 0x02}; // TLS_AES_256_GCM_SHA384
    const auto *cipher = SSL_CIPHER_find(ssl, suite);
    auto *session = SSL_SESSION_new();
    if (session != nullptr && cipher != nullptr && SSL_SESSION_set1_master_key(session, key->data(), key->size()) == 1 &&
        SSL_SESSION_set_cipher(session, cipher) == 1 && SSL_SESSION_set_protocol_version(session, TLS1_3_VERSION) == 1) return session;
    SSL_SESSION_free(session);
    return nullptr;
}

int give_key(SSL *ssl, const EVP_MD *digest, const unsigned char **id, std::size_t *length, SSL_SESSION **session) {
    *session = nullptr;
    if (digest != nullptr && EVP_MD_get_type(digest) != NID_sha384) return 1;
    *session = key_session(ssl);
    *id = reinterpret_cast<const unsigned char *>(psk_name.data());
    *length = psk_name.size();
    return *session != nullptr ? 1 : 0;
}

int find_key(SSL *ssl, const unsigned char *id, std::size_t length, SSL_SESSION **session) {
    *session = std::string_view(reinterpret_cast<const char *>(id), length) == psk_name ? key_session(ssl) : nullptr;
    return 1;
}

} // namespace

bool printable(std::string_view text) {
    return std::all_of(text.begin(), text.end(), [](char c) { return c > ' ' && c < 0x7F; });
}

// host, host:port or [ipv6]:port, and a path
bool parse_address(std::string_view text, const char *port, Address &out) {
    const auto slash = std::min(text.find_first_of("/?"), text.size());
    auto host = text.substr(0, slash);
    out.path = text.substr(slash);
    if (!out.path.starts_with('/')) out.path.insert(0, "/");
    out.port = port;
    const auto end = host.starts_with('[') ? host.find(']') : std::string_view::npos;
    const auto colon = host.find(':', end == std::string_view::npos ? 0U : end);
    if (colon != std::string_view::npos) {
        out.port = host.substr(colon + 1U);
        host = host.substr(0, colon);
    }
    if (host.starts_with('[')) {
        if (!host.ends_with(']')) return false;
        host = host.substr(1U, host.size() - 2U);
    }
    out.host = host;
    unsigned number = 0;
    const auto read = std::from_chars(out.port.data(), out.port.data() + out.port.size(), number);
    return !out.host.empty() && printable(out.host) && out.host.find('@') == std::string::npos && printable(out.path) && read.ec == std::errc{} &&
           read.ptr == out.port.data() + out.port.size() && number > 0U && number < 65536U;
}

struct Connection::State {
    bool wait(bool write) const {
        while (true) {
            const auto left = std::chrono::ceil<std::chrono::milliseconds>(until - Clock::now()).count();
            if (left <= 0) return false;
            if (interrupted && !(problem = interrupted()).ok()) return false;
            if (ready(write, static_cast<int>(interrupted ? std::min<long long>(left, 200) : left))) return true;
        }
    }
    bool ready(bool write, int milliseconds) const {
#ifdef _WIN32
        WSAPOLLFD entry{socket, static_cast<SHORT>(write ? POLLOUT : POLLIN), 0};
        return WSAPoll(&entry, 1, milliseconds) > 0;
#else
        pollfd entry{socket, static_cast<short>(write ? POLLOUT : POLLIN), 0};
        const auto count = ::poll(&entry, 1, milliseconds);
        return count > 0 || (count < 0 && errno == EINTR);
#endif
    }
    bool again(int result) const {
        const auto reason = SSL_get_error(ssl, result);
        return (reason == SSL_ERROR_WANT_READ && wait(false)) || (reason == SSL_ERROR_WANT_WRITE && wait(true));
    }

    [[no_unique_address]] Sockets sockets{};
    std::string name;
    std::function<Status()> interrupted;
    mutable Status problem{}; // Why waiting ended early
    Clock::time_point until;
    Socket socket = no_socket;
    SSL_CTX *context = nullptr;
    SSL *ssl = nullptr;
    std::string received;

    Status more() { // Reads what is there, at least one byte
        std::array<char, 16384> part{};
        std::size_t count = 0;
        while (count == 0U) {
            if (ssl != nullptr) {
                const auto result = [&] {
                    const Quiet quiet;
                    return SSL_read_ex(ssl, part.data(), part.size(), &count);
                }();
                if (result != 1 && !again(result)) return Status::Error(UGARIT_ERR_IO, framework::StatusDetail::NONE, "");
            } else {
                const auto result = ::recv(socket, part.data(), part.size(), 0);
                if (result == 0 || (result < 0 && (!would_block() || !wait(false)))) return Status::Error(UGARIT_ERR_IO, framework::StatusDetail::NONE, "");
                count = result > 0 ? static_cast<std::size_t>(result) : 0U;
            }
        }
        received.append(part.data(), count);
        return Status::Ok();
    }
};

Connection::Connection(std::string name, std::chrono::milliseconds limit, std::function<Status()> interrupted) : state_(std::make_unique<State>()) {
    state_->name = std::move(name);
    state_->interrupted = std::move(interrupted);
    state_->until = Clock::now() + limit;
}

Connection::~Connection() {
    if (state_->ssl != nullptr) SSL_free(state_->ssl);
    if (state_->context != nullptr) SSL_CTX_free(state_->context);
    if (state_->socket != no_socket) close_socket(state_->socket);
}

void Connection::extend(std::chrono::milliseconds limit) { state_->until = Clock::now() + limit; }
bool Connection::nothing_waits() const { return state_->received.empty(); }
Status Connection::failed(const std::string &why) const {
    if (!state_->problem.ok()) return state_->problem;
    return Status::Error(UGARIT_ERR_IO, framework::StatusDetail::NONE, state_->name + ": " + why);
}

Status Connection::connect(const Address &address) {
    auto &s = *state_;
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo *found = nullptr;
    if (getaddrinfo(address.host.c_str(), address.port.c_str(), &hints, &found) != 0) return failed("has no known address");
    const std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> owner(found, &freeaddrinfo);
    for (const auto *one = found; one != nullptr; one = one->ai_next) {
        if (s.socket != no_socket) close_socket(s.socket);
        s.socket = ::socket(one->ai_family, one->ai_socktype, one->ai_protocol);
        if (s.socket == no_socket) continue;
#ifdef _WIN32
        const auto size = static_cast<int>(one->ai_addrlen);
#else
        const auto size = one->ai_addrlen;
#endif
        if (!prepare(s.socket)) continue;
        if (::connect(s.socket, one->ai_addr, size) == 0) return Status::Ok();
        if (!would_block() || !s.wait(true)) continue;
        int problem = 0;
        socklen_t length = sizeof(problem);
        if (getsockopt(s.socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&problem), &length) == 0 && problem == 0) return Status::Ok();
    }
    return failed("cannot be reached");
}

Status Connection::secure(const std::string &host, const std::string &ca_file) {
    auto &s = *state_;
    s.context = SSL_CTX_new(TLS_client_method());
    if (s.context == nullptr || SSL_CTX_set_min_proto_version(s.context, TLS1_2_VERSION) != 1) return failed("TLS cannot start");
    if (!ca_file.empty()) {
        if (SSL_CTX_load_verify_locations(s.context, ca_file.c_str(), nullptr) != 1) return failed("the file with trusted certificates cannot be read");
    } else {
        (void)SSL_CTX_set_default_verify_paths(s.context);
#ifdef _WIN32
        if (const auto store = CertOpenSystemStoreW(0, L"ROOT")) {
            const CERT_CONTEXT *one = nullptr;
            while ((one = CertEnumCertificatesInStore(store, one)) != nullptr) {
                const auto *bytes = one->pbCertEncoded;
                if (auto *certificate = d2i_X509(nullptr, &bytes, static_cast<long>(one->cbCertEncoded))) {
                    (void)X509_STORE_add_cert(SSL_CTX_get_cert_store(s.context), certificate);
                    X509_free(certificate);
                }
            }
            CertCloseStore(store, 0);
        }
#endif
    }
    SSL_CTX_set_verify(s.context, SSL_VERIFY_PEER, nullptr);
    s.ssl = SSL_new(s.context);
    if (s.ssl == nullptr || SSL_set_fd(s.ssl, static_cast<int>(s.socket)) != 1) return failed("TLS cannot start");
    // The certificate must be for this address or this name.
    if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(s.ssl), host.c_str()) != 1 &&
        (X509_VERIFY_PARAM_set1_host(SSL_get0_param(s.ssl), host.c_str(), 0) != 1 || SSL_set_tlsext_host_name(s.ssl, host.c_str()) != 1)) return failed("TLS cannot start");
    while (true) {
        const auto result = [&] {
            const Quiet quiet;
            return SSL_connect(s.ssl);
        }();
        if (result == 1) return Status::Ok();
        if (s.again(result)) continue;
        const auto reason = SSL_get_verify_result(s.ssl);
        return failed(reason == X509_V_OK ? "TLS failed" : std::string("its certificate is not trusted: ") + X509_verify_cert_error_string(reason));
    }
}

Status Connection::secure_with_key(const SharedKey &key, bool server) {
    auto &s = *state_;
    s.context = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    if (s.context == nullptr || SSL_CTX_set_min_proto_version(s.context, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_ciphersuites(s.context, "TLS_AES_256_GCM_SHA384") != 1 || SSL_CTX_set_num_tickets(s.context, 0) != 1) return failed("TLS cannot start");
    // Without the key there is nothing that either side would trust.
    SSL_CTX_set_verify(s.context, SSL_VERIFY_PEER, nullptr);
    // OpenSSL 3 needs this name, but only on the side of the server.
    if (server && SSL_CTX_set_session_id_context(s.context, reinterpret_cast<const unsigned char *>(psk_name.data()), static_cast<unsigned>(psk_name.size())) != 1) return failed("TLS cannot start");
    if (server) SSL_CTX_set_psk_find_session_callback(s.context, find_key);
    else SSL_CTX_set_psk_use_session_callback(s.context, give_key);
    s.ssl = SSL_new(s.context);
    if (s.ssl == nullptr || SSL_set_fd(s.ssl, static_cast<int>(s.socket)) != 1) return failed("TLS cannot start");
    auto secret = key;
    SSL_set_app_data(s.ssl, &secret);
    int result = 0;
    do {
        const Quiet quiet;
        result = server ? SSL_accept(s.ssl) : SSL_connect(s.ssl);
    } while (result != 1 && s.again(result));
    SSL_set_app_data(s.ssl, nullptr);
    OPENSSL_cleanse(secret.data(), secret.size());
    if (result == 1 && SSL_session_reused(s.ssl) == 1) return Status::Ok();
    return failed(Clock::now() >= s.until ? "does not answer" : "does not have the same key");
}

bool Connection::wait_for_bytes(std::chrono::milliseconds limit) const {
    const auto &s = *state_;
    return !s.received.empty() || (s.ssl != nullptr && SSL_pending(s.ssl) > 0) || s.ready(false, static_cast<int>(limit.count()));
}

Status Connection::send(std::string_view text) {
    auto &s = *state_;
    while (!text.empty()) {
        std::size_t count = 0;
        if (s.ssl != nullptr) {
            const auto result = [&] {
                const Quiet quiet;
                return SSL_write_ex(s.ssl, text.data(), text.size(), &count);
            }();
            if (result != 1 && !s.again(result)) return failed("does not take the message");
        } else {
#ifdef _WIN32
            const auto result = ::send(s.socket, text.data(), static_cast<int>(text.size()), 0);
#else
            const auto result = [&] {
                const Quiet quiet;
                return ::send(s.socket, text.data(), text.size(), 0);
            }();
#endif
            if (result < 0 && (!would_block() || !s.wait(true))) return failed("does not take the message");
            count = result > 0 ? static_cast<std::size_t>(result) : 0U;
        }
        text.remove_prefix(count);
    }
    return Status::Ok();
}

Status Connection::receive_line(std::string &line) {
    auto &s = *state_;
    while (true) {
        if (const auto end = s.received.find('\n'); end != std::string::npos) {
            line = s.received.substr(0, end);
            s.received.erase(0, end + 1U);
            while (line.ends_with('\r')) line.pop_back();
            return Status::Ok();
        }
        if (s.received.size() > 8192U) return failed("sends an answer that is too long");
        if (!s.more().ok()) return failed("does not answer");
    }
}

Status Connection::receive(std::size_t count, std::string &bytes) {
    auto &s = *state_;
    while (s.received.size() < count) {
        if (!s.more().ok()) return failed("does not answer");
    }
    if (s.received.size() == count) {
        bytes = std::move(s.received);
        s.received.clear();
        return Status::Ok();
    }
    bytes.assign(s.received, 0, count);
    s.received.erase(0, count);
    return Status::Ok();
}

struct Listener::State {
    [[no_unique_address]] Sockets sockets{};
    std::vector<Socket> open;
};

Listener::Listener() : state_(std::make_unique<State>()) {}
Listener::~Listener() {
    for (const auto socket : state_->open) close_socket(socket);
}

Status Listener::open(const Address &address) {
    const auto failed = [&](const std::string &why) {
        return Status::Error(UGARIT_ERR_IO, framework::StatusDetail::NONE, address.host + ":" + address.port + ": " + why);
    };
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    addrinfo *found = nullptr;
    if (getaddrinfo(address.host.c_str(), address.port.c_str(), &hints, &found) != 0) return failed("is not an address of this computer");
    const std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> owner(found, &freeaddrinfo);
    for (const auto *one = found; one != nullptr; one = one->ai_next) {
        const auto socket = ::socket(one->ai_family, one->ai_socktype, one->ai_protocol);
        if (socket == no_socket) continue;
        const int on = 1;
#ifdef _WIN32
        // Or another program could take the same port.
        (void)setsockopt(socket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char *>(&on), sizeof(on));
        const auto size = static_cast<int>(one->ai_addrlen);
#else
        (void)setsockopt(socket, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
        if (one->ai_family == AF_INET6) (void)setsockopt(socket, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on));
        const auto size = one->ai_addrlen;
#endif
        if (prepare(socket) && ::bind(socket, one->ai_addr, size) == 0 && ::listen(socket, 64) == 0) state_->open.push_back(socket);
        else close_socket(socket);
    }
    return state_->open.empty() ? failed("cannot be opened. Another program may use this port") : Status::Ok();
}

std::unique_ptr<Connection> Listener::accept(std::chrono::milliseconds wait, std::chrono::milliseconds limit, std::function<Status()> interrupted) {
#ifdef _WIN32
    std::vector<WSAPOLLFD> entries;
    for (const auto socket : state_->open) entries.push_back({socket, POLLIN, 0});
    if (WSAPoll(entries.data(), static_cast<ULONG>(entries.size()), static_cast<int>(wait.count())) <= 0) return nullptr;
#else
    std::vector<pollfd> entries;
    for (const auto socket : state_->open) entries.push_back({socket, POLLIN, 0});
    if (::poll(entries.data(), static_cast<nfds_t>(entries.size()), static_cast<int>(wait.count())) <= 0) return nullptr;
#endif
    for (const auto &entry : entries) {
        if ((entry.revents & POLLIN) == 0) continue;
        const auto socket = ::accept(entry.fd, nullptr, nullptr);
        if (socket == no_socket) continue;
        auto out = std::make_unique<Connection>("The other server", limit, std::move(interrupted));
        out->state_->socket = socket;
        return prepare(socket) ? std::move(out) : nullptr;
    }
    return nullptr;
}

} // namespace ugarit::dbms::net
