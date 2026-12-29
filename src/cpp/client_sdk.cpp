#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "ugarit/libugarit.h"
#include "ugarit/framework/auth.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/filesystem.hpp"
#include "ugarit/framework/wire_frame.h"

#include "password_rules.hpp"
#include "ugarit/framework/scram.hpp"
#include "wire_messages.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <charconv>
#include <chrono>
#include <cstring>
#include <fstream>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

constexpr std::uint16_t kWireVersion = UGARIT_WIRE_PROTOCOL_V1 << 8U;
constexpr std::uint32_t kDefaultTimeoutMs = 30000U;
constexpr std::uint32_t kDefaultMaxPayload = 16U * 1024U * 1024U;
constexpr std::uint32_t kDefaultScramMaxIter = ugarit::framework::UGARIT_SCRAM_CLIENT_MAX_ITERATIONS;
constexpr std::string_view kDefaultAlpn = "ugarit-dbms-v1";

#ifdef _WIN32
using NativeSocket = SOCKET;
constexpr NativeSocket kInvalidSocket = INVALID_SOCKET;

struct SocketRuntime {
    bool ready = false;
    SocketRuntime() noexcept {
        WSADATA data{};
        ready = (WSAStartup(MAKEWORD(2, 2), &data) == 0);
    }
    ~SocketRuntime() {
        if (ready) WSACleanup();
    }
};

bool make_nonblocking(NativeSocket sock) noexcept {
    u_long enabled = 1;
    return ioctlsocket(sock, FIONBIO, &enabled) == 0;
}
#else
using NativeSocket = int;
constexpr NativeSocket kInvalidSocket = -1;

struct SocketRuntime {
    bool ready = true;
};

bool make_nonblocking(NativeSocket sock) noexcept {
    const int flags = fcntl(sock, F_GETFL);
    return flags >= 0 &&
           fcntl(sock, F_SETFL, flags | O_NONBLOCK) == 0 &&
           fcntl(sock, F_SETFD, FD_CLOEXEC) == 0;
}
#endif

class SocketGuard {
public:
    SocketGuard() noexcept = default;
    explicit SocketGuard(NativeSocket s) noexcept : sock_(s) {}
    ~SocketGuard() { reset(); }
    SocketGuard(const SocketGuard &) = delete;
    SocketGuard &operator=(const SocketGuard &) = delete;

    void reset(NativeSocket s = kInvalidSocket) noexcept {
        if (sock_ != kInvalidSocket) {
#ifdef _WIN32
            closesocket(sock_);
#else
            close(sock_);
#endif
        }
        sock_ = s;
    }

    NativeSocket get() const noexcept { return sock_; }
    NativeSocket release() noexcept {
        NativeSocket tmp = sock_;
        sock_ = kInvalidSocket;
        return tmp;
    }
    bool valid() const noexcept { return sock_ != kInvalidSocket; }

private:
    NativeSocket sock_ = kInvalidSocket;
};

bool wait_for_socket(NativeSocket sock, bool write, Clock::time_point deadline) noexcept {
    while (Clock::now() < deadline) {
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
        if (remaining.count() <= 0) return false;
#ifdef _WIN32
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(sock, &fds);
        const long ms = static_cast<long>(std::min<long long>(remaining.count(), 100LL));
        timeval tv{0, ms * 1000L};
        fd_set failed = fds; // Where Windows shows that nobody listens there
        const int rc = select(0, write ? nullptr : &fds, write ? &fds : nullptr, write ? &failed : nullptr, &tv);
        if (rc < 0 && WSAGetLastError() != WSAEINTR) return false;
#else
        const int ms = static_cast<int>(std::min<long long>(remaining.count(), 100LL));
        pollfd entry{sock, static_cast<short>(write ? POLLOUT : POLLIN), 0};
        const int rc = poll(&entry, 1, ms);
        if (rc < 0 && errno != EINTR) return false;
#endif
        if (rc > 0) return true;
    }
    return false;
}

bool load_private_key_bio(SSL_CTX *ctx, const char *path) {
    struct Buf {
        std::vector<char> bytes;
        ~Buf() {
            if (!bytes.empty()) ugarit_crypto_cleanse(bytes.data(), bytes.size());
        }
    } buf;
#ifdef _WIN32
    std::ifstream in(ugarit::framework::path_of(path), std::ios::binary | std::ios::ate);
    if (!in) return false;
    const auto sz = in.tellg();
    if (sz <= 0 || sz > 65536) return false;
    buf.bytes.resize(static_cast<std::size_t>(sz));
    in.seekg(0);
    if (!in.read(buf.bytes.data(), sz)) return false;
#else
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 65536) {
        ::close(fd);
        return false;
    }
    buf.bytes.resize(static_cast<std::size_t>(st.st_size));
    std::size_t total = 0;
    while (total < buf.bytes.size()) {
        const ssize_t n = ::read(fd, buf.bytes.data() + total, buf.bytes.size() - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            return false;
        }
        if (n == 0) {
            ::close(fd);
            return false;
        }
        total += static_cast<std::size_t>(n);
    }
    ::close(fd);
#endif
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(
        BIO_new_mem_buf(buf.bytes.data(), static_cast<int>(buf.bytes.size())), BIO_free);
    if (!bio) return false;
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        PEM_read_bio_PrivateKey(bio.get(), nullptr, [](char *, int, int, void *) { return 0; }, nullptr),
        EVP_PKEY_free);
    return key && SSL_CTX_use_PrivateKey(ctx, key.get()) == 1 && SSL_CTX_check_private_key(ctx) == 1;
}

bool read_u64_be(std::span<const std::uint8_t> buf, std::size_t &pos, std::uint64_t &out) noexcept {
    if (buf.size() - pos < 8U) return false;
    std::uint64_t v = 0;
    for (unsigned i = 0; i < 8U; ++i) {
        v = (v << 8U) | buf[pos++];
    }
    out = v;
    return true;
}

bool read_u32_be(std::span<const std::uint8_t> buf, std::size_t &pos, std::uint32_t &out) noexcept {
    if (buf.size() - pos < 4U) return false;
    std::uint32_t v = 0;
    for (unsigned i = 0; i < 4U; ++i) {
        v = (v << 8U) | buf[pos++];
    }
    out = v;
    return true;
}

struct ResultColumn {
    std::string name;
    std::uint8_t type = 0;
    std::uint8_t flags = 0;
};

using CellValue = std::variant<std::monostate, bool, std::int64_t, double, std::string>;

} // namespace

struct ugarit_result {
    std::uint64_t affected_rows = 0;
    std::vector<ResultColumn> columns;
    std::vector<std::vector<CellValue>> rows;
};

struct ugarit_client {
    SocketRuntime runtime;
    SocketGuard sock;
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx{nullptr, SSL_CTX_free};
    std::unique_ptr<SSL, decltype(&SSL_free)> tls{nullptr, SSL_free};
    std::chrono::milliseconds io_timeout{kDefaultTimeoutMs};
    std::uint32_t max_payload = kDefaultMaxPayload;
    bool broken = false;
    std::string host;
    std::uint16_t port = 0;
    bool wants_main = false;
    ugarit_status_t last_status = UGARIT_OK;
    std::uint32_t last_detail = 0;
    std::string last_message;

    enum class Statement : std::uint8_t { None, Running, Cancel, CancelSent };
    std::atomic<Statement> statement{Statement::None};

    // Waits for the socket. While a statement runs, this thread also sends the
    // cancel that another thread asks for, because TLS allows only one of them.
    bool wait(bool write, Clock::time_point deadline) {
        constexpr auto slice = std::chrono::milliseconds(50);
        while (Clock::now() < deadline) {
            auto expected = Statement::Cancel;
            if (!write && statement.compare_exchange_strong(expected, Statement::CancelSent) &&
                !send_frame(ugarit::dbms::wire_cancel, {})) {
                return false;
            }
            const auto until = std::min(deadline, Clock::now() + slice);
            if (wait_for_socket(sock.get(), write, until)) return true;
            if (Clock::now() < until) return false; // Not a timeout
        }
        return false;
    }

    void set_error(ugarit_status_t st, std::uint32_t detail, std::string msg) {
        last_status = st;
        last_detail = detail;
        last_message = std::move(msg);
    }

    bool perform_ssl(auto op, Clock::time_point deadline) {
        while (Clock::now() < deadline) {
            ERR_clear_error();
            const int rc = op();
            if (rc == 1) return true;
            const int err = SSL_get_error(tls.get(), rc);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) return false;
            if (!wait(err == SSL_ERROR_WANT_WRITE, deadline)) return false;
        }
        return false;
    }

    bool write_all(std::span<const std::uint8_t> data, Clock::time_point deadline) {
        while (!data.empty()) {
            std::size_t wrote = 0;
            if (!perform_ssl([&] { return SSL_write_ex(tls.get(), data.data(), data.size(), &wrote); }, deadline) ||
                wrote == 0) {
                return false;
            }
            data = data.subspan(wrote);
        }
        return true;
    }

    bool read_all(std::span<std::uint8_t> data, Clock::time_point deadline) {
        while (!data.empty()) {
            std::size_t got = 0;
            if (!perform_ssl([&] { return SSL_read_ex(tls.get(), data.data(), data.size(), &got); }, deadline) ||
                got == 0) {
                return false;
            }
            data = data.subspan(got);
        }
        return true;
    }

    bool send_frame(std::uint16_t type, std::span<const std::uint8_t> payload) {
        if (payload.size() > max_payload) return false;
        std::array<std::uint8_t, UGARIT_WIRE_HEADER_BYTES> hdr{};
        const ugarit_wire_header_t h{kWireVersion, type, static_cast<std::uint32_t>(payload.size())};
        if (ugarit_wire_encode_header(&h, hdr.data()) != UGARIT_OK) return false;
        // The header leaves with the first bytes of the payload. In a packet of
        // its own it would delay the rest until the server acknowledges it.
        const auto deadline = Clock::now() + io_timeout;
        constexpr std::size_t first_record = 16384U;
        const auto first = payload.first(std::min(payload.size(), first_record - hdr.size()));
        std::vector<std::uint8_t> record(hdr.begin(), hdr.end());
        record.insert(record.end(), first.begin(), first.end());
        const bool sent = write_all(record, deadline) && write_all(payload.subspan(first.size()), deadline);
        ugarit_crypto_cleanse(record.data(), record.size());
        return sent;
    }

    bool send_text(std::uint16_t type, std::string_view text) {
        return send_frame(type, {reinterpret_cast<const std::uint8_t *>(text.data()), text.size()});
    }

    ugarit_status_t recv_frame(std::uint16_t &out_type, std::vector<std::uint8_t> &out_payload) {
        std::array<std::uint8_t, UGARIT_WIRE_HEADER_BYTES> hdr{};
        const auto deadline = Clock::now() + io_timeout;
        if (!read_all(hdr, deadline)) {
            return UGARIT_ERR_TLS;
        }
        ugarit_wire_header_t h{};
        const ugarit_status_t dec = ugarit_wire_decode_header(hdr.data(), &h);
        if (dec != UGARIT_OK) return dec;
        if (h.version_flags != kWireVersion) return UGARIT_ERR_CORRUPTION;
        if (h.payload_len > max_payload) return UGARIT_ERR_LIMIT_EXCEEDED;
        out_payload.resize(h.payload_len);
        if (!read_all(out_payload, deadline)) {
            return UGARIT_ERR_TLS;
        }
        out_type = h.msg_type;
        return UGARIT_OK;
    }
};

namespace {

ugarit_status_t connect_socket(const char *host, std::uint16_t port, std::chrono::milliseconds timeout, SocketGuard &out_sock) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo *res = nullptr;
    const std::string port_str = std::to_string(port);
    if (getaddrinfo(host, port_str.c_str(), &hints, &res) != 0 || !res) {
        return UGARIT_ERR_IO;
    }
    std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> ai_guard(res, freeaddrinfo);

    const auto deadline = Clock::now() + timeout;
    for (addrinfo *p = res; p != nullptr; p = p->ai_next) {
        SocketGuard s(socket(p->ai_family, p->ai_socktype, p->ai_protocol));
        if (!s.valid() || !make_nonblocking(s.get())) continue;
#ifdef _WIN32
        const int rc = connect(s.get(), p->ai_addr, static_cast<int>(p->ai_addrlen));
        if (rc != 0) {
            const int err = WSAGetLastError();
            if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) continue;
            if (!wait_for_socket(s.get(), true, deadline)) continue;
            int so_err = 0;
            int slen = sizeof(so_err);
            if (getsockopt(s.get(), SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&so_err), &slen) != 0 || so_err != 0) {
                continue;
            }
        }
#else
        const int rc = connect(s.get(), p->ai_addr, p->ai_addrlen);
        if (rc != 0) {
            if (errno != EINPROGRESS) continue;
            if (!wait_for_socket(s.get(), true, deadline)) continue;
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (getsockopt(s.get(), SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
                continue;
            }
        }
#endif
        if constexpr (sizeof(NativeSocket) > sizeof(int)) {
            if (s.get() > static_cast<NativeSocket>(std::numeric_limits<int>::max())) continue;
        }
        const int no_delay = 1;
        (void)setsockopt(s.get(), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char *>(&no_delay), sizeof(no_delay));
        out_sock.reset(s.release());
        return UGARIT_OK;
    }
    return UGARIT_ERR_IO;
}

bool decode_error_frame(std::span<const std::uint8_t> payload,
                        ugarit_status_t &code,
                        std::uint32_t &detail,
                        std::string &message) {
    if (payload.size() < 8U) return false;
    std::size_t pos = 0;
    std::uint32_t c = 0;
    std::uint32_t d = 0;
    if (!read_u32_be(payload, pos, c) || !read_u32_be(payload, pos, d)) return false;
    if (c == static_cast<std::uint32_t>(UGARIT_OK) ||
        c > static_cast<std::uint32_t>(UGARIT_ERR_READ_ONLY)) {
        return false;
    }
    code = static_cast<ugarit_status_t>(c);
    detail = d;
    if (payload.size() == 8U) {
        message = "Server returned error";
        return true;
    }
    if (payload.size() < 12U) return false;
    std::uint32_t mlen = 0;
    if (!read_u32_be(payload, pos, mlen)) return false;
    if (mlen > 4096U || pos + static_cast<std::size_t>(mlen) != payload.size()) return false;
    message.clear();
    message.reserve(mlen);
    for (std::size_t i = 0; i < mlen; ++i) {
        const unsigned char uch = payload[pos + i];
        message.push_back((uch < 0x20U || uch == 0x7FU) ? ' ' : static_cast<char>(uch));
    }
    if (message.empty()) message = "Server returned error";
    return true;
}

bool decode_result_packet(std::span<const std::uint8_t> payload, ugarit_result &out) {
    std::size_t pos = 0;
    std::uint32_t num_cols = 0;
    std::uint32_t num_rows = 0;
    if (!read_u64_be(payload, pos, out.affected_rows) ||
        !read_u32_be(payload, pos, num_cols) ||
        !read_u32_be(payload, pos, num_rows)) {
        return false;
    }
    if (num_cols > 65536U || num_rows > 16777216U) return false;
    if (num_cols == 0U && num_rows > 0U) return false;
    if (num_cols > (payload.size() - pos) / 6U) return false;
    out.columns.reserve(num_cols);
    for (std::uint32_t c = 0; c < num_cols; ++c) {
        std::uint32_t nlen = 0;
        if (!read_u32_be(payload, pos, nlen) || nlen > payload.size() - pos) return false;
        ResultColumn col;
        col.name.assign(reinterpret_cast<const char *>(payload.data() + pos), nlen);
        pos += nlen;
        if (payload.size() - pos < 2U) return false;
        col.type = payload[pos++];
        if (col.type < UGARIT_COL_INT64 || col.type > UGARIT_COL_BOOL) return false;
        col.flags = payload[pos++];
        out.columns.push_back(std::move(col));
    }
    if (num_cols > 0U && num_rows > (payload.size() - pos) / num_cols) return false;
    out.rows.reserve(num_rows);
    for (std::uint32_t r = 0; r < num_rows; ++r) {
        std::vector<CellValue> row;
        row.reserve(num_cols);
        for (std::uint32_t c = 0; c < num_cols; ++c) {
            if (pos >= payload.size()) return false;
            const std::uint8_t tag = payload[pos++];
            switch (tag) {
            case UGARIT_VAL_NULL:
                row.emplace_back(std::monostate{});
                break;
            case UGARIT_VAL_BOOL:
                if (pos >= payload.size()) return false;
                row.emplace_back(payload[pos++] != 0);
                break;
            case UGARIT_VAL_INT64: {
                std::uint64_t raw = 0;
                if (!read_u64_be(payload, pos, raw)) return false;
                row.emplace_back(std::bit_cast<std::int64_t>(raw));
                break;
            }
            case UGARIT_VAL_DOUBLE: {
                std::uint64_t raw = 0;
                if (!read_u64_be(payload, pos, raw)) return false;
                row.emplace_back(std::bit_cast<double>(raw));
                break;
            }
            case UGARIT_VAL_TEXT: {
                std::uint32_t tlen = 0;
                if (!read_u32_be(payload, pos, tlen) || tlen > payload.size() - pos) return false;
                row.emplace_back(std::string(reinterpret_cast<const char *>(payload.data() + pos), tlen));
                pos += tlen;
                break;
            }
            default:
                return false;
            }
        }
        out.rows.push_back(std::move(row));
    }
    return pos == payload.size();
}

struct Address {
    std::string host;
    std::uint16_t port = 0;
};

// "db1,db2:5433,[::1]:5434". An IPv6 address without brackets has no port.
bool read_addresses(std::string_view text, std::uint16_t port, std::vector<Address> &out) {
    while (true) {
        const auto comma = text.find(',');
        auto part = text.substr(0, comma);
        while (part.starts_with(' ')) part.remove_prefix(1U);
        while (part.ends_with(' ')) part.remove_suffix(1U);
        std::string_view digits;
        if (part.starts_with('[')) {
            const auto end = part.find(']');
            if (end == std::string_view::npos) return false;
            const auto rest = part.substr(end + 1U);
            if (!rest.empty() && (rest[0] != ':' || rest.size() == 1U)) return false;
            if (!rest.empty()) digits = rest.substr(1U);
            part = part.substr(1U, end - 1U);
        } else if (const auto colon = part.find(':'); colon != std::string_view::npos && part.find(':', colon + 1U) == std::string_view::npos) {
            digits = part.substr(colon + 1U);
            if (digits.empty()) return false;
            part = part.substr(0, colon);
        }
        Address address{std::string(part), port};
        if (!digits.empty()) {
            unsigned number = 0;
            const auto [end, problem] = std::from_chars(digits.data(), digits.data() + digits.size(), number);
            if (problem != std::errc{} || end != digits.data() + digits.size() || number > 65535U) return false;
            address.port = static_cast<std::uint16_t>(number);
        }
        if (address.host.empty() || address.port == 0U || out.size() == 64U) return false;
        out.push_back(std::move(address));
        if (comma == std::string_view::npos) return true;
        text.remove_prefix(comma + 1U);
    }
}

// Whether the server takes changes. A server that does not know the question has no cluster.
ugarit_status_t ask_role(ugarit_client_t *client, bool &is_main) {
    constexpr std::string_view question = "SHOW server_role";
    ugarit_result_t *answer = nullptr;
    const auto status = ugarit_client_execute(client, question.data(), question.size(), &answer);
    const std::unique_ptr<ugarit_result_t, decltype(&ugarit_result_free)> owned(answer, ugarit_result_free);
    if (client->broken) return status;
    const char *text = nullptr;
    is_main = status != UGARIT_OK || ugarit_result_get_text(answer, 0, 0, &text, nullptr) != UGARIT_OK || std::string_view(text) != "standby";
    client->set_error(UGARIT_OK, 0, {});
    return UGARIT_OK;
}

ugarit_status_t send_verifier(ugarit_client_t *client, std::string_view command, const char *username,
                              std::string_view options, const char *password) {
    namespace scram = ugarit::framework::scram;
    if (!client || !username || !password) return UGARIT_ERR_INVALID_ARG;
    const std::string_view secret(password);
    if (*username == '\0' || secret.size() < ugarit::dbms::min_password_bytes || secret.size() > ugarit::dbms::max_password_bytes) {
        client->set_error(UGARIT_ERR_INVALID_ARG, 0, "Provide a username and a password of 12 to 1024 bytes");
        return UGARIT_ERR_INVALID_ARG;
    }
    try {
        scram::Verifier verifier;
        if (ugarit_crypto_random_bytes(verifier.salt.data(), verifier.salt.size()) != UGARIT_OK ||
            !scram::derive(secret, verifier)) {
            client->set_error(UGARIT_ERR_IO, 0, "Could not derive the password verifier");
            return UGARIT_ERR_IO;
        }
        std::string sql(command);
        sql += '"';
        for (const char c : std::string_view(username)) sql.append(c == '"' ? 2U : 1U, c);
        sql += '"';
        sql += options;
        sql += " VERIFIER '" + scram::to_text(verifier) + "'";
        ugarit_result_t *result = nullptr;
        const auto status = ugarit_client_execute(client, sql.data(), sql.size(), &result);
        ugarit_result_free(result);
        ugarit_crypto_cleanse(sql.data(), sql.size());
        return status;
    } catch (const std::exception &) {
        client->set_error(UGARIT_ERR_LIMIT_EXCEEDED, 0, "Out of memory");
        return UGARIT_ERR_LIMIT_EXCEEDED;
    }
}

} // namespace

extern "C" {

uint32_t ugarit_client_abi_version(void) {
    return (static_cast<uint32_t>(UGARIT_CLIENT_ABI_VERSION_MAJOR) << 16U) |
           (static_cast<uint32_t>(UGARIT_CLIENT_ABI_VERSION_MINOR) << 8U) |
           static_cast<uint32_t>(UGARIT_CLIENT_ABI_VERSION_PATCH);
}

static ugarit_status_t connect_one(const ugarit_connect_options_t *opts, ugarit_client_t **out_client) {
    if (!opts->host || opts->host[0] == '\0' || opts->port == 0 ||
        !opts->ca_file || opts->ca_file[0] == '\0' ||
        !opts->username || opts->username[0] == '\0' ||
        !opts->password || opts->password[0] == '\0') {
        return UGARIT_ERR_INVALID_ARG;
    }
    if ((opts->client_cert_file && !opts->client_key_file) ||
        (!opts->client_cert_file && opts->client_key_file)) {
        return UGARIT_ERR_INVALID_ARG;
    }
    if (opts->max_frame_payload_bytes > kDefaultMaxPayload) {
        return UGARIT_ERR_LIMIT_EXCEEDED;
    }
    if (opts->scram_max_iterations != 0U &&
        (opts->scram_max_iterations < ugarit::framework::UGARIT_SCRAM_MIN_ITERATIONS ||
         opts->scram_max_iterations > ugarit::framework::UGARIT_SCRAM_CLIENT_MAX_ITERATIONS)) {
        return UGARIT_ERR_INVALID_ARG;
    }

    try {
#ifndef _WIN32
        static std::once_flag sigpipe_once;
        std::call_once(sigpipe_once, [] {
            struct sigaction sa{};
            sa.sa_handler = SIG_IGN;
            sigemptyset(&sa.sa_mask);
            sa.sa_flags = 0;
            (void)sigaction(SIGPIPE, &sa, nullptr);
        });
#endif
        auto client = std::make_unique<ugarit_client>();
        if (!client->runtime.ready) return UGARIT_ERR_IO;
        client->io_timeout = std::chrono::milliseconds(opts->io_timeout_ms ? opts->io_timeout_ms : kDefaultTimeoutMs);
        client->max_payload = opts->max_frame_payload_bytes ? opts->max_frame_payload_bytes : kDefaultMaxPayload;

        client->ctx.reset(SSL_CTX_new(TLS_client_method()));
        if (!client->ctx) return UGARIT_ERR_TLS;
        if (SSL_CTX_set_min_proto_version(client->ctx.get(), TLS1_3_VERSION) != 1 ||
            SSL_CTX_set_max_proto_version(client->ctx.get(), TLS1_3_VERSION) != 1 ||
            SSL_CTX_set_num_tickets(client->ctx.get(), 0) != 1) {
            return UGARIT_ERR_TLS;
        }
        SSL_CTX_set_mode(client->ctx.get(), SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
        if (SSL_CTX_load_verify_locations(client->ctx.get(), opts->ca_file, nullptr) != 1) {
            return UGARIT_ERR_INVALID_ARG;
        }
        if (opts->client_cert_file) {
            if (SSL_CTX_use_certificate_chain_file(client->ctx.get(), opts->client_cert_file) != 1 ||
                !load_private_key_bio(client->ctx.get(), opts->client_key_file)) {
                return UGARIT_ERR_TLS;
            }
        }
        SSL_CTX_set_verify(client->ctx.get(), SSL_VERIFY_PEER, nullptr);

        const ugarit_status_t sock_st = connect_socket(opts->host, opts->port, client->io_timeout, client->sock);
        if (sock_st != UGARIT_OK) return sock_st;

        client->tls.reset(SSL_new(client->ctx.get()));
        if (!client->tls) return UGARIT_ERR_TLS;

        if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(client->tls.get()), opts->host) != 1) {
            if (X509_VERIFY_PARAM_set1_host(SSL_get0_param(client->tls.get()), opts->host, std::strlen(opts->host)) != 1 ||
                SSL_set_tlsext_host_name(client->tls.get(), opts->host) != 1) {
                return UGARIT_ERR_INVALID_ARG;
            }
        }

        const std::string_view alpn = (opts->alpn_protocol && opts->alpn_protocol[0] != '\0')
                                          ? std::string_view(opts->alpn_protocol)
                                          : kDefaultAlpn;
        if (alpn.size() > 255U) return UGARIT_ERR_INVALID_ARG;
        std::string alpn_wire(1, static_cast<char>(alpn.size()));
        alpn_wire.append(alpn);
        if (SSL_set_alpn_protos(client->tls.get(),
                                reinterpret_cast<const unsigned char *>(alpn_wire.data()),
                                static_cast<unsigned>(alpn_wire.size())) != 0) {
            return UGARIT_ERR_TLS;
        }
        if (SSL_set_fd(client->tls.get(), static_cast<int>(client->sock.get())) != 1) {
            return UGARIT_ERR_TLS;
        }
        const auto hs_deadline = Clock::now() + client->io_timeout;
        if (!client->perform_ssl([&] { return SSL_connect(client->tls.get()); }, hs_deadline)) {
            return UGARIT_ERR_TLS;
        }
        const unsigned char *selected = nullptr;
        unsigned int selected_len = 0;
        SSL_get0_alpn_selected(client->tls.get(), &selected, &selected_len);
        if (!selected || std::string_view(reinterpret_cast<const char *>(selected), selected_len) != alpn) {
            return UGARIT_ERR_TLS;
        }

        std::vector<std::uint8_t> binding(32U);
        constexpr std::string_view kLabel = "EXPORTER-Channel-Binding";
        if (SSL_export_keying_material(client->tls.get(), binding.data(), binding.size(),
                                       kLabel.data(), kLabel.size(), nullptr, 0, 1) != 1) {
            return UGARIT_ERR_TLS;
        }

        const std::uint32_t max_iter = opts->scram_max_iterations ? opts->scram_max_iterations : kDefaultScramMaxIter;
        ugarit::framework::ScramClientSession scram(
            opts->username, opts->password, std::move(binding), true, max_iter);

        struct StringCleanser {
            std::string &s;
            ~StringCleanser() {
                if (!s.empty()) ugarit_crypto_cleanse(s.data(), s.size());
            }
        };

        std::string client_first;
        StringCleanser cf_clean{client_first};
        auto st = scram.start(&client_first);
        if (!st.ok()) return st.code;
        if (!client->send_text(UGARIT_WIRE_MSG_AUTH_CLIENT_FIRST, client_first)) return UGARIT_ERR_TLS;

        std::uint16_t rtype = 0;
        std::vector<std::uint8_t> payload;
        struct PayloadCleanser {
            std::vector<std::uint8_t> &buf;
            ~PayloadCleanser() {
                if (!buf.empty()) ugarit_crypto_cleanse(buf.data(), buf.size());
            }
        } cleanser{payload};

        const ugarit_status_t rx1 = client->recv_frame(rtype, payload);
        if (rx1 != UGARIT_OK) return rx1;
        if (rtype == UGARIT_WIRE_MSG_ERROR) {
            ugarit_status_t err_code = UGARIT_ERR_PERMISSION_DENIED;
            std::uint32_t err_detail = 0;
            std::string err_msg;
            (void)decode_error_frame(payload, err_code, err_detail, err_msg);
            return err_code;
        }
        if (rtype != UGARIT_WIRE_MSG_AUTH_SERVER_FIRST) return UGARIT_ERR_CORRUPTION;

        std::string server_first(reinterpret_cast<const char *>(payload.data()), payload.size());
        StringCleanser sf_clean{server_first};
        std::string client_final;
        StringCleanser cfin_clean{client_final};
        st = scram.process_server_first(server_first, &client_final);
        if (!st.ok()) return st.code;
        if (!client->send_text(UGARIT_WIRE_MSG_AUTH_CLIENT_FINAL, client_final)) return UGARIT_ERR_TLS;

        const ugarit_status_t rx2 = client->recv_frame(rtype, payload);
        if (rx2 != UGARIT_OK) return rx2;
        if (rtype == UGARIT_WIRE_MSG_ERROR) {
            ugarit_status_t err_code = UGARIT_ERR_PERMISSION_DENIED;
            std::uint32_t err_detail = 0;
            std::string err_msg;
            (void)decode_error_frame(payload, err_code, err_detail, err_msg);
            return err_code;
        }
        if (rtype != UGARIT_WIRE_MSG_AUTH_SERVER_FINAL) return UGARIT_ERR_CORRUPTION;

        std::string server_final(reinterpret_cast<const char *>(payload.data()), payload.size());
        StringCleanser sfin_clean{server_final};
        st = scram.verify_server_final(server_final);
        if (!st.ok()) return st.code;

        client->host = opts->host;
        client->port = opts->port;
        *out_client = client.release();
        return UGARIT_OK;
    } catch (const std::bad_alloc &) {
        return UGARIT_ERR_LIMIT_EXCEEDED;
    } catch (...) {
        return UGARIT_ERR_IO;
    }
}

ugarit_status_t ugarit_client_connect_target(const ugarit_connect_options_t *opts, ugarit_target_t target, ugarit_client_t **out_client) {
    if (!opts || !out_client) return UGARIT_ERR_INVALID_ARG;
    *out_client = nullptr;
    if (!opts->host || target < UGARIT_TARGET_ANY || target > UGARIT_TARGET_PREFER_STANDBY) return UGARIT_ERR_INVALID_ARG;
    try {
        std::vector<Address> servers;
        if (!read_addresses(opts->host, opts->port, servers)) return UGARIT_ERR_INVALID_ARG;
        std::shuffle(servers.begin(), servers.end(), std::mt19937(std::random_device{}()));
        using Client = std::unique_ptr<ugarit_client_t, decltype(&ugarit_client_close)>;
        const auto timeout = std::chrono::milliseconds(opts->io_timeout_ms ? opts->io_timeout_ms : kDefaultTimeoutMs);
        const auto deadline = Clock::now() + timeout;
        ugarit_status_t problem = UGARIT_ERR_IO;
        while (true) {
            bool answered = false;
            Client main(nullptr, ugarit_client_close);
            for (std::size_t i = 0; i < servers.size(); ++i) {
                // A server that does not answer leaves time for the others.
                const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()) / static_cast<int>(servers.size() - i);
                if (left.count() <= 0) break;
                auto one = *opts;
                one.host = servers[i].host.c_str();
                one.port = servers[i].port;
                one.io_timeout_ms = static_cast<std::uint32_t>(left.count());
                ugarit_client_t *raw = nullptr;
                auto status = connect_one(&one, &raw);
                Client client(raw, ugarit_client_close);
                bool is_main = true;
                if (status == UGARIT_OK && target != UGARIT_TARGET_ANY) status = ask_role(client.get(), is_main);
                if (status != UGARIT_OK) {
                    problem = status;
                    // Wrong everywhere, because all servers have the same users
                    if (status == UGARIT_ERR_INVALID_ARG || status == UGARIT_ERR_PERMISSION_DENIED) return status;
                    continue;
                }
                answered = true;
                client->io_timeout = timeout;
                client->wants_main = target == UGARIT_TARGET_MAIN;
                if (target == UGARIT_TARGET_ANY || is_main == (target == UGARIT_TARGET_MAIN)) {
                    *out_client = client.release();
                    return UGARIT_OK;
                }
                if (is_main) main = std::move(client);
            }
            if (main && target == UGARIT_TARGET_PREFER_STANDBY) {
                *out_client = main.release();
                return UGARIT_OK;
            }
            main.reset();
            constexpr auto pause = std::chrono::milliseconds(200);
            if (answered) problem = target == UGARIT_TARGET_MAIN ? UGARIT_ERR_READ_ONLY : UGARIT_ERR_NOT_FOUND;
            // One server alone stays what it is for longer than anyone waits.
            if (!answered || servers.size() == 1U || Clock::now() + pause >= deadline) return problem;
            std::this_thread::sleep_for(pause);
        }
    } catch (const std::bad_alloc &) {
        return UGARIT_ERR_LIMIT_EXCEEDED;
    } catch (...) {
        return UGARIT_ERR_IO;
    }
}

ugarit_status_t ugarit_client_connect(const ugarit_connect_options_t *opts, ugarit_client_t **out_client) {
    const bool several = opts && opts->host && std::strchr(opts->host, ',') != nullptr;
    return ugarit_client_connect_target(opts, several ? UGARIT_TARGET_MAIN : UGARIT_TARGET_ANY, out_client);
}

ugarit_status_t ugarit_client_server(const ugarit_client_t *client, const char **out_host, uint16_t *out_port) {
    if (!client) return UGARIT_ERR_INVALID_ARG;
    if (out_host) *out_host = client->host.c_str();
    if (out_port) *out_port = client->port;
    return UGARIT_OK;
}

int ugarit_client_is_open(const ugarit_client_t *client) { return client && !client->broken ? 1 : 0; }

ugarit_status_t ugarit_client_execute(
    ugarit_client_t *client,
    const char *sql,
    size_t sql_len,
    ugarit_result_t **out_result) {
    if (!client || !sql || !out_result) return UGARIT_ERR_INVALID_ARG;
    *out_result = nullptr;
    if (client->broken) {
        client->set_error(UGARIT_ERR_POISONED, 0, "Client connection is poisoned after transport error");
        return UGARIT_ERR_POISONED;
    }
    try {
        const std::size_t len = sql_len ? sql_len : std::strlen(sql);
        if (len == 0U) {
            client->set_error(UGARIT_ERR_INVALID_ARG, 0, "Invalid SQL length");
            return UGARIT_ERR_INVALID_ARG;
        }
        if (len > client->max_payload) {
            client->set_error(UGARIT_ERR_LIMIT_EXCEEDED, 0, "SQL payload exceeds max_frame_payload_bytes");
            return UGARIT_ERR_LIMIT_EXCEEDED;
        }
        struct Running {
            std::atomic<ugarit_client::Statement> &statement;
            ~Running() { statement = ugarit_client::Statement::None; }
        } const running{client->statement};
        client->statement = ugarit_client::Statement::Running;
        if (!client->send_text(UGARIT_WIRE_MSG_QUERY, std::string_view(sql, len))) {
            client->broken = true;
            client->set_error(UGARIT_ERR_TLS, 0, "Failed to send SQL query frame");
            return UGARIT_ERR_TLS;
        }
        std::uint16_t rtype = 0;
        std::vector<std::uint8_t> payload;
        const ugarit_status_t rx = client->recv_frame(rtype, payload);
        if (rx != UGARIT_OK) {
            client->broken = true;
            client->set_error(rx, 0, "Failed to receive response frame");
            return rx;
        }
        if (rtype == UGARIT_WIRE_MSG_ERROR) {
            ugarit_status_t err_code = UGARIT_ERR_IO;
            std::uint32_t err_detail = 0;
            std::string err_msg;
            if (!decode_error_frame(payload, err_code, err_detail, err_msg)) {
                client->broken = true;
                client->set_error(UGARIT_ERR_CORRUPTION, 0, "Malformed server error frame");
                return UGARIT_ERR_CORRUPTION;
            }
            client->set_error(err_code, err_detail, err_msg);
            if (err_code == UGARIT_ERR_READ_ONLY && client->wants_main) client->broken = true; // Another server is the main one now
            return err_code;
        }
        if (rtype != UGARIT_WIRE_MSG_RESULT) {
            client->broken = true;
            client->set_error(UGARIT_ERR_CORRUPTION, 0, "Unexpected response frame type");
            return UGARIT_ERR_CORRUPTION;
        }
        auto res = std::make_unique<ugarit_result>();
        if (!decode_result_packet(payload, *res)) {
            client->broken = true;
            client->set_error(UGARIT_ERR_CORRUPTION, 0, "Malformed SQL result packet");
            return UGARIT_ERR_CORRUPTION;
        }
        client->set_error(UGARIT_OK, 0, {});
        *out_result = res.release();
        return UGARIT_OK;
    } catch (const std::bad_alloc &) {
        client->broken = true;
        client->set_error(UGARIT_ERR_LIMIT_EXCEEDED, 0, "Out of memory decoding result");
        return UGARIT_ERR_LIMIT_EXCEEDED;
    } catch (...) {
        client->broken = true;
        client->set_error(UGARIT_ERR_IO, 0, "Unexpected client error");
        return UGARIT_ERR_IO;
    }
}

ugarit_status_t ugarit_client_cancel(ugarit_client_t *client) {
    if (!client) return UGARIT_ERR_INVALID_ARG;
    auto expected = ugarit_client::Statement::Running;
    (void)client->statement.compare_exchange_strong(expected, ugarit_client::Statement::Cancel);
    return UGARIT_OK;
}

ugarit_status_t ugarit_client_create_user(
    ugarit_client_t *client,
    const char *username,
    const char *password,
    int is_admin) {
    return send_verifier(client, "CREATE USER ", username, is_admin != 0 ? " AS ADMIN" : "", password);
}

ugarit_status_t ugarit_client_change_password(
    ugarit_client_t *client,
    const char *username,
    const char *new_password) {
    return send_verifier(client, "ALTER USER ", username, "", new_password);
}

ugarit_status_t ugarit_client_last_error(
    const ugarit_client_t *client,
    uint32_t *out_detail,
    char *buf,
    size_t buf_len) {
    if (!client) return UGARIT_ERR_INVALID_ARG;
    if (out_detail) *out_detail = client->last_detail;
    if (buf && buf_len > 0U) {
        const std::size_t n = std::min(buf_len - 1U, client->last_message.size());
        if (n > 0U) std::memcpy(buf, client->last_message.data(), n);
        buf[n] = '\0';
    }
    return client->last_status;
}

void ugarit_client_close(ugarit_client_t *client) {
    if (!client) return;
    if (client->tls) {
        ERR_clear_error();
        (void)SSL_shutdown(client->tls.get());
        ERR_clear_error();
    }
    delete client;
}

uint64_t ugarit_result_affected_rows(const ugarit_result_t *res) {
    return res ? res->affected_rows : 0ULL;
}

size_t ugarit_result_column_count(const ugarit_result_t *res) {
    return res ? res->columns.size() : 0U;
}

const char *ugarit_result_column_name(const ugarit_result_t *res, size_t col_idx) {
    if (!res || col_idx >= res->columns.size()) return nullptr;
    return res->columns[col_idx].name.c_str();
}

uint8_t ugarit_result_column_type(const ugarit_result_t *res, size_t col_idx) {
    if (!res || col_idx >= res->columns.size()) return 0U;
    return res->columns[col_idx].type;
}

uint8_t ugarit_result_column_logical_type(const ugarit_result_t *res, size_t col_idx) {
    if (!res || col_idx >= res->columns.size()) return UGARIT_LOGICAL_NONE;
    const unsigned kind = res->columns[col_idx].flags >> 2U;
    if (kind >= ugarit::dbms::wire_kind_decimal) return UGARIT_LOGICAL_DECIMAL;
    return kind == 1U ? UGARIT_LOGICAL_DATE : kind == 2U ? UGARIT_LOGICAL_TIMESTAMP : kind == 3U ? UGARIT_LOGICAL_GEOMETRY : kind == 4U ? UGARIT_LOGICAL_XML : kind == 5U ? UGARIT_LOGICAL_JSON : UGARIT_LOGICAL_NONE;
}

uint8_t ugarit_result_column_scale(const ugarit_result_t *res, size_t col_idx) {
    if (!res || col_idx >= res->columns.size()) return 0U;
    const unsigned kind = res->columns[col_idx].flags >> 2U;
    return static_cast<uint8_t>(kind >= ugarit::dbms::wire_kind_decimal ? kind - ugarit::dbms::wire_kind_decimal : 0U);
}

size_t ugarit_result_row_count(const ugarit_result_t *res) {
    return res ? res->rows.size() : 0U;
}

uint8_t ugarit_result_value_type(const ugarit_result_t *res, size_t row_idx, size_t col_idx) {
    if (!res || row_idx >= res->rows.size() || col_idx >= res->rows[row_idx].size()) return UGARIT_VAL_NULL;
    return static_cast<uint8_t>(res->rows[row_idx][col_idx].index());
}

ugarit_status_t ugarit_result_get_int64(
    const ugarit_result_t *res, size_t row_idx, size_t col_idx, int64_t *out_val) {
    if (!res || !out_val || row_idx >= res->rows.size() || col_idx >= res->rows[row_idx].size()) {
        return UGARIT_ERR_INVALID_ARG;
    }
    const auto *p = std::get_if<std::int64_t>(&res->rows[row_idx][col_idx]);
    if (!p) return UGARIT_ERR_INVALID_ARG;
    *out_val = *p;
    return UGARIT_OK;
}

ugarit_status_t ugarit_result_get_double(
    const ugarit_result_t *res, size_t row_idx, size_t col_idx, double *out_val) {
    if (!res || !out_val || row_idx >= res->rows.size() || col_idx >= res->rows[row_idx].size()) {
        return UGARIT_ERR_INVALID_ARG;
    }
    const auto *p = std::get_if<double>(&res->rows[row_idx][col_idx]);
    if (!p) return UGARIT_ERR_INVALID_ARG;
    *out_val = *p;
    return UGARIT_OK;
}

ugarit_status_t ugarit_result_get_bool(
    const ugarit_result_t *res, size_t row_idx, size_t col_idx, int *out_val) {
    if (!res || !out_val || row_idx >= res->rows.size() || col_idx >= res->rows[row_idx].size()) {
        return UGARIT_ERR_INVALID_ARG;
    }
    const auto *p = std::get_if<bool>(&res->rows[row_idx][col_idx]);
    if (!p) return UGARIT_ERR_INVALID_ARG;
    *out_val = *p ? 1 : 0;
    return UGARIT_OK;
}

ugarit_status_t ugarit_result_get_text(
    const ugarit_result_t *res, size_t row_idx, size_t col_idx, const char **out_data, size_t *out_len) {
    if (!res || !out_data || row_idx >= res->rows.size() || col_idx >= res->rows[row_idx].size()) {
        return UGARIT_ERR_INVALID_ARG;
    }
    const auto *p = std::get_if<std::string>(&res->rows[row_idx][col_idx]);
    if (!p) return UGARIT_ERR_INVALID_ARG;
    *out_data = p->c_str();
    if (out_len) *out_len = p->size();
    return UGARIT_OK;
}

void ugarit_result_free(ugarit_result_t *res) {
    delete res;
}

} // extern "C"
