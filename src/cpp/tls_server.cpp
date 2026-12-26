#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <aclapi.h>
#include <fcntl.h>
#include <io.h>
#include <filesystem>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "ugarit/dbms/tls_server.hpp"
#include "ugarit/dbms/database.hpp"
#include "ugarit/framework/auth.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/wire_frame.h"
#include "statement_context.hpp"
#include "wire_messages.hpp"

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <cctype>

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <list>
#include <limits>
#include <mutex>
#include <new>
#include <span>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <utility>

namespace ugarit::dbms {
namespace {

using framework::Status;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
constexpr std::string_view local_protocol = "ugarit-d5-local";
constexpr std::string_view network_protocol = "ugarit-dbms-v1";
constexpr std::uint16_t wire_version = UGARIT_WIRE_PROTOCOL_V1 << 8U;
constexpr std::size_t packet_limit = 16U * 1024U * 1024U;
constexpr std::size_t login_limit = 2048U;

#ifdef _WIN32
bool private_key_acl(HANDLE file) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileType(file) != FILE_TYPE_DISK || !GetFileInformationByHandle(file, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) return false;

    PACL acl = nullptr;
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &owner, nullptr, &acl, nullptr, &descriptor) != ERROR_SUCCESS) return false;
    std::unique_ptr<void, decltype(&LocalFree)> descriptor_guard(descriptor, LocalFree);
    HANDLE token = nullptr;
    if (!acl || !IsValidAcl(acl) || !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    std::unique_ptr<void, decltype(&CloseHandle)> token_guard(token, CloseHandle);
    alignas(TOKEN_USER) std::array<BYTE, sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE> storage{};
    DWORD returned = 0;
    if (!GetTokenInformation(token, TokenUser, storage.data(), static_cast<DWORD>(storage.size()), &returned))
        return false;
    PSID user = reinterpret_cast<TOKEN_USER *>(storage.data())->User.Sid;
    const auto trusted = [user](PSID sid) {
        return sid && IsValidSid(sid) && (EqualSid(sid, user) ||
               IsWellKnownSid(sid, WinLocalSystemSid) || IsWellKnownSid(sid, WinBuiltinAdministratorsSid));
    };
    if (!trusted(owner)) return false;
    for (DWORD i = 0; i < acl->AceCount; ++i) {
        void *ace = nullptr;
        if (!GetAce(acl, i, &ace)) return false;
        const auto *header = static_cast<ACE_HEADER *>(ace);
        if ((header->AceFlags & INHERIT_ONLY_ACE) || header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE ||
            !trusted(&static_cast<ACCESS_ALLOWED_ACE *>(ace)->SidStart)) return false;
    }
    return true;
}
#endif

bool load_private_key(SSL_CTX *context, const std::string &path) {
#ifdef _WIN32
    HANDLE handle = CreateFileW(std::filesystem::path(path).c_str(), GENERIC_READ | READ_CONTROL,
                                FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return false;
    std::unique_ptr<void, decltype(&CloseHandle)> guard(handle, CloseHandle);
    if (!private_key_acl(handle)) return false;
    const int fd = _open_osfhandle(reinterpret_cast<intptr_t>(handle), _O_RDONLY | _O_BINARY);
    if (fd < 0) return false;
    guard.release(); // The CRT descriptor now owns the verified handle.
    auto *raw = _fdopen(fd, "rb");
    if (!raw) { _close(fd); return false; }
#else
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat key_info{};
    if (fstat(fd, &key_info) != 0 || !S_ISREG(key_info.st_mode) ||
        key_info.st_uid != geteuid() || (key_info.st_mode & 0077) != 0) {
        ::close(fd);
        return false;
    }
    auto *raw = fdopen(fd, "r");
    if (!raw) { ::close(fd); return false; }
#endif
    const auto close_file = [](std::FILE *handle) { std::fclose(handle); };
    std::unique_ptr<std::FILE, decltype(close_file)> file(raw, close_file);
    // A memory BIO avoids passing a CRT FILE across the Windows OpenSSL DLL boundary.
    struct PemBuffer {
        std::array<unsigned char, 65536> bytes{};
        ~PemBuffer() { ugarit_crypto_cleanse(bytes.data(), bytes.size()); }
    } pem;
    const auto size = std::fread(pem.bytes.data(), 1, pem.bytes.size(), file.get());
    if (!size || std::ferror(file.get()) ||
        (!std::feof(file.get()) && std::fgetc(file.get()) != EOF)) return false;
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new_mem_buf(pem.bytes.data(), static_cast<int>(size)), BIO_free);
    if (!bio) return false;
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        PEM_read_bio_PrivateKey(bio.get(), nullptr, [](char *, int, int, void *) { return 0; }, nullptr),
        EVP_PKEY_free);
    return key && SSL_CTX_use_PrivateKey(context, key.get()) == 1;
}

#ifdef _WIN32
using NativeSocket = SOCKET;
constexpr auto invalid_socket = INVALID_SOCKET;
using AddressLength = int;
struct SocketRuntime {
    bool ready = false;
    SocketRuntime() {
        WSADATA data{};
        ready = WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }
    ~SocketRuntime() { if (ready) WSACleanup(); }
};
bool make_nonblocking(NativeSocket socket) {
    u_long enabled = 1;
    return ioctlsocket(socket, FIONBIO, &enabled) == 0;
}
#else
using NativeSocket = int;
constexpr auto invalid_socket = -1;
using AddressLength = socklen_t;
struct SocketRuntime {
    bool ready = true;
};
bool make_nonblocking(NativeSocket socket) {
    const int flags = fcntl(socket, F_GETFL);
    return flags >= 0 && fcntl(socket, F_SETFL, flags | O_NONBLOCK) == 0 &&
           fcntl(socket, F_SETFD, FD_CLOEXEC) == 0;
}
#endif

class Socket {
public:
    explicit Socket(NativeSocket value) : value_(value) {}
    ~Socket() {
        if (value_ == invalid_socket) return;
#ifdef _WIN32
        closesocket(value_);
#else
        close(value_);
#endif
    }
    Socket(const Socket &) = delete;
    Socket &operator=(const Socket &) = delete;
    Socket(Socket &&other) noexcept : value_(std::exchange(other.value_, invalid_socket)) {}
    NativeSocket get() const { return value_; }
    bool valid() const { return value_ != invalid_socket; }

private:
    NativeSocket value_;
};

struct Frame {
    ugarit_wire_header_t header{};
    std::vector<std::uint8_t> payload;
    ~Frame() { if (!payload.empty()) ugarit_crypto_cleanse(payload.data(), payload.size()); }
};

// One client, with a thread of its own. The members after thread are guarded by
// the mutex of the server.
struct Connection {
    enum class Stage { login, waiting, session, finished };

    Connection(Socket &&accepted, std::string address) : socket(std::move(accepted)), source(std::move(address)) {}

    // Wakes a thread that waits for the peer.
    void close() {
        thread.request_stop();
#ifdef _WIN32
        (void)shutdown(socket.get(), SD_BOTH);
#else
        (void)shutdown(socket.get(), SHUT_RDWR);
#endif
    }

    Socket socket;
    std::string source;
    Stage stage = Stage::login;
    bool closing = false;
    std::jthread thread; // Joins before the socket closes
};

Status error(ugarit_status_t code, const char *message) {
    return Status::Error(code, framework::StatusDetail::NONE, message);
}

bool wait_for_socket(NativeSocket socket, bool write, Clock::time_point deadline,
                     std::stop_token stop) {
    while (!stop.stop_requested() && Clock::now() < deadline) {
#ifdef _WIN32
        fd_set sockets;
        FD_ZERO(&sockets);
        FD_SET(socket, &sockets);
        timeval interval{0, 100000};
        const int result = select(0, write ? nullptr : &sockets, write ? &sockets : nullptr,
                                  nullptr, &interval);
        if (result < 0 && WSAGetLastError() != WSAEINTR) return false;
#else
        pollfd entry{socket, static_cast<short>(write ? POLLOUT : POLLIN), 0};
        const int result = poll(&entry, 1, 100);
        if (result < 0 && errno != EINTR) return false;
#endif
        if (result > 0) return !stop.stop_requested() && Clock::now() < deadline;
    }
    return false;
}

int select_protocol(SSL *, const unsigned char **selected, unsigned char *selected_size,
                          const unsigned char *offered, unsigned int size, void *arg) {
    const auto protocol = *static_cast<const std::string_view *>(arg);
    while (size != 0) {
        const auto length = *offered++;
        if (length == 0 || length >= size) break;
        if (std::string_view(reinterpret_cast<const char *>(offered), length) == protocol) {
            *selected = offered;
            *selected_size = length;
            return SSL_TLSEXT_ERR_OK;
        }
        offered += length;
        size -= 1U + length;
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

class TlsStream : public CancelRequest {
public:
    TlsStream(SSL *tls, NativeSocket socket, std::stop_token stop, const TlsServerConfig &config)
        : tls_(tls), socket_(socket), stop_(stop), config_(config),
          expires_(config.session_timeout.count() ? Clock::now() + config.session_timeout : Clock::time_point::max()) {}

    bool handshake(std::string_view protocol) {
        if constexpr (sizeof(NativeSocket) > sizeof(int)) {
            if (socket_ > static_cast<NativeSocket>(std::numeric_limits<int>::max())) return false;
        }
        if (SSL_set_fd(tls_, static_cast<int>(socket_)) != 1) return false;
        if (!perform([&] { return SSL_accept(tls_); }, std::min(expires_, Clock::now() + config_.handshake_timeout))) return false;
        const unsigned char *selected = nullptr;
        unsigned int size = 0;
        SSL_get0_alpn_selected(tls_, &selected, &size);
        return selected != nullptr &&
               std::string_view(reinterpret_cast<const char *>(selected), size) == protocol;
    }

    void begin_authentication() { auth_deadline_ = Clock::now() + config_.auth_timeout; }
    void end_authentication() { auth_deadline_ = Clock::time_point::max(); }
    ugarit_status_t frame_status = UGARIT_OK;

    bool read_frame(Frame &frame, std::size_t limit) {
        std::array<std::uint8_t, UGARIT_WIRE_HEADER_BYTES> buffer{};
        frame_status = UGARIT_OK;
        // An idle client may wait longer than a peer partway through a frame.
        // The header may have come while the last statement ran.
        auto header = std::span(buffer);
        std::copy_n(early_.begin(), early_size_, header.begin());
        if (early_size_ == 0U) {
            if (!read(header.first(1), std::min({expires_, auth_deadline_, Clock::now() + config_.idle_timeout})))
                return false;
            early_size_ = 1U;
        }
        const auto until = deadline();
        if (!read(header.subspan(std::exchange(early_size_, 0U)), until)) return false;
        frame_status = ugarit_wire_decode_header(buffer.data(), &frame.header);
        if (frame_status == UGARIT_OK && frame.header.version_flags != wire_version)
            frame_status = UGARIT_ERR_INVALID_ARG;
        if (frame_status == UGARIT_OK && frame.header.payload_len > limit)
            frame_status = UGARIT_ERR_LIMIT_EXCEEDED;
        if (frame_status != UGARIT_OK) return false;
        frame.payload.resize(frame.header.payload_len);
        return read(frame.payload, until);
    }

    bool send_frame(std::uint16_t type, std::span<const std::uint8_t> payload) {
        std::array<std::uint8_t, UGARIT_WIRE_HEADER_BYTES> buffer{};
        const ugarit_wire_header_t header{wire_version, type, static_cast<std::uint32_t>(payload.size())};
        if (ugarit_wire_encode_header(&header, buffer.data()) != UGARIT_OK) return false;
        // The header leaves with the first bytes of the payload. In a packet of
        // its own it would delay the rest until the peer acknowledges it.
        const auto until = deadline();
        const auto first = payload.first(std::min(payload.size(), first_record - buffer.size()));
        std::vector<std::uint8_t> record(buffer.begin(), buffer.end());
        record.insert(record.end(), first.begin(), first.end());
        const bool sent = write(record, until) && write(payload.subspan(first.size()), until);
        ugarit_crypto_cleanse(record.data(), record.size());
        return sent;
    }

    bool send_text(std::uint16_t type, std::string_view value) {
        return send_frame(type, {reinterpret_cast<const std::uint8_t *>(value.data()), value.size()});
    }

    bool export_binding(std::vector<std::uint8_t> &binding) {
        constexpr std::string_view label = "EXPORTER-Channel-Binding";
        binding.resize(32U);
        return SSL_export_keying_material(tls_, binding.data(), binding.size(), label.data(),
                                          label.size(), nullptr, 0, 1) == 1;
    }

    bool stopped() const { return stop_.stop_requested(); }

    void begin_statement() { cancelled_ = false; }

    // Looks for a cancel message, and also stops the statement of a client that
    // has gone or of a server that stops. Runs on the thread of the statement.
    bool cancelled() override {
        if (cancelled_ || stopped()) return true;
        const auto now = Clock::now();
        if (now < next_look_) return false;
        next_look_ = now + std::chrono::milliseconds(20);
        while (early_size_ < early_.size()) {
            ERR_clear_error();
            std::size_t count = 0;
            const int result = SSL_read_ex(tls_, early_.data() + early_size_, early_.size() - early_size_, &count);
            if (result != 1) {
                const int ssl_error = SSL_get_error(tls_, result);
                cancelled_ = ssl_error != SSL_ERROR_WANT_READ && ssl_error != SSL_ERROR_WANT_WRITE;
                return cancelled_;
            }
            early_size_ += count;
        }
        ugarit_wire_header_t header{};
        if (ugarit_wire_decode_header(early_.data(), &header) == UGARIT_OK && header.version_flags == wire_version &&
            is_cancel(header)) {
            early_size_ = 0U;
            cancelled_ = true;
        }
        return cancelled_; // Another message waits for its turn.
    }

    static bool is_cancel(const ugarit_wire_header_t &header) {
        return header.msg_type == wire_cancel && header.payload_len == 0U;
    }

private:
    static constexpr std::size_t first_record = 16384U;

    Clock::time_point deadline() const { return std::min({expires_, auth_deadline_, Clock::now() + config_.io_timeout}); }

    template <class Operation>
    bool perform(Operation operation, Clock::time_point until) {
        while (!stop_.stop_requested() && Clock::now() < until) {
            ERR_clear_error();
            const int result = operation();
            if (result == 1) return true;
            const int ssl_error = SSL_get_error(tls_, result);
            if (ssl_error != SSL_ERROR_WANT_READ && ssl_error != SSL_ERROR_WANT_WRITE) return false;
            if (!wait_for_socket(socket_, ssl_error == SSL_ERROR_WANT_WRITE, until, stop_)) return false;
        }
        return false;
    }

    bool read(std::span<std::uint8_t> buffer, Clock::time_point until) {
        while (!buffer.empty()) {
            std::size_t count = 0;
            if (!perform([&] { return SSL_read_ex(tls_, buffer.data(), buffer.size(), &count); }, until)) return false;
            buffer = buffer.subspan(count);
        }
        return true;
    }

    bool write(std::span<const std::uint8_t> buffer, Clock::time_point until) {
        while (!buffer.empty()) {
            std::size_t count = 0;
            if (!perform([&] { return SSL_write_ex(tls_, buffer.data(), buffer.size(), &count); }, until)) return false;
            buffer = buffer.subspan(count);
        }
        return true;
    }

    SSL *tls_;
    NativeSocket socket_;
    std::stop_token stop_;
    const TlsServerConfig &config_;
    Clock::time_point auth_deadline_ = Clock::time_point::max();
    Clock::time_point expires_;
    std::array<std::uint8_t, UGARIT_WIRE_HEADER_BYTES> early_{};
    std::size_t early_size_ = 0U;
    Clock::time_point next_look_{};
    bool cancelled_ = false;
};

class ResultPacket {
public:
    explicit ResultPacket(std::size_t limit = packet_limit) : limit_(limit) {}

    bool encode(const sql::QueryResult &result) {
        if (limit_ < 16U) return false;
        number(result.affected_rows, 8);
        number(result.columns.size(), 4);
        number(result.rows.size(), 4);
        for (const auto &column : result.columns) {
            if (!text(column.name) || bytes.size() > limit_ - 2U) return false;
            number(static_cast<std::uint8_t>(column.type), 1);
            number((column.nullable ? 1U : 0U) | (column.primary_key ? 2U : 0U), 1);
        }
        for (const auto &row : result.rows) {
            for (const auto &value : row) {
                if (bytes.size() >= limit_) return false;
                number(value.index(), 1);
                if (const auto *boolean = std::get_if<bool>(&value)) {
                    if (bytes.size() >= limit_) return false;
                    number(*boolean, 1);
                } else if (const auto *integer = std::get_if<std::int64_t>(&value)) {
                    if (bytes.size() > limit_ - 8U) return false;
                    number(std::bit_cast<std::uint64_t>(*integer), 8);
                } else if (const auto *real = std::get_if<double>(&value)) {
                    if (bytes.size() > limit_ - 8U) return false;
                    number(std::bit_cast<std::uint64_t>(*real), 8);
                } else if (const auto *string = std::get_if<std::string>(&value)) {
                    if (!text(*string)) return false;
                }
            }
        }
        return true;
    }

    void number(std::uint64_t value, unsigned width) {
        while (width != 0) bytes.push_back(static_cast<std::uint8_t>(value >> (8U * --width)));
    }

    std::vector<std::uint8_t> bytes;

private:
    bool text(std::string_view value) {
        if (limit_ < 4U || bytes.size() > limit_ - 4U || value.size() > limit_ - bytes.size() - 4U) return false;
        number(value.size(), 4);
        bytes.insert(bytes.end(), value.begin(), value.end());
        return true;
    }

    std::size_t limit_ = packet_limit;
};

std::string sanitize_wire_error_message(const Status &status, bool pre_auth) {
    if (pre_auth) return "Authentication failed";
    auto safe_client_message = [&](std::string_view fallback) -> std::string {
        if (status.message.empty()) return std::string(fallback);
        std::string cleaned;
        cleaned.reserve(status.message.size());
        std::string lower;
        lower.reserve(status.message.size());
        for (char ch : status.message) {
            const unsigned char uch = static_cast<unsigned char>(ch);
            const char safe = (uch < 0x20U || uch == 0x7FU) ? ' ' : ch;
            cleaned.push_back(safe);
            lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(safe))));
        }
        static constexpr std::string_view kForbidden[] = {
            ":\\", "/tmp/", "/var/", "/etc/", "/home/", ".ugarit", "manifest.json", "keystore"
        };
        for (const auto marker : kForbidden) {
            if (lower.find(marker) != std::string_view::npos) {
                return std::string(fallback);
            }
        }
        if (cleaned.size() > 512U) {
            cleaned.resize(509U);
            cleaned += "...";
        }
        return cleaned;
    };

    switch (status.code) {
    case UGARIT_ERR_PERMISSION_DENIED:
        if (status.message == "Database session expired" || status.message == "Database session required") {
            return "Authentication required";
        }
        return "Permission denied";
    case UGARIT_ERR_IO:
        return "Internal I/O error";
    case UGARIT_ERR_CORRUPTION:
        return "Internal storage error";
    case UGARIT_ERR_POISONED:
        return "Database unavailable";
    case UGARIT_ERR_TLS:
        return "Transport error";
    case UGARIT_ERR_KEY_MISMATCH:
        return "Key error";
    case UGARIT_ERR_STALE_GENERATION:
        return "Database state changed";
    case UGARIT_ERR_WRITE_BUSY:
        if (status.detail == framework::StatusDetail::DEADLOCK) return "Deadlock detected; retry the transaction";
        if (status.detail == framework::StatusDetail::LOCK_TIMEOUT) return "The lock was not free in time; retry the transaction";
        return "Database is busy; retry the statement";
    case UGARIT_ERR_STALE_SNAPSHOT:
        return "Transaction conflict; retry the transaction";
    case UGARIT_ERR_INVALID_ARG:
        return safe_client_message("Invalid SQL or argument");
    case UGARIT_ERR_NOT_FOUND:
        return safe_client_message("Object not found");
    case UGARIT_ERR_ALREADY_EXISTS:
        return safe_client_message("Object already exists");
    case UGARIT_ERR_LIMIT_EXCEEDED:
        return safe_client_message("Resource limit exceeded");
    default:
        return "Server error";
    }
}

bool send_error(TlsStream &stream, const Status &status, bool pre_auth = false) {
    const std::string msg = sanitize_wire_error_message(status, pre_auth);
    ResultPacket body;
    body.number(static_cast<std::uint32_t>(status.code), 4);
    body.number(static_cast<std::uint32_t>(status.detail), 4);
    body.number(static_cast<std::uint32_t>(msg.size()), 4);
    body.bytes.insert(body.bytes.end(), msg.begin(), msg.end());
    return stream.send_frame(UGARIT_WIRE_MSG_ERROR, body.bytes);
}

std::string_view string_view_of(std::span<const std::uint8_t> bytes) {
    return bytes.empty() ? std::string_view{} :
        std::string_view(reinterpret_cast<const char *>(bytes.data()), bytes.size());
}

} // namespace

class TlsServer::Impl {
public:
    Impl(Database &database, std::weak_ptr<const int> generation, const TlsServerConfig &config,
         bool local_only, int family, const std::array<std::uint8_t, 32> &secret)
        : listener(socket(family, SOCK_STREAM, IPPROTO_TCP)),
          db(database), scope(std::move(generation)), config_(config), protocol_(local_only ? local_protocol : network_protocol),
          unknown_users(secret) {}

    ~Impl() {
        acceptor = {};
        std::lock_guard lock(mutex);
        for (auto &connection : connections) connection.close();
    }

    Status open(std::string_view listen_address) {
        if (!runtime.ready || !listener.valid() || !make_nonblocking(listener.get())) {
            return error(UGARIT_ERR_IO, "Could not initialize listener socket");
        }
        sockaddr_storage address{};
        AddressLength length = 0;
        if (listen_address.empty() || listen_address.size() >= INET6_ADDRSTRLEN ||
            listen_address.find('\0') != std::string_view::npos)
            return error(UGARIT_ERR_INVALID_ARG, "A numeric unicast address is required");
        const std::string ip(listen_address);
        if (ip.find(':') != std::string::npos) {
            sockaddr_in6 addr{};
            addr.sin6_family = AF_INET6;
            addr.sin6_port = htons(config_.port);
            if (inet_pton(AF_INET6, ip.c_str(), &addr.sin6_addr) != 1 ||
                IN6_IS_ADDR_UNSPECIFIED(&addr.sin6_addr) || IN6_IS_ADDR_MULTICAST(&addr.sin6_addr) ||
                IN6_IS_ADDR_V4MAPPED(&addr.sin6_addr) || IN6_IS_ADDR_LINKLOCAL(&addr.sin6_addr))
                return error(UGARIT_ERR_INVALID_ARG, "A single, unscoped IPv6 unicast address is required");
            const int v6_only = 1;
            if (setsockopt(listener.get(), IPPROTO_IPV6, IPV6_V6ONLY,
                           reinterpret_cast<const char *>(&v6_only), sizeof(v6_only)) != 0)
                return error(UGARIT_ERR_IO, "Could not restrict listener to IPv6");
            std::memcpy(&address, &addr, sizeof(addr));
            length = sizeof(addr);
        } else {
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(config_.port);
            if (inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) != 1 ||
                (ntohl(addr.sin_addr.s_addr) >> 24U) == 0 || (ntohl(addr.sin_addr.s_addr) >> 24U) >= 224)
                return error(UGARIT_ERR_INVALID_ARG, "A single IPv4 unicast address is required");
            std::memcpy(&address, &addr, sizeof(addr));
            length = sizeof(addr);
        }
        if (!tls || SSL_CTX_set_min_proto_version(tls.get(), TLS1_3_VERSION) != 1 ||
            SSL_CTX_set_max_proto_version(tls.get(), TLS1_3_VERSION) != 1 ||
            SSL_CTX_set_num_tickets(tls.get(), 0) != 1 ||
            SSL_CTX_set_max_early_data(tls.get(), 0) != 1) {
            return error(UGARIT_ERR_TLS, "Could not initialize TLS 1.3");
        }
        SSL_CTX_set_default_passwd_cb(tls.get(), [](char *, int, int, void *) { return 0; });
        if (config_.certificate_file.empty() || config_.private_key_file.empty() ||
            SSL_CTX_use_certificate_chain_file(tls.get(), config_.certificate_file.c_str()) != 1 ||
            !load_private_key(tls.get(), config_.private_key_file) ||
            SSL_CTX_check_private_key(tls.get()) != 1) {
            return error(UGARIT_ERR_TLS, "A TLS certificate and matching, owner-restricted private key are required");
        }
        int verify_mode = SSL_VERIFY_NONE;
        switch (config_.client_certificates) {
        case ClientCertificateMode::none: break;
        case ClientCertificateMode::optional: verify_mode = SSL_VERIFY_PEER; break;
        case ClientCertificateMode::required: verify_mode = SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT; break;
        default: return error(UGARIT_ERR_INVALID_ARG, "Invalid client certificate mode");
        }
        if (verify_mode != SSL_VERIFY_NONE &&
            (config_.client_ca_file.empty() ||
             SSL_CTX_load_verify_locations(tls.get(), config_.client_ca_file.c_str(), nullptr) != 1))
            return error(UGARIT_ERR_TLS, "Client certificate verification requires a trusted CA file");
        SSL_CTX_set_verify(tls.get(), verify_mode, [](int verified, X509_STORE_CTX *chain) {
            if (!verified || X509_STORE_CTX_get_error_depth(chain) != 0) return verified;
            auto *leaf = X509_STORE_CTX_get_current_cert(chain);
            if ((X509_get_extended_key_usage(leaf) & XKU_SSL_CLIENT) != 0 &&
                (X509_get_extension_flags(leaf) & EXFLAG_XKUSAGE) != 0) return 1;
            X509_STORE_CTX_set_error(chain, X509_V_ERR_INVALID_PURPOSE);
            return 0;
        });
        SSL_CTX_set_alpn_select_cb(tls.get(), select_protocol, &protocol_);
#ifdef _WIN32
        const BOOL exclusive = TRUE;
        if (setsockopt(listener.get(), SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                       reinterpret_cast<const char *>(&exclusive), sizeof(exclusive)) != 0) {
            return error(UGARIT_ERR_IO, "Could not reserve listener address");
        }
#endif
        if (bind(listener.get(), reinterpret_cast<const sockaddr *>(&address), length) != 0 ||
            listen(listener.get(), listen_backlog) != 0) {
            return error(UGARIT_ERR_IO, "Could not bind the requested address");
        }
        sockaddr_storage bound{};
        length = sizeof(bound);
        if (getsockname(listener.get(), reinterpret_cast<sockaddr *>(&bound), &length) != 0 ||
            bound.ss_family != address.ss_family)
            return error(UGARIT_ERR_IO, "Could not obtain listener port");
        port = ntohs(bound.ss_family == AF_INET6 ? reinterpret_cast<sockaddr_in6 *>(&bound)->sin6_port :
                                                  reinterpret_cast<sockaddr_in *>(&bound)->sin_port);
        try {
            acceptor = std::jthread([this](std::stop_token stop) { run_acceptor(stop); });
        } catch (const std::system_error &) {
            return error(UGARIT_ERR_IO, "Could not start the TLS listener");
        } catch (const std::bad_alloc &) {
            return error(UGARIT_ERR_LIMIT_EXCEEDED, "Could not allocate the TLS listener");
        }
        return Status::Ok();
    }

    std::uint16_t port = 0;

private:
    static constexpr int listen_backlog = 128;

    void run_acceptor(std::stop_token stop) {
        while (!stop.stop_requested() && !scope.expired()) {
            remove_finished();
            if (!wait_for_socket(listener.get(), false, Clock::now() + 200ms, stop)) continue;
            sockaddr_storage peer{};
            AddressLength length = sizeof(peer);
            Socket socket(accept(listener.get(), reinterpret_cast<sockaddr *>(&peer), &length));
            if (!socket.valid() || !make_nonblocking(socket.get())) continue;
            const int no_delay = 1;
            (void)setsockopt(socket.get(), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char *>(&no_delay), sizeof(no_delay));
            const void *address = nullptr;
            if (peer.ss_family == AF_INET) {
                const auto &ip = reinterpret_cast<const sockaddr_in *>(&peer)->sin_addr;
                if (protocol_ == local_protocol && ntohl(ip.s_addr) != INADDR_LOOPBACK) continue;
                address = &ip;
            } else if (peer.ss_family == AF_INET6) {
                const auto &ip6 = reinterpret_cast<const sockaddr_in6 *>(&peer)->sin6_addr;
                if (protocol_ == local_protocol && !IN6_IS_ADDR_LOOPBACK(&ip6)) continue;
                address = &ip6;
            } else continue;
            char source[INET6_ADDRSTRLEN]{};
            if (!inet_ntop(peer.ss_family, address, source, sizeof(source))) continue;
            try {
                admit(std::move(socket), source, stop);
            } catch (const std::bad_alloc &) {
                // The connection closes if there is no memory or thread for it.
            } catch (const std::system_error &) {
            }
        }
    }

    void remove_finished() {
        std::list<Connection> finished;
        std::lock_guard lock(mutex);
        for (auto it = connections.begin(); it != connections.end();) {
            const auto next = std::next(it);
            if (it->stage == Connection::Stage::finished) finished.splice(finished.end(), connections, it);
            it = next;
        }
        // Their threads need no lock any more, so they may end after it is gone.
    }

    std::size_t count(Connection::Stage stage) const {
        return static_cast<std::size_t>(std::count_if(connections.begin(), connections.end(),
                                                      [&](const auto &item) { return item.stage == stage; }));
    }

    std::size_t without_session() const { return count(Connection::Stage::login) + count(Connection::Stage::waiting); }

    // Clients that do not log in must not keep others out. When all places are
    // taken, the oldest connection of the address that holds most of them goes.
    void make_room(std::unique_lock<std::mutex> &lock, std::stop_token stop) {
        if (without_session() < config_.queued_connections) return;
        const auto stage = count(Connection::Stage::login) != 0U ? Connection::Stage::login : Connection::Stage::waiting;
        std::unordered_map<std::string_view, std::size_t> places;
        for (const auto &item : connections) places[item.source] += item.stage == stage ? 1U : 0U;
        Connection *victim = nullptr;
        for (auto &item : connections) {
            if (item.stage != stage || item.closing) continue;
            if (!victim || places[item.source] > places[victim->source]) victim = &item;
        }
        if (victim) {
            victim->closing = true;
            victim->close();
        }
        (void)changed.wait_for(lock, stop, 1s, [&] { return without_session() < config_.queued_connections; });
    }

    void admit(Socket &&socket, const char *source, std::stop_token stop) {
        std::unique_lock lock(mutex);
        make_room(lock, stop);
        if (stop.stop_requested() || without_session() >= config_.queued_connections) return;
        auto &connection = connections.emplace_back(std::move(socket), source);
        try {
            connection.thread = std::jthread([this, &connection](std::stop_token closing) { run(connection, closing); });
        } catch (...) {
            connections.pop_back();
            throw;
        }
    }

    void set_stage(Connection &connection, Connection::Stage stage) {
        {
            std::lock_guard lock(mutex);
            connection.stage = stage;
        }
        changed.notify_all();
    }

    void run(Connection &connection, std::stop_token stop) {
#ifndef _WIN32
        // A peer may close during an OpenSSL socket write. Block SIGPIPE only
        // in this thread so the application retains its own signal policy.
        sigset_t signals;
        sigemptyset(&signals);
        sigaddset(&signals, SIGPIPE);
        const bool ready = pthread_sigmask(SIG_BLOCK, &signals, nullptr) == 0;
#else
        const bool ready = true;
#endif
        try {
            if (ready) serve(connection, stop);
        } catch (const std::bad_alloc &) {
            // Close this connection if allocating its buffers fails.
        }
        set_stage(connection, Connection::Stage::finished);
    }

    // A logged-in client gets one of the sessions, or waits for one.
    bool enter_session(Connection &connection, std::stop_token stop) {
        set_stage(connection, Connection::Stage::waiting);
        std::unique_lock lock(mutex);
        if (!changed.wait_for(lock, stop, config_.io_timeout,
                              [&] { return count(Connection::Stage::session) < config_.connection_workers; })) {
            return false;
        }
        connection.stage = Connection::Stage::session;
        lock.unlock();
        changed.notify_all();
        return true;
    }

    Status login(TlsStream &stream, const std::string &source, SqlSession &session) {
        const auto denied = [] { return error(UGARIT_ERR_PERMISSION_DENIED, "Authentication failed"); };
        const auto now = [] {
            return static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count());
        };
        if (!limiter.check_allowed("", source, now()).ok()) return denied();
        Frame first;
        if (!stream.read_frame(first, login_limit)) {
            if (stream.frame_status != UGARIT_OK) limiter.record_failure("", source, now());
            return denied();
        }
        if (first.header.msg_type != UGARIT_WIRE_MSG_AUTH_CLIENT_FIRST) {
            limiter.record_failure("", source, now());
            return denied();
        }
        std::vector<std::uint8_t> binding;
        if (!stream.export_binding(binding)) return denied();
        const auto generation = scope.lock();
        if (!generation) return denied();
        SqlSession pending;
        std::string username;
        framework::ScramServerSession exchange(
            [&](const std::string &user, framework::AuthUserRecord *record, bool *real) {
                username = user;
                auto status = limiter.check_allowed(user, source, now());
                if (!status.ok()) return status;
                status = db.load_scram_verifier(user, *record, pending);
                if (status.code == UGARIT_ERR_NOT_FOUND) return unknown_users.challenge_for_user(user, record, real);
                *real = status.ok();
                return status;
            }, std::move(binding));
        std::string server_first;
        if (!exchange.process_client_first(std::string(string_view_of(first.payload)), &server_first).ok()) {
            if (username.empty()) limiter.record_failure("", source, now());
            return denied();
        }
        if (!stream.send_text(UGARIT_WIRE_MSG_AUTH_SERVER_FIRST, server_first)) return denied();

        Frame final;
        std::string server_final;
        if (!stream.read_frame(final, login_limit) || final.header.msg_type != UGARIT_WIRE_MSG_AUTH_CLIENT_FINAL ||
            !exchange.process_client_final(std::string(string_view_of(final.payload)), &server_final).ok()) {
            if (stream.stopped()) return denied(); // Not the client's failure
            limiter.record_failure(username, source, now());
            return denied();
        }
        if (pending.database_scope_.lock() != generation || !db.validate_scram_session(pending).ok() ||
            !stream.send_text(UGARIT_WIRE_MSG_AUTH_SERVER_FINAL, server_final)) return denied();
        limiter.record_success(username, source);
        session = std::move(pending);
        return Status::Ok();
    }

    void serve(Connection &client, std::stop_token stop) {
        std::unique_ptr<SSL, decltype(&SSL_free)> connection(SSL_new(tls.get()), SSL_free);
        if (!connection) return;
        TlsStream stream(connection.get(), client.socket.get(), stop, config_);
        if (!stream.handshake(protocol_)) return;

        SqlSession session;
        stream.begin_authentication();
        auto status = login(stream, client.source, session);
        if (!status.ok()) {
            (void)send_error(stream, status, true);
            return;
        }
        if (!enter_session(client, stop)) {
            // The client reads the answer to its first query.
            Frame query;
            stream.begin_authentication();
            if (stream.read_frame(query, config_.max_frame_payload_bytes)) {
                (void)send_error(stream, error(UGARIT_ERR_LIMIT_EXCEEDED, "All sessions of the server are in use"));
            }
            return;
        }
        stream.end_authentication();
        while (!stop.stop_requested() && !scope.expired()) {
            Frame frame;
            if (!stream.read_frame(frame, config_.max_frame_payload_bytes)) {
                if (stream.frame_status == UGARIT_ERR_LIMIT_EXCEEDED)
                    (void)send_error(stream, error(UGARIT_ERR_LIMIT_EXCEEDED, "Frame exceeds configured maximum"));
                return;
            }
            if (TlsStream::is_cancel(frame.header)) continue; // Its statement has ended.
            if (frame.header.msg_type != UGARIT_WIRE_MSG_QUERY) {
                (void)send_error(stream, error(UGARIT_ERR_INVALID_ARG, "SQL query frame required"));
                return;
            }
            sql::QueryResult result;
            {
                stream.begin_statement();
                const CancelRequestScope cancel(stream);
                status = db.execute_sql_bounded(session, string_view_of(frame.payload), result, {}, config_.max_frame_payload_bytes);
            }
            if (!status.ok()) {
                if (!send_error(stream, status)) return;
                continue;
            }
            ResultPacket body(config_.max_frame_payload_bytes);
            if (!body.encode(result)) {
                if (!send_error(stream, error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit"))) return;
            } else if (!stream.send_frame(UGARIT_WIRE_MSG_RESULT, body.bytes)) {
                return;
            }
        }
    }

    SocketRuntime runtime;
    Socket listener;
    Database &db;
    std::weak_ptr<const int> scope;
    TlsServerConfig config_;
    std::string_view protocol_;
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> tls{SSL_CTX_new(TLS_server_method()), SSL_CTX_free};
    framework::AuthRateLimiter limiter;
    framework::AuthUserStore unknown_users;
    std::mutex mutex;
    std::condition_variable_any changed;
    // All threads join before the members above are destroyed.
    std::list<Connection> connections;
    std::jthread acceptor;
};

TlsServer::TlsServer() = default;
TlsServer::~TlsServer() = default;

Status TlsServer::start(Database &db, const SqlSession &operator_session, const TlsServerConfig &config,
                        std::string_view listen_address) {
    return start_on(db, operator_session, config, listen_address, false);
}

std::size_t TlsServer::session_limit() noexcept {
#ifdef UGARIT_EDITION_LITE
    return 16;
#else
    return 1024;
#endif
}

Status TlsServer::start_on(Database &db, const SqlSession &operator_session, const TlsServerConfig &config,
                           std::string_view listen_address, bool local_protocol_only) {
    if (impl_) return error(UGARIT_ERR_ALREADY_EXISTS, "TLS server is already running");
    if (config.connection_workers == 0 || config.connection_workers > session_limit() ||
        config.queued_connections == 0 || config.queued_connections > 256 ||
        config.io_timeout < 1s || config.io_timeout > 60s ||
        config.session_timeout < 0s || config.session_timeout > 24h ||
        config.handshake_timeout < 1s || config.handshake_timeout > 5min ||
        config.auth_timeout < 1s || config.auth_timeout > 5min ||
        config.idle_timeout < 1s || config.idle_timeout > 24h ||
        config.max_frame_payload_bytes < 16 || config.max_frame_payload_bytes > packet_limit) {
        return error(UGARIT_ERR_INVALID_ARG, "Invalid TLS connection bounds");
    }
    struct Secret {
        std::array<std::uint8_t, 32> bytes{};
        ~Secret() { ugarit_crypto_cleanse(bytes.data(), bytes.size()); }
    } secret;
    auto status = db.authorize_listener(operator_session, secret.bytes);
    if (!status.ok()) return status;
    const int family = listen_address.find(':') == std::string_view::npos ? AF_INET : AF_INET6;
    auto server = std::make_unique<Impl>(db, operator_session.database_scope_, config, local_protocol_only, family, secret.bytes);
    status = server->open(listen_address);
    if (status.ok()) impl_ = std::move(server);
    return status;
}

void TlsServer::stop() noexcept { impl_.reset(); }

std::uint16_t TlsServer::port() const noexcept { return impl_ ? impl_->port : 0; }

} // namespace ugarit::dbms
