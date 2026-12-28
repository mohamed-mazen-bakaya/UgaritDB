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
#include "rest.hpp"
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
#include <deque>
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
constexpr std::string_view http_protocol = "http/1.1";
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
    HANDLE handle = CreateFileW(framework::path_of(path).c_str(), GENERIC_READ | READ_CONTROL,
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

Status error(ugarit_status_t code, const char *message) {
    return Status::Error(code, framework::StatusDetail::NONE, message);
}

#ifdef _WIN32
using PollEntry = WSAPOLLFD;
#else
using PollEntry = pollfd;
#endif

// Negative after an error
int poll_sockets(std::vector<PollEntry> &entries, std::chrono::milliseconds wait) {
#ifdef _WIN32
    const int result = WSAPoll(entries.data(), static_cast<ULONG>(entries.size()), static_cast<INT>(wait.count()));
    return result < 0 && WSAGetLastError() == WSAEINTR ? 0 : result;
#else
    const int result = poll(entries.data(), static_cast<nfds_t>(entries.size()), static_cast<int>(wait.count()));
    return result < 0 && errno == EINTR ? 0 : result;
#endif
}

bool wait_for_socket(NativeSocket socket, bool write, Clock::time_point deadline,
                     std::stop_token stop) {
    while (!stop.stop_requested() && Clock::now() < deadline) {
        const auto left = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
        std::vector<PollEntry> entry{{socket, static_cast<short>(write ? POLLOUT : POLLIN), 0}};
        const int result = poll_sockets(entry, std::clamp<std::chrono::milliseconds>(left, 1ms, 100ms));
        if (result < 0) return false;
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
        if (selected == nullptr) return config_.rest; // Clients of HTTP need not name it.
        return std::string_view(reinterpret_cast<const char *>(selected), size) == protocol;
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

    // What a client that is logged in needs next. None of these functions waits.
    enum class Step { done, read, write, failed };

    // Goes on with the next frame. done: it is complete.
    Step receive(Frame &frame, std::size_t limit) {
        frame_status = UGARIT_OK;
        if (early_size_ != 0U && until_ == Clock::time_point{}) until_ = deadline(); // It began while the last statement ran.
        while (early_size_ < early_.size()) {
            std::size_t count = 0;
            const auto step = take(early_.data() + early_size_, early_.size() - early_size_, count);
            if (step != Step::done) return step;
            if (early_size_ == 0U) until_ = deadline();
            early_size_ += count;
        }
        if (!known_) {
            frame_status = ugarit_wire_decode_header(early_.data(), &frame.header);
            if (frame_status == UGARIT_OK && frame.header.version_flags != wire_version) frame_status = UGARIT_ERR_INVALID_ARG;
            if (frame_status == UGARIT_OK && frame.header.payload_len > limit) frame_status = UGARIT_ERR_LIMIT_EXCEEDED;
            if (frame_status != UGARIT_OK) return Step::failed;
            known_ = true;
            received_ = 0U;
        }
        while (received_ < frame.header.payload_len) {
            if (received_ == frame.payload.size()) {
                // Memory for what has come, and not for what a client only announces
                std::vector<std::uint8_t> larger(std::min<std::size_t>(frame.header.payload_len, std::max<std::size_t>(65536U, received_ * 2U)));
                std::copy(frame.payload.begin(), frame.payload.end(), larger.begin());
                frame.payload.swap(larger);
                if (!larger.empty()) ugarit_crypto_cleanse(larger.data(), larger.size());
            }
            std::size_t count = 0;
            const auto step = take(frame.payload.data() + received_, frame.payload.size() - received_, count);
            if (step != Step::done) return step;
            received_ += count;
        }
        known_ = false;
        early_size_ = 0U;
        until_ = {};
        return Step::done;
    }

    // The same for HTTP. state says more about it when a client waits for an answer.
    Step receive(rest::Reader &reader, rest::Request &request, std::size_t limit, rest::Reader::State &state) {
        in_.append(reinterpret_cast<const char *>(early_.data()), std::exchange(early_size_, 0U));
        while (true) {
            if (!in_.empty() && until_ == Clock::time_point{}) until_ = deadline();
            state = reader.read(in_, limit, request);
            if (state == rest::Reader::State::done) until_ = {};
            if (state != rest::Reader::State::more) return Step::done;
            std::array<std::uint8_t, 16384> part{};
            std::size_t count = 0;
            const auto step = take(part.data(), part.size(), count);
            if (step != Step::done) return step;
            in_.append(reinterpret_cast<const char *>(part.data()), count);
            ugarit_crypto_cleanse(part.data(), count);
        }
    }

    void answer(std::string_view text) {
        out_.assign(text.begin(), text.end());
        sent_ = 0U;
        write_until_ = deadline();
    }

    // The answer, which flush sends
    void answer(std::uint16_t type, std::span<const std::uint8_t> payload) {
        out_.assign(UGARIT_WIRE_HEADER_BYTES, 0U);
        const ugarit_wire_header_t header{wire_version, type, static_cast<std::uint32_t>(payload.size())};
        (void)ugarit_wire_encode_header(&header, out_.data());
        out_.insert(out_.end(), payload.begin(), payload.end());
        sent_ = 0U;
        write_until_ = deadline();
    }

    Step flush() {
        while (sent_ < out_.size()) {
            ERR_clear_error();
            std::size_t count = 0;
            const int result = SSL_write_ex(tls_, out_.data() + sent_, std::min<std::size_t>(out_.size() - sent_, 262144U), &count);
            if (result != 1) return step_of(result);
            sent_ += count;
        }
        if (!out_.empty()) ugarit_crypto_cleanse(out_.data(), out_.size());
        out_ = {};
        sent_ = 0U;
        return Step::done;
    }

    // Until when the client may take for what it does now
    Clock::time_point patience() const {
        if (!out_.empty()) return write_until_;
        return until_ != Clock::time_point{} ? until_ : std::min({expires_, auth_deadline_, Clock::now() + config_.idle_timeout});
    }
    bool expired() const { return Clock::now() >= expires_; }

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
        if (!config_.rest && ugarit_wire_decode_header(early_.data(), &header) == UGARIT_OK && header.version_flags == wire_version &&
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

    Step step_of(int result) const {
        const int ssl_error = SSL_get_error(tls_, result);
        return ssl_error == SSL_ERROR_WANT_READ ? Step::read : ssl_error == SSL_ERROR_WANT_WRITE ? Step::write : Step::failed;
    }
    Step take(std::uint8_t *to, std::size_t most, std::size_t &count) {
        ERR_clear_error();
        const int result = SSL_read_ex(tls_, to, most, &count);
        return result == 1 ? Step::done : step_of(result);
    }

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
    bool known_ = false; // The header, whose frame is not complete
    std::size_t received_ = 0U;
    std::string in_; // Of HTTP
    std::vector<std::uint8_t> out_;
    std::size_t sent_ = 0U;
    Clock::time_point until_{}, write_until_{}; // Of the frame that comes, and of the answer
    Clock::time_point next_look_{};
    bool cancelled_ = false;
};

// One client. It logs in with a thread of its own. After that it belongs to a worker, to the
// thread that waits for the sockets, or to one of the queues.
struct Connection {
    enum class Stage { login, waiting, session, finished };

    Connection(Socket &&accepted, std::string address) : socket(std::move(accepted)), source(std::move(address)) {}

    // Wakes a thread that waits for the peer.
    void close() {
        stop.request_stop();
#ifdef _WIN32
        (void)shutdown(socket.get(), SD_BOTH);
#else
        (void)shutdown(socket.get(), SHUT_RDWR);
#endif
    }

    Socket socket;
    std::string source;
    std::stop_source stop;
    Stage stage = Stage::login; // This and closing are guarded by the mutex of the server.
    bool closing = false;

    std::unique_ptr<SSL, decltype(&SSL_free)> tls{nullptr, SSL_free};
    std::unique_ptr<TlsStream> stream;
    SqlSession session;
    Frame frame;              // That has come so far
    rest::Reader reader;      // The same for HTTP
    rest::Request request;
    bool known = false;       // A client of HTTP that has logged in
    bool complete = false;    // It is a statement that waits for its turn.
    bool last_answer = false; // The connection ends after it.
    bool holds_place = false; // One of the shared sessions
    bool waits_for_place = false;
    bool in_transaction = false;
    TlsStream::Step wait = TlsStream::Step::read;
    Clock::time_point until{}; // The end of the wait

    std::jthread thread; // Joins before the socket closes
};

// The six upper bits of the flags of a column, for the texts that are something else
unsigned wire_kind(const sql::ColumnKind &kind) {
    switch (kind.type) {
    case sql::LogicalType::Decimal: return wire_kind_decimal + std::min<unsigned>(kind.scale, 31U);
    case sql::LogicalType::Date: return 1U;
    case sql::LogicalType::Timestamp: return 2U;
    case sql::LogicalType::Geometry: return 3U;
    case sql::LogicalType::Xml: return 4U;
    case sql::LogicalType::Json: return 5U;
    case sql::LogicalType::Native: break;
    }
    return 0U;
}

class ResultPacket {
public:
    explicit ResultPacket(std::size_t limit = packet_limit) : limit_(limit) {}

    bool encode(const sql::QueryResult &result) {
        if (limit_ < 16U) return false;
        number(result.affected_rows, 8);
        number(result.columns.size(), 4);
        number(result.rows.size(), 4);
        for (std::size_t i = 0; i < result.columns.size(); ++i) {
            const auto &column = result.columns[i];
            if (!text(column.name) || bytes.size() > limit_ - 2U) return false;
            number(static_cast<std::uint8_t>(column.type), 1);
            const auto kind = i < result.kinds.size() ? wire_kind(result.kinds[i]) : 0U;
            number((column.nullable ? 1U : 0U) | (column.primary_key ? 2U : 0U) | (kind << 2U), 1);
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
            std::size_t end = 509U;
            while (end > 0U && (static_cast<unsigned char>(cleaned[end]) & 0xC0U) == 0x80U) --end; // Not in the middle of a character
            cleaned.resize(end);
            cleaned += "...";
        }
        return cleaned;
    };

    // What another server said is not about the inside of this one.
    if (status.message.starts_with("The foreign server")) return safe_client_message("The foreign server failed");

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
    case UGARIT_ERR_READ_ONLY:
        return safe_client_message("This server only reads");
    default:
        return "Server error";
    }
}

std::vector<std::uint8_t> error_body(const Status &status, bool pre_auth = false) {
    const std::string msg = sanitize_wire_error_message(status, pre_auth);
    ResultPacket body;
    body.number(static_cast<std::uint32_t>(status.code), 4);
    body.number(static_cast<std::uint32_t>(status.detail), 4);
    body.number(static_cast<std::uint32_t>(msg.size()), 4);
    body.bytes.insert(body.bytes.end(), msg.begin(), msg.end());
    return std::move(body.bytes);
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
          db(database), scope(std::move(generation)), config_(config), protocol_(config.rest ? http_protocol : local_only ? local_protocol : network_protocol),
          unknown_users(secret) {
        if (config_.rest) api = std::make_unique<rest::Api>(backend(), rest_limits());
    }

    ~Impl() {
        acceptor = {};
        {
            std::lock_guard lock(mutex);
            stopping = true;
            for (auto &connection : connections) connection.close();
        }
        changed.notify_all();
        work.notify_all();
        wake();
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
#else
        // Or a server that starts again waits a minute for the connections from before.
        const int again = 1;
        if (setsockopt(listener.get(), SOL_SOCKET, SO_REUSEADDR, &again, sizeof(again)) != 0) return error(UGARIT_ERR_IO, "Could not reserve listener address");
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
        if (!open_waker()) return error(UGARIT_ERR_IO, "Could not start the TLS listener");
        try {
            for (std::size_t i = 0; i < config_.connection_workers; ++i) {
                workers.emplace_back([this] { run_thread([this] { run_worker(false); }); });
            }
            waiter = std::jthread([this] { run_thread([this] { run_waiter(); }); });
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
        std::unordered_map<std::string_view, std::size_t> by_source;
        for (const auto &item : connections) by_source[item.source] += item.stage == stage ? 1U : 0U;
        Connection *victim = nullptr;
        for (auto &item : connections) {
            if (item.stage != stage || item.closing) continue;
            if (!victim || by_source[item.source] > by_source[victim->source]) victim = &item;
        }
        if (victim) {
            victim->closing = true;
            victim->close();
            wake();
        }
        (void)changed.wait_for(lock, stop, 1s, [&] { return without_session() < config_.queued_connections; });
    }

    void admit(Socket &&socket, const char *source, std::stop_token stop) {
        std::unique_lock lock(mutex);
        make_room(lock, stop);
        if (stop.stop_requested() || without_session() >= config_.queued_connections) return;
        auto &connection = connections.emplace_back(std::move(socket), source);
        try {
            connection.thread = std::jthread([this, &connection] {
                bool entered = false;
                run_thread([&] { entered = enter(connection); });
                if (!entered) finish(connection);
            });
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

    template <class Work> static void run_thread(Work &&run) {
#ifndef _WIN32
        // A peer may close during an OpenSSL socket write. Block SIGPIPE only
        // in this thread so the application retains its own signal policy.
        sigset_t signals;
        sigemptyset(&signals);
        sigaddset(&signals, SIGPIPE);
        if (pthread_sigmask(SIG_BLOCK, &signals, nullptr) != 0) return;
#endif
        try {
            run();
        } catch (const std::bad_alloc &) {
            // Only a login that fails gets here.
        }
    }

    // Its locks are free when this returns.
    void finish(Connection &connection) {
        connection.session = {};
        connection.stream.reset();
        connection.tls.reset();
        if (connection.holds_place) give_back(connection);
        connection.close();
        set_stage(connection, Connection::Stage::finished);
    }

    // A logged-in client gets a place, or waits for one.
    bool enter_session(Connection &connection, std::stop_token stop) {
        set_stage(connection, Connection::Stage::waiting);
        std::unique_lock lock(mutex);
        if (!changed.wait_for(lock, stop, config_.io_timeout,
                              [&] { return count(Connection::Stage::session) < config_.max_clients; })) {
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

    // Logs the client in. After that it belongs to the other threads.
    bool enter(Connection &client) {
        const auto stop = client.stop.get_token();
        client.tls.reset(SSL_new(tls.get()));
        if (!client.tls) return false;
        client.stream = std::make_unique<TlsStream>(client.tls.get(), client.socket.get(), stop, config_);
        auto &stream = *client.stream;
        if (!stream.handshake(protocol_)) return false;

        stream.begin_authentication();
        if (api) { // Each request says who sends it.
            client.until = stream.patience();
            park(client);
            return true;
        }
        const auto status = login(stream, client.source, client.session);
        if (!status.ok()) {
            (void)stream.send_frame(UGARIT_WIRE_MSG_ERROR, error_body(status, true));
            return false;
        }
        if (!enter_session(client, stop)) {
            // The client reads the answer to its first query.
            Frame query;
            stream.begin_authentication();
            if (stream.read_frame(query, config_.max_frame_payload_bytes)) {
                (void)stream.send_frame(UGARIT_WIRE_MSG_ERROR, error_body(error(UGARIT_ERR_LIMIT_EXCEEDED, "All sessions of the server are in use")));
            }
            return false;
        }
        stream.end_authentication();
        client.until = stream.patience();
        park(client);
        return true;
    }

    // ---- Clients that wait -------------------------------------------------

    // A socket that sends to itself ends the wait for the others.
    bool open_waker() {
        sockaddr_in self{};
        self.sin_family = AF_INET;
        self.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        AddressLength length = sizeof(self);
        return waker.valid() && make_nonblocking(waker.get()) && bind(waker.get(), reinterpret_cast<const sockaddr *>(&self), length) == 0 &&
               getsockname(waker.get(), reinterpret_cast<sockaddr *>(&self), &length) == 0 &&
               connect(waker.get(), reinterpret_cast<const sockaddr *>(&self), length) == 0;
    }
    void wake() { (void)send(waker.get(), "", 1, 0); }

    void park(Connection &client) {
        {
            const std::lock_guard lock(mutex);
            arrivals.push_back(&client);
        }
        wake();
    }

    // The one thread for all sockets without a worker
    void run_waiter() {
        std::vector<Connection *> parked;
        std::vector<PollEntry> entries;
        Clock::time_point next_clean{};
        while (true) {
            bool ended = scope.expired();
            {
                const std::lock_guard lock(mutex);
                if (stopping) return;
                parked.insert(parked.end(), arrivals.begin(), arrivals.end());
                arrivals.clear();
                // Statements that got none of the shared sessions in time
                const auto now = Clock::now();
                while (!without_place.empty() && (ended || without_place.front()->until <= now)) {
                    ready.push_back(without_place.front());
                    without_place.pop_front();
                    work.notify_one();
                }
                extra.remove_if([](const Extra &one) { return one.done.load(); });
                // All workers may wait for a lock of a REST session, whose next request can come through any connection.
                if (api && api->any_transaction() && !ready.empty() && now - last_taken > 500ms) {
                    last_taken = now;
                    add_worker(true);
                }
            }
            if (api && Clock::now() >= next_clean) {
                api->clean();
                next_clean = Clock::now() + 1s;
            }
            entries.assign(1U, {waker.get(), POLLIN, 0});
            for (const auto *client : parked) {
                entries.push_back({client->socket.get(), static_cast<short>(client->wait == TlsStream::Step::write ? POLLOUT : POLLIN), 0});
            }
            if (!ended && poll_sockets(entries, 100ms) < 0) std::this_thread::sleep_for(10ms);
            if (entries[0].revents != 0) {
                std::array<char, 64> bytes{};
                while (recv(waker.get(), bytes.data(), static_cast<int>(bytes.size()), 0) > 0) {}
            }
            const auto now = Clock::now();
            std::size_t kept = 0;
            for (std::size_t i = 0; i < parked.size(); ++i) {
                auto &client = *parked[i];
                if (ended || client.stop.stop_requested() || (entries[i + 1U].revents == 0 && client.until <= now)) finish(client);
                else if (entries[i + 1U].revents != 0) enqueue(client);
                else parked[kept++] = &client;
            }
            parked.resize(kept);
        }
    }

    // ---- Workers -----------------------------------------------------------

    struct Extra {
        std::atomic<bool> done{false};
        std::jthread thread;
    };

    void enqueue(Connection &client) {
        const std::lock_guard lock(mutex);
        if (!client.in_transaction) {
            if (ready.empty()) last_taken = Clock::now();
            ready.push_back(&client);
            work.notify_one();
            return;
        }
        // All workers may wait for a lock that this client holds, so it never waits for them.
        urgent.push_back(&client);
        work.notify_one();
        if (urgent.size() > idle && !stopping) add_worker(false);
    }

    // One that ends when nothing is urgent. any: it can begin with another client. The caller holds the mutex.
    void add_worker(bool any) {
        auto &one = extra.emplace_back();
        try {
            one.thread = std::jthread([this, any, &one] {
                run_thread([this, any] { run_worker(true, any); });
                one.done = true;
            });
        } catch (const std::system_error &) {
            extra.pop_back(); // The next worker takes it.
        }
    }

    void run_worker(bool temporary, bool any = false) {
        std::unique_lock lock(mutex);
        while (true) {
            if (!temporary) {
                ++idle;
                work.wait(lock, [&] { return stopping || !urgent.empty() || !ready.empty(); });
                --idle;
            }
            if (stopping || (temporary && urgent.empty() && (!std::exchange(any, false) || ready.empty()))) return;
            auto &queue = urgent.empty() ? ready : urgent;
            if (urgent.empty()) last_taken = Clock::now();
            auto &client = *queue.front();
            queue.pop_front();
            lock.unlock();
            bool alive = false;
            try {
                alive = serve(client);
            } catch (const std::bad_alloc &) {
                // Close this connection if allocating its buffers fails.
            }
            if (!alive) finish(client);
            lock.lock();
        }
    }

    // Whether another client needs this worker
    bool busy() {
        const std::lock_guard lock(mutex);
        return stopping || idle == 0U || !ready.empty() || !urgent.empty();
    }

    // Goes on with a client until it has to wait. False: the connection has ended.
    // Afterwards the client belongs to another thread.
    bool serve(Connection &client) {
        auto &stream = *client.stream;
        using Step = TlsStream::Step;
        const auto fail = [&](ugarit_status_t code, const char *message) {
            stream.answer(UGARIT_WIRE_MSG_ERROR, error_body(error(code, message)));
        };
        for (bool answered = false;;) {
            if (stream.stopped() || stream.expired() || scope.expired()) return false;
            auto step = stream.flush();
            if (step == Step::done && client.last_answer) return false;
            if (step == Step::done && !client.complete) {
                if (answered && std::exchange(answered, false)) {
                    // A client that sends many statements at once takes turns with the others.
                    const std::lock_guard lock(mutex);
                    if (!ready.empty() && !client.in_transaction) {
                        ready.push_back(&client);
                        work.notify_one();
                        return true;
                    }
                }
                if (api) {
                    auto state = rest::Reader::State::more;
                    step = stream.receive(client.reader, client.request, config_.max_frame_payload_bytes, state);
                    if (step == Step::done) {
                        answer_request(client, state);
                        answered = true;
                        continue;
                    }
                } else {
                    step = stream.receive(client.frame, config_.max_frame_payload_bytes);
                }
                client.complete = step == Step::done;
                if (step == Step::failed) {
                    if (stream.frame_status != UGARIT_ERR_LIMIT_EXCEEDED) return false;
                    fail(UGARIT_ERR_LIMIT_EXCEEDED, "Frame exceeds configured maximum");
                    client.last_answer = true;
                    continue;
                }
            }
            if (step == Step::failed) return false;
            if (step != Step::done) {
                // The next statement often comes at once.
                if (!busy() && wait_for_socket(client.socket.get(), step == Step::write, Clock::now() + 5ms, client.stop.get_token())) continue;
                client.wait = step;
                client.until = stream.patience();
                if (client.until <= Clock::now()) return false;
                park(client);
                return true;
            }
            if (client.frame.header.msg_type != UGARIT_WIRE_MSG_QUERY) {
                client.complete = false;
                if (TlsStream::is_cancel(client.frame.header)) continue; // Its statement has ended.
                fail(UGARIT_ERR_INVALID_ARG, "SQL query frame required");
                client.last_answer = true;
                continue;
            }
            switch (take_place(client)) {
            case Place::later: return true;
            case Place::none:
                fail(UGARIT_ERR_LIMIT_EXCEEDED, "All sessions of the server are in use");
                break;
            case Place::here: run_statement(client); break;
            }
            Frame().payload.swap(client.frame.payload);
            client.complete = false;
            answered = true;
        }
    }

    void run_statement(Connection &client) {
        auto &stream = *client.stream;
        sql::QueryResult result;
        auto status = Status::Ok();
        {
            stream.begin_statement();
            const CancelRequestScope cancel(stream);
            const auto text = std::span(client.frame.payload).first(client.frame.header.payload_len);
            status = db.execute_sql_bounded(client.session, string_view_of(text), result, {}, config_.max_frame_payload_bytes);
        }
        client.in_transaction = client.session.in_transaction();
        if (client.holds_place && !client.in_transaction) give_back(client);
        ResultPacket body(config_.max_frame_payload_bytes);
        if (status.ok() && !body.encode(result)) status = error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit");
        if (status.ok()) stream.answer(UGARIT_WIRE_MSG_RESULT, body.bytes);
        else stream.answer(UGARIT_WIRE_MSG_ERROR, error_body(status));
    }

    // ---- HTTP --------------------------------------------------------------

    rest::Api::Limits rest_limits() const {
        return {config_.max_clients, std::max<std::size_t>(1U, config_.connection_workers / 2U), config_.idle_timeout, config_.session_timeout};
    }

    rest::Api::Backend backend() {
        return {[this](const std::string &user, const std::string &password, const std::string &source, SqlSession &out) {
                    const auto now = [] {
                        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count());
                    };
                    auto status = limiter.check_allowed("", source, now());
                    if (status.ok()) status = limiter.check_allowed(user, source, now());
                    if (!status.ok()) return status;
                    status = db.authenticate(user, password, out);
                    if (status.ok()) limiter.record_success(user, source);
                    else if (status.code == UGARIT_ERR_PERMISSION_DENIED) limiter.record_failure(user, source, now());
                    return status;
                },
                [this](SqlSession &session, std::string_view sql, sql::QueryResult &out) {
                    return db.execute_sql_bounded(session, sql, out, {}, config_.max_frame_payload_bytes);
                },
                [](const SqlSession &session) { return session.in_transaction(); },
                [](const Status &status) { return sanitize_wire_error_message(status, false); }};
    }

    void answer_request(Connection &client, rest::Reader::State state) {
        auto &stream = *client.stream;
        using State = rest::Reader::State;
        rest::Response response;
        if (state == State::wants_continue) {
            response.status = 100;
            stream.answer(rest::http_text(response, true));
            return;
        }
        if (state != State::done) {
            response.status = state == State::too_large ? 413 : 400;
            response.body = "{\"error\":{\"code\":1,\"name\":\"UGARIT_ERR_INVALID_ARG\",\"detail\":0,\"message\":\"" +
                            std::string(state == State::too_large ? "The request is too large" : "The request is not valid HTTP") + "\"}}";
            client.last_answer = true;
            stream.answer(rest::http_text(response, false));
            return;
        }
        stream.begin_statement();
        const CancelRequestScope cancel(stream);
        auto outcome = api->handle(client.request, client.source);
        client.in_transaction = outcome.in_transaction;
        bool keep = client.request.keep_alive;
        if (outcome.known && !client.known) {
            // From now on it does not count as a client that logs in.
            const std::lock_guard lock(mutex);
            client.known = count(Connection::Stage::session) < config_.max_clients;
            if (client.known) client.stage = Connection::Stage::session;
            else keep = false;
        }
        if (client.known) stream.end_authentication();
        client.last_answer = !keep;
        client.request = {};
        stream.answer(rest::http_text(outcome.response, keep));
    }

    // ---- Shared sessions ---------------------------------------------------

    enum class Place { here, later, none };

    Place take_place(Connection &client) {
        if (config_.shared_sessions == 0U || client.holds_place) return Place::here;
        const std::lock_guard lock(mutex);
        if (places < config_.shared_sessions) {
            ++places;
            client.holds_place = true;
            client.waits_for_place = false;
            return Place::here;
        }
        if (std::exchange(client.waits_for_place, !client.waits_for_place)) return Place::none; // It has waited long enough.
        client.until = Clock::now() + config_.io_timeout;
        without_place.push_back(&client);
        return Place::later;
    }

    void give_back(Connection &client) {
        const std::lock_guard lock(mutex);
        client.holds_place = false;
        if (without_place.empty()) {
            --places;
            return;
        }
        // The next statement in the line gets it.
        auto &next = *without_place.front();
        without_place.pop_front();
        next.holds_place = true;
        next.waits_for_place = false;
        ready.push_back(&next);
        work.notify_one();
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
    std::condition_variable work; // For the workers
    bool stopping = false;
    std::size_t idle = 0;   // Workers without a client
    std::size_t places = 0; // Shared sessions in use
    Clock::time_point last_taken{}; // From ready
    std::unique_ptr<rest::Api> api; // Only for HTTP
    std::vector<Connection *> arrivals;
    std::deque<Connection *> urgent, ready, without_place;
    Socket waker{socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)};
    std::list<Connection> connections;
    // All threads join before the members above are destroyed.
    std::list<Extra> extra;
    std::vector<std::jthread> workers;
    std::jthread waiter, acceptor;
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
    auto used = config;
    if (used.max_clients == 0U) used.max_clients = session_limit();
    if (config.connection_workers == 0 || config.connection_workers > session_limit() ||
        used.max_clients > session_limit() || config.shared_sessions > session_limit() ||
        config.queued_connections == 0 || config.queued_connections > 256 ||
        config.io_timeout < 1s || config.io_timeout > 60s ||
        config.session_timeout < 0s || config.session_timeout > 24h ||
        config.handshake_timeout < 1s || config.handshake_timeout > 5min ||
        config.auth_timeout < 1s || config.auth_timeout > 5min ||
        config.idle_timeout < 1s || config.idle_timeout > 24h ||
        (config.rest && (local_protocol_only || config.shared_sessions != 0U)) || config.max_frame_payload_bytes < 16 || config.max_frame_payload_bytes > packet_limit) {
        return error(UGARIT_ERR_INVALID_ARG, "Invalid TLS connection bounds");
    }
    struct Secret {
        std::array<std::uint8_t, 32> bytes{};
        ~Secret() { ugarit_crypto_cleanse(bytes.data(), bytes.size()); }
    } secret;
    auto status = db.authorize_listener(operator_session, secret.bytes);
    if (!status.ok()) return status;
    const int family = listen_address.find(':') == std::string_view::npos ? AF_INET : AF_INET6;
    auto server = std::make_unique<Impl>(db, operator_session.database_scope_, used, local_protocol_only, family, secret.bytes);
    status = server->open(listen_address);
    if (status.ok()) impl_ = std::move(server);
    return status;
}

void TlsServer::stop() noexcept { impl_.reset(); }

std::uint16_t TlsServer::port() const noexcept { return impl_ ? impl_->port : 0; }

} // namespace ugarit::dbms
