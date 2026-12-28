#include "my_wire.hpp"

#ifndef _WIN32
#include <poll.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <utility>

namespace ugarit::connectors::mysqlproxy {

namespace {

constexpr std::size_t kPart = 0xFFFFFF;       // the longest part of a packet
constexpr std::size_t kFlushAt = 256U * 1024U; // rows are sent in blocks of this size

// A value of a result in the binary form of prepared statements
void put_binary(std::string &out, const Column &c, const std::string &text) {
    switch (c.type) {
    case kTiny:
        return put_int(out, static_cast<std::uint64_t>(std::strtoll(text.c_str(), nullptr, 10)), 1);
    case kShort:
    case kYear:
        return put_int(out, static_cast<std::uint64_t>(std::strtoll(text.c_str(), nullptr, 10)), 2);
    case kLong:
    case kInt24:
        return put_int(out, static_cast<std::uint64_t>(std::strtoll(text.c_str(), nullptr, 10)), 4);
    case kLongLong:
        return put_int(out, (c.flags & kUnsigned) != 0 ? std::strtoull(text.c_str(), nullptr, 10) : static_cast<std::uint64_t>(std::strtoll(text.c_str(), nullptr, 10)), 8);
    case kDouble: {
        const double d = std::strtod(text.c_str(), nullptr);
        std::uint64_t bits = 0;
        std::memcpy(&bits, &d, sizeof(bits));
        return put_int(out, bits, 8);
    }
    case kDate:
    case kDateTime:
    case kTimestamp: { // 2026-01-31 10:20:30.5
        const auto number = [&](std::size_t at, std::size_t n) {
            std::uint64_t v = 0;
            for (std::size_t i = at; i < at + n; ++i) v = v * 10 + (i < text.size() && text[i] >= '0' && text[i] <= '9' ? static_cast<std::uint64_t>(text[i] - '0') : 0);
            return v;
        };
        const std::uint64_t micros = number(20, 6);
        const bool clock = c.type != kDate && (micros != 0 || number(11, 2) != 0 || number(14, 2) != 0 || number(17, 2) != 0);
        put_int(out, clock ? (micros != 0 ? 11 : 7) : 4, 1);
        put_int(out, number(0, 4), 2);
        put_int(out, number(5, 2), 1);
        put_int(out, number(8, 2), 1);
        if (clock) {
            put_int(out, number(11, 2), 1);
            put_int(out, number(14, 2), 1);
            put_int(out, number(17, 2), 1);
            if (micros != 0) put_int(out, micros, 4);
        }
        return;
    }
    default:
        return put_text(out, text);
    }
}

} // namespace

Result failure(std::uint16_t code, std::string sqlstate, std::string message) {
    Result out;
    out.code = code;
    out.sqlstate = std::move(sqlstate);
    out.message = std::move(message);
    return out;
}

void close_socket(SocketHandle sock) noexcept {
    if (sock == kInvalidSocket) return;
#ifdef _WIN32
    closesocket(sock);
#else
    ::close(sock);
#endif
}

Channel::Channel(SocketHandle sock) : sock_(sock) {
    // A client that stops in the middle of a packet must not hold its thread for ever.
    const auto limit = [&](int option, int seconds) {
#ifdef _WIN32
        const DWORD wait = static_cast<DWORD>(seconds) * 1000U;
#else
        const timeval wait{seconds, 0};
#endif
        (void)setsockopt(sock_, SOL_SOCKET, option, reinterpret_cast<const char *>(&wait), sizeof(wait));
    };
    limit(SO_RCVTIMEO, 10);
    limit(SO_SNDTIMEO, 60);
}

Channel::~Channel() {
    if (ssl_ != nullptr) {
        if (good_) (void)SSL_shutdown(ssl_);
        SSL_free(ssl_);
    }
}

bool Channel::start_tls(SSL_CTX *context) {
    ssl_ = SSL_new(context);
    if (ssl_ != nullptr) (void)SSL_clear_mode(ssl_, SSL_MODE_AUTO_RETRY);
    good_ = ssl_ != nullptr && SSL_set_fd(ssl_, static_cast<int>(sock_)) == 1 && SSL_accept(ssl_) == 1;
    return good_;
}

void Channel::set_deadline(int seconds) {
    deadline_.reset();
    if (seconds > 0) deadline_ = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
}

void Channel::end() {
    ended_.store(true, std::memory_order_relaxed);
#ifdef _WIN32
    (void)::shutdown(sock_, SD_BOTH); // This does not wake a thread that already waits for data.
#else
    (void)::shutdown(sock_, SHUT_RDWR);
#endif
}

bool Channel::wait_for_data() {
    if (ssl_ != nullptr && SSL_pending(ssl_) > 0) return true;
    while (!ended_.load(std::memory_order_relaxed) && (!deadline_ || std::chrono::steady_clock::now() < *deadline_)) {
#ifdef _WIN32
        WSAPOLLFD waits{sock_, POLLIN, 0};
        const int ready = WSAPoll(&waits, 1, 250);
#else
        pollfd waits{sock_, POLLIN, 0};
        const int ready = ::poll(&waits, 1, 250);
#endif
        if (ready > 0) return true;
    }
    return false;
}

bool Channel::read_bytes(char *to, std::size_t n) {
    while (n > 0 && good_) {
        const int want = static_cast<int>(std::min<std::size_t>(n, 1U << 30U));
        int got = 0;
        if (wait_for_data()) {
            if (ssl_ == nullptr) {
                got = static_cast<int>(::recv(sock_, to, static_cast<std::size_t>(want), 0));
            } else {
                got = SSL_read(ssl_, to, want);
                if (got <= 0 && SSL_get_error(ssl_, got) == SSL_ERROR_WANT_READ) continue; // a part that is not data
            }
        }
        if (got <= 0) {
            good_ = false;
            break;
        }
        to += got;
        n -= static_cast<std::size_t>(got);
    }
    return good_;
}

bool Channel::write_bytes(const char *from, std::size_t n) {
    while (n > 0 && good_) {
        const int want = static_cast<int>(std::min<std::size_t>(n, 1U << 30U));
        const int sent = ssl_ != nullptr ? SSL_write(ssl_, from, want) : static_cast<int>(::send(sock_, from, static_cast<std::size_t>(want), 0));
        if (sent <= 0) {
            good_ = false;
            break;
        }
        from += sent;
        n -= static_cast<std::size_t>(sent);
    }
    return good_;
}

bool Channel::read(std::string &packet, std::size_t longest) {
    packet.clear();
    for (;;) {
        std::array<char, 4> head{};
        if (!read_bytes(head.data(), head.size())) return false;
        const auto byte = [&](std::size_t i) { return static_cast<std::size_t>(static_cast<unsigned char>(head[i])); };
        const std::size_t n = byte(0) | (byte(1) << 8U) | (byte(2) << 16U);
        sequence_ = static_cast<std::uint8_t>(byte(3) + 1);
        if (packet.size() + n > longest) return false;
        const std::size_t old = packet.size();
        packet.resize(old + n);
        if (!read_bytes(packet.data() + old, n)) return false;
        if (n < kPart) return true;
    }
}

void Channel::write(std::string_view payload) {
    for (;;) {
        const std::string_view part = payload.substr(0, kPart);
        put_int(pending_, part.size(), 3);
        put_int(pending_, sequence_++, 1);
        pending_ += part;
        payload.remove_prefix(part.size());
        if (part.size() < kPart) break;
    }
    if (pending_.size() >= kFlushAt) (void)flush();
}

bool Channel::flush() {
    if (!pending_.empty()) (void)write_bytes(pending_.data(), pending_.size());
    pending_.clear();
    return good_;
}

void put_int(std::string &out, std::uint64_t v, int bytes) {
    for (int i = 0; i < bytes; ++i) out += static_cast<char>((v >> (8 * i)) & 0xFFU);
}

void put_length(std::string &out, std::uint64_t v) {
    if (v < 251) return put_int(out, v, 1);
    const int bytes = v < 0x10000U ? 2 : v < 0x1000000U ? 3 : 8;
    out += static_cast<char>(bytes == 2 ? 0xFC : bytes == 3 ? 0xFD : 0xFE);
    put_int(out, v, bytes);
}

void put_text(std::string &out, std::string_view s) {
    put_length(out, s.size());
    out += s;
}

std::string_view Reader::bytes(std::uint64_t n) {
    if (n > data_.size()) {
        good_ = false;
        data_ = {};
        return {};
    }
    const std::string_view out = data_.substr(0, static_cast<std::size_t>(n));
    data_.remove_prefix(out.size());
    return out;
}

std::uint64_t Reader::integer(std::size_t n) {
    std::uint64_t v = 0;
    const std::string_view b = bytes(n);
    for (std::size_t i = b.size(); i-- > 0;) v = (v << 8U) | static_cast<unsigned char>(b[i]);
    return v;
}

std::uint64_t Reader::length() {
    const std::uint64_t first = integer(1);
    return first == 0xFC ? integer(2) : first == 0xFD ? integer(3) : first == 0xFE ? integer(8) : first == 0xFB || first == 0xFF ? 0 : first;
}

std::string_view Reader::until_zero() {
    const std::size_t end = std::min(data_.find('\0'), data_.size());
    const std::string_view out = data_.substr(0, end);
    data_.remove_prefix(std::min(end + 1, data_.size()));
    return out;
}

void send_ok(Channel &to, std::uint32_t capabilities, std::uint16_t status, const Result &r, bool ends_rows) {
    (void)capabilities;
    std::string p;
    p += static_cast<char>(ends_rows ? 0xFE : 0x00);
    put_length(p, r.affected);
    put_length(p, r.last_id);
    put_int(p, status, 2);
    put_int(p, 0, 2);
    p += r.message;
    to.write(p);
}

void send_eof(Channel &to, std::uint16_t status) {
    std::string p(1, static_cast<char>(0xFE));
    put_int(p, 0, 2);
    put_int(p, status, 2);
    to.write(p);
}

void send_error(Channel &to, std::uint32_t capabilities, const Result &r) {
    std::string p(1, static_cast<char>(0xFF));
    put_int(p, r.code, 2);
    if ((capabilities & kProtocol41) != 0) {
        std::string state = r.sqlstate;
        state.resize(5, '0');
        p += "#" + state;
    }
    p += r.message;
    to.write(p);
}

std::string column_packet(const Column &c) {
    std::string p;
    put_text(p, "def");
    put_text(p, c.schema);
    put_text(p, c.table);
    put_text(p, c.org_table);
    put_text(p, c.name);
    put_text(p, c.org_name);
    put_length(p, 0x0C);
    put_int(p, c.charset, 2);
    put_int(p, c.length, 4);
    put_int(p, c.type, 1);
    put_int(p, c.flags, 2);
    put_int(p, c.decimals, 1);
    put_int(p, 0, 2);
    return p;
}

void send_columns(Channel &to, const std::vector<Column> &cols) {
    for (const Column &c : cols) to.write(column_packet(c));
}

bool send_rows(Channel &to, std::uint32_t capabilities, std::uint16_t status, const Result &r, bool binary) {
    const bool old_end = (capabilities & kDeprecateEof) == 0;
    std::string p;
    put_length(p, r.cols.size());
    to.write(p);
    send_columns(to, r.cols);
    if (old_end) send_eof(to, status);
    for (const Row &row : r.rows) {
        p.clear();
        if (binary) {
            p += '\0';
            std::string nulls((row.size() + 9) / 8, '\0');
            for (std::size_t i = 0; i < row.size(); ++i)
                if (!row[i]) nulls[(i + 2) / 8] = static_cast<char>(static_cast<unsigned char>(nulls[(i + 2) / 8]) | (1U << ((i + 2) % 8)));
            p += nulls;
        }
        for (std::size_t i = 0; i < row.size(); ++i) {
            if (row[i] && binary) put_binary(p, r.cols[i], *row[i]);
            else if (row[i]) put_text(p, *row[i]);
            else if (!binary) p += static_cast<char>(0xFB);
        }
        to.write(p);
        if (!to.good()) return false;
    }
    if (old_end) send_eof(to, status);
    else send_ok(to, capabilities, status, {}, true);
    return to.good();
}

} // namespace ugarit::connectors::mysqlproxy
