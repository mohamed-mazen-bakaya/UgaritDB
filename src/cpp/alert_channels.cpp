#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <wincrypt.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <syslog.h>
#include <unistd.h>
#endif

#include "json.hpp"
#include "ugarit/dbms/alerts.hpp"
#include "ugarit/framework/crypto_openssl.h"

#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <ctime>
#include <optional>

namespace ugarit::dbms {
namespace {

using framework::Status;
using Clock = std::chrono::steady_clock;

constexpr std::chrono::seconds time_limit{10}; // For one message

Status error(ugarit_status_t code, std::string message) { return Status::Error(code, framework::StatusDetail::NONE, std::move(message)); }
Status invalid(std::string message) { return error(UGARIT_ERR_INVALID_ARG, std::move(message)); }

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

struct Address {
    std::string host, port, path;
    bool local() const { return host == "localhost" || host == "127.0.0.1" || host == "::1"; }
};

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

// A connection that is given up after time_limit, whatever the other side does
class Line {
public:
    Line() = default;
    Line(const Line &) = delete;
    Line &operator=(const Line &) = delete;
    ~Line() {
        if (ssl_ != nullptr) SSL_free(ssl_);
        if (context_ != nullptr) SSL_CTX_free(context_);
        if (socket_ != no_socket) close_socket(socket_);
    }

    Status connect(const Address &address) {
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo *found = nullptr;
        if (getaddrinfo(address.host.c_str(), address.port.c_str(), &hints, &found) != 0) return failed("has no known address");
        const std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> owner(found, &freeaddrinfo);
        for (const auto *one = found; one != nullptr; one = one->ai_next) {
            if (socket_ != no_socket) close_socket(socket_);
            socket_ = ::socket(one->ai_family, one->ai_socktype, one->ai_protocol);
            if (socket_ == no_socket) continue;
#ifdef _WIN32
            u_long on = 1;
            const bool ready = ioctlsocket(socket_, FIONBIO, &on) == 0;
            const auto size = static_cast<int>(one->ai_addrlen);
#else
            const bool ready = fcntl(socket_, F_SETFL, fcntl(socket_, F_GETFL) | O_NONBLOCK) == 0 && fcntl(socket_, F_SETFD, FD_CLOEXEC) == 0;
            const auto size = one->ai_addrlen;
#endif
            if (!ready) continue;
            if (::connect(socket_, one->ai_addr, size) == 0) return Status::Ok();
            if (!would_block() || !wait(true)) continue;
            int problem = 0;
            socklen_t length = sizeof(problem);
            if (getsockopt(socket_, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&problem), &length) == 0 && problem == 0) return Status::Ok();
        }
        return failed("cannot be reached");
    }

    Status secure(const std::string &host, const std::string &ca_file) {
        context_ = SSL_CTX_new(TLS_client_method());
        if (context_ == nullptr || SSL_CTX_set_min_proto_version(context_, TLS1_2_VERSION) != 1) return failed("TLS cannot start");
        if (!ca_file.empty()) {
            if (SSL_CTX_load_verify_locations(context_, ca_file.c_str(), nullptr) != 1) return failed("the file with trusted certificates cannot be read");
        } else {
            (void)SSL_CTX_set_default_verify_paths(context_);
#ifdef _WIN32
            if (const auto store = CertOpenSystemStoreW(0, L"ROOT")) {
                const CERT_CONTEXT *one = nullptr;
                while ((one = CertEnumCertificatesInStore(store, one)) != nullptr) {
                    const auto *bytes = one->pbCertEncoded;
                    if (auto *certificate = d2i_X509(nullptr, &bytes, static_cast<long>(one->cbCertEncoded))) {
                        (void)X509_STORE_add_cert(SSL_CTX_get_cert_store(context_), certificate);
                        X509_free(certificate);
                    }
                }
                CertCloseStore(store, 0);
            }
#endif
        }
        SSL_CTX_set_verify(context_, SSL_VERIFY_PEER, nullptr);
        ssl_ = SSL_new(context_);
        if (ssl_ == nullptr || SSL_set_fd(ssl_, static_cast<int>(socket_)) != 1) return failed("TLS cannot start");
        // The certificate must be for this address or this name.
        if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl_), host.c_str()) != 1 &&
            (X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl_), host.c_str(), 0) != 1 || SSL_set_tlsext_host_name(ssl_, host.c_str()) != 1)) return failed("TLS cannot start");
        while (true) {
            const auto result = SSL_connect(ssl_);
            if (result == 1) return Status::Ok();
            if (again(result)) continue;
            const auto reason = SSL_get_verify_result(ssl_);
            return failed(reason == X509_V_OK ? "TLS failed" : std::string("its certificate is not trusted: ") + X509_verify_cert_error_string(reason));
        }
    }

    Status send(std::string_view text) {
        while (!text.empty()) {
            std::size_t count = 0;
            if (ssl_ != nullptr) {
                const auto result = SSL_write_ex(ssl_, text.data(), text.size(), &count);
                if (result != 1 && !again(result)) return failed("does not take the message");
            } else {
#ifdef _WIN32
                const auto result = ::send(socket_, text.data(), static_cast<int>(text.size()), 0);
#else
#ifdef MSG_NOSIGNAL
                const auto result = ::send(socket_, text.data(), text.size(), MSG_NOSIGNAL);
#else
                const auto result = ::send(socket_, text.data(), text.size(), 0);
#endif
#endif
                if (result < 0 && (!would_block() || !wait(true))) return failed("does not take the message");
                count = result > 0 ? static_cast<std::size_t>(result) : 0U;
            }
            text.remove_prefix(count);
        }
        return Status::Ok();
    }

    // Without the end of the line
    Status receive(std::string &line) {
        while (true) {
            if (const auto end = received_.find('\n'); end != std::string::npos) {
                line = received_.substr(0, end);
                received_.erase(0, end + 1U);
                while (line.ends_with('\r')) line.pop_back();
                return Status::Ok();
            }
            if (received_.size() > 8192U) return failed("sends an answer that is too long");
            std::array<char, 2048> part{};
            std::size_t count = 0;
            if (ssl_ != nullptr) {
                const auto result = SSL_read_ex(ssl_, part.data(), part.size(), &count);
                if (result != 1 && !again(result)) return failed("does not answer");
            } else {
                const auto result = ::recv(socket_, part.data(), part.size(), 0);
                if (result == 0 || (result < 0 && (!would_block() || !wait(false)))) return failed("does not answer");
                count = result > 0 ? static_cast<std::size_t>(result) : 0U;
            }
            received_.append(part.data(), count);
        }
    }

    // What came before TLS began is not part of it.
    [[nodiscard]] bool nothing_waits() const { return received_.empty(); }
    static Status failed(const std::string &why) { return error(UGARIT_ERR_IO, "The receiver of the alert: " + why); }

private:
    bool wait(bool write) const {
        const auto left = std::chrono::ceil<std::chrono::milliseconds>(until_ - Clock::now()).count();
        if (left <= 0) return false;
#ifdef _WIN32
        WSAPOLLFD entry{socket_, static_cast<SHORT>(write ? POLLOUT : POLLIN), 0};
        return WSAPoll(&entry, 1, static_cast<int>(left)) > 0;
#else
        pollfd entry{socket_, static_cast<short>(write ? POLLOUT : POLLIN), 0};
        const auto ready = ::poll(&entry, 1, static_cast<int>(left));
        return ready > 0 || (ready < 0 && errno == EINTR);
#endif
    }
    bool again(int result) const {
        const auto reason = SSL_get_error(ssl_, result);
        return (reason == SSL_ERROR_WANT_READ && wait(false)) || (reason == SSL_ERROR_WANT_WRITE && wait(true));
    }

    [[no_unique_address]] Sockets sockets_;
    Clock::time_point until_ = Clock::now() + time_limit;
    Socket socket_ = no_socket;
    SSL_CTX *context_ = nullptr;
    SSL *ssl_ = nullptr;
    std::string received_;
};

std::tm utc(std::int64_t time) {
    const auto seconds = static_cast<std::time_t>(time);
    std::tm out{};
#ifdef _WIN32
    gmtime_s(&out, &seconds);
#else
    gmtime_r(&seconds, &out);
#endif
    return out;
}

std::string time_text(std::int64_t time, const char *format) {
    const auto parts = utc(time);
    std::array<char, 64> out{};
    return {out.data(), std::strftime(out.data(), out.size(), format, &parts)};
}

std::string subject(const AlertMessage &message) {
    return std::string(message.over ? "[over] " : "[alert] ") + "UgaritDB on " + message.host + ": " + message.name;
}

std::string base64(std::string_view text) {
    std::string out((text.size() + 2U) / 3U * 4U + 1U, '\0');
    const auto size = EVP_EncodeBlock(reinterpret_cast<unsigned char *>(out.data()), reinterpret_cast<const unsigned char *>(text.data()), static_cast<int>(text.size()));
    out.resize(static_cast<std::size_t>(size));
    return out;
}

bool mail_address(std::string_view text) {
    const auto at = text.find('@');
    return at != 0U && at != std::string_view::npos && at + 1U < text.size() && text.size() < 255U && printable(text) &&
           text.find_first_of("<>,;:\"\\()[]") == std::string_view::npos && text.find('@', at + 1U) == std::string_view::npos;
}

Status send_mail(const MailAccount &account, const Address &server, bool tls, const std::vector<std::string> &receivers, const AlertMessage &message) {
    Line line;
    // Sends a command, and wants an answer that begins with this digit.
    const auto say = [&](const std::string &command, char wanted, std::string *all = nullptr) -> Status {
        if (!command.empty()) {
            const auto status = line.send(command + "\r\n");
            if (!status.ok()) return status;
        }
        std::string answer;
        do {
            const auto status = line.receive(answer);
            if (!status.ok()) return status;
            if (answer.size() < 3U) return Line::failed("is not a mail server");
            if (all != nullptr) *all += answer.substr(std::min<std::size_t>(4U, answer.size())) + '\n';
        } while (answer.size() > 3U && answer[3] == '-');
        if (answer[0] != wanted) return Line::failed("the mail server answered " + answer.substr(0, 3));
        return Status::Ok();
    };
    auto status = line.connect(server);
    if (status.ok() && tls) status = line.secure(server.host, account.ca_file);
    if (status.ok()) status = say("", '2');
    const std::string hello = "EHLO ugaritdb";
    std::string offers;
    if (status.ok()) status = say(hello, '2', &offers);
    if (status.ok() && !tls) {
        if (offers.find("STARTTLS\n") != std::string::npos) {
            status = say("STARTTLS", '2');
            if (status.ok() && !line.nothing_waits()) status = Line::failed("mixes plain text and TLS");
            if (status.ok()) status = line.secure(server.host, account.ca_file);
            if (status.ok()) status = say(hello, '2');
        } else if (!server.local()) {
            status = Line::failed("does not offer STARTTLS");
        }
    }
    if (status.ok() && !account.user.empty()) {
        auto secret = std::string(1, '\0') + account.user + '\0' + account.password;
        auto command = "AUTH PLAIN " + base64(secret);
        ugarit_crypto_cleanse(secret.data(), secret.size());
        status = say(command, '2');
        ugarit_crypto_cleanse(command.data(), command.size());
    }
    if (status.ok()) status = say("MAIL FROM:<" + account.from + ">", '2');
    for (const auto &receiver : receivers) {
        if (status.ok()) status = say("RCPT TO:<" + receiver + ">", '2');
    }
    if (status.ok()) status = say("DATA", '3');
    if (!status.ok()) return status;
    std::array<std::uint8_t, 12> random{};
    (void)ugarit_crypto_random_bytes(random.data(), random.size());
    std::string id;
    for (const auto byte : random) id += "0123456789abcdef"[byte >> 4U], id += "0123456789abcdef"[byte & 15U];
    const auto now = static_cast<std::int64_t>(std::time(nullptr));
    const auto parts = utc(now);
    constexpr std::array<const char *, 7> days{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    constexpr std::array<const char *, 12> months{"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    std::string text = "From: UgaritDB <" + account.from + ">\r\nTo: ";
    for (std::size_t i = 0; i < receivers.size(); ++i) text += (i != 0U ? ",\r\n " : "") + receivers[i];
    text += "\r\nSubject: =?UTF-8?B?";
    // A coded word has at most 75 characters.
    auto title = subject(message).substr(0, 200);
    while (title.size() > 42U) {
        auto cut = std::size_t{42};
        while (cut > 38U && (static_cast<unsigned char>(title[cut]) & 0xC0U) == 0x80U) --cut;
        text += base64(title.substr(0, cut)) + "?=\r\n =?UTF-8?B?";
        title.erase(0, cut);
    }
    text += base64(title) + "?=\r\nDate: " + days[static_cast<std::size_t>(parts.tm_wday)] + time_text(now, ", %d ") + months[static_cast<std::size_t>(parts.tm_mon)] +
            time_text(now, " %Y %H:%M:%S +0000") + "\r\nMessage-ID: <" + id + account.from.substr(account.from.find('@')) +
            ">\r\nAuto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n";
    const auto body = base64(message.text + "\r\n\r\n" + (message.over ? "Over since " : "Since ") + time_text(message.time, "%Y-%m-%d %H:%M:%S UTC") + "\r\n");
    for (std::size_t i = 0; i < body.size(); i += 76U) text += body.substr(i, 76U) + "\r\n";
    status = say(text + ".", '2');
    if (status.ok()) (void)line.send("QUIT\r\n"); // The message is delivered, whatever comes now.
    return status;
}

Status send_web(const Address &address, bool tls, const std::string &ca_file, const AlertMessage &message) {
    const auto body = "{\"text\":" + json::quote(subject(message) + ". " + message.text) + ",\"alert\":" + json::quote(message.name) + ",\"state\":\"" +
                      (message.over ? "over" : "active") + "\",\"detail\":" + json::quote(message.text) + ",\"host\":" + json::quote(message.host) +
                      ",\"time\":\"" + time_text(message.time, "%Y-%m-%dT%H:%M:%SZ") + "\"}";
    const bool v6 = address.host.find(':') != std::string::npos;
    Line line;
    auto status = line.connect(address);
    if (status.ok() && tls) status = line.secure(address.host, ca_file);
    if (status.ok()) {
        status = line.send("POST " + address.path + " HTTP/1.1\r\nHost: " + (v6 ? '[' + address.host + ']' : address.host) + ':' + address.port +
                           "\r\nUser-Agent: UgaritDB\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
    }
    std::string answer;
    if (status.ok()) status = line.receive(answer);
    if (!status.ok()) return status;
    const auto code = answer.starts_with("HTTP/1.") && answer.size() >= 12U ? answer.substr(9, 3) : std::string{};
    if (code.empty()) return Line::failed("is not a web server");
    return code[0] == '2' ? Status::Ok() : Line::failed("the web server answered " + code);
}

} // namespace

Status web_channel(const std::string &url, const std::string &ca_file, AlertChannel &out) {
    const bool tls = url.starts_with("https://");
    Address address;
    if ((!tls && !url.starts_with("http://")) || !parse_address(std::string_view(url).substr(tls ? 8U : 7U), tls ? "443" : "80", address)) {
        return invalid("The web address for alerts must be like https://host/path");
    }
    if (!tls && !address.local()) return invalid("The web address for alerts must begin with https://, except on this computer");
    address.path.resize(std::min(address.path.find('#'), address.path.size()));
    out = {"web", [=](const AlertMessage &message) { return send_web(address, tls, ca_file, message); }};
    return Status::Ok();
}

Status mail_channel(const MailAccount &account, AlertChannel &out) {
    const bool tls = account.server.starts_with("smtps://");
    Address server;
    if ((!tls && !account.server.starts_with("smtp://")) ||
        !parse_address(std::string_view(account.server).substr(tls ? 8U : 7U), tls ? "465" : "587", server) || server.path != "/") {
        return invalid("The mail server for alerts must be like smtps://host:465 or smtp://host:587");
    }
    std::vector<std::string> receivers;
    for (std::size_t begin = 0; begin <= account.to.size();) {
        const auto end = std::min(account.to.find(',', begin), account.to.size());
        auto one = account.to.substr(begin, end - begin);
        std::erase(one, ' ');
        receivers.push_back(std::move(one));
        begin = end + 1U;
    }
    if (!mail_address(account.from) || !std::all_of(receivers.begin(), receivers.end(), mail_address)) {
        return invalid("Alerts by e-mail need the address of a sender and of one or more receivers");
    }
    if (account.user.find('\0') != std::string::npos || account.password.find('\0') != std::string::npos) return invalid("The mail account for alerts is not valid");
    out = {"mail", [=](const AlertMessage &message) { return send_mail(account, server, tls, receivers, message); }};
    return Status::Ok();
}

AlertChannel system_log_channel() {
    return {"system log", [](const AlertMessage &message) {
                const auto text = subject(message) + ". " + message.text;
#ifdef _WIN32
                const auto log = RegisterEventSourceW(nullptr, L"UgaritDB");
                if (log == nullptr) return error(UGARIT_ERR_IO, "The event log cannot be opened");
                std::wstring wide(text.size(), L'\0');
                wide.resize(static_cast<std::size_t>(MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), wide.data(), static_cast<int>(wide.size()))));
                const wchar_t *lines = wide.c_str();
                const bool done = ReportEventW(log, message.over ? EVENTLOG_INFORMATION_TYPE : EVENTLOG_ERROR_TYPE, 0, message.over ? 2U : 1U, nullptr, 1, 0, &lines, nullptr) != 0;
                DeregisterEventSource(log);
                return done ? Status::Ok() : error(UGARIT_ERR_IO, "The event log does not take the message");
#else
                ::syslog(LOG_DAEMON | (message.over ? LOG_NOTICE : LOG_CRIT), "%s", text.c_str());
                return Status::Ok();
#endif
            }};
}

} // namespace ugarit::dbms
