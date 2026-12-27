#ifdef _WIN32
#include <windows.h>
#else
#include <syslog.h>
#include <unistd.h>
#endif

#include "json.hpp"
#include "network.hpp"
#include "ugarit/dbms/alerts.hpp"
#include "ugarit/framework/crypto_openssl.h"

#include <openssl/evp.h>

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

using net::Address;
using net::parse_address;
using net::printable;
using Line = net::Connection;
constexpr const char *receiver_name = "The receiver of the alert";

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
    Line line(receiver_name, time_limit);
    // Sends a command, and wants an answer that begins with this digit.
    const auto say = [&](const std::string &command, char wanted, std::string *all = nullptr) -> Status {
        if (!command.empty()) {
            const auto status = line.send(command + "\r\n");
            if (!status.ok()) return status;
        }
        std::string answer;
        do {
            const auto status = line.receive_line(answer);
            if (!status.ok()) return status;
            if (answer.size() < 3U) return line.failed("is not a mail server");
            if (all != nullptr) *all += answer.substr(std::min<std::size_t>(4U, answer.size())) + '\n';
        } while (answer.size() > 3U && answer[3] == '-');
        if (answer[0] != wanted) return line.failed("the mail server answered " + answer.substr(0, 3));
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
            if (status.ok() && !line.nothing_waits()) status = line.failed("mixes plain text and TLS");
            if (status.ok()) status = line.secure(server.host, account.ca_file);
            if (status.ok()) status = say(hello, '2');
        } else if (!server.local()) {
            status = line.failed("does not offer STARTTLS");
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
    Line line(receiver_name, time_limit);
    auto status = line.connect(address);
    if (status.ok() && tls) status = line.secure(address.host, ca_file);
    if (status.ok()) {
        status = line.send("POST " + address.path + " HTTP/1.1\r\nHost: " + (v6 ? '[' + address.host + ']' : address.host) + ':' + address.port +
                           "\r\nUser-Agent: UgaritDB\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
    }
    std::string answer;
    if (status.ok()) status = line.receive_line(answer);
    if (!status.ok()) return status;
    const auto code = answer.starts_with("HTTP/1.") && answer.size() >= 12U ? answer.substr(9, 3) : std::string{};
    if (code.empty()) return line.failed("is not a web server");
    return code[0] == '2' ? Status::Ok() : line.failed("the web server answered " + code);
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
