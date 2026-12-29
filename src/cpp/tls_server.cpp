#include "ugarit/dbms/tls_server.hpp"
#include "ugarit/dbms/database.hpp"
#include "ugarit/framework/auth.hpp"
#include "ugarit/framework/bytes.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/frame_server.hpp"
#include "ugarit/framework/wire_frame.h"
#include "ugarit/framework/wire_message.hpp"
#include "rest.hpp"
#include "wire_messages.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cctype>
#include <chrono>
#include <string>
#include <utility>
#include <vector>

namespace ugarit::dbms {
namespace {

using framework::Status;
using Clock = std::chrono::steady_clock;
constexpr std::string_view local_protocol = "ugarit-d5-local";
constexpr std::string_view network_protocol = "ugarit-dbms-v1";
constexpr std::string_view http_protocol = "http/1.1";
constexpr std::size_t packet_limit = 16U * 1024U * 1024U;

Status error(ugarit_status_t code, const char *message) {
    return Status::Error(code, framework::StatusDetail::NONE, message);
}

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

    void number(std::uint64_t value, unsigned width) { framework::bytes::write_be(bytes, value, width); }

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

std::string sanitize_wire_error_message(const Status &status) {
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

} // namespace

// What the server of the framework asks the database
class TlsServer::Impl final : public framework::net::Service {
public:
    Impl(Database &database, std::weak_ptr<const int> generation, const TlsServerConfig &config)
        : db(database), scope(std::move(generation)), result_limit(config.max_frame_payload_bytes) {
        if (config.rest) {
            api = std::make_unique<rest::Api>(backend(), rest::Api::Limits{config.max_clients, std::max<std::size_t>(1U, config.connection_workers / 2U),
                                                                           config.idle_timeout, config.session_timeout});
        }
    }

    bool available() const override { return !scope.expired(); }

    Status find_user(const std::string &user, framework::AuthUserRecord &record, std::unique_ptr<framework::net::ServiceSession> &session) override {
        auto found = std::make_unique<Client>();
        const auto status = db.load_scram_verifier(user, record, found->session);
        session = std::move(found);
        return status;
    }

    Status confirm(framework::net::ServiceSession &session) override {
        const auto &pending = static_cast<Client &>(session).session;
        const auto generation = scope.lock();
        if (!generation || pending.database_scope_.lock() != generation) return error(UGARIT_ERR_PERMISSION_DENIED, "Authentication failed");
        return db.validate_scram_session(pending);
    }

    Answer run(framework::net::ServiceSession &session, std::string_view query) override {
        sql::QueryResult result;
        auto status = db.execute_sql_bounded(static_cast<Client &>(session).session, query, result, {}, result_limit);
        ResultPacket body(result_limit);
        if (status.ok() && !body.encode(result)) status = error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit");
        if (status.ok()) return {UGARIT_WIRE_MSG_RESULT, std::move(body.bytes)};
        return {UGARIT_WIRE_MSG_ERROR, framework::encode_error(status, sanitize_wire_error_message(status))};
    }

    HttpAnswer respond(const framework::http::Request &request, const std::string &source) override {
        auto outcome = api->handle(request, source);
        return {std::move(outcome.response), outcome.known, outcome.in_transaction};
    }

    framework::http::Response refuse(int status, std::string_view message) override {
        framework::http::Response response;
        response.status = status;
        response.body = "{\"error\":{\"code\":1,\"name\":\"UGARIT_ERR_INVALID_ARG\",\"detail\":0,\"message\":\"" + std::string(message) + "\"}}";
        return response;
    }

    bool any_transaction() const override { return api->any_transaction(); }
    void clean() override { api->clean(); }

    framework::net::FrameServer server;

    ~Impl() override { server.stop(); }

private:
    struct Client final : framework::net::ServiceSession {
        bool in_transaction() const override { return session.in_transaction(); }
        SqlSession session;
    };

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
                    return db.execute_sql_bounded(session, sql, out, {}, result_limit);
                },
                [](const SqlSession &session) { return session.in_transaction(); },
                [](const Status &status) { return sanitize_wire_error_message(status); }};
    }

    Database &db;
    std::weak_ptr<const int> scope;
    std::size_t result_limit;
    framework::AuthRateLimiter limiter; // Of logins over HTTP
    std::unique_ptr<rest::Api> api;     // Only for HTTP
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
    framework::net::ServerConfig server;
    server.certificate_file = config.certificate_file;
    server.private_key_file = config.private_key_file;
    server.port = config.port;
    server.protocol = config.rest ? http_protocol : local_protocol_only ? local_protocol : network_protocol;
    server.only_this_computer = local_protocol_only;
    server.connection_workers = config.connection_workers;
    server.max_clients = used.max_clients;
    server.shared_sessions = config.shared_sessions;
    server.queued_connections = config.queued_connections;
    server.io_timeout = config.io_timeout;
    server.session_timeout = config.session_timeout;
    server.handshake_timeout = config.handshake_timeout;
    server.auth_timeout = config.auth_timeout;
    server.idle_timeout = config.idle_timeout;
    server.max_frame_payload_bytes = config.max_frame_payload_bytes;
    switch (config.client_certificates) {
    case ClientCertificateMode::none: server.client_certificates = UGARIT_TLS_CLIENT_AUTH_NONE; break;
    case ClientCertificateMode::optional: server.client_certificates = UGARIT_TLS_CLIENT_AUTH_OPTIONAL; break;
    case ClientCertificateMode::required: server.client_certificates = UGARIT_TLS_CLIENT_AUTH_REQUIRED; break;
    default: return error(UGARIT_ERR_INVALID_ARG, "Invalid client certificate mode");
    }
    server.client_ca_file = config.client_ca_file;
    server.http = config.rest;
    if (config.connection_workers > session_limit() || used.max_clients > session_limit() || config.shared_sessions > session_limit() ||
        !framework::net::FrameServer::valid(server)) {
        return error(UGARIT_ERR_INVALID_ARG, "Invalid TLS connection bounds");
    }
    struct Secret {
        std::array<std::uint8_t, 32> bytes{};
        ~Secret() { ugarit_crypto_cleanse(bytes.data(), bytes.size()); }
    } secret;
    auto status = db.authorize_listener(operator_session, secret.bytes);
    if (!status.ok()) return status;
    auto impl = std::make_unique<Impl>(db, operator_session.database_scope_, used);
    status = impl->server.start(*impl, server, listen_address, secret.bytes);
    if (status.ok()) impl_ = std::move(impl);
    return status;
}

void TlsServer::stop() noexcept { impl_.reset(); }

std::uint16_t TlsServer::port() const noexcept { return impl_ ? impl_->server.port() : 0; }

} // namespace ugarit::dbms
