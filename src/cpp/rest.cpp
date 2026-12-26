#include "rest.hpp"

#include "json.hpp"
#include "parameters.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/ugarit_abi.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <optional>
#include <vector>

namespace ugarit::dbms::rest {
namespace {

using framework::Status;

constexpr std::size_t head_limit = 16U * 1024U;

Status error(ugarit_status_t code, const char *message) { return Status::Error(code, framework::StatusDetail::NONE, message); }

void wipe(std::string &text) {
    if (!text.empty()) ugarit_crypto_cleanse(text.data(), text.size());
}

std::string lower(std::string_view text) {
    std::string out(text);
    for (char &c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
    }
    return out;
}

std::string_view trimmed(std::string_view text) {
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t')) text.remove_suffix(1);
    return text;
}

bool token_text(std::string_view text) {
    return !text.empty() && std::all_of(text.begin(), text.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               std::string_view("!#$%&'*+-.^_`|~").find(c) != std::string_view::npos;
    });
}

constexpr std::string_view base64_digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string to_base64(std::string_view bytes) {
    std::string out;
    out.reserve((bytes.size() + 2U) / 3U * 4U);
    for (std::size_t i = 0; i < bytes.size(); i += 3U) {
        std::uint32_t group = 0;
        const auto count = std::min<std::size_t>(3U, bytes.size() - i);
        for (std::size_t b = 0; b < 3U; ++b) group = group << 8U | (b < count ? static_cast<unsigned char>(bytes[i + b]) : 0U);
        for (std::size_t d = 0; d < 4U; ++d) out += d <= count ? base64_digits[group >> (18U - 6U * d) & 63U] : '=';
    }
    return out;
}

bool from_base64(std::string_view text, std::string &out) {
    if (text.empty() || text.size() % 4U != 0U) return false;
    std::size_t padding = text.ends_with("==") ? 2U : text.ends_with('=') ? 1U : 0U;
    text.remove_suffix(padding);
    std::uint32_t group = 0;
    unsigned bits = 0;
    out.reserve(text.size());
    for (const char c : text) {
        const auto digit = base64_digits.find(c);
        if (digit == std::string_view::npos) return false;
        group = (group << 6U | static_cast<std::uint32_t>(digit)) & 0xFFFFFFU;
        bits += 6U;
        if (bits < 8U) continue;
        bits -= 8U;
        out.push_back(static_cast<char>(group >> bits & 0xFFU));
    }
    return true;
}

std::string hash_of(std::string_view token) {
    std::array<std::uint8_t, 32> hash{};
    if (ugarit_crypto_sha256(reinterpret_cast<const std::uint8_t *>(token.data()), token.size(), hash.data()) != UGARIT_OK) return {};
    return {hash.begin(), hash.end()};
}

const char *type_name(framework::ColumnType type) {
    switch (type) {
    case framework::ColumnType::BOOL: return "BOOLEAN";
    case framework::ColumnType::INT64: return "BIGINT";
    case framework::ColumnType::DOUBLE: return "DOUBLE";
    case framework::ColumnType::BLOB: return "BLOB";
    case framework::ColumnType::TEXT: break;
    }
    return "TEXT";
}

void add_value(std::string &out, const sql::Value &value, bool binary) {
    if (std::holds_alternative<std::monostate>(value)) {
        out += "null";
    } else if (const auto *b = std::get_if<bool>(&value)) {
        out += *b ? "true" : "false";
    } else if (const auto *i = std::get_if<std::int64_t>(&value)) {
        out += std::to_string(*i);
    } else if (const auto *d = std::get_if<double>(&value)) {
        if (std::isfinite(*d)) {
            std::array<char, 32> digits{};
            out.append(digits.data(), std::to_chars(digits.data(), digits.data() + digits.size(), *d).ptr);
        } else {
            out += std::isnan(*d) ? "\"NaN\"" : *d > 0.0 ? "\"Infinity\"" : "\"-Infinity\"";
        }
    } else {
        const auto &text = std::get<std::string>(value);
        out += json::quote(binary ? to_base64(text) : text);
    }
}

std::string result_json(const sql::QueryResult &result) {
    std::string out = "{\"columns\":[";
    for (std::size_t c = 0; c < result.columns.size(); ++c) {
        const auto &column = result.columns[c];
        if (c != 0U) out += ',';
        out += "{\"name\":" + json::quote(column.name) + ",\"type\":\"" + type_name(column.type) + "\"}";
    }
    out += "],\"rows\":[";
    for (std::size_t r = 0; r < result.rows.size(); ++r) {
        out += r != 0U ? ",[" : "[";
        for (std::size_t c = 0; c < result.rows[r].size(); ++c) {
            if (c != 0U) out += ',';
            add_value(out, result.rows[r][c], c < result.columns.size() && result.columns[c].type == framework::ColumnType::BLOB);
        }
        out += ']';
    }
    return out + "],\"affected_rows\":" + std::to_string(result.affected_rows) + '}';
}

int http_status(const Status &status) {
    switch (status.code) {
    case UGARIT_ERR_INVALID_ARG: return 400;
    case UGARIT_ERR_PERMISSION_DENIED: return 403;
    case UGARIT_ERR_NOT_FOUND: return 404;
    case UGARIT_ERR_ALREADY_EXISTS:
    case UGARIT_ERR_WRITE_BUSY:
    case UGARIT_ERR_STALE_SNAPSHOT: return 409;
    case UGARIT_ERR_LIMIT_EXCEEDED: return 422;
    case UGARIT_ERR_POISONED:
    case UGARIT_ERR_STALE_GENERATION: return 503;
    default: return 500;
    }
}

const char *reason_of(int status) {
    switch (status) {
    case 100: return "Continue";
    case 200: return "OK";
    case 201: return "Created";
    case 204: return "No Content";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 409: return "Conflict";
    case 413: return "Content Too Large";
    case 415: return "Unsupported Media Type";
    case 422: return "Unprocessable Content";
    case 429: return "Too Many Requests";
    case 503: return "Service Unavailable";
    default: return "Internal Server Error";
    }
}

constexpr std::string_view description = R"json({"openapi":"3.1.0",
"info":{"title":"UgaritDB REST interface","version":"1","description":"SQL over HTTPS with JSON, with the users, rights and limits of the database. Send a user name and a password with each request, or log in once and send the token. A session keeps its transaction and settings from one request to the next."},
"servers":[{"url":"/"}],
"security":[{"password":[]},{"token":[]}],
"paths":{
"/v1/openapi.json":{"get":{"summary":"This description","operationId":"getDescription","security":[],"responses":{"200":{"description":"The description","content":{"application/json":{"schema":{"type":"object"}}}}}}},
"/v1/health":{"get":{"summary":"Whether the server answers","operationId":"getHealth","security":[],"responses":{"200":{"description":"It does","content":{"application/json":{"schema":{"type":"object","required":["status"],"properties":{"status":{"type":"string","const":"ok"}}}}}}}}},
"/v1/session":{
"post":{"summary":"Log in and get a token","operationId":"logIn","security":[{"password":[]}],"responses":{"201":{"description":"The token of a new session","content":{"application/json":{"schema":{"$ref":"#/components/schemas/Session"}}}},"401":{"$ref":"#/components/responses/Unauthorized"},"429":{"$ref":"#/components/responses/Failure"},"503":{"$ref":"#/components/responses/Failure"}}},
"delete":{"summary":"End the session. An open transaction is rolled back","operationId":"logOut","security":[{"token":[]}],"responses":{"204":{"description":"The session has ended"},"401":{"$ref":"#/components/responses/Unauthorized"}}}},
"/v1/query":{"post":{"summary":"Run one SQL statement","operationId":"runStatement","requestBody":{"required":true,"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Statement"},"example":{"sql":"SELECT name FROM staff WHERE id = $1","parameters":[7]}}}},"responses":{"200":{"description":"The result","content":{"application/json":{"schema":{"$ref":"#/components/schemas/Result"}}}},"400":{"$ref":"#/components/responses/Failure"},"401":{"$ref":"#/components/responses/Unauthorized"},"403":{"$ref":"#/components/responses/Failure"},"404":{"$ref":"#/components/responses/Failure"},"409":{"$ref":"#/components/responses/Failure"},"413":{"$ref":"#/components/responses/Failure"},"415":{"$ref":"#/components/responses/Failure"},"422":{"$ref":"#/components/responses/Failure"},"429":{"$ref":"#/components/responses/Failure"},"500":{"$ref":"#/components/responses/Failure"},"503":{"$ref":"#/components/responses/Failure"}}}}},
"components":{
"securitySchemes":{"password":{"type":"http","scheme":"basic"},"token":{"type":"http","scheme":"bearer"}},
"responses":{
"Failure":{"description":"The statement or the request failed and changed nothing","content":{"application/json":{"schema":{"$ref":"#/components/schemas/Error"}}}},
"Unauthorized":{"description":"The name, the password or the token is wrong","headers":{"WWW-Authenticate":{"schema":{"type":"string"}}},"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Error"}}}}},
"schemas":{
"Session":{"type":"object","required":["token","idle_seconds"],"properties":{"token":{"type":"string"},"idle_seconds":{"type":"integer","description":"The session ends when it is not used for so long"}}},
"Statement":{"type":"object","required":["sql"],"additionalProperties":false,"properties":{"sql":{"type":"string"},"parameters":{"type":"array","description":"The values of $1, $2 and so on","items":{"type":["null","boolean","integer","number","string"]}}}},
"Result":{"type":"object","required":["columns","rows","affected_rows"],"properties":{"columns":{"type":"array","items":{"type":"object","required":["name","type"],"properties":{"name":{"type":"string"},"type":{"type":"string","enum":["BIGINT","DOUBLE","TEXT","BLOB","BOOLEAN"]}}}},"rows":{"type":"array","items":{"type":"array","description":"One value for each column. A BLOB is in base64, DECIMAL and dates are text, and a DOUBLE that is not finite is NaN, Infinity or -Infinity as text","items":{"type":["null","boolean","integer","number","string"]}}},"affected_rows":{"type":"integer"}}},
"Error":{"type":"object","required":["error"],"properties":{"error":{"type":"object","required":["code","name","detail","message"],"properties":{"code":{"type":"integer"},"name":{"type":"string"},"detail":{"type":"integer"},"message":{"type":"string"}}}}}}}}
)json";

} // namespace

Request::~Request() {
    wipe(body);
    for (auto &[name, value] : headers) wipe(value);
}

Reader::State Reader::read(std::string &bytes, std::size_t body_limit, Request &out) {
    bool asked = false;
    if (!head_done_) {
        const auto end = bytes.find("\r\n\r\n");
        if (std::min(end, bytes.size()) > head_limit) return State::too_large;
        if (end == std::string::npos) return State::more;
        out = {};
        std::string_view head(bytes.data(), end);
        const auto line = [&] {
            const auto stop = head.find("\r\n");
            const auto one = head.substr(0, stop);
            head.remove_prefix(stop == std::string_view::npos ? head.size() : stop + 2U);
            return one;
        };
        const auto first = line();
        const auto method_end = first.find(' '), path_end = first.rfind(' ');
        if (method_end == std::string_view::npos || path_end <= method_end) return State::bad;
        out.method = first.substr(0, method_end);
        out.path = first.substr(method_end + 1U, path_end - method_end - 1U);
        const auto version = first.substr(path_end + 1U);
        if (!token_text(out.method) || !out.path.starts_with('/') || (version != "HTTP/1.1" && version != "HTTP/1.0") ||
            std::any_of(out.path.begin(), out.path.end(), [](char c) { return c <= ' ' || c >= 0x7F; })) return State::bad;
        while (!head.empty()) {
            const auto header = line();
            const auto colon = header.find(':');
            if (colon == std::string_view::npos || !token_text(header.substr(0, colon))) return State::bad;
            const auto value = trimmed(header.substr(colon + 1U));
            if (std::any_of(value.begin(), value.end(), [](char c) { return (static_cast<unsigned char>(c) < 0x20U && c != '\t') || c == 0x7F; })) return State::bad;
            // Two values for one of these headers can hide a second request.
            if (!out.headers.emplace(lower(header.substr(0, colon)), std::string(value)).second) return State::bad;
        }
        if (out.headers.contains("transfer-encoding") || (version == "HTTP/1.1" && !out.headers.contains("host"))) return State::bad;
        body_bytes_ = 0U;
        if (const auto length = out.headers.find("content-length"); length != out.headers.end()) {
            const auto &text = length->second;
            const auto read = std::from_chars(text.data(), text.data() + text.size(), body_bytes_);
            if (text.empty() || text[0] == '-' || read.ptr != text.data() + text.size()) return State::bad;
            if (read.ec != std::errc{} || body_bytes_ > body_limit) return State::too_large;
        }
        const auto connection = out.headers.find("connection");
        const auto wish = connection == out.headers.end() ? std::string{} : lower(connection->second);
        out.keep_alive = version == "HTTP/1.1" ? wish.find("close") == std::string::npos : wish.find("keep-alive") != std::string::npos;
        const auto expect = out.headers.find("expect");
        asked = expect != out.headers.end() && lower(expect->second) == "100-continue";
        ugarit_crypto_cleanse(bytes.data(), end + 4U);
        bytes.erase(0, end + 4U);
        head_done_ = true;
    }
    if (bytes.size() < body_bytes_) return asked && bytes.empty() ? State::wants_continue : State::more;
    out.body.assign(bytes, 0, body_bytes_);
    if (body_bytes_ != 0U) ugarit_crypto_cleanse(bytes.data(), body_bytes_);
    bytes.erase(0, body_bytes_);
    head_done_ = false;
    return State::done;
}

std::string http_text(const Response &response, bool keep_alive) {
    std::string out = "HTTP/1.1 " + std::to_string(response.status) + ' ' + reason_of(response.status) + "\r\n";
    if (response.status == 100) return out + "\r\n";
    out += "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n";
    if (!response.challenge.empty()) out += "WWW-Authenticate: " + response.challenge + "\r\n";
    if (response.retry_after != 0U) out += "Retry-After: " + std::to_string(response.retry_after) + "\r\n";
    if (!keep_alive) out += "Connection: close\r\n";
    if (response.status != 204) {
        out += "Content-Type: " + response.type + "\r\nContent-Length: " + std::to_string(response.body.size()) + "\r\n";
    }
    return out + "\r\n" + response.body;
}

Response Api::failure(int status, const Status &reason) const {
    Response out;
    out.status = status;
    out.body = "{\"error\":{\"code\":" + std::to_string(static_cast<int>(reason.code)) + ",\"name\":" + json::quote(ugarit_status_name(reason.code)) +
               ",\"detail\":" + std::to_string(static_cast<int>(reason.detail)) + ",\"message\":" + json::quote(status == 401 ? "Authentication failed" : backend_.message(reason)) + "}}";
    if (status == 401) out.challenge = "Basic realm=\"UgaritDB\", charset=\"UTF-8\"";
    if (status == 429 || status == 503) out.retry_after = 1U;
    return out;
}

Status Api::log_in(std::string_view credentials, const std::string &source, SqlSession &out, bool &too_many) {
    struct Place {
        std::atomic<std::size_t> &used;
        std::size_t before = used++;
        ~Place() { --used; }
    } place{logins_};
    // A check of a password takes long on purpose, and must not take all workers.
    too_many = place.before >= limits_.logins;
    if (too_many) return error(UGARIT_ERR_LIMIT_EXCEEDED, "Too many logins at the same time");
    std::string text;
    if (!from_base64(credentials, text)) return error(UGARIT_ERR_PERMISSION_DENIED, "Authentication failed");
    const auto colon = std::min(text.find(':'), text.size());
    auto password = text.substr(std::min(colon + 1U, text.size()));
    const auto status = backend_.login(text.substr(0, colon), password, source, out);
    wipe(password);
    wipe(text);
    return status;
}

std::shared_ptr<Api::Session> Api::find(std::string_view token) {
    const auto hash = hash_of(token);
    const std::lock_guard lock(mu_);
    const auto known = sessions_.find(hash);
    if (hash.empty() || known == sessions_.end()) return nullptr;
    const auto now = Clock::now();
    if (known->second->expires <= now || known->second->used + limits_.idle <= now) return nullptr;
    known->second->used = now;
    return known->second;
}

void Api::clean() {
    std::vector<std::shared_ptr<Session>> old; // They end after the lock.
    const std::lock_guard lock(mu_);
    const auto now = Clock::now();
    for (auto it = sessions_.begin(); it != sessions_.end();) {
        auto &session = *it->second;
        const std::unique_lock busy(session.busy, std::try_to_lock);
        if (!busy.owns_lock()) session.used = now;
        if (session.expires > now && session.used + limits_.idle > now) {
            ++it;
            continue;
        }
        if (busy.owns_lock() && std::exchange(session.in_transaction, false)) --transactions_;
        old.push_back(std::move(it->second));
        it = sessions_.erase(it);
    }
}

Response Api::query(SqlSession &session, const Request &request) {
    // Only programs send this type. A form of another web page cannot.
    const auto type = request.headers.find("content-type");
    if (type == request.headers.end() || trimmed(lower(type->second.substr(0, type->second.find(';')))) != "application/json") {
        return failure(415, error(UGARIT_ERR_INVALID_ARG, "The body must have the type application/json"));
    }
    json::Node body;
    if (!json::parse(request.body, body) || body.kind != json::Node::Kind::Object) {
        return failure(400, error(UGARIT_ERR_INVALID_ARG, "The body is not a JSON object"));
    }
    const json::Node *sql = nullptr, *parameters = nullptr;
    for (const auto &[name, value] : body.obj) {
        auto *&place = name == "sql" ? sql : parameters;
        if ((name != "sql" && name != "parameters") || place != nullptr) {
            return failure(400, error(UGARIT_ERR_INVALID_ARG, "The body has sql and, if needed, parameters, once each"));
        }
        place = value.get();
    }
    using Kind = json::Node::Kind;
    if (sql == nullptr || sql->kind != Kind::String || (parameters != nullptr && parameters->kind != Kind::Array)) {
        return failure(400, error(UGARIT_ERR_INVALID_ARG, "sql must be a string and parameters an array"));
    }
    std::string text = sql->sval;
    if (parameters != nullptr) {
        std::vector<sql::Literal> values;
        for (const auto &one : parameters->arr) {
            sql::Literal value;
            switch (one.kind) {
            case Kind::Null: break;
            case Kind::Bool: value.value = one.bval; break;
            case Kind::Int: value.value = one.ival; break;
            case Kind::Double: value.value = one.dval; break;
            case Kind::String: value.value = one.sval; break;
            default: return failure(400, error(UGARIT_ERR_INVALID_ARG, "A parameter is null, true, false, a number or a string"));
            }
            values.push_back(std::move(value));
        }
        const auto filled = fill_parameters(sql->sval, values, text);
        if (!filled.ok()) return failure(400, filled);
    }
    sql::QueryResult result;
    const auto status = backend_.execute(session, text, result);
    wipe(text);
    if (!status.ok()) return failure(http_status(status), status);
    Response out;
    out.body = result_json(result);
    return out;
}

Api::Outcome Api::handle(const Request &request, const std::string &source) {
    Outcome out;
    const auto path = std::string_view(request.path).substr(0, request.path.find('?'));
    const bool get = request.method == "GET", post = request.method == "POST", remove = request.method == "DELETE";
    const auto wrong_method = [&] { out.response = failure(405, error(UGARIT_ERR_INVALID_ARG, "This address does not have this method")); };
    if (path == "/v1/openapi.json" || path == "/v1/health") {
        if (!get) wrong_method();
        else out.response.body = path == "/v1/health" ? "{\"status\":\"ok\"}" : std::string(description);
        return out;
    }
    const bool about_session = path == "/v1/session";
    if (!about_session && path != "/v1/query") {
        out.response = failure(404, error(UGARIT_ERR_NOT_FOUND, "There is nothing at this address"));
        return out;
    }
    if (about_session ? !post && !remove : !post) {
        wrong_method();
        return out;
    }
    const auto denied = [&] { out.response = failure(401, error(UGARIT_ERR_PERMISSION_DENIED, "Authentication failed")); };
    const auto header = request.headers.find("authorization");
    if (header == request.headers.end()) {
        denied();
        return out;
    }
    const std::string_view text = header->second;
    const auto space = std::min(text.find(' '), text.size());
    const auto scheme = lower(text.substr(0, space));
    const auto secret = trimmed(text.substr(space));

    if (scheme == "bearer" && !(about_session && post)) {
        const auto session = find(secret);
        if (!session) {
            denied();
            return out;
        }
        out.known = true;
        std::unique_lock busy(session->busy, std::try_to_lock);
        if (!busy.owns_lock()) {
            out.response = failure(409, error(UGARIT_ERR_WRITE_BUSY, "Another statement of this session runs"));
            return out;
        }
        if (remove) {
            {
                const std::lock_guard lock(mu_);
                sessions_.erase(hash_of(secret));
            }
            if (std::exchange(session->in_transaction, false)) --transactions_;
            session->session = {};
            out.response.status = 204;
            return out;
        }
        out.response = query(session->session, request);
        out.in_transaction = backend_.in_transaction(session->session);
        if (out.in_transaction != session->in_transaction) {
            if (out.in_transaction) ++transactions_;
            else --transactions_;
            session->in_transaction = out.in_transaction;
        }
        return out;
    }
    if (scheme != "basic" || remove) {
        denied();
        return out;
    }
    SqlSession session;
    bool too_many = false;
    const auto status = log_in(secret, source, session, too_many);
    if (too_many) {
        out.response = failure(429, status);
        return out;
    }
    if (!status.ok()) {
        denied();
        return out;
    }
    out.known = true;
    if (!about_session) {
        out.response = query(session, request); // A transaction that it leaves open ends here.
        return out;
    }
    std::array<std::uint8_t, 32> random{};
    if (ugarit_crypto_random_bytes(random.data(), random.size()) != UGARIT_OK) {
        out.response = failure(500, error(UGARIT_ERR_IO, "No random numbers"));
        return out;
    }
    const auto token = text::to_hex({reinterpret_cast<const char *>(random.data()), random.size()});
    auto made = std::make_shared<Session>();
    made->session = std::move(session);
    made->used = Clock::now();
    made->expires = limits_.lifetime.count() != 0 ? made->used + limits_.lifetime : Clock::time_point::max();
    {
        const std::lock_guard lock(mu_);
        if (sessions_.size() >= limits_.sessions) {
            out.response = failure(503, error(UGARIT_ERR_LIMIT_EXCEEDED, "All sessions of the server are in use"));
            return out;
        }
        sessions_.emplace(hash_of(token), std::move(made));
    }
    out.response.status = 201;
    out.response.body = "{\"token\":\"" + token + "\",\"idle_seconds\":" + std::to_string(limits_.idle.count()) + '}';
    return out;
}

} // namespace ugarit::dbms::rest
