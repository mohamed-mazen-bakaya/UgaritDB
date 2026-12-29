#include "ugarit/libugarit.h"
#include "ugarit/framework/bytes.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/frame_client.hpp"
#include "ugarit/framework/scram.hpp"
#include "ugarit/framework/wire_frame.h"
#include "ugarit/framework/wire_message.hpp"

#include "password_rules.hpp"
#include "wire_messages.hpp"

#include <algorithm>
#include <bit>
#include <charconv>
#include <chrono>
#include <cstring>
#include <memory>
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

constexpr std::uint32_t kDefaultTimeoutMs = 30000U;
constexpr std::uint32_t kDefaultMaxPayload = 16U * 1024U * 1024U;
constexpr std::uint32_t kDefaultScramMaxIter = ugarit::framework::UGARIT_SCRAM_CLIENT_MAX_ITERATIONS;
constexpr std::string_view kDefaultAlpn = "ugarit-dbms-v1";

using ugarit::framework::decode_error;
using ugarit::framework::bytes::read_be;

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
    std::unique_ptr<ugarit::framework::net::FrameClient> connection;
    bool broken = false;
    std::string host;
    std::uint16_t port = 0;
    bool wants_main = false;
    ugarit_status_t last_status = UGARIT_OK;
    std::uint32_t last_detail = 0;
    std::string last_message;

    void set_error(ugarit_status_t st, std::uint32_t detail, std::string msg) {
        last_status = st;
        last_detail = detail;
        last_message = std::move(msg);
    }
};

namespace {

bool decode_result_packet(std::span<const std::uint8_t> payload, ugarit_result &out) {
    std::size_t pos = 0;
    std::uint32_t num_cols = 0;
    std::uint32_t num_rows = 0;
    if (!read_be(payload, pos, out.affected_rows) ||
        !read_be(payload, pos, num_cols) ||
        !read_be(payload, pos, num_rows)) {
        return false;
    }
    if (num_cols > 65536U || num_rows > 16777216U) return false;
    if (num_cols == 0U && num_rows > 0U) return false;
    if (num_cols > (payload.size() - pos) / 6U) return false;
    out.columns.reserve(num_cols);
    for (std::uint32_t c = 0; c < num_cols; ++c) {
        std::uint32_t nlen = 0;
        if (!read_be(payload, pos, nlen) || nlen > payload.size() - pos) return false;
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
                if (!read_be(payload, pos, raw)) return false;
                row.emplace_back(std::bit_cast<std::int64_t>(raw));
                break;
            }
            case UGARIT_VAL_DOUBLE: {
                std::uint64_t raw = 0;
                if (!read_be(payload, pos, raw)) return false;
                row.emplace_back(std::bit_cast<double>(raw));
                break;
            }
            case UGARIT_VAL_TEXT: {
                std::uint32_t tlen = 0;
                if (!read_be(payload, pos, tlen) || tlen > payload.size() - pos) return false;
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
        ugarit::framework::net::ClientOptions options;
        options.host = opts->host;
        options.port = opts->port;
        options.ca_file = opts->ca_file;
        if (opts->client_cert_file) {
            if (opts->client_cert_file[0] == '\0') return UGARIT_ERR_TLS;
            options.certificate_file = opts->client_cert_file;
            options.private_key_file = opts->client_key_file;
        }
        options.protocol = opts->alpn_protocol && opts->alpn_protocol[0] != '\0' ? std::string_view(opts->alpn_protocol) : kDefaultAlpn;
        options.username = opts->username;
        options.password = opts->password;
        options.max_iterations = opts->scram_max_iterations ? opts->scram_max_iterations : kDefaultScramMaxIter;
        options.io_timeout = std::chrono::milliseconds(opts->io_timeout_ms ? opts->io_timeout_ms : kDefaultTimeoutMs);
        options.max_payload = opts->max_frame_payload_bytes ? opts->max_frame_payload_bytes : kDefaultMaxPayload;
        auto client = std::make_unique<ugarit_client>();
        const auto status = ugarit::framework::net::FrameClient::connect(options, client->connection);
        if (status != UGARIT_OK) return status;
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
                client->connection->set_io_timeout(timeout);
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
        if (len > client->connection->max_payload()) {
            client->set_error(UGARIT_ERR_LIMIT_EXCEEDED, 0, "SQL payload exceeds max_frame_payload_bytes");
            return UGARIT_ERR_LIMIT_EXCEEDED;
        }
        std::uint16_t rtype = 0;
        std::vector<std::uint8_t> payload;
        using Failed = ugarit::framework::net::FrameClient::Failed;
        auto failed = Failed::nothing;
        const ugarit_status_t rx = client->connection->ask(std::string_view(sql, len), rtype, payload, failed);
        if (rx != UGARIT_OK) {
            client->broken = true;
            client->set_error(rx, 0, failed == Failed::sending ? "Failed to send SQL query frame" : "Failed to receive response frame");
            return rx;
        }
        if (rtype == UGARIT_WIRE_MSG_ERROR) {
            ugarit_status_t err_code = UGARIT_ERR_IO;
            std::uint32_t err_detail = 0;
            std::string err_msg;
            if (!decode_error(payload, err_code, err_detail, err_msg)) {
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
    client->connection->cancel();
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

void ugarit_client_close(ugarit_client_t *client) { delete client; }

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
