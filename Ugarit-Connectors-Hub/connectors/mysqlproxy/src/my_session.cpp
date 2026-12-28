#include "my_session.hpp"

#include "my_catalog.hpp"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <utility>

namespace ugarit::connectors::mysqlproxy {

namespace {

constexpr const char *kPlugin = "caching_sha2_password";
constexpr const char *kSavepoint = "ugarit_mysqlproxy";
constexpr std::size_t kNonce = 20;
constexpr std::size_t kLongestLogin = 1U << 20U;
constexpr std::size_t kLongestPacket = 64U << 20U;
constexpr int kLoginSeconds = 10;
constexpr std::uint32_t kCapabilities = kLongPassword | kFoundRows | kLongFlag | kConnectWithDb | kProtocol41 | kInteractive | kSsl | kTransactions | kSecureConnection | kMultiStatements | kMultiResults |
                                        kPsMultiResults | kPluginAuth | kConnectAttrs | kPluginAuthLenenc | kDeprecateEof;

enum Command : std::uint8_t {
    kQuit = 0x01,
    kInitDb = 0x02,
    kQuery = 0x03,
    kFieldList = 0x04,
    kStatistics = 0x09,
    kProcessKill = 0x0C,
    kPing = 0x0E,
    kChangeUser = 0x11,
    kPrepare = 0x16,
    kExecute = 0x17,
    kLongData = 0x18,
    kCloseStatement = 0x19,
    kResetStatement = 0x1A,
    kSetOption = 0x1B,
    kResetConnection = 0x1F
};

const std::chrono::steady_clock::time_point g_started = std::chrono::steady_clock::now();
std::atomic<std::uint32_t> g_sessions{0};

// The open connections, so that KILL finds them and all can be ended.
class Sessions {
public:
    void open(std::uint32_t id, Channel *channel) {
        const std::lock_guard lock(mutex_);
        open_[id] = {channel, nullptr, {}};
    }
    void set(std::uint32_t id, ugarit_client_t *client, const std::string &user) {
        const std::lock_guard lock(mutex_);
        const auto it = open_.find(id);
        if (it == open_.end()) return;
        it->second.client = client;
        it->second.user = user;
    }
    void close(std::uint32_t id) {
        const std::lock_guard lock(mutex_);
        open_.erase(id);
    }
    // Stops the running statement, and with connection also the connection. False when the user has no such connection.
    bool kill(std::uint32_t id, const std::string &user, bool connection) {
        const std::lock_guard lock(mutex_);
        const auto it = open_.find(id);
        if (it == open_.end() || it->second.client == nullptr || it->second.user != user) return false;
        (void)ugarit_client_cancel(it->second.client);
        if (connection) it->second.channel->end();
        return true;
    }
    void end_all() {
        const std::lock_guard lock(mutex_);
        for (auto &[id, session] : open_) {
            if (session.client != nullptr) (void)ugarit_client_cancel(session.client);
            session.channel->end();
        }
    }

private:
    struct Session {
        Channel *channel;
        ugarit_client_t *client;
        std::string user;
    };
    std::mutex mutex_;
    std::unordered_map<std::uint32_t, Session> open_;
};

Sessions &sessions() {
    static Sessions all;
    return all;
}

std::string number_text(double v) {
    if (std::isnan(v)) return "NaN";
    if (std::isinf(v)) return v > 0 ? "Infinity" : "-Infinity";
    const double size = std::fabs(v);
    std::array<char, 400> buf{};
    const auto format = size == 0 || (size >= 1e-5 && size < 1e15) ? std::chars_format::fixed : std::chars_format::scientific;
    return {buf.data(), std::to_chars(buf.data(), buf.data() + buf.size(), v, format).ptr};
}

Result read_error(ugarit_client_t *client, ugarit_status_t status) {
    std::uint32_t detail = 0;
    std::array<char, 1024> buf{};
    (void)ugarit_client_last_error(client, &detail, buf.data(), buf.size());
    std::string m = buf[0] != '\0' ? std::string(buf.data()) : "UgaritDB error " + std::to_string(status);
    if (ugarit_client_is_open(client) == 0) return failure(1053, "08S01", "The connection to UgaritDB is lost: " + m);
    if (detail == UGARIT_DETAIL_CANCELLED) return failure(1317, "70100", "Query execution was interrupted");
    if (status == UGARIT_ERR_WRITE_BUSY && detail == UGARIT_DETAIL_LOCK_TIMEOUT) return failure(1205, "HY000", "Lock wait timeout exceeded; try restarting transaction");
    // A row that another transaction has changed since the snapshot. MySQL programs repeat the transaction, as after a deadlock.
    if (status == UGARIT_ERR_WRITE_BUSY) return failure(1213, "40001", "Deadlock found when trying to get lock; try restarting transaction (" + m + ")");
    struct Known {
        const char *text;
        std::uint16_t code;
        const char *state;
    };
    static constexpr std::array kKnown{
        Known{"exceeds max_frame_payload_bytes", 1153, "08S01"},
        Known{"SQL statement exceeds", 1153, "08S01"},
        Known{"Table not found", 1146, "42S02"},
        Known{"Unknown table", 1146, "42S02"},
        Known{"Unknown column", 1054, "42S22"},
        Known{"Duplicate value for unique index", 1062, "23000"},
        Known{"Duplicate primary key", 1062, "23000"},
        Known{"Duplicate row key", 1062, "23000"},
        Known{"Duplicate composite PRIMARY KEY", 1062, "23000"},
        Known{"Duplicate column", 1060, "42S21"},
        Known{"Column already exists", 1060, "42S21"},
        Known{"Duplicate INSERT column", 1110, "42000"},
        Known{"Duplicate UPDATE column", 1110, "42000"},
        Known{"Index already exists", 1061, "42000"},
        Known{"Schema already exists", 1007, "HY000"},
        Known{"Routine already exists", 1304, "42000"},
        Known{"Trigger already exists", 1359, "HY000"},
        Known{"already exists", 1050, "42S01"},
        Known{"FOREIGN KEY constraint violation", 1452, "23000"},
        Known{"FOREIGN KEY constraint prevents", 1451, "23000"},
        Known{"Cannot drop table referenced by FOREIGN KEY", 3730, "HY000"},
        Known{"Cannot drop column referenced by FOREIGN KEY", 1829, "HY000"},
        Known{"CHECK constraint failed", 3819, "HY000"},
        Known{"requires a non-NULL value", 1048, "23000"},
        Known{"INSERT omits required column", 1364, "HY000"},
        Known{"Unknown function", 1305, "42000"},
        Known{"Routine does not exist", 1305, "42000"},
        Known{"Trigger does not exist", 1360, "HY000"},
        Known{"standby server", 1290, "HY000"},
        Known{"needs the main server", 1290, "HY000"},
        Known{"ermission", 1142, "42000"},
        Known{"SQL at byte", 1064, "42000"},
    };
    for (const Known &k : kKnown)
        if (m.find(k.text) != std::string::npos) return failure(k.code, k.state, std::move(m));
    if (status == UGARIT_ERR_PERMISSION_DENIED) return failure(1142, "42000", std::move(m));
    return failure(1105, "HY000", std::move(m));
}

bool on(const std::string &v) { return v == "1" || same(v, "on") || same(v, "true"); }

bool plain_number(const std::string &s) {
    if (s.empty() || s.size() > 25) return false;
    double v = 0;
    const auto [end, error] = std::from_chars(s.data(), s.data() + s.size(), v);
    return error == std::errc{} && end == s.data() + s.size() && (s[0] == '-' || (s[0] >= '0' && s[0] <= '9'));
}

// A word at the depth of the statement itself
std::size_t find_top(const Tokens &t, std::initializer_list<std::string_view> words) {
    int depth = 0;
    for (std::size_t i = 0; i < t.size(); ++i) {
        if (t[i].low == "(") ++depth;
        else if (t[i].low == ")") --depth;
        else if (depth == 0 && t[i].kind == Kind::word && std::find(words.begin(), words.end(), t[i].low) != words.end()) return i;
    }
    return t.size();
}

// A value of COM_STMT_EXECUTE
Tokens read_param(Reader &r, std::uint8_t type, bool is_unsigned) {
    const auto whole = [&](std::size_t bytes) -> Tokens {
        const std::uint64_t raw = r.integer(bytes);
        if (is_unsigned) return {number(std::to_string(raw))};
        const auto shift = static_cast<unsigned>(64 - 8 * bytes);
        const std::string s = std::to_string(static_cast<std::int64_t>(raw << shift) >> shift);
        if (s[0] == '-') return {symbol("-"), number(s.substr(1))};
        return {number(s)};
    };
    const auto real = [](std::string s) -> Tokens {
        if (s[0] == '-') return {symbol("-"), number(s.substr(1))};
        return {number(std::move(s))};
    };
    switch (type) {
    case kNull: return {word("NULL")};
    case kTiny: return whole(1);
    case kShort:
    case kYear: return whole(2);
    case kLong:
    case kInt24: return whole(4);
    case kLongLong: return whole(8);
    case kFloat: {
        const auto bits = static_cast<std::uint32_t>(r.integer(4));
        float f = 0;
        std::memcpy(&f, &bits, sizeof(f));
        std::array<char, 64> buf{};
        return real({buf.data(), std::to_chars(buf.data(), buf.data() + buf.size(), f, std::chars_format::fixed).ptr});
    }
    case kDouble: {
        const std::uint64_t bits = r.integer(8);
        double d = 0;
        std::memcpy(&d, &bits, sizeof(d));
        return real(number_text(d));
    }
    case kDate:
    case kDateTime:
    case kTimestamp: {
        const std::uint64_t n = r.integer(1);
        std::array<unsigned, 7> v{};
        if (n >= 4) {
            v[0] = static_cast<unsigned>(r.integer(2));
            v[1] = static_cast<unsigned>(r.integer(1));
            v[2] = static_cast<unsigned>(r.integer(1));
        }
        if (n >= 7)
            for (std::size_t i = 3; i < 6; ++i) v[i] = static_cast<unsigned>(r.integer(1));
        if (n >= 11) v[6] = static_cast<unsigned>(r.integer(4));
        std::array<char, 80> buf{};
        if (type == kDate) std::snprintf(buf.data(), buf.size(), "%04u-%02u-%02u", v[0], v[1], v[2]);
        else if (v[6] != 0) std::snprintf(buf.data(), buf.size(), "%04u-%02u-%02u %02u:%02u:%02u.%06u", v[0], v[1], v[2], v[3], v[4], v[5], v[6]);
        else std::snprintf(buf.data(), buf.size(), "%04u-%02u-%02u %02u:%02u:%02u", v[0], v[1], v[2], v[3], v[4], v[5]);
        return {text(buf.data())};
    }
    case kTime: {
        const std::uint64_t n = r.integer(1);
        const bool minus = n >= 8 && r.integer(1) != 0;
        const std::uint64_t days = n >= 8 ? r.integer(4) : 0;
        const auto hours = static_cast<unsigned>(n >= 8 ? r.integer(1) : 0);
        const auto minutes = static_cast<unsigned>(n >= 8 ? r.integer(1) : 0);
        const auto seconds = static_cast<unsigned>(n >= 8 ? r.integer(1) : 0);
        const auto micros = static_cast<unsigned>(n >= 12 ? r.integer(4) : 0);
        std::array<char, 80> buf{};
        std::snprintf(buf.data(), buf.size(), "%s%02llu:%02u:%02u", minus ? "-" : "", static_cast<unsigned long long>(days * 24 + hours), minutes, seconds);
        std::string s = buf.data();
        if (micros != 0) {
            std::snprintf(buf.data(), buf.size(), ".%06u", micros);
            s += buf.data();
        }
        return {text(s)};
    }
    case kTinyBlob:
    case kMediumBlob:
    case kLongBlob:
    case kBlob:
    case kBit: {
        Token b = text(std::string(r.text()));
        b.kind = Kind::blob;
        return {b};
    }
    default: return {text(std::string(r.text()))};
    }
}

struct Prepared {
    std::string sql;
    Statement statement; // its tokens and its source, which is a part of sql
    std::size_t params = 0;
    std::vector<std::uint16_t> types;
    std::map<std::size_t, std::string> long_data;
};

class Session {
public:
    Session(SocketHandle sock, std::string host, const ProxyConfig &config, ServerKeys &keys, std::uint32_t id) : channel_(sock), host_(std::move(host)), config_(config), keys_(keys), id_(id) { sessions().open(id_, &channel_); }
    ~Session() {
        sessions().close(id_);
        disconnect();
    }
    Session(const Session &) = delete;
    Session &operator=(const Session &) = delete;

    void run() {
        if (!greet()) return;
        channel_.set_deadline(0);
        std::string packet;
        while (channel_.good()) {
            channel_.restart();
            if (!channel_.read(packet, kLongestPacket) || packet.empty()) break;
            ++questions_;
            try {
                if (!command(static_cast<std::uint8_t>(packet[0]), std::string_view(packet).substr(1))) break;
            } catch (const SqlError &e) {
                fail(failure(e.code, e.sqlstate, e.message));
            } catch (const std::exception &e) {
                fail(failure(1105, "HY000", e.what()));
            }
            if (!channel_.flush() || client_ == nullptr || ugarit_client_is_open(client_) == 0) break;
        }
    }

private:
    // -----------------------------------------------------------------------
    // Login
    // -----------------------------------------------------------------------

    bool refuse(std::uint16_t code, const char *state, const std::string &message) {
        fail(failure(code, state, message));
        (void)channel_.flush();
        return false;
    }

    bool greet() {
        channel_.set_deadline(kLoginSeconds);
        std::array<unsigned char, kNonce> random{};
        if (RAND_bytes(random.data(), static_cast<int>(random.size())) != 1) return false;
        nonce_.clear();
        for (const unsigned char c : random) nonce_ += static_cast<char>(c % 127 + 1); // The protocol ends it with a zero.
        std::string p(1, '\x0A');
        p += default_variables().at("version");
        p += '\0';
        put_int(p, id_, 4);
        p += nonce_.substr(0, 8);
        p += '\0';
        put_int(p, kCapabilities & 0xFFFFU, 2);
        put_int(p, kUtf8, 1);
        put_int(p, kAutocommit, 2);
        put_int(p, kCapabilities >> 16U, 2);
        put_int(p, kNonce + 1, 1);
        p.append(10, '\0');
        p += nonce_.substr(8);
        p += '\0';
        p += kPlugin;
        p += '\0';
        channel_.write(p);
        if (!channel_.flush()) return false;

        std::string packet;
        if (!channel_.read(packet, kLongestLogin)) return false;
        const auto wants_tls = [&] { return packet.size() == 32 && (static_cast<unsigned char>(packet[1]) & (kSsl >> 8U)) != 0; };
        if (wants_tls()) {
            if (!channel_.start_tls(keys_.context()) || !channel_.read(packet, kLongestLogin)) return false;
        }
        Reader r(packet);
        capabilities_ = static_cast<std::uint32_t>(r.integer(4)) & kCapabilities;
        (void)r.bytes(4 + 1 + 23);
        const std::string user(r.until_zero());
        const std::string answer((capabilities_ & kPluginAuthLenenc) != 0 ? r.text() : (capabilities_ & kSecureConnection) != 0 ? r.bytes(r.integer(1)) : r.until_zero());
        const std::string database((capabilities_ & kConnectWithDb) != 0 ? r.until_zero() : std::string_view());
        const std::string plugin((capabilities_ & kPluginAuth) != 0 ? r.until_zero() : std::string_view());
        if (!r.good() || (capabilities_ & kProtocol41) == 0) return refuse(1043, "08S01", "Bad handshake");
        return log_in(user, answer, database, plugin);
    }

    bool log_in(const std::string &user, std::string answer, const std::string &database, const std::string &plugin) {
        if (config_.needs_tls && !channel_.secure()) return refuse(3159, "HY000", "Connections using insecure transport are prohibited. Connect with TLS");
        if ((capabilities_ & kPluginAuth) == 0) return refuse(1251, "08004", "Client does not support authentication protocol requested by server; consider upgrading MySQL client");
        std::string password;
        const bool clear = plugin == "mysql_clear_password" && channel_.secure();
        if (clear) {
            password = answer;
        } else {
            if (plugin != kPlugin) {
                std::string p(1, '\xFE');
                p += kPlugin;
                p += '\0';
                p += nonce_;
                p += '\0';
                channel_.write(p);
                if (!channel_.flush() || !channel_.read(answer, kLongestLogin)) return false;
            }
            if (!answer.empty() && answer != std::string_view("\0", 1)) { // Empty is an empty password.
                // Only UgaritDB can check a password, so it must come itself and not only its hash.
                channel_.write("\x01\x04");
                if (!channel_.flush() || !channel_.read(password, kLongestLogin)) return false;
                if (!channel_.secure()) {
                    if (password == "\x02") {
                        channel_.write("\x01" + keys_.public_key());
                        if (!channel_.flush() || !channel_.read(password, kLongestLogin)) return false;
                    }
                    std::string plain;
                    if (!keys_.decrypt(password, plain)) plain.clear();
                    for (std::size_t i = 0; i < plain.size(); ++i) plain[i] = static_cast<char>(plain[i] ^ nonce_[i % nonce_.size()]);
                    password = std::move(plain);
                }
            }
        }
        while (!password.empty() && password.back() == '\0') password.pop_back();
        const bool ok = connect(user, password);
        OPENSSL_cleanse(password.data(), password.size());
        if (!ok) return false;
        if (!database.empty()) {
            if (const Result r = use(database); !r.ok()) return refuse(r.code, r.sqlstate.c_str(), r.message);
        }
        send_ok(channel_, capabilities_, status(), {});
        return channel_.flush();
    }

    bool connect(const std::string &user, const std::string &password) {
        ugarit_connect_options_t o{};
        const auto optional = [](const std::string &s) { return s.empty() ? nullptr : s.c_str(); };
        o.host = config_.host.c_str();
        o.port = config_.port;
        o.ca_file = config_.ca_file.c_str();
        o.client_cert_file = optional(config_.client_cert_file);
        o.client_key_file = optional(config_.client_key_file);
        o.username = user.c_str();
        o.password = password.c_str();
        o.alpn_protocol = config_.alpn_protocol.c_str();
        ugarit_client_t *client = nullptr;
        const ugarit_status_t st = config_.target ? ugarit_client_connect_target(&o, *config_.target, &client) : ugarit_client_connect(&o, &client);
        if (st != UGARIT_OK || client == nullptr) {
            std::array<char, 512> why{};
            std::uint32_t detail = 0;
            if (client != nullptr) {
                (void)ugarit_client_last_error(client, &detail, why.data(), why.size());
                ugarit_client_close(client);
            }
            if (st == UGARIT_ERR_PERMISSION_DENIED || password.empty()) return refuse(1045, "28000", "Access denied for user '" + user + "'@'" + host_ + "' (using password: " + (password.empty() ? "NO" : "YES") + ")");
            return refuse(1105, "HY000", "UgaritDB cannot be reached (code " + std::to_string(st) + "): " + why.data());
        }
        disconnect();
        client_ = client;
        user_ = user;
        sessions().set(id_, client_, user_);
        catalog_ = std::make_unique<Catalog>(client_, user_);
        reset();
        return true;
    }

    void disconnect() {
        if (client_ == nullptr) return;
        sessions().set(id_, nullptr, {});
        catalog_.reset();
        ugarit_client_close(client_);
        client_ = nullptr;
    }

    // The state of a new session
    void reset() {
        env_ = {};
        env_.user = user_ + "@" + host_;
        env_.connection_id = id_;
        env_.variable = [this](const std::string &name) { return variable(name); };
        env_.next_ids = [this](const std::string &sequence, std::size_t n) { return next_ids(sequence, n); };
        variables_.clear();
        prepared_.clear();
        autocommit_ = true;
        in_transaction_ = false;
        savepoint_ = Savepoint::none;
        user_savepoints_.clear();
        catalog_->variables = default_variables();
        catalog_->variables["port"] = std::to_string(config_.listen_port);
        catalog_->variables["max_connections"] = std::to_string(config_.max_sessions);
        const Result role = run_upstream(client_, "SHOW server_role");
        const bool standby = role.ok() && !role.rows.empty() && role.rows[0][0] == "standby";
        catalog_->variables["read_only"] = catalog_->variables["super_read_only"] = standby ? "ON" : "OFF";
        (void)run_upstream(client_, "SET lock_timeout = '50s'");
        (void)catalog_->model(); // before a transaction can be open
    }

    // -----------------------------------------------------------------------
    // Commands
    // -----------------------------------------------------------------------

    [[nodiscard]] std::uint16_t status(bool more = false) const {
        return static_cast<std::uint16_t>((autocommit_ ? kAutocommit : 0) | (in_transaction_ ? kInTransaction : 0) | (more ? kMoreResults : 0) | (env_.mode.no_backslash_escapes ? kNoBackslashEscapes : 0));
    }

    void fail(const Result &r) { send_error(channel_, capabilities_, r); }

    bool send(const Result &r, bool more, bool binary) {
        if (!r.ok()) {
            fail(r);
            return false;
        }
        if (r.has_rows) return send_rows(channel_, capabilities_, status(more), r, binary);
        send_ok(channel_, capabilities_, status(more), r);
        return true;
    }

    void send_all(const std::vector<Result> &results, bool more, bool binary) {
        for (std::size_t i = 0; i < results.size(); ++i)
            if (!send(results[i], more || i + 1 < results.size(), binary)) return;
    }

    void end_of_columns() {
        if ((capabilities_ & kDeprecateEof) == 0) send_eof(channel_, status());
    }

    bool command(std::uint8_t what, std::string_view body) {
        switch (what) {
        case kQuit: return false;
        case kPing: send_ok(channel_, capabilities_, status(), {}); return true;
        case kInitDb: (void)send(use(std::string(body)), false, false); return true;
        case kQuery: query(body); return true;
        case kStatistics: channel_.write("Uptime: " + uptime() + "  Threads: " + std::to_string(g_sessions.load()) + "  Questions: " + std::to_string(questions_)); return true;
        case kProcessKill: {
            Reader r(body);
            (void)send(kill(static_cast<std::uint32_t>(r.integer(4)), true), false, false);
            return true;
        }
        case kFieldList: field_list(body); return true;
        case kChangeUser: {
            Reader r(body);
            const std::string user(r.until_zero());
            const std::string answer(r.bytes(r.integer(1)));
            const std::string database(r.until_zero());
            (void)r.integer(2);
            const std::string plugin(r.until_zero());
            channel_.set_deadline(kLoginSeconds);
            if (!log_in(user, answer, database, plugin)) return false;
            channel_.set_deadline(0);
            return true;
        }
        case kSetOption: {
            Reader r(body);
            if (r.integer(2) == 0) capabilities_ |= kMultiStatements;
            else capabilities_ &= ~static_cast<std::uint32_t>(kMultiStatements);
            if ((capabilities_ & kDeprecateEof) != 0) send_ok(channel_, capabilities_, status(), {}, true);
            else send_eof(channel_, status());
            return true;
        }
        case kResetConnection: {
            (void)end_transaction("ROLLBACK");
            const std::string database = env_.database;
            reset();
            (void)send(database.empty() ? Result{} : use(database), false, false);
            return true;
        }
        case kPrepare: prepare(std::string(body)); return true;
        case kExecute: execute_prepared(body); return true;
        case kLongData: {
            Reader r(body);
            const auto it = prepared_.find(static_cast<std::uint32_t>(r.integer(4)));
            const auto n = static_cast<std::size_t>(r.integer(2));
            if (it != prepared_.end() && n < it->second->params) {
                std::string &data = it->second->long_data[n];
                if (data.size() + r.left() <= kLongestPacket) data += r.rest();
            }
            return true;
        }
        case kCloseStatement: {
            Reader r(body);
            prepared_.erase(static_cast<std::uint32_t>(r.integer(4)));
            return true;
        }
        case kResetStatement: {
            Reader r(body);
            if (const auto it = prepared_.find(static_cast<std::uint32_t>(r.integer(4))); it != prepared_.end()) it->second->long_data.clear();
            send_ok(channel_, capabilities_, status(), {});
            return true;
        }
        default: fail(failure(1047, "08S01", "Unknown command")); return true;
        }
    }

    void query(std::string_view sql) {
        const SqlMode mode = env_.mode;
        const std::vector<Statement> statements = read_statements(sql, mode);
        if (statements.empty()) return fail(failure(1065, "42000", "Query was empty"));
        if (statements.size() > 1 && (capabilities_ & kMultiStatements) == 0) return fail(failure(1064, "42000", "You have an error in your SQL syntax near '" + std::string(statements[1].source.substr(0, 80)) + "'"));
        for (std::size_t i = 0; i < statements.size(); ++i) {
            const std::vector<Result> results = execute(statements[i]);
            send_all(results, i + 1 < statements.size(), false);
            if (!results.back().ok() || !channel_.good()) return;
        }
    }

    void field_list(std::string_view body) {
        Reader r(body);
        const std::string table(r.until_zero());
        env_.model = &catalog_->model();
        const TableInfo *t = env_.model->table(env_.database.empty() ? "public" : env_.database, table);
        if (t == nullptr) return fail(failure(1146, "42S02", "Table '" + env_.database + "." + table + "' doesn't exist"));
        for (const ColumnInfo &c : t->columns) channel_.write(column_packet(result_column(c, t)) + '\xFB');
        send_eof(channel_, status());
    }

    void prepare(std::string sql) {
        auto p = std::make_unique<Prepared>();
        p->sql = std::move(sql);
        std::vector<Statement> all = read_statements(p->sql, env_.mode);
        if (all.empty()) return fail(failure(1065, "42000", "Query was empty"));
        if (all.size() > 1) return fail(failure(1064, "42000", "Only one statement can be prepared at a time"));
        p->statement = std::move(all[0]);
        p->params = static_cast<std::size_t>(std::count_if(p->statement.tokens.begin(), p->statement.tokens.end(), [](const Token &t) { return t.kind == Kind::param; }));
        if (p->params > 65535 || prepared_.size() >= 16382) return fail(failure(1461, "42000", "Too many prepared statements or values"));
        const std::vector<Column> cols = describe(*p);
        const std::uint32_t id = ++last_statement_;
        std::string head(1, '\0');
        put_int(head, id, 4);
        put_int(head, cols.size(), 2);
        put_int(head, p->params, 2);
        put_int(head, 0, 1);
        put_int(head, 0, 2);
        channel_.write(head);
        if (p->params > 0) {
            Column c;
            c.name = "?";
            send_columns(channel_, std::vector<Column>(p->params, c));
            end_of_columns();
        }
        if (!cols.empty()) {
            send_columns(channel_, cols);
            end_of_columns();
        }
        prepared_[id] = std::move(p);
    }

    // The columns that a statement will give. No columns are not an error: they come again with the rows.
    std::vector<Column> describe(const Prepared &p) {
        Statement s = p.statement;
        const bool query = is(s.tokens, 0, "select") || is(s.tokens, 0, "with");
        if (!query && !is(s.tokens, 0, "show")) return {};
        for (Token &t : s.tokens)
            if (t.kind == Kind::param) t = {Kind::word, "NULL", "null", false, t.begin, t.end};
        if (query) {
            s.tokens.resize(find_top(s.tokens, {"limit", "for", "lock"}));
            append(s.tokens, {word("LIMIT"), number("0")});
        }
        const std::uint64_t found = env_.found_rows;
        const std::int64_t count = env_.row_count;
        std::vector<Column> out;
        try {
            const std::vector<Result> r = execute(s);
            if (r.size() == 1 && r[0].ok()) out = r[0].cols;
        } catch (const SqlError &) {
        }
        env_.found_rows = found;
        env_.row_count = count;
        return out;
    }

    void execute_prepared(std::string_view body) {
        Reader r(body);
        const auto id = static_cast<std::uint32_t>(r.integer(4));
        const auto it = prepared_.find(id);
        if (it == prepared_.end()) return fail(failure(1243, "HY000", "Unknown prepared statement handler (" + std::to_string(id) + ") given to EXECUTE"));
        Prepared &p = *it->second;
        (void)r.bytes(5);
        Statement s{p.statement.source, {}};
        std::vector<Tokens> values;
        if (p.params > 0) {
            const std::string nulls(r.bytes((p.params + 7) / 8));
            if (r.integer(1) == 1) {
                p.types.clear();
                for (std::size_t i = 0; i < p.params; ++i) p.types.push_back(static_cast<std::uint16_t>(r.integer(2)));
            }
            if (!r.good() || p.types.size() != p.params) return fail(failure(1210, "HY000", "Incorrect arguments to EXECUTE"));
            for (std::size_t i = 0; i < p.params; ++i) {
                const auto type = static_cast<std::uint8_t>(p.types[i] & 0xFFU);
                if (const auto data = p.long_data.find(i); data != p.long_data.end()) {
                    Token t = text(data->second);
                    if (type >= kTinyBlob && type <= kBlob) t.kind = Kind::blob;
                    values.push_back({t});
                } else if (((static_cast<unsigned char>(nulls[i / 8]) >> (i % 8)) & 1U) != 0) {
                    values.push_back({word("NULL")});
                } else {
                    values.push_back(read_param(r, type, (p.types[i] & 0x8000U) != 0));
                }
            }
            if (!r.good()) return fail(failure(1210, "HY000", "Incorrect arguments to EXECUTE"));
            p.long_data.clear();
        }
        std::size_t n = 0;
        for (const Token &t : p.statement.tokens) {
            if (t.kind != Kind::param) {
                s.tokens.push_back(t);
                continue;
            }
            for (Token v : values[n]) {
                v.begin = t.begin;
                v.end = t.end;
                s.tokens.push_back(std::move(v));
            }
            ++n;
        }
        send_all(execute(s), false, true);
    }

    // -----------------------------------------------------------------------
    // Transactions
    // -----------------------------------------------------------------------

    // MySQL keeps a transaction after a failed statement, UgaritDB ends it. So a savepoint stands before each statement
    // that could fail, and an error goes back to it.
    enum class Savepoint { none, set, used };

    Result begin_statement(bool uses_tables) {
        if (!in_transaction_ && !autocommit_ && uses_tables) {
            if (Result r = run_upstream(client_, "BEGIN"); !r.ok()) return r;
            in_transaction_ = true;
            savepoint_ = Savepoint::none;
        }
        if (!in_transaction_ || savepoint_ == Savepoint::set) return {};
        if (Result r = release(); !r.ok()) return r;
        Result r = run_upstream(client_, std::string("SAVEPOINT ") + kSavepoint);
        if (r.ok()) savepoint_ = Savepoint::set;
        return r;
    }

    Result release() {
        if (savepoint_ == Savepoint::none) return {};
        savepoint_ = Savepoint::none;
        return run_upstream(client_, std::string("RELEASE SAVEPOINT ") + kSavepoint);
    }

    void after_error(const Result &r) {
        if (!in_transaction_ || ugarit_client_is_open(client_) == 0) return;
        if (r.code != 1213 && savepoint_ != Savepoint::none && run_upstream(client_, std::string("ROLLBACK TO SAVEPOINT ") + kSavepoint).ok()) {
            savepoint_ = Savepoint::set;
            return;
        }
        (void)end_transaction("ROLLBACK"); // as MySQL does after a deadlock
    }

    Result end_transaction(const char *how) {
        if (!in_transaction_) return {};
        in_transaction_ = false;
        savepoint_ = Savepoint::none;
        user_savepoints_.clear();
        Result r = run_upstream(client_, how);
        if (!r.ok()) (void)run_upstream(client_, "ROLLBACK");
        return r;
    }

    // Runs all statements or none. The result is that of the last one.
    Result run_all(const std::vector<std::string> &sql) {
        const bool own = sql.size() > 1 && !in_transaction_;
        Result r;
        if (own) {
            if (r = run_upstream(client_, "BEGIN"); !r.ok()) return r;
        }
        for (const std::string &s : sql) {
            r = run_upstream(client_, s);
            if (!r.ok()) break;
        }
        if (own) {
            if (!r.ok()) {
                (void)run_upstream(client_, "ROLLBACK");
            } else if (Result end = run_upstream(client_, "COMMIT"); !end.ok()) {
                (void)run_upstream(client_, "ROLLBACK");
                return end;
            }
        }
        return r;
    }

    std::vector<std::int64_t> next_ids(const std::string &sequence, std::size_t n) {
        std::vector<std::int64_t> out;
        while (out.size() < n) {
            std::string sql = "SELECT ";
            for (std::size_t i = 0; i < std::min<std::size_t>(n - out.size(), 500); ++i) sql += (i > 0 ? ", " : "") + std::string("nextval(") + quote(sequence) + ")";
            const Result r = run_upstream(client_, sql);
            if (!r.ok() || r.rows.empty()) throw SqlError{r.message, r.code, "HY000"};
            for (const auto &v : r.rows[0]) out.push_back(std::strtoll(v ? v->c_str() : "0", nullptr, 10));
        }
        return out;
    }

    // -----------------------------------------------------------------------
    // Statements
    // -----------------------------------------------------------------------

    std::vector<Result> execute(const Statement &s) {
        const bool old = catalog_->old();
        std::vector<Result> out = attempt(s);
        const std::uint16_t code = out.back().code;
        // Another session may have changed the tables, so once more with fresh ones. These errors come before a change is made.
        const bool unknown = code == 1146 || code == 1054 || code == 1051 || code == 1364;
        const bool other = code == 1136 || code == 1064 || code == 1105 || code == 1050;
        if ((unknown || (old && other)) && ugarit_client_is_open(client_) != 0) {
            catalog_->invalidate();
            out = attempt(s);
        }
        const Result &last = out.back();
        env_.row_count = !last.ok() || last.has_rows ? -1 : static_cast<std::int64_t>(last.affected);
        if (last.has_rows) env_.found_rows = last.rows.size();
        if (last.last_id != 0) env_.last_insert_id = last.last_id;
        return out;
    }

    std::vector<Result> attempt(const Statement &s) {
        Result r;
        try {
            env_.model = &catalog_->model();
            const std::string &c = s.tokens[0].low;
            if (c == "call") return call(s);
            r = one(s, c);
        } catch (const SqlError &e) {
            r = failure(e.code, e.sqlstate, e.message);
        }
        if (!r.ok()) after_error(r);
        return {std::move(r)};
    }

    static bool begins_query(const Tokens &t) { return is(t, 0, "select") || is(t, 0, "with") || is(t, 0, "("); }

    Result one(const Statement &s, const std::string &c) {
        const Tokens &t = s.tokens;
        if (begins_query(t)) return select(s);
        if (c == "insert" || c == "update" || c == "delete" || c == "replace") return change(s);
        if (c == "set") return set(s);
        if (c == "show" || ((c == "describe" || c == "desc" || c == "explain") && t.size() > 1)) return show(s);
        if (c == "use") return t.size() == 2 && is_name(t, 1) ? use(t[1].s) : failure(1064, "42000", "USE needs the name of a database");
        if (c == "begin" || (c == "start" && is(t, 1, "transaction"))) {
            if (Result r = end_transaction("COMMIT"); !r.ok()) return r;
            Result r = run_upstream(client_, "BEGIN");
            in_transaction_ = r.ok();
            return without_count(std::move(r));
        }
        const bool prepares = c == "prepare" && is(t, 1, "transaction");
        if (prepares || ((c == "commit" || c == "rollback") && is(t, 1, "prepared"))) {
            if (prepares) { // The server ends it even if this fails.
                in_transaction_ = false;
                savepoint_ = Savepoint::none;
                user_savepoints_.clear();
            }
            Tokens raw = t;
            put_values(raw, env_);
            return without_count(run_upstream(client_, to_sql(raw)));
        }
        if (c == "commit") return without_count(end_transaction("COMMIT"));
        if (c == "rollback") {
            const std::size_t to = find_top(t, {"to"});
            return to == t.size() ? without_count(end_transaction("ROLLBACK")) : savepoint("ROLLBACK TO SAVEPOINT ", t, is(t, to + 1, "savepoint") ? to + 2 : to + 1, false);
        }
        if (c == "savepoint") return savepoint("SAVEPOINT ", t, 1, true);
        if (c == "release" && is(t, 1, "savepoint")) return savepoint("RELEASE SAVEPOINT ", t, 2, false);
        if (c == "create" || c == "alter" || c == "drop" || c == "truncate" || c == "rename") return define(s);
        if (c == "kill") return kill_statement(t);
        if (c == "do") {
            Statement q{s.source, t};
            q.tokens[0] = word("SELECT");
            Result r = select(q);
            return r.ok() ? Result{} : r;
        }
        if (c == "unlock") return {};
        if (c == "lock") return failure(1235, "42000", "LOCK TABLES is not supported. Use START TRANSACTION and SELECT … FOR UPDATE");
        for (const char *word : {"load", "handler", "prepare", "execute", "deallocate", "flush", "optimize", "check", "repair", "analyze", "xa", "install", "uninstall"})
            if (c == word) return failure(1235, "42000", "UgaritDB does not support the MySQL statement " + t[0].s);
        // GRANT, REFRESH and the other statements of UgaritDB
        if (Result r = begin_statement(true); !r.ok()) return r;
        Tokens raw = t;
        put_values(raw, env_);
        Result r = run_upstream(client_, to_sql(raw));
        savepoint_ = savepoint_ == Savepoint::set ? Savepoint::used : savepoint_;
        catalog_->invalidate();
        return r;
    }

    static Result without_count(Result r) {
        r.affected = 0;
        return r;
    }

    Result select(const Statement &s) {
        const Tokens &t = s.tokens;
        const bool uses_tables = std::any_of(t.begin(), t.end(), [](const Token &x) { return x.low == "from"; });
        if (Result r = begin_statement(uses_tables); !r.ok()) return r;
        env_.model = &catalog_->model();
        fill_status();
        if (Catalog::handles(t, env_.database)) return catalog_->query(s, env_);
        const Translated q = translate(s, env_);
        Result r = run_all(q.sql);
        if (r.ok()) name_columns(r, q.items);
        return r;
    }

    Result change(const Statement &s) {
        if (Result r = begin_statement(true); !r.ok()) return r;
        Result r = change_once(s);
        // SET n = price * 2 for a BIGINT column: MySQL changes the value to the type of the column.
        if (!r.ok() && r.message.find("type does not match column") != std::string::npos) {
            after_error(r);
            if (Result begun = begin_statement(true); !begun.ok()) return begun;
            env_.cast_values = true;
            Result again = failure(1105, "HY000", "");
            try {
                again = change_once(s);
            } catch (const SqlError &) {
                env_.cast_values = false;
                throw;
            }
            env_.cast_values = false;
            if (again.ok()) return again;
        }
        return r;
    }

    Result change_once(const Statement &s) {
        const Translated q = translate(s, env_);
        if (!q.count.empty()) {
            const Result n = run_upstream(client_, q.count);
            if (!n.ok()) return n;
            const std::int64_t rows = n.rows.empty() || !n.rows[0][0] ? 0 : std::strtoll(n.rows[0][0]->c_str(), nullptr, 10);
            if (rows > q.limit) return failure(1235, "42000", "UPDATE and DELETE with LIMIT " + std::to_string(q.limit) + " are not supported when more rows match (" + std::to_string(rows) + ")");
        }
        if (in_transaction_) savepoint_ = Savepoint::used;
        Result r = run_all(q.sql);
        if (r.ok()) {
            r.last_id = q.last_id;
            if (is(s.tokens, 0, "update")) r.message = "Rows matched: " + std::to_string(r.affected) + "  Changed: " + std::to_string(r.affected) + "  Warnings: 0";
        }
        return r;
    }

    Result define(const Statement &s) {
        // MySQL ends an open transaction before it changes tables.
        if (Result r = end_transaction("COMMIT"); !r.ok()) return r;
        const std::optional<Translated> d = translate_definition(s, env_);
        Result r;
        if (d) {
            r = run_all(d->sql);
        } else {
            Tokens t = s.tokens;
            put_values(t, env_);
            r = run_upstream(client_, to_sql(t));
        }
        catalog_->invalidate();
        if (r.ok() && is(s.tokens, 0, "drop") && !env_.database.empty() && !system_schema(env_.database) && !catalog_->model().schema(env_.database)) env_.database.clear();
        return is(s.tokens, 0, "truncate") ? without_count(std::move(r)) : r;
    }

    // The rows of a procedure, and then its end
    std::vector<Result> call(const Statement &s) {
        Result r = begin_statement(true);
        if (r.ok()) {
            Tokens t = s.tokens;
            put_values(t, env_);
            if (in_transaction_) savepoint_ = Savepoint::used;
            r = run_upstream(client_, to_sql(t));
        }
        if (!r.ok()) after_error(r);
        std::vector<Result> out;
        const bool rows = r.has_rows;
        out.push_back(std::move(r));
        if (rows) out.emplace_back();
        return out;
    }

    Result show(const Statement &s) {
        if (Result r = begin_statement(false); !r.ok()) return r;
        fill_status();
        Tokens t = s.tokens;
        const bool explains = !is(t, 0, "show");
        if (explains && !is(t, 1, "select") && !is(t, 1, "with") && !is(t, 1, "insert") && !is(t, 1, "update") && !is(t, 1, "delete") && !is(t, 1, "format") && !is(t, 1, "analyze") && !is(t, 1, "(")) {
            if (std::optional<Result> r = catalog_->show(s, env_)) return std::move(*r);
        }
        if (explains) {
            std::string head = "EXPLAIN ";
            std::size_t i = 1;
            if (is(t, i, "analyze")) {
                head += "ANALYZE ";
                ++i;
            }
            if (is(t, i, "format")) i += 3; // The server has one form only.
            if (i >= t.size()) return failure(1064, "42000", "EXPLAIN needs a statement");
            const std::size_t begin = t[i].begin;
            Statement inner{s.source.substr(begin), part(t, i, t.size())};
            for (Token &x : inner.tokens) {
                x.begin -= begin;
                x.end -= begin;
            }
            const Translated q = translate(inner, env_);
            if (in_transaction_) savepoint_ = Savepoint::used;
            return run_upstream(client_, head + q.sql.back());
        }
        if (std::optional<Result> r = catalog_->show(s, env_)) return std::move(*r);
        return run_upstream(client_, to_sql(t));
    }

    Result savepoint(const char *command, const Tokens &t, std::size_t i, bool makes) {
        if (!is_name(t, i)) return failure(1064, "42000", "The name of the savepoint is missing");
        const std::string name = lower(t[i].s);
        if (!in_transaction_ && makes && autocommit_) return {};
        if (!in_transaction_ && makes)
            if (Result r = begin_statement(true); !r.ok()) return r;
        const auto known = std::find(user_savepoints_.rbegin(), user_savepoints_.rend(), name);
        if (!makes && known == user_savepoints_.rend()) return failure(1305, "42000", "SAVEPOINT " + t[i].s + " does not exist");
        if (Result r = release(); !r.ok()) return r;
        Result r = run_upstream(client_, command + quote_name(name));
        if (!r.ok()) return r;
        if (makes) user_savepoints_.push_back(name);
        else user_savepoints_.erase(known.base() - (is(t, 0, "release") ? 1 : 0), user_savepoints_.end());
        return without_count(std::move(r));
    }

    Result kill(std::uint32_t id, bool connection) {
        if (!sessions().kill(id, user_, connection)) return failure(1094, "HY000", "Unknown thread id: " + std::to_string(id));
        if (id == id_) return failure(1317, "70100", "Query execution was interrupted");
        return {};
    }

    Result kill_statement(const Tokens &t) {
        const std::size_t i = is(t, 1, "query") || is(t, 1, "connection") ? 2 : 1;
        if (i + 1 != t.size() || t[i].kind != Kind::number) return failure(1064, "42000", "KILL needs the number of a connection");
        return kill(static_cast<std::uint32_t>(std::strtoul(t[i].s.c_str(), nullptr, 10)), !is(t, 1, "query"));
    }

    static bool system_schema(const std::string &s) { return same(s, "information_schema") || same(s, "performance_schema") || same(s, "mysql") || same(s, "sys"); }

    Result use(const std::string &name) {
        if (system_schema(name)) {
            env_.database = lower(name);
            return {};
        }
        if (catalog_->old()) catalog_->invalidate();
        auto schema = catalog_->model().schema(name);
        if (!schema) {
            catalog_->invalidate();
            schema = catalog_->model().schema(name);
        }
        if (!schema) return failure(1049, "42000", "Unknown database '" + name + "'");
        if (Result r = begin_statement(false); !r.ok()) return r;
        Result r = run_upstream(client_, "SET search_path TO " + quote_name(*schema));
        if (r.ok()) env_.database = *schema;
        return without_count(std::move(r));
    }

    // -----------------------------------------------------------------------
    // Variables
    // -----------------------------------------------------------------------

    static std::string uptime() { return std::to_string(std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - g_started).count()); }

    void fill_status() {
        Values &s = catalog_->status;
        s["Uptime"] = uptime();
        s["Threads_connected"] = s["Threads_running"] = std::to_string(g_sessions.load());
        s["Questions"] = s["Queries"] = std::to_string(questions_);
        s["Ssl_cipher"] = channel_.cipher();
        s["Ssl_version"] = channel_.secure() ? "TLS" : "";
        catalog_->variables["autocommit"] = autocommit_ ? "ON" : "OFF";
    }

    // session.name and global.name are the same here.
    static std::string plain_variable(std::string name) {
        name = lower(name);
        if (name.starts_with("@@")) name.erase(0, 2);
        for (const char *scope : {"session.", "global.", "local.", "persist."})
            if (name.starts_with(scope)) return name.substr(std::strlen(scope));
        return name;
    }

    Token variable(const std::string &name) {
        if (!name.starts_with("@@")) {
            const auto it = variables_.find(lower(name));
            return it == variables_.end() ? word("NULL") : it->second;
        }
        const std::string n = plain_variable(name);
        if (n == "autocommit") return number(autocommit_ ? "1" : "0");
        if (n == "last_insert_id" || n == "identity") return number(std::to_string(env_.last_insert_id));
        if (n == "warning_count" || n == "error_count") return number("0");
        const auto it = catalog_->variables.find(n);
        if (it == catalog_->variables.end()) throw SqlError{"Unknown system variable '" + n + "'", 1193, "HY000"};
        if (it->second == "ON" || it->second == "OFF") return number(it->second == "ON" ? "1" : "0");
        return plain_number(it->second) ? number(it->second) : text(it->second);
    }

    // The value behind = in SET
    Token evaluate(const Tokens &value) {
        if (value.size() == 1) {
            const Token &v = value[0];
            if (v.kind == Kind::variable) return variable(v.low);
            if (is_literal(value, 0)) return v;
            if (v.kind == Kind::word || v.kind == Kind::quoted) return text(v.s);
        }
        if (value.empty()) throw SqlError{"SET needs a value"};
        Statement s{{}, {word("SELECT")}};
        append(s.tokens, value);
        env_.model = &catalog_->model();
        put_values(s.tokens, env_);
        if (Result r = begin_statement(true); !r.ok()) throw SqlError{r.message, r.code, "HY000"};
        const Result r = run_upstream(client_, to_sql(translate_query(s.tokens, env_)));
        if (!r.ok()) throw SqlError{r.message, r.code, "HY000"};
        if (r.rows.empty() || !r.rows[0][0]) return word("NULL");
        const std::string &v = *r.rows[0][0];
        return (r.cols[0].type == kLongLong || r.cols[0].type == kDouble || r.cols[0].type == kTiny) && plain_number(v) ? number(v) : text(v);
    }

    Result set(const Statement &s) {
        const Tokens &t = s.tokens;
        std::size_t i = 1;
        if (is(t, i, "names") || is(t, i, "charset") || (is(t, i, "character") && is(t, i + 1, "set"))) {
            const std::size_t at = is(t, i, "character") ? 3 : 2;
            const std::string set = at < t.size() ? lower(t[at].s) : "";
            if (set != "default" && !set.starts_with("utf8")) return failure(1115, "42000", "Unknown character set: '" + set + "'. UgaritDB works with utf8mb4");
            return {};
        }
        if (is(t, i, "session") || is(t, i, "local") || is(t, i, "global")) {
            if (is(t, i, "global")) return failure(1227, "42000", "Access denied; the global variables of ugarit-mysqlproxy cannot be changed");
            if (is(t, i + 1, "transaction")) ++i;
        }
        if (is(t, i, "transaction")) {
            for (const Tokens &p : split(t, i + 1, t.size())) {
                if (is(p, 0, "isolation")) {
                    if (is(p, 2, "serializable")) return failure(1235, "42000", "UgaritDB has snapshot isolation, not SERIALIZABLE");
                } else if (is(p, 0, "read") && is(p, 1, "only")) {
                    return failure(1235, "42000", "Transactions that only read are not supported");
                }
            }
            return {}; // Its snapshots give at least REPEATABLE READ.
        }
        if (is(t, i, "role") && (is(t, i + 1, "all") || is(t, i + 1, "default"))) return {}; // UgaritDB always uses all roles of a user.
        if (is(t, i, "password") || is(t, i, "role") || is(t, i, "default")) return failure(1235, "42000", "SET " + t[i].s + " is not supported");
        for (Tokens a : split(t, i, t.size())) {
            if (is(a, 0, "session") || is(a, 0, "local")) a.erase(a.begin());
            if (is(a, 0, "global") || is(a, 0, "persist") || (!a.empty() && (a[0].low.starts_with("@@global.") || a[0].low.starts_with("@@persist."))))
                return failure(1227, "42000", "Access denied; the global variables of ugarit-mysqlproxy cannot be changed");
            if (a.size() < 3 || (a[1].low != "=" && a[1].low != ":=")) return failure(1064, "42000", "SET needs name = value");
            const Token value = evaluate(part(a, 2, a.size()));
            if (a[0].kind == Kind::variable && !a[0].low.starts_with("@@")) {
                variables_[a[0].low] = value;
                continue;
            }
            if (Result r = set_variable(plain_variable(a[0].kind == Kind::variable ? a[0].low : a[0].s), value); !r.ok()) return r;
        }
        return {};
    }

    Result set_variable(const std::string &name, const Token &value) {
        const auto known = default_variables().find(name);
        if (known == default_variables().end()) return failure(1193, "HY000", "Unknown system variable '" + name + "'");
        std::string v = same(value.s, "default") ? known->second : value.s;
        if (known->second == "ON" || known->second == "OFF") v = on(v) ? "ON" : "OFF";
        if (name == "autocommit") {
            const bool now = v == "ON";
            if (now && !autocommit_)
                if (Result r = end_transaction("COMMIT"); !r.ok()) return r;
            autocommit_ = now;
        } else if (name == "sql_mode") {
            v.erase(std::remove(v.begin(), v.end(), ' '), v.end());
            for (char &c : v) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            const std::string all = "," + v + ",";
            const bool ansi = all.find(",ANSI,") != std::string::npos;
            env_.mode.ansi_quotes = ansi || all.find(",ANSI_QUOTES,") != std::string::npos;
            env_.mode.pipes_as_concat = ansi || all.find(",PIPES_AS_CONCAT,") != std::string::npos;
            env_.mode.no_backslash_escapes = all.find(",NO_BACKSLASH_ESCAPES,") != std::string::npos;
        } else if (name == "innodb_lock_wait_timeout") {
            const long seconds = std::strtol(v.c_str(), nullptr, 10);
            if (seconds < 1 || seconds > 1073741824) return failure(1231, "42000", "Variable '" + name + "' can't be set to the value of '" + v + "'");
            if (Result r = begin_statement(false); !r.ok()) return r;
            if (Result r = run_upstream(client_, "SET lock_timeout = '" + std::to_string(seconds) + "s'"); !r.ok()) return r;
        } else if (name == "time_zone" || name == "system_time_zone") {
            if (v != "+00:00" && !same(v, "UTC") && !same(v, "SYSTEM")) return failure(1298, "HY000", "UgaritDB keeps all times in UTC. Unknown or incorrect time zone: '" + v + "'");
        } else if ((name == "transaction_isolation" || name == "tx_isolation") && same(v, "SERIALIZABLE")) {
            return failure(1235, "42000", "UgaritDB has snapshot isolation, not SERIALIZABLE");
        } else if (name.starts_with("version") || name == "port" || name == "hostname" || name == "read_only" || name == "super_read_only" || name == "max_allowed_packet" || name == "lower_case_table_names") {
            return failure(1238, "HY000", "Variable '" + name + "' is a read only variable");
        }
        catalog_->variables[name] = v;
        return {};
    }

    Channel channel_;
    std::string host_;
    const ProxyConfig &config_;
    ServerKeys &keys_;
    std::uint32_t id_;
    std::uint32_t capabilities_ = kProtocol41;
    std::string nonce_;
    ugarit_client_t *client_ = nullptr;
    std::string user_;
    std::unique_ptr<Catalog> catalog_;
    Env env_;
    std::map<std::string, Token> variables_;
    std::unordered_map<std::uint32_t, std::unique_ptr<Prepared>> prepared_;
    std::uint32_t last_statement_ = 0;
    std::uint64_t questions_ = 0;
    bool autocommit_ = true;
    bool in_transaction_ = false;
    Savepoint savepoint_ = Savepoint::none;
    std::vector<std::string> user_savepoints_;
};

} // namespace

Result run_upstream(ugarit_client_t *client, const std::string &sql) {
    ugarit_result_t *raw = nullptr;
    const ugarit_status_t st = ugarit_client_execute(client, sql.c_str(), sql.size(), &raw);
    const std::unique_ptr<ugarit_result_t, decltype(&ugarit_result_free)> res(raw, ugarit_result_free);
    if (st != UGARIT_OK) return read_error(client, st);
    Result out;
    if (!res) return out;
    const std::size_t cols = ugarit_result_column_count(raw);
    const std::size_t rows = ugarit_result_row_count(raw);
    out.has_rows = cols > 0;
    out.affected = ugarit_result_affected_rows(raw);
    for (std::size_t c = 0; c < cols; ++c) {
        ColumnInfo info;
        const char *name = ugarit_result_column_name(raw, c);
        info.name = name != nullptr ? name : "";
        switch (ugarit_result_column_logical_type(raw, c)) {
        case UGARIT_LOGICAL_DECIMAL:
            info.type = Type::decimal;
            info.precision = 38;
            info.scale = ugarit_result_column_scale(raw, c);
            break;
        case UGARIT_LOGICAL_DATE: info.type = Type::date; break;
        case UGARIT_LOGICAL_TIMESTAMP: info.type = Type::timestamp; break;
        default:
            switch (ugarit_result_column_type(raw, c)) {
            case UGARIT_COL_INT64: info.type = Type::bigint; break;
            case UGARIT_COL_DOUBLE: info.type = Type::real; break;
            case UGARIT_COL_BOOL: info.type = Type::boolean; break;
            case UGARIT_COL_BLOB: info.type = Type::blob; break;
            default: break;
            }
        }
        out.cols.push_back(result_column(info, nullptr));
    }
    out.rows.reserve(rows);
    for (std::size_t r = 0; r < rows; ++r) {
        Row row(cols);
        for (std::size_t c = 0; c < cols; ++c) {
            switch (ugarit_result_value_type(raw, r, c)) {
            case UGARIT_VAL_NULL: break;
            case UGARIT_VAL_INT64: {
                std::int64_t v = 0;
                (void)ugarit_result_get_int64(raw, r, c, &v);
                row[c] = std::to_string(v);
                break;
            }
            case UGARIT_VAL_DOUBLE: {
                double v = 0;
                (void)ugarit_result_get_double(raw, r, c, &v);
                row[c] = number_text(v);
                break;
            }
            case UGARIT_VAL_BOOL: {
                int v = 0;
                (void)ugarit_result_get_bool(raw, r, c, &v);
                row[c] = v != 0 ? "1" : "0";
                break;
            }
            default: {
                const char *data = nullptr;
                std::size_t n = 0;
                (void)ugarit_result_get_text(raw, r, c, &data, &n);
                row[c] = data != nullptr ? std::string(data, n) : std::string();
                // Such as CASE WHEN a THEN 0 ELSE price END. A client could not read the text as a number.
                const std::uint8_t type = out.cols[c].type;
                if (type == kLongLong || type == kDouble || type == kTiny) out.cols[c] = result_column(column_of_type(out.cols[c].name, "text"), nullptr);
            }
            }
        }
        out.rows.push_back(std::move(row));
    }
    return out;
}

void handle_client(SocketHandle sock, const std::string &host, const ProxyConfig &config, ServerKeys &keys, std::uint32_t id) {
    ++g_sessions;
    try {
        Session(sock, host, config, keys, id).run();
    } catch (const std::exception &e) {
        std::fprintf(stderr, "A connection ended with an error: %s\n", e.what());
    }
    --g_sessions;
    close_socket(sock);
}

void refuse_client(SocketHandle sock) {
    {
        Channel c(sock);
        send_error(c, 0, failure(1040, "08004", "Too many connections"));
        (void)c.flush();
    }
    close_socket(sock);
}

void end_all_clients() { sessions().end_all(); }

} // namespace ugarit::connectors::mysqlproxy
