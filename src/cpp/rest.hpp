#pragma once

// The REST interface without its transport: HTTP/1.1 messages, logins, tokens and JSON

#include "ugarit/dbms/database.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>

namespace ugarit::dbms::rest {

struct Request {
    std::string method, path;
    std::map<std::string, std::string, std::less<>> headers; // With names in lower case
    std::string body;
    bool keep_alive = true;

    ~Request();
};

// Takes the bytes of a connection as they come.
class Reader {
public:
    enum class State { more, done, wants_continue, bad, too_large };

    // Afterwards bytes holds what belongs to the next request.
    State read(std::string &bytes, std::size_t body_limit, Request &out);

private:
    bool head_done_ = false;
    std::size_t body_bytes_ = 0;
};

struct Response {
    int status = 200;
    std::string body;
    std::string type = "application/json";
    std::string challenge; // The header WWW-Authenticate
    unsigned retry_after = 0;
};

[[nodiscard]] std::string http_text(const Response &response, bool keep_alive);

class Api {
public:
    using Clock = std::chrono::steady_clock;
    struct Backend {
        // Fails without a reason for wrong names and passwords, and after too many of them.
        std::function<framework::Status(const std::string &user, const std::string &password, const std::string &source, SqlSession &out)> login;
        std::function<framework::Status(SqlSession &session, std::string_view sql, sql::QueryResult &out)> execute;
        std::function<bool(const SqlSession &session)> in_transaction;
        std::function<std::string(const framework::Status &status)> message; // What a client may know of an error
    };
    struct Limits {
        std::size_t sessions = 1024;
        std::size_t logins = 4; // That check a password at the same time
        std::chrono::seconds idle{300};
        std::chrono::seconds lifetime{0};
    };

    Api(Backend backend, Limits limits) : backend_(std::move(backend)), limits_(limits) {}

    struct Outcome {
        Response response;
        bool known = false;          // The client has shown who it is.
        bool in_transaction = false; // Of its session
    };
    [[nodiscard]] Outcome handle(const Request &request, const std::string &source);

    // Ends the sessions that nobody used for long.
    void clean();
    // Whether a session has a transaction open
    [[nodiscard]] bool any_transaction() const { return transactions_ != 0U; }

private:
    struct Session {
        std::mutex busy;
        SqlSession session;
        bool in_transaction = false;
        Clock::time_point used, expires; // Guarded by the mutex of the Api
    };

    framework::Status log_in(std::string_view credentials, const std::string &source, SqlSession &out, bool &too_many);
    std::shared_ptr<Session> find(std::string_view token);
    Response query(SqlSession &session, const Request &request);
    [[nodiscard]] Response failure(int status, const framework::Status &reason) const;

    Backend backend_;
    Limits limits_;
    std::mutex mu_;
    std::unordered_map<std::string, std::shared_ptr<Session>> sessions_; // By the SHA-256 of the token
    std::atomic<std::size_t> logins_{0}, transactions_{0};
};

} // namespace ugarit::dbms::rest
