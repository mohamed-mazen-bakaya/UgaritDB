// A user whose statements pass through the REST interface, without its transport
#pragma once

#include "../src/cpp/json.hpp"
#include "../src/cpp/rest.hpp"

#include <optional>
#include <string>

namespace rest_test {

namespace dbms = ugarit::dbms;

inline std::string base64(const std::string &bytes) {
    constexpr std::string_view digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    unsigned group = 0, bits = 0;
    for (const char c : bytes) {
        group = (group << 8U | static_cast<unsigned char>(c)) & 0xFFFFFFU;
        for (bits += 8U; bits >= 6U;) {
            bits -= 6U;
            out += digits[group >> bits & 63U];
        }
    }
    if (bits != 0U) out += digits[group << (6U - bits) & 63U];
    out.append((4U - out.size() % 4U) % 4U, '=');
    return out;
}

class RestUser {
public:
    explicit RestUser(dbms::Database &db)
        : api_({[&db](const std::string &user, const std::string &password, const std::string &, dbms::SqlSession &out) { return db.authenticate(user, password, out); },
                [&db](dbms::SqlSession &session, std::string_view sql, dbms::sql::QueryResult &out) { return db.execute_sql(session, sql, out); },
                [](const dbms::SqlSession &) { return false; }, [](const ugarit::framework::Status &status) { return status.message; }},
               {}) {}

    bool login(const std::string &user, const std::string &password) {
        const auto response = send("POST /v1/session", "Basic " + base64(user + ':' + password), "");
        dbms::json::Node body;
        if (response.status != 201 || !dbms::json::parse(response.body, body)) return false;
        token_ = body.member("token")->sval;
        return true;
    }

    ugarit::framework::Status run(const std::string &sql, dbms::sql::QueryResult &out) {
        using ugarit::framework::ColumnType;
        using Kind = dbms::json::Node::Kind;
        out = {};
        const auto response = send("POST /v1/query", "Bearer " + token_, "{\"sql\":" + dbms::json::quote(sql) + "}");
        dbms::json::Node body;
        const auto broken = ugarit::framework::Status::Error(UGARIT_ERR_CORRUPTION, ugarit::framework::StatusDetail::NONE, "Wrong answer: " + response.body);
        if (!dbms::json::parse(response.body, body)) return broken;
        if (response.status != 200) {
            const auto *error = body.member("error");
            return ugarit::framework::Status::Error(static_cast<ugarit_status_t>(error->member("code")->ival),
                                                    static_cast<ugarit::framework::StatusDetail>(error->member("detail")->ival), error->member("message")->sval);
        }
        out.affected_rows = static_cast<std::uint64_t>(body.member("affected_rows")->ival);
        for (const auto &column : body.member("columns")->arr) {
            const auto &type = column.member("type")->sval;
            out.columns.push_back({column.member("name")->sval, type == "BIGINT" ? ColumnType::INT64 : type == "DOUBLE" ? ColumnType::DOUBLE :
                                   type == "BOOLEAN" ? ColumnType::BOOL : type == "BLOB" ? ColumnType::BLOB : ColumnType::TEXT, true, false});
        }
        for (const auto &row : body.member("rows")->arr) {
            auto &values = out.rows.emplace_back();
            for (const auto &value : row.arr) {
                switch (value.kind) {
                case Kind::Null: values.emplace_back(); break;
                case Kind::Bool: values.emplace_back(value.bval); break;
                case Kind::Int:
                    if (values.size() < out.columns.size() && out.columns[values.size()].type == ColumnType::DOUBLE) values.emplace_back(static_cast<double>(value.ival));
                    else values.emplace_back(value.ival);
                    break;
                case Kind::Double: values.emplace_back(value.dval); break;
                case Kind::String: values.emplace_back(value.sval); break;
                default: return broken;
                }
            }
        }
        return ugarit::framework::Status::Ok();
    }

private:
    dbms::rest::Response send(const std::string &line, const std::string &authorization, const std::string &body) {
        std::string bytes = line + " HTTP/1.1\r\nHost: test\r\nAuthorization: " + authorization + "\r\nContent-Type: application/json\r\nContent-Length: " +
                            std::to_string(body.size()) + "\r\n\r\n" + body;
        ugarit::framework::http::Reader reader;
        dbms::rest::Request request;
        if (reader.read(bytes, 1U << 24U, request) != ugarit::framework::http::Reader::State::done || !bytes.empty()) return {.status = 0, .body = {}, .challenge = {}};
        return api_.handle(request, "127.0.0.1").response;
    }

    dbms::rest::Api api_;
    std::string token_;
};

} // namespace rest_test
