#pragma once

// Queries and rows in the messages between servers of a cluster

#include "ugarit/framework/bytes.hpp"
#include "ugarit/dbms/sql.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms::sql_codec {

// A part of a query that another server runs: the rows of one table are only those of some partitions there.
struct Fragment {
    std::uint64_t snapshot = 0;
    std::string user;
    bool admin = false;
    std::uint64_t time_ms = 0; // That the statement still has. 0: no limit
    std::size_t source = 0;    // The table, by its place in FROM
    std::vector<std::string> partitions; // What its row IDs start with
    sql::Select select; // Without subqueries, WITH and UNION
};

// A query that another server runs alone
struct Whole {
    std::uint64_t snapshot = 0;
    std::string user;
    bool admin = false;
    std::uint64_t time_ms = 0;
    std::uint64_t result_budget = 0;
    std::string text; // With the full names of all tables
};

[[nodiscard]] std::string encode(const Whole &whole);
[[nodiscard]] bool is_whole(std::string_view bytes);
[[nodiscard]] bool decode(std::string_view bytes, Whole &out);
// The parts of its result: first the columns, then rows
[[nodiscard]] std::string write_columns(const sql::QueryResult &result);
[[nodiscard]] bool read_columns(std::string_view part, sql::QueryResult &out);
[[nodiscard]] std::string write_rows(const sql::QueryResult &result, std::size_t from, std::size_t to);
[[nodiscard]] bool read_rows(std::string_view part, sql::QueryResult &out); // Adds them

[[nodiscard]] std::string encode(const Fragment &fragment);
[[nodiscard]] bool decode(std::string_view bytes, Fragment &out);

void write(framework::bytes::Writer &out, const sql::Value &value);
[[nodiscard]] sql::Value read_value(framework::bytes::Reader &in);
void write(framework::bytes::Writer &out, const std::vector<sql::Value> &row);
[[nodiscard]] std::vector<sql::Value> read_row(framework::bytes::Reader &in);

} // namespace ugarit::dbms::sql_codec
