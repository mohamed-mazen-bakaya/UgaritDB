#pragma once

// Queries and rows in the messages between servers of a cluster

#include "cluster_messages.hpp"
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

[[nodiscard]] std::string encode(const Fragment &fragment);
[[nodiscard]] bool decode(std::string_view bytes, Fragment &out);

void write(cluster::Writer &out, const sql::Value &value);
[[nodiscard]] sql::Value read_value(cluster::Reader &in);
void write(cluster::Writer &out, const std::vector<sql::Value> &row);
[[nodiscard]] std::vector<sql::Value> read_row(cluster::Reader &in);

} // namespace ugarit::dbms::sql_codec
