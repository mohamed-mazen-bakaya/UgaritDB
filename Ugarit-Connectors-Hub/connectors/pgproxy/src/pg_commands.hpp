#pragma once

#include "pg_catalog.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::connectors::pgproxy {

// SET, RESET and DISCARD as far as they change search_path.
struct PathCommand {
    std::vector<std::string> schemas; // empty: no schema at all
    bool local = false;               // until the transaction ends
};
std::optional<PathCommand> parse_path_command(std::string_view sql);

// The schemas in a value such as: sales, "My schema"
std::vector<std::string> parse_path(std::string_view value);
std::string path_text(const std::vector<std::string> &schemas);
std::string path_sql(const std::vector<std::string> &schemas);

// COPY ... TO STDOUT, as a query and the form that its rows are sent in.
struct CopyOut {
    std::string query;
    std::string error; // an option that is not supported
    bool csv = false;
    bool header = false;
    char delimiter = '\t';
    char quote = '"';
    char escape = '"';
    std::string null = "\\N";
};
std::optional<CopyOut> parse_copy_out(std::string_view sql);
std::vector<std::string> copy_lines(const CopyOut &copy, const PgResult &result);

} // namespace ugarit::connectors::pgproxy
