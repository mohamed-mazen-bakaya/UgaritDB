#pragma once

// Foreign tables: their rows are in a CSV or Parquet file, in a PostgreSQL
// server or behind an ODBC driver. They can only be read.

#include "row_set.hpp"
#include "sql_planner.hpp"
#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/catalog.hpp"
#include "ugarit/framework/mvcc.hpp"

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms::foreign {

using sql::ForeignOptions;

inline constexpr std::string_view servers_root = "__sys/foreign/servers/";
inline constexpr std::string_view tables_root = "__sys/foreign/tables/";
inline constexpr std::string_view grants_root = "__sys/auth/servers/";
[[nodiscard]] inline std::string server_key(std::string_view name) { return std::string(servers_root) + std::string(name); }
[[nodiscard]] inline std::string table_key(std::string_view name) { return std::string(tables_root) + std::string(name); }

// A file below a folder of the server, also behind links. The setting is the name of the folder in the configuration.
[[nodiscard]] framework::Status file_below(std::string_view setting, const std::string &folder, const std::string &name, std::filesystem::path &out);

// What the configuration of the server allows
struct Settings {
    std::vector<std::string> sources; // csv, parquet, postgresql, odbc
    std::string directory;            // Of the files

    [[nodiscard]] framework::Status allow(std::string_view source) const;
};

struct Server {
    std::string source;
    ForeignOptions options;
};

struct Table {
    std::string server;
    ForeignOptions options;
    std::vector<std::string> columns; // Their names at the source
};

[[nodiscard]] std::vector<std::uint8_t> encode(const Server &server);
[[nodiscard]] std::vector<std::uint8_t> encode(const Table &table);
[[nodiscard]] framework::Status decode(const std::vector<std::uint8_t> &bytes, Server &out);
[[nodiscard]] framework::Status decode(const std::vector<std::uint8_t> &bytes, Table &out);
[[nodiscard]] framework::Status load(const framework::MvccStore &store, const framework::MvccTransaction &tx, const std::string &name, Server &out);
[[nodiscard]] framework::Status load(const framework::MvccStore &store, const framework::MvccTransaction &tx, const std::string &name, Table &out);
// The server of a table, or nothing when the table is not foreign
[[nodiscard]] framework::Status server_of(const framework::MvccStore &store, const framework::MvccTransaction &tx, std::string_view table, std::string &out);

[[nodiscard]] const std::string *find(const ForeignOptions &options, std::string_view name);
// As people may read them: without passwords
[[nodiscard]] std::string to_text(const ForeignOptions &options);

[[nodiscard]] framework::Status check(const Server &server);
[[nodiscard]] framework::Status check(const Server &server, const Table &table);
// The columns of a file that knows them
[[nodiscard]] framework::Status columns_of(const Settings &settings, const Server &server, sql::CreateForeignTable &table);

// What to read. Rows that the filters refuse may come all the same.
struct Request {
    const Server &server;
    const Table &table;
    const framework::TableSchema &schema;
    const std::vector<sql::ColumnExtDef> &types;
    const std::vector<bool> &wanted; // Empty: all columns. Others are NULL.
    const std::vector<sql_planner::Filter> &filters;

    [[nodiscard]] bool wants(std::size_t column) const { return wanted.empty() || wanted[column]; }
};
[[nodiscard]] framework::Status read(const Settings &settings, const Request &request, const RowVisitor &visit);

// ---- For the sources ----

[[nodiscard]] framework::Status from_text(const Request &request, std::size_t column, std::string &&text, sql::Value &out);
[[nodiscard]] framework::Status read_postgres(const Request &request, const RowVisitor &visit);
[[nodiscard]] framework::Status read_odbc(const Request &request, const RowVisitor &visit);
// SELECT of the wanted columns, with the filters that mean the same everywhere. The rest is NULL.
[[nodiscard]] std::string query(const Request &request, std::string_view quote, bool with_filters);

} // namespace ugarit::dbms::foreign
