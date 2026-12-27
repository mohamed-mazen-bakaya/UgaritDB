#pragma once

// Reads Parquet files with flat columns: every encoding of the format, and the
// compressions Snappy, GZIP and LZ4.

#include "row_set.hpp"
#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/status.hpp"

#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace ugarit::dbms::parquet {

struct Column {
    std::string name;
    std::string type; // As SQL writes it, or a reason why it cannot be read
    bool readable = true;
};

[[nodiscard]] framework::Status columns(const std::filesystem::path &file, std::vector<Column> &out);
// Gives the rows with the named columns. An empty name gives NULL.
[[nodiscard]] framework::Status read(const std::filesystem::path &file, const std::vector<std::string> &columns, const RowVisitor &visit);

} // namespace ugarit::dbms::parquet
