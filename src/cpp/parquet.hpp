#pragma once

// Reads Parquet files with flat columns: every encoding of the format, and the
// compressions Snappy, GZIP, LZ4 and Zstandard.

#include "row_set.hpp"
#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/status.hpp"

#include <filesystem>
#include <functional>
#include <span>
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

// For other formats. False when the bytes are damaged or give more than most.
[[nodiscard]] bool unpack_snappy(std::span<const std::uint8_t> in, std::size_t most, std::string &out);
[[nodiscard]] bool unpack_gzip(std::span<const std::uint8_t> in, std::size_t most, std::string &out);

} // namespace ugarit::dbms::parquet
