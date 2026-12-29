#pragma once

// The values of one column in some thousand rows, stored in the smallest of
// several ways. Filters test them without building every value.

#include "batch.hpp"
#include "sql_planner.hpp"

#include "ugarit/framework/bytes.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms::column_blocks {

using Bytes = std::vector<std::uint8_t>;

using framework::bytes::write_u32;
using framework::bytes::write_u64;

// Reads from the start to the end, and stays false after the first thing that is missing.
class Reader {
public:
    Reader() = default;
    Reader(const std::uint8_t *data, std::size_t size) : data_(data), size_(size) {}

    bool u8(std::uint8_t &out);
    bool u32(std::uint32_t &out);
    bool u64(std::uint64_t &out);
    bool bytes(std::uint64_t size, const std::uint8_t *&out);
    bool text(std::string &out); // With its size before it
    [[nodiscard]] std::size_t left() const { return size_ - at_; }
    [[nodiscard]] std::size_t position() const { return at_; }

private:
    const std::uint8_t *data_ = nullptr;
    std::size_t size_ = 0;
    std::size_t at_ = 0;
};

enum class Encoding : std::uint8_t {
    Nulls = 0,      // Every value is NULL
    Packed = 1,     // Whole numbers with only as many bits as their range needs
    Runs = 2,       // Each value that repeats, with the row where it ends
    Dictionary = 3, // Every different value once, and its packed number for each row
    Plain = 4
};

const char *name_of(Encoding encoding);

struct ChunkInfo {
    Encoding encoding = Encoding::Plain;
    std::uint32_t bytes = 0;
    std::uint64_t raw_bytes = 0; // As a row table stores them
    std::uint32_t nulls = 0;
    // The lowest and the highest value, when they are known. low can be the start of a long text.
    std::optional<sql::Value> low, high;
    bool low_exact = true;

    // Whether a value that passes the filter could be among them
    [[nodiscard]] bool may_pass(const sql_planner::Filter &filter) const;
    void append(Bytes &out) const;
    bool read(Reader &in, framework::ColumnType type);
};

Bytes encode(const std::vector<sql::Value> &values, framework::ColumnType type, ChunkInfo &info);

// Whole numbers without a sign, packed or in runs
class Numbers {
public:
    bool open(Reader &in, std::size_t count);
    [[nodiscard]] std::uint64_t at(std::size_t i) const;
    [[nodiscard]] std::size_t count() const { return count_; }
    [[nodiscard]] std::uint64_t highest() const;
    void read(std::vector<std::uint64_t> &out) const; // All of them

    // Calls visit(from, to, value) for each run, or for each number.
    template <typename Visit>
    void each(Visit visit) const {
        if (!runs_) {
            for (std::size_t i = 0; i < count_; ++i) visit(i, i + 1U, packed(values_, i));
            return;
        }
        std::size_t from = 0;
        for (std::size_t r = 0; r < run_count_; ++r) {
            const auto to = static_cast<std::size_t>(packed(ends_, r));
            visit(from, to, packed(values_, r));
            from = to;
        }
    }

private:
    struct Pack {
        std::uint64_t base = 0;
        unsigned width = 0;
        const std::uint8_t *data = nullptr;
    };
    static bool open_pack(Reader &in, std::size_t count, Pack &out);
    static std::uint64_t packed(const Pack &pack, std::size_t i);

    std::size_t count_ = 0;
    std::size_t run_count_ = 0;
    bool runs_ = false;
    Pack values_, ends_;
};

class Chunk {
public:
    // Keeps the bytes. False when they are damaged.
    bool open(Bytes &&bytes, framework::ColumnType type, std::size_t rows);
    [[nodiscard]] sql::Value at(std::size_t row) const;
    // All values, whose texts stay in the chunk
    void read(batches::Vector &out) const;
    // Clears the marks of the rows that do not pass.
    void filter(const sql_planner::Filter &filter, std::vector<std::uint8_t> &keep) const;

private:
    [[nodiscard]] bool is_null(std::size_t row) const { return nulls_ != nullptr && (nulls_[row / 8U] >> (row % 8U) & 1U) != 0U; }
    [[nodiscard]] sql::Value from_number(std::uint64_t number) const;
    [[nodiscard]] std::string_view plain_text(std::size_t row) const;

    Bytes bytes_;
    framework::ColumnType type_ = framework::ColumnType::INT64;
    std::size_t rows_ = 0;
    Encoding encoding_ = Encoding::Nulls;
    const std::uint8_t *nulls_ = nullptr;
    Numbers numbers_; // Values, places in the dictionary, or the ends of texts
    std::vector<sql::Value> dictionary_;
    const std::uint8_t *data_ = nullptr;
};

} // namespace ugarit::dbms::column_blocks
