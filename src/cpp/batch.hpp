#pragma once

// Rows that are processed together, column by column. An expression goes over all rows of a
// batch before the next one starts, with AVX2 where the processor has it. What it cannot
// calculate this way it leaves to the evaluation row by row, which gives the same results.

#include "sql_planner.hpp"

#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms::batches {

using sql::Value;
using Row = std::vector<Value>;

// For tests and measurements
void set_enabled(bool on);
[[nodiscard]] bool enabled();
void set_avx2(bool on); // Has no effect without such a processor
[[nodiscard]] bool avx2();

enum class Kind : std::uint8_t {
    Null, // Every value is NULL
    Bool,
    Whole,
    Real,
    Text,
    Decimal // A calculated one. As a value it is a text.
};

// One column. The other lists than the one of its kind are empty.
struct Vector {
    Kind kind = Kind::Null;
    std::uint8_t scale = 0; // Of a DECIMAL
    std::size_t rows = 0;
    std::vector<std::uint8_t> nulls; // 1: NULL. Empty: there is none
    std::vector<std::uint8_t> truth;
    std::vector<std::int64_t> whole; // Also of a DECIMAL, without its point
    std::vector<double> real;
    std::vector<std::string_view> text;
    std::vector<std::string> owned; // Texts that nothing else keeps

    void start(Kind of, std::size_t count);
    [[nodiscard]] bool null(std::size_t row) const { return kind == Kind::Null || (!nulls.empty() && nulls[row] != 0U); }
    [[nodiscard]] Value at(std::size_t row) const;
    void set_null(std::size_t row) {
        if (nulls.empty()) nulls.assign(rows, 0U);
        nulls[row] = 1U;
    }
    // Takes the values of the rows that are on. False when they have different types.
    bool take(std::vector<Value> &&values, const std::uint8_t *on);
};

// The values of a batch, as far as someone asks for them
class Columns {
public:
    virtual ~Columns() = default;
    virtual bool load(std::size_t column, Vector &out) = 0; // False when their types differ
    virtual Value at(std::size_t column, std::size_t row) = 0;
};

class Batch {
public:
    Batch(Columns &columns, std::size_t width, std::size_t rows) : on(rows, 1U), columns_(columns), loaded_(width) {}

    std::vector<std::uint8_t> on; // 1 for the rows that are still part of it

    [[nodiscard]] std::size_t rows() const { return on.size(); }
    [[nodiscard]] std::size_t width() const { return loaded_.size(); }
    [[nodiscard]] std::size_t count() const;
    [[nodiscard]] const Vector *column(std::size_t number);
    [[nodiscard]] Value at(std::size_t column, std::size_t row);
    [[nodiscard]] Row row(std::size_t row);

private:
    Columns &columns_;
    struct Loaded {
        bool tried = false, good = false;
        Vector values;
    };
    std::vector<Loaded> loaded_;
};

// Rows in memory
class RowColumns final : public Columns {
public:
    RowColumns(const Row *rows, std::size_t count) : rows_(rows), count_(count) {}
    bool load(std::size_t column, Vector &out) override;
    Value at(std::size_t column, std::size_t row) override { return rows_[row][column]; }

private:
    const Row *rows_;
    std::size_t count_;
};

// Pairs of rows, each side of which is a batch or rows in memory
class JoinedColumns final : public Columns {
public:
    static constexpr std::uint32_t none = 0xFFFFFFFFU; // No partner: its columns are NULL
    struct Side {
        Batch *batch = nullptr;
        const std::vector<Row> *rows = nullptr;
        const std::vector<std::uint32_t> *places = nullptr;
    };
    JoinedColumns(Side left, Side right, std::size_t left_width) : left_(left), right_(right), left_width_(left_width) {}
    bool load(std::size_t column, Vector &out) override;
    Value at(std::size_t column, std::size_t row) override;

private:
    Side left_, right_;
    std::size_t left_width_;
};

// The same rows with their columns in another order
class OrderedColumns final : public Columns {
public:
    OrderedColumns(Batch &batch, const std::vector<std::size_t> &places) : batch_(batch), places_(places) {}
    bool load(std::size_t column, Vector &out) override;
    Value at(std::size_t column, std::size_t row) override { return batch_.at(places_[column], row); }

private:
    Batch &batch_;
    const std::vector<std::size_t> &places_;
};

// Copies the values at the places, with NULL for JoinedColumns::none.
void gather(const Vector &from, const std::vector<std::uint32_t> &places, Vector &out);

// Turns off the rows that do not pass. A value of another type never does.
void filter(const Vector &values, const sql_planner::Filter &filter, std::vector<std::uint8_t> &on);

// Equal for values that are one group: 5 and 5.0, and NULL and NULL.
[[nodiscard]] std::uint64_t hash_of(const Value &value);
[[nodiscard]] bool same_value(const Value &a, const Value &b);
[[nodiscard]] bool same_value(const Vector &values, std::size_t row, const Value &b);
inline std::uint64_t join_hashes(std::uint64_t so_far, std::uint64_t next) {
    so_far = (so_far ^ next) * 0x9E3779B97F4A7C15ULL;
    return so_far ^ so_far >> 32U;
}
void hash_all(const Vector &values, std::vector<std::uint64_t> &out); // Each hash
void join_all(const std::vector<std::uint64_t> &next, std::vector<std::uint64_t> &so_far);

__extension__ using Wide = __int128; // GCC reports it without the first word.
struct WholeSum {
    std::uint64_t low = 0;
    std::int64_t high = 0;
    std::uint64_t count = 0;
    [[nodiscard]] Wide value() const { return static_cast<Wide>(high) * (Wide{1} << 32U) + static_cast<Wide>(low); }
};
// For the rows that are on and not NULL
[[nodiscard]] WholeSum sum_whole(const std::int64_t *values, const std::uint8_t *used, std::size_t count);
[[nodiscard]] std::uint64_t count_used(const std::uint8_t *used, std::size_t count);
void bounds_whole(const std::int64_t *values, const std::uint8_t *used, std::size_t count, std::int64_t &low, std::int64_t &high);
void used_rows(const Vector &values, const std::vector<std::uint8_t> &on, std::vector<std::uint8_t> &used);

// Finds entries that someone else keeps by the hash of their key.
class HashTable {
public:
    static constexpr std::uint32_t none = 0xFFFFFFFFU;

    template <typename Same>
    [[nodiscard]] std::uint32_t find(std::uint64_t hash, const Same &same) const {
        if (slots_.empty()) return none;
        for (std::size_t at = hash & (slots_.size() - 1U);; at = (at + 1U) & (slots_.size() - 1U)) {
            const auto &slot = slots_[at];
            if (slot.entry == none || (slot.hash == hash && same(slot.entry))) return slot.entry;
        }
    }
    void add(std::uint64_t hash, std::uint32_t entry);
    void clear() {
        slots_.clear();
        used_ = 0;
    }
    [[nodiscard]] std::size_t size() const { return used_; }

private:
    struct Slot {
        std::uint64_t hash = 0;
        std::uint32_t entry = none;
    };
    std::vector<Slot> slots_;
    std::size_t used_ = 0;
};

// Expressions that are calculated for whole batches
class Program {
public:
    // Calculates an expression for one row.
    using ByRow = std::function<framework::Status(const sql::Expr &expr, const Row &row, Value &out)>;
    Program(const std::vector<sql_planner::CombinedCol> &cols, ByRow by_row) : cols_(cols), by_row_(std::move(by_row)) {}

    // The number of the expression, or nothing when only rows can tell what is wrong with it
    std::optional<std::size_t> add(const sql::Expr &expr) { return add(expr, 0U); }
    std::size_t add_column(std::size_t column);

    void start(Batch &batch); // Before the first value of each batch
    // The values for the rows that are on. Null when this batch needs the evaluation row by row,
    // which also finds the error if there is one.
    [[nodiscard]] const Vector *get(std::size_t number);
    // Turns off the rows for which a condition is not true.
    [[nodiscard]] bool filter(std::size_t number);

private:
    enum class Op : std::uint8_t { Constant, Column, Negative, Not, IsNull, IsNotNull, And, Or, Arithmetic, Compare, Between, InList, Like, Case, ToReal, Rows };
    struct Node {
        Op op = Op::Rows;
        const sql::Expr *expr = nullptr;
        sql::BinaryOp binary = sql::BinaryOp::Eq;
        std::vector<std::size_t> parts;
        std::size_t column = 0;
        Value constant;
        std::vector<Value> list; // Of IN
        bool list_null = false;
        std::optional<std::uint8_t> decimal; // The scale, when both sides count as DECIMAL
        std::vector<std::size_t> columns;    // That the expression needs, for Rows
        // For this batch
        bool done = false;
        const Vector *result = nullptr;
        Vector out;
        std::vector<std::vector<std::uint8_t>> masks;
        std::vector<std::int64_t> left, right;
        std::vector<double> left_real, right_real;
    };

    std::optional<std::size_t> add(const sql::Expr &expr, std::size_t place);
    std::size_t node(Node &&made, const std::string &name, std::size_t place);
    void columns_of(const sql::Expr &expr, std::vector<std::size_t> &out) const;
    std::optional<std::uint8_t> decimal(const sql::Expr &expr) const;

    const Vector *run(std::size_t number, const std::uint8_t *on);
    const Vector *by_rows(Node &node, const std::uint8_t *on);
    bool calculate(Node &node, const std::uint8_t *on);
    bool logic(Node &node, const std::uint8_t *on);
    bool arithmetic(Node &node, const std::uint8_t *on);
    bool compare(Node &node, const std::uint8_t *on);
    bool between(Node &node, const std::uint8_t *on);
    bool in_list(Node &node, const std::uint8_t *on);
    bool branches(Node &node, const std::uint8_t *on);

    const std::vector<sql_planner::CombinedCol> &cols_;
    ByRow by_row_;
    std::deque<Node> nodes_;
    std::map<std::pair<std::size_t, std::string>, std::size_t> known_; // Each one is calculated once.
    std::size_t places_ = 0; // Parts that only some of the rows need, such as a branch of CASE
    Batch *batch_ = nullptr;
    bool failed_ = false;
    Row row_;
};

// The numbers of DECIMAL values with this scale. False when one is not exact, or none.
bool to_decimal(const Vector &values, std::uint8_t scale, const std::uint8_t *on, std::vector<std::int64_t> &out);

} // namespace ugarit::dbms::batches
