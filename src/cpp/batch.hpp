#pragma once

// Expressions over rows that are processed together, column by column. An expression goes over
// all rows of a batch before the next one starts. What it cannot calculate this way it leaves to
// the evaluation row by row, which gives the same results.

#include "sql_planner.hpp"
#include "ugarit/framework/batches.hpp"

#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ugarit::dbms::batches {

using namespace framework::batches;
using framework::Row;
using framework::Value;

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

} // namespace ugarit::dbms::batches
