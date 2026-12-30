#include "batch.hpp"

#include "sql_table_meta.hpp"
#include "text_functions.hpp"
#include "ugarit/framework/checked_arithmetic.hpp"

#include <algorithm>
#include <cmath>
#include <limits>
#include <utility>

namespace ugarit::dbms::batches {

using framework::Status;
using sql::BinaryOp;
using sql::Expr;
using sql::UnaryOp;

void Program::columns_of(const Expr &expr, std::vector<std::size_t> &out) const {
    std::size_t column = 0;
    if (expr.kind == Expr::Kind::ColumnRef && sql_planner::resolve_combined_column(cols_, expr.qualifier, expr.column, column).ok()) {
        out.push_back(column);
    }
    for (const auto *part : {expr.lhs.get(), expr.rhs.get(), expr.third.get()}) {
        if (part != nullptr) columns_of(*part, out);
    }
    for (const auto &part : expr.args) columns_of(*part, out);
    for (const auto &branch : expr.when_clauses) {
        columns_of(*branch.when_expr, out);
        columns_of(*branch.then_expr, out);
    }
}

std::optional<std::uint8_t> Program::decimal(const Expr &expr) const {
    std::size_t column = 0;
    if (expr.kind != Expr::Kind::ColumnRef || !sql_planner::resolve_combined_column(cols_, expr.qualifier, expr.column, column).ok() ||
        cols_[column].ext_def.logical_type != sql::LogicalType::Decimal) return std::nullopt;
    return cols_[column].ext_def.scale;
}

std::size_t Program::node(Node &&made, const std::string &name, std::size_t place) {
    const auto [known, added] = known_.try_emplace({place, name}, nodes_.size());
    if (added) nodes_.push_back(std::move(made));
    return known->second;
}

std::size_t Program::add_column(std::size_t column) {
    Node made;
    made.op = Op::Column;
    made.column = column;
    return node(std::move(made), "c" + std::to_string(column), 0U);
}

std::optional<std::size_t> Program::add(const Expr &expr, std::size_t place) {
    Node made;
    made.expr = &expr;
    made.binary = expr.binary_op;
    std::string name;
    const auto part = [&](const std::shared_ptr<Expr> &child, std::size_t where) {
        if (!child) return false;
        const auto number = add(*child, where);
        if (!number) return false;
        made.parts.push_back(*number);
        name += "," + std::to_string(*number);
        return true;
    };
    const auto rows = [&]() -> std::optional<std::size_t> {
        // Every column that it names must exist.
        const std::function<bool(const Expr &)> good = [&](const Expr &one) {
            std::size_t column = 0;
            if (one.subquery || one.kind == Expr::Kind::WindowCall) return false;
            if (one.kind == Expr::Kind::ColumnRef) return sql_planner::resolve_combined_column(cols_, one.qualifier, one.column, column).ok();
            return (!one.lhs || good(*one.lhs)) && (!one.rhs || good(*one.rhs)) && (!one.third || good(*one.third)) &&
                   std::all_of(one.args.begin(), one.args.end(), [&](const auto &arg) { return good(*arg); }) &&
                   std::all_of(one.when_clauses.begin(), one.when_clauses.end(), [&](const auto &w) { return good(*w.when_expr) && good(*w.then_expr); });
        };
        if (!good(expr)) return std::nullopt;
        Node plain;
        plain.expr = &expr;
        columns_of(expr, plain.columns);
        nodes_.push_back(std::move(plain));
        return nodes_.size() - 1U;
    };
    const auto finish = [&](Op op, const std::string &kind) -> std::optional<std::size_t> {
        made.op = op;
        columns_of(expr, made.columns);
        return node(std::move(made), kind + name, place);
    };
    switch (expr.kind) {
    case Expr::Kind::Literal: {
        made.op = Op::Constant;
        made.constant = expr.literal.value;
        // Text and BLOB literals are the same value.
        std::string text = std::to_string(made.constant.index()) + ":";
        if (const auto *s = std::get_if<std::string>(&made.constant)) text += *s;
        else if (const auto *i = std::get_if<std::int64_t>(&made.constant)) text += std::to_string(*i);
        else if (const auto *d = std::get_if<double>(&made.constant)) text += std::to_string(std::bit_cast<std::uint64_t>(*d));
        else if (const auto *b = std::get_if<bool>(&made.constant)) text += *b ? "1" : "0";
        return node(std::move(made), "v" + text, 0U);
    }
    case Expr::Kind::ColumnRef: {
        std::size_t column = 0;
        if (!sql_planner::resolve_combined_column(cols_, expr.qualifier, expr.column, column).ok()) return std::nullopt;
        return add_column(column);
    }
    case Expr::Kind::Unary:
        if (!part(expr.lhs, place)) return std::nullopt;
        switch (expr.unary_op) {
        case UnaryOp::IsNull: return finish(Op::IsNull, "null");
        case UnaryOp::IsNotNull: return finish(Op::IsNotNull, "filled");
        case UnaryOp::Not: return finish(Op::Not, "not");
        case UnaryOp::Neg: return finish(Op::Negative, "neg");
        default: return rows();
        }
    case Expr::Kind::Binary: {
        if (expr.binary_op == BinaryOp::And || expr.binary_op == BinaryOp::Or) {
            if (!part(expr.lhs, place) || !part(expr.rhs, ++places_)) return std::nullopt;
            return finish(expr.binary_op == BinaryOp::And ? Op::And : Op::Or, "and" + std::to_string(static_cast<int>(expr.binary_op)));
        }
        if (expr.binary_op == BinaryOp::Concat) return rows();
        if (!part(expr.lhs, place) || !part(expr.rhs, place)) return std::nullopt;
        made.decimal = decimal(*expr.lhs);
        if (!made.decimal) made.decimal = decimal(*expr.rhs);
        const bool calculates = expr.binary_op == BinaryOp::Add || expr.binary_op == BinaryOp::Sub || expr.binary_op == BinaryOp::Mul ||
                                expr.binary_op == BinaryOp::Div || expr.binary_op == BinaryOp::Mod;
        return finish(calculates ? Op::Arithmetic : Op::Compare, "b" + std::to_string(static_cast<int>(expr.binary_op)));
    }
    case Expr::Kind::Between:
        if (!part(expr.lhs, place) || !part(expr.rhs, place) || !part(expr.third, place)) return std::nullopt;
        return finish(Op::Between, expr.negated ? "outside" : "between");
    case Expr::Kind::Like:
        if (!part(expr.lhs, place) || !part(expr.rhs, place)) return std::nullopt;
        return finish(Op::Like, expr.negated ? "unlike" : "like");
    case Expr::Kind::InList:
        if (!std::all_of(expr.args.begin(), expr.args.end(), [](const auto &arg) { return arg->kind == Expr::Kind::Literal; })) return rows();
        if (!part(expr.lhs, place)) return std::nullopt;
        for (const auto &arg : expr.args) {
            if (arg->literal.value.index() == 0U) made.list_null = true;
            else made.list.push_back(arg->literal.value);
        }
        name += "#" + std::to_string(nodes_.size()); // Lists are not compared.
        return finish(Op::InList, "in");
    case Expr::Kind::Case:
        if (expr.lhs) return rows();
        for (const auto &branch : expr.when_clauses) {
            if (!part(branch.when_expr, ++places_) || !part(branch.then_expr, ++places_)) return std::nullopt;
        }
        if (expr.third && !part(expr.third, ++places_)) return std::nullopt;
        return finish(Op::Case, "case");
    case Expr::Kind::Cast:
        if (expr.cast_type != framework::ColumnType::DOUBLE) return rows();
        if (!part(expr.lhs, place)) return std::nullopt;
        return finish(Op::ToReal, "real");
    default: return rows();
    }
}

void Program::start(Batch &batch) {
    batch_ = &batch;
    failed_ = false;
    for (auto &node : nodes_) {
        node.done = false;
        node.masks.clear();
    }
}

const Vector *Program::get(std::size_t number) { return run(number, data(batch_->on)); }

bool Program::filter(std::size_t number) {
    const auto *values = get(number);
    if (values == nullptr) return false;
    auto &on = batch_->on;
    if (values->kind == Kind::Null) {
        std::fill(on.begin(), on.end(), std::uint8_t{0});
        return true;
    }
    if (values->kind == Kind::Whole) { // Any number but 0 is true.
        for (std::size_t i = 0; i < on.size(); ++i) on[i] = on[i] != 0U && values->whole[i] != 0 ? 1U : 0U;
    } else if (values->kind == Kind::Bool) {
        and_all(data(on), data(values->truth), on.size(), on.data());
    } else {
        return false;
    }
    if (!values->nulls.empty()) and_not_all(data(on), data(values->nulls), on.size(), on.data());
    return true;
}

const Vector *Program::run(std::size_t number, const std::uint8_t *on) {
    if (failed_) return nullptr;
    auto &node = nodes_[number];
    if (node.done) return node.result;
    node.result = nullptr;
    if (node.op == Op::Column) {
        node.result = batch_->column(node.column);
        failed_ = node.result == nullptr;
    } else if (node.op == Op::Constant) {
        const auto rows = batch_->rows();
        if (node.out.rows != rows) {
            const auto &value = node.constant;
            switch (value.index()) {
            case 0: node.out.start(Kind::Null, rows); break;
            case 1:
                node.out.start(Kind::Bool, rows);
                std::fill(node.out.truth.begin(), node.out.truth.end(), std::get<bool>(value) ? std::uint8_t{1} : std::uint8_t{0});
                break;
            case 2:
                node.out.start(Kind::Whole, rows);
                std::fill(node.out.whole.begin(), node.out.whole.end(), std::get<std::int64_t>(value));
                break;
            case 3:
                node.out.start(Kind::Real, rows);
                std::fill(node.out.real.begin(), node.out.real.end(), std::get<double>(value));
                break;
            default:
                node.out.start(Kind::Text, rows);
                std::fill(node.out.text.begin(), node.out.text.end(), std::string_view(std::get<std::string>(value)));
            }
        }
        node.result = &node.out;
    } else if (node.op != Op::Rows && calculate(node, on) && !failed_) {
        node.result = &node.out;
    } else if (!failed_) {
        node.result = by_rows(node, on);
        failed_ = node.result == nullptr;
    }
    node.done = true;
    return failed_ ? nullptr : node.result;
}

const Vector *Program::by_rows(Node &node, const std::uint8_t *on) {
    const auto rows = batch_->rows();
    std::vector<Value> values(rows);
    row_.assign(cols_.size(), std::monostate{});
    for (std::size_t i = 0; i < rows; ++i) {
        if (on[i] == 0U) continue;
        for (const auto column : node.columns) row_[column] = batch_->at(column, i);
        if (!by_row_(*node.expr, row_, values[i]).ok()) return nullptr;
    }
    return node.out.take(std::move(values), on) ? &node.out : nullptr;
}

namespace {

// NULL where one of both is.
void both_nulls(const Vector &a, const Vector &b, Vector &out) {
    if (a.nulls.empty() && b.nulls.empty()) return;
    out.nulls.assign(out.rows, 0U);
    for (const auto *side : {&a, &b}) {
        for (std::size_t i = 0; i < side->nulls.size(); ++i) out.nulls[i] |= side->nulls[i];
    }
}

const std::vector<double> *reals(const Vector &values, std::vector<double> &made) {
    if (values.kind == Kind::Real) return &values.real;
    if (values.kind != Kind::Whole) return nullptr;
    made.resize(values.rows);
    to_real_all(values.whole.data(), values.rows, made.data());
    return &made;
}

// Used rows of a result, whose nulls are known
Mask used_of(const Vector &out, const std::uint8_t *on) {
    Mask used(on, on + out.rows);
    if (!out.nulls.empty()) and_not_all(data(used), data(out.nulls), out.rows, used.data());
    return used;
}

} // namespace

bool Program::calculate(Node &node, const std::uint8_t *on) {
    switch (node.op) {
    case Op::And:
    case Op::Or: return logic(node, on);
    case Op::Arithmetic: return arithmetic(node, on);
    case Op::Compare: return compare(node, on);
    case Op::Between: return between(node, on);
    case Op::InList: return in_list(node, on);
    case Op::Case: return branches(node, on);
    default: break;
    }
    const auto *value = run(node.parts[0], on);
    if (value == nullptr) return false;
    auto &out = node.out;
    const auto rows = value->rows;
    switch (node.op) {
    case Op::IsNull:
    case Op::IsNotNull:
        out.start(Kind::Bool, rows);
        for (std::size_t i = 0; i < rows; ++i) out.truth[i] = value->null(i) == (node.op == Op::IsNull) ? 1U : 0U;
        return true;
    case Op::Not:
        if (value->kind != Kind::Bool) break;
        out.start(Kind::Bool, rows);
        out.nulls = value->nulls;
        for (std::size_t i = 0; i < rows; ++i) out.truth[i] = value->truth[i] ^ 1U;
        return true;
    case Op::Negative:
        if (value->kind == Kind::Real) {
            out.start(Kind::Real, rows);
            for (std::size_t i = 0; i < rows; ++i) out.real[i] = -value->real[i];
        } else if (value->kind == Kind::Whole) {
            out.start(Kind::Whole, rows);
            for (std::size_t i = 0; i < rows; ++i) {
                if (value->whole[i] == std::numeric_limits<std::int64_t>::min()) {
                    if (on[i] != 0U && !value->null(i)) return false;
                } else {
                    out.whole[i] = -value->whole[i];
                }
            }
        } else {
            break;
        }
        out.nulls = value->nulls;
        return true;
    case Op::ToReal: {
        std::vector<double> made;
        const auto *from = reals(*value, made);
        if (from == nullptr) break;
        out.start(Kind::Real, rows);
        out.real = *from;
        out.nulls = value->nulls;
        return true;
    }
    case Op::Like: {
        const auto *pattern = run(node.parts[1], on);
        if (pattern == nullptr || value->kind != Kind::Text || pattern->kind != Kind::Text) return false;
        out.start(Kind::Bool, rows);
        both_nulls(*value, *pattern, out);
        for (std::size_t i = 0; i < rows; ++i) {
            if (on[i] != 0U && !out.null(i)) out.truth[i] = text::like(value->text[i], pattern->text[i]) != node.expr->negated ? 1U : 0U;
        }
        return true;
    }
    default: break;
    }
    return false;
}

bool Program::logic(Node &node, const std::uint8_t *on) {
    const auto *left = run(node.parts[0], on);
    if (left == nullptr || (left->kind != Kind::Bool && left->kind != Kind::Null)) return false;
    const bool both = node.op == Op::And;
    const auto rows = left->rows;
    // The right side matters only where the left one does not decide.
    auto &open = node.masks.emplace_back(on, on + rows);
    if (left->kind == Kind::Bool) {
        for (std::size_t i = 0; i < rows; ++i) open[i] &= static_cast<std::uint8_t>(left->null(i) || (left->truth[i] != 0U) == both);
    }
    auto &out = node.out;
    if (std::find(open.begin(), open.end(), 1U) == open.end()) {
        out.start(Kind::Bool, rows);
        std::fill(out.truth.begin(), out.truth.end(), both ? std::uint8_t{0} : std::uint8_t{1});
        return true;
    }
    const auto *right = run(node.parts[1], data(open));
    if (right == nullptr || (right->kind != Kind::Bool && right->kind != Kind::Null)) return false;
    out.start(Kind::Bool, rows);
    for (std::size_t i = 0; i < rows; ++i) {
        if (on[i] == 0U) continue;
        if (open[i] == 0U) out.truth[i] = both ? 0U : 1U;
        else if (right->null(i)) out.set_null(i);
        else if ((right->truth[i] != 0U) != both) out.truth[i] = both ? 0U : 1U;
        else if (left->null(i)) out.set_null(i);
        else out.truth[i] = both ? 1U : 0U;
    }
    return true;
}

bool Program::arithmetic(Node &node, const std::uint8_t *on) {
    const auto *a = run(node.parts[0], on);
    const auto *b = run(node.parts[1], on);
    if (a == nullptr || b == nullptr) return false;
    auto &out = node.out;
    const auto rows = a->rows;
    const auto op = node.binary;
    if (a->kind == Kind::Null || b->kind == Kind::Null) {
        out.start(Kind::Null, rows);
        return true;
    }
    if (node.decimal && op != BinaryOp::Mod) {
        if (!to_decimal(*a, *node.decimal, on, node.left) || !to_decimal(*b, *node.decimal, on, node.right)) return false;
        out.start(Kind::Decimal, rows);
        out.scale = *node.decimal;
        both_nulls(*a, *b, out);
        const auto used = used_of(out, on);
        const auto one = sql_meta::pow10_i128(*node.decimal);
        for (std::size_t i = 0; i < rows; ++i) {
            if (used[i] == 0U) continue;
            const sql_meta::i128 x = node.left[i], y = node.right[i];
            if (op == BinaryOp::Div && y == 0) return false;
            const auto value = op == BinaryOp::Add ? x + y : op == BinaryOp::Sub ? x - y : op == BinaryOp::Mul ? x * y / one : x * one / y;
            if (value > std::numeric_limits<std::int64_t>::max() || value < std::numeric_limits<std::int64_t>::min()) return false;
            out.whole[i] = static_cast<std::int64_t>(value);
        }
        return true;
    }
    if (a->kind == Kind::Whole && b->kind == Kind::Whole) {
        out.start(Kind::Whole, rows);
        both_nulls(*a, *b, out);
        const auto used = used_of(out, on);
        if (op == BinaryOp::Add || op == BinaryOp::Sub) {
            return calculate_all(op, a->whole.data(), b->whole.data(), data(used), rows, out.whole.data());
        }
        for (std::size_t i = 0; i < rows; ++i) {
            if (used[i] == 0U) continue;
            const auto x = a->whole[i], y = b->whole[i];
            const bool fits = op == BinaryOp::Mul ? framework::checked_mul(x, y, out.whole[i])
                                                  : y != 0 && (op == BinaryOp::Div ? framework::checked_div(x, y, out.whole[i]) : framework::checked_mod(x, y, out.whole[i]));
            if (!fits) return false;
        }
        return true;
    }
    const auto *x = reals(*a, node.left_real), *y = reals(*b, node.right_real);
    if (x == nullptr || y == nullptr) return false;
    out.start(Kind::Real, rows);
    both_nulls(*a, *b, out);
    switch (op) {
    case BinaryOp::Add: calculate_all(BinaryOp::Add, x->data(), y->data(), rows, out.real.data()); return true;
    case BinaryOp::Sub: calculate_all(BinaryOp::Sub, x->data(), y->data(), rows, out.real.data()); return true;
    case BinaryOp::Mul: calculate_all(BinaryOp::Mul, x->data(), y->data(), rows, out.real.data()); return true;
    default: break;
    }
    const auto used = used_of(out, on);
    for (std::size_t i = 0; i < rows; ++i) {
        if (used[i] != 0U && (*y)[i] == 0.0) return false;
    }
    if (op == BinaryOp::Div) {
        calculate_all(BinaryOp::Div, x->data(), y->data(), rows, out.real.data());
    } else {
        for (std::size_t i = 0; i < rows; ++i) {
            if (used[i] != 0U) out.real[i] = std::fmod((*x)[i], (*y)[i]);
        }
    }
    return true;
}

namespace {

// Whether each value compares to its partner in this way. False when they have no order.
bool compare_vectors(BinaryOp op, const Vector &a, const Vector &b, const std::uint8_t *on, std::vector<double> &made_a, std::vector<double> &made_b,
                     std::uint8_t *out) {
    const auto rows = a.rows;
    if (a.kind == Kind::Whole && b.kind == Kind::Whole) return compare_all(op, a.whole.data(), b.whole.data(), rows, out);
    if (a.kind == Kind::Bool && b.kind == Kind::Bool) return compare_all(op, a.truth.data(), b.truth.data(), rows, out);
    if (a.kind == Kind::Text && b.kind == Kind::Text) {
        for (std::size_t i = 0; i < rows; ++i) {
            if (on[i] != 0U) out[i] = sql_planner::compares(a.text[i].compare(b.text[i]), op) ? 1U : 0U;
        }
        return true;
    }
    const auto *x = reals(a, made_a), *y = reals(b, made_b);
    return x != nullptr && y != nullptr && compare_all(op, x->data(), y->data(), rows, out);
}

} // namespace

bool Program::compare(Node &node, const std::uint8_t *on) {
    const auto *a = run(node.parts[0], on);
    const auto *b = run(node.parts[1], on);
    if (a == nullptr || b == nullptr) return false;
    auto &out = node.out;
    if (a->kind == Kind::Null || b->kind == Kind::Null) {
        out.start(Kind::Null, a->rows);
        return true;
    }
    out.start(Kind::Bool, a->rows);
    both_nulls(*a, *b, out);
    if (node.decimal) {
        const auto used = used_of(out, on);
        return to_decimal(*a, *node.decimal, data(used), node.left) && to_decimal(*b, *node.decimal, data(used), node.right) &&
               compare_all(node.binary, node.left.data(), node.right.data(), a->rows, out.truth.data());
    }
    return compare_vectors(node.binary, *a, *b, on, node.left_real, node.right_real, out.truth.data());
}

bool Program::between(Node &node, const std::uint8_t *on) {
    const auto *value = run(node.parts[0], on);
    const auto *low = run(node.parts[1], on);
    const auto *high = run(node.parts[2], on);
    if (value == nullptr || low == nullptr || high == nullptr) return false;
    auto &out = node.out;
    const auto rows = value->rows;
    if (value->kind == Kind::Null || low->kind == Kind::Null || high->kind == Kind::Null) {
        out.start(Kind::Null, rows);
        return true;
    }
    out.start(Kind::Bool, rows);
    both_nulls(*value, *low, out);
    if (!high->nulls.empty()) {
        for (std::size_t i = 0; i < rows; ++i) {
            if (high->nulls[i] != 0U) out.set_null(i);
        }
    }
    Mask below(rows);
    if (!compare_vectors(BinaryOp::Ge, *value, *low, on, node.left_real, node.right_real, out.truth.data()) ||
        !compare_vectors(BinaryOp::Le, *value, *high, on, node.left_real, node.right_real, below.data())) return false;
    and_all(data(out.truth), data(below), rows, out.truth.data());
    if (node.expr->negated) {
        for (auto &truth : out.truth) truth ^= 1U;
    }
    return true;
}

bool Program::in_list(Node &node, const std::uint8_t *on) {
    const auto *value = run(node.parts[0], on);
    if (value == nullptr) return false;
    auto &out = node.out;
    const auto rows = value->rows;
    if (value->kind == Kind::Null) {
        out.start(Kind::Null, rows);
        return true;
    }
    const std::size_t type = value->kind == Kind::Whole ? 2U : value->kind == Kind::Text ? 4U : 0U;
    if (type == 0U || std::any_of(node.list.begin(), node.list.end(), [&](const auto &one) { return one.index() != type; })) return false;
    out.start(Kind::Bool, rows);
    out.nulls = value->nulls;
    std::sort(node.list.begin(), node.list.end());
    for (std::size_t i = 0; i < rows; ++i) {
        if (on[i] == 0U || value->null(i)) continue;
        bool found = false;
        if (type == 2U) {
            const auto at = std::lower_bound(node.list.begin(), node.list.end(), value->whole[i], [](const Value &a, std::int64_t b) { return *std::get_if<std::int64_t>(&a) < b; });
            found = at != node.list.end() && *std::get_if<std::int64_t>(&*at) == value->whole[i];
        } else {
            const auto at = std::lower_bound(node.list.begin(), node.list.end(), value->text[i], [](const Value &a, std::string_view b) { return *std::get_if<std::string>(&a) < b; });
            found = at != node.list.end() && *std::get_if<std::string>(&*at) == value->text[i];
        }
        if (!found && node.list_null) out.set_null(i);
        else out.truth[i] = found != node.expr->negated ? 1U : 0U;
    }
    return true;
}

bool Program::branches(Node &node, const std::uint8_t *on) {
    const auto rows = batch_->rows();
    const auto whens = node.expr->when_clauses.size();
    node.masks.reserve(2U * whens + 1U);
    std::vector<std::pair<const Vector *, const Mask *>> found;
    node.masks.emplace_back(on, on + rows);
    const auto take = [&](std::size_t part, const Mask &mask) {
        if (std::find(mask.begin(), mask.end(), 1U) == mask.end()) return true;
        const auto *values = run(part, data(mask));
        if (values != nullptr) found.emplace_back(values, &mask);
        return values != nullptr;
    };
    for (std::size_t w = 0; w < whens; ++w) {
        const auto &left = node.masks.back();
        const auto *when = run(node.parts[2U * w], data(left));
        if (when == nullptr || (when->kind != Kind::Bool && when->kind != Kind::Null)) return false;
        Mask good(left), rest(left);
        for (std::size_t i = 0; i < rows; ++i) {
            const bool yes = !when->null(i) && when->truth[i] != 0U;
            good[i] &= yes ? 1U : 0U;
            rest[i] &= yes ? 0U : 1U;
        }
        node.masks.push_back(std::move(good));
        if (!take(node.parts[2U * w + 1U], node.masks.back())) return false;
        node.masks.push_back(std::move(rest));
    }
    if (node.expr->third && !take(node.parts.back(), node.masks.back())) return false;
    // All results must have one type.
    auto kind = Kind::Null;
    std::uint8_t scale = 0;
    for (const auto &[values, mask] : found) {
        if (values->kind == Kind::Null) continue;
        if (kind != Kind::Null && (kind != values->kind || scale != values->scale)) return false;
        kind = values->kind;
        scale = values->scale;
    }
    auto &out = node.out;
    out.start(kind, rows);
    out.scale = scale;
    if (kind == Kind::Null) return true;
    out.nulls.assign(rows, 1U);
    for (const auto &[values, mask] : found) {
        for (std::size_t i = 0; i < rows; ++i) {
            if ((*mask)[i] == 0U || values->null(i)) continue;
            out.nulls[i] = 0U;
            switch (kind) {
            case Kind::Bool: out.truth[i] = values->truth[i]; break;
            case Kind::Real: out.real[i] = values->real[i]; break;
            case Kind::Text: out.text[i] = values->text[i]; break;
            default: out.whole[i] = values->whole[i];
            }
        }
    }
    return true;
}

} // namespace ugarit::dbms::batches
