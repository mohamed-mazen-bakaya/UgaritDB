#include "sql_planner.hpp"

#include "aggregates.hpp"
#include "sql_indexes.hpp"
#include "sql_partitions.hpp"
#include "sql_statistics.hpp"
#include "sql_storage_helpers.hpp"
#include "statement_context.hpp"

#include <algorithm>
#include <bitset>
#include <cmath>
#include <limits>

namespace ugarit::dbms::sql_planner {
namespace {

using framework::ColumnType;
using framework::StatusDetail;
using sql::LogicalType;
using sql::UnaryOp;
using sql_meta::StoredColStats;
namespace stat = sql_statistics;

Status error(ugarit_status_t code, std::string message) {
    return Status::Error(code, StatusDetail::NONE, std::move(message));
}

// Costs in units of reading one row of a row table from memory
constexpr double column_row_cost = 0.6;
constexpr double index_start_cost = 2.0;
constexpr double index_row_cost = 2.2;
constexpr double away_row_cost = 25.0;   // Of one that another server is asked for by its key
constexpr double column_skip_cost = 0.15; // Of a row that an index leaves out, but the segment has
constexpr double hash_build_cost = 0.6;
constexpr double hash_probe_cost = 0.3;
constexpr double merge_cost = 0.2;
constexpr double pair_cost = 1.0;       // Of a nested loop, which evaluates the condition
constexpr double cross_pair_cost = 0.3;
constexpr double output_cost = 0.1;
constexpr double compare_cost = 0.05;   // In a sort
constexpr std::size_t exact_search_limit = 10; // Tables for which every order is considered

using Sources = std::bitset<128>;

void split(const std::shared_ptr<Expr> &expr, std::vector<std::shared_ptr<Expr>> &out) {
    if (!expr) return;
    if (expr->kind == Expr::Kind::Binary && expr->binary_op == BinaryOp::And) {
        split(expr->lhs, out);
        split(expr->rhs, out);
    } else {
        out.push_back(expr);
    }
}

template <typename Visit>
void children(const Expr &expr, Visit visit) {
    for (const auto *child : {&expr.lhs, &expr.rhs, &expr.third}) {
        if (*child) visit(**child);
    }
    for (const auto &arg : expr.args) {
        if (arg) visit(*arg);
    }
    for (const auto &when : expr.when_clauses) {
        if (when.when_expr) visit(*when.when_expr);
        if (when.then_expr) visit(*when.then_expr);
    }
}

bool is_aggregate_name(const std::string &name) {
    return aggregates::find(name) != sql::AggregateFunc::None;
}

bool has(const Expr *expr, bool windows) {
    if (!expr) return false;
    if (expr->kind == Expr::Kind::WindowCall) return windows;
    if (!windows && expr->kind == Expr::Kind::FuncCall && is_aggregate_name(expr->func_name)) return true;
    bool found = false;
    children(*expr, [&](const Expr &child) { found = found || has(&child, windows); });
    return found;
}

bool is_comparison(BinaryOp op) {
    return op == BinaryOp::Eq || op == BinaryOp::Ne || op == BinaryOp::Lt || op == BinaryOp::Le || op == BinaryOp::Gt ||
           op == BinaryOp::Ge;
}

BinaryOp mirrored(BinaryOp op) {
    switch (op) {
    case BinaryOp::Lt: return BinaryOp::Gt;
    case BinaryOp::Le: return BinaryOp::Ge;
    case BinaryOp::Gt: return BinaryOp::Lt;
    case BinaryOp::Ge: return BinaryOp::Le;
    default: return op;
    }
}

// TEXT_MATCH of a column with a constant, and with a known language if there is one
bool is_text_match(const Expr &expr) {
    if (expr.kind != Expr::Kind::FuncCall || expr.func_name != "text_match" || expr.args.size() < 2U || expr.args.size() > 3U) return false;
    if (expr.args[0]->kind != Expr::Kind::ColumnRef) return false;
    for (std::size_t i = 1; i < expr.args.size(); ++i) {
        const auto *text = expr.args[i]->kind == Expr::Kind::Literal ? std::get_if<std::string>(&expr.args[i]->literal.value) : nullptr;
        if (!text || (i == 2U && !text_search::find_language(*text))) return false;
    }
    return true;
}

// Whether it has the values in their order
bool is_sorted(Index::Kind kind) { return kind == Index::Kind::PrimaryKey || kind == Index::Kind::OneColumn || kind == Index::Kind::Composite; }

// The value of ST_POINT(1, 2) and the like
std::optional<Value> constant(const Expr &expr) {
    if (expr.kind == Expr::Kind::Literal) return expr.literal.value;
    if (expr.kind == Expr::Kind::Unary && expr.unary_op == UnaryOp::Neg && expr.lhs && expr.lhs->kind == Expr::Kind::Literal) {
        if (const auto *d = std::get_if<double>(&expr.lhs->literal.value)) return -*d;
        if (const auto *i = std::get_if<std::int64_t>(&expr.lhs->literal.value); i && *i >= 0) return -*i;
    }
    if (expr.kind != Expr::Kind::FuncCall || !geometry::find_function(expr.func_name)) return std::nullopt;
    std::vector<Value> args;
    for (const auto &arg : expr.args) {
        auto value = constant(*arg);
        if (!value) return std::nullopt;
        args.push_back(std::move(*value));
    }
    Value out;
    if (!geometry::call(expr.func_name, args, out).ok()) return std::nullopt;
    return out;
}

std::optional<double> number_in(const Expr &expr) {
    const auto value = constant(expr);
    if (!value) return std::nullopt;
    if (const auto *d = std::get_if<double>(&*value)) return *d;
    if (const auto *i = std::get_if<std::int64_t>(&*value)) return static_cast<double>(*i);
    return std::nullopt;
}

// A function of a column and a constant geometry that is true, or 0 for ST_DISTANCE, only where they meet
struct SpatialCall {
    const Expr *column = nullptr;
    geometry::Box box;
};

std::optional<SpatialCall> as_spatial(const Expr &expr, double near = 0.0) {
    if (expr.kind != Expr::Kind::FuncCall) return std::nullopt;
    const auto &fn = expr.func_name;
    const bool within = fn == "st_dwithin";
    if (!within && fn != "st_intersects" && fn != "st_contains" && fn != "st_covers" && fn != "st_within" && fn != "st_distance") return std::nullopt;
    if (expr.args.size() != (within ? 3U : 2U)) return std::nullopt;
    const std::size_t side = expr.args[0]->kind == Expr::Kind::ColumnRef ? 0U : 1U;
    if (expr.args[side]->kind != Expr::Kind::ColumnRef) return std::nullopt;
    const auto value = constant(*expr.args[1U - side]);
    const auto *text = value ? std::get_if<std::string>(&*value) : nullptr;
    geometry::Geometry shape;
    if (!text || !geometry::parse(*text, shape).ok()) return std::nullopt;
    const auto far = within ? number_in(*expr.args[2]) : std::optional{near};
    const auto box = far ? geometry::search_box(shape, *far) : std::nullopt;
    if (!box) return std::nullopt;
    return SpatialCall{expr.args[side].get(), *box};
}

// Also ST_DISTANCE(column, geometry) < number
std::optional<SpatialCall> spatial_search(const Expr &expr) {
    if (expr.kind == Expr::Kind::FuncCall) return expr.func_name == "st_distance" ? std::nullopt : as_spatial(expr);
    if (expr.kind != Expr::Kind::Binary || !expr.lhs || !expr.rhs) return std::nullopt;
    const bool less = expr.binary_op == BinaryOp::Lt || expr.binary_op == BinaryOp::Le;
    if (!less && expr.binary_op != BinaryOp::Gt && expr.binary_op != BinaryOp::Ge) return std::nullopt;
    const auto &call = less ? *expr.lhs : *expr.rhs;
    if (call.kind != Expr::Kind::FuncCall || call.func_name != "st_distance") return std::nullopt;
    const auto far = number_in(less ? *expr.rhs : *expr.lhs);
    return far ? as_spatial(call, *far) : std::nullopt;
}

// Cannot fail on a row that another condition would have removed.
bool is_harmless(const Expr &expr, const std::function<bool(const Expr &)> &is_geometry) {
    bool good = !expr.subquery;
    switch (expr.kind) {
    case Expr::Kind::Literal:
    case Expr::Kind::ColumnRef:
    case Expr::Kind::Like:
    case Expr::Kind::Between:
    case Expr::Kind::InList: break;
    case Expr::Kind::Unary: good = good && expr.unary_op != UnaryOp::Neg && expr.unary_op != UnaryOp::Plus; break;
    case Expr::Kind::Binary:
        good = good && (is_comparison(expr.binary_op) || expr.binary_op == BinaryOp::And || expr.binary_op == BinaryOp::Or);
        break;
    case Expr::Kind::FuncCall: {
        if (is_text_match(expr)) return true;
        const auto call = as_spatial(expr); // A column of type GEOMETRY has nothing else.
        return call && is_geometry(*call->column);
    }
    default: return false;
    }
    children(expr, [&](const Expr &child) { good = good && is_harmless(child, is_geometry); });
    return good;
}

bool has_type(ColumnType type, const Value &value) {
    switch (type) {
    case ColumnType::INT64: return std::holds_alternative<std::int64_t>(value);
    case ColumnType::TEXT: return std::holds_alternative<std::string>(value);
    case ColumnType::BOOL: return std::holds_alternative<bool>(value);
    default: return false; // 0.0 and -0.0 are equal but can have two keys
    }
}

std::shared_ptr<Expr> clone(const std::shared_ptr<Expr> &expr) {
    if (!expr) return nullptr;
    auto copy = std::make_shared<Expr>(*expr);
    copy->lhs = clone(expr->lhs);
    copy->rhs = clone(expr->rhs);
    copy->third = clone(expr->third);
    for (auto &arg : copy->args) arg = clone(arg);
    for (auto &when : copy->when_clauses) {
        when.when_expr = clone(when.when_expr);
        when.then_expr = clone(when.then_expr);
    }
    return copy;
}

std::string join_text(const std::vector<std::shared_ptr<Expr>> &conditions) {
    std::string out;
    for (const auto &condition : conditions) out += (out.empty() ? "" : " AND ") + to_text(*condition);
    return out;
}

// The bytes of value in an index of a column table end at the first slash, and
// a range of texts would leave out some that continue with a smaller character.
bool can_range(const TableAccess &table, const Index &index, std::size_t column) {
    const auto type = table.schema->columns[column].type;
    if (type == ColumnType::INT64) return true;
    return type == ColumnType::TEXT && (index.kind == Index::Kind::PrimaryKey ||
                                        (index.kind == Index::Kind::OneColumn && table.kind == TableStorageKind::Row));
}

bool can_look_up(const TableAccess &table, const Index &index, const Value &value) {
    const auto *text = std::get_if<std::string>(&value);
    return !text || index.kind != Index::Kind::OneColumn || table.kind == TableStorageKind::Row ||
           text->find_first_of(std::string_view("/\0", 2U)) == std::string::npos;
}

class Planner {
public:
    Planner(const MvccStore &store, const MvccTransaction &tx, const LogicalPlan &logical, std::span<const CombinedCol> cols,
            const std::vector<Source> &sources, Plan &plan)
        : store_(store), tx_(tx), logical_(logical), cols_(cols), sources_(sources), plan_(plan) {}

    Status run() {
        plan_.scans.resize(sources_.size());
        sorted_by_.resize(sources_.size());
        source_of_.resize(cols_.size());
        for (std::size_t s = 0; s < sources_.size(); ++s) {
            for (std::size_t c = 0; c < sources_[s].columns; ++c) source_of_[sources_[s].first_column + c] = s;
        }
        group_ = 1;
        while (group_ < sources_.size() && !sources_[group_].lateral &&
               (logical_.joins[group_ - 1U].kind == JoinKind::Inner || logical_.joins[group_ - 1U].kind == JoinKind::Cross)) ++group_;
        for (std::size_t j = group_; j < sources_.size(); ++j) {
            const auto kind = logical_.joins[j - 1U].kind;
            group_kept_ = group_kept_ && kind != JoinKind::Right && kind != JoinKind::Full;
        }
        sort_conditions();
        for (std::size_t s = 0; s < sources_.size(); ++s) {
            auto status = plan_scan(s);
            if (!status.ok()) return status;
        }
        auto status = plan_joins();
        if (!status.ok()) return status;
        for (const double part : where_left_) plan_.rows *= part;
        plan_groups_and_sort();
        // The rows of a limit without an order come from the start of a table.
        if (logical_.select->limit && plan_.sort == SortMethod::None && plan_.group == GroupMethod::None) return Status::Ok();
        const bool known = std::none_of(sources_.begin(), sources_.end(), [](const auto &source) { return source.stored && !source.stats; });
        const auto rows = static_cast<double>(std::max<std::size_t>(statement_limits.parallel_rows, 1U));
        plan_.workers = statement_limits.workers;
        if (known) plan_.workers = static_cast<std::size_t>(std::min(static_cast<double>(plan_.workers), 1.0 + plan_.cost / rows));
        return Status::Ok();
    }

private:
    struct Condition {
        std::shared_ptr<Expr> expr;
        Sources needs;
        std::optional<std::pair<std::size_t, std::size_t>> key;
        double selectivity = 1.0;
    };

    // All plans for the same tables have the same rows, so the cheapest is kept.
    struct Partial {
        Sources done;
        std::vector<std::size_t> order;
        std::vector<Step> steps;
        std::optional<std::size_t> sorted;
        double rows = 0.0;
        double cost = 0.0;
    };

    std::optional<std::size_t> column(const Expr &expr, std::size_t until) const {
        std::size_t found = 0;
        if (expr.kind != Expr::Kind::ColumnRef ||
            !resolve_combined_column(cols_.first(until), expr.qualifier, expr.column, found).ok()) return std::nullopt;
        return found;
    }

    const StoredColStats *stats(std::size_t col) const {
        const auto &source = sources_[source_of_[col]];
        const std::size_t local = col - source.first_column;
        if (!source.stats || is_masked(source, local)) return nullptr;
        // ALTER TABLE can have moved the columns since ANALYZE.
        const auto &all = source.stats->columns;
        if (local < all.size() && all[local].name == cols_[col].def.name) return &all[local];
        const auto it = std::find_if(all.begin(), all.end(), [&](const auto &c) { return c.name == cols_[col].def.name; });
        return it == all.end() ? nullptr : &*it;
    }

    static bool is_masked(const Source &source, std::size_t local) {
        return std::find(source.masked.begin(), source.masked.end(), local) != source.masked.end();
    }

    double table_rows(std::size_t s) const {
        const auto &source = sources_[s];
        if (!source.stored) return source.rows;
        return source.stats ? static_cast<double>(source.stats->row_count) : stat::default_rows;
    }

    double distinct(std::size_t col) const {
        const auto s = source_of_[col];
        const auto &source = sources_[s];
        const auto *known = stats(col);
        if (!known && source.stored && cols_[col].def.primary_key &&
            std::count_if(source.stored->schema->columns.begin(), source.stored->schema->columns.end(),
                          [](const auto &c) { return c.primary_key; }) == 1) return std::max(1.0, table_rows(s));
        return stat::distinct(known, table_rows(s));
    }

    // Part of the rows for which the condition holds.
    double selectivity(const Expr &expr, std::size_t until) const {
        if (spatial_search(expr)) return stat::default_text;
        const auto self = [&](const std::shared_ptr<Expr> &child) { return child ? selectivity(*child, until) : 1.0; };
        const auto literal = [&](const Expr *value, std::size_t col) -> std::optional<Value> {
            if (!value || value->kind != Expr::Kind::Literal) return std::nullopt;
            return stat::comparable(value->literal.value, cols_[col].ext_def);
        };
        const auto compared = [&](std::size_t col, BinaryOp op, const Expr *value) {
            const auto *known = stats(col);
            const auto constant = literal(value, col);
            if (value && value->kind == Expr::Kind::Literal && !constant) return 0.0; // NULL
            if (known && constant) return stat::compare(*known, table_rows(source_of_[col]), op, *constant);
            if (op == BinaryOp::Eq) return 1.0 / distinct(col);
            return op == BinaryOp::Ne ? 1.0 - 1.0 / distinct(col) : stat::default_range;
        };
        switch (expr.kind) {
        case Expr::Kind::Literal:
            if (const auto *known = std::get_if<bool>(&expr.literal.value)) return *known ? 1.0 : 0.0;
            return std::holds_alternative<std::monostate>(expr.literal.value) ? 0.0 : 1.0;
        case Expr::Kind::ColumnRef:
            if (const auto col = column(expr, until)) {
                if (const auto *known = stats(*col)) return stat::compare(*known, table_rows(source_of_[*col]), BinaryOp::Eq, true);
            }
            return 0.5;
        case Expr::Kind::Unary: {
            const auto col = expr.lhs ? column(*expr.lhs, until) : std::nullopt;
            const auto *known = col ? stats(*col) : nullptr;
            const double nulls = known ? known->null_fraction : (col && !cols_[*col].def.nullable ? 0.0 : 0.05);
            if (expr.unary_op == UnaryOp::IsNull) return nulls;
            if (expr.unary_op == UnaryOp::IsNotNull) return 1.0 - nulls;
            return expr.unary_op == UnaryOp::Not ? 1.0 - self(expr.lhs) : stat::default_other;
        }
        case Expr::Kind::Binary: {
            if (expr.binary_op == BinaryOp::And) {
                std::vector<std::shared_ptr<Expr>> parts;
                split(expr.lhs, parts);
                split(expr.rhs, parts);
                double out = 1.0;
                for (const auto &part : parts) out *= selectivity(*part, until);
                return out;
            }
            if (expr.binary_op == BinaryOp::Or) {
                const double a = self(expr.lhs), b = self(expr.rhs);
                return a + b - a * b;
            }
            if (!is_comparison(expr.binary_op) || !expr.lhs || !expr.rhs) return stat::default_other;
            const auto left = column(*expr.lhs, until), right = column(*expr.rhs, until);
            if (left && right) {
                if (expr.binary_op == BinaryOp::Eq) {
                    if (source_of_[*left] == source_of_[*right]) return 1.0 / std::max(distinct(*left), distinct(*right));
                    const auto *a = stats(*left), *b = stats(*right);
                    if (a && b) return stat::join(a, table_rows(source_of_[*left]), b, table_rows(source_of_[*right]));
                    return 1.0 / std::max(distinct(*left), distinct(*right));
                }
                return expr.binary_op == BinaryOp::Ne ? 1.0 - 1.0 / std::max(distinct(*left), distinct(*right)) : stat::default_range;
            }
            if (left) return compared(*left, expr.binary_op, expr.rhs.get());
            if (right) return compared(*right, mirrored(expr.binary_op), expr.lhs.get());
            return expr.binary_op == BinaryOp::Eq ? 1.0 / stat::default_distinct : stat::default_range;
        }
        case Expr::Kind::Between: {
            double inside = stat::default_other;
            if (const auto col = expr.lhs ? column(*expr.lhs, until) : std::nullopt) {
                const auto low = literal(expr.rhs.get(), *col), high = literal(expr.third.get(), *col);
                if (low && high) inside = range(*col, low, false, high, false);
            }
            return expr.negated ? 1.0 - inside : inside;
        }
        case Expr::Kind::InList: {
            double inside = 0.0;
            const auto col = expr.lhs ? column(*expr.lhs, until) : std::nullopt;
            for (const auto &value : expr.args) inside += col ? compared(*col, BinaryOp::Eq, value.get()) : 1.0 / stat::default_distinct;
            inside = std::min(1.0, inside);
            return expr.negated ? 1.0 - inside : inside;
        }
        case Expr::Kind::FuncCall: return is_text_match(expr) ? stat::default_text : stat::default_other;
        case Expr::Kind::Like: {
            double inside = 0.1;
            if (const auto col = expr.lhs ? column(*expr.lhs, until) : std::nullopt) {
                const auto *known = stats(*col);
                const auto pattern = expr.rhs && expr.rhs->kind == Expr::Kind::Literal
                                         ? std::get_if<std::string>(&expr.rhs->literal.value) : nullptr;
                if (known && pattern) inside = stat::like(*known, *pattern);
            }
            return expr.negated ? 1.0 - inside : inside;
        }
        default: return stat::default_other;
        }
    }

    // Both sides of a range belong together, so their parts are not multiplied.
    double range(std::size_t col, const std::optional<Value> &low, bool low_open, const std::optional<Value> &high, bool high_open) const {
        const auto *known = stats(col);
        if (!known) return low && high ? stat::default_range * stat::default_range : stat::default_range;
        const double rows = table_rows(source_of_[col]);
        const double from = low ? stat::compare(*known, rows, low_open ? BinaryOp::Le : BinaryOp::Lt, *low) : 0.0;
        const double to = high ? stat::compare(*known, rows, high_open ? BinaryOp::Lt : BinaryOp::Le, *high) : 1.0 - known->null_fraction;
        return stat::clamp(std::max(to - from, 0.5 / std::max(1.0, rows)));
    }

    double selectivity(std::size_t s, const std::vector<Filter> &filters) const {
        double out = 1.0;
        std::vector<bool> done(filters.size(), false);
        for (std::size_t i = 0; i < filters.size(); ++i) {
            if (done[i]) continue;
            const std::size_t col = sources_[s].first_column + filters[i].column;
            const auto *known = stats(col);
            const auto constant = stat::comparable(filters[i].value, cols_[col].ext_def);
            const bool ranged = filters[i].op != BinaryOp::Eq && filters[i].op != BinaryOp::Ne;
            if (!ranged || !constant) {
                if (known && constant) out *= stat::compare(*known, table_rows(s), filters[i].op, *constant);
                else out *= filters[i].op == BinaryOp::Eq ? 1.0 / distinct(col) : 1.0 - 1.0 / distinct(col);
                continue;
            }
            std::optional<Value> low, high;
            bool low_open = false, high_open = false;
            for (std::size_t k = i; k < filters.size(); ++k) {
                if (filters[k].column != filters[i].column || filters[k].op == BinaryOp::Eq || filters[k].op == BinaryOp::Ne) continue;
                const auto bound = stat::comparable(filters[k].value, cols_[col].ext_def);
                if (!bound) continue;
                done[k] = true;
                const bool open = filters[k].op == BinaryOp::Gt || filters[k].op == BinaryOp::Lt;
                if (filters[k].op == BinaryOp::Gt || filters[k].op == BinaryOp::Ge) {
                    if (!low || *low < *bound) { low = bound; low_open = open; }
                } else if (!high || *bound < *high) {
                    high = bound;
                    high_open = open;
                }
            }
            out *= range(col, low, low_open, high, high_open);
        }
        return out;
    }

    // The comparisons with constants that a condition consists of, with their table.
    bool as_filters(const Expr &expr, std::size_t until, std::size_t &s, std::vector<Filter> &out) const {
        const auto add = [&](const Expr &column_expr, BinaryOp op, const Expr &value) {
            const auto col = column(column_expr, until);
            if (!col || value.kind != Expr::Kind::Literal || !has_type(cols_[*col].def.type, value.literal.value)) return false;
            const auto logical = cols_[*col].ext_def.logical_type;
            if (logical == LogicalType::Decimal) return false;
            s = source_of_[*col];
            const std::size_t local = *col - sources_[s].first_column;
            if (!sources_[s].stored || is_masked(sources_[s], local)) return false;
            out.push_back({local, op, value.literal.value});
            return true;
        };
        if (expr.kind == Expr::Kind::Between && !expr.negated && expr.lhs && expr.rhs && expr.third) {
            return add(*expr.lhs, BinaryOp::Ge, *expr.rhs) && add(*expr.lhs, BinaryOp::Le, *expr.third);
        }
        if (expr.kind != Expr::Kind::Binary || !is_comparison(expr.binary_op) || !expr.lhs || !expr.rhs) return false;
        if (expr.lhs->kind == Expr::Kind::Literal) return add(*expr.rhs, mirrored(expr.binary_op), *expr.lhs);
        return add(*expr.lhs, expr.binary_op, *expr.rhs);
    }

    // The tables that a condition needs. False when it also depends on something else.
    bool needs(const Expr &expr, std::size_t until, Sources &out) const {
        if (expr.subquery || expr.kind == Expr::Kind::WindowCall) return false;
        if (expr.kind == Expr::Kind::ColumnRef) {
            const auto col = column(expr, until);
            if (!col) return false;
            out.set(source_of_[*col]);
            return true;
        }
        bool good = true;
        children(expr, [&](const Expr &child) { good = needs(child, until, out) && good; });
        return good;
    }

    // Equal values of these columns are equal keys.
    std::optional<std::pair<std::size_t, std::size_t>> as_key(const Expr &expr, std::size_t until) const {
        if (expr.kind != Expr::Kind::Binary || expr.binary_op != BinaryOp::Eq || !expr.lhs || !expr.rhs) return std::nullopt;
        const auto a = column(*expr.lhs, until), b = column(*expr.rhs, until);
        if (!a || !b || source_of_[*a] == source_of_[*b]) return std::nullopt;
        const auto &left = cols_[*a].ext_def, &right = cols_[*b].ext_def;
        const bool left_decimal = left.logical_type == LogicalType::Decimal, right_decimal = right.logical_type == LogicalType::Decimal;
        if ((left_decimal || right_decimal) && !(left_decimal && right_decimal && left.scale == right.scale)) return std::nullopt;
        return std::pair{*a, *b};
    }

    // Moves every condition as close to the tables as its meaning allows.
    void sort_conditions() {
        conditions_.resize(sources_.size());
        const auto end_of = [&](std::size_t s) { return sources_[s].first_column + sources_[s].columns; };
        const auto is_geometry = [&](const Expr &expr) {
            const auto col = column(expr, cols_.size());
            return col && cols_[*col].ext_def.logical_type == LogicalType::Geometry;
        };
        for (std::size_t j = 1; j < sources_.size(); ++j) {
            const auto &join = logical_.joins[j - 1U];
            const bool inner = join.kind == JoinKind::Inner || join.kind == JoinKind::Cross;
            for (const auto &expr : join.conditions) {
                Condition condition{expr, {}, as_key(*expr, end_of(j)), selectivity(*expr, end_of(j))};
                std::vector<Filter> filters;
                std::size_t s = 0;
                if (as_filters(*expr, end_of(j), s, filters) && (j < group_ || (s == j && (inner || join.kind == JoinKind::Left)))) {
                    auto &all = plan_.scans[s].filters;
                    all.insert(all.end(), filters.begin(), filters.end());
                    continue;
                }
                const bool complete = needs(*expr, end_of(j), condition.needs);
                if (complete && condition.needs.count() == 1U && is_harmless(*expr, is_geometry)) {
                    for (s = 0; !condition.needs.test(s);) ++s;
                    if (j < group_ || (s == j && (inner || join.kind == JoinKind::Left))) {
                        plan_.scans[s].conditions.push_back(expr);
                        continue;
                    }
                }
                if (!complete) {
                    may_reorder_ = may_reorder_ && j >= group_;
                    for (s = 0; s <= j; ++s) condition.needs.set(s);
                }
                conditions_[j].push_back(std::move(condition));
            }
        }
        where_pushed_ = true;
        for (const auto &expr : logical_.filters) {
            std::vector<Filter> filters;
            std::size_t s = 0;
            if (as_filters(*expr, cols_.size(), s, filters)) {
                auto &all = plan_.scans[s].filters;
                all.insert(all.end(), filters.begin(), filters.end());
                continue;
            }
            where_pushed_ = false;
            Condition condition{expr, {}, as_key(*expr, cols_.size()), selectivity(*expr, cols_.size())};
            const bool complete = needs(*expr, cols_.size(), condition.needs);
            if (complete && condition.needs.count() == 1U && group_kept_ && is_harmless(*expr, is_geometry)) {
                for (s = 0; !condition.needs.test(s);) ++s;
                if (s < group_) {
                    plan_.scans[s].conditions.push_back(expr);
                    continue;
                }
            }
            if (condition.key && source_of_[condition.key->first] < group_ && source_of_[condition.key->second] < group_) {
                conditions_[std::max(source_of_[condition.key->first], source_of_[condition.key->second])].push_back(std::move(condition));
                continue;
            }
            where_left_.push_back(condition.selectivity);
        }
    }

    // The column of FROM that alone decides the order of the result.
    std::optional<std::size_t> order_column(bool &descending) const {
        const auto &select = *logical_.select;
        if (logical_.grouped || logical_.windows || select.distinct || !select.unions.empty() || select.order_by.size() != 1U) return std::nullopt;
        const auto &item = select.order_by.front();
        if (!item.expr || item.expr->kind != Expr::Kind::ColumnRef) return std::nullopt;
        const auto col = column(*item.expr, cols_.size());
        if (!col || cols_[*col].ext_def.logical_type == LogicalType::Decimal) return std::nullopt;
        const auto &source = sources_[source_of_[*col]];
        if (is_masked(source, *col - source.first_column)) return std::nullopt;
        // A name of the result comes first.
        if (!item.expr->qualifier) {
            for (const auto &out : select.items) {
                if (out.is_star) continue;
                const bool named = out.alias ? out.alias->text == item.expr->column.text : false;
                if (named && !(out.expr && column(*out.expr, cols_.size()) == col)) return std::nullopt;
            }
        }
        descending = item.desc;
        return col;
    }

    // The rows that a condition can hold for, when bitmap indexes know them. Rows are checked again.
    std::optional<Bitmaps> as_bitmaps(const Expr &expr, std::size_t s, const std::vector<Index> &indexes) const {
        const bool both = expr.kind == Expr::Kind::Binary && expr.binary_op == BinaryOp::And;
        if (both || (expr.kind == Expr::Kind::Binary && expr.binary_op == BinaryOp::Or)) {
            auto left = as_bitmaps(*expr.lhs, s, indexes), right = as_bitmaps(*expr.rhs, s, indexes);
            if (both && (!left || !right)) return left ? std::move(left) : std::move(right);
            if (!left || !right) return std::nullopt;
            Bitmaps out;
            out.all = both;
            out.parts.push_back(std::move(*left));
            out.parts.push_back(std::move(*right));
            return out;
        }
        const auto value = [&](const Expr &column_expr, const Expr &constant) -> std::optional<Bitmaps> {
            const auto col = column(column_expr, sources_[s].first_column + sources_[s].columns);
            if (!col || constant.kind != Expr::Kind::Literal || !has_type(cols_[*col].def.type, constant.literal.value) ||
                cols_[*col].ext_def.logical_type == LogicalType::Decimal || is_masked(sources_[s], *col - sources_[s].first_column)) return std::nullopt;
            const auto index = std::find_if(indexes.begin(), indexes.end(), [&](const Index &i) {
                return i.kind == Index::Kind::Bitmap && i.columns.front() == *col - sources_[s].first_column;
            });
            if (index == indexes.end()) return std::nullopt;
            return Bitmaps{*index, constant.literal.value, true, {}};
        };
        if (expr.kind == Expr::Kind::Binary && expr.binary_op == BinaryOp::Eq && expr.lhs && expr.rhs) {
            return expr.lhs->kind == Expr::Kind::Literal ? value(*expr.rhs, *expr.lhs) : value(*expr.lhs, *expr.rhs);
        }
        if (expr.kind != Expr::Kind::InList || expr.negated || !expr.lhs || expr.args.empty()) return std::nullopt;
        Bitmaps out;
        out.all = false;
        for (const auto &constant : expr.args) {
            auto part = value(*expr.lhs, *constant);
            if (!part) return std::nullopt;
            out.parts.push_back(std::move(*part));
        }
        return out;
    }

    Status plan_scan(std::size_t s) {
        const auto &source = sources_[s];
        auto &scan = plan_.scans[s];
        scan.table_rows = table_rows(s);
        double part = selectivity(s, scan.filters);
        const double filtered = part;
        for (const auto &condition : scan.conditions) part *= selectivity(*condition, source.first_column + source.columns);
        scan.rows = std::max(scan.table_rows > 0.0 ? 1.0 : 0.0, scan.table_rows * part);
        scan.read_rows = scan.table_rows;
        if (!source.stored) return Status::Ok();

        const auto &table = *source.stored;
        const bool columnar = table.kind == TableStorageKind::Column;
        scan.cost = scan.table_rows * (columnar ? column_row_cost : 1.0);
        for (std::size_t c = 0; !columnar && c < source.columns; ++c) {
            if (table.schema->columns[c].primary_key && !is_masked(source, c)) sorted_by_[s] = source.first_column + c;
        }
        if (!columnar && std::count_if(table.schema->columns.begin(), table.schema->columns.end(),
                                       [](const auto &c) { return c.primary_key; }) != 1) sorted_by_[s].reset();
        sql_partitions::Partitioning partitions;
        auto status = sql_partitions::load(store_, tx_, *table.schema, partitions);
        if (!status.ok()) return status;
        if (partitions.split()) {
            sorted_by_[s].reset(); // Only within each partition
            const auto chosen = partitions.matching(scan.filters);
            if (chosen.size() < partitions.count()) {
                const bool hash = partitions.meta->kind == sql::PartitionKind::Hash;
                scan.partitions = std::string(hash ? "HASH " : "RANGE ") + std::to_string(chosen.size()) + " of " +
                                  std::to_string(partitions.count()) + " partitions";
                for (std::size_t i = 0; i < chosen.size(); ++i) {
                    scan.partitions += (i == 0U ? ": " : ", ") + (hash ? std::to_string(chosen[i]) : partitions.meta->ranges[chosen[i]].name);
                }
                scan.read_rows *= static_cast<double>(chosen.size()) / static_cast<double>(partitions.count());
                scan.cost = scan.read_rows * (columnar ? column_row_cost : 1.0);
            }
        }

        bool descending = false;
        const auto order = sources_.size() == 1U ? order_column(descending) : std::nullopt;
        const auto &select = *logical_.select;
        // Only when nothing after the scan removes or joins rows
        const bool may_stop = sources_.size() == 1U && where_pushed_ && !source.hides_rows && !logical_.grouped && !logical_.windows &&
                              !select.distinct && select.unions.empty() && select.limit.has_value();
        const std::size_t wanted = may_stop ? *select.limit + select.offset : 0U;
        const double sort_cost = order ? compare_cost * scan.rows * std::log2(scan.rows + 1.0) : 0.0;
        if (may_stop && select.order_by.empty()) {
            scan.stop_after = wanted;
            scan.read_rows = std::min(scan.table_rows, static_cast<double>(wanted) / std::max(part, 1e-9));
            if (!columnar) scan.cost = scan.read_rows;
        }
        double best = scan.cost + sort_cost;
        const auto table_order = sorted_by_[s];
        if (scan.filters.empty() && scan.conditions.empty() && !order) return Status::Ok();

        std::vector<Index> indexes;
        status = usable_indexes(store_, tx_, table, indexes);
        if (!status.ok()) return status;
        const double skipped = columnar ? scan.table_rows * column_skip_cost : 0.0;
        for (const auto &index : indexes) {
            if (!is_sorted(index.kind) && index.kind != Index::Kind::Hash) continue;
            IndexScan use{index, {}, {}, {}};
            std::vector<Filter> covered;
            while (use.equal.size() < index.columns.size()) {
                const auto it = std::find_if(scan.filters.begin(), scan.filters.end(), [&](const Filter &filter) {
                    return filter.column == index.columns[use.equal.size()] && filter.op == BinaryOp::Eq && can_look_up(table, index, filter.value);
                });
                if (it == scan.filters.end()) break;
                use.equal.push_back(it->value);
                covered.push_back(*it);
            }
            const std::size_t next = use.equal.size();
            if (index.kind == Index::Kind::Hash && next < index.columns.size()) continue;
            if (next < index.columns.size() && can_range(table, index, index.columns[next])) {
                for (const auto &filter : scan.filters) {
                    if (filter.column != index.columns[next]) continue;
                    if (filter.op == BinaryOp::Gt || filter.op == BinaryOp::Ge) {
                        if (!use.low || *use.low < filter.value) use.low = filter.value;
                    } else if (filter.op == BinaryOp::Lt || filter.op == BinaryOp::Le) {
                        if (!use.high || filter.value < *use.high) use.high = filter.value;
                    } else {
                        continue;
                    }
                    covered.push_back(filter);
                }
            }
            // An index on several columns leaves out the rows with a NULL in any of them.
            const auto filled = [&](std::size_t c) {
                return !table.schema->columns[c].nullable || table.schema->columns[c].primary_key ||
                       std::any_of(scan.filters.begin(), scan.filters.end(), [&](const Filter &filter) { return filter.column == c; });
            };
            if (!std::all_of(index.columns.begin(), index.columns.end(), filled)) continue;
            const bool in_order = order && next == 0U && index.columns.size() == 1U && can_range(table, index, index.columns.front()) &&
                                  *order == source.first_column + index.columns.front();
            if (covered.empty() && !in_order) continue;
            const double entries = use.one_row() ? 1.0 : std::max(1.0, scan.table_rows * selectivity(s, covered));
            const double others = filtered / std::max(1e-9, selectivity(s, covered));
            const auto consider = [&](bool ordered) {
                double fetched = entries;
                std::optional<std::size_t> stop;
                if (may_stop && (ordered || select.order_by.empty())) {
                    stop = wanted;
                    fetched = std::min(entries, static_cast<double>(wanted) / std::max(others, 1e-9));
                }
                // The entries are sorted into the order of the table before the rows are read.
                const double listed = ordered && !descending && (!columnar || scan.filters.empty()) ? fetched : entries;
                const double cost = index_start_cost + skipped + (index_row_cost - 1.0) * listed + fetched;
                const double total = cost + (ordered ? 0.0 : sort_cost);
                if (total >= best) return;
                best = total;
                scan.cost = cost;
                scan.read_rows = fetched;
                scan.stop_after = stop;
                scan.index = use;
                scan.index->ordered = ordered;
                scan.index->descending = ordered && descending;
                if (use.one_row()) scan.rows = std::min(scan.rows, 1.0);
                sorted_by_[s] = !ordered ? table_order : descending ? std::nullopt : order;
                plan_.sort = ordered ? SortMethod::Index : SortMethod::None;
            };
            if (!covered.empty()) consider(false);
            if (in_order) consider(true);
        }
        const auto consider = [&](IndexScan use, double share) {
            const double entries = std::max(1.0, scan.table_rows * share);
            const double cost = index_start_cost + skipped + index_row_cost * entries;
            if (cost + sort_cost >= best) return;
            best = cost + sort_cost;
            scan.cost = cost;
            scan.read_rows = entries;
            scan.stop_after.reset();
            if (may_stop && select.order_by.empty()) scan.stop_after = wanted;
            scan.index = std::move(use);
            sorted_by_[s] = table_order;
            plan_.sort = SortMethod::None;
        };
        // All conditions that bitmaps can answer
        Bitmaps found;
        double share = 1.0;
        for (const auto &filter : scan.filters) {
            if (filter.op != BinaryOp::Eq) continue;
            const auto index = std::find_if(indexes.begin(), indexes.end(), [&](const Index &i) {
                return i.kind == Index::Kind::Bitmap && i.columns.front() == filter.column;
            });
            if (index == indexes.end()) continue;
            found.parts.push_back({*index, filter.value, true, {}});
            share *= selectivity(s, {filter});
        }
        for (const auto &condition : scan.conditions) {
            auto part = as_bitmaps(*condition, s, indexes);
            if (!part) continue;
            found.parts.push_back(std::move(*part));
            share *= selectivity(*condition, source.first_column + source.columns);
        }
        if (!found.parts.empty()) {
            IndexScan use{found.parts.front().index, {}, {}, {}};
            use.bitmaps = std::make_shared<const Bitmaps>(found.parts.size() == 1U ? std::move(found.parts.front()) : std::move(found));
            consider(std::move(use), share);
        }
        for (const auto &condition : scan.conditions) {
            if (!is_text_match(*condition)) continue;
            const auto col = column(*condition->args[0], source.first_column + source.columns);
            if (!col || is_masked(source, *col - source.first_column)) continue;
            const auto index = std::find_if(indexes.begin(), indexes.end(), [&](const Index &i) {
                return i.kind == Index::Kind::FullText && i.columns.front() == *col - source.first_column;
            });
            if (index == indexes.end()) continue;
            const auto language = text_search::find_language(index->language);
            if (condition->args.size() == 3U && text_search::find_language(std::get<std::string>(condition->args[2]->literal.value)) != language) continue;
            const auto &text = std::get<std::string>(condition->args[1]->literal.value);
            if (!language || !text_search::parse(text, *language).indexable()) continue;
            IndexScan use{*index, {}, {}, {}};
            use.text = text;
            consider(std::move(use), stat::default_text);
        }
        for (const auto &condition : scan.conditions) {
            const auto search = spatial_search(*condition);
            const auto col = search ? column(*search->column, source.first_column + source.columns) : std::nullopt;
            if (!col || is_masked(source, *col - source.first_column)) continue;
            const auto index = std::find_if(indexes.begin(), indexes.end(), [&](const Index &i) {
                return i.kind == Index::Kind::Spatial && i.columns.front() == *col - source.first_column;
            });
            if (index == indexes.end()) continue;
            IndexScan use{*index, {}, {}, {}};
            use.area = search->box;
            consider(std::move(use), stat::default_text);
        }
        if (scan.index && scan.index->one_row()) scan.rows = std::min(scan.rows, 1.0);
        return Status::Ok();
    }

    Step join_step(const Partial &left, std::size_t j, JoinKind kind, const std::vector<const Condition *> &conditions, Partial &out) {
        const auto &scan = plan_.scans[j];
        const double l = left.rows, r = scan.rows;
        Step step;
        step.source = j;
        step.kind = kind;
        double matches = l * r;
        const Condition *key = nullptr;
        for (const auto *condition : conditions) {
            matches *= condition->selectivity;
            if (!condition->key) continue;
            const bool usable = (source_of_[condition->key->first] == j) != (source_of_[condition->key->second] == j);
            if (usable && (!key || condition->selectivity < key->selectivity)) key = condition;
        }
        if (sources_[j].lateral) key = nullptr;
        matches = std::max(l > 0.0 && r > 0.0 ? 1.0 : 0.0, matches);
        switch (kind) {
        case JoinKind::Left: step.rows = std::max(l, matches); break;
        case JoinKind::Right: step.rows = std::max(r, matches); break;
        case JoinKind::Full: step.rows = std::max(l + r - std::min(l, r), matches); break;
        default: step.rows = matches; break;
        }
        for (const auto *condition : conditions) {
            if (condition != key) step.conditions.push_back(condition->expr);
        }
        std::optional<std::size_t> sorted = left.sorted;
        const double pairs = output_cost * step.rows;
        if (!key) {
            step.method = conditions.empty() ? JoinMethod::Cross : JoinMethod::NestedLoop;
            step.cost = scan.cost + l * r * (conditions.empty() ? cross_pair_cost : pair_cost) + pairs;
            if (sources_[j].lateral) step.method = JoinMethod::Lateral;
        } else {
            step.key_condition = key->expr;
            const std::size_t ours = source_of_[key->key->first] == j ? key->key->second : key->key->first;
            const std::size_t theirs = source_of_[key->key->first] == j ? key->key->first : key->key->second;
            step.key = std::pair{ours, theirs};
            step.method = JoinMethod::Hash;
            step.cost = scan.cost + hash_build_cost * r + hash_probe_cost * l + pairs;
            const auto consider = [&](JoinMethod method, double cost, std::optional<std::size_t> order) {
                if (cost >= step.cost * (1.0 - 1e-9)) return false;
                step.method = method;
                step.cost = cost;
                sorted = order;
                return true;
            };
            const bool same_type = cols_[ours].def.type == cols_[theirs].def.type;
            if (kind == JoinKind::Inner && known_) {
                (void)consider(JoinMethod::HashLeft, scan.cost + hash_build_cost * l + hash_probe_cost * r + pairs, sorted_by_[j]);
            }
            if (kind == JoinKind::Inner && same_type && sources_[source_of_[ours]].stored && sources_[j].stored &&
                left.sorted == ours && sorted_by_[j] == theirs) {
                (void)consider(JoinMethod::Merge, scan.cost + merge_cost * (l + r) + pairs, sorted);
            }
            const auto &source = sources_[j];
            const std::size_t local = theirs - source.first_column;
            if ((kind == JoinKind::Inner || kind == JoinKind::Left) && same_type && source.stored && !is_masked(source, local) &&
                cols_[theirs].def.type != ColumnType::DOUBLE && cols_[theirs].def.type != ColumnType::BLOB) {
                const double all = scan.table_rows;
                const double keys = std::min(l, distinct(ours));
                const double each = all / distinct(theirs);
                const double loaded = std::min(all, keys * each);
                const double skipped = source.stored->kind == TableStorageKind::Column ? all * column_skip_cost : 0.0;
                const double cost = index_start_cost * keys + skipped + (index_row_cost + away_row_cost * source.away) * loaded + hash_build_cost * std::min(loaded, r) + hash_probe_cost * l + pairs;
                for (const auto &index : indexes(j)) {
                    if (index.columns.front() != local || (!is_sorted(index.kind) && index.kind != Index::Kind::Hash) ||
                        (index.kind == Index::Kind::Hash && index.columns.size() > 1U)) continue;
                    const bool filled = std::all_of(index.columns.begin() + 1, index.columns.end(), [&](std::size_t c) {
                        return !source.stored->schema->columns[c].nullable || source.stored->schema->columns[c].primary_key;
                    });
                    if (filled && consider(JoinMethod::IndexLoop, cost, left.sorted)) step.index = index;
                }
            }
            if (step.method != JoinMethod::IndexLoop) step.index.reset();
        }
        out = left;
        out.done.set(j);
        out.order.push_back(j);
        out.sorted = sorted;
        out.rows = step.rows;
        out.cost += step.cost;
        out.steps.push_back(step);
        return step;
    }

    const std::vector<Index> &indexes(std::size_t s) {
        indexes_.resize(sources_.size());
        if (!indexes_[s]) {
            indexes_[s].emplace();
            const auto status = usable_indexes(store_, tx_, *sources_[s].stored, *indexes_[s]);
            if (!status.ok()) {
                if (failed_.ok()) failed_ = status;
                indexes_[s]->clear();
            }
        }
        return *indexes_[s];
    }

    Partial start(std::size_t s) const {
        Partial out;
        out.done.set(s);
        out.order = {s};
        out.sorted = sorted_by_[s];
        out.rows = plan_.scans[s].rows;
        out.cost = plan_.scans[s].cost;
        return out;
    }

    // Independent of the order in which the statement names the tables.
    bool better(const Partial &a, const Partial &b) const {
        if (std::abs(a.cost - b.cost) > 1e-9 * std::max(a.cost, b.cost)) return a.cost < b.cost;
        return std::lexicographical_compare(a.order.begin(), a.order.end(), b.order.begin(), b.order.end(),
                                            [&](std::size_t x, std::size_t y) { return sources_[x].alias < sources_[y].alias; });
    }

    Partial extend(const Partial &left, std::size_t j) {
        std::vector<const Condition *> now;
        auto with = left.done;
        with.set(j);
        for (std::size_t g = 0; g < group_; ++g) {
            for (const auto &condition : conditions_[g]) {
                if ((condition.needs & ~with).any()) continue;
                // Those for the tables so far are done, except the ones of a single table.
                if ((condition.needs & ~left.done).none() && !(left.order.size() == 1U && condition.needs.count() <= 1U)) continue;
                now.push_back(&condition);
            }
        }
        Partial out;
        (void)join_step(left, j, now.empty() ? JoinKind::Cross : JoinKind::Inner, now, out);
        return out;
    }

    Status plan_joins() {
        if (sources_.empty()) return Status::Ok();
        bool measured = false;
        known_ = true;
        for (std::size_t s = 0; s < group_; ++s) {
            if (!sources_[s].stored) continue;
            measured = measured || sources_[s].stats;
            known_ = known_ && sources_[s].stats;
            for (std::size_t other = 0; other < sources_.size(); ++other) {
                if (other != s && sources_[other].alias == sources_[s].alias) may_reorder_ = false;
            }
        }
        // Without statistics the order of the statement is the best guess.
        known_ = known_ && measured && may_reorder_;

        Partial best = start(0);
        if (!known_) {
            for (std::size_t j = 1; j < group_; ++j) best = extend(best, j);
        } else if (group_ <= exact_search_limit) {
            std::vector<std::optional<Partial>> plans(std::size_t{1} << group_);
            for (std::size_t s = 0; s < group_; ++s) plans[std::size_t{1} << s] = start(s);
            for (std::size_t set = 1; set < plans.size(); ++set) {
                if (!plans[set]) continue;
                for (std::size_t j = 0; j < group_; ++j) {
                    if ((set >> j) & 1U) continue;
                    auto next = extend(*plans[set], j);
                    auto &known = plans[set | (std::size_t{1} << j)];
                    if (!known || better(next, *known)) known = std::move(next);
                }
            }
            best = std::move(*plans.back());
        } else {
            // From every table on, always the join that costs least
            std::optional<Partial> cheapest;
            std::vector<std::size_t> starts(group_);
            for (std::size_t s = 0; s < group_; ++s) starts[s] = s;
            std::sort(starts.begin(), starts.end(), [&](std::size_t a, std::size_t b) {
                return plan_.scans[a].rows != plan_.scans[b].rows ? plan_.scans[a].rows < plan_.scans[b].rows
                                                                  : sources_[a].alias < sources_[b].alias;
            });
            starts.resize(std::min<std::size_t>(starts.size(), 5U));
            for (const std::size_t first : starts) {
                Partial plan = start(first);
                while (plan.order.size() < group_) {
                    std::optional<Partial> nearest;
                    for (std::size_t j = 0; j < group_; ++j) {
                        if (plan.done.test(j)) continue;
                        auto next = extend(plan, j);
                        // All pairs of two small tables look cheap here, but every later join pays for them.
                        const auto crossed = [](const Partial &p) { return p.steps.back().method == JoinMethod::Cross; };
                        if (!nearest || (crossed(*nearest) != crossed(next) ? crossed(*nearest) : better(next, *nearest))) nearest = std::move(next);
                    }
                    plan = std::move(*nearest);
                    const auto status = statement_limits.check();
                    if (!status.ok()) return status;
                }
                if (!cheapest || better(plan, *cheapest)) cheapest = std::move(plan);
            }
            best = std::move(*cheapest);
        }
        for (std::size_t j = group_; j < sources_.size(); ++j) {
            std::vector<const Condition *> now;
            for (const auto &condition : conditions_[j]) now.push_back(&condition);
            Partial next;
            (void)join_step(best, j, logical_.joins[j - 1U].kind, now, next);
            best = std::move(next);
        }
        if (!failed_.ok()) return failed_;
        plan_.first = best.order.front();
        plan_.steps = std::move(best.steps);
        for (std::size_t i = 0; i < best.order.size(); ++i) plan_.reordered = plan_.reordered || best.order[i] != i;
        if (plan_.reordered) {
            for (auto &step : plan_.steps) {
                for (auto &condition : step.conditions) condition = with_alias(condition);
                if (step.key_condition) step.key_condition = with_alias(step.key_condition);
            }
        }
        plan_.rows = best.rows;
        plan_.cost = best.cost;
        sorted_ = best.sorted;
        return Status::Ok();
    }

    // An unqualified name could mean another table once the tables come in another order.
    std::shared_ptr<Expr> with_alias(const std::shared_ptr<Expr> &expr) const {
        auto copy = clone(expr);
        const auto walk = [&](const auto &self, Expr &node) -> void {
            if (node.kind == Expr::Kind::ColumnRef) {
                if (const auto col = column(node, cols_.size())) node.qualifier = sql::Name{cols_[*col].source_alias, node.offset};
                return;
            }
            for (const auto &child : {node.lhs, node.rhs, node.third}) {
                if (child) self(self, *child);
            }
            for (const auto &arg : node.args) {
                if (arg) self(self, *arg);
            }
            for (const auto &when : node.when_clauses) {
                if (when.when_expr) self(self, *when.when_expr);
                if (when.then_expr) self(self, *when.then_expr);
            }
        };
        walk(walk, *copy);
        return copy;
    }

    void plan_groups_and_sort() {
        const auto &select = *logical_.select;
        const double input = std::max(0.0, plan_.rows);
        if (logical_.grouped) {
            // As many different values as remain in each column, of which each row takes one combination.
            double groups = 1.0;
            for (const auto &expr : logical_.groups) {
                std::vector<std::size_t> used;
                const auto walk = [&](const auto &self, const Expr &node) -> void {
                    if (const auto col = column(node, cols_.size())) used.push_back(*col);
                    children(node, [&](const Expr &child) { self(self, child); });
                };
                walk(walk, *expr);
                if (used.empty() && expr->kind != Expr::Kind::Literal) groups *= std::min(stat::default_distinct, std::max(1.0, input));
                for (const std::size_t col : used) {
                    const auto s = source_of_[col];
                    std::vector<Filter> own;
                    for (const auto &filter : plan_.scans[s].filters) {
                        if (filter.column == col - sources_[s].first_column) own.push_back(filter);
                    }
                    const double all = std::max(1.0, table_rows(s));
                    const double part = selectivity(s, own);
                    const double left = std::max(1.0, distinct(col) * part);
                    groups *= stat::distinct_after(left, std::max(1.0, all * part), std::min(all * part, plan_.scans[s].rows));
                }
            }
            if (logical_.groups.size() > 1U) groups *= 1.0 - std::exp(-input / groups);
            groups = std::max(input > 0.0 ? 1.0 : 0.0, groups);
            groups = std::min(groups, std::max(1.0, input));
            if (!select.group_sets.empty()) { // Those with fewer keys have fewer groups.
                const auto sets = static_cast<double>(select.group_sets.size());
                groups = std::max(1.0, std::min(input * sets, groups * std::sqrt(sets)));
            }
            const auto col = logical_.groups.size() == 1U ? column(*logical_.groups.front(), cols_.size()) : std::nullopt;
            const bool sorted = col && select.group_sets.empty() && sorted_ == col && cols_[*col].ext_def.logical_type != LogicalType::Decimal;
            plan_.group = sorted ? GroupMethod::Sorted : GroupMethod::Hash;
            plan_.cost += input * (sorted ? compare_cost : hash_probe_cost) + groups * output_cost;
            plan_.groups = groups;
            plan_.rows = select.having_expr ? std::max(1.0, groups * stat::default_range) : groups;
        }
        if (select.distinct) plan_.cost += plan_.rows * hash_probe_cost;
        if (!select.order_by.empty() && plan_.sort != SortMethod::Index) {
            const double kept = select.limit ? static_cast<double>(*select.limit) + static_cast<double>(select.offset) : plan_.rows;
            const bool top = select.limit && kept < plan_.rows * 0.5;
            plan_.sort = top ? SortMethod::TopN : SortMethod::Full;
            plan_.cost += compare_cost * plan_.rows * std::log2(std::max(2.0, top ? kept : plan_.rows));
        }
        if (select.limit) {
            const double after = std::max(0.0, plan_.rows - static_cast<double>(select.offset));
            plan_.rows = std::min(after, static_cast<double>(*select.limit));
        }
    }

    const MvccStore &store_;
    const MvccTransaction &tx_;
    const LogicalPlan &logical_;
    std::span<const CombinedCol> cols_;
    const std::vector<Source> &sources_;
    Plan &plan_;
    std::vector<std::size_t> source_of_;
    std::size_t group_ = 1;   // The first tables, whose joins can change places
    bool group_kept_ = true;  // No later join adds rows without them
    bool may_reorder_ = true;
    bool known_ = false;
    bool where_pushed_ = false;
    std::vector<std::vector<Condition>> conditions_; // Of each join
    std::vector<double> where_left_;
    std::vector<std::optional<std::size_t>> sorted_by_;
    std::vector<std::optional<std::vector<Index>>> indexes_;
    std::optional<std::size_t> sorted_;
    Status failed_ = Status::Ok();
};

} // namespace

bool is_source_alias(std::span<const CombinedCol> cols, const std::string &name) {
    return std::ranges::any_of(cols, [&](const auto &col) { return col.source_alias == name; });
}

Status resolve_combined_column(std::span<const CombinedCol> cols, const std::optional<sql::Name> &qualifier,
                               const sql::Name &name, std::size_t &out_idx) {
    const auto find = [&](std::string CombinedCol::*source, std::optional<std::size_t> &match) {
        for (std::size_t i = 0; i < cols.size(); ++i) {
            if (cols[i].def.name != name.text || (qualifier && cols[i].*source != qualifier->text)) continue;
            if (match) return error(UGARIT_ERR_INVALID_ARG, "Ambiguous column reference: " + name.text);
            match = i;
        }
        return Status::Ok();
    };
    std::optional<std::size_t> match;
    auto status = find(&CombinedCol::source_alias, match);
    // The name of a table with an alias also works, unless it is an alias itself.
    if (status.ok() && !match && qualifier && !is_source_alias(cols, qualifier->text)) {
        status = find(&CombinedCol::source_table, match);
    }
    if (!status.ok()) return status;
    if (!match) return error(UGARIT_ERR_NOT_FOUND, "Unknown column " + name.text);
    out_idx = *match;
    return Status::Ok();
}

bool Filter::operator()(const Value &cell) const {
    if (cell.index() != value.index()) return false;
    switch (op) {
    case BinaryOp::Eq: return cell == value;
    case BinaryOp::Ne: return cell != value;
    case BinaryOp::Lt: return cell < value;
    case BinaryOp::Le: return cell <= value;
    case BinaryOp::Gt: return cell > value;
    case BinaryOp::Ge: return cell >= value;
    default: return true;
    }
}

LogicalPlan build_logical_plan(const sql::Select &select) {
    LogicalPlan out;
    out.select = &select;
    for (const auto &join : select.joins) {
        auto &added = out.joins.emplace_back();
        added.kind = join.kind;
        split(join.on_expr, added.conditions);
    }
    if (select.where_expr) {
        split(select.where_expr, out.filters);
    } else if (select.where) {
        auto column = std::make_shared<Expr>();
        column->kind = Expr::Kind::ColumnRef;
        column->qualifier = select.where->qualifier;
        column->column = select.where->column;
        auto test = std::make_shared<Expr>();
        test->lhs = std::move(column);
        if (select.where->op == sql::PredicateOp::Equal) {
            test->kind = Expr::Kind::Binary;
            test->rhs = std::make_shared<Expr>();
            test->rhs->literal = select.where->operand;
        } else {
            test->kind = Expr::Kind::Unary;
            test->unary_op = select.where->op == sql::PredicateOp::IsNull ? UnaryOp::IsNull : UnaryOp::IsNotNull;
        }
        out.filters.push_back(std::move(test));
    }
    out.groups = select.group_by_exprs;
    out.grouped = !select.group_by_exprs.empty() || !select.group_sets.empty() || !select.group_by.empty() || select.having_expr;
    for (const auto &item : select.items) {
        out.grouped = out.grouped || has(item.expr.get(), false);
        out.windows = out.windows || has(item.expr.get(), true);
    }
    for (const auto &item : select.order_by) out.grouped = out.grouped || has(item.expr.get(), false);
    return out;
}

std::string to_text(const Expr &expr) {
    const auto child = [](const std::shared_ptr<Expr> &node) { return node ? to_text(*node) : std::string("?"); };
    const auto list = [&] {
        std::string out;
        for (const auto &arg : expr.args) out += (out.empty() ? "" : ", ") + child(arg);
        return out;
    };
    const std::string no = expr.negated ? " NOT" : "";
    switch (expr.kind) {
    case Expr::Kind::Literal: {
        const auto &value = expr.literal.value;
        if (const auto *whole = std::get_if<std::int64_t>(&value)) return std::to_string(*whole);
        if (const auto *real = std::get_if<double>(&value)) return std::to_string(*real);
        if (const auto *truth = std::get_if<bool>(&value)) return *truth ? "TRUE" : "FALSE";
        const auto *text = std::get_if<std::string>(&value);
        if (!text) return "NULL";
        std::string out = "'";
        for (const char c : *text) out += c == '\'' ? std::string("''") : std::string(1U, c);
        return out + "'";
    }
    case Expr::Kind::ColumnRef: return (expr.qualifier ? expr.qualifier->text + "." : "") + expr.column.text;
    case Expr::Kind::Unary:
        switch (expr.unary_op) {
        case UnaryOp::Neg: return "-" + child(expr.lhs);
        case UnaryOp::Plus: return child(expr.lhs);
        case UnaryOp::Not: return "NOT (" + child(expr.lhs) + ")";
        case UnaryOp::IsNull: return child(expr.lhs) + " IS NULL";
        case UnaryOp::IsNotNull: return child(expr.lhs) + " IS NOT NULL";
        }
        return "?";
    case Expr::Kind::Binary: {
        static constexpr const char *names[] = {"OR", "AND", "=", "<>", "<", "<=", ">", ">=", "+", "-", "*", "/", "%", "||"};
        const auto side = [&](const std::shared_ptr<Expr> &node) {
            return node && node->kind == Expr::Kind::Binary ? "(" + to_text(*node) + ")" : child(node);
        };
        return side(expr.lhs) + " " + names[static_cast<std::size_t>(expr.binary_op)] + " " + side(expr.rhs);
    }
    case Expr::Kind::Like: return child(expr.lhs) + no + " LIKE " + child(expr.rhs);
    case Expr::Kind::Between: return child(expr.lhs) + no + " BETWEEN " + child(expr.rhs) + " AND " + child(expr.third);
    case Expr::Kind::InList: return child(expr.lhs) + no + " IN (" + list() + ")";
    case Expr::Kind::InSubquery: return child(expr.lhs) + no + " IN (SELECT ...)";
    case Expr::Kind::Exists: return std::string(expr.negated ? "NOT " : "") + "EXISTS (SELECT ...)";
    case Expr::Kind::ScalarSubquery: return "(SELECT ...)";
    case Expr::Kind::Case: return "CASE ... END";
    case Expr::Kind::Cast: return "CAST(" + child(expr.lhs) + ")";
    case Expr::Kind::FuncCall: return expr.func_name + "(" + (expr.star_arg ? "*" : (expr.distinct ? "DISTINCT " : "") + list()) + ")";
    case Expr::Kind::WindowCall: return expr.func_name + "(" + list() + ") OVER (...)";
    }
    return "?";
}

std::vector<std::pair<std::string, std::string>> describe(const LogicalPlan &plan) {
    std::vector<std::pair<std::string, std::string>> out;
    std::size_t depth = 0;
    const auto &select = *plan.select;
    const auto add = [&](std::string name, std::string detail) { out.emplace_back(std::string(2U * depth, ' ') + std::move(name), std::move(detail)); };
    const auto over = [&](std::string name, std::string detail) {
        add(std::move(name), std::move(detail));
        ++depth;
    };
    const auto nested = [&](const sql::Select &query) {
        ++depth;
        for (auto &[name, detail] : describe(build_logical_plan(query))) add(std::move(name), std::move(detail));
        --depth;
    };
    if (select.limit || select.offset > 0U) {
        over("LIMIT", (select.limit ? std::to_string(*select.limit) : std::string("ALL")) +
                          (select.offset > 0U ? " OFFSET " + std::to_string(select.offset) : ""));
    }
    if (!select.order_by.empty()) {
        std::string keys;
        for (const auto &item : select.order_by) keys += (keys.empty() ? "" : ", ") + to_text(*item.expr) + (item.desc ? " DESC" : "");
        over("SORT", keys);
    }
    if (!select.unions.empty()) over("UNION", std::to_string(select.unions.size() + 1U) + " queries");
    if (select.distinct) over("DISTINCT", "");
    std::string items = select.all_columns ? "*" : "";
    for (const auto &item : select.items) {
        items += (items.empty() ? "" : ", ") + (item.is_star ? (item.qualifier ? item.qualifier->text + ".*" : "*") : item.expr ? to_text(*item.expr) : item.column.text);
    }
    over("PROJECT", items);
    if (plan.windows) over("WINDOW", "");
    if (select.having_expr) over("HAVING", to_text(*select.having_expr));
    if (plan.grouped) over("AGGREGATE", plan.groups.empty() ? "all rows" : "by " + [&] {
        std::string keys;
        for (const auto &expr : plan.groups) keys += (keys.empty() ? "" : ", ") + to_text(*expr);
        return keys;
    }());
    if (!plan.filters.empty()) over("FILTER", join_text(plan.filters));
    const auto source = [&](const sql::Name &table, const std::optional<sql::Name> &alias, const std::shared_ptr<sql::Select> &query) {
        const std::string name = alias && alias->text != table.text ? table.text + " AS " + alias->text : table.text;
        add(query ? (query->graph ? "GRAPH" : query->function ? "FUNCTION" : "SUBQUERY") : "SCAN", name);
        if (query && !query->function && !query->graph) nested(*query);
    };
    static constexpr const char *kinds[] = {"JOIN_INNER", "JOIN_LEFT", "JOIN_RIGHT", "JOIN_FULL", "JOIN_CROSS"};
    for (std::size_t j = plan.joins.size(); j-- > 0U;) over(kinds[static_cast<std::size_t>(plan.joins[j].kind)], join_text(plan.joins[j].conditions));
    if (!select.has_from) add("VALUES", "one row");
    else source(select.table, select.table_alias, select.from_subquery);
    for (const auto &join : select.joins) {
        source(join.table, join.alias, join.derived_subquery);
        if (depth > 0U) --depth;
    }
    for (const auto &next : select.unions) {
        if (next.right) nested(*next.right);
    }
    return out;
}

Status usable_indexes(const MvccStore &store, const MvccTransaction &tx, const TableAccess &table, std::vector<Index> &out) {
    out.clear();
    const auto &schema = *table.schema;
    const bool columnar = table.kind == TableStorageKind::Column;
    const std::string id = std::to_string(schema.table_id) + "/";
    const auto number = [&](const std::string &name) -> std::optional<std::size_t> {
        for (std::size_t i = 0; i < schema.columns.size(); ++i) {
            if (schema.columns[i].name == name) return i;
        }
        return std::nullopt;
    };
    if (std::count_if(schema.columns.begin(), schema.columns.end(), [](const auto &c) { return c.primary_key; }) == 1) {
        const auto key = std::find_if(schema.columns.begin(), schema.columns.end(), [](const auto &c) { return c.primary_key; });
        sql_partitions::Partitioning partitions;
        const auto status = sql_partitions::load(store, tx, schema, partitions);
        if (!status.ok()) return status;
        out.push_back({Index::Kind::PrimaryKey, "PRIMARY KEY", {static_cast<std::size_t>(key - schema.columns.begin())}, true,
                       partitions.keyed() ? sql_partitions::keys_root(schema.table_id) : (columnar ? "__colpk/" + id : "__row/" + id + "r/"),
                       partitions.keyed(), {}});
    }
    const auto composite = [&](const std::string &name, const std::string &shown, const std::vector<std::string> &columns, bool unique,
                               const std::string &marker, std::uint8_t complete) -> Status {
        Index index{Index::Kind::Composite, shown, {}, unique, "__midx/" + id + name + "/", false, {}};
        for (const auto &column : columns) {
            const auto found = number(column);
            if (!found) return Status::Ok();
            index.columns.push_back(*found);
        }
        bool found = false;
        sql_storage::Bytes state;
        const auto status = store.get(tx, marker, &found, &state);
        if (status.ok() && found && state == sql_storage::Bytes{complete}) out.push_back(std::move(index));
        return status;
    };
    if (!table.meta->composite_pk.empty()) {
        const auto status = composite("__pk", "PRIMARY KEY", table.meta->composite_pk, true,
                                      sql_meta::composite_pk_marker(schema.table_id), sql_meta::composite_pk_complete);
        if (!status.ok()) return status;
    }
    for (const auto &index : table.meta->composite_indexes) {
        const auto root = sql_indexes::root_of(schema.table_id, index);
        const auto before = out.size();
        const auto status = composite(index.storage.empty() ? index.name : index.storage, index.name, index.columns, index.unique, root, 1U);
        if (!status.ok()) return status;
        if (out.size() == before) continue;
        switch (index.kind) {
        case sql::IndexKind::BTree: break;
        case sql::IndexKind::Hash: out.back().kind = Index::Kind::Hash; break;
        case sql::IndexKind::Bitmap: out.back().kind = Index::Kind::Bitmap; break;
        case sql::IndexKind::FullText: out.back().kind = Index::Kind::FullText; out.back().language = index.language; break;
        case sql::IndexKind::Spatial: out.back().kind = Index::Kind::Spatial; break;
        }
    }
    for (const auto &index : schema.indexes) {
        if (index.column_names.size() != 1U) continue;
        const auto column = number(index.column_names.front());
        bool ready = false;
        std::string physical;
        const auto status = sql_storage::read_index_storage(store, tx, schema, index.name, ready, physical);
        if (!status.ok()) return status;
        if (!ready || !column) continue;
        out.push_back({Index::Kind::OneColumn, index.name, {*column}, index.unique, (columnar ? "__colidx/" : "__idx/") + id + physical + "/", false, {}});
    }
    return Status::Ok();
}

namespace {

Status read_bitmaps(const MvccStore &store, const MvccTransaction &tx, const Bitmaps &wanted, sql_indexes::RowNumbers &numbers, sql_indexes::BitmapRows &out) {
    if (wanted.parts.empty()) return sql_indexes::read_bitmap(store, tx, wanted.index.root, wanted.value, numbers, out);
    for (std::size_t i = 0; i < wanted.parts.size(); ++i) {
        sql_indexes::BitmapRows part;
        const auto status = read_bitmaps(store, tx, wanted.parts[i], numbers, part);
        if (!status.ok()) return status;
        if (i == 0U) out = std::move(part);
        else if (wanted.all) out.keep(part);
        else out.add(part);
    }
    return Status::Ok();
}

} // namespace

Status visit_index(const MvccStore &store, const MvccTransaction &tx, const TableAccess &table, const IndexScan &scan,
                   const std::function<Status(std::string &&row_id, bool &done)> &visit) {
    const auto &index = scan.index;
    if (scan.bitmaps || index.kind == Index::Kind::FullText || index.kind == Index::Kind::Spatial) {
        std::vector<std::string> found;
        auto status = Status::Ok();
        if (scan.bitmaps) {
            sql_indexes::RowNumbers numbers(store, tx, sql_indexes::root_of(table.schema->table_id, table.meta->row_numbers));
            sql_indexes::BitmapRows selected;
            status = numbers.open();
            if (status.ok()) status = read_bitmaps(store, tx, *scan.bitmaps, numbers, selected);
            if (status.ok()) status = sql_indexes::rows_of(selected, numbers, found);
        } else if (index.kind == Index::Kind::Spatial) {
            std::set<std::string> selected;
            if (scan.area) status = sql_indexes::find_geometry(store, tx, index.root, geometry::search_of(*scan.area), selected);
            found.assign(selected.begin(), selected.end());
        } else {
            std::set<std::string> selected;
            const auto language = text_search::find_language(index.language).value_or(text_search::Language::Simple);
            status = sql_indexes::find_text(store, tx, index.root, text_search::parse(scan.text, language), selected);
            found.assign(selected.begin(), selected.end());
        }
        bool stop = false;
        for (auto &row : found) {
            if (!status.ok() || stop) break;
            status = statement_limits.check();
            if (status.ok()) status = visit(std::move(row), stop);
        }
        return status;
    }
    const bool columnar = table.kind == TableStorageKind::Column;
    const std::string rows = "__row/" + std::to_string(table.schema->table_id) + "/r/";
    bool done = false;

    // The entries are those from here on and before until.
    std::string from = index.root, until;
    bool from_included = false; // Whether an entry can be exactly from
    const auto field = [&](const Value &value) {
        // The form of a value in an index of a row table, with its end
        auto key = framework::Catalog::encode_index_key(0U, "", sql_storage::key_suffix(value), "");
        return key.substr(std::string_view("__idx/0//").size(), key.size() - std::string_view("__idx/0//").size() - 2U);
    };
    switch (index.kind) {
    case Index::Kind::PrimaryKey:
        if (!scan.equal.empty()) {
            auto id = sql_storage::key_suffix(scan.equal.front());
            bool found = false;
            sql_storage::Bytes number;
            const auto status = store.get(tx, index.root + id, &found, &number);
            if (index.with_part) id.insert(id.begin(), number.begin(), number.end());
            return status.ok() && found ? visit(std::move(id), done) : status;
        }
        if (scan.low) {
            from += sql_storage::key_suffix(*scan.low);
            from_included = true;
        }
        if (scan.high) until = index.root + sql_storage::key_suffix(*scan.high) + '\0';
        break;
    case Index::Kind::OneColumn: {
        const auto encoded = [&](const Value &value) { return columnar ? sql_storage::key_suffix(value) + "/" : field(value); };
        const auto after = [&](const Value &value) {
            auto key = index.root + encoded(value);
            key.back() = static_cast<char>(key.back() + 1); // The next one after the end of the field
            return key;
        };
        if (!scan.equal.empty()) {
            from += encoded(scan.equal.front());
            until = after(scan.equal.front());
        } else {
            if (scan.low) from += encoded(*scan.low);
            if (scan.high) until = after(*scan.high);
        }
        break;
    }
    case Index::Kind::Hash:
        from += sql_indexes::hash_of(scan.equal);
        until = sql_indexes::behind(from);
        break;
    case Index::Kind::Bitmap:
    case Index::Kind::FullText:
    case Index::Kind::Spatial: break;
    case Index::Kind::Composite: {
        const auto equal = index.root + sql_meta::encode_composite_tuple(scan.equal);
        if (scan.one_row()) {
            bool found = false;
            sql_storage::Bytes data;
            const auto status = store.get(tx, equal, &found, &data);
            return status.ok() && found ? visit(std::string(data.begin(), data.end()), done) : status;
        }
        from = scan.low ? equal + sql_meta::encode_composite_tuple({*scan.low}) : equal;
        if (scan.high) {
            until = equal + sql_meta::encode_composite_tuple({*scan.high});
            until.back() = static_cast<char>(until.back() + 1);
        } else if (!scan.equal.empty()) {
            until = equal + "\xff";
        }
        break;
    }
    }

    const auto row_id = [&](const framework::MvccRow &entry, std::string &id, std::string &value) -> Status {
        value.clear();
        if (index.kind == Index::Kind::PrimaryKey) {
            id = entry.key.substr(index.root.size());
            if (index.with_part) id.insert(id.begin(), entry.value.begin(), entry.value.end());
        } else if (index.kind == Index::Kind::OneColumn && columnar) {
            // A BIGINT can contain the byte of the slash.
            const bool whole = table.schema->columns[index.columns.front()].type == framework::ColumnType::INT64;
            const auto end = whole ? index.root.size() + 8U : entry.key.find('/', index.root.size());
            if (end >= entry.key.size()) return error(UGARIT_ERR_CORRUPTION, "Invalid SQL index entry");
            id = entry.key.substr(end + 1U);
            value = entry.key.substr(0, end);
        } else if (index.kind == Index::Kind::OneColumn) {
            id.assign(entry.value.begin(), entry.value.end());
            if (!id.starts_with(rows)) return error(UGARIT_ERR_CORRUPTION, "Invalid SQL index row key");
            const auto tail = field(index.unique ? Value{std::string{}} : Value{id}).size();
            value = entry.key.substr(0, entry.key.size() - std::min(tail, entry.key.size()));
            id.erase(0, rows.size());
        } else {
            id.assign(entry.value.begin(), entry.value.end());
        }
        return Status::Ok();
    };

    std::vector<std::pair<std::string, std::string>> list; // Value and row, when they are not visited at once
    const bool at_once = scan.ordered && !scan.descending;
    const auto take = [&](framework::MvccRow &&entry, bool &stop) -> Status {
        if (!until.empty() && entry.key >= until) {
            stop = true;
            return Status::Ok();
        }
        std::string id, value;
        auto status = row_id(entry, id, value);
        if (!status.ok()) return status;
        if (at_once) return visit(std::move(id), stop);
        status = statement_limits.charge(sizeof(list.front()) + id.size() + value.size());
        list.emplace_back(scan.descending ? std::move(value) : std::string{}, std::move(id));
        return status;
    };
    if (from_included) {
        bool found = false;
        framework::MvccRow entry{from, {}};
        auto status = store.get(tx, from, &found, &entry.value);
        if (status.ok() && found) status = take(std::move(entry), done);
        if (!status.ok()) return status;
    }
    if (!done) {
        // The key that is only the root marks an index as complete. It can also be the primary key ''.
        if (index.kind == Index::Kind::PrimaryKey && !from_included) from.clear();
        const auto status = sql_storage::visit_prefix(store, tx, index.root, done, take, from);
        if (!status.ok()) return status;
    }
    if (at_once) return Status::Ok();
    if (!scan.descending) {
        std::sort(list.begin(), list.end());
    } else {
        // The largest value first, and rows with the same value in the order of the table
        std::reverse(list.begin(), list.end());
        for (std::size_t i = 0, j = 0; i < list.size(); i = j) {
            for (j = i + 1U; j < list.size() && index.kind != Index::Kind::PrimaryKey && list[j].first == list[i].first;) ++j;
            std::reverse(list.begin() + static_cast<std::ptrdiff_t>(i), list.begin() + static_cast<std::ptrdiff_t>(j));
        }
    }
    done = false;
    for (auto &[value, id] : list) {
        auto status = statement_limits.check();
        if (status.ok()) status = visit(std::move(id), done);
        if (!status.ok() || done) return status;
    }
    return Status::Ok();
}

Status make_plan(const MvccStore &store, const MvccTransaction &tx, const LogicalPlan &logical, std::span<const CombinedCol> cols,
                 const std::vector<Source> &sources, Plan &out) {
    out = {};
    return Planner(store, tx, logical, cols, sources, out).run();
}

const char *name_of(JoinMethod method) {
    switch (method) {
    case JoinMethod::Hash: return "HASH";
    case JoinMethod::HashLeft: return "HASH LEFT";
    case JoinMethod::Merge: return "MERGE";
    case JoinMethod::IndexLoop: return "INDEX_LOOP";
    case JoinMethod::NestedLoop: return "NESTED_LOOP";
    case JoinMethod::Cross: return "CARTESIAN";
    case JoinMethod::Lateral: return "FOR EACH ROW";
    }
    return "?";
}

} // namespace ugarit::dbms::sql_planner
