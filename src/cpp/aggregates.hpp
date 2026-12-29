#pragma once

// The aggregate functions by name, and what the statistical ones need to know about their values.

#include "ugarit/framework/exact_sum.hpp"
#include "ugarit/dbms/sql.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <iterator>
#include <limits>
#include <optional>
#include <string_view>

namespace ugarit::dbms::aggregates {

using sql::AggregateFunc;

[[nodiscard]] inline AggregateFunc find(std::string_view name) {
    struct One {
        std::string_view name;
        AggregateFunc function;
    };
    static constexpr One all[] = {
        {"count", AggregateFunc::Count}, {"sum", AggregateFunc::Sum}, {"min", AggregateFunc::Min}, {"max", AggregateFunc::Max},
        {"avg", AggregateFunc::Avg}, {"xmlagg", AggregateFunc::XmlAgg},
        {"stddev", AggregateFunc::StddevSamp}, {"stddev_samp", AggregateFunc::StddevSamp}, {"stddev_pop", AggregateFunc::StddevPop},
        {"variance", AggregateFunc::VarSamp}, {"var_samp", AggregateFunc::VarSamp}, {"var_pop", AggregateFunc::VarPop},
        {"covar_samp", AggregateFunc::CovarSamp}, {"covar_pop", AggregateFunc::CovarPop}, {"corr", AggregateFunc::Corr},
        {"regr_slope", AggregateFunc::RegrSlope}, {"regr_intercept", AggregateFunc::RegrIntercept}, {"regr_r2", AggregateFunc::RegrR2},
        {"median", AggregateFunc::PercentileCont}, {"percentile_cont", AggregateFunc::PercentileCont}, {"percentile_disc", AggregateFunc::PercentileDisc},
        {"bool_and", AggregateFunc::Min}, {"every", AggregateFunc::Min}, {"bool_or", AggregateFunc::Max}, // false is less than true.
        {"string_agg", AggregateFunc::StringAgg}, {"listagg", AggregateFunc::StringAgg},
        {"json_arrayagg", AggregateFunc::JsonArrayAgg}, {"json_objectagg", AggregateFunc::JsonObjectAgg},
    };
    const auto *found = std::find_if(std::begin(all), std::end(all), [&](const One &one) { return one.name == name; });
    return found == std::end(all) ? AggregateFunc::None : found->function;
}

// Calculated from sums of the values, of their squares and of their products
[[nodiscard]] inline bool statistical(AggregateFunc function) { return function >= AggregateFunc::StddevSamp && function <= AggregateFunc::RegrR2; }
[[nodiscard]] inline bool of_pairs(AggregateFunc function) { return function >= AggregateFunc::CovarSamp && function <= AggregateFunc::RegrR2; }
// Need every value at the end
[[nodiscard]] inline bool keeps_values(AggregateFunc function) { return function >= AggregateFunc::PercentileCont; }
[[nodiscard]] inline bool of_bools(std::string_view name) { return name == "bool_and" || name == "bool_or" || name == "every"; }

// The type of the result when it does not follow from the function alone: none
[[nodiscard]] inline std::optional<framework::ColumnType> type_of(std::string_view name) {
    const auto function = find(name);
    if (function == AggregateFunc::Count) return framework::ColumnType::INT64;
    if (function == AggregateFunc::Avg || statistical(function) || function == AggregateFunc::PercentileCont) return framework::ColumnType::DOUBLE;
    if (of_bools(name)) return framework::ColumnType::BOOL;
    if (function == AggregateFunc::StringAgg || function == AggregateFunc::JsonArrayAgg || function == AggregateFunc::JsonObjectAgg) return framework::ColumnType::TEXT;
    return std::nullopt;
}

// Exact sums, so that the result does not depend on the order of the rows and on how many threads and servers read them.
struct Moments {
    std::int64_t count = 0;
    framework::ExactSum x, y, xx, yy, xy;
    std::int64_t special = 0; // Infinities, NaN, and values whose square is too large

    // sign: -1 takes a value back.
    void add(double a, double b, bool pairs, int sign = 1) {
        count += sign;
        if (!std::isfinite(a) || std::fabs(a) >= 1e150 || (pairs && (!std::isfinite(b) || std::fabs(b) >= 1e150))) {
            special += sign;
            return;
        }
        x.add(sign * a);
        product(xx, sign * a, a);
        if (!pairs) return;
        y.add(sign * b);
        product(yy, sign * b, b);
        product(xy, sign * a, b);
    }
    void add(const Moments &other) {
        count += other.count;
        special += other.special;
        x.add(other.x);
        y.add(other.y);
        xx.add(other.xx);
        yy.add(other.yy);
        xy.add(other.xy);
    }

    // Empty: NULL. The pair is (a, b) as in CORR(a, b). For REGR_SLOPE and the like, a depends on b.
    [[nodiscard]] std::optional<double> result(AggregateFunc function) const {
        const auto n = static_cast<double>(count);
        const bool sample = function == AggregateFunc::StddevSamp || function == AggregateFunc::VarSamp || function == AggregateFunc::CovarSamp;
        if (count < (sample ? 2 : 1)) return std::nullopt;
        if (special != 0) return std::numeric_limits<double>::quiet_NaN();
        const double divisor = sample ? n - 1.0 : n;
        switch (function) {
        case AggregateFunc::VarSamp:
        case AggregateFunc::VarPop: return spread(xx, x, x) / divisor;
        case AggregateFunc::StddevSamp:
        case AggregateFunc::StddevPop: return std::sqrt(spread(xx, x, x) / divisor);
        case AggregateFunc::CovarSamp:
        case AggregateFunc::CovarPop: return spread(xy, x, y) / divisor;
        default: break;
        }
        const double a = spread(xx, x, x), b = spread(yy, y, y), both = spread(xy, x, y);
        switch (function) {
        case AggregateFunc::Corr:
            if (a == 0.0 || b == 0.0) return std::nullopt;
            return std::clamp(both / (std::sqrt(a) * std::sqrt(b)), -1.0, 1.0);
        case AggregateFunc::RegrSlope:
            if (b == 0.0) return std::nullopt;
            return both / b;
        case AggregateFunc::RegrIntercept:
            if (b == 0.0) return std::nullopt;
            return x.value() / n - both / b * (y.value() / n);
        case AggregateFunc::RegrR2:
            if (b == 0.0) return std::nullopt;
            if (a == 0.0) return 1.0;
            return std::clamp(both / a * (both / b), 0.0, 1.0);
        default: return std::nullopt;
        }
    }

private:
    // a * b without an error: what rounding takes away is added too.
    static void product(framework::ExactSum &to, double a, double b) {
        const double all = a * b;
        to.add(all);
        to.add(std::fma(a, b, -all));
    }
    static void product(framework::ExactSum &to, double a, double b, double c) {
        const double all = a * b;
        product(to, all, c);
        product(to, std::fma(a, b, -all), c);
    }
    // The sum of (a - mean of a) * (b - mean of b)
    [[nodiscard]] double spread(const framework::ExactSum &products, const framework::ExactSum &a, const framework::ExactSum &b) const {
        const auto n = static_cast<double>(count);
        const double mean_a = a.value() / n, mean_b = b.value() / n;
        auto all = products;
        for (const double part : b.parts()) product(all, -mean_a, part);
        for (const double part : a.parts()) product(all, -mean_b, part);
        product(all, n, mean_a, mean_b);
        const double out = all.value();
        return &a == &b ? std::max(out, 0.0) : out;
    }
};

} // namespace ugarit::dbms::aggregates
