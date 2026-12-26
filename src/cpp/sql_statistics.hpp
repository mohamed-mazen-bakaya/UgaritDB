#pragma once

// What ANALYZE keeps about the values of a column, and what a condition on the
// column lets through according to it.

#include "sql_table_meta.hpp"
#include "text_functions.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ugarit::dbms::sql_statistics {

using sql::BinaryOp;
using sql::Value;
using sql_meta::StoredColStats;

inline constexpr std::size_t max_common_values = 100;
inline constexpr std::size_t max_buckets = 100;
inline constexpr std::size_t max_text = 128; // Bytes of a text that are kept

// Without statistics
inline constexpr double default_rows = 1000.0;
inline constexpr double default_distinct = 200.0;
inline constexpr double default_range = 1.0 / 3.0;
inline constexpr double default_other = 0.25;
inline constexpr double default_text = 0.02; // Of a text search

// The form in which statistics keep a value, so that < sorts like the column.
inline std::optional<Value> comparable(const Value &value, const sql::ColumnExtDef &ext) {
    if (std::holds_alternative<std::monostate>(value)) return std::nullopt;
    if (ext.logical_type == sql::LogicalType::Decimal) {
        sql_meta::i128 scaled = 0;
        if (!sql_meta::parse_decimal(value, 18U, ext.scale, scaled).ok()) return std::nullopt;
        return static_cast<double>(scaled) / static_cast<double>(sql_meta::pow10_i128(ext.scale));
    }
    if (const auto *text = std::get_if<std::string>(&value); text && text->size() > max_text) return text->substr(0, max_text);
    return value;
}

inline double clamp(double fraction) { return std::clamp(fraction, 0.0, 1.0); }

class Collector {
public:
    explicit Collector(sql::ColumnExtDef ext) : ext_(std::move(ext)) {}

    void add(const Value &value) {
        ++rows_;
        if (auto key = comparable(value, ext_)) ++counts_[std::move(*key)];
        else ++nulls_;
    }

    [[nodiscard]] StoredColStats finish(std::string name) const {
        StoredColStats out;
        out.name = std::move(name);
        out.ndv = counts_.size();
        if (rows_ == 0U) return out;
        const double rows = static_cast<double>(rows_);
        out.null_fraction = static_cast<double>(nulls_) / rows;
        // All values of a column with few, else those that stand out.
        const bool all = counts_.size() <= max_common_values;
        const double usual = static_cast<double>(rows_ - nulls_) / static_cast<double>(std::max<std::size_t>(1U, counts_.size()));
        std::vector<std::map<Value, std::uint64_t>::const_iterator> frequent;
        for (auto it = counts_.begin(); it != counts_.end(); ++it) {
            if (all || (it->second > 1U && static_cast<double>(it->second) > 1.25 * usual)) frequent.push_back(it);
        }
        std::stable_sort(frequent.begin(), frequent.end(), [](const auto &a, const auto &b) { return a->second > b->second; });
        if (frequent.size() > max_common_values) frequent.resize(max_common_values);
        std::map<Value, bool> listed;
        std::uint64_t left = rows_ - nulls_;
        for (const auto &it : frequent) {
            out.common.emplace_back(it->first, static_cast<double>(it->second) / rows);
            listed.emplace(it->first, true);
            left -= it->second;
        }
        if (left == 0U) return out;
        // Between two bounds there are about the same number of the other rows.
        const std::uint64_t buckets = std::min<std::uint64_t>(max_buckets, left);
        std::uint64_t seen = 0, next = 0;
        for (const auto &[value, count] : counts_) {
            if (listed.contains(value)) continue;
            seen += count;
            while (next <= buckets && seen > next * (left - 1U) / buckets) {
                out.bounds.push_back(value);
                ++next;
            }
        }
        return out;
    }

private:
    sql::ColumnExtDef ext_;
    std::map<Value, std::uint64_t> counts_;
    std::uint64_t rows_ = 0;
    std::uint64_t nulls_ = 0;
};

inline double common_total(const StoredColStats &stats) {
    double total = 0.0;
    for (const auto &[value, fraction] : stats.common) total += fraction;
    return total;
}

// Where value stands between low and high, from 0 to 1.
inline double position(const Value &low, const Value &high, const Value &value) {
    const auto number = [](const Value &v) -> std::optional<double> {
        if (const auto *whole = std::get_if<std::int64_t>(&v)) return static_cast<double>(*whole);
        if (const auto *real = std::get_if<double>(&v)) return *real;
        return std::nullopt;
    };
    if (const auto a = number(low), b = number(high), x = number(value); a && b && x) {
        return *b > *a ? clamp((*x - *a) / (*b - *a)) : 0.5;
    }
    const auto *a = std::get_if<std::string>(&low);
    const auto *b = std::get_if<std::string>(&high);
    const auto *x = std::get_if<std::string>(&value);
    if (!a || !b || !x) return 0.5;
    std::size_t same = 0;
    while (same < a->size() && same < b->size() && (*a)[same] == (*b)[same]) ++same;
    const auto fraction = [&](const std::string &text) {
        double out = 0.0, weight = 1.0;
        for (std::size_t i = same; i < same + 6U; ++i) {
            weight /= 257.0;
            if (i < text.size()) out += weight * (1.0 + static_cast<double>(static_cast<unsigned char>(text[i])));
        }
        return out;
    };
    const double from = fraction(*a), to = fraction(*b);
    return to > from ? clamp((fraction(*x) - from) / (to - from)) : 0.5;
}

// Fraction of all rows with a smaller value, or also with the same one.
inline double below(const StoredColStats &stats, const Value &value, bool inclusive) {
    double total = 0.0;
    for (const auto &[common, fraction] : stats.common) {
        if (common.index() == value.index() && (common < value || (inclusive && common == value))) total += fraction;
    }
    const double others = clamp(1.0 - stats.null_fraction - common_total(stats));
    if (stats.bounds.size() < 2U) return clamp(total + (stats.bounds.empty() ? 0.0 : others * 0.5));
    const auto next = std::upper_bound(stats.bounds.begin(), stats.bounds.end(), value);
    if (next == stats.bounds.begin()) return clamp(total);
    if (next == stats.bounds.end()) return clamp(total + others);
    const auto bucket = static_cast<double>(next - stats.bounds.begin() - 1);
    return clamp(total + others * (bucket + position(*(next - 1), *next, value)) / static_cast<double>(stats.bounds.size() - 1U));
}

inline double equal(const StoredColStats &stats, double rows, const Value &value) {
    for (const auto &[common, fraction] : stats.common) {
        if (common == value) return fraction;
    }
    const double others = clamp(1.0 - stats.null_fraction - common_total(stats));
    const auto left = stats.ndv > stats.common.size() ? static_cast<double>(stats.ndv - stats.common.size()) : 0.0;
    // A value that ANALYZE did not see may have come since.
    return left > 0.0 ? others / left : 0.5 / std::max(1.0, rows);
}

inline double compare(const StoredColStats &stats, double rows, BinaryOp op, const Value &value) {
    const double filled = clamp(1.0 - stats.null_fraction);
    double out = 0.0;
    switch (op) {
    case BinaryOp::Eq: out = equal(stats, rows, value); break;
    case BinaryOp::Ne: out = filled - equal(stats, rows, value); break;
    case BinaryOp::Lt: out = below(stats, value, false); break;
    case BinaryOp::Le: out = std::max(below(stats, value, true), below(stats, value, false) + equal(stats, rows, value)); break;
    case BinaryOp::Gt: out = filled - std::max(below(stats, value, true), below(stats, value, false) + equal(stats, rows, value)); break;
    case BinaryOp::Ge: out = filled - below(stats, value, false); break;
    default: return default_other;
    }
    return clamp(out);
}

inline double like(const StoredColStats &stats, const std::string &pattern) {
    double total = 0.0;
    for (const auto &[value, fraction] : stats.common) {
        if (const auto *text = std::get_if<std::string>(&value); text && text::like(*text, pattern)) total += fraction;
    }
    const double others = clamp(1.0 - stats.null_fraction - common_total(stats));
    if (stats.bounds.empty()) return clamp(total);
    // The bounds are a sample of the other values.
    double matched = 0.0;
    for (const auto &value : stats.bounds) {
        if (const auto *text = std::get_if<std::string>(&value); text && text::like(*text, pattern)) matched += 1.0;
    }
    return clamp(total + others * std::max(matched, 0.5) / static_cast<double>(stats.bounds.size()));
}

inline double distinct(const StoredColStats *stats, double rows) {
    return std::max(1.0, stats ? static_cast<double>(stats->ndv) : std::min(default_distinct, rows));
}

// Fraction of the pairs of rows of two tables that are equal in these columns.
inline double join(const StoredColStats *a, double a_rows, const StoredColStats *b, double b_rows) {
    const double a_distinct = distinct(a, a_rows), b_distinct = distinct(b, b_rows);
    const double a_filled = a ? clamp(1.0 - a->null_fraction) : 1.0, b_filled = b ? clamp(1.0 - b->null_fraction) : 1.0;
    const double usual = a_filled * b_filled / std::max(a_distinct, b_distinct);
    if (!a || !b || a->common.empty() || b->common.empty()) return usual;
    double matched = 0.0, a_matched = 0.0, b_matched = 0.0, pairs = 0.0;
    std::map<Value, double> other(b->common.begin(), b->common.end());
    for (const auto &[value, fraction] : a->common) {
        const auto it = other.find(value);
        if (it == other.end()) continue;
        matched += fraction * it->second;
        a_matched += fraction;
        b_matched += it->second;
        pairs += 1.0;
    }
    const double a_common = common_total(*a), b_common = common_total(*b);
    const double a_rest = clamp(a_filled - a_common), b_rest = clamp(b_filled - b_common);
    const auto side = [&](double my_single, double my_rest, double their_rest, double their_single, double their_distinct, double their_common) {
        double out = matched;
        if (their_distinct > their_common) out += my_single * their_rest / (their_distinct - their_common);
        if (their_distinct > pairs) out += my_rest * (their_rest + their_single) / (their_distinct - pairs);
        return out;
    };
    return clamp(std::min(side(a_common - a_matched, a_rest, b_rest, b_common - b_matched, b_distinct, static_cast<double>(b->common.size())),
                          side(b_common - b_matched, b_rest, a_rest, a_common - a_matched, a_distinct, static_cast<double>(a->common.size()))));
}

// How many different values are left when rows of a table of table_rows remain.
inline double distinct_after(double values, double table_rows, double rows) {
    if (table_rows <= 0.0 || rows >= table_rows) return std::max(1.0, std::min(values, std::max(1.0, rows)));
    const double each = table_rows / std::max(1.0, values);
    return std::clamp(values * (1.0 - std::pow(1.0 - rows / table_rows, each)), 1.0, std::max(1.0, rows));
}

} // namespace ugarit::dbms::sql_statistics
