#include "batch.hpp"

#include "ugarit/framework/checked_arithmetic.hpp"
#include "sql_table_meta.hpp"
#include "text_functions.hpp"
#include "ugarit/framework/cpu_features.h"

#include <algorithm>
#include <atomic>
#include <bit>
#include <cmath>
#include <limits>
#include <utility>

namespace ugarit::dbms::batches {

using framework::Status;
using sql::BinaryOp;
using sql::Expr;
using sql::UnaryOp;
using Mask = std::vector<std::uint8_t>;

namespace {

bool has_avx2() {
    static const bool known = [] {
        ugarit_cpu_features_t features{};
        return ugarit_cpu_detect(&features) == UGARIT_OK && features.has_avx2 != 0U && features.osxsave_verified != 0U;
    }();
    return known;
}

std::atomic<bool> batches_on{true};
std::atomic<bool> avx2_on{true};

#define UGARIT_INLINE inline __attribute__((always_inline))
#if defined(__x86_64__)
#define UGARIT_AVX2 __attribute__((target("avx2")))
#else
#define UGARIT_AVX2
#endif

// Each loop exists twice, compiled for every processor and for AVX2. Both are the same
// code without tolerance for rounding, so they give the same results.
template <typename Loop, typename... Args>
UGARIT_AVX2 void with_avx2(Args... args) { Loop::run(args...); }
template <typename Loop, typename... Args>
void loop(Args... args) {
    if (avx2()) with_avx2<Loop>(args...);
    else Loop::run(args...);
}

template <typename T, BinaryOp op>
struct CompareLoop {
    // As compare_values does it: what is neither less nor greater is equal, also NaN.
    UGARIT_INLINE static void run(const T *a, const T *b, std::size_t rows, std::uint8_t *out) {
        for (std::size_t i = 0; i < rows; ++i) {
            if constexpr (op == BinaryOp::Eq) out[i] = static_cast<std::uint8_t>(!(a[i] < b[i]) & !(a[i] > b[i]));
            else if constexpr (op == BinaryOp::Ne) out[i] = static_cast<std::uint8_t>((a[i] < b[i]) | (a[i] > b[i]));
            else if constexpr (op == BinaryOp::Lt) out[i] = a[i] < b[i];
            else if constexpr (op == BinaryOp::Le) out[i] = !(a[i] > b[i]);
            else if constexpr (op == BinaryOp::Gt) out[i] = a[i] > b[i];
            else out[i] = !(a[i] < b[i]);
        }
    }
};

template <typename T>
bool compare_all(BinaryOp op, const T *a, const T *b, std::size_t rows, std::uint8_t *out) {
    switch (op) {
    case BinaryOp::Eq: loop<CompareLoop<T, BinaryOp::Eq>>(a, b, rows, out); return true;
    case BinaryOp::Ne: loop<CompareLoop<T, BinaryOp::Ne>>(a, b, rows, out); return true;
    case BinaryOp::Lt: loop<CompareLoop<T, BinaryOp::Lt>>(a, b, rows, out); return true;
    case BinaryOp::Le: loop<CompareLoop<T, BinaryOp::Le>>(a, b, rows, out); return true;
    case BinaryOp::Gt: loop<CompareLoop<T, BinaryOp::Gt>>(a, b, rows, out); return true;
    case BinaryOp::Ge: loop<CompareLoop<T, BinaryOp::Ge>>(a, b, rows, out); return true;
    default: return false;
    }
}

bool holds(BinaryOp op, int order) {
    switch (op) {
    case BinaryOp::Eq: return order == 0;
    case BinaryOp::Ne: return order != 0;
    case BinaryOp::Lt: return order < 0;
    case BinaryOp::Le: return order <= 0;
    case BinaryOp::Gt: return order > 0;
    default: return order >= 0;
    }
}

struct ToRealLoop {
    UGARIT_INLINE static void run(const std::int64_t *from, std::size_t rows, double *out) {
        for (std::size_t i = 0; i < rows; ++i) out[i] = static_cast<double>(from[i]);
    }
};

template <BinaryOp op>
struct RealLoop {
    UGARIT_INLINE static void run(const double *a, const double *b, std::size_t rows, double *out) {
        for (std::size_t i = 0; i < rows; ++i) {
            if constexpr (op == BinaryOp::Add) out[i] = a[i] + b[i];
            else if constexpr (op == BinaryOp::Sub) out[i] = a[i] - b[i];
            else if constexpr (op == BinaryOp::Mul) out[i] = a[i] * b[i];
            else out[i] = a[i] / b[i];
        }
    }
};

// wrong is not 0 afterwards when a used result does not fit.
template <BinaryOp op>
struct WholeLoop {
    UGARIT_INLINE static void run(const std::int64_t *a, const std::int64_t *b, const std::uint8_t *used, std::size_t rows, std::int64_t *out,
                                  std::uint64_t *wrong) {
        std::uint64_t over = 0;
        for (std::size_t i = 0; i < rows; ++i) {
            const auto x = static_cast<std::uint64_t>(a[i]), y = static_cast<std::uint64_t>(b[i]);
            const std::uint64_t sum = op == BinaryOp::Add ? x + y : x - y;
            const std::uint64_t differs = op == BinaryOp::Add ? (x ^ sum) & (y ^ sum) : (x ^ y) & (x ^ sum);
            over |= (differs >> 63U) & used[i];
            out[i] = static_cast<std::int64_t>(sum);
        }
        *wrong = over;
    }
};

struct AndLoop {
    UGARIT_INLINE static void run(const std::uint8_t *a, const std::uint8_t *b, std::size_t rows, std::uint8_t *out) {
        for (std::size_t i = 0; i < rows; ++i) out[i] = a[i] & b[i];
    }
};
struct AndNotLoop {
    UGARIT_INLINE static void run(const std::uint8_t *a, const std::uint8_t *not_b, std::size_t rows, std::uint8_t *out) {
        for (std::size_t i = 0; i < rows; ++i) out[i] = a[i] & (not_b[i] ^ 1U);
    }
};
struct CountLoop {
    UGARIT_INLINE static void run(const std::uint8_t *used, std::size_t rows, std::uint64_t *out) {
        std::uint64_t count = 0;
        for (std::size_t i = 0; i < rows; ++i) count += used[i];
        *out = count;
    }
};
struct SumLoop {
    UGARIT_INLINE static void run(const std::int64_t *values, const std::uint8_t *used, std::size_t rows, WholeSum *out) {
        std::uint64_t low = 0, count = 0;
        std::int64_t high = 0;
        for (std::size_t i = 0; i < rows; ++i) {
            const std::uint64_t all = 0U - static_cast<std::uint64_t>(used[i]);
            const std::uint64_t value = static_cast<std::uint64_t>(values[i]) & all;
            low += value & 0xFFFFFFFFU;
            high += static_cast<std::int64_t>(value) >> 32;
            count += used[i];
        }
        *out = {low, high, count};
    }
};
struct BoundsLoop {
    UGARIT_INLINE static void run(const std::int64_t *values, const std::uint8_t *used, std::size_t rows, std::int64_t *low, std::int64_t *high) {
        std::int64_t least = std::numeric_limits<std::int64_t>::max(), most = std::numeric_limits<std::int64_t>::min();
        for (std::size_t i = 0; i < rows; ++i) {
            const std::int64_t for_least = used[i] != 0U ? values[i] : std::numeric_limits<std::int64_t>::max();
            const std::int64_t for_most = used[i] != 0U ? values[i] : std::numeric_limits<std::int64_t>::min();
            least = for_least < least ? for_least : least;
            most = for_most > most ? for_most : most;
        }
        *low = least;
        *high = most;
    }
};

UGARIT_INLINE std::uint64_t mix(std::uint64_t value) {
    value = (value ^ (value >> 30U)) * 0xBF58476D1CE4E5B9ULL;
    value = (value ^ (value >> 27U)) * 0x94D049BB133111EBULL;
    return value ^ (value >> 31U);
}
struct HashLoop {
    UGARIT_INLINE static void run(const std::int64_t *values, std::size_t rows, std::uint64_t *out) {
        for (std::size_t i = 0; i < rows; ++i) out[i] = mix(static_cast<std::uint64_t>(values[i]) + 0x9E3779B97F4A7C15ULL);
    }
};
struct JoinLoop {
    UGARIT_INLINE static void run(const std::uint64_t *next, std::size_t rows, std::uint64_t *so_far) {
        for (std::size_t i = 0; i < rows; ++i) so_far[i] = join_hashes(so_far[i], next[i]);
    }
};

constexpr std::uint64_t null_hash = 0x6A09E667F3BCC909ULL;
std::uint64_t hash_whole(std::int64_t value) { return mix(static_cast<std::uint64_t>(value) + 0x9E3779B97F4A7C15ULL); }
std::uint64_t hash_bool(bool value) { return value ? 0xBB67AE8584CAA73BULL : 0x3C6EF372FE94F82BULL; }
std::uint64_t hash_text(std::string_view value) { return mix(std::hash<std::string_view>{}(value)); }
bool is_whole(double value) { return std::fabs(value) <= 9007199254740992.0 && value == std::trunc(value); }
std::uint64_t hash_real(double value) {
    return is_whole(value) ? hash_whole(static_cast<std::int64_t>(value)) : mix(std::bit_cast<std::uint64_t>(value) + 0x510E527FADE682D1ULL);
}
bool same_real(double a, double b) { return a == b || std::bit_cast<std::uint64_t>(a) == std::bit_cast<std::uint64_t>(b); }
bool same_mixed(std::int64_t a, double b) { return is_whole(b) && static_cast<std::int64_t>(b) == a; }

const std::uint8_t *data(const Mask &mask) { return mask.data(); }

} // namespace

void set_enabled(bool on) { batches_on = on; }
bool enabled() { return batches_on; }
void set_avx2(bool on) { avx2_on = on; }
bool avx2() { return avx2_on.load(std::memory_order_relaxed) && has_avx2(); }

// ---- Vector ----

void Vector::start(Kind of, std::size_t count) {
    kind = of;
    scale = 0U;
    rows = count;
    nulls.clear();
    owned.clear();
    switch (of) {
    case Kind::Null: break;
    case Kind::Bool: truth.assign(count, 0U); break;
    case Kind::Whole:
    case Kind::Decimal: whole.assign(count, 0); break;
    case Kind::Real: real.assign(count, 0.0); break;
    case Kind::Text: text.assign(count, {}); break;
    }
}

Value Vector::at(std::size_t row) const {
    if (null(row)) return std::monostate{};
    switch (kind) {
    case Kind::Bool: return truth[row] != 0U;
    case Kind::Whole: return whole[row];
    case Kind::Real: return real[row];
    case Kind::Text: return std::string(text[row]);
    case Kind::Decimal: return sql_meta::format_decimal(whole[row], scale);
    case Kind::Null: break;
    }
    return std::monostate{};
}

bool Vector::take(std::vector<Value> &&values, const std::uint8_t *on) {
    std::size_t type = 0;
    for (std::size_t i = 0; i < values.size(); ++i) {
        if ((on != nullptr && on[i] == 0U) || values[i].index() == 0U) continue;
        if (type != 0U && type != values[i].index()) return false;
        type = values[i].index();
    }
    constexpr std::array<Kind, 5> kinds{Kind::Null, Kind::Bool, Kind::Whole, Kind::Real, Kind::Text};
    start(kinds[type], values.size());
    if (type == 0U) return true;
    if (type == 4U) owned.resize(values.size());
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (on != nullptr && on[i] == 0U) continue;
        auto &value = values[i];
        switch (value.index()) {
        case 0: set_null(i); break;
        case 1: truth[i] = std::get<bool>(value) ? 1U : 0U; break;
        case 2: whole[i] = std::get<std::int64_t>(value); break;
        case 3: real[i] = std::get<double>(value); break;
        default:
            owned[i] = std::move(std::get<std::string>(value));
            text[i] = owned[i];
        }
    }
    return true;
}

// ---- Batch and its columns ----

std::size_t Batch::count() const { return static_cast<std::size_t>(count_used(data(on), on.size())); }

const Vector *Batch::column(std::size_t number) {
    auto &column = loaded_[number];
    if (!column.tried) {
        column.tried = true;
        column.good = columns_.load(number, column.values);
    }
    return column.good ? &column.values : nullptr;
}

Value Batch::at(std::size_t column, std::size_t row) {
    return loaded_[column].good ? loaded_[column].values.at(row) : columns_.at(column, row);
}

Row Batch::row(std::size_t row) {
    Row out;
    out.reserve(width());
    for (std::size_t c = 0; c < width(); ++c) out.push_back(at(c, row));
    return out;
}

namespace {

// Texts stay where they are.
template <typename Get>
bool collect(std::size_t rows, const Get &get, Vector &out) {
    std::size_t type = 0;
    for (std::size_t i = 0; i < rows && type == 0U; ++i) {
        if (const Value *value = get(i)) type = value->index();
    }
    constexpr std::array<Kind, 5> kinds{Kind::Null, Kind::Bool, Kind::Whole, Kind::Real, Kind::Text};
    out.start(kinds[type], rows);
    if (type == 0U) return true;
    for (std::size_t i = 0; i < rows; ++i) {
        const Value *value = get(i);
        if (value == nullptr || value->index() == 0U) {
            out.set_null(i);
            continue;
        }
        if (value->index() != type) return false;
        switch (type) {
        case 1: out.truth[i] = *std::get_if<bool>(value) ? 1U : 0U; break;
        case 2: out.whole[i] = *std::get_if<std::int64_t>(value); break;
        case 3: out.real[i] = *std::get_if<double>(value); break;
        default: out.text[i] = *std::get_if<std::string>(value);
        }
    }
    return true;
}

} // namespace

bool RowColumns::load(std::size_t column, Vector &out) {
    return collect(count_, [&](std::size_t i) { return &rows_[i][column]; }, out);
}

bool JoinedColumns::load(std::size_t column, Vector &out) {
    const bool left = column < left_width_;
    const auto &side = left ? left_ : right_;
    const auto inner = left ? column : column - left_width_;
    const auto &places = *side.places;
    if (side.batch != nullptr) {
        const auto *from = side.batch->column(inner);
        if (from == nullptr) return false;
        gather(*from, places, out);
        return true;
    }
    return collect(places.size(), [&](std::size_t i) { return places[i] == none ? nullptr : &(*side.rows)[places[i]][inner]; }, out);
}

Value JoinedColumns::at(std::size_t column, std::size_t row) {
    const bool left = column < left_width_;
    const auto &side = left ? left_ : right_;
    const auto inner = left ? column : column - left_width_;
    const auto place = (*side.places)[row];
    if (place == none) return std::monostate{};
    return side.batch != nullptr ? side.batch->at(inner, place) : (*side.rows)[place][inner];
}

bool OrderedColumns::load(std::size_t column, Vector &out) {
    const auto *from = batch_.column(places_[column]);
    if (from == nullptr) return false;
    out = *from;
    if (!out.owned.empty()) { // Short texts are inside their strings.
        for (std::size_t i = 0; i < out.rows; ++i) {
            if (!out.null(i)) out.text[i] = from->text[i].data() == from->owned[i].data() ? std::string_view(out.owned[i]) : from->text[i];
        }
    }
    return true;
}

void gather(const Vector &from, const std::vector<std::uint32_t> &places, Vector &out) {
    const auto rows = places.size();
    out.start(from.kind, rows);
    out.scale = from.scale;
    if (from.kind == Kind::Null) return;
    for (std::size_t i = 0; i < rows; ++i) {
        if (places[i] == JoinedColumns::none || from.null(places[i])) out.set_null(i);
    }
    const auto copy = [&](const auto &source, auto &to) {
        for (std::size_t i = 0; i < rows; ++i) {
            if (places[i] != JoinedColumns::none) to[i] = source[places[i]];
        }
    };
    switch (from.kind) {
    case Kind::Bool: copy(from.truth, out.truth); break;
    case Kind::Whole:
    case Kind::Decimal: copy(from.whole, out.whole); break;
    case Kind::Real: copy(from.real, out.real); break;
    case Kind::Text: copy(from.text, out.text); break;
    case Kind::Null: break;
    }
}

void filter(const Vector &values, const sql_planner::Filter &filter, Mask &on) {
    const auto keep = [&](const auto &test) {
        for (std::size_t i = 0; i < on.size(); ++i) {
            if (on[i] != 0U && (values.null(i) || !test(i))) on[i] = 0U;
        }
    };
    if (values.kind == Kind::Whole && std::holds_alternative<std::int64_t>(filter.value)) {
        const std::vector<std::int64_t> wanted(values.rows, std::get<std::int64_t>(filter.value));
        Mask good(values.rows);
        if (!compare_all(filter.op, values.whole.data(), wanted.data(), values.rows, good.data())) return;
        loop<AndLoop>(data(on), data(good), on.size(), on.data());
        if (!values.nulls.empty()) loop<AndNotLoop>(data(on), data(values.nulls), on.size(), on.data());
    } else if (values.kind == Kind::Text && std::holds_alternative<std::string>(filter.value)) {
        const std::string_view wanted = std::get<std::string>(filter.value);
        keep([&](std::size_t i) { return sql_planner::compares(values.text[i] <=> wanted, filter.op); });
    } else {
        keep([&](std::size_t i) { return filter(values.at(i)); });
    }
}

// ---- Keys and sums ----

std::uint64_t hash_of(const Value &value) {
    switch (value.index()) {
    case 1: return hash_bool(std::get<bool>(value));
    case 2: return hash_whole(std::get<std::int64_t>(value));
    case 3: return hash_real(std::get<double>(value));
    case 4: return hash_text(std::get<std::string>(value));
    default: return null_hash;
    }
}

bool same_value(const Value &a, const Value &b) {
    if (a.index() == b.index()) {
        const auto *real = std::get_if<double>(&a);
        return real != nullptr ? same_real(*real, std::get<double>(b)) : a == b;
    }
    if (a.index() == 2U && b.index() == 3U) return same_mixed(std::get<std::int64_t>(a), std::get<double>(b));
    return a.index() == 3U && b.index() == 2U && same_mixed(std::get<std::int64_t>(b), std::get<double>(a));
}

bool same_value(const Vector &values, std::size_t row, const Value &b) {
    if (values.null(row)) return b.index() == 0U;
    switch (values.kind) {
    case Kind::Whole:
        if (const auto *whole = std::get_if<std::int64_t>(&b)) return *whole == values.whole[row];
        return b.index() == 3U && same_mixed(values.whole[row], std::get<double>(b));
    case Kind::Text: {
        const auto *text = std::get_if<std::string>(&b);
        return text != nullptr && *text == values.text[row];
    }
    default: return same_value(values.at(row), b);
    }
}

void hash_all(const Vector &values, std::vector<std::uint64_t> &out) {
    out.resize(values.rows);
    switch (values.kind) {
    case Kind::Null: std::fill(out.begin(), out.end(), null_hash); return;
    case Kind::Whole: loop<HashLoop>(values.whole.data(), values.rows, out.data()); break;
    case Kind::Bool:
        for (std::size_t i = 0; i < values.rows; ++i) out[i] = hash_bool(values.truth[i] != 0U);
        break;
    case Kind::Real:
        for (std::size_t i = 0; i < values.rows; ++i) out[i] = hash_real(values.real[i]);
        break;
    case Kind::Text:
        for (std::size_t i = 0; i < values.rows; ++i) out[i] = hash_text(values.text[i]);
        break;
    case Kind::Decimal:
        for (std::size_t i = 0; i < values.rows; ++i) out[i] = hash_of(values.at(i));
        break;
    }
    for (std::size_t i = 0; i < values.nulls.size(); ++i) {
        if (values.nulls[i] != 0U) out[i] = null_hash;
    }
}

void join_all(const std::vector<std::uint64_t> &next, std::vector<std::uint64_t> &so_far) {
    loop<JoinLoop>(next.data(), next.size(), so_far.data());
}

WholeSum sum_whole(const std::int64_t *values, const std::uint8_t *used, std::size_t count) {
    WholeSum out;
    loop<SumLoop>(values, used, count, &out);
    return out;
}

std::uint64_t count_used(const std::uint8_t *used, std::size_t count) {
    std::uint64_t out = 0;
    loop<CountLoop>(used, count, &out);
    return out;
}

void bounds_whole(const std::int64_t *values, const std::uint8_t *used, std::size_t count, std::int64_t &low, std::int64_t &high) {
    loop<BoundsLoop>(values, used, count, &low, &high);
}

void used_rows(const Vector &values, const Mask &on, Mask &used) {
    used.assign(on.begin(), on.end());
    if (values.kind == Kind::Null) std::fill(used.begin(), used.end(), std::uint8_t{0});
    else if (!values.nulls.empty()) loop<AndNotLoop>(data(used), data(values.nulls), used.size(), used.data());
}

void HashTable::add(std::uint64_t hash, std::uint32_t entry) {
    const auto put = [](std::vector<Slot> &slots, const Slot &slot) {
        std::size_t at = slot.hash & (slots.size() - 1U);
        while (slots[at].entry != none) at = (at + 1U) & (slots.size() - 1U);
        slots[at] = slot;
    };
    if (2U * (used_ + 1U) > slots_.size()) {
        std::vector<Slot> larger(std::max<std::size_t>(16U, 2U * slots_.size()));
        for (const auto &slot : slots_) {
            if (slot.entry != none) put(larger, slot);
        }
        slots_ = std::move(larger);
    }
    put(slots_, {hash, entry});
    ++used_;
}

bool to_decimal(const Vector &values, std::uint8_t scale, const std::uint8_t *on, std::vector<std::int64_t> &out) {
    constexpr unsigned precision = 18U;
    out.assign(values.rows, 0);
    if (values.kind == Kind::Null) return true;
    if (values.kind == Kind::Bool || scale > precision) return false;
    const auto limit = static_cast<std::int64_t>(sql_meta::pow10_i128(static_cast<std::uint8_t>(precision - scale)));
    const auto factor = static_cast<std::int64_t>(sql_meta::pow10_i128(scale));
    for (std::size_t i = 0; i < values.rows; ++i) {
        if (on[i] == 0U || values.null(i)) continue;
        if (values.kind == Kind::Whole && scale < precision && values.whole[i] > -limit && values.whole[i] < limit) {
            out[i] = values.whole[i] * factor;
            continue;
        }
        if (values.kind == Kind::Decimal && values.scale == scale && values.whole[i] > -limit * factor && values.whole[i] < limit * factor) {
            out[i] = values.whole[i];
            continue;
        }
        if (values.kind == Kind::Text) {
            // -123.45, with few enough digits
            const auto text = values.text[i];
            const bool negative = !text.empty() && text.front() == '-';
            std::int64_t number = 0;
            std::size_t digits = 0, after = 0;
            bool point = false, plain = text.size() <= precision;
            for (std::size_t c = negative ? 1U : 0U; c < text.size() && plain; ++c) {
                if (text[c] == '.' && !point) {
                    point = true;
                    continue;
                }
                plain = text[c] >= '0' && text[c] <= '9';
                number = number * 10 + (text[c] - '0');
                ++digits;
                after += point ? 1U : 0U;
            }
            if (plain && digits > 0U && after <= scale && digits - after + scale <= precision) {
                for (; after < scale; ++after) number *= 10;
                out[i] = negative ? -number : number;
                continue;
            }
        }
        sql_meta::i128 number = 0;
        if (!sql_meta::parse_decimal(values.at(i), precision, scale, number).ok()) return false;
        out[i] = static_cast<std::int64_t>(number);
    }
    return true;
}

// ---- Program ----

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
        loop<AndLoop>(data(on), data(values->truth), on.size(), on.data());
    } else {
        return false;
    }
    if (!values->nulls.empty()) loop<AndNotLoop>(data(on), data(values->nulls), on.size(), on.data());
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
    loop<ToRealLoop>(values.whole.data(), values.rows, made.data());
    return &made;
}

// Used rows of a result, whose nulls are known
Mask used_of(const Vector &out, const std::uint8_t *on) {
    Mask used(on, on + out.rows);
    if (!out.nulls.empty()) loop<AndNotLoop>(data(used), data(out.nulls), out.rows, used.data());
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
        std::uint64_t wrong = 0;
        if (op == BinaryOp::Add) {
            loop<WholeLoop<BinaryOp::Add>>(a->whole.data(), b->whole.data(), data(used), rows, out.whole.data(), &wrong);
        } else if (op == BinaryOp::Sub) {
            loop<WholeLoop<BinaryOp::Sub>>(a->whole.data(), b->whole.data(), data(used), rows, out.whole.data(), &wrong);
        } else {
            for (std::size_t i = 0; i < rows; ++i) {
                if (used[i] == 0U) continue;
                const auto x = a->whole[i], y = b->whole[i];
                const bool fits = op == BinaryOp::Mul ? framework::checked_mul(x, y, out.whole[i])
                                                      : y != 0 && (op == BinaryOp::Div ? framework::checked_div(x, y, out.whole[i]) : framework::checked_mod(x, y, out.whole[i]));
                if (!fits) return false;
            }
        }
        return wrong == 0U;
    }
    const auto *x = reals(*a, node.left_real), *y = reals(*b, node.right_real);
    if (x == nullptr || y == nullptr) return false;
    out.start(Kind::Real, rows);
    both_nulls(*a, *b, out);
    switch (op) {
    case BinaryOp::Add: loop<RealLoop<BinaryOp::Add>>(x->data(), y->data(), rows, out.real.data()); return true;
    case BinaryOp::Sub: loop<RealLoop<BinaryOp::Sub>>(x->data(), y->data(), rows, out.real.data()); return true;
    case BinaryOp::Mul: loop<RealLoop<BinaryOp::Mul>>(x->data(), y->data(), rows, out.real.data()); return true;
    default: break;
    }
    const auto used = used_of(out, on);
    for (std::size_t i = 0; i < rows; ++i) {
        if (used[i] != 0U && (*y)[i] == 0.0) return false;
    }
    if (op == BinaryOp::Div) {
        loop<RealLoop<BinaryOp::Div>>(x->data(), y->data(), rows, out.real.data());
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
            if (on[i] != 0U) out[i] = holds(op, a.text[i].compare(b.text[i])) ? 1U : 0U;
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
    loop<AndLoop>(data(out.truth), data(below), rows, out.truth.data());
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
