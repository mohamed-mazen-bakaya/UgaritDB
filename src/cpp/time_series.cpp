#include "time_series.hpp"

#include "ugarit/framework/checked_arithmetic.hpp"
#include "ugarit/framework/exact_sum.hpp"
#include "sql_table_meta.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cmath>
#include <deque>

namespace ugarit::dbms::times {
namespace {

using framework::ColumnType;
using framework::Status;
using sql::Value;
using sql_meta::i128;

constexpr std::int64_t second = 1'000'000;
constexpr std::int64_t day = 86'400 * second;

Status invalid(std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, std::move(message)); }

std::int64_t days_of(int year, unsigned month, unsigned of_month) {
    using namespace std::chrono;
    return sys_days{std::chrono::year{year} / static_cast<int>(month) / static_cast<int>(of_month)}.time_since_epoch().count();
}

const std::int64_t first_moment = days_of(1, 1, 1) * day;
const std::int64_t last_moment = (days_of(9999, 12, 31) + 1) * day - 1;

// Rounds down, also below 0.
std::int64_t floor_div(std::int64_t a, std::int64_t b) { return a / b - (a % b != 0 && (a < 0) != (b < 0) ? 1 : 0); }

bool is_null(const Value &value) { return std::holds_alternative<std::monostate>(value); }

std::string upper(std::string_view text) {
    std::string out(text);
    for (char &c : out) c = c >= 'a' && c <= 'z' ? static_cast<char>(c - ('a' - 'A')) : c;
    return out;
}

Status read_moment(const Value &value, Moment &out) {
    const auto *text = std::get_if<std::string>(&value);
    const auto moment = text ? parse_moment(*text) : std::nullopt;
    if (!moment) return invalid("A time such as 2026-05-01 or 2026-05-01 13:45:00 is needed" + (text ? ", not '" + text->substr(0, 40) + "'" : std::string{}));
    out = *moment;
    return Status::Ok();
}

Status read_interval(const Value &value, Interval &out) {
    const auto *text = std::get_if<std::string>(&value);
    return text ? parse_interval(*text, out) : invalid("An interval such as '1 hour' is needed");
}

Status too_far() { return invalid("The time is outside of the years 1 to 9999"); }

Status bucket(const std::vector<Value> &args, Value &out) {
    if (const auto *width = std::get_if<std::int64_t>(&args[0])) {
        const auto *number = std::get_if<std::int64_t>(&args[1]);
        const auto *origin = args.size() == 3U ? std::get_if<std::int64_t>(&args[2]) : nullptr;
        if (!number || *width <= 0 || (args.size() == 3U && !origin)) return invalid("TIME_BUCKET with a number takes BIGINT values and a width above 0");
        const i128 from = origin ? *origin : 0;
        const i128 distance = i128{*number} - from;
        const i128 start = from + (distance / *width - (distance % *width < 0 ? 1 : 0)) * *width;
        if (start < i128{framework::bigint_min}) return invalid("The bucket begins below the range of BIGINT");
        out = static_cast<std::int64_t>(start);
        return Status::Ok();
    }
    Interval width;
    Moment moment, origin;
    auto status = read_interval(args[0], width);
    if (status.ok()) status = read_moment(args[1], moment);
    if (!status.ok()) return status;
    if ((width.months != 0) == (width.micros != 0) || width.months < 0 || width.micros < 0) {
        return invalid("The width of TIME_BUCKET is above 0, and has either months and years or shorter units");
    }
    // Weeks begin on Monday, and all other units where a calendar has them.
    origin.micros = days_of(2000, 1, width.months != 0 ? 1U : 3U) * day;
    if (args.size() == 3U) status = read_moment(args[2], origin);
    if (!status.ok()) return status;
    std::int64_t start = 0;
    if (width.months != 0) {
        using namespace std::chrono;
        const auto month_of = [](std::int64_t micros) {
            const year_month_day date{sys_days{days{floor_div(micros, day)}}};
            return static_cast<std::int64_t>(static_cast<int>(date.year())) * 12 + static_cast<std::int64_t>(static_cast<unsigned>(date.month())) - 1;
        };
        auto number = floor_div(month_of(moment.micros) - month_of(origin.micros), width.months);
        for (;; --number) { // An origin in the middle of a month can be one too far.
            const auto at = add(origin.micros, {number * width.months, 0});
            if (!at) return too_far();
            start = *at;
            if (start <= moment.micros) break;
        }
    } else {
        start = origin.micros + floor_div(moment.micros - origin.micros, width.micros) * width.micros;
        if (start < first_moment) return too_far();
    }
    out = to_text({start, moment.only_date && start % day == 0 && width.micros % day == 0});
    return status;
}

} // namespace

Status parse_interval(std::string_view text, Interval &out) {
    struct Unit {
        std::string_view name;
        std::int64_t months, micros;
    };
    static constexpr std::array units{Unit{"microsecond", 0, 1},        Unit{"millisecond", 0, 1000}, Unit{"second", 0, second}, Unit{"minute", 0, 60 * second},
                                      Unit{"hour", 0, 3600 * second},   Unit{"day", 0, day},          Unit{"week", 0, 7 * day},  Unit{"month", 1, 0},
                                      Unit{"quarter", 3, 0},            Unit{"year", 12, 0}};
    const auto wrong = [&] { return invalid("Not an interval such as '15 minutes' or '1 day 12 hours': '" + std::string(text.substr(0, 60)) + "'"); };
    out = {};
    auto rest = text;
    const auto skip = [&] {
        while (rest.starts_with(' ')) rest.remove_prefix(1);
    };
    skip();
    if (rest.empty()) return wrong();
    while (!rest.empty()) {
        std::int64_t number = 0;
        if (rest.starts_with('+')) rest.remove_prefix(1);
        const auto read = std::from_chars(rest.data(), rest.data() + rest.size(), number);
        if (read.ec != std::errc{}) return wrong();
        rest.remove_prefix(static_cast<std::size_t>(read.ptr - rest.data()));
        skip();
        std::string name;
        while (!rest.empty() && ((rest.front() >= 'a' && rest.front() <= 'z') || (rest.front() >= 'A' && rest.front() <= 'Z'))) {
            name += static_cast<char>(rest.front() | 0x20);
            rest.remove_prefix(1);
        }
        const auto unit = std::find_if(units.begin(), units.end(), [&](const Unit &one) { return name == one.name || (name.size() == one.name.size() + 1U && name.starts_with(one.name) && name.back() == 's'); });
        std::int64_t months = 0, micros = 0;
        if (unit == units.end() || !framework::checked_mul(number, unit->months, months) || !framework::checked_mul(number, unit->micros, micros) ||
            !framework::checked_add(out.months, months, out.months) || !framework::checked_add(out.micros, micros, out.micros)) return wrong();
        skip();
    }
    // Longer than all times that there are
    if (std::abs(out.months) > 120'000 || out.micros > last_moment - first_moment || out.micros < first_moment - last_moment) return wrong();
    return Status::Ok();
}

std::optional<Moment> parse_moment(std::string_view text) {
    Value normal;
    const bool only_date = text.size() == 10U;
    const auto status = only_date ? sql_meta::normalize_date(std::string(text), normal) : sql_meta::normalize_timestamp(std::string(text), normal);
    if (!status.ok()) return std::nullopt;
    const auto &date = std::get<std::string>(normal);
    const auto number = [&](std::size_t at, std::size_t digits) {
        int value = 0;
        std::from_chars(date.data() + at, date.data() + at + digits, value);
        return value;
    };
    Moment out{days_of(number(0, 4), static_cast<unsigned>(number(5, 2)), static_cast<unsigned>(number(8, 2))) * day, only_date};
    if (only_date) return out;
    out.micros += (number(11, 2) * 3600 + number(14, 2) * 60 + number(17, 2)) * second;
    std::int64_t unit = second;
    for (std::size_t i = 20; i < date.size(); ++i) out.micros += (date[i] - '0') * (unit /= 10);
    return out;
}

std::string to_text(const Moment &moment) {
    using namespace std::chrono;
    const auto days_since = floor_div(moment.micros, day);
    const year_month_day date{sys_days{days{days_since}}};
    auto rest = moment.micros - days_since * day;
    std::string out;
    const auto put = [&](std::int64_t value, int digits) {
        std::string text = std::to_string(value);
        out.append(static_cast<std::size_t>(digits) - std::min(text.size(), static_cast<std::size_t>(digits)), '0');
        out += text;
    };
    put(static_cast<int>(date.year()), 4);
    out += '-';
    put(static_cast<unsigned>(date.month()), 2);
    out += '-';
    put(static_cast<unsigned>(date.day()), 2);
    if (moment.only_date) return out;
    out += ' ';
    put(rest / (3600 * second), 2);
    out += ':';
    put(rest / (60 * second) % 60, 2);
    out += ':';
    put(rest / second % 60, 2);
    if (rest %= second; rest != 0) {
        out += '.';
        put(rest, 6);
        while (out.back() == '0') out.pop_back();
    }
    return out;
}

std::optional<std::int64_t> add(std::int64_t micros, const Interval &interval) {
    using namespace std::chrono;
    if (interval.months != 0) {
        const auto days_since = floor_div(micros, day);
        const year_month_day date{sys_days{days{days_since}}};
        const auto month = static_cast<std::int64_t>(static_cast<int>(date.year())) * 12 + static_cast<std::int64_t>(static_cast<unsigned>(date.month())) - 1 + interval.months;
        if (month < 12 || month >= 120'000) return std::nullopt;
        const year_month to{year{static_cast<int>(month / 12)}, std::chrono::month{static_cast<unsigned>(month % 12) + 1U}};
        const auto last = static_cast<unsigned>((to / std::chrono::last).day());
        micros = days_of(static_cast<int>(to.year()), static_cast<unsigned>(to.month()), std::min(last, static_cast<unsigned>(date.day()))) * day + (micros - days_since * day);
    }
    std::int64_t out = 0;
    if (!framework::checked_add(micros, interval.micros, out) || out < first_moment || out > last_moment) return std::nullopt;
    return out;
}

Moment now() {
    using namespace std::chrono;
    return {duration_cast<microseconds>(system_clock::now().time_since_epoch()).count(), false};
}

bool is_function(std::string_view name) { return name == "time_bucket" || name == "date_add" || name == "epoch_seconds"; }

ColumnType type_of(std::string_view name, ColumnType first_argument) {
    return name == "epoch_seconds" || (name == "time_bucket" && first_argument == ColumnType::INT64) ? ColumnType::INT64 : ColumnType::TEXT;
}

Status call(std::string_view name, const std::vector<Value> &args, Value &out) {
    out = std::monostate{};
    if (name == "epoch_seconds" && args.empty()) {
        out = floor_div(now().micros, second);
        return Status::Ok();
    }
    const bool good = name == "epoch_seconds" ? args.size() == 1U : name == "date_add" ? args.size() == 2U : args.size() == 2U || args.size() == 3U;
    if (!good) {
        return invalid(upper(name) + (name == "epoch_seconds" ? " takes a time" : name == "date_add" ? " takes a time and an interval" : " takes a width, a time, and optionally where buckets begin"));
    }
    if (std::any_of(args.begin(), args.end(), is_null)) return Status::Ok();
    if (name == "time_bucket") return bucket(args, out);
    Moment moment;
    auto status = read_moment(args[0], moment);
    if (!status.ok()) return status;
    if (name == "epoch_seconds") {
        out = floor_div(moment.micros, second);
        return status;
    }
    Interval interval;
    status = read_interval(args[1], interval);
    if (!status.ok()) return status;
    const auto sum = add(moment.micros, interval);
    if (!sum) return too_far();
    out = to_text({*sum, moment.only_date && *sum % day == 0});
    return status;
}

Status series(const std::vector<Value> &args, bool of_times, const Visit &visit) {
    if (std::any_of(args.begin(), args.end(), is_null)) return Status::Ok();
    bool done = false;
    auto status = Status::Ok();
    if (!of_times) {
        std::array<std::int64_t, 3> n{0, 0, 1};
        for (std::size_t i = 0; i < args.size(); ++i) {
            const auto *number = std::get_if<std::int64_t>(&args[i]);
            if (!number) return invalid("GENERATE_SERIES takes BIGINT values, or two times and an interval as a text in quotes");
            n[i] = *number;
        }
        if (n[2] == 0) return invalid("The step of GENERATE_SERIES must not be 0");
        for (auto at = n[0]; (n[2] > 0 ? at <= n[1] : at >= n[1]) && !done && status.ok();) {
            status = visit({at}, done);
            if (!framework::checked_add(at, n[2], at)) break;
        }
        return status;
    }
    Moment from, to;
    Interval step;
    status = read_moment(args[0], from);
    if (status.ok()) status = read_moment(args[1], to);
    if (status.ok()) status = read_interval(args.size() == 3U ? args[2] : Value{std::string("1 day")}, step);
    if (!status.ok()) return status;
    const bool up = step.months > 0 || step.micros > 0;
    if (up ? step.months < 0 || step.micros < 0 : step.months == 0 && step.micros == 0) return invalid("The step of GENERATE_SERIES must go in one direction");
    const bool only_dates = from.only_date && step.micros % day == 0;
    for (std::int64_t i = 0; !done && status.ok(); ++i) {
        // From the start on, so that a month after the 31st of January does not lose the 31st for good
        Interval far;
        if (!framework::checked_mul(step.months, i, far.months) || !framework::checked_mul(step.micros, i, far.micros) || std::abs(far.months) > 120'000) break;
        const auto at = add(from.micros, far);
        if (!at || (up ? *at > to.micros : *at < to.micros)) break;
        status = visit({to_text({*at, only_dates})}, done);
    }
    return status;
}

// ---- Windows -----------------------------------------------------------

namespace {

// Keys as numbers. Those of a DOUBLE column are real.
struct Keys {
    std::vector<i128> whole;
    std::vector<double> real;
    bool times = false;
    bool only_dates = true;
};

Status read_keys(const std::vector<std::vector<Value>> &keys, std::size_t from, std::size_t to, Keys &out) {
    const bool real = std::any_of(keys.begin() + static_cast<std::ptrdiff_t>(from), keys.begin() + static_cast<std::ptrdiff_t>(to), [](const auto &key) { return std::holds_alternative<double>(key[0]); });
    for (std::size_t i = from; i < to; ++i) {
        const auto &key = keys[i][0];
        if (const auto *number = std::get_if<std::int64_t>(&key)) {
            if (real) out.real.push_back(static_cast<double>(*number));
            else out.whole.push_back(*number);
        } else if (const auto *d = std::get_if<double>(&key)) {
            out.real.push_back(*d);
        } else {
            Moment moment;
            const auto status = read_moment(key, moment);
            if (!status.ok()) return status;
            out.times = true;
            out.whole.push_back(moment.micros);
        }
    }
    return out.times && real ? invalid("The keys of ORDER BY are numbers and times") : Status::Ok();
}

} // namespace

Status frames_of(const sql::WindowSpec &window, const std::vector<std::vector<Value>> &keys, std::optional<std::uint8_t> scale, Frames &out) {
    using Bound = sql::FrameBound::Kind;
    const std::size_t rows = keys.size();
    out.assign(rows, {0U, rows});
    sql::WindowFrame usual; // Up to the rows with the same key
    const auto &frame = window.frame ? *window.frame : usual;
    if (!window.frame && window.order_by.empty()) return Status::Ok();
    const auto clipped = [&](std::size_t row, std::int64_t steps) {
        if (steps < 0) return row - std::min<std::uint64_t>(row, static_cast<std::uint64_t>(-(steps + 1)) + 1U);
        return static_cast<std::size_t>(std::min<std::uint64_t>(rows, row + std::min<std::uint64_t>(static_cast<std::uint64_t>(steps), rows)));
    };
    if (frame.rows) {
        for (std::size_t i = 0; i < rows; ++i) {
            const auto place = [&](const sql::FrameBound &bound, bool end) -> std::size_t {
                if (bound.kind == Bound::UnboundedPreceding) return 0U;
                if (bound.kind == Bound::UnboundedFollowing) return rows;
                std::int64_t steps = 0;
                if (bound.kind != Bound::CurrentRow) steps = std::get<std::int64_t>(bound.distance);
                if (bound.kind == Bound::Preceding) steps = -steps;
                // One behind the last row for an end. Before the first row there is nothing.
                if (end && steps < 0 && static_cast<std::uint64_t>(-steps) > i) return 0U;
                return end ? std::min(rows, clipped(i, steps) + 1U) : clipped(i, steps);
            };
            const auto from = place(frame.start, false);
            out[i] = {from, std::max(from, place(frame.end, true))};
        }
        return Status::Ok();
    }
    // RANGE: rows with the same key belong together, and so do those without one.
    std::vector<std::size_t> first(rows), last(rows);
    for (std::size_t i = 0; i < rows; ++i) first[i] = i != 0U && keys[i - 1U] == keys[i] ? first[i - 1U] : i;
    for (std::size_t i = rows; i-- > 0U;) last[i] = i + 1U != rows && keys[i + 1U] == keys[i] ? last[i + 1U] : i + 1U;
    const auto by_distance = [](const sql::FrameBound &bound) { return bound.kind == Bound::Preceding || bound.kind == Bound::Following; };
    std::size_t from = 0, to = rows;
    Keys known;
    const bool down = !window.order_by.empty() && window.order_by.front().desc;
    if (by_distance(frame.start) || by_distance(frame.end)) {
        if (window.order_by.size() != 1U) return invalid("RANGE with a distance needs one key in ORDER BY");
        while (from < rows && is_null(keys[from][0])) ++from;
        while (to > from && is_null(keys[to - 1U][0])) --to;
        const auto status = read_keys(keys, from, to, known);
        if (!status.ok()) return status;
    }
    // The first row of from to to whose key is not before, or behind, the key of row i and the distance
    const auto search = [&](std::size_t i, const sql::FrameBound &bound, bool end, std::size_t &place) -> Status {
        const bool back = (bound.kind == Bound::Preceding) != down;
        const auto find = [&](const auto &numbers, auto wanted) {
            const auto found = std::partition_point(numbers.begin(), numbers.end(), [&](const auto &number) {
                return down ? (end ? number >= wanted : number > wanted) : (end ? number <= wanted : number < wanted);
            });
            place = from + static_cast<std::size_t>(found - numbers.begin());
        };
        const auto wrong = [] { return invalid("The distance of RANGE is a number of 0 or more, or an interval such as '1 hour' for times"); };
        if (known.times) {
            Interval interval;
            const auto status = read_interval(bound.distance, interval);
            if (!status.ok()) return status;
            if (interval.months < 0 || interval.micros < 0) return wrong();
            const auto wanted = add(static_cast<std::int64_t>(known.whole[i - from]), back ? -interval : interval);
            find(known.whole, wanted ? i128{*wanted} : back ? i128{first_moment} - 1 : i128{last_moment} + 1);
            return status;
        }
        if (known.real.empty() && !std::holds_alternative<double>(bound.distance)) {
            i128 distance = 0;
            if (scale) {
                if (!sql_meta::parse_decimal(bound.distance, 18U, *scale, distance).ok()) return wrong();
            } else if (const auto *number = std::get_if<std::int64_t>(&bound.distance)) distance = *number;
            else return wrong();
            if (distance < 0) return wrong();
            find(known.whole, known.whole[i - from] + (back ? -distance : distance));
            return Status::Ok();
        }
        double distance = 0.0;
        if (const auto *number = std::get_if<std::int64_t>(&bound.distance)) distance = static_cast<double>(*number);
        else if (const auto *d = std::get_if<double>(&bound.distance)) distance = *d;
        else return wrong();
        if (!(distance >= 0.0)) return wrong();
        if (scale) distance *= static_cast<double>(sql_meta::pow10_i128(*scale)); // Such a key counts in units of its last digit.
        if (known.real.empty()) {
            for (const auto number : known.whole) known.real.push_back(static_cast<double>(number));
        }
        const double key = known.real[i - from];
        find(known.real, back ? key - distance : key + distance);
        return Status::Ok();
    };
    for (std::size_t i = 0; i < rows; ++i) {
        const auto place = [&](const sql::FrameBound &bound, bool end, std::size_t &at) -> Status {
            if (bound.kind == Bound::UnboundedPreceding) at = 0U;
            else if (bound.kind == Bound::UnboundedFollowing) at = rows;
            else if (bound.kind == Bound::CurrentRow || i < from || i >= to) at = end ? last[i] : first[i];
            else return search(i, bound, end, at);
            return Status::Ok();
        };
        if (i != 0U && first[i] != i) {
            out[i] = out[i - 1U];
            continue;
        }
        auto status = place(frame.start, false, out[i].first);
        if (status.ok()) status = place(frame.end, true, out[i].second);
        if (!status.ok()) return status;
        out[i].second = std::max(out[i].first, out[i].second);
    }
    return Status::Ok();
}

Status aggregate(sql::AggregateFunc function, bool all_rows, const std::vector<Value> &values, std::optional<std::uint8_t> scale, const Frames &frames,
                 const Compare &compare, std::vector<Value> &out) {
    using sql::AggregateFunc;
    const bool adds = function == AggregateFunc::Sum || function == AggregateFunc::Avg;
    std::vector<i128> decimals(scale ? values.size() : 0U);
    bool real = false;
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (is_null(values[i])) continue;
        if (scale) {
            const auto status = sql_meta::parse_decimal(values[i], 18U, *scale, decimals[i]);
            if (!status.ok()) return status;
        } else if (adds) {
            real = real || std::holds_alternative<double>(values[i]);
            if (!std::holds_alternative<double>(values[i]) && !std::holds_alternative<std::int64_t>(values[i])) return invalid("SUM and AVG need numbers");
        }
    }
    const auto number_at = [&](std::size_t i) {
        const auto *whole = std::get_if<std::int64_t>(&values[i]);
        return whole ? static_cast<double>(*whole) : std::get<double>(values[i]);
    };
    i128 exact = 0;
    framework::ExactSum sum;
    std::int64_t count = 0;
    std::size_t special = 0; // Infinities and NaN cannot be taken away from a sum again.
    std::deque<std::size_t> best; // Places of values, each better than all behind it
    std::size_t from = 0, to = 0;
    const auto enter = [&](std::size_t i, int sign) {
        if (is_null(values[i]) && !all_rows) return;
        count += sign;
        if (!adds) return;
        if (scale) exact += sign * decimals[i];
        else if (!real) exact += sign * i128{std::get<std::int64_t>(values[i])};
        else if (const double number = number_at(i); std::isfinite(number)) sum.add(sign * number);
        else special += static_cast<std::size_t>(sign);
    };
    out.assign(values.size(), std::monostate{});
    for (std::size_t row = 0; row < frames.size(); ++row) {
        const auto [first, last] = frames[row];
        for (; to < last; ++to) {
            enter(to, 1);
            if (adds || function == AggregateFunc::Count || is_null(values[to])) continue;
            const auto worse = [&](std::size_t other) {
                const int order = scale ? (decimals[other] > decimals[to]) - (decimals[other] < decimals[to]) : compare(values[other], values[to]);
                return function == AggregateFunc::Min ? order > 0 : order < 0;
            };
            while (!best.empty() && worse(best.back())) best.pop_back();
            best.push_back(to);
        }
        for (; from < first && from < to; ++from) enter(from, -1);
        while (!best.empty() && best.front() < first) best.pop_front();
        if (function == AggregateFunc::Count) {
            out[row] = count;
        } else if (count == 0) {
            continue;
        } else if (!adds) {
            out[row] = values[best.front()];
        } else if (real) {
            if (!std::isfinite(sum.value())) { // Too large on the way, but not always for what is left
                sum = {};
                for (std::size_t i = first; i < last; ++i) {
                    if (!is_null(values[i]) && std::isfinite(number_at(i))) sum.add(number_at(i));
                }
            }
            double total = sum.value();
            for (std::size_t i = first; special != 0U && i < last; ++i) {
                if (!is_null(values[i]) && !std::isfinite(number_at(i))) total += number_at(i);
            }
            out[row] = function == AggregateFunc::Sum ? total : total / static_cast<double>(count);
        } else if (function == AggregateFunc::Avg) {
            out[row] = static_cast<double>(exact) / (static_cast<double>(scale ? sql_meta::pow10_i128(*scale) : i128{1}) * static_cast<double>(count));
        } else if (scale) {
            out[row] = sql_meta::format_decimal(exact, *scale);
        } else {
            if (exact > i128{framework::bigint_max} || exact < i128{framework::bigint_min}) return invalid("SUM is outside the range of BIGINT");
            out[row] = static_cast<std::int64_t>(exact);
        }
    }
    return Status::Ok();
}

Status interpolate(const std::vector<Value> &values, const std::vector<std::vector<Value>> &keys, std::vector<Value> &out) {
    out.assign(values.size(), std::monostate{});
    std::optional<std::size_t> before;
    const auto number = [](const Value &value, double &to) {
        if (const auto *d = std::get_if<double>(&value)) to = *d;
        else if (const auto *i = std::get_if<std::int64_t>(&value)) to = static_cast<double>(*i);
        else if (const auto *s = std::get_if<std::string>(&value)) { // DECIMAL, or a time
            const auto read = std::from_chars(s->data(), s->data() + s->size(), to);
            if (read.ec == std::errc{} && read.ptr == s->data() + s->size()) return true;
            const auto moment = parse_moment(*s);
            if (!moment) return false;
            to = static_cast<double>(moment->micros);
        } else return false;
        return true;
    };
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (is_null(values[i])) continue;
        double here = 0.0, there = 0.0, end = 0.0, start = 0.0;
        if (!number(values[i], here)) return invalid("INTERPOLATE needs numbers");
        out[i] = here;
        if (before && *before + 1U < i) {
            (void)number(values[*before], there);
            if (!number(keys[*before][0], start) || !number(keys[i][0], end)) return invalid("INTERPOLATE needs numbers or times in ORDER BY");
            for (std::size_t j = *before + 1U; j < i; ++j) {
                double at = 0.0;
                if (!number(keys[j][0], at)) return invalid("INTERPOLATE needs numbers or times in ORDER BY");
                out[j] = end == start ? there : there + (here - there) * ((at - start) / (end - start));
            }
        }
        before = i;
    }
    return Status::Ok();
}

} // namespace ugarit::dbms::times
