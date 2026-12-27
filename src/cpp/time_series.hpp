#pragma once

// Times, spans of time, and functions for rows that come one after the other in time.
// A DATE or TIMESTAMP is a text such as 2026-05-01 or 2026-05-01 13:45:00.25.

#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/status.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms::times {

// Months have different lengths, so they are counted apart from the rest.
struct Interval {
    std::int64_t months = 0;
    std::int64_t micros = 0;

    [[nodiscard]] Interval operator-() const { return {-months, -micros}; }
};

struct Moment {
    std::int64_t micros = 0; // Since 1970
    bool only_date = false;
};

// Such as '15 minutes', '1 day 12 hours' or '-3 months'
[[nodiscard]] framework::Status parse_interval(std::string_view text, Interval &out);
[[nodiscard]] std::optional<Moment> parse_moment(std::string_view text);
[[nodiscard]] std::string to_text(const Moment &moment);
// None outside of the years 1 to 9999. The 31st of a month becomes the last day of a shorter one.
[[nodiscard]] std::optional<std::int64_t> add(std::int64_t micros, const Interval &interval);
[[nodiscard]] Moment now();

// ---- Functions of SQL ----

// TIME_BUCKET(width, time[, origin]), DATE_ADD(time, interval) and EPOCH_SECONDS(time)
[[nodiscard]] bool is_function(std::string_view name);
[[nodiscard]] framework::ColumnType type_of(std::string_view name, framework::ColumnType first_argument);
[[nodiscard]] framework::Status call(std::string_view name, const std::vector<sql::Value> &args, sql::Value &out);

// GENERATE_SERIES(start, end[, step]) with numbers or times. Any NULL gives no rows.
using Visit = std::function<framework::Status(std::vector<sql::Value> &&row, bool &done)>;
[[nodiscard]] framework::Status series(const std::vector<sql::Value> &args, bool of_times, const Visit &visit);

// ---- Windows ----

// The rows from first on and before second that belong to each row. Both only grow.
using Frames = std::vector<std::pair<std::size_t, std::size_t>>;

// keys: the values of ORDER BY, already sorted. scale: of a DECIMAL key, which is then a whole number.
[[nodiscard]] framework::Status frames_of(const sql::WindowSpec &window, const std::vector<std::vector<sql::Value>> &keys,
                                          std::optional<std::uint8_t> scale, Frames &out);
// COUNT, SUM, AVG, MIN or MAX of the values in each frame, without reading all of them again. scale: of DECIMAL values.
using Compare = std::function<int(const sql::Value &a, const sql::Value &b)>;
[[nodiscard]] framework::Status aggregate(sql::AggregateFunc function, bool all_rows, const std::vector<sql::Value> &values,
                                          std::optional<std::uint8_t> scale, const Frames &frames, const Compare &compare, std::vector<sql::Value> &out);
// Puts numbers on the line between the known neighbours where there is none.
[[nodiscard]] framework::Status interpolate(const std::vector<sql::Value> &values, const std::vector<std::vector<sql::Value>> &keys, std::vector<sql::Value> &out);

} // namespace ugarit::dbms::times
