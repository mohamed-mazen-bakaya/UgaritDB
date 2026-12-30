// Time series: buckets of time, rows for gaps, windows that move, and partitions that get too old
#include "audit_server.hpp"
#include "dbtest_sql.hpp"

#include <chrono>
#include <cmath>
#include <functional>
#include <random>
#include <thread>

namespace {

using sql::Value;

void is(Server &s, const std::string &expression, const Value &value) {
    const auto rows = s.ok("SELECT " + expression);
    if (rows != Rows{{value}}) std::cerr << expression << " -> " << show(rows.at(0).at(0)) << "\n";
    CHECK((rows == Rows{{value}}));
}

std::string lines(const Rows &rows) {
    std::string out;
    for (const auto &row : rows) {
        for (const auto &value : row) out += show(value) + " ";
        out += "\n";
    }
    return out;
}

void same(Server &s, const std::string &query, const std::string &wanted) {
    const auto got = lines(s.ok(query));
    if (got != wanted) std::cerr << query << "\n" << got << "instead of\n" << wanted;
    CHECK(got == wanted);
}

void functions(Fixture &) {
    Server s;
    const auto text = [](const char *value) { return Value{std::string(value)}; };
    const Value null{std::monostate{}};
    is(s, "time_bucket('1 hour', '2026-05-01 13:45:10.5')", text("2026-05-01 13:00:00"));
    is(s, "time_bucket('15 minutes', '2026-05-01T13:45:00')", text("2026-05-01 13:45:00"));
    is(s, "time_bucket('250 milliseconds', '2026-05-01 13:45:00.99')", text("2026-05-01 13:45:00.75"));
    is(s, "time_bucket('1 week', '2026-05-01')", text("2026-04-27")); // A Monday
    is(s, "time_bucket('1 day', '1969-12-31 23:59:59')", text("1969-12-31 00:00:00"));
    is(s, "time_bucket('7 hours', '1999-01-01')", text("1998-12-31 19:00:00"));
    is(s, "time_bucket('1 month', '2026-05-31')", text("2026-05-01"));
    is(s, "time_bucket('1 quarter', '2026-06-30 10:00:00')", text("2026-04-01 00:00:00"));
    is(s, "time_bucket('10 years', '1987-06-30')", text("1980-01-01"));
    is(s, "time_bucket('1 month', '2026-05-09', '2026-01-10')", text("2026-04-10"));
    is(s, "time_bucket('1 month', '2026-02-28', '2026-01-31')", text("2026-02-28"));
    is(s, "time_bucket('1 hour', '2026-05-01 13:20:00', '2000-01-01 00:30:00')", text("2026-05-01 12:30:00"));
    is(s, "time_bucket(10, -1)", Value{std::int64_t{-10}});
    is(s, "time_bucket(10, 25, 3)", Value{std::int64_t{23}});
    is(s, "time_bucket('1 hour', NULL)", null);
    is(s, "date_add('2026-01-31', '1 month')", text("2026-02-28"));
    is(s, "date_add('2028-02-29', '-1 year')", text("2027-02-28"));
    is(s, "date_add('2026-01-31', '1 day 12 hours')", text("2026-02-01 12:00:00"));
    is(s, "date_add('2026-01-01 00:00:00', '-1 microsecond')", text("2025-12-31 23:59:59.999999"));
    is(s, "epoch_seconds('1970-01-02')", Value{std::int64_t{86400}});
    is(s, "epoch_seconds('1969-12-31 23:59:59.5')", Value{std::int64_t{-1}});
    is(s, "epoch_seconds() > 1700000000", Value{true});
    for (const char *wrong : {"time_bucket('0 hours', '2026-05-01')", "time_bucket('-1 hour', '2026-05-01')", "time_bucket('1 month 1 day', '2026-05-01')", "time_bucket('1 hour', 'today')",
                              "time_bucket('hour', '2026-05-01')", "time_bucket('1 parsec', '2026-05-01')", "time_bucket(0, 5)", "time_bucket('1 hour')", "date_add('9999-12-31', '1 day')",
                              "date_add('0001-01-01', '-1 day')", "date_add('2026-02-30', '1 day')", "date_add('2026-01-01', '9223372036854775807 years')", "date_add('2026-01-01', '')",
                              "time_bucket(10, -9223372036854775807)", "date_add('2026-01-01', 5)"}) {
        s.refused("SELECT " + std::string(wrong), UGARIT_ERR_INVALID_ARG);
    }
}

void series(Fixture &) {
    Server s;
    same(s, "SELECT * FROM generate_series(1, 7, 3)", "1 \n4 \n7 \n");
    same(s, "SELECT n FROM generate_series(3, 1, -1) AS n", "3 \n2 \n1 \n");
    same(s, "SELECT g.t FROM generate_series('2026-01-31', '2026-04-30', '1 month') AS g(t)", "2026-01-31 \n2026-02-28 \n2026-03-31 \n2026-04-30 \n");
    same(s, "SELECT t FROM generate_series('2026-01-01', '2026-01-02', '12 hours') AS t", "2026-01-01 00:00:00 \n2026-01-01 12:00:00 \n2026-01-02 00:00:00 \n");
    same(s, "SELECT count(*) FROM generate_series(5, 1)", "0 \n");
    same(s, "SELECT count(*) FROM generate_series(1, NULL)", "0 \n");
    same(s, "SELECT count(*), sum(n) FROM generate_series(1, 300000) AS n WHERE n % 2 = 0", "150000 22500150000 \n");
    same(s, "SELECT n FROM generate_series(9223372036854775806, 9223372036854775807) AS n", "9223372036854775806 \n9223372036854775807 \n");
    same(s, "SELECT a.n, b.n FROM generate_series(1, 2) AS a(n), generate_series(1, 2) AS b(n) WHERE a.n < b.n", "1 2 \n");
    s.refused("SELECT * FROM generate_series(1, 5, 0)", UGARIT_ERR_INVALID_ARG);
    s.refused("SELECT * FROM generate_series('2026-01-01', '2026-02-01', '1 month -1 day')", UGARIT_ERR_INVALID_ARG);
    s.refused("SELECT * FROM generate_series(1)", UGARIT_ERR_INVALID_ARG);
    s.refused("SELECT * FROM generate_series(1, 2) AS g(a, b)", UGARIT_ERR_INVALID_ARG);
    s.refused("SELECT * FROM no_function(1, 2)", UGARIT_ERR_NOT_FOUND);

    // A function that reads the tables before it
    s.ok("CREATE ROW TABLE stay (id BIGINT PRIMARY KEY, first_day DATE, last_day DATE, nights BIGINT)");
    s.ok("INSERT INTO stay VALUES (1, '2026-03-01', '2026-03-03', 2), (2, '2026-03-10', '2026-03-10', 1), (3, '2026-03-12', '2026-03-11', 0), (4, NULL, NULL, NULL)");
    const std::string each = " JOIN generate_series(s.first_day, s.last_day, '1 day') AS d(day_of) ON ";
    same(s, "SELECT s.id, d.day_of FROM stay s" + each + "true ORDER BY s.id, d.day_of", "1 2026-03-01 \n1 2026-03-02 \n1 2026-03-03 \n2 2026-03-10 \n");
    same(s, "SELECT s.id, d.day_of FROM stay s LEFT" + each + "d.day_of > '2026-03-01' ORDER BY s.id, d.day_of", "1 2026-03-02 \n1 2026-03-03 \n2 2026-03-10 \n3 NULL \n4 NULL \n");
    same(s, "SELECT s.id, n FROM stay s, generate_series(1, s.nights) AS n WHERE n = s.nights ORDER BY 1", "1 2 \n2 1 \n");
    same(s, "SELECT s.id, (SELECT count(*) FROM generate_series(1, s.nights) AS n) FROM stay s ORDER BY s.id", "1 2 \n2 1 \n3 0 \n4 0 \n");
    same(s, "SELECT n, m, t.id FROM generate_series(1, 2) AS n JOIN generate_series(1, n) AS m ON true JOIN stay t ON t.id = n + m ORDER BY 1, 2", "1 1 2 \n2 1 3 \n2 2 4 \n");
    s.uses("SELECT s.id FROM stay s, generate_series(1, s.nights) AS n", "FOR EACH ROW");
    s.refused("SELECT * FROM stay s RIGHT JOIN generate_series(1, s.nights) AS n ON true", UGARIT_ERR_INVALID_ARG);
    s.refused("SELECT * FROM generate_series(1, s.nights) AS n, stay s", UGARIT_ERR_NOT_FOUND);
    s.refused("SELECT * FROM stay s, generate_series(1, count(s.id)) AS n", UGARIT_ERR_INVALID_ARG);

    // What it reads needs the right to read it.
    s.ok("CREATE SCHEMA other");
    s.ok("CREATE ROW TABLE other.t (id BIGINT PRIMARY KEY)");
    s.ok("INSERT INTO other.t VALUES (2)");
    s.ok("SET search_path TO other, public");
    same(s, "SELECT n FROM t, generate_series(1, t.id) AS n", "1 \n2 \n");
    s.ok("RESET search_path");
    CHECK(s.db->execute_sql(s.admin, "CREATE USER reader", *std::make_unique<sql::QueryResult>(), "ReaderPass-2026!").ok());
    s.ok("CREATE ROLE r_reader");
    s.ok("GRANT r_reader TO reader");
    s.ok("GRANT SELECT (id) ON stay TO r_reader");
    SqlSession reader;
    CHECK(s.db->authenticate("reader", "ReaderPass-2026!", reader).ok());
    sql::QueryResult result;
    CHECK(s.db->execute_sql(reader, "SELECT s.id, n FROM stay s, generate_series(1, s.id) AS n", result).ok());
    CHECK(s.db->execute_sql(reader, "SELECT s.id, n FROM stay s, generate_series(1, s.nights) AS n", result).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(s.db->execute_sql(reader, "SELECT n FROM generate_series(1, (SELECT max(nights) FROM stay)) AS n", result).code == UGARIT_ERR_PERMISSION_DENIED);
}

// One row for each second of a day, and the same by hour
void by_hour(Fixture &) {
    Server s;
    s.ok("CREATE TABLE load (at TIMESTAMP PRIMARY KEY, used BIGINT)");
    s.ok("INSERT INTO load SELECT t, epoch_seconds(t) % 3600 FROM generate_series('2026-05-01 00:00:00', '2026-05-01 23:59:59', '1 second') AS t");
    const auto rows = s.ok("SELECT time_bucket('1 hour', at) AS hour, count(*), sum(used), min(used), max(used), avg(used) FROM load GROUP BY hour ORDER BY hour");
    CHECK(rows.size() == 24U);
    for (std::size_t i = 0; i < rows.size(); ++i) {
        CHECK(rows[i][0] == Value{(i < 10U ? "2026-05-01 0" : "2026-05-01 ") + std::to_string(i) + ":00:00"});
        CHECK(rows[i][1] == Value{std::int64_t{3600}} && rows[i][2] == Value{std::int64_t{3599 * 1800}} && rows[i][3] == Value{std::int64_t{0}} && rows[i][4] == Value{std::int64_t{3599}});
        CHECK(rows[i][5] == Value{1799.5});
    }
    CHECK(s.ok("SELECT time_bucket('1 hour', at), count(*) FROM load GROUP BY 1").size() == 24U);
    s.refused("SELECT time_bucket('1 hour', at), count(*) AS n FROM load GROUP BY n", UGARIT_ERR_INVALID_ARG);
    s.refused("SELECT time_bucket('1 hour', at) FROM load GROUP BY 2", UGARIT_ERR_INVALID_ARG);
    // Hours without a row
    s.ok("DELETE FROM load WHERE at >= '2026-05-01 02:00:00' AND at < '2026-05-01 05:00:00'");
    same(s, "SELECT h, coalesce(n, 0), last_value(n IGNORE NULLS) OVER (ORDER BY h), interpolate(m) OVER (ORDER BY h) FROM "
            "generate_series('2026-05-01 01:00:00', '2026-05-01 05:00:00', '1 hour') AS h LEFT JOIN "
            "(SELECT time_bucket('1 hour', at) AS hour, count(*) AS n, epoch_seconds(min(at)) / 3600 % 24 AS m FROM load GROUP BY hour) x ON x.hour = h ORDER BY h",
         "2026-05-01 01:00:00 3600 3600 1.000000 \n2026-05-01 02:00:00 0 3600 2.000000 \n2026-05-01 03:00:00 0 3600 3.000000 \n"
         "2026-05-01 04:00:00 0 3600 4.000000 \n2026-05-01 05:00:00 3600 3600 5.000000 \n");
}

// Windows against a plain search through all rows
void windows(unsigned seed) {
    Server s;
    std::mt19937 random(seed);
    const auto below = [&](std::int64_t n) { return static_cast<std::int64_t>(random() % static_cast<std::uint64_t>(n)); };
    s.ok("CREATE ROW TABLE w (id BIGINT PRIMARY KEY, p BIGINT, k BIGINT, d DECIMAL(10,2), r DOUBLE, t TIMESTAMP, v BIGINT, m DECIMAL(10,2), f DOUBLE)");
    struct One {
        std::int64_t id, p, k; // The other keys are made from k.
        bool no_key, no_value;
        std::int64_t v;
    };
    std::vector<One> all;
    std::string insert = "INSERT INTO w VALUES ";
    for (std::int64_t id = 0; id < 400; ++id) {
        const One one{id, below(3), below(60) - 20, below(12) == 0, below(5) == 0, below(200) - 100};
        all.push_back(one);
        const auto cents = [](std::int64_t number) { return std::string(number < 0 ? "-" : "") + std::to_string(std::abs(number) / 4) + "." + (std::abs(number) % 4 == 0 ? "00" : std::to_string(std::abs(number) % 4 * 25)); };
        const auto key = one.no_key ? std::string("NULL, NULL, NULL, NULL") : std::to_string(one.k) + ", '" + cents(one.k) + "', " + cents(one.k) + ", date_add('2026-05-01', '" + std::to_string(one.k * 15) + " minutes')";
        const auto value = one.no_value ? std::string("NULL, NULL, NULL") : std::to_string(one.v) + ", '" + cents(one.v) + "', " + cents(one.v);
        insert += (id == 0 ? "(" : ", (") + std::to_string(id) + ", " + std::to_string(one.p) + ", " + key + ", " + value + ")";
    }
    s.ok(insert);
    std::size_t compared = 0;
    for (int round = 0; round < 120; ++round) {
        const auto by = below(4); // k, d, r or t
        const bool rows = below(2) == 0, down = below(2) == 0, parts = below(2) == 0;
        // 0 unbounded preceding, 1 preceding, 2 current, 3 following, 4 unbounded following
        const auto start = below(4), end = std::max(start, 1 + below(4));
        const auto a = below(9), b = below(9);
        const auto distance = [&](std::int64_t n) {
            if (rows || by == 0) return std::to_string(n);
            if (by == 1) return "'" + std::to_string(n / 4) + "." + (n % 4 == 0 ? "00" : std::to_string(n % 4 * 25)) + "'";
            if (by == 2) return std::to_string(static_cast<double>(n) / 4.0);
            return "INTERVAL '" + std::to_string(n * 15) + " minutes'";
        };
        const auto bound = [&](std::int64_t kind, std::int64_t n) {
            static const char *const names[] = {"UNBOUNDED PRECEDING", " PRECEDING", "CURRENT ROW", " FOLLOWING", "UNBOUNDED FOLLOWING"};
            return (kind == 1 || kind == 3 ? distance(n) : "") + names[kind];
        };
        const std::string key = std::string(1, "kdrt"[by]);
        // Rows with the same key have no order among them, so ROWS sorts by id too.
        const auto over = std::string(" OVER (") + (parts ? "PARTITION BY p " : "") + "ORDER BY " + key + (down ? " DESC" : "") + (rows ? ", id" : "") + (rows ? " ROWS" : " RANGE") + " BETWEEN " +
                          bound(start, a) + " AND " + bound(end, b) + ")";
        const auto got = s.ok("SELECT id, count(*)" + over + ", count(v)" + over + ", sum(v)" + over + ", avg(m)" + over + ", min(v)" + over + ", max(m)" + over + ", sum(m)" + over + ", sum(f)" + over +
                              ", first_value(v IGNORE NULLS)" + over + ", last_value(v)" + over + " FROM w ORDER BY id");
        CHECK(got.size() == all.size());
        // NULL is first with ASC here, or last: ask the database.
        static const bool null_first = s.ok("SELECT id FROM w ORDER BY k, id LIMIT 1").at(0).at(0) == Value{std::find_if(all.begin(), all.end(), [](const One &one) { return one.no_key; })->id};
        const bool nulls_down = s.ok("SELECT k FROM w ORDER BY k DESC LIMIT 1").at(0).at(0) == Value{std::monostate{}};
        for (const auto &mine : all) {
            std::vector<One> part;
            for (const auto &one : all) if (!parts || one.p == mine.p) part.push_back(one);
            std::sort(part.begin(), part.end(), [&](const One &x, const One &y) {
                if (x.no_key != y.no_key) return x.no_key == (down ? nulls_down : null_first);
                if (!x.no_key && x.k != y.k) return down ? x.k > y.k : x.k < y.k;
                return x.id < y.id;
            });
            const auto place = static_cast<std::int64_t>(std::find_if(part.begin(), part.end(), [&](const One &one) { return one.id == mine.id; }) - part.begin());
            std::vector<One> inside;
            for (std::int64_t i = 0; i < static_cast<std::int64_t>(part.size()); ++i) {
                const auto &one = part[static_cast<std::size_t>(i)];
                bool good = false;
                if (rows) {
                    const std::int64_t from[] = {0, place - a, place, place + a, 0}, to[] = {0, place - b, place, place + b, 1 << 20};
                    good = i >= from[start] && i <= to[end];
                } else {
                    // The distance from this key, in the direction of the order. Without a key only NULLs are near.
                    const bool same_kind = one.no_key && mine.no_key;
                    const auto far = down ? mine.k - one.k : one.k - mine.k;
                    const bool both = !one.no_key && !mine.no_key;
                    const bool before = !same_kind && !both && i < place, behind = !same_kind && !both && i > place;
                    const std::int64_t from[] = {0, -a, 0, a, 0}, to[] = {0, -b, 0, b, 0};
                    good = (start == 0 || same_kind || behind || (both && far >= from[start])) && (end == 4 || same_kind || before || (both && far <= to[end]));
                }
                if (good) inside.push_back(one);
            }
            std::int64_t count = 0, sum = 0;
            std::optional<std::int64_t> low, high, first;
            for (const auto &one : inside) {
                if (one.no_value) continue;
                ++count, sum += one.v;
                low = std::min(low.value_or(one.v), one.v);
                high = std::max(high.value_or(one.v), one.v);
                if (rows && !first) first = one.v;
            }
            const auto &row = got[static_cast<std::size_t>(mine.id)];
            const auto number = [](const Value &value) {
                if (const auto *d = std::get_if<double>(&value)) return *d;
                if (const auto *i = std::get_if<std::int64_t>(&value)) return static_cast<double>(*i);
                return std::stod(std::get<std::string>(value));
            };
            const auto is_number = [&](std::size_t at, bool known, double wanted) {
                const bool good = known ? !std::holds_alternative<std::monostate>(row[at]) && std::fabs(number(row[at]) - wanted) < 1e-9 : std::holds_alternative<std::monostate>(row[at]);
                if (!good) std::cerr << over << " id " << mine.id << " column " << at << ": " << show(row[at]) << " and " << (known ? std::to_string(wanted) : "NULL") << "\n";
                CHECK(good);
            };
            const bool any = count != 0;
            const auto real = [](std::int64_t n) { return static_cast<double>(n); };
            is_number(1, true, static_cast<double>(inside.size()));
            is_number(2, true, real(count));
            is_number(3, any, real(sum));
            is_number(4, any, any ? real(sum) / 4.0 / real(count) : 0.0);
            is_number(5, any, real(low.value_or(0)));
            is_number(6, any, real(high.value_or(0)) / 4.0);
            is_number(7, any, real(sum) / 4.0);
            is_number(8, any, real(sum) / 4.0);
            if (rows) {
                is_number(9, any, real(first.value_or(0)));
                is_number(10, !inside.empty() && !inside.back().no_value, inside.empty() ? 0.0 : real(inside.back().v));
            }
            compared += inside.size();
        }
    }
    CHECK(compared > 1000000U);
}

void rules(Fixture &) {
    Server s;
    s.ok("CREATE ROW TABLE x (id BIGINT PRIMARY KEY, t TIMESTAMP, v DOUBLE, n BIGINT)");
    s.ok("INSERT INTO x VALUES (1, '2026-01-31 00:00:00', 1.5, 9223372036854775807), (2, '2026-02-28 00:00:00', 2.5, 1), (3, '2026-03-01 00:00:00', NULL, -1), (4, '2026-04-01 00:00:00', 8.5, 5)");
    const auto over = [](const std::string &function, const std::string &frame) { return "SELECT id, " + function + " OVER (ORDER BY t " + frame + ") FROM x ORDER BY id"; };
    same(s, over("sum(v)", "RANGE INTERVAL '1 month' PRECEDING"), "1 1.500000 \n2 4.000000 \n3 2.500000 \n4 8.500000 \n");
    same(s, over("sum(v)", "RANGE BETWEEN '4 weeks' PRECEDING AND CURRENT ROW"), "1 1.500000 \n2 4.000000 \n3 2.500000 \n4 8.500000 \n");
    same(s, over("interpolate(v)", ""), "1 1.500000 \n2 2.500000 \n3 2.687500 \n4 8.500000 \n");
    same(s, over("last_value(v)", ""), "1 1.500000 \n2 2.500000 \n3 NULL \n4 8.500000 \n");
    same(s, over("last_value(v)", "ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING"), "1 8.500000 \n2 8.500000 \n3 8.500000 \n4 8.500000 \n");
    same(s, over("max(t)", "ROWS 1 PRECEDING"), "1 2026-01-31 00:00:00 \n2 2026-02-28 00:00:00 \n3 2026-03-01 00:00:00 \n4 2026-04-01 00:00:00 \n");
    // The sum leaves the range of BIGINT on its way, but no result does.
    same(s, over("sum(n)", "ROWS BETWEEN 1 FOLLOWING AND 2 FOLLOWING"), "1 0 \n2 4 \n3 5 \n4 NULL \n");
    s.refused(over("sum(n)", "ROWS 1 PRECEDING"), UGARIT_ERR_INVALID_ARG);
    for (const char *wrong : {"ROWS -1 PRECEDING", "ROWS 1.5 PRECEDING", "ROWS BETWEEN CURRENT ROW AND 1 PRECEDING", "ROWS UNBOUNDED FOLLOWING", "RANGE 5 PRECEDING", "RANGE '-1 day' PRECEDING", "RANGE 'soon' PRECEDING"}) {
        s.refused(over("sum(v)", wrong), UGARIT_ERR_INVALID_ARG);
    }
    s.refused("SELECT sum(v) OVER (ORDER BY t, id RANGE '1 day' PRECEDING) FROM x", UGARIT_ERR_INVALID_ARG);
    s.refused("SELECT interpolate(v) OVER () FROM x", UGARIT_ERR_INVALID_ARG);
    s.refused("SELECT interpolate(v) FROM x", UGARIT_ERR_NOT_FOUND);
    same(s, "SELECT id, rank() OVER (ORDER BY v), rank() OVER (ORDER BY v NULLS FIRST), rank() OVER (ORDER BY v DESC) FROM x ORDER BY id", "1 1 2 4 \n2 2 3 3 \n3 4 1 1 \n4 3 4 2 \n");
    // Infinity leaves the window again.
    s.ok("CREATE ROW TABLE big (id BIGINT PRIMARY KEY, v DOUBLE)");
    s.ok("INSERT INTO big VALUES (1, 1e308), (2, 1e308), (3, 1.0), (4, 2.0), (5, 3.0)");
    const auto rows = s.ok("SELECT sum(v) OVER (ORDER BY id ROWS 1 PRECEDING) FROM big ORDER BY id");
    CHECK((rows[3][0] == Value{3.0} && rows[4][0] == Value{5.0}));
}

void forecasts(Fixture &) {
    Server s;
    s.ok("CREATE ROW TABLE sold (month DATE PRIMARY KEY, shop TEXT, amount DECIMAL(12,2))");
    // 100 more each month, and 500 more in each December
    for (int i = 0; i < 48; ++i) {
        const auto month = std::to_string(2022 + i / 12) + (i % 12 < 9 ? "-0" : "-") + std::to_string(1 + i % 12) + "-01";
        s.ok("INSERT INTO sold VALUES ('" + month + "', 'a', " + std::to_string(1000 + 100 * i + (i % 12 == 11 ? 500 : 0)) + ".50)");
    }
    const auto query = std::string("(SELECT month, amount FROM sold)");
    const auto year = s.ok("SELECT * FROM FORECAST(" + query + ", 12) ORDER BY at");
    CHECK(year.size() == 12U && year[0][0] == Value{std::string("2026-01-01")} && year[11][0] == Value{std::string("2026-12-01")});
    for (std::size_t h = 0; h < 12U; ++h) {
        const double wanted = 5800.5 + 100.0 * static_cast<double>(h) + (h == 11U ? 500.0 : 0.0), got = std::get<double>(year[h][1]);
        CHECK(std::fabs(got - wanted) < 60.0 && std::get<double>(year[h][2]) <= got && got <= std::get<double>(year[h][3]));
        CHECK(std::get<std::string>(year[h][4]).find("season 12") != std::string::npos);
    }
    // In any order, with expressions, names, WITH, a view, a routine of SQL and parameters
    same(s, "SELECT f.day, ROUND(f.v) FROM FORECAST((SELECT date_add(month, '1 day'), 7 FROM sold ORDER BY amount DESC), 2, 0) AS f (day, v) WHERE f.day > '2026-01-15'", "2026-02-02 7.000000 \n");
    same(s, "WITH w AS (SELECT month AS m, 3 AS n FROM sold) SELECT COUNT(*), MIN(value) FROM FORECAST((SELECT m, n FROM w), 5)", "5 3.000000 \n");
    same(s, "SELECT COUNT(*) FROM FORECAST((WITH w AS (SELECT month, amount FROM sold) SELECT month, amount FROM w), 5, NULL, 80)", "5 \n");
    s.ok("CREATE VIEW soon AS SELECT at, value FROM FORECAST(" + query + ", 3) AS f");
    CHECK(s.ok("SELECT * FROM soon").size() == 3U);
    same(s, "SELECT * FROM information_schema.object_dependencies", "VIEW soon sold \n");
    CHECK(s.ok("SELECT * FROM FORECAST((SELECT month, amount FROM sold WHERE amount < 0), 3)").empty());
    CHECK(s.ok("EXPLAIN SELECT * FROM FORECAST(" + query + ", 3)").size() >= 1U);

    // One forecast for each row of the table before it
    s.ok("CREATE COLUMN TABLE shops (name TEXT, factor BIGINT)");
    s.ok("INSERT INTO shops VALUES ('x', 1), ('y', 10)");
    same(s, "SELECT s.name, f.at, f.value FROM shops s CROSS JOIN FORECAST((SELECT month, s.factor FROM sold), 1) f ORDER BY s.name", "x 2026-01-01 1.000000 \ny 2026-01-01 10.000000 \n");

    // The past, as it would have been forecast
    const auto check = s.ok("SELECT * FROM FORECAST_CHECK(" + query + ", 12) ORDER BY at");
    CHECK(check.size() == 12U && check[0][0] == Value{std::string("2025-01-01")} && check[0][1] == Value{4600.5} && check[0][5] == Value{3400.5});
    CHECK(s.ok("SELECT AVG(ABS(actual - value)) < 0.1 * AVG(ABS(actual - simple)) FROM FORECAST_CHECK(" + query + ", 12)") == (Rows{{Value{true}}}));

    const auto wrong = [&](const std::string &arguments, const std::string &part) {
        sql::QueryResult result;
        const auto text = s.run("SELECT * FROM FORECAST(" + arguments + ")", result).message;
        if (text.find(part) == std::string::npos) std::cerr << arguments << " -> " << text << "\n";
        CHECK(text.find(part) != std::string::npos);
    };
    wrong("(SELECT month FROM sold), 3", "two columns");
    wrong("(SELECT * FROM sold), 3", "two columns");
    wrong("(SELECT month, month FROM sold), 3", "different names");
    wrong(query, "number of steps");
    wrong(query + ", 0", "1 to 10000 steps");
    wrong(query + ", -1", "whole number");
    wrong(query + ", 3, 12, 100", "from 1 to 99.99");
    wrong("(SELECT amount, month FROM sold), 3", "DATE or a TIMESTAMP");
    wrong("(SELECT 1 AS a, 2 AS b), 3", "DATE or a TIMESTAMP");
    wrong("(SELECT month, shop FROM sold), 3", "must be a number, not 'a'");
    wrong("(SELECT month, NULL AS n FROM sold), 3", "is NULL");
    wrong("(SELECT month, amount FROM sold WHERE month <> '2024-05-01'), 3", "none for 2024-05-01");
    wrong("(SELECT month, nothing FROM sold), 3", "nothing");
    CHECK(s.db->close().ok());
}

// The orders of DBTEST go from January 2024 to December 2025.
void dbtest(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    const std::string sold = "(SELECT TIME_BUCKET('1 month', o.ordered) AS month, SUM(i.quantity * i.unit_price) AS amount "
                             "FROM sales.orders o JOIN sales.order_items i ON i.order_id = o.id GROUP BY TIME_BUCKET('1 month', o.ordered))";
    const auto next = s.ok("SELECT at, value, low, high FROM FORECAST(" + sold + ", 3) ORDER BY at");
    const auto known = s.ok("SELECT MIN(amount), MAX(amount) FROM " + sold + " m");
    CHECK(next.size() == 3U && next[0][0] == Value{std::string("2026-01-01")} && next[2][0] == Value{std::string("2026-03-01")});
    for (const auto &row : next) {
        CHECK(std::get<double>(row[1]) > 0.8 * std::stod(show(known[0][0])) && std::get<double>(row[1]) < 1.2 * std::stod(show(known[0][1])));
    }
    CHECK(s.ok("SELECT * FROM FORECAST_CHECK(" + sold + ", 6)").size() == 6U);

    // The rights, masks and row policies of the tables hold in a forecast too.
    const auto sign_in = [&](const std::string &name) {
        SqlSession out;
        sql::QueryResult result;
        CHECK(s.db->execute_sql(s.admin, "CREATE USER " + name, result, "ReaderPass-2026!").ok());
        if (name == "reader") s.ok("GRANT dbtest_reader TO reader");
        CHECK(s.db->authenticate(name, "ReaderPass-2026!", out).ok());
        return out;
    };
    auto reader = sign_in("reader"), stranger = sign_in("stranger");
    const auto as = [&](SqlSession &session, const std::string &query) {
        sql::QueryResult result;
        const auto status = s.db->execute_sql(session, query, result);
        if (!status.ok()) std::cout << status.message << "\n";
        return std::pair{status.code, result.rows.size()};
    };
    CHECK((as(reader, "SELECT * FROM FORECAST(" + sold + ", 3)") == std::pair{ugarit_status_t{UGARIT_OK}, std::size_t{3}}));
    CHECK(as(reader, "SELECT * FROM FORECAST((SELECT hired, salary FROM hr.employees), 3)").first == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(as(stranger, "SELECT * FROM FORECAST(" + sold + ", 3)").first == UGARIT_ERR_PERMISSION_DENIED);
    // A row policy that hides the orders leaves nothing to forecast.
    s.ok("CREATE POLICY nothing ON sales.orders FOR SELECT TO dbtest_reader USING (id < 0)");
    CHECK((as(reader, "SELECT * FROM FORECAST(" + sold + ", 3)") == std::pair{ugarit_status_t{UGARIT_OK}, std::size_t{0}}));
}

void retention(Fixture &) {
    Server s;
    s.ok("CREATE TABLE logs (id BIGINT PRIMARY KEY, at DATE NOT NULL, v BIGINT) PARTITION BY RANGE (at)");
    const auto part = [&](const std::string &name, const std::string &from, const std::string &to) {
        const auto day = [&](const std::string &step) { return show(s.ok("SELECT date_add('" + show(s.ok("SELECT time_bucket('1 day', now())").at(0).at(0)).substr(0, 10) + "', '" + step + "')").at(0).at(0)); };
        s.ok("CREATE TABLE " + name + " PARTITION OF logs FOR VALUES FROM ('" + day(from) + "') TO ('" + day(to) + "')");
        s.ok("INSERT INTO logs VALUES (" + std::to_string(s.ok("SELECT id FROM logs").size() + 1U) + ", '" + day(from) + "', 1)");
    };
    part("oldest", "-90 days", "-60 days");
    part("older", "-60 days", "-20 days");
    part("present", "-20 days", "20 days");
    s.refused("ALTER TABLE logs SET RETENTION 'some days'", UGARIT_ERR_INVALID_ARG);
    s.refused("ALTER TABLE logs SET RETENTION '-5 days'", UGARIT_ERR_INVALID_ARG);
    s.refused("ALTER TABLE logs SET RETENTION ''", UGARIT_ERR_INVALID_ARG);
    s.ok("CREATE TABLE plain (id BIGINT PRIMARY KEY)");
    s.refused("ALTER TABLE plain SET RETENTION '5 days'", UGARIT_ERR_NOT_FOUND);
    s.ok("ALTER TABLE logs SET RETENTION '30 days'");
    CHECK(s.ok("SELECT partition_name FROM information_schema.partitions WHERE table_name = 'logs' AND retention = '30 days'").size() == 3U);
    // Another file system than that of the operating system: nothing happens by itself.
    std::this_thread::sleep_for(std::chrono::milliseconds(400));
    CHECK(s.ok("SELECT * FROM logs").size() == 3U);
    s.cfg.automatic_retention = true;
    s.cfg.retention_interval = std::chrono::milliseconds(20);
    s.restart(false);
    const auto wait = [&](const std::string &query, std::size_t rows) {
        for (int i = 0; i < 400 && s.ok(query).size() != rows; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
        CHECK(s.ok(query).size() == rows);
    };
    wait("SELECT * FROM logs", 2U);
    CHECK(s.db->stats().removed_partitions == 1U && s.db->stats().retention_status == UGARIT_OK);
    CHECK(s.ok("SELECT * FROM information_schema.audit_log WHERE action = 'REMOVE_OLD_PARTITION'").size() == 1U);
    s.ok("ALTER TABLE logs SET RETENTION NULL");
    CHECK(s.ok("SELECT partition_name FROM information_schema.partitions WHERE table_name = 'logs' AND retention IS NULL").size() == 2U);
    s.ok("ALTER TABLE logs SET RETENTION '1 week'");
    wait("SELECT * FROM logs", 1U);
    same(s, "SELECT partition_name FROM information_schema.partitions WHERE table_name = 'logs'", "present \n");
    CHECK(s.db->close().ok());
}

} // namespace

int main(int argc, char **argv) {
    std::map<std::string, std::function<void(Fixture &)>> cases{{"functions", functions}, {"series", series}, {"by_hour", by_hour}, {"rules", rules}, {"forecasts", forecasts}, {"dbtest", dbtest}, {"retention", retention}};
    for (unsigned seed = 1; seed <= 2U; ++seed) cases["windows_" + std::to_string(seed)] = [seed](Fixture &) { windows(seed); };
    return run_case(argc, argv, cases);
}
