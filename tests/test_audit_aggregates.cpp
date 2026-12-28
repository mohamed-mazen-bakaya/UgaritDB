// ROLLUP, CUBE and GROUPING SETS, the aggregates of statistics, and those that make a list
#include "audit_server.hpp"
#include "dbtest_sql.hpp"

#include <algorithm>
#include <cmath>
#include <functional>

namespace {

using sql::Value;

std::string cell(const Value &value) {
    if (const auto *real = std::get_if<double>(&value)) { // The last digits depend on the order of the rows.
        char text[40];
        (void)std::snprintf(text, sizeof text, "%.9g", *real);
        return text;
    }
    return show(value);
}

std::string lines(const Rows &rows, bool sorted = false) {
    std::vector<std::string> all;
    for (const auto &row : rows) {
        auto &line = all.emplace_back();
        for (const auto &value : row) line += cell(value) + " ";
        line += "\n";
    }
    if (sorted) std::sort(all.begin(), all.end());
    std::string out;
    for (const auto &line : all) out += line;
    return out;
}

void same(Server &s, const std::string &query, const std::string &wanted) {
    const auto got = lines(s.ok(query));
    if (got != wanted) std::cerr << query << "\n" << got << "instead of\n" << wanted;
    CHECK(got == wanted);
}

// Both queries have the same rows, in any order.
void agree(Server &s, const std::string &query, const std::string &other) {
    const auto got = lines(s.ok(query), true), wanted = lines(s.ok(other), true);
    if (got != wanted) std::cerr << query << "\n" << got.substr(0, 1500) << "instead of\n" << wanted.substr(0, 1500);
    CHECK(got == wanted && !got.empty());
}

void statistics(Fixture &) {
    Server s;
    s.ok("CREATE TABLE p (g BIGINT, x DOUBLE, y DOUBLE, n BIGINT, d DECIMAL(10,2))");
    s.ok("INSERT INTO p VALUES (1, 2, 1, 2, '2.00'), (1, 4, 3, 4, '4.00'), (1, 4, 2, 4, '4.00'), (1, 4, 5, 4, '4.00'), (1, 5, 4, 5, '5.00'), (1, 5, 6, 5, '5.00'), (1, 7, 8, 7, '7.00'), (1, 9, 9, 9, '9.00'), "
         "(1, NULL, 3, NULL, NULL), (2, 3, 7, 3, '3.00'), (3, NULL, NULL, NULL, NULL)");
    // Known values: the mean is 5, the sum of squares around it is 32.
    same(s, "SELECT stddev_pop(x), var_pop(x), var_samp(x), stddev_samp(x) FROM p WHERE g = 1", "2 4 4.57142857 2.13808994 \n");
    same(s, "SELECT stddev(n), variance(n), stddev_pop(d), var_pop(d) FROM p WHERE g = 1", "2.13808994 4.57142857 2 4 \n");
    same(s, "SELECT g, stddev(x), stddev_pop(x), var_pop(x) FROM p WHERE g > 1 GROUP BY g ORDER BY g", "2 NULL 0 0 \n3 NULL NULL NULL \n");
    same(s, "SELECT stddev(x), covar_pop(y, x), corr(y, x), median(x) FROM p WHERE g = 9", "NULL NULL NULL NULL \n");
    agree(s, "SELECT covar_pop(y, x), covar_samp(y, x), corr(y, x), regr_slope(y, x), regr_intercept(y, x), regr_r2(y, x) FROM p",
          "SELECT cp, cp * n / (n - 1), cp / sqrt(vx * vy), cp / vx, my - cp / vx * mx, cp * cp / (vx * vy) FROM (SELECT count(*) AS n, avg(x) AS mx, avg(y) AS my, avg(x * y) - avg(x) * avg(y) AS cp, "
          "avg(x * x) - avg(x) * avg(x) AS vx, avg(y * y) - avg(y) * avg(y) AS vy FROM p WHERE x IS NOT NULL AND y IS NOT NULL) q");
    // Large numbers with a small spread keep their digits.
    same(s, "SELECT var_pop(v), var_samp(v) FROM (SELECT 1000000000 + n AS v FROM generate_series(1, 5) AS n) q", "2 2.5 \n");
    same(s, "SELECT stddev_pop(DISTINCT x), var_pop(DISTINCT n) FROM p WHERE g = 1", "2.41660919 5.84 \n");
    same(s, "SELECT median(x), percentile_cont(0.25) WITHIN GROUP (ORDER BY x), percentile_disc(0.5) WITHIN GROUP (ORDER BY x) FROM p WHERE g = 1", "4.5 4 4 \n");
    same(s, "SELECT percentile_cont(0) WITHIN GROUP (ORDER BY x), percentile_cont(1) WITHIN GROUP (ORDER BY x), percentile_cont(0.25) WITHIN GROUP (ORDER BY x DESC) FROM p WHERE g = 1", "2 9 5.5 \n");
    same(s, "SELECT percentile_disc(0.9) WITHIN GROUP (ORDER BY t) FROM (SELECT 'a' AS t UNION ALL SELECT 'b' UNION ALL SELECT 'c') q", "c \n");
    same(s, "SELECT count(*) FILTER (WHERE x > 4), sum(n) FILTER (WHERE y < 4), stddev_pop(x) FILTER (WHERE x < 5) FROM p WHERE g = 1", "4 10 0.866025404 \n");
    same(s, "SELECT bool_and(x > 1), bool_or(x > 8), every(x > 2) FROM p WHERE g = 1", "true true false \n");
    for (const char *wrong : {"SELECT stddev(d, d) FROM p", "SELECT corr(x) FROM p", "SELECT percentile_cont(2) WITHIN GROUP (ORDER BY x) FROM p", "SELECT percentile_cont(0.5) FROM p",
                              "SELECT stddev('text') FROM p", "SELECT percentile_cont(x) WITHIN GROUP (ORDER BY x) FROM p"}) {
        s.refused(wrong, UGARIT_ERR_INVALID_ARG);
    }
}

void fill(Server &s, const std::string &kind, int rows = 6000) {
    s.ok("CREATE " + kind + " TABLE f (id BIGINT PRIMARY KEY, a BIGINT, b TEXT, c BIGINT, v DOUBLE, m DECIMAL(12,2))");
    s.ok("INSERT INTO f SELECT i, CASE WHEN mod(i, 11) = 0 THEN NULL ELSE mod(i, 5) END, concat('b', mod(i, 7)), mod(i * 7919, 13), mod(i * 31, 97) / 4.0, concat(mod(i, 900), '.25') FROM generate_series(1, 6000) AS i WHERE i <= " + std::to_string(rows));
}

const std::string kValues = "count(*), sum(v), avg(v), min(b), max(c), sum(m), count(DISTINCT c), stddev(v), corr(v, c), median(v)";

void against_plain(Server &s) {
    const auto part = [&](const std::string &a, const std::string &b, const std::string &by) {
        return "SELECT " + a + " AS a, " + b + " AS b, " + kValues + " FROM f" + (by.empty() ? "" : " GROUP BY " + by);
    };
    const std::string none = "CAST(NULL AS BIGINT)", text = "CAST(NULL AS TEXT)";
    const auto ab = part("a", "b", "a, b"), a = part("a", text, "a"), b = part(none, "b", "b"), all = part(none, text, "");
    const std::string plus = " UNION ALL ";
    agree(s, "SELECT a, b, " + kValues + " FROM f GROUP BY ROLLUP (a, b)", ab + plus + a + plus + all);
    agree(s, "SELECT a, b, " + kValues + " FROM f GROUP BY a, b WITH ROLLUP", ab + plus + a + plus + all);
    agree(s, "SELECT a, b, " + kValues + " FROM f GROUP BY CUBE (a, b)", ab + plus + a + plus + b + plus + all);
    agree(s, "SELECT a, b, " + kValues + " FROM f GROUP BY GROUPING SETS ((a), (b), (a), ())", a + plus + b + plus + a + plus + all);
    agree(s, "SELECT a, b, " + kValues + " FROM f GROUP BY a, GROUPING SETS ((b), ())", ab + plus + a);
    agree(s, "SELECT a, b, " + kValues + " FROM f GROUP BY ROLLUP ((a, b))", ab + plus + all);
    agree(s, "SELECT mod(id, 3), count(*) FROM f GROUP BY ROLLUP (mod(id, 3))", "SELECT mod(id, 3), count(*) FROM f GROUP BY mod(id, 3) UNION ALL SELECT " + none + ", count(*) FROM f");
}

void sets(Fixture &) {
    Server s;
    s.ok("CREATE TABLE q (a TEXT, b TEXT, n BIGINT)");
    s.ok("INSERT INTO q VALUES ('x', 'k', 1), ('x', 'l', 2), ('y', 'k', 4), (NULL, 'k', 8)");
    same(s, "SELECT a, b, sum(n), grouping(a), grouping(b), grouping(a, b) FROM q GROUP BY CUBE (a, b) ORDER BY grouping(a, b), a NULLS FIRST, b",
         "NULL k 8 0 0 0 \nx k 1 0 0 0 \nx l 2 0 0 0 \ny k 4 0 0 0 \nNULL NULL 8 0 1 1 \nx NULL 3 0 1 1 \ny NULL 4 0 1 1 \nNULL k 13 1 0 2 \nNULL l 2 1 0 2 \nNULL NULL 15 1 1 3 \n");
    same(s, "SELECT CASE WHEN grouping(a) = 1 THEN 'all' ELSE coalesce(a, 'none') END, sum(n) FROM q GROUP BY ROLLUP (a) ORDER BY 2", "x 3 \ny 4 \nnone 8 \nall 15 \n");
    same(s, "SELECT a, sum(n) FROM q GROUP BY ROLLUP (a) HAVING grouping(a) = 1 OR sum(n) > 4 ORDER BY 2", "NULL 8 \nNULL 15 \n");
    // Only the set without a key has a row when there are no rows.
    same(s, "SELECT a, count(*) FROM q WHERE n > 100 GROUP BY ROLLUP (a)", "NULL 0 \n");
    same(s, "SELECT a, count(*) FROM q WHERE n > 100 GROUP BY GROUPING SETS ((a), (b))", "");
    same(s, "SELECT count(*) FROM q GROUP BY ()", "4 \n");
    same(s, "SELECT upper(a), sum(n) FROM q WHERE a IS NOT NULL GROUP BY ROLLUP (a) ORDER BY 2", "X 3 \nY 4 \nNULL 7 \n");
    same(s, "SELECT a, n, rank() OVER (ORDER BY n DESC) FROM (SELECT a, sum(n) AS n FROM q GROUP BY ROLLUP (a)) t ORDER BY 2 DESC", "NULL 15 1 \nNULL 8 2 \ny 4 3 \nx 3 4 \n");
    s.ok("CREATE VIEW totals AS SELECT a, b, sum(n) AS n FROM q GROUP BY ROLLUP (a, b)");
    same(s, "SELECT count(*), sum(n) FROM totals", "8 45 \n");
    s.refused("SELECT grouping(b) FROM q GROUP BY ROLLUP (a)", UGARIT_ERR_INVALID_ARG);
    s.refused("SELECT grouping(a) FROM q", UGARIT_ERR_INVALID_ARG);
    s.refused("SELECT count(*) FROM q GROUP BY CUBE (a, b, n, a || b, a || 'c', a || 'd', a || 'e', a || 'f', a || 'g', a || 'h', a || 'i', a || 'j', a || 'k')", UGARIT_ERR_INVALID_ARG);
    // Names that are no reserved words
    s.ok("CREATE TABLE rollup (cube BIGINT, sets BIGINT)");
    s.ok("INSERT INTO rollup VALUES (1, 2)");
    same(s, "SELECT cube, sets FROM rollup GROUP BY cube, sets", "1 2 \n");
}

void lists(Fixture &) {
    Server s;
    s.ok("CREATE TABLE w (g BIGINT, t TEXT, n BIGINT)");
    s.ok("INSERT INTO w VALUES (1, 'pear', 3), (1, 'apple', 1), (1, NULL, 9), (1, 'fig', 2), (2, 'kiwi', 4), (1, 'fig', 5), (3, NULL, 6)");
    same(s, "SELECT g, string_agg(t, ', ' ORDER BY t) FROM w GROUP BY g ORDER BY g", "1 apple, fig, fig, pear \n2 kiwi \n3 NULL \n");
    same(s, "SELECT string_agg(t, '-' ORDER BY n DESC), string_agg(n, '' ORDER BY n) FROM w WHERE g = 1", "fig-pear-fig-apple 12359 \n");
    same(s, "SELECT listagg(t, '|') WITHIN GROUP (ORDER BY n) FROM w WHERE g = 1", "apple|fig|pear|fig \n");
    same(s, "SELECT string_agg(DISTINCT t, ',' ORDER BY t) FROM w", "apple,fig,kiwi,pear \n");
    same(s, "SELECT json_arrayagg(t ORDER BY n) FROM w WHERE g = 1", "[\"apple\",\"fig\",\"pear\",\"fig\"] \n");
    same(s, "SELECT json_arrayagg(t ORDER BY n NULL ON NULL) FROM w WHERE g = 1", "[\"apple\",\"fig\",\"pear\",\"fig\",null] \n");
    same(s, "SELECT json_objectagg(KEY t VALUE n) FROM w WHERE g = 2", "{\"kiwi\":4} \n");
    same(s, "SELECT string_agg(t, ',' ORDER BY t) FROM w WHERE g = 7", "NULL \n");
    same(s, "SELECT g, string_agg(t, ',' ORDER BY t) FROM w GROUP BY ROLLUP (g) ORDER BY g NULLS LAST", "1 apple,fig,fig,pear \n2 kiwi \n3 NULL \nNULL apple,fig,fig,kiwi,pear \n");
}

void windows(Fixture &) {
    Server s;
    fill(s, "ROW", 60);
    const std::string some = " FROM f";
    for (const std::string function : {"stddev", "stddev_pop", "var_samp", "var_pop"}) {
        agree(s, "SELECT id, " + function + "(v) OVER (PARTITION BY a ORDER BY id)" + some,
              "SELECT x.id, (SELECT " + function + "(y.v) FROM f y WHERE y.id <= x.id AND (y.a = x.a OR (y.a IS NULL AND x.a IS NULL))) FROM f x WHERE x.id <= 60");
        agree(s, "SELECT id, " + function + "(v) OVER (ORDER BY id ROWS BETWEEN 4 PRECEDING AND 1 FOLLOWING)" + some,
              "SELECT x.id, (SELECT " + function + "(y.v) FROM f y WHERE y.id BETWEEN x.id - 4 AND x.id + 1 AND y.id <= 60) FROM f x WHERE x.id <= 60");
    }
    agree(s, "SELECT id, corr(v, c) OVER (ORDER BY id ROWS BETWEEN 9 PRECEDING AND CURRENT ROW)" + some, "SELECT x.id, (SELECT corr(y.v, y.c) FROM f y WHERE y.id BETWEEN x.id - 9 AND x.id) FROM f x WHERE x.id <= 60");
}

void same_as_plain(const std::string &kind) {
    {
        Server s;
        fill(s, kind);
        against_plain(s);
    }
    ugarit::dbms::DatabaseConfig cfg; // Most groups go to files.
    cfg.max_statement_memory_bytes = 700U * 1024U;
    cfg.temp_dir = "/temp";
    Server little(cfg);
    fill(little, kind, 0);
    for (int i = 0; i < 6; ++i) {
        little.ok("INSERT INTO f SELECT i, CASE WHEN mod(i, 11) = 0 THEN NULL ELSE mod(i, 5) END, concat('b', mod(i, 7)), mod(i * 7919, 13), mod(i * 31, 97) / 4.0, '1.25' FROM generate_series(" + std::to_string(i * 1000 + 1) +
                  ", " + std::to_string(i * 1000 + 1000) + ") AS i");
    }
    const auto before = little.db->stats().temp_bytes_written;
    // The rows of the result have to fit in memory too, so only their sums are compared.
    const std::string sums = "SELECT count(*), count(k), count(b), sum(n), sum(v), sum(d), sum(k * n) FROM (", group = "count(*) AS n, sum(v) AS v, stddev(v) AS d FROM f";
    agree(little, sums + "SELECT mod(id, 2000) AS k, b, " + group + " GROUP BY ROLLUP (mod(id, 2000), b)) q",
          sums + "SELECT mod(id, 2000) AS k, b, " + group + " GROUP BY mod(id, 2000), b UNION ALL SELECT mod(id, 2000), CAST(NULL AS TEXT), " + group + " GROUP BY mod(id, 2000) UNION ALL SELECT CAST(NULL AS BIGINT), CAST(NULL AS TEXT), " +
              group + ") q");
    CHECK(little.db->stats().temp_bytes_written > before);
}

void divided(Fixture &) {
    Server s;
    fill(s, "ROW");
    s.ok("CREATE COLUMN TABLE p (id BIGINT PRIMARY KEY, a BIGINT, b TEXT, c BIGINT, v DOUBLE, m DECIMAL(12,2)) PARTITION BY HASH (id) PARTITIONS 5");
    s.ok("INSERT INTO p SELECT * FROM f");
    for (const std::string by : {"", " GROUP BY a", " GROUP BY ROLLUP (a, b)", " GROUP BY CUBE (a, b, c)"}) {
        agree(s, "SELECT " + kValues + " FROM p" + by, "SELECT " + kValues + " FROM f" + by);
        agree(s, "SELECT count(*), string_agg(b, ',' ORDER BY id) FROM p" + by, "SELECT count(*), string_agg(b, ',' ORDER BY id) FROM f" + by);
    }
}

void dbtest(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    agree(s, "SELECT country, city, count(*) FROM sales.customers GROUP BY ROLLUP (country, city)",
          "SELECT country, city, count(*) FROM sales.customers GROUP BY country, city UNION ALL SELECT country, CAST(NULL AS TEXT), count(*) FROM sales.customers GROUP BY country UNION ALL "
          "SELECT CAST(NULL AS TEXT), CAST(NULL AS TEXT), count(*) FROM sales.customers");
    agree(s, "SELECT d.name, stddev_pop(e.salary) FROM hr.employees e JOIN hr.departments d ON d.id = e.department_id GROUP BY d.name",
          "SELECT d.name, sqrt(avg(CAST(e.salary AS DOUBLE) * CAST(e.salary AS DOUBLE)) - avg(e.salary) * avg(e.salary)) FROM hr.employees e JOIN hr.departments d ON d.id = e.department_id GROUP BY d.name");
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"statistics", statistics}, {"sets", sets}, {"lists", lists}, {"windows", windows},
                                 {"same_rows", [](Fixture &) { same_as_plain("ROW"); }}, {"same_columns", [](Fixture &) { same_as_plain("COLUMN"); }},
                                 {"divided", divided}, {"dbtest", dbtest}});
}
