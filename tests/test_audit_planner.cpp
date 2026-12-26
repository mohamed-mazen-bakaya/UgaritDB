// The cost of a plan decides how a query runs, and every way gives the same rows.
#include "audit_fixture.hpp"
#include "dbtest_sql.hpp"

#include <algorithm>
#include <cmath>
#include <sstream>

namespace {

using Rows = std::vector<std::vector<sql::Value>>;

struct Line {
    std::string name, detail;
    std::optional<std::int64_t> estimate, actual, read;
};

std::vector<Line> explain(Fixture &f, const std::string &query, const std::string &how = "ANALYZE ") {
    std::vector<Line> out;
    const auto count = [](const std::vector<sql::Value> &row, std::size_t i) -> std::optional<std::int64_t> {
        const auto *number = i < row.size() ? std::get_if<std::int64_t>(&row[i]) : nullptr;
        return number ? std::optional{*number} : std::nullopt;
    };
    for (const auto &row : f.ok("EXPLAIN " + how + query).rows) {
        out.push_back({std::get<std::string>(row[1]), std::get<std::string>(row[2]), count(row, 3), count(row, 4), count(row, 5)});
    }
    return out;
}

std::string text(const std::vector<Line> &lines) {
    std::string out;
    for (const auto &line : lines) {
        if (line.name != "ACTUAL_TIME_US") out += line.name + ": " + line.detail + "\n";
    }
    return out;
}

const Line &uses(const std::vector<Line> &lines, const std::string &name, const std::string &detail) {
    for (const auto &line : lines) {
        if (line.name == name && line.detail.find(detail) != std::string::npos) return line;
    }
    std::cerr << "No " << name << " " << detail << " in\n" << text(lines);
    std::_Exit(EXIT_FAILURE);
}

Rows sorted(Rows rows) {
    std::sort(rows.begin(), rows.end());
    return rows;
}

void same(const Rows &a, const Rows &b, const std::string &query) {
    if (a == b) return;
    std::cerr << "Different rows (" << a.size() << " and " << b.size() << "): " << query << '\n';
    std::_Exit(EXIT_FAILURE);
}

void load_dbtest(Fixture &f) {
    std::istringstream script(kDbtestSql);
    for (std::string line; std::getline(script, line);) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ';')) line.pop_back();
        if (line.empty() || line.starts_with("--")) continue;
        f.ok(line);
    }
}

void analyze_dbtest(Fixture &f) {
    for (const char *table : {"hr.departments", "hr.employees", "sales.customers", "sales.products", "sales.orders", "sales.order_items"}) {
        f.ok(std::string("ANALYZE TABLE ") + table);
    }
}

// Estimates on DBTEST are close to the real numbers.
void estimates(Fixture &f) {
    load_dbtest(f);
    analyze_dbtest(f);
    const std::vector<std::string> queries = {
        "SELECT * FROM sales.customers",
        "SELECT * FROM sales.customers WHERE country = 'Syria'",
        "SELECT * FROM sales.customers WHERE country <> 'Syria'",
        "SELECT * FROM sales.customers WHERE id BETWEEN 20 AND 60",
        "SELECT * FROM sales.customers WHERE id > 150 AND id <= 180",
        "SELECT * FROM sales.customers WHERE country = 'Syria' OR country = 'Germany'",
        "SELECT * FROM sales.customers WHERE country IN ('Syria', 'Germany')",
        "SELECT * FROM sales.products WHERE price > 50",
        "SELECT * FROM sales.products WHERE category LIKE '%a%'",
        "SELECT * FROM sales.orders WHERE ordered >= '2025-01-01'",
        "SELECT * FROM sales.orders WHERE ordered BETWEEN '2024-03-01' AND '2024-05-31' AND customer_id < 100",
        "SELECT * FROM sales.order_items WHERE quantity = 2",
        "SELECT * FROM sales.order_items WHERE order_id < 250",
        "SELECT * FROM sales.orders o JOIN sales.customers c ON c.id = o.customer_id",
        "SELECT * FROM sales.orders o JOIN sales.customers c ON c.id = o.customer_id WHERE c.country = 'Syria'",
        "SELECT * FROM sales.order_items i JOIN sales.orders o ON o.id = i.order_id JOIN sales.customers c ON c.id = o.customer_id "
        "WHERE c.country = 'Germany'",
        "SELECT * FROM sales.order_items i JOIN sales.products p ON p.id = i.product_id WHERE p.id <= 40",
        "SELECT * FROM hr.employees e JOIN hr.departments d ON d.id = e.department_id LEFT JOIN hr.employees m ON m.id = e.manager_id",
        "SELECT country, COUNT(*) FROM sales.customers GROUP BY country",
        "SELECT customer_id, COUNT(*) FROM sales.orders GROUP BY customer_id",
        "SELECT p.category, SUM(i.quantity) FROM sales.order_items i JOIN sales.products p ON p.id = i.product_id GROUP BY p.category",
        "SELECT status, customer_id, COUNT(*) FROM sales.orders WHERE customer_id <= 20 GROUP BY status, customer_id"};
    constexpr double factor = 2.5;
    std::size_t checked = 0;
    for (const auto &query : queries) {
        for (const auto &line : explain(f, query)) {
            if (!line.estimate || !line.actual) continue;
            ++checked;
            const double estimate = static_cast<double>(*line.estimate) + 1.0, actual = static_cast<double>(*line.actual) + 1.0;
            if (std::max(estimate, actual) / std::min(estimate, actual) <= factor) continue;
            std::cerr << query << "\n  " << line.name << " " << line.detail << ": estimated " << *line.estimate << ", found " << *line.actual << '\n';
            CHECK(false);
        }
    }
    CHECK(checked >= queries.size());
}

// One join written in all orders has one plan, and gives the same rows.
void join_order(Fixture &f) {
    load_dbtest(f);
    const std::vector<std::pair<std::string, std::string>> tables = {
        {"sales.order_items", "i"}, {"sales.orders", "o"}, {"sales.customers", "c"}, {"sales.products", "p"}};
    const std::string where = " WHERE o.id = i.order_id AND c.id = o.customer_id AND i.product_id = p.id AND c.city = 'Latakia' AND p.price > 20";
    const std::string columns = "SELECT i.order_id, i.line, c.name, p.name FROM ";
    const auto spelled = [&](const std::vector<std::size_t> &order) {
        std::string from;
        for (const auto n : order) from += (from.empty() ? "" : " CROSS JOIN ") + tables[n].first + " " + tables[n].second;
        return columns + from + where;
    };
    const auto before = sorted(f.ok(spelled({0, 1, 2, 3})).rows);
    CHECK(!before.empty());
    analyze_dbtest(f);
    std::vector<std::size_t> order{0, 1, 2, 3};
    const auto wanted = f.ok(spelled(order)).rows;
    const auto plan = text(explain(f, spelled(order), ""));
    CHECK(plan.find("CARTESIAN") == std::string::npos && plan.find("NESTED") == std::string::npos);
    same(sorted(wanted), before, spelled(order));
    while (std::next_permutation(order.begin(), order.end())) {
        same(f.ok(spelled(order)).rows, wanted, spelled(order));
        if (text(explain(f, spelled(order), "")) != plan) {
            std::cerr << plan << "but for " << spelled(order) << '\n' << text(explain(f, spelled(order), ""));
            CHECK(false);
        }
    }
    // The same with ON, and the columns of * stay in the order of the statement.
    const auto on = f.ok("SELECT * FROM sales.order_items i JOIN sales.orders o ON o.id = i.order_id JOIN sales.customers c "
                         "ON c.id = o.customer_id AND c.city = 'Latakia' JOIN sales.products p ON i.product_id = p.id AND p.price > 20");
    CHECK(on.columns.front().name == "order_id" && on.rows.size() == before.size());
    for (const auto &row : on.rows) CHECK(row[0] == row[on.columns.size() == 0U ? 0U : f.ok("SELECT * FROM sales.order_items LIMIT 1").columns.size()]);
}

// More tables than the exact search takes.
void many_joins(Fixture &f) {
    constexpr int tables = 14;
    for (int t = 0; t < tables; ++t) {
        const std::string name = "t" + std::to_string(t);
        f.ok("CREATE ROW TABLE " + name + " (id BIGINT PRIMARY KEY, next BIGINT NOT NULL)");
        std::string values;
        for (int i = 0; i < 20 + 15 * ((t * 5) % tables); ++i) values += (i ? ", (" : "(") + std::to_string(i) + ", " + std::to_string(i * 7 % 20) + ")";
        f.ok("INSERT INTO " + name + " VALUES " + values);
        f.ok("ANALYZE TABLE " + name);
    }
    const auto spelled = [&](int step) {
        std::string from, where = "t3.id < 5";
        for (int k = 0; k < tables; ++k) from += (k ? " CROSS JOIN t" : "t") + std::to_string(k * step % tables);
        for (int t = 1; t < tables; ++t) where += " AND t" + std::to_string(t) + ".id = t" + std::to_string(t - 1) + ".next";
        return "SELECT t0.id, t13.next FROM " + from + " WHERE " + where;
    };
    const auto rows = sorted(f.ok(spelled(1)).rows);
    const auto plan = text(explain(f, spelled(1), ""));
    CHECK(!rows.empty() && plan.find("CARTESIAN") == std::string::npos);
    for (const int step : {3, 5, 9, 11, 13}) {
        same(sorted(f.ok(spelled(step)).rows), rows, spelled(step));
        CHECK(text(explain(f, spelled(step), "")) == plan);
    }
}

// Other values in a table give another plan after ANALYZE.
void statistics(Fixture &f) {
    f.ok("CREATE ROW TABLE a (id BIGINT PRIMARY KEY, kind BIGINT NOT NULL, v BIGINT)");
    f.ok("CREATE INDEX a_kind ON a (kind)");
    f.ok("CREATE ROW TABLE b (id BIGINT PRIMARY KEY, a_id BIGINT NOT NULL)");
    const auto fill = [&](const std::string &table, int from, int to, const std::function<std::string(int)> &row) {
        for (int i = from; i < to;) {
            std::string values;
            for (int k = 0; k < 200 && i < to; ++k, ++i) values += (values.empty() ? "(" : ", (") + std::to_string(i) + ", " + row(i) + ")";
            f.ok("INSERT INTO " + table + " VALUES " + values);
        }
    };
    fill("a", 0, 1000, [](int i) { return std::to_string(i % 500) + ", " + std::to_string(i); });
    fill("b", 0, 20, [](int i) { return std::to_string(i * 7); });
    f.ok("ANALYZE TABLE a");
    f.ok("ANALYZE TABLE b");
    const std::string select = "SELECT * FROM a WHERE kind = 3";
    CHECK(uses(explain(f, select), "SCAN_ROW", "a").read == 2);
    uses(explain(f, select), "INDEX_LOOKUP", "a_kind (kind)");
    const std::string join = "SELECT a.id, b.id FROM a JOIN b ON b.a_id = a.id";
    const auto small = text(explain(f, join, ""));
    uses(explain(f, join), "SCAN_ROW", "b");
    const auto rows = sorted(f.ok(join).rows);

    // Now nearly all rows have the value, so the index costs more than it saves.
    f.ok("UPDATE a SET kind = 3 WHERE id > 20");
    const auto stale = sorted(f.ok(select).rows);
    f.ok("ANALYZE TABLE a");
    const auto scan = text(explain(f, select, ""));
    CHECK(scan.find("INDEX_LOOKUP") == std::string::npos);
    same(sorted(f.ok(select).rows), stale, select);
    CHECK(stale.size() == 980U);
    fill("b", 20, 3000, [](int i) { return std::to_string(i % 1000); });
    f.ok("DELETE FROM b WHERE id >= 20 AND id < 40");
    f.ok("ANALYZE TABLE b");
    CHECK(text(explain(f, join, "")) != small);
    CHECK(rows.size() == 20U && f.ok(join).rows.size() == 2980U);

    // Statistics of a transaction that is rolled back are gone too.
    f.ok("BEGIN");
    f.ok("UPDATE a SET kind = id WHERE id >= 0");
    f.ok("ANALYZE TABLE a");
    uses(explain(f, select), "INDEX_LOOKUP", "a_kind (kind)");
    f.ok("ROLLBACK");
    CHECK(text(explain(f, select, "")) == scan);
}

// Each method for joins, groups and sorting is chosen somewhere, with the rows of a plain query.
void methods(Fixture &f) {
    for (const std::string kind : {"ROW", "COLUMN"}) {
        const std::string small = kind == "ROW" ? "row" : "column";
        const std::string l = "l_" + small, m = "m_" + small, s = "s_" + small;
        f.ok("CREATE " + kind + " TABLE " + l + " (id BIGINT PRIMARY KEY, k BIGINT, t TEXT)");
        f.ok("CREATE " + kind + " TABLE " + m + " (id BIGINT PRIMARY KEY, k BIGINT, t TEXT)");
        f.ok("CREATE " + kind + " TABLE " + s + " (id BIGINT PRIMARY KEY, k BIGINT, t TEXT)");
        for (const auto &[table, count] : {std::pair{l, 1200}, std::pair{m, 900}, std::pair{s, 6}}) {
            std::string values;
            for (int i = 0; i < count; ++i) {
                values += (i == 0 ? "(" : ", (") + std::to_string(i - 3) + ", " + (i % 11 == 5 ? "NULL" : std::to_string(i * 37 % 100)) + ", 't" +
                          std::to_string(i % 70) + "')";
            }
            f.ok("INSERT INTO " + table + " VALUES " + values);
            f.ok("ANALYZE TABLE " + table);
        }
        // Keys that are calculated cannot use an index, a hash table or an order.
        const auto check = [&](const std::string &query, const std::string &plain, const std::string &name, const std::string &detail) {
            const auto lines = explain(f, query);
            const auto &line = uses(lines, name, detail);
            const auto rows = f.ok(query).rows;
            same(sorted(rows), sorted(f.ok(plain).rows), query);
            CHECK(!rows.empty());
            return line;
        };
        const auto on = [&](const std::string &a, const std::string &join, const std::string &b, const std::string &left, const std::string &right) {
            const std::string select = "SELECT a.id, b.id FROM " + a + " a " + join + " " + b + " b ON ";
            return std::pair{select + "a." + left + " = b." + right, select + "a." + left + " + 0 = b." + right + " + 0"};
        };
        for (const std::string join : {"JOIN", "LEFT JOIN", "RIGHT JOIN", "FULL JOIN"}) {
            const auto [query, plain] = on(l, join, s, "k", "k");
            check(query, plain, "JOIN_" + (join == "JOIN" ? "INNER" : join.substr(0, join.find(' '))), "[HASH");
            CHECK(text(explain(f, plain)).find("[NESTED_LOOP]") != std::string::npos);
        }
        const auto [merge, plain_merge] = on(l, "JOIN", m, "id", "id");
        check(merge, plain_merge, "JOIN_INNER", kind == "ROW" ? "[MERGE]" : "[HASH");
        const auto [lookup, plain_lookup] = on(s, "JOIN", l, "k", "id");
        const auto found = check(lookup, plain_lookup, "JOIN_INNER", "[INDEX_LOOP]");
        CHECK(found.read && *found.read <= 6);
        const auto [outer, plain_outer] = on(s, "LEFT JOIN", l, "k", "id");
        check(outer, plain_outer, "JOIN_LEFT", "[INDEX_LOOP]");
        check("SELECT a.id, b.id FROM " + s + " a CROSS JOIN " + s + " b", "SELECT a.id, b.id FROM " + s + " a JOIN " + s + " b ON 1 = 1",
              "JOIN_CROSS", "[CARTESIAN]");

        check("SELECT k, COUNT(*) FROM " + l + " GROUP BY k", "SELECT k + 0, COUNT(*) FROM " + l + " GROUP BY k + 0", "AGGREGATE", "hash");
        if (kind == "ROW") {
            check("SELECT id, COUNT(*) FROM " + l + " GROUP BY id", "SELECT id + 0, COUNT(*) FROM " + l + " GROUP BY id + 0", "AGGREGATE", "sorted");
        }
        f.ok("CREATE INDEX i_" + l + " ON " + l + " (k)");
        f.ok("CREATE INDEX j_" + l + " ON " + l + " (t)");
        const auto ordered = [&](const std::string &order, const std::string &plain, const std::string &method, const std::string &where = "") {
            const std::string select = "SELECT id, k, t FROM " + l + where + " ORDER BY ";
            uses(explain(f, select + order), "SORT", method);
            same(f.ok(select + order).rows, f.ok(select + plain).rows, select + order);
            return explain(f, select + order);
        };
        ordered("k, id", "k + 0, id", "key(s)");
        ordered("k, id LIMIT 7 OFFSET 3", "k + 0, id LIMIT 7 OFFSET 3", "[TOP N]");
        ordered("k DESC, id LIMIT 7", "k + 0 DESC, id LIMIT 7", "[TOP N]");
        const auto first = ordered("id LIMIT 5", "id + 0 LIMIT 5", "[BY INDEX]");
        CHECK(uses(first, "SCAN_" + kind, l).read == 5);
        ordered("id DESC LIMIT 5 OFFSET 2", "id + 0 DESC LIMIT 5 OFFSET 2", kind == "ROW" ? "[BY INDEX]" : "[TOP N]");
        // Rows with the same key come in the order of the table.
        ordered("k LIMIT 9", "k + 0 LIMIT 9", "[BY INDEX]", " WHERE k > 90");
        ordered("k DESC LIMIT 9", "k + 0 DESC LIMIT 9", "[BY INDEX]", " WHERE k > 90");
    }
}

// Every kind of condition and index gives the rows that a scan finds, and reads fewer.
void index_scans(Fixture &f) {
    for (const std::string kind : {"ROW", "COLUMN"}) {
        const std::string t = kind == "ROW" ? "t_row" : "t_column";
        f.ok("CREATE " + kind + " TABLE " + t + " (id BIGINT PRIMARY KEY, n BIGINT, s TEXT, b BOOLEAN, d DOUBLE, a BIGINT NOT NULL, c TEXT NOT NULL)");
        for (const std::string column : {"n", "s", "b"}) f.ok("CREATE INDEX " + t + "_" + column + " ON " + t + " (" + column + ")");
        f.ok("CREATE INDEX " + t + "_ac ON " + t + " (a, c)");
        f.ok("CREATE INDEX " + t + "_ca ON " + t + " (c, a)");
        const std::vector<std::string> texts = {"", "a", "a/b", "a/", "ab", "a b", "b", "zz", "\xc3\xa4", "A", "%", "a''x"};
        std::uint32_t state = 11;
        const auto random = [&](std::uint32_t limit) {
            state = state * 1664525U + 1013904223U;
            return static_cast<int>((state >> 8U) % limit);
        };
        std::string values;
        for (int i = 0; i < 600; ++i) {
            const auto n = i % 97 == 0 ? std::string("NULL") : i % 50 == 0 ? std::string("-9223372036854775807") : std::to_string(random(400) - 200);
            values += (i == 0 ? "(" : ", (") + std::to_string((i - 300) * 3) + ", " + n + ", " +
                      (i % 41 == 0 ? "NULL" : "'" + texts[static_cast<std::size_t>(random(12))] + "'") + ", " + (random(20) == 0 ? "TRUE" : "FALSE") + ", " +
                      std::to_string(random(10)) + ".5, " + std::to_string(random(12)) + ", '" + texts[static_cast<std::size_t>(random(12))] + "')";
        }
        f.ok("INSERT INTO " + t + " VALUES " + values);
        f.ok("DELETE FROM " + t + " WHERE id % 7 = 0");
        f.ok("UPDATE " + t + " SET n = n + 1, s = 'moved' WHERE id % 11 = 0");
        std::size_t indexed = 0;
        for (int round = 0; round < 2; ++round) {
            for (int i = 0; i < 160; ++i) {
                const auto number = [&](int limit) { return std::to_string(random(static_cast<std::uint32_t>(limit)) - limit / 2); };
                const auto word = [&] { return "'" + texts[static_cast<std::size_t>(random(12))] + "'"; };
                static const char *const ops[] = {"=", "<", "<=", ">", ">=", "<>"};
                const auto op = [&] { return std::string(" ") + ops[random(6)] + " "; };
                std::string where;
                switch (random(8)) {
                case 0: where = "id" + op() + number(1800); break;
                case 1: where = "n BETWEEN " + number(400) + " AND " + number(400); break;
                case 2: where = "s" + op() + word(); break;
                case 3: where = "b = " + std::string(random(2) ? "TRUE" : "FALSE") + " AND n" + op() + number(400); break;
                case 4: where = "a = " + std::to_string(random(12)) + " AND c" + op() + word(); break;
                case 5: where = "c = " + word() + " AND a" + op() + std::to_string(random(12)); break;
                case 6: where = "id > " + number(1800) + " AND id < " + number(1800) + " AND d > 3"; break;
                default: where = "s >= " + word() + " AND s < " + word(); break;
                }
                static const char *const orders[] = {"", " ORDER BY id", " ORDER BY n, id", " ORDER BY id DESC LIMIT 3", " ORDER BY n LIMIT 4",
                                                     " ORDER BY n DESC LIMIT 4 OFFSET 1", " LIMIT 5", " ORDER BY s LIMIT 6"};
                const std::string order = orders[random(8)];
                const std::string query = "SELECT * FROM " + t + " WHERE " + where + order;
                const std::string plain = "SELECT * FROM " + t + " WHERE CASE WHEN " + where + " THEN TRUE ELSE FALSE END" + order;
                const auto lines = explain(f, query);
                same(f.ok(query).rows, f.ok(plain).rows, query + "\n" + text(lines));
                if (text(lines).find("INDEX_LOOKUP") != std::string::npos) ++indexed;
            }
            f.ok("ANALYZE TABLE " + t); // The second round has statistics.
        }
        CHECK(indexed >= 40U);
        const auto one = explain(f, "SELECT * FROM " + t + " WHERE id = 3 AND d >= 0");
        CHECK(uses(one, "SCAN_" + kind, t).read == 1);
        const auto few = explain(f, "SELECT * FROM " + t + " WHERE a = 3 AND c = 'b'");
        uses(few, "INDEX_LOOKUP", "_");
        CHECK(*uses(few, "SCAN_" + kind, t).read < 60);
    }
}

// What a user does not see changes no plan, and EXPLAIN tells nothing about it.
void hidden(Fixture &f) {
    f.ok("CREATE ROW TABLE t (id BIGINT PRIMARY KEY, owner TEXT NOT NULL, salary BIGINT NOT NULL)");
    f.ok("CREATE INDEX t_salary ON t (salary)");
    std::string values;
    for (int i = 0; i < 300; ++i) values += (i ? ", (" : "(") + std::to_string(i) + ", '" + (i % 3 ? "x" : "reader") + "', " + std::to_string(i * 10) + ")";
    f.ok("INSERT INTO t VALUES " + values);
    f.ok("ANALYZE TABLE t");
    sql::QueryResult created;
    CHECK(f.db.execute_sql(f.admin, "CREATE USER reader", created, "ReaderPass-2026!").ok());
    f.ok("CREATE ROLE staff");
    f.ok("GRANT SELECT ON TABLE t TO staff");
    f.ok("GRANT staff TO reader");
    f.ok("CREATE MASKING POLICY m ON t (salary) AS 0");
    SqlSession reader;
    CHECK(f.db.authenticate("reader", "ReaderPass-2026!", reader).ok());
    const auto run = [&](const std::string &query) {
        sql::QueryResult out;
        const auto status = f.db.execute_sql(reader, query, out);
        if (!status.ok()) std::cerr << query << ": " << status.format() << '\n';
        CHECK(status.ok());
        return out.rows;
    };
    const auto has = [](const Rows &rows, const std::string &name) {
        return std::any_of(rows.begin(), rows.end(), [&](const auto &row) { return std::get<std::string>(row[1]) == name; });
    };
    CHECK(run("SELECT id FROM t WHERE salary = 50").empty());
    CHECK(run("SELECT id FROM t WHERE salary = 0").size() == 300U);
    CHECK(!has(run("EXPLAIN SELECT id FROM t WHERE salary = 50"), "INDEX_LOOKUP"));
    CHECK(run("SELECT id FROM t ORDER BY salary DESC, id LIMIT 1") == Rows({{std::int64_t{0}}}));
    CHECK(run("SELECT id FROM t ORDER BY salary DESC LIMIT 1") == Rows({{std::int64_t{0}}}));
    f.ok("CREATE POLICY p ON t FOR SELECT TO staff USING (owner = 'reader')");
    CHECK(run("SELECT id FROM t WHERE id < 10") == Rows({{std::int64_t{0}}, {std::int64_t{3}}, {std::int64_t{6}}, {std::int64_t{9}}}));
    CHECK(run("SELECT id FROM t ORDER BY id LIMIT 2 OFFSET 1") == Rows({{std::int64_t{3}}, {std::int64_t{6}}}));
    CHECK(run("SELECT id FROM t LIMIT 2") == Rows({{std::int64_t{0}}, {std::int64_t{3}}}));
    for (const auto &row : run("EXPLAIN ANALYZE SELECT id FROM t WHERE id > 5")) {
        CHECK(std::get<std::string>(row[1]) != "SCAN_ROW" || (row[4] == sql::Value{} && row[5] == sql::Value{}));
    }
}

// The logical plan says what is calculated. EXPLAIN runs nothing.
void logical(Fixture &f) {
    f.ok("CREATE TABLE t (id BIGINT PRIMARY KEY, v BIGINT)");
    f.ok("CREATE TABLE u (id BIGINT PRIMARY KEY, v BIGINT)");
    f.ok("INSERT INTO t VALUES (1, 0), (2, 5)");
    f.ok("CREATE SEQUENCE q START WITH 5");
    const auto plan = explain(f, "SELECT t.v, COUNT(*) FROM t JOIN u ON u.id = t.id WHERE t.v > 1 + 1 GROUP BY t.v HAVING COUNT(*) > 1 "
                                 "ORDER BY t.v LIMIT 3", "LOGICAL ");
    CHECK(text(plan) == "LIMIT: 3\n  SORT: t.v\n    PROJECT: t.v, count(*)\n      HAVING: count(*) > 1\n        AGGREGATE: by t.v\n"
                        "          FILTER: t.v > 2\n            JOIN_INNER: u.id = t.id\n              SCAN: t\n              SCAN: u\n");
    (void)explain(f, "SELECT nextval('q')", "");
    CHECK(f.number("SELECT nextval('q')") == 5);
    (void)explain(f, "SELECT 1 / v FROM t", "");
    f.refused("EXPLAIN ANALYZE SELECT 1 / v FROM t");
    f.refused("EXPLAIN SELECT nothing FROM t");
    f.refused("SELECT id FROM t WHERE v = 'text'");
    f.refused("SELECT id FROM u WHERE v = 'text'");
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"estimates", estimates}, {"join_order", join_order}, {"many_joins", many_joins}, {"statistics", statistics}, {"methods", methods},
                                 {"index_scans", index_scans}, {"hidden", hidden}, {"logical", logical}});
}
