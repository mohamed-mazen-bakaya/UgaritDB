// Property graphs: DBTEST with WITH RECURSIVE beside it, random graphs with a search of their own, rules and rights
#include "audit_server.hpp"
#include "dbtest_sql.hpp"

#include <chrono>
#include <random>
#include <set>
#include <sstream>

namespace {

std::string lines(const Rows &rows) {
    std::string out;
    for (const auto &row : rows) {
        for (const auto &value : row) out += show(value) + "|";
        out += "\n";
    }
    return out;
}

void same(Server &s, const std::string &query, const std::string &wanted) {
    const auto got = lines(s.ok(query));
    if (got != wanted) std::cerr << query << "\n" << got << "instead of\n" << wanted;
    CHECK(got == wanted);
}

void equal(Server &s, const std::string &one, const std::string &other, std::size_t least = 1) {
    const auto a = s.sorted(one), b = s.sorted(other);
    if (a != b) std::cerr << one << "\n" << lines(a) << "instead of\n" << other << "\n" << lines(b);
    CHECK(a == b);
    CHECK(a.size() >= least);
}

void load_dbtest(Server &s) {
    std::istringstream script(kDbtestSql);
    for (std::string line; std::getline(script, line);) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ';')) line.pop_back();
        if (!line.empty() && !line.starts_with("--")) s.ok(line);
    }
}

void dbtest(Fixture &) {
    Server s;
    load_dbtest(s);
    s.ok("CREATE PROPERTY GRAPH hr.staff_graph VERTEX TABLES (hr.employees LABEL employee PROPERTIES (id, name, salary, active), hr.departments) "
         "EDGE TABLES (hr.employees AS reports_to KEY (id) SOURCE KEY (id) REFERENCES employees (id) DESTINATION KEY (manager_id) REFERENCES employees (id) "
         "PROPERTIES (id, name, salary, hired), hr.employees AS works_in SOURCE KEY (id) REFERENCES employees DESTINATION departments NO PROPERTIES)");

    // All who report to someone, directly or not
    const std::string below = "WITH RECURSIVE t (id, depth) AS (SELECT id, 0 FROM hr.employees WHERE id = 1 UNION ALL "
                              "SELECT e.id, t.depth + 1 FROM hr.employees e JOIN t ON e.manager_id = t.id) SELECT id, depth FROM t";
    const std::string columns = " COLUMNS (e.id, COUNT(r.id) AS depth))";
    equal(s, "SELECT * FROM GRAPH_TABLE (hr.staff_graph MATCH (b IS employee WHERE b.id = 1)<-[r IS reports_to]-{0,100}(e IS employee)" + columns, below, 60);
    equal(s, "SELECT * FROM GRAPH_TABLE (hr.staff_graph MATCH ANY SHORTEST (b IS employee WHERE b.id = 1)<-[r IS reports_to]-*(e)" + columns, below, 60);
    equal(s, "SELECT * FROM GRAPH_TABLE (hr.staff_graph MATCH TRAIL (e)-[r IS reports_to]->*(b IS employee) WHERE b.id = 1" + columns, below, 60);
    equal(s, "SELECT * FROM GRAPH_TABLE (hr.staff_graph MATCH ACYCLIC (e)-[r IS reports_to]->+(b WHERE b.id = 1)" + columns, below + " WHERE depth > 0", 59);
    // The way up, with names
    equal(s, "SELECT * FROM GRAPH_TABLE (hr.staff_graph MATCH p = ANY SHORTEST (e)-[r IS reports_to]->+(b) COLUMNS (e.id, b.name AS above, PATH_LENGTH(p) AS n, "
             "LISTAGG(r.name, ' > ') AS way, SUM(r.salary) AS pay, MIN(r.hired) AS first))",
          "WITH RECURSIVE t (id, above, n, way, pay, first, top) AS (SELECT id, manager_id, 1, name, CAST(salary AS DOUBLE), hired, manager_id FROM hr.employees WHERE manager_id IS NOT NULL UNION ALL "
          "SELECT t.id, m.manager_id, t.n + 1, concat(t.way, ' > ', m.name), t.pay + CAST(m.salary AS DOUBLE), CASE WHEN m.hired < t.first THEN m.hired ELSE t.first END, m.manager_id "
          "FROM t JOIN hr.employees m ON m.id = t.above WHERE m.manager_id IS NOT NULL) SELECT t.id, m.name, n, way, pay, first FROM t JOIN hr.employees m ON m.id = t.above", 59);
    // Single edges, of different tables
    equal(s, "SELECT * FROM GRAPH_TABLE (hr.staff_graph MATCH (d IS departments)<-[IS works_in]-(e IS employee)-[IS reports_to]->(m)-[IS works_in]->(d) "
             "WHERE e.salary > 3000 COLUMNS (d.name, e.name AS employee, m.name AS manager)) g",
          "SELECT d.name, e.name, m.name FROM hr.employees e JOIN hr.employees m ON m.id = e.manager_id JOIN hr.departments d ON d.id = e.department_id AND d.id = m.department_id WHERE e.salary > 3000");
    // With other tables, and in a view
    s.ok("CREATE VIEW hr.levels AS SELECT * FROM GRAPH_TABLE (hr.staff_graph MATCH ANY SHORTEST (b IS employee WHERE b.id = 1)<-[r IS reports_to]-*(e) COLUMNS (e.id, COUNT(r.id) AS depth))");
    equal(s, "SELECT depth, count(*), max(e.salary) FROM hr.levels l JOIN hr.employees e ON e.id = l.id GROUP BY depth",
          "SELECT depth, count(*), max(e.salary) FROM (" + below + ") l JOIN hr.employees e ON e.id = l.id GROUP BY depth", 3);
    equal(s, "SELECT o.id, (SELECT count(*) FROM GRAPH_TABLE (hr.staff_graph MATCH (x)-[IS reports_to]->(b) WHERE b.id = o.id COLUMNS (x.id))) FROM hr.employees o",
          "SELECT o.id, (SELECT count(*) FROM hr.employees x WHERE x.manager_id = o.id) FROM hr.employees o", 60);
    s.uses("SELECT * FROM GRAPH_TABLE (hr.staff_graph MATCH (e IS employee) COLUMNS (e.id))", "graph_table");
    // Changes show at once.
    s.ok("UPDATE hr.employees SET manager_id = 60 WHERE id = 2");
    equal(s, "SELECT * FROM hr.levels", below, 60);
    s.ok("UPDATE hr.employees SET manager_id = 2 WHERE id = 60"); // Two who report to each other
    same(s, "SELECT * FROM GRAPH_TABLE (hr.staff_graph MATCH ANY SHORTEST (a WHERE a.id = 2)-[r IS reports_to]->+(b) COLUMNS (b.id, COUNT(r.id) AS n)) ORDER BY n", "60|1|\n2|2|\n");
    s.restart(true);
    s.ok("SELECT * FROM hr.levels");
}

struct Edge {
    int number, from, to, weight; // Vertices from 0 to 9 are of table p, the others of table q.
};

void random_graphs(Fixture &) {
    std::mt19937 random(20261227);
    for (int round = 0; round < 12; ++round) {
        Server s;
        const int vertices = 14, people = 10, count = 6 + static_cast<int>(random() % 10U);
        s.ok("CREATE ROW TABLE p (a BIGINT, b TEXT, x BIGINT, PRIMARY KEY (a, b))");
        s.ok("CREATE TABLE q (id TEXT PRIMARY KEY, x BIGINT)");
        s.ok("CREATE ROW TABLE pp (n BIGINT PRIMARY KEY, a BIGINT, b TEXT, c BIGINT, d TEXT, w BIGINT)");
        s.ok("CREATE TABLE pq (n BIGINT PRIMARY KEY, a BIGINT, b TEXT, q TEXT, w BIGINT)");
        s.ok("CREATE ROW TABLE qp (n BIGINT PRIMARY KEY, a BIGINT, b TEXT, q TEXT, w BIGINT)");
        for (int v = 0; v < vertices; ++v) {
            const auto x = std::to_string(v);
            s.ok(v < people ? "INSERT INTO p VALUES (" + std::to_string(v / 3) + ", 't" + std::to_string(v % 3) + "', " + x + ")"
                            : "INSERT INTO q VALUES ('q" + x + "', " + x + ")");
        }
        std::vector<Edge> edges;
        const auto person = [](int v) { return std::to_string(v / 3) + ", 't" + std::to_string(v % 3) + "'"; };
        for (int n = 0; n < count; ++n) {
            Edge edge{n, static_cast<int>(random() % 14U), static_cast<int>(random() % 14U), static_cast<int>(random() % 9U)};
            if (edge.from >= people && edge.to >= people) edge.to %= people;
            const auto w = std::to_string(edge.weight);
            if (edge.to >= people) s.ok("INSERT INTO pq VALUES (" + std::to_string(n) + ", " + person(edge.from) + ", 'q" + std::to_string(edge.to) + "', " + w + ")");
            else if (edge.from >= people) s.ok("INSERT INTO qp VALUES (" + std::to_string(n) + ", " + person(edge.to) + ", 'q" + std::to_string(edge.from) + "', " + w + ")");
            else s.ok("INSERT INTO pp VALUES (" + std::to_string(n) + ", " + person(edge.from) + ", " + person(edge.to) + ", " + w + ")");
            edges.push_back(edge);
        }
        // These have no vertex at one end, so they are no edges.
        s.ok("INSERT INTO pp VALUES (100, 0, 't0', 77, 't0', 1), (101, NULL, 't0', 0, 't0', 1)");
        s.ok("CREATE PROPERTY GRAPH g VERTEX TABLES (p LABEL v PROPERTIES (x) LABEL person, q LABEL v PROPERTIES (x)) EDGE TABLES ("
             "pp SOURCE KEY (a, b) REFERENCES p DESTINATION KEY (c, d) REFERENCES p LABEL e PROPERTIES (n, w), "
             "pq SOURCE KEY (a, b) REFERENCES p DESTINATION KEY (q) REFERENCES q LABEL e PROPERTIES (n, w) LABEL out NO PROPERTIES, "
             "qp SOURCE KEY (q) REFERENCES q (id) DESTINATION KEY (a, b) REFERENCES p (a, b) LABEL e PROPERTIES (n, w))");

        // One edge, and two
        for (const int direction : {0, 1, 2}) {
            const std::string left = direction == 0 ? "-[" : "<-[", right = direction == 1 ? "]-" : "]->";
            Rows one, two;
            const auto next = [&](int from, const auto &visit) {
                for (const auto &edge : edges) {
                    if (direction != 1 && edge.from == from) visit(edge, edge.to);
                    if (direction != 0 && edge.to == from && !(direction == 2 && edge.from == edge.to)) visit(edge, edge.from);
                }
            };
            for (int from = 0; from < vertices; ++from) {
                next(from, [&](const Edge &a, int middle) {
                    one.push_back({std::int64_t{from}, std::int64_t{a.number}, std::int64_t{middle}});
                    if (a.weight >= 2 && middle < people) {
                        next(middle, [&](const Edge &b, int to) { two.push_back({std::int64_t{from}, std::int64_t{a.number}, std::int64_t{b.number}, std::int64_t{to}}); });
                    }
                });
            }
            std::sort(one.begin(), one.end());
            std::sort(two.begin(), two.end());
            CHECK(s.sorted("SELECT * FROM GRAPH_TABLE (g MATCH (a IS v)" + left + "e" + right + "(b IS v) COLUMNS (a.x, e.n, b.x AS y))") == one);
            CHECK(s.sorted("SELECT * FROM GRAPH_TABLE (g MATCH (a)" + left + "e WHERE e.w >= 2" + right + "(m IS person), (m)" + left + "f" + right + "(b) COLUMNS (a.x, e.n, f.n AS m, b.x AS y))") == two);
        }

        // Paths of every kind, against a plain search
        for (int query = 0; query < 24; ++query) {
            const int mode = query % 5, direction = static_cast<int>(random() % 3U), heavy = static_cast<int>(random() % 4U), least = static_cast<int>(random() % 4U);
            const int most = mode == 0 ? least + static_cast<int>(random() % 3U) : random() % 2U ? least + static_cast<int>(random() % 4U) : 1000;
            const int first = random() % 3U ? static_cast<int>(random() % 14U) : -1, last = random() % 3U == 0U ? static_cast<int>(random() % 14U) : -1;
            const bool only_people = random() % 4U == 0U;
            using Path = std::vector<int>;
            Rows wanted;
            std::set<std::pair<int, int>> found;
            const auto usable = [&](int v) { return !only_people || v < people; };
            const auto emit = [&](int from, int to, const Path &path) {
                if ((last >= 0 && to != last) || !usable(to)) return;
                std::int64_t sum = 0;
                std::string list;
                for (const int e : path) {
                    sum += edges[static_cast<std::size_t>(e)].weight;
                    list += (list.empty() ? "" : "-") + std::to_string(e);
                }
                wanted.push_back({std::int64_t{from}, std::int64_t{to}, static_cast<std::int64_t>(path.size())});
                if (mode != 1) wanted.back().push_back(path.empty() ? sql::Value{std::monostate{}} : sql::Value{sum});
                if (mode != 1) wanted.back().push_back(path.empty() ? sql::Value{std::monostate{}} : sql::Value{list});
            };
            const std::function<void(int, int, Path &, std::vector<int> &)> walk = [&](int from, int at, Path &path, std::vector<int> &seen) {
                if (static_cast<int>(path.size()) >= least) emit(from, at, path);
                if (static_cast<int>(path.size()) == most) return;
                if (mode == 4 && !path.empty() && at == from) return;
                for (const auto &edge : edges) {
                    if (edge.weight < heavy) continue;
                    for (const bool back : {false, true}) {
                        if (back ? direction == 0 || edge.to != at || (direction == 2 && edge.from == edge.to) : direction == 1 || edge.from != at) continue;
                        const int to = back ? edge.from : edge.to;
                        if (mode == 2 && std::ranges::find(path, edge.number) != path.end()) continue;
                        if (mode == 3 && std::ranges::find(seen, to) != seen.end()) continue;
                        if (mode == 4 && to != from && std::ranges::find(seen, to) != seen.end()) continue;
                        path.push_back(edge.number);
                        seen.push_back(to);
                        walk(from, to, path, seen);
                        path.pop_back();
                        seen.pop_back();
                    }
                }
            };
            for (int from = 0; from < vertices; ++from) {
                if ((first >= 0 && from != first) || !usable(from)) continue;
                Path path;
                std::vector<int> seen{from};
                if (mode != 1) {
                    walk(from, from, path, seen);
                    continue;
                }
                std::set<int> now{from}, done; // The vertices at the end of walks with so many edges
                for (int length = 0; length <= std::min(most, 40); ++length) {
                    for (const int to : now) {
                        if (length >= least && done.insert(to).second) emit(from, to, Path(static_cast<std::size_t>(length), 0));
                    }
                    std::set<int> after;
                    for (const auto &edge : edges) {
                        if (edge.weight < heavy) continue;
                        if (direction != 1 && now.contains(edge.from)) after.insert(edge.to);
                        if (direction != 0 && now.contains(edge.to)) after.insert(edge.from);
                    }
                    now = std::move(after);
                }
            }
            const char *words[] = {"", "ANY SHORTEST ", "TRAIL ", "ACYCLIC ", "SIMPLE "};
            const std::string label = only_people ? " IS person" : "", quantifier = "{" + std::to_string(least) + "," + (most == 1000 ? "" : std::to_string(most)) + "}";
            std::string conditions;
            const auto condition = [&](const char *name, int value) {
                if (value >= 0) conditions += std::string(conditions.empty() ? " WHERE " : " AND ") + name + ".x = " + std::to_string(value);
            };
            condition("a", first);
            condition("b", last);
            const auto sql = "SELECT * FROM GRAPH_TABLE (g MATCH p = " + std::string(words[mode]) + "(a" + label + ")" + (direction == 0 ? "-[" : "<-[") +
                             "e IS e WHERE e.w >= " + std::to_string(heavy) + (direction == 1 ? "]-" : "]->") + quantifier + "(b" + label + ")" + conditions +
                             " COLUMNS (a.x, b.x AS y, PATH_LENGTH(p) AS n" + (mode != 1 ? ", SUM(e.w) AS w, LISTAGG(e.n, '-') AS way))" : "))");
            std::sort(wanted.begin(), wanted.end());
            const auto got = s.sorted(sql);
            if (got != wanted) std::cerr << sql << "\n" << lines(got) << "instead of\n" << lines(wanted);
            CHECK(got == wanted);
        }
    }
}

void rules(Fixture &) {
    Server s;
    s.ok("CREATE SCHEMA x");
    s.ok("CREATE ROW TABLE v (id BIGINT PRIMARY KEY, name TEXT, secret TEXT)");
    s.ok("CREATE ROW TABLE w (id BIGINT PRIMARY KEY, size DOUBLE)");
    s.ok("CREATE ROW TABLE e (id BIGINT PRIMARY KEY, a BIGINT REFERENCES v(id) ON DELETE CASCADE, b BIGINT REFERENCES w(id) ON DELETE CASCADE, t TEXT)");
    s.ok("CREATE ROW TABLE nokey (a BIGINT, b BIGINT)");
    const auto wrong = [&](const std::string &rest, ugarit_status_t code = UGARIT_ERR_INVALID_ARG) { s.refused("CREATE PROPERTY GRAPH g " + rest, code); };
    wrong("VERTEX TABLES (nothing)", UGARIT_ERR_NOT_FOUND);
    wrong("VERTEX TABLES (nokey)");
    wrong("VERTEX TABLES (v, v)");
    wrong("VERTEX TABLES (v KEY (no))", UGARIT_ERR_NOT_FOUND);
    wrong("VERTEX TABLES (v PROPERTIES (no))", UGARIT_ERR_NOT_FOUND);
    wrong("VERTEX TABLES (v LABEL a LABEL a)");
    wrong("VERTEX TABLES (v LABEL a PROPERTIES (id AS n) LABEL b PROPERTIES (name AS n))");
    wrong("VERTEX TABLES (v) EDGE TABLES (e SOURCE v DESTINATION w)", UGARIT_ERR_NOT_FOUND);
    wrong("VERTEX TABLES (v, w) EDGE TABLES (e SOURCE w DESTINATION KEY (a) REFERENCES w (size))");
    wrong("VERTEX TABLES (v, w) EDGE TABLES (e SOURCE KEY (a, b) REFERENCES v DESTINATION w)");
    wrong("VERTEX TABLES (v, w) EDGE TABLES (nokey KEY (a) SOURCE v DESTINATION w)");
    const std::string graph = "PROPERTY GRAPH g VERTEX TABLES (v PROPERTIES ALL COLUMNS EXCEPT (secret), w) EDGE TABLES (e SOURCE v DESTINATION w)";
    s.ok("CREATE " + graph);
    s.refused("CREATE " + graph, UGARIT_ERR_ALREADY_EXISTS);
    s.ok("CREATE OR REPLACE " + graph);
    s.refused("CREATE VIEW g AS SELECT 1", UGARIT_ERR_ALREADY_EXISTS);
    s.refused("CREATE PROPERTY GRAPH v VERTEX TABLES (v)", UGARIT_ERR_ALREADY_EXISTS);
    s.refused("CREATE PROPERTY GRAPH no.g VERTEX TABLES (v)", UGARIT_ERR_NOT_FOUND);
    same(s, "SELECT * FROM information_schema.property_graphs",
         "g|CREATE PROPERTY GRAPH \"g\" VERTEX TABLES (\"v\" AS \"v\" KEY (\"id\") LABEL \"v\" PROPERTIES (\"id\", \"name\"), \"w\" AS \"w\" KEY (\"id\") LABEL \"w\" PROPERTIES (\"id\", \"size\")) "
         "EDGE TABLES (\"e\" AS \"e\" KEY (\"id\") SOURCE KEY (\"a\") REFERENCES \"v\" (\"id\") DESTINATION KEY (\"b\") REFERENCES \"w\" (\"id\") LABEL \"e\" PROPERTIES (\"id\", \"a\", \"b\", \"t\"))|\n");
    same(s, "SELECT * FROM information_schema.object_dependencies WHERE object_type = 'PROPERTY_GRAPH' ORDER BY 3", "PROPERTY_GRAPH|g|e|\nPROPERTY_GRAPH|g|v|\nPROPERTY_GRAPH|g|w|\n");

    s.ok("INSERT INTO v VALUES (1, 'Ann', 'x'), (2, 'Bo', 'y')");
    s.ok("INSERT INTO w VALUES (1, 1.5), (3, 2.5)");
    s.ok("INSERT INTO e VALUES (1, 1, 1, 'one'), (2, 1, 3, 'two'), (3, 2, 3, NULL)");
    const auto query = [](const std::string &rest) { return "SELECT * FROM GRAPH_TABLE (g MATCH " + rest + ") AS q"; };
    // A property that only one of the tables has is NULL for the other one.
    same(s, query("(n) COLUMNS (n.id, n.name, n.size)") + " ORDER BY name, id", "1|Ann|NULL|\n2|Bo|NULL|\n1|NULL|1.500000|\n3|NULL|2.500000|\n");
    same(s, query("(n IS v|w WHERE n.id = 1) COLUMNS (n.id + 1 AS k, upper(n.name) AS u)") + " ORDER BY u", "2|ANN|\n2|NULL|\n");
    same(s, query("(a)->(b)<-(c) WHERE a.id < c.id COLUMNS (a.name, b.size, c.name AS other)"), "Ann|2.500000|Bo|\n");
    same(s, query("(a IS v)-[e]-(b), (c IS w) WHERE c.id = b.id AND e.t LIKE 't%' COLUMNS (a.name, c.size)"), "Ann|2.500000|\n");
    same(s, query("(a IS w)-[e]->(b) COLUMNS (a.id)"), ""); // No such edges
    same(s, query("p = (a IS v)-[f]->(b)<-[e]-{1,1}(c) WHERE a.id = 2 COLUMNS (c.name, PATH_LENGTH(p) AS n, MAX(e.t) AS t, COUNT(e.t) AS k, AVG(e.id) AS m)") + " ORDER BY name",
         "Ann|2|two|1|2.000000|\nBo|2|NULL|0|3.000000|\n");
    same(s, "WITH v AS (SELECT 9 AS id) SELECT v.id, q.id FROM v, GRAPH_TABLE (g MATCH (n IS v WHERE n.id = 2) COLUMNS (n.id)) q", "9|2|\n");
    same(s, "SELECT v.id FROM v WHERE EXISTS (SELECT 1 FROM GRAPH_TABLE (g MATCH (a IS v)->(b) WHERE a.id = v.id AND b.size < 2 COLUMNS (a.id)))", "1|\n");
    for (const char *bad : {"(n) COLUMNS (n.secret)", "(n IS w) COLUMNS (n.name)", "(n IS no) COLUMNS (n.id)", "(n)-[e IS v]->(m) COLUMNS (n.id)"}) s.refused(query(bad), UGARIT_ERR_NOT_FOUND);
    for (const char *bad : {"(n) COLUMNS (n)", "(n) COLUMNS (id)", "(n) COLUMNS (n.id + 1)", "(n)->*(m) COLUMNS (n.id)", "(n)->{3,1}(m) COLUMNS (n.id)", "(n)->{0,5000}(m) COLUMNS (n.id)", "(n)-[e]->{1,2}(m) COLUMNS (e.t)",
                            "(n)-[e]->(m) COLUMNS (COUNT(e.t) AS k)", "(n) COLUMNS (COUNT(*) AS k)", "(n)-[e]->(m)-[e]->(o) COLUMNS (n.id)", "(n)-[n]->(m) COLUMNS (n.id)", "ANY SHORTEST (n)->(m) COLUMNS (n.id)",
                            "(n)-[e WHERE n.id = 1]->{1,2}(m) COLUMNS (n.id)", "(n) WHERE n.id IN (SELECT 1) COLUMNS (n.id)", "p = (n) COLUMNS (PATH_LENGTH(n) AS k)", "(n)-(m COLUMNS (n.id)", "(n)[e](m) COLUMNS (n.id)"}) {
        s.refused(query(bad), UGARIT_ERR_INVALID_ARG);
    }
    s.refused("SELECT * FROM GRAPH_TABLE (no MATCH (n) COLUMNS (n.id))", UGARIT_ERR_NOT_FOUND);

    // Rights are those of the tables.
    sql::QueryResult result;
    CHECK(s.db->execute_sql(s.admin, "CREATE USER reader", result, "ReaderPass-2026!").ok());
    s.ok("CREATE ROLE r");
    s.ok("GRANT r TO reader");
    SqlSession reader;
    CHECK(s.db->authenticate("reader", "ReaderPass-2026!", reader).ok());
    const auto as_reader = [&](const std::string &statement) {
        const auto status = s.db->execute_sql(reader, statement, result);
        return status.ok() ? lines(result.rows) : status.code == UGARIT_ERR_PERMISSION_DENIED ? std::string("denied") : status.format();
    };
    s.ok("GRANT SELECT ON v TO r");
    CHECK(as_reader(query("(n IS v) COLUMNS (n.name)") + " ORDER BY name") == "Ann|\nBo|\n");
    CHECK(as_reader(query("(n IS w) COLUMNS (n.id)")) == "denied");
    CHECK(as_reader(query("(n IS v)-[e]->{1,1}(m) COLUMNS (n.id)")) == "denied");
    CHECK(as_reader("SELECT graph_name FROM information_schema.property_graphs").empty());
    CHECK(as_reader("DROP PROPERTY GRAPH g") == "denied" && as_reader("CREATE PROPERTY GRAPH h VERTEX TABLES (v)") == "denied");
    s.ok("GRANT SELECT ON w TO r");
    s.ok("GRANT SELECT ON e TO r");
    CHECK(as_reader("SELECT graph_name FROM information_schema.property_graphs") == "g|\n");
    CHECK(as_reader(query("(n IS v)-[e]->{1,1}(m) COLUMNS (n.id, m.id AS k)") + " ORDER BY id, k") == "1|1|\n1|3|\n2|3|\n");
    // A vertex that the policy hides is in no path.
    s.ok("CREATE POLICY only ON w USING (id = 1)");
    CHECK(as_reader(query("ANY SHORTEST (n IS v)-[e]-*(m IS v) COLUMNS (n.id, m.id AS k)") + " ORDER BY id, k") == "1|1|\n2|2|\n");
    CHECK(lines(s.ok(query("ANY SHORTEST (n IS v)-[e]-*(m IS v) COLUMNS (n.id, m.id AS k)") + " ORDER BY id, k")) == "1|1|\n1|2|\n2|1|\n2|2|\n");

    // What a graph needs stays.
    s.refused("ALTER TABLE v DROP COLUMN name", UGARIT_ERR_INVALID_ARG);
    s.ok("ALTER TABLE v DROP COLUMN secret");
    s.ok("CREATE VIEW names AS " + query("(n IS v) COLUMNS (n.name)"));
    s.refused("DROP TABLE e", UGARIT_ERR_INVALID_ARG);
    s.ok("CREATE PROPERTY GRAPH x.g VERTEX TABLES (w)");
    s.refused("DROP SCHEMA x", UGARIT_ERR_INVALID_ARG);
    s.ok("SET search_path = x, public");
    same(s, "SELECT * FROM GRAPH_TABLE (g MATCH (n) COLUMNS (n.size)) ORDER BY size", "1.500000|\n2.500000|\n");
    s.ok("DROP PROPERTY GRAPH g");
    s.ok("DROP SCHEMA x");
    s.ok("SET search_path = public");
    s.ok("DROP TABLE e CASCADE");
    CHECK(s.ok("SELECT * FROM information_schema.property_graphs").empty() && s.ok("SELECT * FROM information_schema.views").empty());
    s.refused("DROP PROPERTY GRAPH g", UGARIT_ERR_NOT_FOUND);
}

void large(Fixture &) {
    Server s;
    s.ok("CREATE TABLE v (id BIGINT PRIMARY KEY)");
    s.ok("CREATE TABLE e (id BIGINT PRIMARY KEY, a BIGINT, b BIGINT)");
    s.ok("INSERT INTO v SELECT n FROM generate_series(0, 19999) AS n");
    s.ok("INSERT INTO e SELECT n, n, n + 1 FROM generate_series(0, 19998) AS n");
    s.ok("INSERT INTO e SELECT 100000 + n, n, mod(n * 7919 + 13, 20000) FROM generate_series(0, 19999) AS n");
    s.ok("CREATE PROPERTY GRAPH g VERTEX TABLES (v) EDGE TABLES (e SOURCE KEY (a) REFERENCES v DESTINATION KEY (b) REFERENCES v)");
    const auto begin = std::chrono::steady_clock::now();
    const auto rows = s.ok("SELECT count(*), max(n), count(DISTINCT id) FROM GRAPH_TABLE (g MATCH ANY SHORTEST (a WHERE a.id = 0)-[e]->*(b) COLUMNS (b.id, COUNT(e.id) AS n))");
    CHECK(std::get<std::int64_t>(rows[0][0]) == 20000 && std::get<std::int64_t>(rows[0][2]) == 20000 && std::get<std::int64_t>(rows[0][1]) < 60);
    std::cout << "20,000 shortest paths: " << std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - begin).count() << " ms\n";
    // More trails than anyone can count stop at the limit of time.
    s.cfg.statement_timeout = std::chrono::milliseconds(1500);
    s.restart(true);
    sql::QueryResult result;
    const auto start = std::chrono::steady_clock::now();
    CHECK(!s.run("SELECT count(*) FROM GRAPH_TABLE (g MATCH TRAIL (a WHERE a.id = 0)-[e]-*(b) COLUMNS (b.id))", result).ok());
    CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(20));
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"dbtest", dbtest}, {"random_graphs", random_graphs}, {"rules", rules}, {"large", large}});
}
