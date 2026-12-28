// Points, lines and areas: the same answers as GEOS, and the same rows with and without a spatial index
#include "audit_server.hpp"

#include <cmath>
#include <fstream>
#include <random>

namespace {

using sql::Value;

std::vector<std::string> split(const std::string &line) {
    std::vector<std::string> out;
    for (std::size_t at = 0; at <= line.size();) {
        const auto end = std::min(line.find('|', at), line.size());
        out.push_back(line.substr(at, end - at));
        at = end + 1U;
    }
    return out;
}

// tests/geometry_cases.txt has random geometries on a small grid, where they often touch,
// with the answers of GEOS 3.14.1.
void same_as_geos(Fixture &) {
    Server s;
    std::ifstream file(UGARIT_TEST_SOURCE_DIR "/geometry_cases.txt");
    std::string line, statement;
    std::vector<std::vector<std::string>> cases;
    while (std::getline(file, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        cases.push_back(split(line));
    }
    CHECK(cases.size() == 1996U);
    std::size_t wrong = 0;
    for (const auto &one : cases) {
        bool good = false;
        if (one.size() == 3U) {
            good = s.ok("SELECT st_isvalid('" + one[0] + "')") == Rows{{one[2] == "1"}};
        } else {
            const auto both = "('" + one[0] + "', '" + one[1] + "'), ";
            const auto row = s.ok("SELECT st_intersects" + both + "st_contains" + both + "st_within" + both + "st_covers" + both + "st_disjoint" + both + "st_distance" + both + "st_area('" + one[0] +
                                  "'), st_length('" + one[0] + "'), st_x(st_centroid('" + one[0] + "')), st_y(st_centroid('" + one[0] + "'))").at(0);
            good = true;
            for (std::size_t i = 0; i < 4U; ++i) good = good && row[i] == Value{one[2][i] == '1'};
            good = good && row[4] == Value{one[2][0] == '0'};
            for (std::size_t i = 0; i < 5U; ++i) good = good && std::fabs(std::get<double>(row[5U + i]) - std::stod(one[3U + i])) < 1e-9;
            if (!good) for (const auto &value : row) std::cerr << show(value) << " ";
        }
        if (!good && ++wrong < 20U) std::cerr << "\n  " << one[0] << " | " << one[1] << " | " << one[2] << (one.size() > 3U ? " " + one[3] : "") << "\n";
    }
    CHECK(wrong == 0U);
}

void functions(Fixture &) {
    Server s;
    const auto is = [&](const std::string &expression, const Value &value) {
        const auto rows = s.ok("SELECT " + expression);
        if (rows != Rows{{value}}) std::cerr << expression << " -> " << show(rows.at(0).at(0)) << "\n";
        CHECK((rows == Rows{{value}}));
    };
    const auto text = [&](const std::string &expression, const std::string &value) { is(expression, Value{value}); };
    text("st_point(1, 2.50)", "POINT(1 2.5)");
    text("st_point(-0.0, '1e3')", "POINT(0 1000)");
    text("st_astext(' point ( 1   2 ) ')", "POINT(1 2)");
    text("st_geomfromtext('MultiPoint(1 2, (3 4))')", "MULTIPOINT((1 2),(3 4))");
    text("st_astext('POLYGON EMPTY')", "POLYGON EMPTY");
    text("st_astext('GEOMETRYCOLLECTION(POINT(1 2), LINESTRING(0 0, 1 1), GEOMETRYCOLLECTION EMPTY)')", "GEOMETRYCOLLECTION(POINT(1 2),LINESTRING(0 0,1 1),GEOMETRYCOLLECTION EMPTY)");
    text("st_makeenvelope(4, 3, 0, 1)", "POLYGON((0 1,0 3,4 3,4 1,0 1))");
    text("st_envelope('LINESTRING(3 1,0 2)')", "POLYGON((0 1,0 2,3 2,3 1,0 1))");
    text("st_envelope('LINESTRING(3 1,0 1)')", "LINESTRING(0 1,3 1)");
    text("st_makeline(st_point(0, 0), 'LINESTRING(1 1,2 2)')", "LINESTRING(0 0,1 1,2 2)");
    text("st_geometrytype('MULTILINESTRING((0 0,1 1))')", "MULTILINESTRING");
    text("st_centroid('POLYGON((0 0,4 0,4 4,0 4,0 0))')", "POINT(2 2)");
    is("st_npoints('POLYGON((0 0,4 0,4 4,0 0))')", std::int64_t{4});
    is("st_perimeter('POLYGON((0 0,3 0,3 4,0 0))')", 12.0);
    is("st_area('POLYGON((0 0,4 0,4 4,0 4,0 0),(1 1,2 1,2 2,1 2,1 1))')", 15.0);
    is("st_isempty('POINT EMPTY')", true);
    is("st_dwithin(st_point(0, 0), st_point(3, 4), 5)", true);
    is("st_dwithin(st_point(0, 0), st_point(3, 4), 4.999)", false);
    is("st_dwithin(st_point(0, 0), st_point(0, 0), -1)", false);
    is("st_distance('POINT EMPTY', st_point(1, 1))", std::monostate{});
    is("st_intersects(NULL, st_point(1, 1))", std::monostate{});
    is("st_intersects('POINT EMPTY', st_point(1, 1))", false);
    is("st_x('POINT EMPTY')", std::monostate{});
    // A line whose middle is not exact as DOUBLE: a point is on it only when it really is.
    is("st_intersects('LINESTRING(0 0,1 3)', 'POINT(0.1 0.3)')", false);
    is("st_intersects('LINESTRING(0 0,3 9)', 'POINT(1 3)')", true);
    is("st_contains('GEOMETRYCOLLECTION(POINT(9 9),POLYGON((0 0,4 0,4 4,0 4,0 0)))', 'MULTIPOINT((9 9),(1 1))')", true);
    text("st_asgeojson('POLYGON((0 0,4 0,4 4,0 0))')", R"({"type":"Polygon","coordinates":[[[0,0],[4,0],[4,4],[0,0]]]})");
    for (const std::string shape : {"POINT(1 2.5)", "LINESTRING(0 0,1 1)", "POLYGON((0 0,4 0,4 4,0 0),(1 0.5,2 0.5,2 1,1 0.5))", "MULTIPOINT((1 2),(3 4))", "MULTILINESTRING((0 0,1 1),(2 2,3 3))",
                                    "MULTIPOLYGON(((0 0,4 0,4 4,0 0)))", "GEOMETRYCOLLECTION(POINT(1 2),LINESTRING(0 0,1 1))"}) {
        text("st_geomfromgeojson(st_asgeojson('" + shape + "'))", shape);
    }
    // Paris to London, about 344 km
    const auto far = std::get<double>(s.ok("SELECT st_distancesphere(st_point(2.3522, 48.8566), st_point(-0.1278, 51.5074))")[0][0]);
    CHECK(far > 343'000.0 && far < 344'500.0);

    std::string deep;
    for (int i = 0; i < 50'000; ++i) deep += "GEOMETRYCOLLECTION(";
    for (const std::string wrong : {"st_astext('')", "st_astext('POINT(1)')", "st_astext('POINT(1 2')", "st_astext('POINT(1 2) x')", "st_astext('POINT(nan 1)')", "st_astext('POINT(1e999 1)')", "st_astext('CIRCLE(1 2)')",
                                    "st_astext('POLYGON((0 0,1 1,2 0))')", "st_astext('POLYGON((0 0,0 0))')", "st_astext('LINESTRING(1 1)')", "st_astext(5)", "st_point('a', 1)", "st_point(1)", "st_x('LINESTRING(0 0,1 1)')",
                                    "st_geomfromgeojson('{}')", "st_geomfromgeojson('{\"type\":\"Point\",\"coordinates\":[1]}')", "st_geomfromgeojson('{\"type\":\"LineString\",\"coordinates\":[[1,2]]}')", "st_makeline('POINT EMPTY', st_point(1, 1))"}) {
        s.refused("SELECT " + wrong, UGARIT_ERR_INVALID_ARG);
    }
    s.refused("SELECT st_astext('" + deep + "')", UGARIT_ERR_INVALID_ARG);
}

void rules(Fixture &) {
    Server s;
    for (const std::string kind : {"ROW", "COLUMN"}) {
        s.ok("CREATE " + kind + " TABLE places (id INTEGER PRIMARY KEY, name TEXT, place GEOMETRY)");
        s.ok("INSERT INTO places VALUES (1, 'a', 'point(1  2)'), (2, 'b', NULL), (3, 'c', 'POINT EMPTY'), (4, 'd', st_point(5, 5))");
        CHECK((s.ok("SELECT place FROM places WHERE id = 1") == Rows{{std::string("POINT(1 2)")}}));
        CHECK((s.ok("SELECT data_type FROM information_schema.columns WHERE table_name = 'places' AND column_name = 'place'") == Rows{{std::string("GEOMETRY")}}));
        s.refused("INSERT INTO places VALUES (9, 'x', 'here')", UGARIT_ERR_INVALID_ARG);
        s.refused("UPDATE places SET place = 'POINT(1)' WHERE id = 1", UGARIT_ERR_INVALID_ARG);
        s.refused("CREATE INDEX i ON places USING SPATIAL (name)", UGARIT_ERR_INVALID_ARG);
        s.refused("CREATE INDEX i ON places USING SPATIAL (place, name)", UGARIT_ERR_INVALID_ARG);
        s.refused("CREATE UNIQUE INDEX i ON places USING SPATIAL (place)", UGARIT_ERR_INVALID_ARG);
        s.ok("CREATE INDEX i ON places USING SPATIAL (place)");
        std::string insert = "INSERT INTO places VALUES ";
        for (int i = 10; i < 2010; ++i) insert += (i == 10 ? "(" : ", (") + std::to_string(i) + ", 'n', 'POINT(" + std::to_string(100 + i % 50) + " " + std::to_string(100 + i / 50) + ")')";
        s.ok(insert);
        s.ok("ANALYZE TABLE places");
        for (const std::string where : {"st_intersects(place, st_makeenvelope(0, 0, 6, 6))", "st_within(place, st_makeenvelope(0, 0, 6, 6))", "st_contains(st_makeenvelope(0, 0, 6, 6), place)", "st_dwithin(place, st_point(3, 3), 5)",
                                        "st_distance(place, st_point(3, 3)) < 5", "5 >= st_distance(st_point(3, 3), place)", "st_covers(st_makeenvelope(0, 0, 6, 6), place) AND name <> 'z'"}) {
            s.uses("SELECT id FROM places WHERE " + where, "SPATIAL_LOOKUP");
            CHECK((s.sorted("SELECT id FROM places WHERE " + where) == Rows{{std::int64_t{1}}, {std::int64_t{4}}}));
        }
        // These do not say where the rows are.
        for (const std::string where : {"st_distance(place, st_point(3, 3)) > 5", "st_disjoint(place, st_point(3, 3))", "NOT st_intersects(place, st_point(3, 3))"}) {
            CHECK(s.plan("SELECT id FROM places WHERE " + where).find("SPATIAL_LOOKUP") == std::string::npos);
        }
        // A wrong geometry in the query is an error, with an index too.
        s.refused("SELECT id FROM places WHERE st_intersects(place, 'here')", UGARIT_ERR_INVALID_ARG);

        s.ok("BEGIN");
        s.ok("UPDATE places SET place = st_point(4, 4) WHERE id = 20");
        s.ok("DELETE FROM places WHERE id = 1");
        const std::string near = "SELECT id FROM places WHERE st_dwithin(place, st_point(3, 3), 5)";
        CHECK((s.sorted(near) == Rows{{std::int64_t{4}}, {std::int64_t{20}}}));
        s.ok("ROLLBACK");
        CHECK((s.sorted(near) == Rows{{std::int64_t{1}}, {std::int64_t{4}}}));
        s.ok("ALTER TABLE places ADD COLUMN more INTEGER");
        s.ok("ALTER TABLE places CONVERT TO " + std::string(kind == "ROW" ? "COLUMN" : "ROW"));
        s.uses(near, "SPATIAL_LOOKUP");
        CHECK((s.sorted(near) == Rows{{std::int64_t{1}}, {std::int64_t{4}}}));
        s.restart(false);
        s.uses(near, "SPATIAL_LOOKUP");
        CHECK((s.sorted(near) == Rows{{std::int64_t{1}}, {std::int64_t{4}}}));
        s.good("places");
        s.ok("DROP TABLE places");
    }
    CHECK(s.db->close().ok());
}

// tests/earth_cases.txt has distances, areas and other coordinates on the ellipsoid from PROJ 9.7.
void same_as_proj(Fixture &) {
    Server s;
    std::ifstream file(UGARIT_TEST_SOURCE_DIR "/earth_cases.txt");
    std::string line;
    std::size_t count = 0, wrong = 0;
    const auto earth = [](const std::string &shape) { return "'SRID=4326;" + shape + "'"; };
    const auto check = [&](const Value &got, const std::string &wanted, double off) {
        const auto *number = std::get_if<double>(&got);
        if (number != nullptr && std::fabs(*number - std::stod(wanted)) <= off) return;
        if (++wrong < 20U) std::cerr << line << "\n  " << show(got) << "\n";
    };
    for (; std::getline(file, line); ++count) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const auto one = split(line);
        if (one[0] == "distance") {
            check(s.ok("SELECT ST_DISTANCE(" + earth(one[1]) + ", " + earth(one[2]) + ")")[0][0], one[3], 1e-3 + 1e-9 * std::stod(one[3]));
        } else if (one[0] == "area") {
            const auto row = s.ok("SELECT ST_AREA(" + earth(one[1]) + "), ST_PERIMETER(" + earth(one[1]) + ")")[0];
            check(row[0], one[2], 1e-2 + 1e-8 * std::stod(one[2]));
            check(row[1], one[3], 1e-3 + 1e-9 * std::stod(one[3]));
        } else {
            const auto to = "ST_TRANSFORM(" + earth("POINT(" + one[2] + ")") + ", " + one[1] + ")";
            const auto row = s.ok("SELECT ST_X(" + to + "), ST_Y(" + to + "), ST_SRID(" + to + "), ST_DISTANCE(ST_TRANSFORM(" + to + ", 4326), " + earth("POINT(" + one[2] + ")") + ")")[0];
            const auto space = one[3].find(' ');
            check(row[0], one[3].substr(0, space), 1e-3);
            check(row[1], one[3].substr(space + 1U), 1e-3);
            CHECK(row[2] == (Value{static_cast<std::int64_t>(std::stoll(one[1]))}));
            check(row[3], "0", 1e-3);
        }
    }
    CHECK(count == 775U && wrong == 0U);
}

void earth_rules(Fixture &) {
    Server s;
    const auto is = [&](const std::string &expression, const Value &value) {
        const auto rows = s.ok("SELECT " + expression);
        if (rows != Rows{{value}}) std::cerr << expression << " -> " << show(rows.at(0).at(0)) << "\n";
        CHECK((rows == Rows{{value}}));
    };
    is("ST_SRID('POINT(1 2)')", std::int64_t{0});
    is("ST_SRID('SRID=4326;POINT(1 2)')", std::int64_t{4326});
    is("ST_ASTEXT('SRID=4326;POINT(1 2)')", std::string("POINT(1 2)"));
    is("ST_ASEWKT(ST_POINT(1, 2, 4326))", std::string("SRID=4326;POINT(1 2)"));
    is("ST_SRID(ST_SETSRID(ST_POINT(1, 2), 3857))", std::int64_t{3857});
    is("ST_ASEWKT(ST_GEOMFROMTEXT('POINT(1 2)', 4326))", std::string("SRID=4326;POINT(1 2)"));
    is("ST_ASEWKT(ST_MAKEENVELOPE(0, 0, 1, 1, 4326))", std::string("SRID=4326;POLYGON((0 0,0 1,1 1,1 0,0 0))"));
    // Over the date line and at the poles
    is("ST_INTERSECTS('SRID=4326;LINESTRING(179 0,-179 0)', 'SRID=4326;POINT(180 0)')", true);
    is("ST_INTERSECTS('SRID=4326;LINESTRING(179 0,-179 0)', 'SRID=4326;POINT(0 0)')", false);
    is("ST_INTERSECTS('SRID=4326;POLYGON((0 80,90 80,180 80,-90 80,0 80))', 'SRID=4326;POINT(45 90)')", true);
    is("ST_CONTAINS('SRID=4326;POLYGON((179 -1,-179 -1,-179 1,179 1,179 -1))', 'SRID=4326;POINT(-179.5 0)')", true);
    is("ST_CONTAINS('SRID=4326;POLYGON((179 -1,-179 -1,-179 1,179 1,179 -1))', 'SRID=4326;POINT(178 0)')", false);
    is("ST_DISTANCE('SRID=4326;POINT(180 5)', 'SRID=4326;POINT(-180 5)') < 0.001", true);
    is("ST_DWITHIN('SRID=4326;POINT(0 0)', 'SRID=4326;POINT(1 0)', 111320)", true);
    is("ST_DWITHIN('SRID=4326;POINT(0 0)', 'SRID=4326;POINT(1 0)', 111319)", false);
    is("ST_LENGTH('SRID=4326;LINESTRING(0 0,1 0)') BETWEEN 111319.4 AND 111319.6", true);
    for (const std::string wrong : {"ST_DISTANCE('SRID=4326;POINT(1 2)', 'POINT(1 2)')", "ST_INTERSECTS('SRID=4326;POINT(1 2)', 'SRID=3857;POINT(1 2)')", "ST_ASTEXT('SRID=4326;POINT(1 91)')", "ST_TRANSFORM('POINT(1 2)', 4326)",
                                    "ST_ASTEXT('SRID=x;POINT(1 2)')", "ST_TRANSFORM('SRID=4326;POINT(1 90)', 3857)"}) {
        s.refused("SELECT " + wrong, UGARIT_ERR_INVALID_ARG);
    }
    s.refused("SELECT ST_TRANSFORM('SRID=4326;POINT(1 2)', 99)", UGARIT_ERR_NOT_FOUND);
    s.ok("CREATE TABLE g (id BIGINT PRIMARY KEY, g GEOMETRY CHECK (ST_SRID(g) = 4326))");
    s.ok("INSERT INTO g VALUES (1, 'SRID=4326;POINT(1 2)')");
    s.refused("INSERT INTO g VALUES (2, 'POINT(1 2)')", UGARIT_ERR_INVALID_ARG);
    CHECK(s.ok("SELECT name, unit FROM information_schema.spatial_ref_sys WHERE srid = 4326").size() == 1U);
    CHECK(s.ok("SELECT * FROM information_schema.spatial_ref_sys").size() > 150U);
}

// The index finds the same rows as a table without one, everywhere on the earth.
void earth_index(Fixture &) {
    Server s;
    std::mt19937_64 random(43);
    const auto below = [&](std::uint64_t n) { return random() % n; };
    s.ok("CREATE TABLE p (id BIGINT PRIMARY KEY, g GEOMETRY)");
    s.ok("CREATE TABLE r (id BIGINT PRIMARY KEY, g GEOMETRY)");
    s.ok("CREATE INDEX g ON p USING SPATIAL (g)");
    struct Place {
        double x, y;
    };
    const auto around = [&](const Place &place, double size) {
        double x = place.x + (static_cast<double>(below(2001)) / 1000.0 - 1.0) * size;
        const double y = std::clamp(place.y + (static_cast<double>(below(2001)) / 1000.0 - 1.0) * size, -90.0, 90.0);
        if (x > 180.0) x -= 360.0;
        if (x < -180.0) x += 360.0;
        return std::to_string(x) + " " + std::to_string(y);
    };
    const std::vector<Place> places{{0, 0}, {180, 0}, {179.5, 60}, {0, 90}, {120, -89}, {-60, 85}, {36.3, 33.5}, {-179, -70}};
    const auto shape = [&]() -> std::string {
        const auto place = places[below(places.size())];
        const double size = std::vector<double>{0.01, 1.0, 5.0, 20.0}[below(4)];
        switch (below(5)) {
        case 0: return "'SRID=4326;LINESTRING(" + around(place, size) + "," + around(place, size) + ")'";
        case 1: {
            const auto first = around(place, size);
            return "'SRID=4326;POLYGON((" + first + "," + around(place, size) + "," + around(place, size) + "," + first + "))'";
        }
        default: return "'SRID=4326;POINT(" + around(place, size) + ")'";
        }
    };
    std::string values;
    for (int i = 0; i < 1500; ++i) values += (i == 0 ? "(" : ", (") + std::to_string(i) + ", " + shape() + ")";
    s.ok("INSERT INTO p VALUES " + values);
    s.ok("INSERT INTO r VALUES " + values);
    s.ok("ANALYZE TABLE p");
    std::size_t found = 0;
    for (int i = 0; i < 100; ++i) {
        const auto other = shape(), far = std::to_string(std::vector<int>{10, 5000, 200'000, 3'000'000}[below(4)]);
        const std::vector<std::string> ways{"ST_INTERSECTS(g, " + other + ")", "ST_WITHIN(g, " + other + ")", "ST_CONTAINS(g, " + other + ")", "ST_DWITHIN(g, " + other + ", " + far + ")", "ST_DISTANCE(g, " + other + ") <= " + far};
        const auto where = " WHERE " + ways[below(ways.size())];
        if (i == 0) s.uses("SELECT id FROM p" + where, "SPATIAL_LOOKUP");
        const auto p = s.sorted("SELECT id FROM p" + where), r = s.sorted("SELECT id FROM r" + where);
        if (p != r) std::cerr << where << ": " << p.size() << " and " << r.size() << "\n";
        CHECK(p == r);
        found += p.size();
    }
    CHECK(found > 500U);
}

void same_as_plain(unsigned seed) {
    Server s;
    std::mt19937_64 random(seed);
    const auto below = [&](std::uint64_t n) { return random() % n; };
    s.ok(std::string("CREATE ") + (seed % 2U == 0U ? "ROW" : "COLUMN") + " TABLE p (id INTEGER PRIMARY KEY, g GEOMETRY)");
    s.ok("CREATE TABLE r (id INTEGER PRIMARY KEY, g GEOMETRY)");
    s.ok("CREATE INDEX g ON p USING SPATIAL (g)");
    // Small and large ones, around 0, on the borders of squares, and beyond the part that is divided
    const auto shape = [&]() -> std::string {
        static constexpr double scales[] = {0.001, 1.0, 1.0, 16.0, 1e6, 4e9};
        const double scale = scales[below(6)];
        const auto number = [&](double around) {
            const double value = around + (static_cast<double>(below(33)) - 16.0) * scale;
            std::ostringstream out;
            out.precision(17);
            out << value;
            return out.str();
        };
        const double x = static_cast<double>(below(400)) - 200.0, y = static_cast<double>(below(400)) - 200.0;
        const auto point = [&] { return number(x) + " " + number(y); };
        switch (below(6)) {
        case 0: return "LINESTRING(" + point() + "," + point() + "," + point() + ")";
        case 1: {
            const auto first = point();
            return "POLYGON((" + first + "," + point() + "," + point() + "," + first + "))";
        }
        case 2: return "MULTIPOINT((" + point() + "),(" + point() + "))";
        default: return "POINT(" + point() + ")";
        }
    };
    std::uint64_t next = 0;
    const auto insert = [&](std::uint64_t n) {
        std::string values;
        for (std::uint64_t i = 0; i < n; ++i) values += (i == 0U ? " VALUES (" : ", (") + std::to_string(next++) + ", " + (below(20) == 0U ? "NULL" : "'" + shape() + "'") + ")";
        s.ok("INSERT INTO p" + values);
        s.ok("INSERT INTO r" + values);
    };
    for (int i = 0; i < 4; ++i) insert(1000);
    s.ok("ANALYZE TABLE p");
    std::size_t found = 0;
    const auto compare = [&](int times) {
        for (int i = 0; i < times; ++i) {
            const auto other = "'" + shape() + "'";
            const auto far = std::to_string(below(30));
            const std::vector<std::string> ways{"st_intersects(g, " + other + ")", "st_intersects(" + other + ", g)", "st_within(g, " + other + ")", "st_contains(g, " + other + ")", "st_covers(" + other + ", g)",
                                                "st_dwithin(g, " + other + ", " + far + ")", "st_distance(g, " + other + ") <= " + far};
            const auto where = " WHERE " + ways[below(ways.size())];
            const auto p = s.sorted("SELECT * FROM p" + where), r = s.sorted("SELECT * FROM r" + where);
            if (i == 0) s.uses("SELECT * FROM p" + where, "SPATIAL_LOOKUP");
            if (p != r) std::cerr << where << ": " << p.size() << " and " << r.size() << "\n";
            CHECK(p == r);
            found += p.size();
        }
    };
    compare(120);
    for (int step = 0; step < 20; ++step) {
        const auto some = " WHERE id % 23 = " + std::to_string(below(23));
        const auto change = below(3) == 0U ? std::string("DELETE FROM ") : std::string("UPDATE ");
        const auto rest = change == "UPDATE " ? " SET g = '" + shape() + "'" + some : some;
        s.ok(change + "p" + rest);
        s.ok(change + "r" + rest);
        insert(50);
        if (step == 7) s.ok("REINDEX TABLE p");
        if (step == 10) s.restart(false);
        if (step == 14) s.ok("VACUUM p");
        compare(8);
    }
    s.good("p");
    CHECK(found > 1000U);
    CHECK(s.db->close().ok());
}

} // namespace

int main(int argc, char **argv) {
    std::map<std::string, std::function<void(Fixture &)>> cases{{"same_as_geos", same_as_geos}, {"functions", functions}, {"rules", rules}, {"same_as_proj", same_as_proj}, {"earth_rules", earth_rules}, {"earth_index", earth_index}};
    for (unsigned seed = 1; seed <= 2U; ++seed) cases["same_as_plain_" + std::to_string(seed)] = [seed](Fixture &) { same_as_plain(seed); };
    return run_case(argc, argv, cases);
}
