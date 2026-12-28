#pragma once

// Points, lines and areas in a plane or on the earth, as well-known text (WKT)

#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/status.hpp"

#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms::geometry {

struct Point {
    double x = 0.0, y = 0.0;
    friend bool operator==(const Point &, const Point &) = default;
};
using Path = std::vector<Point>;
using Area = std::vector<Path>; // Closed rings: the outside and then the holes

enum class Type { Point, LineString, Polygon, MultiPoint, MultiLineString, MultiPolygon, GeometryCollection };

// The parts of all types together. A collection keeps its members to be written as they were.
struct Geometry {
    Type type = Type::Point;
    std::vector<Point> points;
    std::vector<Path> lines;
    std::vector<Area> areas;
    std::vector<Geometry> members;
    int srid = 0; // The coordinate system, only of the whole. 0: a plane without one.

    [[nodiscard]] bool empty() const { return points.empty() && lines.empty() && areas.empty(); }
};

struct Box {
    double x1 = 0.0, y1 = 0.0, x2 = 0.0, y2 = 0.0;
};

[[nodiscard]] framework::Status parse(std::string_view text, Geometry &out);
[[nodiscard]] std::string to_text(const Geometry &shape);
// The same geometry always gets the same text, which is how a column of type GEOMETRY keeps it.
[[nodiscard]] framework::Status normalize(std::string_view text, std::string &out);

[[nodiscard]] std::optional<Box> box_of(const Geometry &shape); // None when it is empty
// The box with everything that is not farther away. On the earth the distance is in metres.
[[nodiscard]] std::optional<Box> search_box(const Geometry &shape, double far);

// ---- Functions of SQL ----

struct Function {
    std::string_view name;
    framework::ColumnType type;
};
[[nodiscard]] const Function *find_function(std::string_view name);
// Arguments that are NULL give NULL.
[[nodiscard]] framework::Status call(std::string_view name, const std::vector<sql::Value> &args, sql::Value &out);

// ---- Index ----
// The plane is divided into four squares, these into four again and so on. A square is the
// digits of this path. An entry is the path of a square, '/' and the row, and a geometry has
// entries for up to four squares that cover it and are about as large as it is.

[[nodiscard]] std::vector<std::string> squares_of(const Geometry &shape);

// What a condition such as ST_INTERSECTS(column, geometry) looks for
struct Search {
    std::vector<std::string> within; // Rows in these squares and in smaller ones inside them
    std::vector<std::string> around; // Rows in exactly these larger squares
};
[[nodiscard]] Search search_of(const Box &box);

} // namespace ugarit::dbms::geometry
