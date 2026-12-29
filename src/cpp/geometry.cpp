#include "geometry.hpp"

#include "earth.hpp"
#include "ugarit/framework/exact_sum.hpp"
#include "json.hpp"
#include "statement_context.hpp"
#include "text_functions.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <limits>
#include <numbers>
#include <numeric>
#include <set>
#include <tuple>

namespace ugarit::dbms::geometry {
namespace {

using framework::ColumnType;
using framework::Status;
using sql::Value;

constexpr std::size_t max_nesting = 16;

Status invalid(std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, std::move(message)); }

constexpr std::array<std::string_view, 7> type_names{"POINT", "LINESTRING", "POLYGON", "MULTIPOINT", "MULTILINESTRING", "MULTIPOLYGON", "GEOMETRYCOLLECTION"};

// ---- Text --------------------------------------------------------------

class Reader {
public:
    explicit Reader(std::string_view text) : rest_(text) {}

    bool geometry(Geometry &out, std::size_t depth) {
        const auto name = word();
        const auto found = std::find(type_names.begin(), type_names.end(), name);
        if (found == type_names.end() || depth > max_nesting) return false;
        out.type = static_cast<Type>(found - type_names.begin());
        if (peek_word("EMPTY")) return true;
        switch (out.type) {
        case Type::Point: return take('(') && point(out.points.emplace_back()) && take(')');
        case Type::LineString: return path(out.lines.emplace_back(), 2U);
        case Type::Polygon: return area(out.areas.emplace_back());
        case Type::MultiPoint:
            return list([&] {
                const bool inner = take('(');
                return point(out.points.emplace_back()) && (!inner || take(')'));
            });
        case Type::MultiLineString: return list([&] { return path(out.lines.emplace_back(), 2U); });
        case Type::MultiPolygon: return list([&] { return area(out.areas.emplace_back()); });
        case Type::GeometryCollection:
            if (!list([&] { return geometry(out.members.emplace_back(), depth + 1U); })) return false;
            for (const auto &member : out.members) {
                out.points.insert(out.points.end(), member.points.begin(), member.points.end());
                out.lines.insert(out.lines.end(), member.lines.begin(), member.lines.end());
                out.areas.insert(out.areas.end(), member.areas.begin(), member.areas.end());
            }
            return true;
        }
        return false;
    }

    bool at_end() {
        skip();
        return rest_.empty();
    }

private:
    void skip() {
        while (!rest_.empty() && (rest_.front() == ' ' || rest_.front() == '\t' || rest_.front() == '\n' || rest_.front() == '\r')) rest_.remove_prefix(1);
    }
    bool take(char c) {
        skip();
        if (!rest_.starts_with(c)) return false;
        rest_.remove_prefix(1);
        return true;
    }
    std::string word() {
        skip();
        std::string out;
        while (!rest_.empty() && ((rest_.front() >= 'a' && rest_.front() <= 'z') || (rest_.front() >= 'A' && rest_.front() <= 'Z'))) {
            out += static_cast<char>(rest_.front() & ~0x20);
            rest_.remove_prefix(1);
        }
        return out;
    }
    bool peek_word(std::string_view wanted) {
        const auto before = rest_;
        if (word() == wanted) return true;
        rest_ = before;
        return false;
    }
    bool number(double &out) {
        skip();
        if (rest_.starts_with('+')) rest_.remove_prefix(1);
        const auto read = std::from_chars(rest_.data(), rest_.data() + rest_.size(), out);
        if (read.ec != std::errc{} || !std::isfinite(out)) return false;
        rest_.remove_prefix(static_cast<std::size_t>(read.ptr - rest_.data()));
        out += 0.0; // Without a negative zero
        return true;
    }
    bool point(Point &out) { return number(out.x) && number(out.y); }
    template <typename Item>
    bool list(const Item &item) {
        if (!take('(')) return false;
        do {
            if (!item()) return false;
        } while (take(','));
        return take(')');
    }
    bool path(Path &out, std::size_t least) {
        return list([&] { return point(out.emplace_back()); }) && out.size() >= least;
    }
    bool area(Area &out) {
        return list([&] { return path(out.emplace_back(), 4U) && out.back().front() == out.back().back(); });
    }

    std::string_view rest_;
};

void write(std::string &out, double value) {
    std::array<char, 32> digits{};
    out.append(digits.data(), std::to_chars(digits.data(), digits.data() + digits.size(), value).ptr);
}
void write(std::string &out, const Point &point) {
    write(out, point.x);
    out += ' ';
    write(out, point.y);
}
template <typename Items, typename Item>
void write_list(std::string &out, const Items &items, const Item &item) {
    out += '(';
    bool first = true;
    for (const auto &one : items) {
        if (!first) out += ',';
        first = false;
        item(one);
    }
    out += ')';
}
void write(std::string &out, const Path &path) {
    write_list(out, path, [&](const Point &one) { write(out, one); });
}
void write(std::string &out, const Area &area) {
    write_list(out, area, [&](const Path &one) { write(out, one); });
}

void write(std::string &out, const Geometry &shape) {
    out += type_names[static_cast<std::size_t>(shape.type)];
    if (shape.type == Type::GeometryCollection ? shape.members.empty() : shape.empty()) {
        out += " EMPTY";
        return;
    }
    switch (shape.type) {
    case Type::Point: out += '('; write(out, shape.points.front()); out += ')'; break;
    case Type::LineString: write(out, shape.lines.front()); break;
    case Type::Polygon: write(out, shape.areas.front()); break;
    case Type::MultiPoint: write_list(out, shape.points, [&](const Point &one) { out += '('; write(out, one); out += ')'; }); break;
    case Type::MultiLineString: write_list(out, shape.lines, [&](const Path &one) { write(out, one); }); break;
    case Type::MultiPolygon: write_list(out, shape.areas, [&](const Area &one) { write(out, one); }); break;
    case Type::GeometryCollection: write_list(out, shape.members, [&](const Geometry &one) { write(out, one); }); break;
    }
}

// ---- GeoJSON -----------------------------------------------------------

void write_json(std::string &out, const Point &point) {
    out += '[';
    write(out, point.x);
    out += ',';
    write(out, point.y);
    out += ']';
}
template <typename Items>
void write_json(std::string &out, const Items &items) {
    out += '[';
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i != 0U) out += ',';
        write_json(out, items[i]);
    }
    out += ']';
}

constexpr std::array<std::string_view, 7> json_names{"Point", "LineString", "Polygon", "MultiPoint", "MultiLineString", "MultiPolygon", "GeometryCollection"};

void write_json(std::string &out, const Geometry &shape) {
    out += "{\"type\":\"";
    out += json_names[static_cast<std::size_t>(shape.type)];
    if (shape.type == Type::GeometryCollection) {
        out += "\",\"geometries\":[";
        for (std::size_t i = 0; i < shape.members.size(); ++i) {
            if (i != 0U) out += ',';
            write_json(out, shape.members[i]);
        }
        out += "]}";
        return;
    }
    out += "\",\"coordinates\":";
    if (shape.empty()) out += "[]";
    else if (shape.type == Type::Point) write_json(out, shape.points.front());
    else if (shape.type == Type::LineString) write_json(out, shape.lines.front());
    else if (shape.type == Type::Polygon) write_json(out, shape.areas.front());
    else if (shape.type == Type::MultiPoint) write_json(out, shape.points);
    else if (shape.type == Type::MultiLineString) write_json(out, shape.lines);
    else write_json(out, shape.areas);
    out += '}';
}

using Node = json::Node;

bool from_json(const Node &node, double &out) {
    if (node.kind == Node::Kind::Int) out = static_cast<double>(node.ival);
    else if (node.kind == Node::Kind::Double) out = node.dval;
    else return false;
    return std::isfinite(out);
}
bool from_json(const Node &node, Point &out) {
    // A height is left out.
    return node.kind == Node::Kind::Array && node.arr.size() >= 2U && from_json(node.arr[0], out.x) && from_json(node.arr[1], out.y);
}
template <typename Item>
bool from_json(const Node &node, std::vector<Item> &out) {
    return node.kind == Node::Kind::Array && std::all_of(node.arr.begin(), node.arr.end(), [&](const Node &one) { return from_json(one, out.emplace_back()); });
}

// As text, so that the reader of texts checks it
bool json_to_geometry(const Node &node, Geometry &out, std::size_t depth) {
    const auto *type = node.member("type");
    if (type == nullptr || depth > max_nesting) return false;
    const auto found = std::find(json_names.begin(), json_names.end(), type->sval);
    if (found == json_names.end()) return false;
    out.type = static_cast<Type>(found - json_names.begin());
    if (out.type == Type::GeometryCollection) {
        const auto *members = node.member("geometries");
        return members != nullptr && members->kind == Node::Kind::Array &&
               std::all_of(members->arr.begin(), members->arr.end(), [&](const Node &one) { return json_to_geometry(one, out.members.emplace_back(), depth + 1U); });
    }
    const auto *places = node.member("coordinates");
    if (places == nullptr || places->kind != Node::Kind::Array) return false;
    if (places->arr.empty()) return true;
    switch (out.type) {
    case Type::Point: return from_json(*places, out.points.emplace_back());
    case Type::LineString: return from_json(*places, out.lines.emplace_back());
    case Type::Polygon: return from_json(*places, out.areas.emplace_back());
    case Type::MultiPoint: return from_json(*places, out.points);
    case Type::MultiLineString: return from_json(*places, out.lines);
    default: return from_json(*places, out.areas);
    }
}

// ---- Places of points --------------------------------------------------

// On which side of the line from a to b the point is: 1 left, -1 right, 0 on it. Always right,
// also where a DOUBLE is not exact enough, so that all functions agree with each other.
int side(const Point &a, const Point &b, const Point &p) {
    const double left = (a.x - p.x) * (b.y - p.y), right = (a.y - p.y) * (b.x - p.x);
    const double turn = left - right;
    if (std::fabs(turn) > 4e-16 * (std::fabs(left) + std::fabs(right)) && std::isfinite(turn)) return turn > 0.0 ? 1 : -1;
    framework::ExactSum sum;
    const auto add = [&](double x, double y) {
        const double product = x * y;
        sum.add(product);
        sum.add(std::fma(x, y, -product)); // What the rounding took away
    };
    add(a.x, b.y);
    add(-a.x, p.y);
    add(-p.x, b.y);
    add(-a.y, b.x);
    add(a.y, p.x);
    add(p.y, b.x);
    const double exact = sum.value();
    return exact > 0.0 ? 1 : exact < 0.0 ? -1 : 0;
}

struct Line {
    Point a, b;
};

bool in_box(const Line &line, const Point &p) {
    return p.x >= std::min(line.a.x, line.b.x) && p.x <= std::max(line.a.x, line.b.x) && p.y >= std::min(line.a.y, line.b.y) && p.y <= std::max(line.a.y, line.b.y);
}
bool on_line(const Line &line, const Point &p) { return in_box(line, p) && side(line.a, line.b, p) == 0; }

bool boxes_meet(const Line &one, const Line &two) {
    return std::max(one.a.x, one.b.x) >= std::min(two.a.x, two.b.x) && std::max(two.a.x, two.b.x) >= std::min(one.a.x, one.b.x) &&
           std::max(one.a.y, one.b.y) >= std::min(two.a.y, two.b.y) && std::max(two.a.y, two.b.y) >= std::min(one.a.y, one.b.y);
}

bool lines_meet(const Line &one, const Line &two) {
    if (!boxes_meet(one, two)) return false;
    const int a = side(one.a, one.b, two.a), b = side(one.a, one.b, two.b), c = side(two.a, two.b, one.a), d = side(two.a, two.b, one.b);
    if (a * b < 0 && c * d < 0) return true;
    return (a == 0 && in_box(one, two.a)) || (b == 0 && in_box(one, two.b)) || (c == 0 && in_box(two, one.a)) || (d == 0 && in_box(two, one.b));
}

enum class Place { Outside, Boundary, Inside };

Place place_in(const Path &ring, const Point &p) {
    bool inside = false;
    for (std::size_t i = 1; i < ring.size(); ++i) {
        const Line line{ring[i - 1U], ring[i]};
        if (on_line(line, p)) return Place::Boundary;
        if ((line.a.y > p.y) == (line.b.y > p.y)) continue;
        // Whether the line passes to the right of the point
        if ((side(line.a, line.b, p) > 0) == (line.b.y > line.a.y)) inside = !inside;
    }
    return inside ? Place::Inside : Place::Outside;
}

Place place_in(const Area &area, const Point &p) {
    for (std::size_t i = 0; i < area.size(); ++i) {
        const auto place = place_in(area[i], p);
        if (place == Place::Boundary) return place;
        if ((place == Place::Inside) != (i == 0U)) return Place::Outside;
    }
    return area.empty() ? Place::Outside : Place::Inside;
}

Place place_in(const std::vector<Area> &areas, const Point &p) {
    auto best = Place::Outside;
    for (const auto &area : areas) best = std::max(best, place_in(area, p));
    return best;
}

template <typename Visit>
bool any_line(const Path &path, const Visit &visit) {
    for (std::size_t i = 1; i < path.size(); ++i) {
        if (visit(Line{path[i - 1U], path[i]})) return true;
    }
    return false;
}
// The edges of areas are lines too.
template <typename Visit>
bool any_line(const Geometry &shape, const Visit &visit) {
    for (const auto &line : shape.lines) if (any_line(line, visit)) return true;
    for (const auto &area : shape.areas) {
        for (const auto &ring : area) if (any_line(ring, visit)) return true;
    }
    return false;
}

template <typename Visit>
void each_point(const Geometry &shape, const Visit &visit) {
    for (const auto &point : shape.points) visit(point);
    for (const auto &line : shape.lines) for (const auto &point : line) visit(point);
    for (const auto &area : shape.areas) for (const auto &ring : area) for (const auto &point : ring) visit(point);
}

// One point of each part, which shows where the part is when no lines meet
template <typename Visit>
bool any_part(const Geometry &shape, const Visit &visit) {
    for (const auto &point : shape.points) if (visit(point)) return true;
    for (const auto &line : shape.lines) if (visit(line.front())) return true;
    for (const auto &area : shape.areas) if (visit(area.front().front())) return true;
    return false;
}

bool on_any_line(const Geometry &shape, const Point &p) {
    return any_line(shape, [&](const Line &line) { return on_line(line, p); });
}

bool intersects(const Geometry &one, const Geometry &two, Status &limit) {
    const auto a = box_of(one), b = box_of(two);
    if (!a || !b || a->x1 > b->x2 || b->x1 > a->x2 || a->y1 > b->y2 || b->y1 > a->y2) return false;
    const auto touches = [](const Geometry &shape, const Point &p) {
        return std::find(shape.points.begin(), shape.points.end(), p) != shape.points.end() || on_any_line(shape, p) || place_in(shape.areas, p) != Place::Outside;
    };
    if (any_part(one, [&](const Point &p) { return touches(two, p); }) || any_part(two, [&](const Point &p) { return touches(one, p); })) return true;
    return any_line(one, [&](const Line &line) {
        if (limit.ok()) limit = statement_limits.check();
        return !limit.ok() || any_line(two, [&](const Line &other) { return lines_meet(line, other); });
    });
}

double length_of(const Point &a, const Point &b) { return std::hypot(b.x - a.x, b.y - a.y); }

double distance(const Line &line, const Point &p) {
    const double x = line.b.x - line.a.x, y = line.b.y - line.a.y, square = x * x + y * y;
    const double at = square > 0.0 ? std::clamp(((p.x - line.a.x) * x + (p.y - line.a.y) * y) / square, 0.0, 1.0) : 0.0;
    // An end is exact.
    if (at == 0.0) return length_of(line.a, p);
    if (at == 1.0) return length_of(line.b, p);
    return std::fabs(x * (p.y - line.a.y) - y * (p.x - line.a.x)) / std::sqrt(square);
}

double distance(const Geometry &one, const Geometry &two, Status &limit) {
    if (intersects(one, two, limit)) return 0.0;
    // Apart from each other, so the shortest way begins or ends at a corner.
    double least = std::numeric_limits<double>::infinity();
    const auto corners = [&](const Geometry &from, const Geometry &to) {
        each_point(from, [&](const Point &p) {
            if (limit.ok()) limit = statement_limits.check();
            if (!limit.ok()) return;
            for (const auto &other : to.points) least = std::min(least, length_of(p, other));
            (void)any_line(to, [&](const Line &line) {
                least = std::min(least, distance(line, p));
                return false;
            });
        });
    };
    corners(one, two);
    corners(two, one);
    return least;
}

// Where along a line it meets another one, as shares of its length. A stretch that both
// have is added to shared.
void cut(const Line &line, const Line &other, std::vector<double> &cuts, std::vector<std::pair<double, double>> &shared) {
    if (!lines_meet(line, other)) return;
    const double x = line.b.x - line.a.x, y = line.b.y - line.a.y;
    const auto share = [&](const Point &p) { return std::clamp(std::fabs(x) >= std::fabs(y) ? (p.x - line.a.x) / x : (p.y - line.a.y) / y, 0.0, 1.0); };
    const int a = side(line.a, line.b, other.a), b = side(line.a, line.b, other.b);
    if (a == 0 && b == 0) {
        const double from = share(other.a), to = share(other.b);
        const std::pair ends{std::min(from, to), std::max(from, to)};
        shared.emplace_back(ends);
        cuts.push_back(ends.first);
        cuts.push_back(ends.second);
    } else if (a == 0) {
        cuts.push_back(share(other.a));
    } else if (b == 0) {
        cuts.push_back(share(other.b));
    } else {
        const double ox = other.b.x - other.a.x, oy = other.b.y - other.a.y, turn = x * oy - y * ox;
        if (turn != 0.0) cuts.push_back(std::clamp(((other.a.x - line.a.x) * oy - (other.a.y - line.a.y) * ox) / turn, 0.0, 1.0));
    }
}

// Calls visit(place) for the middle of each piece of a line that the other shape cuts, and
// visit(nullptr) for pieces that lie on a line of that shape, until it returns false.
template <typename Visit>
bool all_pieces(const Line &line, const Geometry &other, const Visit &visit) {
    if (line.a == line.b) return true;
    std::vector<double> cuts{0.0, 1.0};
    std::vector<std::pair<double, double>> shared;
    (void)any_line(other, [&](const Line &one) {
        if (one.a != one.b) cut(line, one, cuts, shared);
        return false;
    });
    std::sort(cuts.begin(), cuts.end());
    for (std::size_t i = 1; i < cuts.size(); ++i) {
        const double from = cuts[i - 1U], to = cuts[i], middle = from + (to - from) / 2.0;
        if (to - from < 1e-12) continue; // The same place, rounded
        const Point p{line.a.x + (line.b.x - line.a.x) * middle, line.a.y + (line.b.y - line.a.y) * middle};
        const bool both = std::any_of(shared.begin(), shared.end(), [&](const auto &stretch) { return stretch.first <= middle && middle <= stretch.second; });
        if (!visit(both ? nullptr : &p)) return false;
    }
    return true;
}

// Whether each point of inner is in outer, and at least one is not only on its boundary.
// Areas that touch each other are not seen as one, which only a wrong MULTIPOLYGON or a
// GEOMETRYCOLLECTION can have.
bool contains(const Geometry &outer, const Geometry &inner, bool boundary_counts, Status &limit) {
    const auto a = box_of(outer), b = box_of(inner);
    if (!a || !b || b->x1 < a->x1 || b->x2 > a->x2 || b->y1 < a->y1 || b->y2 > a->y2) return false;
    // The ends of a line are its boundary, but not where an even number of ends meet.
    const auto is_end = [&](const Point &p) {
        std::size_t ends = 0;
        for (const auto &line : outer.lines) ends += static_cast<std::size_t>(line.front() == p) + static_cast<std::size_t>(line.back() == p);
        return ends % 2U == 1U;
    };
    const auto on_outer_line = [&](const Point &p) {
        return std::any_of(outer.lines.begin(), outer.lines.end(), [&](const Path &path) { return any_line(path, [&](const Line &line) { return on_line(line, p); }); });
    };
    const auto place_of = [&](const Point &p) {
        const auto place = place_in(outer.areas, p);
        if (place == Place::Inside || std::find(outer.points.begin(), outer.points.end(), p) != outer.points.end()) return Place::Inside;
        if (on_outer_line(p)) return is_end(p) ? Place::Boundary : Place::Inside;
        return place;
    };
    bool inside = boundary_counts || !inner.areas.empty(); // Something is not only on the boundary.
    for (const auto &p : inner.points) {
        const auto place = place_of(p);
        if (place == Place::Outside) return false;
        inside = inside || place == Place::Inside;
    }
    for (const auto &path : inner.lines) {
        // Lines have no width, so a piece on a line of the outer one is inside unless that is the edge of an area.
        for (const auto &p : path) {
            const auto place = place_of(p);
            if (place == Place::Outside) return false;
            inside = inside || (place == Place::Inside && outer.lines.empty());
        }
        const bool leaves = any_line(path, [&](const Line &line) {
            if (limit.ok()) limit = statement_limits.check();
            return !limit.ok() || !all_pieces(line, outer, [&](const Point *p) {
                const auto place = p == nullptr ? Place::Boundary : place_in(outer.areas, *p);
                inside = inside || place == Place::Inside || (p == nullptr && !outer.lines.empty());
                return place != Place::Outside;
            });
        });
        if (leaves) return false;
    }
    if (inner.areas.empty()) return inside;
    Geometry areas, holes;
    areas.areas = outer.areas;
    holes.areas = inner.areas;
    if (areas.empty()) return false;
    bool all = true;
    each_point(holes, [&](const Point &p) { all = all && place_in(areas.areas, p) != Place::Outside; });
    all = all && !any_line(holes, [&](const Line &line) {
        if (limit.ok()) limit = statement_limits.check();
        return !limit.ok() || !all_pieces(line, areas, [&](const Point *p) { return p == nullptr || place_in(areas.areas, *p) != Place::Outside; });
    });
    // No hole or gap of the outer one is in an area of the inner one.
    return all && !any_line(areas, [&](const Line &line) {
        if (limit.ok()) limit = statement_limits.check();
        return !limit.ok() || !all_pieces(line, holes, [&](const Point *p) { return p == nullptr || place_in(holes.areas, *p) != Place::Inside; });
    });
}

// ---- Measures ----------------------------------------------------------

// Twice the area, more than 0 when the ring turns to the left
double turn_of(const Path &ring) {
    double sum = 0.0;
    for (std::size_t i = 1; i < ring.size(); ++i) {
        sum += (ring[i - 1U].x - ring[0].x) * (ring[i].y - ring[0].y) - (ring[i].x - ring[0].x) * (ring[i - 1U].y - ring[0].y);
    }
    return sum;
}

double area_of(const Geometry &shape) {
    double sum = 0.0;
    for (const auto &area : shape.areas) {
        for (std::size_t i = 0; i < area.size(); ++i) sum += (i == 0U ? 0.5 : -0.5) * std::fabs(turn_of(area[i]));
    }
    return sum;
}

double length_of(const Path &path) {
    double sum = 0.0;
    for (std::size_t i = 1; i < path.size(); ++i) sum += length_of(path[i - 1U], path[i]);
    return sum;
}

std::optional<Point> middle_of(const Geometry &shape) {
    const auto box = box_of(shape);
    if (!box) return std::nullopt;
    const Point zero{box->x1, box->y1}; // Small numbers are more exact.
    double x = 0.0, y = 0.0, weight = 0.0;
    const auto add = [&](double at_x, double at_y, double much) {
        x += at_x * much;
        y += at_y * much;
        weight += much;
    };
    for (const auto &area : shape.areas) {
        for (std::size_t r = 0; r < area.size(); ++r) {
            const double sign = (turn_of(area[r]) < 0.0) == (r == 0U) ? -1.0 : 1.0;
            for (std::size_t i = 1; i < area[r].size(); ++i) {
                const Point a{area[r][i - 1U].x - zero.x, area[r][i - 1U].y - zero.y}, b{area[r][i].x - zero.x, area[r][i].y - zero.y};
                add((a.x + b.x) / 3.0, (a.y + b.y) / 3.0, sign * (a.x * b.y - b.x * a.y));
            }
        }
    }
    if (weight == 0.0) {
        x = y = 0.0;
        (void)any_line(shape, [&](const Line &line) {
            add((line.a.x + line.b.x) / 2.0 - zero.x, (line.a.y + line.b.y) / 2.0 - zero.y, length_of(line.a, line.b));
            return false;
        });
    }
    if (weight == 0.0) each_point(shape, [&](const Point &p) { add(p.x - zero.x, p.y - zero.y, 1.0); });
    return Point{zero.x + x / weight, zero.y + y / weight};
}

// Rings do not cross, holes are inside and areas do not overlap.
bool is_valid(const Geometry &shape, Status &limit) {
    for (const auto &member : shape.members) if (!is_valid(member, limit)) return false;
    if (shape.type == Type::GeometryCollection) return true;
    for (const auto &line : shape.lines) {
        if (std::all_of(line.begin(), line.end(), [&](const Point &p) { return p == line.front(); })) return false;
    }
    std::vector<std::pair<Path, std::size_t>> rings;
    for (std::size_t a = 0; a < shape.areas.size(); ++a) {
        for (const auto &ring : shape.areas[a]) {
            Path plain; // Without repeated points
            for (const auto &p : ring) if (plain.empty() || plain.back() != p) plain.push_back(p);
            if (plain.size() < 4U || turn_of(plain) == 0.0) return false;
            const std::size_t lines = plain.size() - 1U;
            for (std::size_t i = 0; i < lines; ++i) {
                limit = statement_limits.check();
                if (!limit.ok()) return false;
                const Line one{plain[i], plain[i + 1U]};
                for (std::size_t j = i + 1U; j < lines; ++j) {
                    const Line two{plain[j], plain[j + 1U]};
                    if (j == i + 1U ? on_line(one, two.b) || on_line(two, one.a) : i == 0U && j == lines - 1U ? on_line(two, one.b) || on_line(one, two.a) : lines_meet(one, two)) return false;
                }
            }
            rings.emplace_back(std::move(plain), a);
        }
    }
    // Rings may touch at points, and never have a stretch in common or cross.
    for (std::size_t i = 0; i < rings.size(); ++i) {
        for (std::size_t j = 0; j < rings.size(); ++j) {
            if (i == j) continue;
            Geometry other;
            other.lines.push_back(rings[j].first);
            bool in = false, outside = false;
            const bool apart = !any_line(rings[i].first, [&](const Line &line) {
                limit = statement_limits.check();
                return !limit.ok() || !all_pieces(line, other, [&](const Point *p) {
                    if (p == nullptr) return false;
                    (place_in(rings[j].first, *p) == Place::Inside ? in : outside) = true;
                    return !(in && outside);
                });
            });
            if (!apart || !limit.ok()) return false;
            const bool same_area = rings[i].second == rings[j].second;
            const auto first = [&](std::size_t ring) { return ring == 0U || rings[ring - 1U].second != rings[ring].second; };
            if (same_area && first(j) ? !in : same_area && first(i) ? in : same_area && in) return false;
        }
    }
    // Rings of an area that touch each other in a circle would cut it in two.
    std::vector<std::size_t> joined(rings.size());
    std::iota(joined.begin(), joined.end(), 0U);
    const auto group = [&](std::size_t at) {
        while (joined[at] != at) at = joined[at] = joined[joined[at]];
        return at;
    };
    std::set<std::tuple<std::size_t, double, double>> seen;
    for (std::size_t i = 0; i < rings.size(); ++i) {
        for (const auto &p : rings[i].first) {
            if (!seen.emplace(rings[i].second, p.x, p.y).second) continue;
            for (std::size_t j = 0; j < rings.size(); ++j) {
                if (j == i || rings[j].second != rings[i].second || place_in(rings[j].first, p) != Place::Boundary) continue;
                const auto a = group(i), b = group(j);
                if (a == b) return false;
                joined[b] = a;
            }
        }
    }
    for (std::size_t i = 0; i < shape.areas.size(); ++i) {
        for (std::size_t j = 0; j < shape.areas.size(); ++j) {
            if (i == j) continue;
            Geometry one, two;
            one.areas.push_back(shape.areas[i]);
            two.areas.push_back(shape.areas[j]);
            if (any_line(one, [&](const Line &line) { return !all_pieces(line, two, [&](const Point *p) { return p != nullptr && place_in(two.areas, *p) != Place::Inside; }); })) return false;
        }
    }
    return true;
}

// ---- On the earth ------------------------------------------------------

Status different_systems(const Geometry &a, const Geometry &b) {
    return invalid("The geometries have different coordinate systems: " + std::to_string(a.srid) + " and " + std::to_string(b.srid));
}
constexpr double most_angle = 1.53; // Nearly a quarter of the way around the earth
Status too_large() { return invalid("The geometry reaches over more than half of the earth"); }

struct Part {
    Geometry shape;
    earth::Cap cap;
};
// Lines in shorter pieces when they are long
std::vector<Part> parts_of(const Geometry &shape, bool pieces) {
    std::vector<Part> out;
    const auto add = [&](Geometry &&one) {
        const auto cap = earth::cap_of(one);
        out.push_back({std::move(one), cap});
    };
    for (const auto &point : shape.points) add({Type::Point, {point}, {}, {}, {}});
    for (const auto &line : shape.lines) {
        add({Type::LineString, {}, {line}, {}, {}});
        if (!pieces || out.back().cap.angle < 1.0) continue;
        out.pop_back();
        (void)any_line(line, [&](const Line &one) {
            add({Type::LineString, {}, {{one.a, one.b}}, {}, {}});
            return false;
        });
    }
    for (const auto &area : shape.areas) add({Type::Polygon, {}, {}, {area}, {}});
    return out;
}

// Both in one plane, where that is exact enough
bool in_one_plane(const Geometry &one, const Geometry &two, Geometry &a, Geometry &b) {
    const auto cap = earth::join(earth::cap_of(one), earth::cap_of(two));
    if (cap.angle > 1.0) return false;
    a = earth::flat(one, cap.middle);
    b = earth::flat(two, cap.middle);
    return true;
}

bool earth_intersects(const Geometry &one, const Geometry &two, Status &status) {
    if (one.empty() || two.empty()) return false;
    Geometry a, b;
    if (in_one_plane(one, two, a, b)) return intersects(a, b, status);
    const auto others = parts_of(two, true);
    for (const auto &part : parts_of(one, true)) {
        if (status.ok()) status = statement_limits.check();
        for (const auto &other : others) {
            if (status.ok() && std::max(part.cap.angle, other.cap.angle) > most_angle) status = too_large();
            if (!status.ok()) return false;
            if (earth::apart(part.cap, other.cap)) continue;
            const auto cap = earth::join(part.cap, other.cap);
            if (cap.angle > most_angle) status = too_large();
            else if (intersects(earth::flat(part.shape, cap.middle), earth::flat(other.shape, cap.middle), status)) return true;
        }
    }
    return false;
}

bool earth_contains(const Geometry &outer, const Geometry &inner, bool boundary_counts, Status &status) {
    if (outer.empty() || inner.empty()) return false;
    Geometry a, b;
    if (in_one_plane(outer, inner, a, b)) return contains(a, b, boundary_counts, status);
    const auto others = parts_of(outer, false);
    bool inside = boundary_counts;
    for (const auto &part : parts_of(inner, true)) {
        auto cap = part.cap;
        Geometry near;
        near.type = Type::GeometryCollection;
        for (const auto &other : others) {
            if (earth::apart(part.cap, other.cap)) continue;
            cap = earth::join(cap, other.cap);
            near.points.insert(near.points.end(), other.shape.points.begin(), other.shape.points.end());
            near.lines.insert(near.lines.end(), other.shape.lines.begin(), other.shape.lines.end());
            near.areas.insert(near.areas.end(), other.shape.areas.begin(), other.shape.areas.end());
        }
        if (near.empty()) return false;
        if (cap.angle > most_angle) status = too_large();
        if (!status.ok()) return false;
        a = earth::flat(near, cap.middle);
        b = earth::flat(part.shape, cap.middle);
        if (!contains(a, b, true, status)) return false;
        inside = inside || contains(a, b, false, status);
    }
    return inside;
}

double earth_distance(const Geometry &one, const Geometry &two, bool sphere, Status &status) {
    if (!sphere && one.type == Type::Point && two.type == Type::Point) return earth::distance(one.points[0], two.points[0]);
    if (earth_intersects(one, two, status) || !status.ok()) return 0.0;
    return earth::distance(one, two, sphere, status);
}

bool earth_is_valid(const Geometry &shape, Status &status) {
    for (const auto &member : shape.members) if (!earth_is_valid(member, status)) return false;
    if (shape.type == Type::GeometryCollection) return true;
    const auto valid = [&](const Geometry &one, const earth::Cap &cap) {
        if (cap.angle > most_angle) status = too_large();
        return status.ok() && is_valid(earth::flat(one, cap.middle), status);
    };
    if (shape.empty()) return true;
    if (const auto cap = earth::cap_of(shape); cap.angle < 1.0) return valid(shape, cap);
    const auto parts = parts_of(shape, false);
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (parts[i].shape.type == Type::LineString) {
            const auto &line = parts[i].shape.lines[0];
            if (std::all_of(line.begin(), line.end(), [&](const Point &p) { return p == line.front(); })) return false;
        } else if (!valid(parts[i].shape, parts[i].cap)) return false;
        for (std::size_t j = 0; j < i && shape.type == Type::MultiPolygon; ++j) {
            if (earth::apart(parts[i].cap, parts[j].cap)) continue;
            Geometry both{Type::MultiPolygon, {}, {}, {parts[i].shape.areas[0], parts[j].shape.areas[0]}, {}};
            if (!valid(both, earth::join(parts[i].cap, parts[j].cap))) return false;
        }
    }
    return true;
}

// ---- Functions ---------------------------------------------------------

constexpr std::array functions{
    Function{"st_area", ColumnType::DOUBLE},           Function{"st_asewkt", ColumnType::TEXT},         Function{"st_asgeojson", ColumnType::TEXT},      Function{"st_astext", ColumnType::TEXT},
    Function{"st_centroid", ColumnType::TEXT},         Function{"st_contains", ColumnType::BOOL},       Function{"st_covers", ColumnType::BOOL},
    Function{"st_disjoint", ColumnType::BOOL},         Function{"st_distance", ColumnType::DOUBLE},     Function{"st_distancesphere", ColumnType::DOUBLE},
    Function{"st_dwithin", ColumnType::BOOL},          Function{"st_envelope", ColumnType::TEXT},       Function{"st_geometrytype", ColumnType::TEXT},
    Function{"st_geomfromgeojson", ColumnType::TEXT},  Function{"st_geomfromtext", ColumnType::TEXT},   Function{"st_intersects", ColumnType::BOOL},
    Function{"st_isempty", ColumnType::BOOL},          Function{"st_isvalid", ColumnType::BOOL},        Function{"st_length", ColumnType::DOUBLE},
    Function{"st_makeenvelope", ColumnType::TEXT},     Function{"st_makeline", ColumnType::TEXT},       Function{"st_npoints", ColumnType::INT64},
    Function{"st_perimeter", ColumnType::DOUBLE},      Function{"st_point", ColumnType::TEXT},          Function{"st_setsrid", ColumnType::TEXT},
    Function{"st_srid", ColumnType::INT64},            Function{"st_transform", ColumnType::TEXT},      Function{"st_within", ColumnType::BOOL},
    Function{"st_x", ColumnType::DOUBLE},              Function{"st_y", ColumnType::DOUBLE}};

std::string upper(std::string_view text) {
    std::string out(text);
    for (char &c : out) c = c >= 'a' && c <= 'z' ? static_cast<char>(c - ('a' - 'A')) : c;
    return out;
}

Status number_of(const Value &value, double &out) {
    if (const auto *d = std::get_if<double>(&value)) out = *d;
    else if (const auto *i = std::get_if<std::int64_t>(&value)) out = static_cast<double>(*i);
    else if (const auto *s = std::get_if<std::string>(&value)) { // DECIMAL
        const auto read = std::from_chars(s->data(), s->data() + s->size(), out);
        if (read.ec != std::errc{} || read.ptr != s->data() + s->size()) return invalid("A number is needed, not '" + s->substr(0, 40) + "'");
    } else return invalid("A number is needed");
    return std::isfinite(out) ? Status::Ok() : invalid("A coordinate must be finite");
}

Status system_of(const Value &value, int &out) {
    const auto *number = std::get_if<std::int64_t>(&value);
    if (number == nullptr) return invalid("The number of a coordinate system is needed, such as 4326");
    out = *number >= 0 && *number <= 999999 ? static_cast<int>(*number) : -1;
    if (out == 0 || earth::find_system(out)) return Status::Ok();
    return Status::Error(UGARIT_ERR_NOT_FOUND, framework::StatusDetail::NONE, "Unknown coordinate system " + std::to_string(*number) + ". information_schema.spatial_ref_sys has all");
}
Status check_places(const Geometry &shape) {
    if (!earth::in_degrees(shape.srid)) return Status::Ok();
    bool good = true;
    each_point(shape, [&](const Point &p) { good = good && std::fabs(p.x) <= 180.0 && std::fabs(p.y) <= 90.0; });
    return good ? Status::Ok() : invalid("A longitude is from -180 to 180 and a latitude from -90 to 90 degrees, in this order");
}
template <typename Visit>
void change_points(Geometry &shape, const Visit &visit) {
    for (auto &point : shape.points) visit(point);
    for (auto &line : shape.lines) for (auto &point : line) visit(point);
    for (auto &area : shape.areas) for (auto &ring : area) for (auto &point : ring) visit(point);
    for (auto &member : shape.members) change_points(member, visit);
}

// Often one geometry stays the same for all rows.
const Geometry *known_geometry(std::size_t slot, const std::string &text, Status &status) {
    struct Known {
        std::string text;
        Geometry shape;
        bool good = false;
    };
    static thread_local std::array<Known, 2> known;
    auto &one = known[slot];
    if (!one.good || one.text != text) {
        one.good = false;
        one.shape = {};
        status = parse(text, one.shape);
        if (!status.ok()) return nullptr;
        one.text = text;
        one.good = true;
    }
    return &one.shape;
}

Geometry rectangle(const Box &box) {
    Geometry out;
    if (box.x1 == box.x2 && box.y1 == box.y2) {
        out.points = {{box.x1, box.y1}};
    } else if (box.x1 == box.x2 || box.y1 == box.y2) {
        out.type = Type::LineString;
        out.lines = {{{box.x1, box.y1}, {box.x2, box.y2}}};
    } else {
        out.type = Type::Polygon;
        out.areas = {{{{box.x1, box.y1}, {box.x1, box.y2}, {box.x2, box.y2}, {box.x2, box.y1}, {box.x1, box.y1}}}};
    }
    return out;
}

// ---- Squares of the index ----------------------------------------------

constexpr double half_plane = 2147483648.0; // 2^31 to each side of 0. What reaches beyond is in the square of everything.
constexpr int deepest = 52;

bool beyond(const Box &box) {
    return !(box.x1 >= -half_plane && box.y1 >= -half_plane && box.x2 + half_plane < 2.0 * half_plane && box.y2 + half_plane < 2.0 * half_plane);
}

// The number of a column or row of squares of this depth
std::uint64_t place_at(double value, int depth) { return static_cast<std::uint64_t>(std::ldexp((value + half_plane), depth - 32)); }

std::string path_of(std::uint64_t column, std::uint64_t row, int depth) {
    std::string out(static_cast<std::size_t>(depth), '0');
    for (int i = depth; i-- > 0; column >>= 1U, row >>= 1U) out[static_cast<std::size_t>(i)] = static_cast<char>('0' + (column & 1U) + 2U * (row & 1U));
    return out;
}

// The squares of the greatest depth at which most by most of them cover the box
std::vector<std::string> cover(const Box &box, std::uint64_t most) {
    if (beyond(box)) return {std::string{}};
    int depth = deepest;
    const auto fits = [&](int d) {
        return place_at(box.x2, d) - place_at(box.x1, d) < most && place_at(box.y2, d) - place_at(box.y1, d) < most;
    };
    while (depth > 0 && !fits(depth)) --depth;
    std::vector<std::string> out;
    for (auto x = place_at(box.x1, depth); x <= place_at(box.x2, depth); ++x) {
        for (auto y = place_at(box.y1, depth); y <= place_at(box.y2, depth); ++y) out.push_back(path_of(x, y, depth));
    }
    return out;
}

} // namespace

Status parse(std::string_view text, Geometry &out) {
    out = {};
    int srid = 0;
    auto rest = text;
    while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\n')) rest.remove_prefix(1);
    if (rest.size() > 5U && upper(rest.substr(0, 5)) == "SRID=") {
        const auto read = std::from_chars(rest.data() + 5, rest.data() + rest.size(), srid);
        const auto status = read.ec == std::errc{} ? system_of(std::int64_t{srid}, srid) : invalid("SRID= needs a number");
        if (!status.ok()) return status;
        rest.remove_prefix(static_cast<std::size_t>(read.ptr - rest.data()));
        if (!rest.starts_with(';')) return invalid("A semicolon is needed after SRID=" + std::to_string(srid));
        text = rest.substr(1);
    }
    Reader reader(text);
    if (reader.geometry(out, 0U) && reader.at_end()) {
        out.srid = srid;
        return check_places(out);
    }
    return invalid("Not a geometry, such as POINT(1 2) or POLYGON((0 0,4 0,4 4,0 0)): '" + std::string(text.substr(0, 60)) + "'");
}

std::string to_text(const Geometry &shape) {
    std::string out;
    if (shape.srid != 0) out = "SRID=" + std::to_string(shape.srid) + ";";
    write(out, shape);
    return out;
}

Status normalize(std::string_view text, std::string &out) {
    Geometry shape;
    const auto status = parse(text, shape);
    if (status.ok()) out = to_text(shape);
    return status;
}

std::optional<Box> box_of(const Geometry &shape) {
    std::optional<Box> out;
    each_point(shape, [&](const Point &p) {
        if (!out) out = Box{p.x, p.y, p.x, p.y};
        out->x1 = std::min(out->x1, p.x);
        out->y1 = std::min(out->y1, p.y);
        out->x2 = std::max(out->x2, p.x);
        out->y2 = std::max(out->y2, p.y);
    });
    return out;
}

std::optional<Box> search_box(const Geometry &shape, double far) {
    // A little more, because a distance is rounded
    if (earth::in_degrees(shape.srid)) {
        auto box = earth::box_of(shape, std::max(0.0, far));
        if (box) *box = {box->x1 - 1e-9, box->y1 - 1e-9, box->x2 + 1e-9, box->y2 + 1e-9};
        return box;
    }
    const auto box = box_of(shape);
    if (!box || far == 0.0) return box;
    constexpr double more = std::numeric_limits<double>::infinity();
    far = std::max(0.0, far) * (1.0 + 1e-12);
    return Box{std::nextafter(box->x1 - far, -more), std::nextafter(box->y1 - far, -more), std::nextafter(box->x2 + far, more), std::nextafter(box->y2 + far, more)};
}

const Function *find_function(std::string_view name) {
    const auto found = std::lower_bound(functions.begin(), functions.end(), name, [](const Function &one, std::string_view wanted) { return one.name < wanted; });
    return found != functions.end() && found->name == name ? &*found : nullptr;
}

Status call(std::string_view name, const std::vector<Value> &args, Value &out) {
    out = std::monostate{};
    // These can have the number of a coordinate system as the last argument.
    const bool with_system = (name == "st_point" && args.size() == 3U) || (name == "st_makeenvelope" && args.size() == 5U) ||
                             ((name == "st_geomfromtext" || name == "st_geomfromgeojson") && args.size() == 2U);
    const auto wants = [&](std::size_t count) {
        return args.size() == count + (with_system ? 1U : 0U) ? Status::Ok() : invalid(upper(name) + " takes " + std::to_string(count) + (count == 1U ? " argument" : " arguments"));
    };
    const bool two = name == "st_contains" || name == "st_covers" || name == "st_disjoint" || name == "st_distance" || name == "st_distancesphere" || name == "st_intersects" ||
                     name == "st_makeline" || name == "st_point" || name == "st_setsrid" || name == "st_transform" || name == "st_within";
    auto status = wants(name == "st_makeenvelope" ? 4U : name == "st_dwithin" ? 3U : two ? 2U : 1U);
    if (!status.ok()) return status;
    if (std::any_of(args.begin(), args.end(), [](const Value &value) { return std::holds_alternative<std::monostate>(value); })) return status;

    int srid = 0;
    if (with_system || name == "st_setsrid" || name == "st_transform") status = system_of(args.back(), srid);
    if (!status.ok()) return status;
    const auto give = [&](Geometry &&shape, int system) {
        shape.srid = system;
        const auto good = check_places(shape);
        if (good.ok()) out = to_text(shape);
        return good;
    };
    if (name == "st_point" || name == "st_makeenvelope") {
        std::array<double, 4> n{};
        for (std::size_t i = 0; i < args.size() - (with_system ? 1U : 0U) && status.ok(); ++i) status = number_of(args[i], n[i]);
        if (!status.ok()) return status;
        for (double &one : n) one += 0.0;
        if (name == "st_point") n[2] = n[0], n[3] = n[1];
        return give(rectangle({std::min(n[0], n[2]), std::min(n[1], n[3]), std::max(n[0], n[2]), std::max(n[1], n[3])}), srid);
    }
    if (name == "st_geomfromgeojson") {
        const auto *text = std::get_if<std::string>(&args[0]);
        Node node;
        Geometry shape;
        if (text == nullptr || !json::parse(*text, node) || !json_to_geometry(node, shape, 0U)) return invalid("Not a geometry in GeoJSON");
        Geometry read;
        status = parse(to_text(shape), read);
        return status.ok() ? give(std::move(read), srid) : status;
    }
    std::array<const Geometry *, 2> shapes{};
    for (std::size_t i = 0; i < ((two && name != "st_setsrid" && name != "st_transform") || name == "st_dwithin" ? 2U : 1U); ++i) {
        const auto *text = std::get_if<std::string>(&args[i]);
        if (text == nullptr) return invalid(upper(name) + " takes a geometry");
        shapes[i] = known_geometry(i, *text, status);
        if (!status.ok()) return status;
    }
    const auto &a = *shapes[0];

    const bool on_earth = earth::in_degrees(a.srid);
    if (shapes[1] != nullptr && shapes[1]->srid != a.srid) return different_systems(a, *shapes[1]);
    // The way around an area is only clear when it is smaller than half of the earth.
    if (on_earth && !a.areas.empty() && (name == "st_area" || name == "st_centroid")) {
        for (const auto &area : a.areas) if (earth::cap_of({Type::Polygon, {}, {}, {area}, {}}).angle > most_angle) return too_large();
    }
    if (name == "st_astext") {
        std::string text;
        write(text, a);
        out = std::move(text);
    } else if (name == "st_asewkt") out = to_text(a);
    else if (name == "st_geomfromtext" || name == "st_setsrid") return give(Geometry(a), with_system || name == "st_setsrid" ? srid : a.srid);
    else if (name == "st_srid") out = std::int64_t{a.srid};
    else if (name == "st_transform") {
        if (a.srid == 0 || srid == 0) return invalid("ST_TRANSFORM needs a geometry with a coordinate system. ST_SETSRID gives it one");
        auto changed = a;
        bool good = true;
        change_points(changed, [&](Point &p) { good = good && earth::transform(a.srid, srid, p); });
        if (!good) return invalid("Coordinate system " + std::to_string(srid) + " has no place for a point of the geometry, or it is no place on the earth");
        return give(std::move(changed), srid);
    }
    else if (name == "st_asgeojson") {
        std::string text;
        write_json(text, a);
        out = std::move(text);
    } else if (name == "st_geometrytype") out = std::string(type_names[static_cast<std::size_t>(a.type)]);
    else if (name == "st_isempty") out = a.empty();
    else if (name == "st_isvalid") out = on_earth ? earth_is_valid(a, status) : is_valid(a, status);
    else if (name == "st_npoints") {
        std::int64_t count = 0;
        each_point(a, [&](const Point &) { ++count; });
        out = count;
    } else if (name == "st_x" || name == "st_y") {
        if (a.type != Type::Point) return invalid(upper(name) + " takes a POINT");
        if (!a.empty()) out = name == "st_x" ? a.points[0].x : a.points[0].y;
    } else if (name == "st_area") out = on_earth ? earth::area_of(a) : area_of(a);
    else if (name == "st_length") {
        double sum = 0.0;
        for (const auto &line : a.lines) sum += on_earth ? earth::length_of(line) : length_of(line);
        out = sum;
    } else if (name == "st_perimeter") {
        double sum = 0.0;
        for (const auto &area : a.areas) for (const auto &ring : area) sum += on_earth ? earth::length_of(ring) : length_of(ring);
        out = sum;
    } else if (name == "st_centroid") {
        Geometry point;
        if (const auto middle = on_earth ? earth::middle_of(a) : middle_of(a)) point.points = {*middle};
        point.srid = a.srid;
        out = to_text(point);
    } else if (name == "st_envelope") {
        const auto box = on_earth ? earth::box_of(a, 0.0) : box_of(a);
        auto around = box ? rectangle(*box) : a;
        around.srid = a.srid;
        out = to_text(around);
    } else if (name == "st_makeline") {
        Geometry line;
        line.srid = a.srid;
        line.type = Type::LineString;
        auto &path = line.lines.emplace_back();
        for (const auto *shape : shapes) {
            if (shape->type != Type::Point && shape->type != Type::LineString) return invalid("ST_MAKELINE takes points and lines");
            path.insert(path.end(), shape->points.begin(), shape->points.end());
            if (!shape->lines.empty()) path.insert(path.end(), shape->lines[0].begin(), shape->lines[0].end());
        }
        if (path.size() < 2U) return invalid("ST_MAKELINE needs two points");
        out = to_text(line);
    } else {
        const auto &b = *shapes[1];
        const auto meet = [&] { return on_earth ? earth_intersects(a, b, status) : intersects(a, b, status); };
        const auto has = [&](const Geometry &outer, const Geometry &inner, bool boundary) { return on_earth ? earth_contains(outer, inner, boundary, status) : contains(outer, inner, boundary, status); };
        if (name == "st_intersects") out = meet();
        else if (name == "st_disjoint") out = !meet();
        else if (name == "st_contains" || name == "st_covers") out = has(a, b, name == "st_covers");
        else if (name == "st_within") out = has(b, a, false);
        else if (name == "st_distancesphere") {
            if (!on_earth && a.srid != 0) return invalid("ST_DISTANCESPHERE takes longitudes and latitudes in degrees");
            if (a.empty() || b.empty()) return status;
            out = earth_distance(a, b, true, status);
        } else {
            if (a.empty() || b.empty()) return status; // No distance
            const double far = on_earth ? earth_distance(a, b, false, status) : distance(a, b, status);
            double most = 0.0;
            if (name == "st_dwithin") {
                if (status.ok()) status = number_of(args[2], most);
                out = far <= most;
            } else out = far;
        }
    }
    return status;
}

std::vector<std::string> squares_of(const Geometry &shape) {
    const auto box = search_box(shape, 0.0);
    return box ? cover(*box, 2U) : std::vector<std::string>{};
}

Search search_of(const Box &box) {
    Search out;
    out.within = cover(box, 4U);
    std::set<std::string> around;
    for (const auto &square : out.within) {
        for (std::size_t size = 0; size < square.size(); ++size) around.insert(square.substr(0, size));
    }
    out.around.assign(around.begin(), around.end());
    return out;
}

} // namespace ugarit::dbms::geometry
