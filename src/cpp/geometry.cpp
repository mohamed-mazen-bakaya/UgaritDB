#include "geometry.hpp"

#include "exact_sum.hpp"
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
    ExactSum sum;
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

// ---- Functions ---------------------------------------------------------

constexpr std::array functions{
    Function{"st_area", ColumnType::DOUBLE},           Function{"st_asgeojson", ColumnType::TEXT},      Function{"st_astext", ColumnType::TEXT},
    Function{"st_centroid", ColumnType::TEXT},         Function{"st_contains", ColumnType::BOOL},       Function{"st_covers", ColumnType::BOOL},
    Function{"st_disjoint", ColumnType::BOOL},         Function{"st_distance", ColumnType::DOUBLE},     Function{"st_distancesphere", ColumnType::DOUBLE},
    Function{"st_dwithin", ColumnType::BOOL},          Function{"st_envelope", ColumnType::TEXT},       Function{"st_geometrytype", ColumnType::TEXT},
    Function{"st_geomfromgeojson", ColumnType::TEXT},  Function{"st_geomfromtext", ColumnType::TEXT},   Function{"st_intersects", ColumnType::BOOL},
    Function{"st_isempty", ColumnType::BOOL},          Function{"st_isvalid", ColumnType::BOOL},        Function{"st_length", ColumnType::DOUBLE},
    Function{"st_makeenvelope", ColumnType::TEXT},     Function{"st_makeline", ColumnType::TEXT},       Function{"st_npoints", ColumnType::INT64},
    Function{"st_perimeter", ColumnType::DOUBLE},      Function{"st_point", ColumnType::TEXT},          Function{"st_within", ColumnType::BOOL},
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
    Reader reader(text);
    out = {};
    if (reader.geometry(out, 0U) && reader.at_end()) return Status::Ok();
    return invalid("Not a geometry, such as POINT(1 2) or POLYGON((0 0,4 0,4 4,0 0)): '" + std::string(text.substr(0, 60)) + "'");
}

std::string to_text(const Geometry &shape) {
    std::string out;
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

const Function *find_function(std::string_view name) {
    const auto found = std::lower_bound(functions.begin(), functions.end(), name, [](const Function &one, std::string_view wanted) { return one.name < wanted; });
    return found != functions.end() && found->name == name ? &*found : nullptr;
}

Status call(std::string_view name, const std::vector<Value> &args, Value &out) {
    out = std::monostate{};
    const auto wants = [&](std::size_t count) {
        return args.size() == count ? Status::Ok() : invalid(upper(name) + " takes " + std::to_string(count) + (count == 1U ? " argument" : " arguments"));
    };
    const bool two = name == "st_contains" || name == "st_covers" || name == "st_disjoint" || name == "st_distance" || name == "st_distancesphere" || name == "st_intersects" ||
                     name == "st_makeline" || name == "st_point" || name == "st_within";
    auto status = wants(name == "st_makeenvelope" ? 4U : name == "st_dwithin" ? 3U : two ? 2U : 1U);
    if (!status.ok()) return status;
    if (std::any_of(args.begin(), args.end(), [](const Value &value) { return std::holds_alternative<std::monostate>(value); })) return status;

    if (name == "st_point" || name == "st_makeenvelope") {
        std::array<double, 4> n{};
        for (std::size_t i = 0; i < args.size() && status.ok(); ++i) status = number_of(args[i], n[i]);
        if (!status.ok()) return status;
        for (double &one : n) one += 0.0;
        if (name == "st_point") n[2] = n[0], n[3] = n[1];
        out = to_text(rectangle({std::min(n[0], n[2]), std::min(n[1], n[3]), std::max(n[0], n[2]), std::max(n[1], n[3])}));
        return status;
    }
    if (name == "st_geomfromgeojson") {
        const auto *text = std::get_if<std::string>(&args[0]);
        Node node;
        Geometry shape;
        if (text == nullptr || !json::parse(*text, node) || !json_to_geometry(node, shape, 0U)) return invalid("Not a geometry in GeoJSON");
        std::string written;
        status = normalize(to_text(shape), written);
        if (status.ok()) out = std::move(written);
        return status;
    }
    std::array<const Geometry *, 2> shapes{};
    for (std::size_t i = 0; i < (two || name == "st_dwithin" ? 2U : 1U); ++i) {
        const auto *text = std::get_if<std::string>(&args[i]);
        if (text == nullptr) return invalid(upper(name) + " takes a geometry");
        shapes[i] = known_geometry(i, *text, status);
        if (!status.ok()) return status;
    }
    const auto &a = *shapes[0];

    if (name == "st_astext" || name == "st_geomfromtext") out = to_text(a);
    else if (name == "st_asgeojson") {
        std::string text;
        write_json(text, a);
        out = std::move(text);
    } else if (name == "st_geometrytype") out = std::string(type_names[static_cast<std::size_t>(a.type)]);
    else if (name == "st_isempty") out = a.empty();
    else if (name == "st_isvalid") out = is_valid(a, status);
    else if (name == "st_npoints") {
        std::int64_t count = 0;
        each_point(a, [&](const Point &) { ++count; });
        out = count;
    } else if (name == "st_x" || name == "st_y") {
        if (a.type != Type::Point) return invalid(upper(name) + " takes a POINT");
        if (!a.empty()) out = name == "st_x" ? a.points[0].x : a.points[0].y;
    } else if (name == "st_area") out = area_of(a);
    else if (name == "st_length") {
        double sum = 0.0;
        for (const auto &line : a.lines) sum += length_of(line);
        out = sum;
    } else if (name == "st_perimeter") {
        double sum = 0.0;
        for (const auto &area : a.areas) for (const auto &ring : area) sum += length_of(ring);
        out = sum;
    } else if (name == "st_centroid") {
        Geometry point;
        if (const auto middle = middle_of(a)) point.points = {*middle};
        out = to_text(point);
    } else if (name == "st_envelope") {
        const auto box = box_of(a);
        out = to_text(box ? rectangle(*box) : a);
    } else if (name == "st_makeline") {
        Geometry line;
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
        if (name == "st_intersects") out = intersects(a, b, status);
        else if (name == "st_disjoint") out = !intersects(a, b, status);
        else if (name == "st_contains" || name == "st_covers" || name == "st_within") {
            out = name == "st_within" ? contains(b, a, false, status) : contains(a, b, name == "st_covers", status);
        } else if (name == "st_distancesphere") {
            if (a.type != Type::Point || b.type != Type::Point) return invalid("ST_DISTANCESPHERE takes two points of longitude and latitude in degrees");
            if (a.empty() || b.empty()) return status;
            const auto radians = [](double degrees) { return degrees * (std::numbers::pi / 180.0); };
            const double y1 = radians(a.points[0].y), y2 = radians(b.points[0].y);
            const double up = std::sin((y2 - y1) / 2.0), across = std::sin(radians(b.points[0].x - a.points[0].x) / 2.0);
            out = 2.0 * 6371008.8 * std::asin(std::min(1.0, std::sqrt(up * up + std::cos(y1) * std::cos(y2) * across * across)));
        } else {
            if (a.empty() || b.empty()) return status; // No distance
            const double far = distance(a, b, status);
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
    const auto box = box_of(shape);
    return box ? cover(*box, 2U) : std::vector<std::string>{};
}

Box around(const Box &box, double far) {
    // A little more, because a distance is rounded
    constexpr double more = std::numeric_limits<double>::infinity();
    far = std::max(0.0, far) * (1.0 + 1e-12);
    return {std::nextafter(box.x1 - far, -more), std::nextafter(box.y1 - far, -more), std::nextafter(box.x2 + far, more), std::nextafter(box.y2 + far, more)};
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
