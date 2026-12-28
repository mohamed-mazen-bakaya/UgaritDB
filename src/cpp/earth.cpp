#include "earth.hpp"

#include "statement_context.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>
#include <numbers>

namespace ugarit::dbms::earth {
namespace {

using framework::Status;
using geometry::Path;

constexpr double pi = std::numbers::pi;
constexpr double a = 6378137.0;                    // Radius of the equator
constexpr double f = 1.0 / 298.257223563;          // Flattening
constexpr double e2 = f * (2.0 - f);
constexpr double least_scale = a * (1.0 - e2);     // Metres for a radian between verticals are never less,
constexpr double most_scale = a / (1.0 - f);       // and never more.
constexpr double sphere_radius = 6371008.8;
constexpr double infinity = std::numeric_limits<double>::infinity();
const double e = std::sqrt(e2);

double radians(double degrees) { return degrees * (pi / 180.0); }
double degrees(double radians) { return radians * (180.0 / pi); }

// Exact for 0, 90, 180 and so on
double sin_of(double degrees) {
    degrees = std::remainder(degrees, 360.0);
    if (std::fabs(degrees) > 90.0) degrees = std::copysign(180.0, degrees) - degrees;
    return std::sin(radians(degrees));
}
double cos_of(double degrees) { return sin_of(90.0 - std::fabs(std::remainder(degrees, 360.0))); }

Up operator+(const Up &p, const Up &q) { return {p.x + q.x, p.y + q.y, p.z + q.z}; }
Up operator-(const Up &p, const Up &q) { return {p.x - q.x, p.y - q.y, p.z - q.z}; }
Up operator*(const Up &p, double s) { return {p.x * s, p.y * s, p.z * s}; }
double dot(const Up &p, const Up &q) { return p.x * q.x + p.y * q.y + p.z * q.z; }
Up cross(const Up &p, const Up &q) { return {p.y * q.z - p.z * q.y, p.z * q.x - p.x * q.z, p.x * q.y - p.y * q.x}; }
double size(const Up &p) { return std::sqrt(dot(p, p)); }
Up unit(const Up &p) { return p * (1.0 / size(p)); }
// Also exact for places near each other
Up axis(const Up &p, const Up &q) { return cross(p, q - p); }
double angle(const Up &p, const Up &q) { return std::atan2(size(axis(p, q)), dot(p, q)); }

Point place_at(const Up &up) { return {degrees(std::atan2(up.y, up.x)) + 0.0, degrees(std::atan2(up.z, std::hypot(up.x, up.y))) + 0.0}; }

// ---- Projections -------------------------------------------------------

// Latitudes as tangents: of a place, and of the same place on a sphere with the same angles
double conformal(double t) {
    const double s = std::sinh(e * std::atanh(e * t / std::hypot(1.0, t)));
    return t * std::hypot(1.0, s) - s * std::hypot(1.0, t);
}
double from_conformal(double wanted) {
    double t = wanted / (1.0 - e2);
    if (!(std::fabs(t) < 1e12)) return t; // A pole
    for (int i = 0; i < 6; ++i) {
        const double got = conformal(t);
        t += (wanted - got) / std::hypot(1.0, got) * (1.0 + (1.0 - e2) * t * t) / ((1.0 - e2) * std::hypot(1.0, t));
    }
    return t;
}

// Sine of the latitude on a sphere with the same areas
double authalic_part(double s) { return (1.0 - e2) * (s / (1.0 - e2 * s * s) + std::atanh(e * s) / e); }
const double authalic_all = authalic_part(1.0);
const double authalic_radius = a * std::sqrt(authalic_all / 2.0);
double authalic(double s) { return authalic_part(s) / authalic_all; }
double authalic_slope(double s) { return 2.0 * (1.0 - e2) / ((1.0 - e2 * s * s) * (1.0 - e2 * s * s) * authalic_all); }

struct Transverse {
    double middle = 0.0; // Longitude
    double north = 0.0;  // Added to the way from the equator
};
constexpr double utm_scale = 0.9996, utm_east = 500000.0;
constexpr double n1 = f / (2.0 - f), n2 = n1 * n1, n3 = n2 * n1, n4 = n3 * n1;
constexpr double rectifying = a / (1.0 + n1) * (1.0 + n2 / 4.0 + n4 / 64.0) * utm_scale;
constexpr std::array to_plane{n1 / 2.0 - 2.0 * n2 / 3.0 + 5.0 * n3 / 16.0 + 41.0 * n4 / 180.0, 13.0 * n2 / 48.0 - 3.0 * n3 / 5.0 + 557.0 * n4 / 1440.0,
                              61.0 * n3 / 240.0 - 103.0 * n4 / 140.0, 49561.0 * n4 / 161280.0};
constexpr std::array from_plane{n1 / 2.0 - 2.0 * n2 / 3.0 + 37.0 * n3 / 96.0 - n4 / 360.0, n2 / 48.0 + n3 / 15.0 - 437.0 * n4 / 1440.0,
                                17.0 * n3 / 480.0 - 37.0 * n4 / 840.0, 4397.0 * n4 / 161280.0};

std::optional<Transverse> transverse(int srid) {
    const auto zone = [&](int first, int from, int to) { return srid >= first + from && srid <= first + to ? srid - first : 0; };
    const int south = zone(32700, 1, 60);
    const int number = std::max({south, zone(32600, 1, 60), zone(25800, 28, 38), zone(26900, 1, 23)});
    if (number == 0) return std::nullopt;
    return Transverse{number * 6.0 - 183.0, south != 0 ? 10000000.0 : 0.0};
}

constexpr double europe_east = 4321000.0, europe_north = 3210000.0;
struct Europe {
    double sine = authalic(sin_of(52.0)), cosine = std::sqrt(1.0 - sine * sine);
    double scale = a * cos_of(52.0) / (std::sqrt(1.0 - e2 * sin_of(52.0) * sin_of(52.0)) * authalic_radius * cosine);
};

bool from_degrees(int srid, Point &p) {
    const double latitude = radians(p.y);
    if (srid == 3857 || srid == 3395) {
        if (!(std::fabs(p.y) < 90.0)) return false;
        const double t = std::tan(latitude);
        p = {a * radians(p.x), a * std::asinh(srid == 3857 ? t : conformal(t))};
        return true;
    }
    if (const auto zone = transverse(srid)) {
        const double east = std::remainder(p.x - zone->middle, 360.0);
        if (std::fabs(east) > 45.0) return false;
        const double t = conformal(std::tan(latitude)), c = cos_of(east);
        const double up = std::atan2(t, c), across = std::asinh(sin_of(east) / std::hypot(t, c));
        double y = up, x = across;
        for (std::size_t i = 0; i < to_plane.size(); ++i) {
            const double k = 2.0 * static_cast<double>(i + 1U);
            y += to_plane[i] * std::sin(k * up) * std::cosh(k * across);
            x += to_plane[i] * std::cos(k * up) * std::sinh(k * across);
        }
        p = {utm_east + rectifying * x, zone->north + rectifying * y};
        return true;
    }
    const Europe europe;
    const double s = authalic(sin_of(p.y)), c = std::sqrt(std::max(0.0, 1.0 - s * s)), east = p.x - 10.0;
    const double way = 1.0 + europe.sine * s + europe.cosine * c * cos_of(east);
    if (way < 1e-9) return false;
    const double r = authalic_radius * std::sqrt(2.0 / way);
    p = {europe_east + r * europe.scale * c * sin_of(east), europe_north + r / europe.scale * (europe.cosine * s - europe.sine * c * cos_of(east))};
    return true;
}

bool to_degrees(int srid, Point &p) {
    if (srid == 3857 || srid == 3395) {
        if (std::fabs(p.x) > a * pi * (1.0 + 1e-12)) return false;
        const double t = std::sinh(p.y / a);
        p = {std::clamp(degrees(p.x / a), -180.0, 180.0), degrees(std::atan(srid == 3857 ? t : from_conformal(t)))};
        return std::isfinite(p.y);
    }
    if (const auto zone = transverse(srid)) {
        const double y = (p.y - zone->north) / rectifying, x = (p.x - utm_east) / rectifying;
        if (std::fabs(x) > 1.0 || std::fabs(y) > pi / 2.0 + 1e-9) return false;
        double up = y, across = x;
        for (std::size_t i = 0; i < from_plane.size(); ++i) {
            const double k = 2.0 * static_cast<double>(i + 1U);
            up -= from_plane[i] * std::sin(k * y) * std::cosh(k * x);
            across -= from_plane[i] * std::cos(k * y) * std::sinh(k * x);
        }
        const double s = std::sinh(across), c = std::cos(up);
        p = {std::remainder(zone->middle + degrees(std::atan2(s, c)), 360.0), degrees(std::atan(from_conformal(std::sin(up) / std::hypot(s, c))))};
        return true;
    }
    const Europe europe;
    const double x = (p.x - europe_east) / europe.scale, y = (p.y - europe_north) * europe.scale, way = std::hypot(x, y);
    if (way == 0.0) {
        p = {10.0, 52.0};
        return true;
    }
    if (way > 2.0 * authalic_radius) return false;
    const double c = 2.0 * std::asin(way / (2.0 * authalic_radius));
    const double wanted = std::clamp(std::cos(c) * europe.sine + y * std::sin(c) * europe.cosine / way, -1.0, 1.0);
    double s = wanted;
    for (int i = 0; i < 6; ++i) s = std::clamp(s + (wanted - authalic(s)) / authalic_slope(s), -1.0, 1.0);
    p = {std::remainder(10.0 + degrees(std::atan2(x * std::sin(c), way * europe.cosine * std::cos(c) - y * europe.sine * std::sin(c))), 360.0), degrees(std::asin(s))};
    return true;
}

// ---- Ways on the ellipsoid ---------------------------------------------

// The shortest way after Vincenty. It finds none between places on opposite sides of the earth.
std::optional<double> shortest(const Point &p, const Point &q) {
    const double wide = radians(std::remainder(q.x - p.x, 360.0));
    const double u1 = std::atan((1.0 - f) * std::tan(radians(p.y))), u2 = std::atan((1.0 - f) * std::tan(radians(q.y)));
    const double s1 = std::sin(u1), c1 = std::cos(u1), s2 = std::sin(u2), c2 = std::cos(u2);
    double l = wide;
    for (int i = 0; i < 40; ++i) {
        const double sl = std::sin(l), cl = std::cos(l);
        // The difference of the latitudes keeps short ways exact.
        const double s = std::hypot(c2 * sl, std::sin(u2 - u1) + s1 * c2 * 2.0 * std::sin(l / 2.0) * std::sin(l / 2.0)), c = s1 * s2 + c1 * c2 * cl;
        if (s == 0.0) return c > 0.0 ? std::optional{0.0} : std::nullopt;
        const double way = std::atan2(s, c), sa = c1 * c2 * sl / s, ca = 1.0 - sa * sa;
        const double m = ca > 0.0 ? c - 2.0 * s1 * s2 / ca : 0.0;
        const double k = f / 16.0 * ca * (4.0 + f * (4.0 - 3.0 * ca));
        const double before = l;
        l = wide + (1.0 - k) * f * sa * (way + k * s * (m + k * c * (2.0 * m * m - 1.0)));
        if (std::fabs(l) > pi) return std::nullopt;
        if (std::fabs(l - before) > 1e-13 * std::max(1e-3, std::fabs(l))) continue;
        const double u = ca * e2 / (1.0 - e2);
        const double x = 1.0 + u / 16384.0 * (4096.0 + u * (-768.0 + u * (320.0 - 175.0 * u))), y = u / 1024.0 * (256.0 + u * (-128.0 + u * (74.0 - 47.0 * u)));
        const double less = y * s * (m + y / 4.0 * (c * (2.0 * m * m - 1.0) - y / 6.0 * m * (4.0 * s * s - 3.0) * (4.0 * m * m - 3.0)));
        return a * (1.0 - f) * x * (way - less);
    }
    return std::nullopt;
}

// The least value of a function with one low place between from and to
template <typename Function>
double least_between(double from, double to, const Function &function) {
    constexpr double part = 0.6180339887498949;
    double x = to - part * (to - from), y = from + part * (to - from), at_x = function(x), at_y = function(y);
    double best = std::min({function(from), function(to), at_x, at_y});
    for (int i = 0; i < 40; ++i) {
        if (at_x < at_y) {
            to = y, y = x, at_y = at_x;
            x = to - part * (to - from);
            at_x = function(x);
        } else {
            from = x, x = y, at_x = at_y;
            y = from + part * (to - from);
            at_y = function(y);
        }
        best = std::min({best, at_x, at_y});
    }
    return best;
}

struct Arc {
    Up from, to;
};

Up along(const Arc &arc, double share) {
    const double all = angle(arc.from, arc.to), s = std::sin(all);
    if (s < 1e-12) return arc.from;
    return arc.from * (std::sin((1.0 - share) * all) / s) + arc.to * (std::sin(share * all) / s);
}

struct Near {
    double angle = infinity;
    double share = 0.0; // Where on the arc
};
Near nearest(const Up &p, const Arc &arc) {
    const auto n = axis(arc.from, arc.to);
    const double square = dot(n, n);
    if (square > 0.0 && dot(cross(n, arc.from), p) > 0.0 && dot(cross(arc.to, n), p) > 0.0) {
        const double high = dot(p - arc.from, n) / std::sqrt(square);
        const auto foot = p - n * (dot(p, n) / square);
        return {std::atan2(std::fabs(high), size(foot)), std::clamp(angle(arc.from, unit(foot)) / angle(arc.from, arc.to), 0.0, 1.0)};
    }
    const double first = angle(p, arc.from), second = angle(p, arc.to);
    return first <= second ? Near{first, 0.0} : Near{second, 1.0};
}

struct Corners {
    std::vector<Point> places;
    std::vector<Up> ups;
    std::vector<Arc> arcs; // A point is one too.
};
Corners corners_of(const Geometry &shape) {
    Corners out;
    const auto add = [&](const Point &p) {
        out.places.push_back(p);
        out.ups.push_back(up_at(p));
    };
    const auto add_path = [&](const Path &path) {
        for (std::size_t i = 0; i < path.size(); ++i) {
            add(path[i]);
            if (i != 0U) out.arcs.push_back({out.ups[out.ups.size() - 2U], out.ups.back()});
        }
    };
    for (const auto &point : shape.points) {
        add(point);
        out.arcs.push_back({out.ups.back(), out.ups.back()});
    }
    for (const auto &line : shape.lines) add_path(line);
    for (const auto &area : shape.areas) for (const auto &ring : area) add_path(ring);
    return out;
}

template <typename Visit>
void each_path(const Geometry &shape, const Visit &visit) {
    for (const auto &point : shape.points) visit(Path{point}, false);
    for (const auto &line : shape.lines) visit(line, false);
    for (const auto &area : shape.areas) for (const auto &ring : area) visit(ring, true);
}

} // namespace

// ---- Systems -----------------------------------------------------------

std::vector<System> systems() {
    std::vector<System> out{{3035, "ETRS89 / LAEA Europe"}, {3395, "WGS 84 / World Mercator"}, {3857, "WGS 84 / Pseudo-Mercator"}, {4258, "ETRS89", true}, {4326, "WGS 84", true}};
    const auto zones = [&](int first, int from, int to, const std::string &name, char side) {
        for (int i = from; i <= to; ++i) out.push_back({first + i, name + " / UTM zone " + std::to_string(i) + side});
    };
    zones(25800, 28, 38, "ETRS89", 'N');
    zones(26900, 1, 23, "NAD83", 'N');
    zones(32600, 1, 60, "WGS 84", 'N');
    zones(32700, 1, 60, "WGS 84", 'S');
    std::sort(out.begin(), out.end(), [](const auto &one, const auto &two) { return one.srid < two.srid; });
    return out;
}

std::optional<System> find_system(int srid) {
    static const auto known = systems();
    const auto found = std::lower_bound(known.begin(), known.end(), srid, [](const System &one, int wanted) { return one.srid < wanted; });
    return found != known.end() && found->srid == srid ? std::optional{*found} : std::nullopt;
}

bool in_degrees(int srid) { return srid == 4326 || srid == 4258; }

bool transform(int from, int to, Point &point) {
    if (from == to || (in_degrees(from) && in_degrees(to))) return true;
    if (!in_degrees(from) && !to_degrees(from, point)) return false;
    if (!in_degrees(to) && !from_degrees(to, point)) return false;
    point.x += 0.0;
    point.y += 0.0;
    return std::isfinite(point.x) && std::isfinite(point.y);
}

Up up_at(const Point &p) {
    const double c = cos_of(p.y);
    return {c * cos_of(p.x), c * sin_of(p.x), sin_of(p.y)};
}

// ---- Caps and planes ---------------------------------------------------

Cap cap_of(const Geometry &shape) {
    const auto corners = corners_of(shape);
    Up sum;
    for (const auto &up : corners.ups) sum = sum + up;
    if (size(sum) < 1e-9) return {{0.0, 0.0, 1.0}, pi};
    Cap out{unit(sum), 0.0};
    for (const auto &up : corners.ups) out.angle = std::max(out.angle, angle(out.middle, up));
    return out;
}

bool apart(const Cap &one, const Cap &two) { return angle(one.middle, two.middle) > one.angle + two.angle + 1e-9; }

Cap join(const Cap &one, const Cap &two) {
    const double between = angle(one.middle, two.middle);
    if (between + two.angle <= one.angle) return one;
    if (between + one.angle <= two.angle) return two;
    const double all = (between + one.angle + two.angle) / 2.0;
    if (all >= pi / 2.0 || between < 1e-12) return {one.middle, std::max(all, between + two.angle)};
    return {unit(along({one.middle, two.middle}, (all - one.angle) / between)), all};
}

Geometry flat(const Geometry &shape, const Up &middle) {
    const auto east = unit(std::fabs(middle.z) < 0.9 ? cross({0.0, 0.0, 1.0}, middle) : cross({0.0, 1.0, 0.0}, middle));
    const auto north = cross(middle, east);
    const auto place = [&](Point &p) {
        const auto up = up_at(p);
        const double high = dot(up, middle);
        p = {dot(up, east) / high, dot(up, north) / high};
    };
    auto out = shape;
    out.srid = 0;
    out.members.clear();
    if (out.type == geometry::Type::GeometryCollection) for (const auto &member : shape.members) out.members.push_back(flat(member, middle));
    for (auto &point : out.points) place(point);
    for (auto &line : out.lines) for (auto &point : line) place(point);
    for (auto &area : out.areas) for (auto &ring : area) for (auto &point : ring) place(point);
    return out;
}

// ---- Measures ----------------------------------------------------------

double distance(const Point &p, const Point &q) {
    if (const auto way = shortest(p, q)) return *way;
    // Every way crosses the circle of places that are as far from one as from the other.
    const auto n = unit(up_at(p) - up_at(q));
    const auto first = unit(cross(n, std::fabs(n.z) < 0.9 ? Up{0.0, 0.0, 1.0} : Up{1.0, 0.0, 0.0})), second = cross(n, first);
    const auto over = [&](double turn) {
        const auto place = place_at(first * std::cos(turn) + second * std::sin(turn));
        return shortest(p, place).value_or(infinity) + shortest(place, q).value_or(infinity);
    };
    constexpr int steps = 72;
    constexpr double step = 2.0 * pi / steps;
    int best = 0;
    double least = infinity;
    for (int i = 0; i < steps; ++i) {
        if (const double way = over(i * step); way < least) least = way, best = i;
    }
    return least_between((best - 1) * step, (best + 1) * step, over);
}

double distance(const Geometry &one, const Geometry &two, bool sphere, Status &limit) {
    const std::array<Corners, 2> sides{corners_of(one), corners_of(two)};
    const auto each = [&](const auto &visit) {
        for (std::size_t side = 0; side < 2U; ++side) {
            for (std::size_t i = 0; i < sides[side].ups.size(); ++i) {
                if (limit.ok()) limit = statement_limits.check();
                if (!limit.ok()) return;
                for (const auto &arc : sides[1U - side].arcs) visit(sides[side].places[i], arc, nearest(sides[side].ups[i], arc));
            }
        }
    };
    double least = infinity;
    each([&](const Point &, const Arc &, const Near &near) { least = std::min(least, near.angle); });
    if (sphere) return least * sphere_radius;
    // Only what can be nearer on the ellipsoid is measured there.
    double best = least * most_scale * (1.0 + 1e-9) + 1e-6;
    each([&](const Point &p, const Arc &arc, const Near &near) {
        if (near.angle * least_scale > best) return;
        const double all = angle(arc.from, arc.to);
        const double aside = all > 0.0 ? (0.02 * near.angle + 1e-9) / all : 0.0;
        const auto at = [&](double share) { return distance(p, place_at(share <= 0.0 ? arc.from : share >= 1.0 ? arc.to : along(arc, share))); };
        best = std::min(best, all > 0.0 ? least_between(std::max(0.0, near.share - aside), std::min(1.0, near.share + aside), at) : at(0.0));
    });
    return best;
}

double length_of(const Path &path) {
    double sum = 0.0;
    for (std::size_t i = 1; i < path.size(); ++i) sum += distance(path[i - 1U], path[i]);
    return sum;
}

double area_of(const Geometry &shape) {
    // How much more of the area below a latitude there is than on the sphere of the verticals
    const auto more = [](double s) {
        const double rest = 1.0 - s * s;
        return rest < 1e-6 ? std::copysign((1.0 - authalic_slope(1.0)) / 2.0, s) : (authalic(s) - s) / rest;
    };
    constexpr std::array<double, 5> places{0.0, 0.5384693101056831, -0.5384693101056831, 0.9061798459386640, -0.9061798459386640};
    constexpr std::array<double, 5> weights{0.5688888888888889, 0.4786286704993665, 0.4786286704993665, 0.2369268850561891, 0.2369268850561891};
    double sum = 0.0;
    for (const auto &area : shape.areas) {
        for (std::size_t r = 0; r < area.size(); ++r) {
            std::vector<Up> ups;
            for (const auto &point : area[r]) ups.push_back(up_at(point));
            const auto &zero = ups.front();
            double turn = 0.0;
            for (std::size_t i = 1; i < ups.size(); ++i) {
                const Arc arc{ups[i - 1U], ups[i]};
                turn += 2.0 * std::atan2(dot(zero, cross(arc.from - zero, arc.to - zero)), 1.0 + dot(zero, arc.from) + dot(arc.from, arc.to) + dot(arc.to, zero));
                const auto n = axis(arc.from, arc.to);
                const double all = angle(arc.from, arc.to);
                if (all == 0.0) continue;
                const auto steps = std::ceil(all / 0.1);
                double inside = 0.0;
                for (double step = 0.0; step < steps; step += 1.0) {
                    for (std::size_t k = 0; k < places.size(); ++k) inside += weights[k] / 2.0 * more(std::clamp(along(arc, (step + 0.5 + places[k] / 2.0) / steps).z, -1.0, 1.0));
                }
                turn -= n.z / size(n) * all * inside / steps;
            }
            sum += (r == 0U ? 1.0 : -1.0) * std::fabs(turn);
        }
    }
    return sum * authalic_radius * authalic_radius;
}

std::optional<Point> middle_of(const Geometry &shape) {
    Up sum;
    for (const auto &area : shape.areas) {
        for (std::size_t r = 0; r < area.size(); ++r) {
            Up ring, corners;
            for (std::size_t i = 1; i < area[r].size(); ++i) {
                const auto from = up_at(area[r][i - 1U]), to = up_at(area[r][i]);
                const auto n = axis(from, to);
                if (size(n) > 0.0) ring = ring + n * (angle(from, to) / size(n));
                corners = corners + to;
            }
            sum = sum + ring * ((dot(ring, corners) < 0.0) == (r == 0U) ? -1.0 : 1.0);
        }
    }
    if (size(sum) == 0.0) {
        for (const auto &line : shape.lines) {
            for (std::size_t i = 1; i < line.size(); ++i) {
                const auto from = up_at(line[i - 1U]), to = up_at(line[i]);
                sum = sum + (from + to) * std::tan(angle(from, to) / 2.0);
            }
        }
    }
    if (size(sum) == 0.0) for (const auto &up : corners_of(shape).ups) sum = sum + up;
    if (size(sum) < 1e-300) return std::nullopt;
    return place_at(unit(sum));
}

std::optional<geometry::Box> box_of(const Geometry &shape, double metres) {
    if (shape.empty()) return std::nullopt;
    constexpr geometry::Box all{-180.0, -90.0, 180.0, 90.0};
    geometry::Box box{infinity, infinity, -infinity, -infinity};
    bool around = false; // All longitudes
    each_path(shape, [&](const Path &path, bool ring) {
        double x = path.front().x;
        for (std::size_t i = 0; i < path.size(); ++i) {
            box.y1 = std::min(box.y1, path[i].y);
            box.y2 = std::max(box.y2, path[i].y);
            if (i != 0U) {
                const double step = std::remainder(path[i].x - path[i - 1U].x, 360.0);
                around = around || std::fabs(step) > 179.999999;
                x += step;
                const Arc arc{up_at(path[i - 1U]), up_at(path[i])};
                const auto n = axis(arc.from, arc.to);
                if (const double square = dot(n, n); square > 0.0) {
                    // An arc can go nearer to a pole than its ends.
                    const auto top = Up{0.0, 0.0, 1.0} - n * (n.z / square);
                    const double way = size(top);
                    for (const double side : {1.0, -1.0}) {
                        if (way < 1e-9 || dot(cross(n, arc.from), top) * side <= 0.0 || dot(cross(arc.to, n), top) * side <= 0.0) continue;
                        const double high = degrees(std::atan2(way, std::fabs(n.z) / std::sqrt(square))) * side;
                        box.y1 = std::min(box.y1, high);
                        box.y2 = std::max(box.y2, high);
                    }
                }
            }
            box.x1 = std::min(box.x1, x);
            box.x2 = std::max(box.x2, x);
        }
        if (ring && std::fabs(x - path.front().x) > 180.0) { // Around a pole
            around = true;
            Geometry one;
            one.lines = {path};
            (cap_of(one).middle.z < 0.0 ? box.y1 : box.y2) = cap_of(one).middle.z < 0.0 ? -90.0 : 90.0;
        }
    });
    if (metres > 0.0) {
        const double far = degrees(metres / least_scale) * (1.0 + 1e-9);
        box.y1 -= far;
        box.y2 += far;
        const double high = std::max(std::fabs(box.y1), std::fabs(box.y2));
        if (!(far < 90.0)) return all;
        if (high >= 90.0) around = true;
        else {
            const double wide = degrees(std::asin(std::min(1.0, sin_of(far) / cos_of(high))));
            box.x1 -= wide;
            box.x2 += wide;
        }
    }
    if (box.y1 < -89.999999 || box.y2 > 89.999999 || box.x1 <= -180.0 || box.x2 >= 180.0) around = true;
    if (around) box.x1 = -180.0, box.x2 = 180.0;
    box.y1 = std::max(-90.0, box.y1);
    box.y2 = std::min(90.0, box.y2);
    return box;
}

} // namespace ugarit::dbms::earth
