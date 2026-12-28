#pragma once

// Coordinate systems of the earth, and lines and areas on its ellipsoid (WGS 84). The line between
// two places is the arc between their verticals, which is less than 0.2 % longer than the shortest way.

#include "geometry.hpp"

#include <optional>
#include <string>
#include <vector>

namespace ugarit::dbms::earth {

using geometry::Geometry;
using geometry::Point;

struct System {
    int srid = 0;
    std::string name;
    bool degrees = false; // Longitude and latitude. Others are in metres.
};
[[nodiscard]] std::optional<System> find_system(int srid);
[[nodiscard]] std::vector<System> systems();
[[nodiscard]] bool in_degrees(int srid);

// False where the new system has no place for the point.
[[nodiscard]] bool transform(int from, int to, Point &point);

// Direction of the vertical, of length 1
struct Up {
    double x = 0.0, y = 0.0, z = 0.0;
};
[[nodiscard]] Up up_at(const Point &place);

// Everything in it is not farther from the middle than this angle.
struct Cap {
    Up middle;
    double angle = 0.0;
};
[[nodiscard]] Cap cap_of(const Geometry &shape);
[[nodiscard]] Cap join(const Cap &one, const Cap &two);
[[nodiscard]] bool apart(const Cap &one, const Cap &two);

// On a plane that touches the earth in the middle, where the arcs are straight lines. All must
// be nearer than a quarter of the way around the earth.
[[nodiscard]] Geometry flat(const Geometry &shape, const Up &middle);

// Metres. The shapes do not meet.
[[nodiscard]] double distance(const Geometry &one, const Geometry &two, bool sphere, framework::Status &limit);
[[nodiscard]] double distance(const Point &one, const Point &two);
[[nodiscard]] double length_of(const geometry::Path &path);
[[nodiscard]] double area_of(const Geometry &shape); // Each area is smaller than half of the earth.
[[nodiscard]] std::optional<Point> middle_of(const Geometry &shape);

// Longitudes and latitudes with everything that is not farther away than this. All longitudes
// when it crosses the date line or has a pole.
[[nodiscard]] std::optional<geometry::Box> box_of(const Geometry &shape, double metres);

} // namespace ugarit::dbms::earth
