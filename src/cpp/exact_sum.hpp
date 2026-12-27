#pragma once

// The sum of DOUBLE values, rounded only once. It does not depend on the order of the
// values, so several threads get the same result as one.

#include <cmath>
#include <cstddef>
#include <utility>
#include <vector>

namespace ugarit::dbms {

class ExactSum {
public:
    void add(double value) {
        if (!std::isfinite(value)) {
            special_ += value;
            return;
        }
        // Parts that do not overlap, from the smallest to the largest (Shewchuk)
        std::size_t kept = 0;
        for (double part : parts_) {
            if (std::fabs(value) < std::fabs(part)) std::swap(value, part);
            const double high = value + part;
            const double low = part - (high - value);
            if (low != 0.0) parts_[kept++] = low;
            value = high;
        }
        if (!std::isfinite(value)) { // Larger than a DOUBLE
            special_ += value;
            parts_.clear();
            return;
        }
        parts_.resize(kept);
        if (value != 0.0 || parts_.empty()) parts_.push_back(value);
    }

    void add(const ExactSum &other) {
        special_ += other.special_;
        for (const double part : other.parts_) add(part);
    }

    // To store it and to go on later. A value that was added can only be taken back with add(-value) while the sum is finite.
    ExactSum() = default;
    ExactSum(std::vector<double> parts, double special) : parts_(std::move(parts)), special_(special) {}
    [[nodiscard]] const std::vector<double> &parts() const { return parts_; }
    [[nodiscard]] double special() const { return special_; }
    [[nodiscard]] bool finite() const { return special_ == 0.0; }

    [[nodiscard]] double value() const {
        if (special_ != 0.0 || std::isnan(special_)) return special_;
        if (parts_.empty()) return 0.0;
        std::size_t i = parts_.size() - 1U;
        double high = parts_[i], low = 0.0;
        while (i > 0U && low == 0.0) {
            const double before = high, part = parts_[--i];
            high = before + part;
            low = part - (high - before);
        }
        // Halfway between two DOUBLE values the rest decides.
        if (i > 0U && ((low < 0.0 && parts_[i - 1U] < 0.0) || (low > 0.0 && parts_[i - 1U] > 0.0))) {
            const double twice = low * 2.0, rounded = high + twice;
            if (twice == rounded - high) high = rounded;
        }
        return high;
    }

private:
    std::vector<double> parts_;
    double special_ = 0.0; // Infinities and NaN
};

} // namespace ugarit::dbms
