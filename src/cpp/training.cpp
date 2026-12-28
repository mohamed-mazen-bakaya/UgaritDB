#include "training.hpp"

#include "statement_context.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <cmath>
#include <functional>
#include <limits>
#include <map>
#include <numeric>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace ugarit::dbms::training {
namespace {

using framework::ColumnType;
using framework::Status;
using sql::Value;
using Numbers = std::vector<double>;

constexpr std::size_t most_classes = 1000, most_features = 5000;

Status refuse(std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, std::move(message)); }

// ---- The file: Protocol Buffers ----

class Writer {
public:
    void whole(std::uint32_t field, std::uint64_t value) {
        varint(field << 3U);
        varint(value);
    }
    void text(std::uint32_t field, std::string_view value) {
        varint((field << 3U) | 2U);
        varint(value.size());
        bytes_.insert(bytes_.end(), value.begin(), value.end());
    }
    void part(std::uint32_t field, const Writer &value) { text(field, {reinterpret_cast<const char *>(value.bytes_.data()), value.bytes_.size()}); }
    std::vector<std::uint8_t> &&take() { return std::move(bytes_); }

private:
    void varint(std::uint64_t value) {
        for (; value >= 128U; value >>= 7U) bytes_.push_back(static_cast<std::uint8_t>(value | 128U));
        bytes_.push_back(static_cast<std::uint8_t>(value));
    }
    std::vector<std::uint8_t> bytes_;
};

using Dims = std::vector<std::int64_t>;
using Texts = std::vector<std::string>;
enum Type : std::uint32_t { Float = 1, Int64 = 7, String = 8, Bool = 9, Double = 11 };

class File {
public:
    void input(const std::string &name, Type type) { slot(11U, name, tensor_type(type)); }
    void output(const std::string &name, Type type, std::int64_t columns) { slot(12U, name, tensor_type(type, columns)); }
    void output_map(const std::string &name) { // Of texts to FLOAT, one for each row
        Writer map, value, sequence, type;
        map.whole(1U, String);
        map.part(2U, tensor_type(Float, 0));
        value.part(5U, map);
        sequence.part(1U, value);
        type.part(4U, sequence);
        slot(12U, name, type);
    }
    std::string constant(Type type, const Dims &dims, const std::vector<double> &values) {
        Writer out = head(type, dims);
        std::string raw;
        const auto add = [&](std::uint64_t bits, std::size_t size) {
            for (std::size_t i = 0; i < size; ++i) raw.push_back(static_cast<char>(bits >> (8U * i)));
        };
        for (const double value : values) {
            if (type == Double) add(std::bit_cast<std::uint64_t>(value), 8U);
            else if (type == Bool) add(value != 0.0 ? 1U : 0U, 1U);
            else add(static_cast<std::uint64_t>(static_cast<std::int64_t>(value)), 8U);
        }
        out.text(9U, raw);
        return add_constant(std::move(out));
    }
    std::string constant(const std::vector<std::int64_t> &values) {
        Writer out = head(Int64, {static_cast<std::int64_t>(values.size())});
        for (const auto value : values) out.whole(7U, static_cast<std::uint64_t>(value));
        return add_constant(std::move(out));
    }
    std::string constant(const Texts &values) {
        Writer out = head(String, {static_cast<std::int64_t>(values.size())});
        for (const auto &value : values) out.text(6U, value);
        return add_constant(std::move(out));
    }

    struct Node {
        Writer attributes;
        void set(const std::string &name, std::int64_t value) {
            Writer one;
            one.text(1U, name);
            one.whole(3U, static_cast<std::uint64_t>(value));
            one.whole(20U, 2U);
            attributes.part(5U, one);
        }
        void set(const std::string &name, const std::string &value) {
            Writer one;
            one.text(1U, name);
            one.text(4U, value);
            one.whole(20U, 3U);
            attributes.part(5U, one);
        }
        void set(const std::string &name, const std::vector<std::int64_t> &values) {
            Writer one;
            one.text(1U, name);
            for (const auto value : values) one.whole(8U, static_cast<std::uint64_t>(value));
            one.whole(20U, 7U);
            attributes.part(5U, one);
        }
        void set(const std::string &name, const Texts &values) {
            Writer one;
            one.text(1U, name);
            for (const auto &value : values) one.text(9U, value);
            one.whole(20U, 8U);
            attributes.part(5U, one);
        }
        void set(const std::string &name, const Numbers &values) { // As a tensor of DOUBLE values
            Writer one, tensor = head(Double, {static_cast<std::int64_t>(values.size())});
            std::string raw;
            for (const double value : values) {
                const auto bits = std::bit_cast<std::uint64_t>(value);
                for (unsigned i = 0; i < 64U; i += 8U) raw.push_back(static_cast<char>(bits >> i));
            }
            tensor.text(9U, raw);
            one.text(1U, name);
            one.part(5U, tensor);
            one.whole(20U, 4U);
            attributes.part(5U, one);
        }
    };
    // Gives the name of its result.
    std::string add(const std::string &op, const Texts &inputs, const std::string &output = {}, const std::function<void(Node &)> &with = {}, bool learning = false) {
        Writer out;
        for (const auto &input : inputs) out.text(1U, input);
        const auto name = output.empty() ? fresh() : output;
        out.text(2U, name);
        out.text(4U, op);
        if (learning) out.text(7U, "ai.onnx.ml");
        Node node;
        if (with) with(node);
        const auto attributes = node.attributes.take();
        auto all = out.take();
        all.insert(all.end(), attributes.begin(), attributes.end());
        nodes_.push_back(std::move(all));
        return name;
    }
    std::vector<std::uint8_t> finish() {
        Writer graph, model;
        for (const auto &node : nodes_) graph.text(1U, {reinterpret_cast<const char *>(node.data()), node.size()});
        graph.text(2U, "model");
        for (const auto &constant : constants_) graph.part(5U, constant);
        for (const auto &[field, slot] : slots_) graph.part(field, slot);
        model.whole(1U, 8U);
        model.text(2U, "UgaritDB");
        model.part(7U, graph);
        for (const auto &[domain, version] : {std::pair{"", 18U}, std::pair{"ai.onnx.ml", 3U}}) {
            Writer set;
            set.text(1U, domain);
            set.whole(2U, version);
            model.part(8U, set);
        }
        return model.take();
    }

private:
    static Writer head(Type type, const Dims &dims) {
        Writer out;
        for (const auto dim : dims) out.whole(1U, static_cast<std::uint64_t>(dim));
        out.whole(2U, type);
        return out;
    }
    static Writer tensor_type(Type type, std::int64_t columns = 1) { // Any number of rows. Without columns: one value
        Writer tensor, shape, out;
        tensor.whole(1U, type);
        if (columns > 0) {
            Writer rows, wide;
            rows.text(2U, "N");
            wide.whole(1U, static_cast<std::uint64_t>(columns));
            shape.part(1U, rows);
            shape.part(1U, wide);
        }
        tensor.part(2U, shape);
        out.part(1U, tensor);
        return out;
    }
    void slot(std::uint32_t field, const std::string &name, const Writer &type) {
        Writer out;
        out.text(1U, name);
        out.part(2U, type);
        slots_.emplace_back(field, std::move(out));
    }
    // Names of inputs come from columns, so these begin differently.
    std::string fresh() { return "/" + std::to_string(++last_); }
    std::string add_constant(Writer &&tensor) {
        const auto name = fresh();
        tensor.text(8U, name);
        constants_.push_back(std::move(tensor));
        return name;
    }

    std::vector<std::vector<std::uint8_t>> nodes_;
    std::vector<Writer> constants_;
    std::vector<std::pair<std::uint32_t, Writer>> slots_;
    std::size_t last_ = 0;
};

// ---- Rows ----

// The same on all computers
class Random {
public:
    explicit Random(std::uint64_t seed) : state_(seed) {}
    std::uint64_t next() {
        auto z = state_ += 0x9e3779b97f4a7c15U;
        z = (z ^ (z >> 30U)) * 0xbf58476d1ce4e5b9U;
        z = (z ^ (z >> 27U)) * 0x94d049bb133111ebU;
        return z ^ (z >> 31U);
    }
    std::size_t below(std::size_t end) { return static_cast<std::size_t>(next() % end); }
    double share() { return static_cast<double>(next() >> 11U) * 0x1.0p-53; }

private:
    std::uint64_t state_;
};

struct Feature { // A column of the query
    std::string name;
    bool text = false;
    Texts classes{};    // Of a text. Each is a column of the matrix.
    double usual = 0.0; // Instead of NULL
};

struct Data {
    std::vector<Feature> features;
    std::size_t rows = 0, columns = 0;
    Numbers x; // One column after the other
    Numbers y;
    Texts classes; // What the numbers in y stand for
    ColumnType target = ColumnType::DOUBLE;

    const double *column(std::size_t c) const { return x.data() + c * rows; }
};

bool number_of(const Value &value, double &out) {
    if (const auto *whole = std::get_if<std::int64_t>(&value)) out = static_cast<double>(*whole);
    else if (const auto *real = std::get_if<double>(&value)) out = *real;
    else if (const auto *flag = std::get_if<bool>(&value)) out = *flag ? 1.0 : 0.0;
    else if (const auto *text = std::get_if<std::string>(&value)) {
        const auto read = std::from_chars(text->data(), text->data() + text->size(), out);
        if (text->empty() || read.ec != std::errc{} || read.ptr != text->data() + text->size()) return false;
    }
    return std::isfinite(out);
}

std::string text_of(const Value &value) {
    if (const auto *whole = std::get_if<std::int64_t>(&value)) return std::to_string(*whole);
    if (const auto *flag = std::get_if<bool>(&value)) return *flag ? "true" : "false";
    if (const auto *text = std::get_if<std::string>(&value)) return *text;
    return {};
}
bool is_null(const Value &value) { return std::holds_alternative<std::monostate>(value); }

// Whether a column has numbers: BIGINT, DOUBLE, BOOL, or DECIMAL, whose values are texts
Status kind_of(const sql::QueryResult &result, std::size_t c, bool &number) {
    const auto type = result.columns[c].type;
    const auto kind = c < result.kinds.size() ? result.kinds[c].type : sql::LogicalType::Native;
    number = type != ColumnType::TEXT || kind == sql::LogicalType::Decimal;
    if (type == ColumnType::BLOB) return refuse("Column " + result.columns[c].name + " is a BLOB, which cannot be used for training");
    if (kind != sql::LogicalType::Native && kind != sql::LogicalType::Decimal) {
        return refuse("Column " + result.columns[c].name + " is no number and no text. Take parts of it in the query, such as EXTRACT(MONTH FROM day)");
    }
    return Status::Ok();
}

Status classes_of(const sql::QueryResult &result, std::size_t c, Texts &out) {
    std::map<std::string, std::size_t> found;
    const bool whole = result.columns[c].type == ColumnType::INT64;
    for (const auto &row : result.rows) {
        if (is_null(row[c])) continue;
        ++found[text_of(row[c])];
        if (found.size() > most_classes) return refuse("Column " + result.columns[c].name + " has more than " + std::to_string(most_classes) + " different values, which are too many for classes");
    }
    out.clear();
    for (const auto &[name, count] : found) out.push_back(name);
    if (whole) std::sort(out.begin(), out.end(), [](const auto &a, const auto &b) { return std::stoll(a) < std::stoll(b); });
    return Status::Ok();
}

Status read(sql::QueryResult &result, const std::string &target, bool classes, Data &out) {
    std::optional<std::size_t> y;
    for (std::size_t c = 0; c < result.columns.size(); ++c) {
        const auto &name = result.columns[c].name;
        if (!target.empty() && name == target) y = c;
        for (std::size_t other = 0; other < c; ++other) if (result.columns[other].name == name) return refuse("The query has two columns with the name " + name + ". Each column is an input of the model");
    }
    if (!target.empty() && !y) return refuse("The query has no column " + target);
    if (y) std::erase_if(result.rows, [&](const auto &row) { return is_null(row[*y]); });
    out.rows = result.rows.size();
    if (out.rows < 2U) return refuse("Training needs at least two rows" + std::string(y ? " with a value of " + target : ""));

    for (std::size_t c = 0; c < result.columns.size(); ++c) {
        bool number = false;
        auto status = kind_of(result, c, number);
        if (!status.ok()) return status;
        if (y == c) {
            out.target = result.columns[c].type;
            if (classes) {
                if (out.target == ColumnType::DOUBLE || (number && out.target == ColumnType::TEXT)) return refuse("The classes in " + target + " must be texts, whole numbers or BOOL");
                status = classes_of(result, c, out.classes);
                if (!status.ok()) return status;
                if (out.classes.size() < 2U) return refuse("All rows have the same value in " + target);
            } else if (!number) return refuse("Column " + target + " needs numbers. For classes use logistic_regression, or add (classes = true)");
            continue;
        }
        auto &feature = out.features.emplace_back();
        feature.name = result.columns[c].name;
        feature.text = !number;
        if (feature.text) status = classes_of(result, c, feature.classes);
        if (!status.ok()) return status;
        out.columns += feature.text ? feature.classes.size() : 1U;
    }
    if (out.columns == 0U) return refuse("The query needs at least one column besides " + target);
    if (out.columns > most_features) return refuse("The rows have " + std::to_string(out.columns) + " numbers, and at most " + std::to_string(most_features) + " are possible. Each value of a text is one");
    auto status = statement_limits.charge((out.columns + 1U) * out.rows * sizeof(double));
    if (!status.ok()) return status;
    out.x.assign(out.columns * out.rows, 0.0);

    std::size_t at = 0, f = 0;
    for (std::size_t c = 0; c < result.columns.size(); ++c) {
        status = statement_limits.check_now();
        if (!status.ok()) return status;
        const auto wrong = [&] { return refuse("Column " + result.columns[c].name + " has a value that is no number"); };
        if (y == c) {
            out.y.resize(out.rows);
            std::map<std::string_view, std::size_t> numbers;
            for (std::size_t i = 0; i < out.classes.size(); ++i) numbers[out.classes[i]] = i;
            for (std::size_t r = 0; r < out.rows; ++r) {
                const auto name = classes ? text_of(result.rows[r][c]) : std::string{};
                if (classes) out.y[r] = static_cast<double>(numbers[name]);
                else if (!number_of(result.rows[r][c], out.y[r])) return wrong();
            }
            continue;
        }
        auto &feature = out.features[f++];
        auto *to = out.x.data() + at * out.rows;
        if (feature.text) {
            std::map<std::string_view, std::size_t> numbers;
            for (std::size_t i = 0; i < feature.classes.size(); ++i) numbers[feature.classes[i]] = i;
            for (std::size_t r = 0; r < out.rows; ++r) {
                if (!is_null(result.rows[r][c])) to[numbers[std::get<std::string>(result.rows[r][c])] * out.rows + r] = 1.0;
            }
            at += feature.classes.size();
            continue;
        }
        double sum = 0.0;
        std::size_t known = 0;
        for (std::size_t r = 0; r < out.rows; ++r) {
            if (is_null(result.rows[r][c])) continue;
            if (!number_of(result.rows[r][c], to[r])) return wrong();
            sum += (to[r] - sum) / static_cast<double>(++known); // The mean
        }
        feature.usual = sum;
        for (std::size_t r = 0; r < out.rows; ++r) if (is_null(result.rows[r][c])) to[r] = sum;
        ++at;
    }
    result.rows.clear();
    return Status::Ok();
}

// ---- Linear models ----

struct Scale { // To a mean of 0 and a deviation of 1
    Numbers mean, deviation;
};
Scale scale(Data &data) {
    Scale out{Numbers(data.columns), Numbers(data.columns, 1.0)};
    const auto rows = static_cast<double>(data.rows);
    for (std::size_t c = 0; c < data.columns; ++c) {
        auto *x = data.x.data() + c * data.rows;
        double mean = 0.0, square = 0.0;
        for (std::size_t r = 0; r < data.rows; ++r) mean += x[r] / rows;
        for (std::size_t r = 0; r < data.rows; ++r) square += (x[r] - mean) * (x[r] - mean) / rows;
        const double deviation = std::sqrt(square);
        out.mean[c] = mean;
        if (deviation > 1e-12 * std::max(1.0, std::fabs(mean))) out.deviation[c] = deviation;
        for (std::size_t r = 0; r < data.rows; ++r) x[r] = (x[r] - mean) / out.deviation[c];
    }
    return out;
}

struct Linear { // For each result the factors of all columns, and what is added
    Numbers weights, bias;
};

// Back to the numbers as they were
void unscale(const Scale &scale, Linear &model) {
    const auto columns = scale.mean.size();
    for (std::size_t k = 0; k < model.bias.size(); ++k) {
        for (std::size_t c = 0; c < columns; ++c) {
            auto &weight = model.weights[c * model.bias.size() + k];
            weight /= scale.deviation[c];
            model.bias[k] -= weight * scale.mean[c];
        }
    }
}

Status linear_regression(const Data &data, double l2, Linear &out) {
    const auto n = data.columns;
    auto status = statement_limits.charge(n * n * sizeof(double));
    if (!status.ok()) return status;
    const double mean = std::accumulate(data.y.begin(), data.y.end(), 0.0, [&](double sum, double y) { return sum + y / static_cast<double>(data.rows); });
    Numbers a(n * n), b(n);
    for (std::size_t i = 0; i < n; ++i) {
        const auto *x = data.column(i);
        for (std::size_t j = 0; j <= i; ++j) a[i * n + j] = std::inner_product(x, x + data.rows, data.column(j), 0.0);
        for (std::size_t r = 0; r < data.rows; ++r) b[i] += x[r] * (data.y[r] - mean);
        // Columns that say the same share their part.
        a[i * n + i] += l2 + 1e-9 * static_cast<double>(data.rows);
        status = statement_limits.check_now();
        if (!status.ok()) return status;
    }
    // Cholesky
    for (std::size_t i = 0; i < n; ++i) {
        for (std::size_t j = 0; j <= i; ++j) {
            double sum = a[i * n + j];
            for (std::size_t k = 0; k < j; ++k) sum -= a[i * n + k] * a[j * n + k];
            a[i * n + j] = i == j ? std::sqrt(std::max(sum, 1e-300)) : sum / a[j * n + j];
        }
        status = statement_limits.check_now();
        if (!status.ok()) return status;
    }
    for (std::size_t i = 0; i < n; ++i) {
        for (std::size_t k = 0; k < i; ++k) b[i] -= a[i * n + k] * b[k];
        b[i] /= a[i * n + i];
    }
    for (std::size_t i = n; i-- > 0U;) {
        for (std::size_t k = i + 1U; k < n; ++k) b[i] -= a[k * n + i] * b[k];
        b[i] /= a[i * n + i];
    }
    out = {std::move(b), {mean}};
    return status;
}

// The least value of a smooth function, with L-BFGS
Status minimize(const std::function<Status(const Numbers &at, double &value, Numbers &slope)> &function, std::size_t steps, Numbers &at) {
    const auto dot = [](const Numbers &a, const Numbers &b) { return std::inner_product(a.begin(), a.end(), b.begin(), 0.0); };
    constexpr std::size_t kept = 10;
    std::vector<std::pair<Numbers, Numbers>> history;
    Numbers slope(at.size()), next(at.size()), next_slope(at.size());
    double value = 0.0;
    auto status = function(at, value, slope);
    const double first = std::sqrt(dot(slope, slope));
    for (std::size_t step = 0; step < steps && status.ok(); ++step) {
        if (std::sqrt(dot(slope, slope)) <= 1e-8 * std::max(1.0, first)) break;
        auto way = slope;
        std::vector<double> shares(history.size());
        for (std::size_t i = history.size(); i-- > 0U;) {
            const auto &[moved, changed] = history[i];
            shares[i] = dot(moved, way) / dot(moved, changed);
            for (std::size_t k = 0; k < way.size(); ++k) way[k] -= shares[i] * changed[k];
        }
        const double size = history.empty() ? 1.0 / std::max(1.0, first) : dot(history.back().first, history.back().second) / dot(history.back().second, history.back().second);
        for (auto &one : way) one *= size;
        for (std::size_t i = 0; i < history.size(); ++i) {
            const auto &[moved, changed] = history[i];
            const double share = shares[i] - dot(changed, way) / dot(moved, changed);
            for (std::size_t k = 0; k < way.size(); ++k) way[k] += share * moved[k];
        }
        const double down = dot(slope, way);
        double far = 1.0, next_value = 0.0;
        bool better = false;
        for (int half = 0; half < 40 && !better && status.ok(); ++half, far /= 2.0) {
            for (std::size_t k = 0; k < at.size(); ++k) next[k] = at[k] - far * way[k];
            status = function(next, next_value, next_slope);
            better = next_value <= value - 1e-4 * far * down;
        }
        if (!better) break; // As exact as the numbers are
        Numbers moved(at.size()), changed(at.size());
        for (std::size_t k = 0; k < at.size(); ++k) moved[k] = next[k] - at[k], changed[k] = next_slope[k] - slope[k];
        if (dot(moved, changed) > 1e-14 * dot(changed, changed)) history.emplace_back(std::move(moved), std::move(changed));
        if (history.size() > kept) history.erase(history.begin());
        at.swap(next);
        slope.swap(next_slope);
        value = next_value;
    }
    return status;
}

// Chances from scores
void soft_max(double *scores, std::size_t count) {
    const double most = *std::max_element(scores, scores + count);
    double sum = 0.0;
    for (std::size_t k = 0; k < count; ++k) sum += scores[k] = std::exp(scores[k] - most);
    for (std::size_t k = 0; k < count; ++k) scores[k] /= sum;
}

Status logistic_regression(const Data &data, double l2, std::size_t steps, Linear &out) {
    const auto classes = data.classes.size(), rows = data.rows, columns = data.columns;
    const auto free = classes == 2U ? 1U : classes; // The score of the first of two classes is 0.
    auto status = statement_limits.charge(rows * classes * sizeof(double) + (columns + 1U) * free * 25U * sizeof(double));
    if (!status.ok()) return status;
    Numbers scores(rows * classes), at((columns + 1U) * free);
    status = minimize([&](const Numbers &w, double &value, Numbers &slope) {
        std::fill(scores.begin(), scores.end(), 0.0);
        for (std::size_t c = 0; c <= columns; ++c) {
            const auto *x = c < columns ? data.column(c) : nullptr;
            for (std::size_t k = 0; k < free; ++k) {
                const double weight = w[c * free + k];
                auto *to = scores.data() + (classes - free + k);
                for (std::size_t r = 0; r < rows; ++r) to[r * classes] += x == nullptr ? weight : weight * x[r];
            }
        }
        value = 0.0;
        for (std::size_t r = 0; r < rows; ++r) {
            auto *row = scores.data() + r * classes;
            const auto y = static_cast<std::size_t>(data.y[r]);
            const double most = *std::max_element(row, row + classes), own = row[y];
            double sum = 0.0;
            for (std::size_t k = 0; k < classes; ++k) sum += std::exp(row[k] - most);
            value += std::log(sum) + most - own;
            soft_max(row, classes);
            row[y] -= 1.0;
        }
        for (std::size_t c = 0; c <= columns; ++c) {
            const auto *x = c < columns ? data.column(c) : nullptr;
            for (std::size_t k = 0; k < free; ++k) {
                const auto *from = scores.data() + (classes - free + k);
                double sum = 0.0;
                for (std::size_t r = 0; r < rows; ++r) sum += x == nullptr ? from[r * classes] : from[r * classes] * x[r];
                const double weight = x == nullptr ? 0.0 : w[c * free + k];
                slope[c * free + k] = sum + l2 * weight;
                value += 0.5 * l2 * weight * weight;
            }
        }
        return statement_limits.check_now();
    }, steps, at);
    out = {Numbers(columns * classes), Numbers(classes)};
    for (std::size_t c = 0; c <= columns; ++c) {
        for (std::size_t k = 0; k < free; ++k) (c < columns ? out.weights : out.bias)[(c < columns ? c * classes : 0U) + classes - free + k] = at[c * free + k];
    }
    return status;
}

// ---- Trees ----

struct TreeNode {
    std::size_t column = 0; // Go to yes when its value is not greater than the limit.
    double limit = 0.0;
    std::size_t yes = 0, no = 0; // 0: a leaf
    Numbers values{};            // Of a leaf
};
using Tree = std::vector<TreeNode>;

// Each value as the number of its range, at most 255 ranges for a column
struct Ranges {
    std::vector<std::uint8_t> codes; // Like the matrix
    std::vector<Numbers> limits;     // Between the ranges of each column
};
Status ranges_of(const Data &data, Ranges &out) {
    auto status = statement_limits.charge(data.x.size());
    out.codes.resize(data.x.size());
    out.limits.resize(data.columns);
    for (std::size_t c = 0; c < data.columns && status.ok(); ++c) {
        const auto *x = data.column(c);
        Numbers sorted(x, x + data.rows);
        std::sort(sorted.begin(), sorted.end());
        auto &limits = out.limits[c];
        const auto between = [&](std::size_t i) { // Of the values at i - 1 and i
            const double middle = sorted[i - 1U] + (sorted[i] - sorted[i - 1U]) / 2.0;
            return middle < sorted[i] ? middle : sorted[i - 1U];
        };
        std::size_t different = 1;
        for (std::size_t i = 1; i < sorted.size(); ++i) different += sorted[i] != sorted[i - 1U] ? 1U : 0U;
        if (different <= 255U) {
            for (std::size_t i = 1; i < sorted.size(); ++i) if (sorted[i] != sorted[i - 1U]) limits.push_back(between(i));
        } else {
            for (std::size_t part = 1; part < 255U; ++part) {
                auto i = part * sorted.size() / 255U;
                while (i < sorted.size() && i > 0U && sorted[i] == sorted[i - 1U]) ++i;
                if (i < sorted.size() && i > 0U && (limits.empty() || between(i) > limits.back())) limits.push_back(between(i));
            }
        }
        auto *codes = out.codes.data() + c * data.rows;
        for (std::size_t r = 0; r < data.rows; ++r) codes[r] = static_cast<std::uint8_t>(std::lower_bound(limits.begin(), limits.end(), x[r]) - limits.begin());
        status = statement_limits.check_now();
    }
    return status;
}

struct Growing {
    const Data &data;
    const Ranges &ranges;
    std::size_t results;    // Values of a leaf
    const Numbers &pull;    // For each row and result, which way and how far it wants to go
    const Numbers &weight;  // For each row how much it counts
    std::size_t depth, least_rows, tried_columns;
    double l2;
    Random &random;
};

Status grow(const Growing &g, Tree &tree) {
    struct Todo {
        std::size_t node, from, to, depth;
    };
    std::vector<std::uint32_t> rows;
    for (std::size_t r = 0; r < g.data.rows; ++r) if (g.weight[r] > 0.0) rows.push_back(static_cast<std::uint32_t>(r));
    const auto wide = g.results + 2U; // The pulls, the weight and the number of rows
    std::vector<std::size_t> columns(g.data.columns);
    std::iota(columns.begin(), columns.end(), std::size_t{0});
    Numbers sums(256U * wide), left(wide), all(wide);
    tree.assign(1U, {});
    std::vector<Todo> todo{{0U, 0U, rows.size(), 0U}};
    const auto add = [&](Numbers &to, std::size_t at, std::uint32_t row) {
        for (std::size_t k = 0; k < g.results; ++k) to[at + k] += g.pull[row * g.results + k];
        to[at + g.results] += g.weight[row];
        to[at + g.results + 1U] += 1.0;
    };
    const auto good = [&](const Numbers &from) {
        double sum = 0.0;
        for (std::size_t k = 0; k < g.results; ++k) sum += from[k] * from[k];
        return sum / (from[g.results] + g.l2);
    };
    while (!todo.empty()) {
        const auto [node, from, to, depth] = todo.back();
        todo.pop_back();
        const auto status = statement_limits.check_now();
        if (!status.ok()) return status;
        std::fill(all.begin(), all.end(), 0.0);
        for (std::size_t i = from; i < to; ++i) add(all, 0U, rows[i]);
        double best = good(all) + 1e-9 * std::max(1.0, std::fabs(good(all)));
        std::optional<std::pair<std::size_t, std::size_t>> split; // Column and range
        const double least = static_cast<double>(g.least_rows);
        if (depth < g.depth && to - from >= 2U * g.least_rows) {
            // More than that only as long as none of them can divide the rows
            for (std::size_t t = 0; t < columns.size() && (t < g.tried_columns || !split); ++t) {
                if (g.tried_columns < columns.size()) std::swap(columns[t], columns[t + g.random.below(columns.size() - t)]);
                const auto c = columns[t];
                const auto count = g.ranges.limits[c].size();
                if (count == 0U) continue;
                const auto *codes = g.ranges.codes.data() + c * g.data.rows;
                std::fill(sums.begin(), sums.begin() + static_cast<std::ptrdiff_t>((count + 1U) * wide), 0.0);
                for (std::size_t i = from; i < to; ++i) add(sums, codes[rows[i]] * wide, rows[i]);
                std::fill(left.begin(), left.end(), 0.0);
                auto right = all;
                for (std::size_t range = 0; range < count; ++range) {
                    for (std::size_t k = 0; k < wide; ++k) left[k] += sums[range * wide + k], right[k] -= sums[range * wide + k];
                    if (left.back() < least) continue;
                    if (right.back() < least) break;
                    const double now = good(left) + good(right);
                    if (now > best) best = now, split = {c, range};
                }
            }
        }
        if (!split) {
            for (std::size_t k = 0; k < g.results; ++k) tree[node].values.push_back(all[k] / (all[g.results] + g.l2));
            continue;
        }
        const auto *codes = g.ranges.codes.data() + split->first * g.data.rows;
        const auto middle = static_cast<std::size_t>(std::partition(rows.begin() + static_cast<std::ptrdiff_t>(from), rows.begin() + static_cast<std::ptrdiff_t>(to),
                                                                    [&](std::uint32_t row) { return codes[row] <= split->second; }) - rows.begin());
        tree[node].column = split->first;
        tree[node].limit = g.ranges.limits[split->first][split->second];
        tree[node].yes = tree.size();
        tree[node].no = tree.size() + 1U;
        tree.resize(tree.size() + 2U);
        todo.push_back({tree[node].no, middle, to, depth + 1U});
        todo.push_back({tree[node].yes, from, middle, depth + 1U});
    }
    return Status::Ok();
}

const Numbers &leaf_of(const Data &data, const Tree &tree, std::size_t row) {
    std::size_t node = 0;
    while (tree[node].yes != 0U) node = data.x[tree[node].column * data.rows + row] <= tree[node].limit ? tree[node].yes : tree[node].no;
    return tree[node].values;
}

struct Forest {
    std::vector<Tree> trees;
    std::vector<std::size_t> first; // The result that the first value of a leaf of each tree belongs to
    Numbers base;                   // For each result, before the trees
    double share = 1.0;             // Of a value that counts
};

struct TreeOptions {
    std::size_t trees, depth, least_rows, columns;
    double rate, l2;
    std::uint64_t seed;
};

Status random_forest(const Data &data, const TreeOptions &options, bool one, Forest &out) {
    Ranges ranges;
    auto status = ranges_of(data, ranges);
    const auto results = std::max<std::size_t>(data.classes.size(), 1U);
    if (status.ok()) status = statement_limits.charge(data.rows * (results + 1U) * sizeof(double));
    if (!status.ok()) return status;
    Random random(options.seed);
    Numbers pull(data.rows * results), weight(data.rows, 1.0);
    out.base.assign(results, 0.0);
    // Near the mean, small numbers are more exact.
    if (data.classes.empty()) out.base[0] = std::accumulate(data.y.begin(), data.y.end(), 0.0, [&](double sum, double y) { return sum + y / static_cast<double>(data.rows); });
    out.share = 1.0 / static_cast<double>(options.trees);
    for (std::size_t t = 0; t < options.trees && status.ok(); ++t) {
        if (!one) { // As many rows as there are, some of them several times
            std::fill(weight.begin(), weight.end(), 0.0);
            for (std::size_t r = 0; r < data.rows; ++r) weight[random.below(data.rows)] += 1.0;
        }
        for (std::size_t r = 0; r < data.rows; ++r) {
            for (std::size_t k = 0; k < results; ++k) {
                pull[r * results + k] = weight[r] * (data.classes.empty() ? data.y[r] - out.base[0] : data.y[r] == static_cast<double>(k) ? 1.0 : 0.0);
            }
        }
        status = grow({data, ranges, results, pull, weight, options.depth, options.least_rows, options.columns, 0.0, random}, out.trees.emplace_back());
        out.first.push_back(0U);
    }
    return status;
}

Status boosted_trees(const Data &data, const TreeOptions &options, Forest &out) {
    Ranges ranges;
    auto status = ranges_of(data, ranges);
    const auto classes = data.classes.size();
    const std::size_t results = std::max<std::size_t>(classes, 1U), free = classes == 2U ? 1U : results;
    if (status.ok()) status = statement_limits.charge(data.rows * (results * 2U + 2U) * sizeof(double));
    if (!status.ok()) return status;
    Random random(options.seed);
    out.base.assign(results, 0.0);
    out.share = options.rate;
    const auto rows = static_cast<double>(data.rows);
    if (classes == 0U) {
        for (const double y : data.y) out.base[0] += y / rows;
    } else {
        Numbers counts(classes);
        for (const double y : data.y) counts[static_cast<std::size_t>(y)] += 1.0;
        for (std::size_t k = 0; k < classes; ++k) out.base[k] = std::log(counts[k] / rows);
        if (free == 1U) out.base = {0.0, out.base[1] - out.base[0]};
    }
    Numbers scores(data.rows * results), chances(data.rows * results), pull(data.rows), weight(data.rows, 1.0);
    for (std::size_t r = 0; r < data.rows; ++r) std::copy(out.base.begin(), out.base.end(), scores.begin() + static_cast<std::ptrdiff_t>(r * results));
    for (std::size_t t = 0; t < options.trees && status.ok(); ++t) {
        chances = scores;
        for (std::size_t r = 0; r < data.rows && classes != 0U; ++r) soft_max(chances.data() + r * results, results);
        for (std::size_t k = results - free; k < results && status.ok(); ++k) {
            for (std::size_t r = 0; r < data.rows; ++r) {
                const double chance = chances[r * results + k];
                pull[r] = classes == 0U ? data.y[r] - chance : (data.y[r] == static_cast<double>(k) ? 1.0 : 0.0) - chance;
                if (classes != 0U) weight[r] = std::max(chance * (1.0 - chance), 1e-12);
            }
            auto &tree = out.trees.emplace_back();
            out.first.push_back(k);
            status = grow({data, ranges, 1U, pull, weight, options.depth, options.least_rows, options.columns, options.l2, random}, tree);
            if (!status.ok()) break;
            for (std::size_t r = 0; r < data.rows; ++r) scores[r * results + k] += options.rate * leaf_of(data, tree, r)[0];
        }
    }
    return status;
}

// ---- Groups ----

Status k_means(const Data &data, std::size_t groups, std::size_t steps, std::uint64_t seed, Numbers &centers) {
    const auto rows = data.rows, columns = data.columns;
    auto status = statement_limits.charge(rows * 16U + groups * columns * 16U);
    if (!status.ok()) return status;
    const auto far = [&](std::size_t row, const Numbers &from, std::size_t group) {
        double sum = 0.0;
        for (std::size_t c = 0; c < columns; ++c) {
            const double way = data.x[c * rows + row] - from[group * columns + c];
            sum += way * way;
        }
        return sum;
    };
    Random random(seed);
    double least = std::numeric_limits<double>::infinity();
    for (int attempt = 0; attempt < 5; ++attempt) { // The best of a few beginnings
        Numbers now(groups * columns), nearest(rows, std::numeric_limits<double>::infinity());
        for (std::size_t g = 0; g < groups; ++g) { // Far from the ones before
            const double all = g == 0U ? 0.0 : std::accumulate(nearest.begin(), nearest.end(), 0.0);
            std::size_t row = random.below(rows);
            if (all > 0.0) {
                double place = random.share() * all;
                for (row = 0; row + 1U < rows && place >= nearest[row]; ++row) place -= nearest[row];
            }
            for (std::size_t c = 0; c < columns; ++c) now[g * columns + c] = data.x[c * rows + row];
            for (std::size_t r = 0; r < rows; ++r) nearest[r] = std::min(nearest[r], far(r, now, g));
            status = statement_limits.check_now();
            if (!status.ok()) return status;
        }
        double before = std::numeric_limits<double>::infinity(), sum = 0.0;
        for (std::size_t step = 0; step < steps; ++step) {
            Numbers sums(groups * columns), counts(groups);
            sum = 0.0;
            for (std::size_t r = 0; r < rows; ++r) {
                std::size_t best = 0;
                double way = far(r, now, 0U);
                for (std::size_t g = 1; g < groups; ++g) if (const double other = far(r, now, g); other < way) way = other, best = g;
                sum += way;
                counts[best] += 1.0;
                for (std::size_t c = 0; c < columns; ++c) sums[best * columns + c] += data.x[c * rows + r];
                status = statement_limits.check();
                if (!status.ok()) return status;
            }
            if (!(sum < before)) break;
            before = sum;
            for (std::size_t g = 0; g < groups; ++g) {
                for (std::size_t c = 0; c < columns && counts[g] > 0.0; ++c) now[g * columns + c] = sums[g * columns + c] / counts[g];
            }
        }
        if (sum < least) least = sum, centers = std::move(now);
    }
    return status;
}

// ---- The file of a model ----

// All numbers of a row, in the order of the matrix
std::string inputs(File &file, const Data &data) {
    Texts parts;
    for (const auto &feature : data.features) {
        file.input(feature.name, feature.text ? String : Double);
        if (feature.text) {
            if (feature.classes.empty()) continue; // Only NULL
            const auto hot = file.add("OneHotEncoder", {feature.name}, {}, [&](auto &node) { node.set("cats_strings", feature.classes), node.set("zeros", std::int64_t{1}); }, true);
            const auto size = file.constant({-1, static_cast<std::int64_t>(feature.classes.size())});
            parts.push_back(file.add("Cast", {file.add("Reshape", {hot, size})}, {}, [](auto &node) { node.set("to", std::int64_t{Double}); }));
        } else {
            parts.push_back(file.add("Where", {file.add("IsNaN", {feature.name}), file.constant(Double, {1, 1}, {feature.usual}), feature.name}));
        }
    }
    return file.add("Concat", parts, {}, [](auto &node) { node.set("axis", std::int64_t{1}); });
}

void write_value(File &file, const std::string &from) {
    file.output("value", Double, 1);
    (void)file.add("Identity", {from}, "value");
}

// From chances: the class with the highest one, and all of them
void write_classes(File &file, const Data &data, const std::string &chances) {
    const auto best = file.add("ArgMax", {chances}, {}, [](auto &node) { node.set("axis", std::int64_t{1}), node.set("keepdims", std::int64_t{1}); });
    std::string labels;
    Type type = String;
    if (data.target == ColumnType::INT64) {
        std::vector<std::int64_t> numbers;
        for (const auto &name : data.classes) numbers.push_back(std::stoll(name));
        labels = file.constant(numbers);
        type = Int64;
    } else if (data.target == ColumnType::BOOL) {
        labels = file.constant(Bool, {2}, {0.0, 1.0});
        type = Bool;
    } else labels = file.constant(data.classes);
    file.output("label", type, 1);
    (void)file.add("Gather", {labels, best}, "label", [](auto &node) { node.set("axis", std::int64_t{0}); });
    file.output_map("probabilities");
    const auto real = file.add("Cast", {chances}, {}, [](auto &node) { node.set("to", std::int64_t{Float}); });
    (void)file.add("ZipMap", {real}, "probabilities", [&](auto &node) { node.set("classlabels_strings", data.classes); }, true);
}

std::string soft_max(File &file, const std::string &scores) {
    return file.add("Softmax", {scores}, {}, [](auto &node) { node.set("axis", std::int64_t{1}); });
}

std::string add_linear(File &file, const Data &data, const std::string &from, const Linear &model) {
    const auto results = static_cast<std::int64_t>(model.bias.size());
    const auto sums = file.add("MatMul", {from, file.constant(Double, {static_cast<std::int64_t>(data.columns), results}, model.weights)});
    return file.add("Add", {sums, file.constant(Double, {1, results}, model.bias)});
}

std::string add_forest(File &file, const std::string &from, const Forest &forest) {
    std::vector<std::int64_t> trees, nodes, columns, yes, no, leaf_trees, leaf_nodes, leaf_results;
    Texts modes;
    Numbers limits, weights;
    for (std::size_t t = 0; t < forest.trees.size(); ++t) {
        for (std::size_t n = 0; n < forest.trees[t].size(); ++n) {
            const auto &node = forest.trees[t][n];
            const bool leaf = node.yes == 0U;
            trees.push_back(static_cast<std::int64_t>(t));
            nodes.push_back(static_cast<std::int64_t>(n));
            columns.push_back(static_cast<std::int64_t>(node.column));
            yes.push_back(static_cast<std::int64_t>(node.yes));
            no.push_back(static_cast<std::int64_t>(node.no));
            modes.push_back(leaf ? "LEAF" : "BRANCH_LEQ");
            limits.push_back(node.limit);
            for (std::size_t k = 0; k < node.values.size(); ++k) {
                leaf_trees.push_back(static_cast<std::int64_t>(t));
                leaf_nodes.push_back(static_cast<std::int64_t>(n));
                leaf_results.push_back(static_cast<std::int64_t>(forest.first[t] + k));
                weights.push_back(node.values[k] * forest.share);
            }
        }
    }
    const auto sums = file.add("TreeEnsembleRegressor", {from}, {}, [&](auto &node) {
        node.set("n_targets", static_cast<std::int64_t>(forest.base.size()));
        node.set("nodes_treeids", trees), node.set("nodes_nodeids", nodes), node.set("nodes_featureids", columns);
        node.set("nodes_truenodeids", yes), node.set("nodes_falsenodeids", no), node.set("nodes_modes", modes), node.set("nodes_values_as_tensor", limits);
        node.set("target_treeids", leaf_trees), node.set("target_nodeids", leaf_nodes), node.set("target_ids", leaf_results), node.set("target_weights_as_tensor", weights);
    }, true);
    const auto exact = file.add("Cast", {sums}, {}, [](auto &node) { node.set("to", std::int64_t{Double}); });
    return file.add("Add", {exact, file.constant(Double, {1, static_cast<std::int64_t>(forest.base.size())}, forest.base)});
}

struct Option {
    std::string_view name;
    double usual, least, most;
};
struct Kind {
    std::string_view name;
    bool target;
    std::vector<Option> options;
};
const std::vector<Kind> &kinds() {
    static const std::vector<Kind> known{
        {"linear_regression", true, {{"l2", 0, 0, 1e12}}},
        {"logistic_regression", true, {{"l2", 1, 0, 1e12}, {"steps", 200, 1, 10000}}},
        {"decision_tree", true, {{"depth", 6, 1, 30}, {"min_rows", 5, 1, 1e9}, {"classes", -1, 0, 1}}},
        {"random_forest", true, {{"trees", 100, 1, 2000}, {"depth", 12, 1, 30}, {"min_rows", 2, 1, 1e9}, {"columns", 0, 1, most_features}, {"classes", -1, 0, 1}, {"seed", 1, 0, 9e15}}},
        {"boosted_trees", true, {{"trees", 100, 1, 5000}, {"depth", 4, 1, 16}, {"min_rows", 5, 1, 1e9}, {"rate", 0.1, 1e-6, 1}, {"l2", 1, 0, 1e12}, {"classes", -1, 0, 1}, {"seed", 1, 0, 9e15}}},
        {"k_means", false, {{"clusters", 3, 1, 1000}, {"steps", 100, 1, 10000}, {"seed", 1, 0, 9e15}}},
    };
    return known;
}

} // namespace

Status train(const sql::ModelTraining &wanted, sql::QueryResult &rows, std::vector<std::uint8_t> &out) {
    const auto kind = std::find_if(kinds().begin(), kinds().end(), [&](const auto &one) { return one.name == wanted.kind; });
    if (kind == kinds().end()) {
        std::string all;
        for (const auto &one : kinds()) all += (all.empty() ? "" : ", ") + std::string(one.name);
        return refuse("Unknown kind of model " + wanted.kind + ". There are " + all);
    }
    std::map<std::string_view, double> options;
    for (const auto &option : kind->options) options[option.name] = option.usual;
    for (const auto &[name, value] : wanted.options) {
        const auto known = std::find_if(kind->options.begin(), kind->options.end(), [&, &wanted_name = name](const auto &one) { return one.name == wanted_name; });
        if (known == kind->options.end()) {
            std::string all;
            for (const auto &one : kind->options) all += (all.empty() ? "" : ", ") + std::string(one.name);
            return refuse(wanted.kind + " has no option " + name + ". It has " + all);
        }
        const bool whole = name != "l2" && name != "rate";
        if (!(value >= known->least && value <= known->most) || (whole && value != std::floor(value))) return refuse("The option " + name + " cannot have this value");
        options[known->name] = value;
    }
    if (kind->target == wanted.target.empty()) return refuse(kind->target ? wanted.kind + " needs TARGET and the name of a column" : wanted.kind + " has no TARGET");

    bool classes = wanted.kind == "logistic_regression";
    if (options.contains("classes")) {
        // Texts and BOOL are always classes, other values only when it is said.
        const auto y = std::find_if(rows.columns.begin(), rows.columns.end(), [&](const auto &column) { return column.name == wanted.target; });
        if (y != rows.columns.end()) {
            bool number = false;
            const auto status = kind_of(rows, static_cast<std::size_t>(y - rows.columns.begin()), number);
            if (!status.ok()) return status;
            classes = options["classes"] == 1.0 || (options["classes"] < 0.0 && (!number || y->type == ColumnType::BOOL));
        }
    }
    Data data;
    auto status = read(rows, wanted.target, classes, data);
    if (!status.ok()) return status;

    const auto size = [&](std::string_view name) { return static_cast<std::size_t>(options[name]); };
    File file;
    if (wanted.kind == "linear_regression" || wanted.kind == "logistic_regression") {
        Linear model;
        const auto was = scale(data);
        status = classes ? logistic_regression(data, options["l2"], size("steps"), model) : linear_regression(data, options["l2"], model);
        if (!status.ok()) return status;
        unscale(was, model);
        const auto sums = add_linear(file, data, inputs(file, data), model);
        if (classes) write_classes(file, data, soft_max(file, sums));
        else write_value(file, sums);
    } else if (wanted.kind == "k_means") {
        if (size("clusters") > data.rows) return refuse("There are fewer rows than clusters");
        const auto was = scale(data);
        Numbers centers;
        status = k_means(data, size("clusters"), size("steps"), size("seed"), centers);
        if (!status.ok()) return status;
        const auto columns = static_cast<std::int64_t>(data.columns), groups = static_cast<std::int64_t>(size("clusters"));
        const auto from = inputs(file, data);
        const auto scaled = file.add("Div", {file.add("Sub", {from, file.constant(Double, {1, columns}, was.mean)}), file.constant(Double, {1, columns}, was.deviation)});
        const auto ways = file.add("Sub", {file.add("Reshape", {scaled, file.constant({-1, 1, columns})}), file.constant(Double, {1, groups, columns}, centers)});
        const auto squares = file.add("ReduceSum", {file.add("Mul", {ways, ways}), file.constant({2})}, {}, [](auto &node) { node.set("keepdims", std::int64_t{0}); });
        const auto best = file.add("ArgMin", {squares}, {}, [](auto &node) { node.set("axis", std::int64_t{1}), node.set("keepdims", std::int64_t{1}); });
        file.output("cluster", Int64, 1);
        (void)file.add("Add", {best, file.constant({1})}, "cluster"); // From 1
        file.output("distances", Double, groups);
        (void)file.add("Sqrt", {squares}, "distances");
    } else {
        const bool boosted = wanted.kind == "boosted_trees", one = wanted.kind == "decision_tree";
        TreeOptions wants{one ? 1U : size("trees"), size("depth"), size("min_rows"), data.columns, boosted ? options["rate"] : 1.0, boosted ? options["l2"] : 0.0, one ? 1U : size("seed")};
        if (!one && !boosted) {
            const auto usual = classes ? static_cast<std::size_t>(std::ceil(std::sqrt(static_cast<double>(data.columns)))) : data.columns;
            wants.columns = std::min(data.columns, size("columns") != 0U ? size("columns") : usual);
        }
        Forest forest;
        status = boosted ? boosted_trees(data, wants, forest) : random_forest(data, wants, one, forest);
        if (!status.ok()) return status;
        const auto sums = add_forest(file, inputs(file, data), forest);
        if (!classes) write_value(file, sums);
        else write_classes(file, data, boosted ? soft_max(file, sums) : sums);
    }
    out = file.finish();
    return status;
}

} // namespace ugarit::dbms::training
