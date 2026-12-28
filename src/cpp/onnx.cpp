#include "onnx.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <map>
#include <numeric>
#include <unordered_map>
#include <unordered_set>

namespace ugarit::dbms::onnx {
namespace {

using Dims = std::vector<std::int64_t>;
using Floats = std::vector<float>;
using Doubles = std::vector<double>;
using Wholes = std::vector<std::int64_t>;
using Texts = std::vector<std::string>;
using TensorPtr = std::shared_ptr<const Tensor>;

struct Problem { // Leaves the reader or the run
    Status status;
};
[[noreturn]] void wrong(std::string message, ugarit_status_t code = UGARIT_ERR_INVALID_ARG) {
    // Names in the file can have any bytes and any length.
    for (auto &letter : message) {
        if (letter < ' ' || letter > '~') letter = '?';
    }
    if (message.size() > 300U) message = message.substr(0, 300U) + "...";
    throw Problem{Status::Error(code, framework::StatusDetail::NONE, "ONNX model: " + std::move(message))};
}

template <typename Work>
Status guarded(const Work &work) {
    try {
        work();
        return Status::Ok();
    } catch (const Problem &problem) {
        return problem.status;
    } catch (const std::bad_alloc &) {
        return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, framework::StatusDetail::NONE, "ONNX model: not enough memory");
    }
}

std::size_t count_of(const Dims &dims) {
    std::size_t count = 1;
    for (const auto dim : dims) {
        if (dim < 0) wrong("a size below zero");
        const auto next = static_cast<std::size_t>(dim);
        if (next != 0U && count > std::numeric_limits<std::size_t>::max() / 64U / next) wrong("a tensor is too large", UGARIT_ERR_LIMIT_EXCEEDED);
        count *= next;
    }
    return count;
}

// ---- One run ----

class Run {
public:
    explicit Run(const Limits &limits) : limits_(limits), left_(limits.memory) {}

    void take(std::size_t bytes) {
        if (bytes > left_) wrong("it needs more than " + std::to_string(limits_.memory) + " bytes of memory", UGARIT_ERR_LIMIT_EXCEEDED);
        left_ -= bytes;
    }
    void work(std::size_t steps) { // Asks after every few steps whether to go on
        steps_ += steps + 1U;
        if (steps_ < 65536U) return;
        steps_ = 0;
        if (!limits_.check) return;
        const auto status = limits_.check();
        if (!status.ok()) throw Problem{status};
    }
    template <typename Value>
    Tensor make(Type type, Dims dims) {
        const auto count = count_of(dims);
        take(128U + count * std::max<std::size_t>(sizeof(Value), 8U));
        work(count);
        Tensor out;
        out.type = type;
        out.dims = std::move(dims);
        out.data = std::vector<Value>(count);
        return out;
    }
    Tensor make(Type type, Dims dims) {
        switch (type) {
        case Type::Float: return make<float>(type, std::move(dims));
        case Type::Double: return make<double>(type, std::move(dims));
        case Type::String: return make<std::string>(type, std::move(dims));
        default: return make<std::int64_t>(type, std::move(dims));
        }
    }

private:
    const Limits &limits_;
    std::size_t left_, steps_ = 0;
};

const Floats &floats(const Tensor &tensor) {
    const auto *values = std::get_if<Floats>(&tensor.data);
    if (values == nullptr) wrong("an operator needs FLOAT values and gets " + std::string(name_of(tensor.type)));
    return *values;
}
const Wholes &wholes(const Tensor &tensor) {
    const auto *values = std::get_if<Wholes>(&tensor.data);
    if (values == nullptr) wrong("an operator needs whole numbers and gets " + std::string(name_of(tensor.type)));
    return *values;
}
Doubles numbers(Run &run, const Tensor &tensor) {
    run.take(tensor.size() * sizeof(double));
    run.work(tensor.size());
    Doubles out;
    out.reserve(tensor.size());
    std::visit([&](const auto &values) {
        using Value = typename std::decay_t<decltype(values)>::value_type;
        if constexpr (std::is_same_v<Value, std::string>) wrong("an operator needs numbers and gets texts");
        else for (const auto value : values) out.push_back(static_cast<double>(value));
    }, tensor.data);
    return out;
}
bool is_real(Type type) { return type == Type::Float || type == Type::Double; }

std::int64_t to_whole(double value) {
    if (std::isnan(value)) return std::numeric_limits<std::int64_t>::min();
    if (value >= 9223372036854775807.0) return std::numeric_limits<std::int64_t>::max();
    if (value <= -9223372036854775808.0) return std::numeric_limits<std::int64_t>::min();
    return static_cast<std::int64_t>(value);
}
std::int64_t fit(Type type, std::int64_t value) { // Whole numbers go around like those of the processor.
    if (type == Type::Int32) return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(value)));
    if (type == Type::Bool) return value != 0 ? 1 : 0;
    return value;
}

// ---- The file: Protocol Buffers ----

class Reader {
public:
    explicit Reader(std::span<const std::uint8_t> bytes) : bytes_(bytes) {}

    [[nodiscard]] bool next() {
        if (at_ == bytes_.size()) return false;
        const auto tag = varint();
        field = static_cast<std::uint32_t>(tag >> 3U);
        wire = static_cast<std::uint32_t>(tag & 7U);
        if (field == 0U) damaged();
        switch (wire) {
        case 0: value = varint(); break;
        case 1: value = fixed(8U); break;
        case 2: {
            const auto size = varint();
            if (size > bytes_.size() - at_) damaged();
            data = bytes_.subspan(at_, static_cast<std::size_t>(size));
            at_ += static_cast<std::size_t>(size);
            break;
        }
        case 5: value = fixed(4U); break;
        default: damaged();
        }
        return true;
    }
    [[nodiscard]] std::string text() const {
        need(2);
        return {data.begin(), data.end()};
    }
    [[nodiscard]] std::int64_t whole() const {
        need(0);
        return std::bit_cast<std::int64_t>(value);
    }
    [[nodiscard]] float real() const {
        need(5);
        return std::bit_cast<float>(static_cast<std::uint32_t>(value));
    }
    // Repeated numbers come one by one or packed.
    void add_to(Wholes &out) const {
        if (wire == 0U) {
            out.push_back(std::bit_cast<std::int64_t>(value));
            return;
        }
        need(2);
        Reader packed(data);
        while (packed.at_ != data.size()) out.push_back(std::bit_cast<std::int64_t>(packed.varint()));
    }
    void add_to(Floats &out) const {
        if (wire == 5U) {
            out.push_back(real());
            return;
        }
        need(2);
        if (data.size() % 4U != 0U) damaged();
        Reader packed(data);
        while (packed.at_ != data.size()) out.push_back(std::bit_cast<float>(static_cast<std::uint32_t>(packed.fixed(4U))));
    }
    void add_to(Doubles &out) const {
        if (wire == 1U) {
            out.push_back(std::bit_cast<double>(value));
            return;
        }
        need(2);
        if (data.size() % 8U != 0U) damaged();
        Reader packed(data);
        while (packed.at_ != data.size()) out.push_back(std::bit_cast<double>(packed.fixed(8U)));
    }
    void need(std::uint32_t wanted) const {
        if (wire != wanted) damaged();
    }
    [[noreturn]] static void damaged() { wrong("the file is damaged or not in the ONNX format"); }

    std::uint32_t field = 0, wire = 0;
    std::uint64_t value = 0;
    std::span<const std::uint8_t> data;

private:
    std::uint64_t varint() {
        std::uint64_t out = 0;
        for (unsigned shift = 0; shift < 64U; shift += 7U) {
            if (at_ == bytes_.size()) damaged();
            const auto byte = bytes_[at_++];
            out |= static_cast<std::uint64_t>(byte & 0x7fU) << shift;
            if ((byte & 0x80U) == 0U) return out;
        }
        damaged();
    }
    std::uint64_t fixed(std::size_t size) {
        if (size > bytes_.size() - at_) damaged();
        std::uint64_t out = 0;
        for (std::size_t i = 0; i < size; ++i) out |= static_cast<std::uint64_t>(bytes_[at_ + i]) << (8U * i);
        at_ += size;
        return out;
    }

    std::span<const std::uint8_t> bytes_;
    std::size_t at_ = 0;
};

// How a type of the format is kept here
Type kept_as(std::int64_t type) {
    switch (type) {
    case 1: case 10: return Type::Float; // With FLOAT16
    case 11: return Type::Double;
    case 8: return Type::String;
    case 9: return Type::Bool;
    case 2: case 3: case 4: case 5: case 6: return Type::Int32; // Whole numbers of at most 32 bits
    case 7: case 12: return Type::Int64;                        // With UINT32
    default: wrong("values of the type " + std::to_string(type) + " are not supported");
    }
}

float from_half(std::uint32_t bits) {
    const auto sign = (bits & 0x8000U) != 0U ? -1.0F : 1.0F;
    const auto exponent = static_cast<int>((bits >> 10U) & 31U);
    const auto rest = static_cast<float>(bits & 1023U);
    if (exponent == 31) return rest != 0.0F ? std::numeric_limits<float>::quiet_NaN() : sign * std::numeric_limits<float>::infinity();
    return sign * (exponent == 0 ? std::ldexp(rest, -24) : std::ldexp(rest + 1024.0F, exponent - 25));
}

std::pair<std::string, TensorPtr> read_tensor(Run &run, std::span<const std::uint8_t> bytes) {
    Dims dims;
    std::string name;
    std::int64_t type = 0;
    Floats reals;
    Doubles doubles;
    Wholes whole;
    Texts texts;
    std::optional<std::span<const std::uint8_t>> raw;
    for (Reader in(bytes); in.next();) {
        switch (in.field) {
        case 1: in.add_to(dims); break;
        case 2: type = in.whole(); break;
        case 4: in.add_to(reals); break;
        case 5: case 7: case 11: in.add_to(whole); break;
        case 6: texts.push_back(in.text()); break;
        case 8: name = in.text(); break;
        case 9: in.need(2); raw = in.data; break;
        case 10: in.add_to(doubles); break;
        case 14:
            if (in.whole() == 1) wrong("the values of " + name + " are in another file. Save the model with all values inside");
            break;
        default: break;
        }
    }
    const auto kept = kept_as(type);
    if (dims.size() > 16U) wrong("a tensor has more than 16 dimensions");
    const auto count = count_of(dims);
    auto out = std::make_shared<Tensor>(run.make(kept, dims.empty() ? Dims{} : dims));
    const auto same = [&](std::size_t size) {
        if (size != count) wrong("the tensor " + name + " has " + std::to_string(size) + " values and needs " + std::to_string(count));
    };
    if (raw) {
        static constexpr std::array<std::size_t, 13> sizes{0, 4, 1, 1, 2, 2, 4, 8, 0, 1, 2, 8, 4};
        const auto size = sizes[static_cast<std::size_t>(type)];
        if (size == 0U || raw->size() % size != 0U) Reader::damaged();
        same(raw->size() / size);
        for (std::size_t i = 0; i < count; ++i) {
            std::uint64_t bits = 0;
            for (std::size_t b = 0; b < size; ++b) bits |= static_cast<std::uint64_t>((*raw)[i * size + b]) << (8U * b);
            switch (type) {
            case 1: std::get<Floats>(out->data)[i] = std::bit_cast<float>(static_cast<std::uint32_t>(bits)); break;
            case 10: std::get<Floats>(out->data)[i] = from_half(static_cast<std::uint32_t>(bits)); break;
            case 11: std::get<Doubles>(out->data)[i] = std::bit_cast<double>(bits); break;
            default: {
                const bool is_signed = type == 3 || type == 5 || type == 6;
                const auto shift = 64U - 8U * static_cast<unsigned>(size);
                std::get<Wholes>(out->data)[i] = is_signed ? std::bit_cast<std::int64_t>(bits << shift) >> shift : std::bit_cast<std::int64_t>(bits);
            }
            }
        }
        return {std::move(name), std::move(out)};
    }
    switch (kept) {
    case Type::Float:
        if (type == 10) {
            same(whole.size());
            std::transform(whole.begin(), whole.end(), std::get<Floats>(out->data).begin(), [](std::int64_t bits) { return from_half(static_cast<std::uint32_t>(bits)); });
        } else {
            same(reals.size());
            out->data = std::move(reals);
        }
        break;
    case Type::Double: same(doubles.size()); out->data = std::move(doubles); break;
    case Type::String: same(texts.size()); out->data = std::move(texts); break;
    default: same(whole.size()); out->data = std::move(whole); break;
    }
    return {std::move(name), std::move(out)};
}

struct Attribute {
    float real = 0.0F;
    std::int64_t whole = 0;
    std::string text;
    TensorPtr tensor;
    Floats reals;
    Wholes wholes;
    Texts texts;
};

struct Node {
    std::string op, domain;
    Texts inputs, outputs;
    std::unordered_map<std::string, Attribute> attributes;
    std::int64_t version = 0; // Of the operators of its domain

    [[nodiscard]] const Attribute *find(const std::string &name) const {
        const auto known = attributes.find(name);
        return known == attributes.end() ? nullptr : &known->second;
    }
    [[nodiscard]] std::int64_t whole(const std::string &name, std::int64_t other) const {
        const auto *known = find(name);
        return known == nullptr ? other : known->whole;
    }
    [[nodiscard]] float real(const std::string &name, float other) const {
        const auto *known = find(name);
        return known == nullptr ? other : known->real;
    }
    [[nodiscard]] std::string text(const std::string &name, std::string other) const {
        const auto *known = find(name);
        return known == nullptr ? other : known->text;
    }
    [[nodiscard]] Wholes wholes(const std::string &name) const {
        const auto *known = find(name);
        return known == nullptr ? Wholes{} : known->wholes;
    }
    [[nodiscard]] Texts texts(const std::string &name) const {
        const auto *known = find(name);
        return known == nullptr ? Texts{} : known->texts;
    }
    // As FLOAT values, or as a tensor that can have DOUBLE values
    [[nodiscard]] Doubles reals(const std::string &name) const {
        if (const auto *known = find(name)) return {known->reals.begin(), known->reals.end()};
        const auto *known = find(name + "_as_tensor");
        if (known == nullptr || !known->tensor) return {};
        Limits none;
        Run run(none);
        return numbers(run, *known->tensor);
    }
};

Node read_node(Run &run, std::span<const std::uint8_t> bytes) {
    Node out;
    for (Reader in(bytes); in.next();) {
        if (in.field == 1U) out.inputs.push_back(in.text());
        else if (in.field == 2U) out.outputs.push_back(in.text());
        else if (in.field == 4U) out.op = in.text();
        else if (in.field == 7U) out.domain = in.text();
        else if (in.field == 5U) {
            in.need(2);
            std::string name;
            Attribute value;
            for (Reader part(in.data); part.next();) {
                switch (part.field) {
                case 1: name = part.text(); break;
                case 2: value.real = part.real(); break;
                case 3: value.whole = part.whole(); break;
                case 4: value.text = part.text(); break;
                case 5: part.need(2); value.tensor = read_tensor(run, part.data).second; break;
                case 6: case 10: case 11: wrong("the operator " + out.op + " with a graph inside is not supported");
                case 7: part.add_to(value.reals); break;
                case 8: part.add_to(value.wholes); break;
                case 9: value.texts.push_back(part.text()); break;
                default: break;
                }
            }
            run.take(64U + in.data.size() * 2U);
            out.attributes[name] = std::move(value);
        }
    }
    if (out.domain == "ai.onnx") out.domain.clear();
    return out;
}

Slot read_slot(std::span<const std::uint8_t> bytes) {
    Slot out;
    for (Reader in(bytes); in.next();) {
        if (in.field == 1U) out.name = in.text();
        if (in.field != 2U) continue;
        in.need(2);
        for (Reader type(in.data); type.next();) {
            if (type.field != 1U) continue; // Sequences and maps are only outputs of ZipMap.
            type.need(2);
            for (Reader tensor(type.data); tensor.next();) {
                if (tensor.field == 1U) out.type = kept_as(tensor.whole());
                if (tensor.field != 2U) continue;
                tensor.need(2);
                for (Reader shape(tensor.data); shape.next();) {
                    if (shape.field != 1U) continue;
                    shape.need(2);
                    auto &dim = out.dims.emplace_back(-1);
                    for (Reader size(shape.data); size.next();) {
                        if (size.field == 1U) dim = size.whole() > 0 ? size.whole() : -1;
                    }
                }
            }
        }
    }
    if (out.dims.size() > 16U) wrong("a tensor has more than 16 dimensions");
    return out;
}

// ---- Operators ----

using Inputs = std::vector<const Tensor *>;
using Operator = std::function<void(Run &run, const Inputs &in, std::vector<Tensor> &out)>;

const Tensor &input(const Inputs &in, std::size_t i) {
    if (i >= in.size() || in[i] == nullptr) wrong("an operator has too few inputs");
    return *in[i];
}
const Tensor *optional_input(const Inputs &in, std::size_t i) { return i < in.size() ? in[i] : nullptr; }

std::size_t axis_of(std::int64_t axis, std::size_t rank) {
    if (axis < 0) axis += static_cast<std::int64_t>(rank);
    if (axis < 0 || axis >= static_cast<std::int64_t>(rank)) wrong("an axis is out of range");
    return static_cast<std::size_t>(axis);
}

Dims joined(const Dims &a, const Dims &b) {
    Dims out(std::max(a.size(), b.size()), 1);
    for (std::size_t i = 0; i < out.size(); ++i) {
        const auto x = i < a.size() ? a[a.size() - 1U - i] : 1, y = i < b.size() ? b[b.size() - 1U - i] : 1;
        if (x != y && x != 1 && y != 1) wrong("the sizes of two inputs do not go together");
        out[out.size() - 1U - i] = x == 1 ? y : x;
    }
    return out;
}

// The place in a smaller tensor for each place of the result
class Spread {
public:
    Spread(const Dims &from, const Dims &to) : same_(from == to), dims_(to), steps_(to.size(), 0), at_(to.size(), 0) {
        std::size_t step = 1;
        for (std::size_t i = 0; i < from.size(); ++i) {
            const auto dim = from[from.size() - 1U - i];
            steps_[to.size() - 1U - i] = dim == 1 ? 0U : step;
            step *= static_cast<std::size_t>(dim);
        }
    }
    std::size_t next() {
        const auto out = place_;
        if (same_) {
            ++place_;
            return out;
        }
        for (std::size_t i = dims_.size(); i-- > 0U;) {
            place_ += steps_[i];
            if (++at_[i] < dims_[i]) break;
            place_ -= steps_[i] * static_cast<std::size_t>(dims_[i]);
            at_[i] = 0;
        }
        return out;
    }

private:
    bool same_;
    Dims dims_;
    std::vector<std::size_t> steps_;
    Dims at_;
    std::size_t place_ = 0;
};

void same_type(const Tensor &a, const Tensor &b) {
    if (a.data.index() != b.data.index()) wrong("an operator gets " + std::string(name_of(a.type)) + " and " + std::string(name_of(b.type)));
}

template <typename Calculate>
Operator arithmetic(Calculate calculate) {
    return [calculate](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto one = [&](const Tensor &a, const Tensor &b) {
            same_type(a, b);
            const auto dims = joined(a.dims, b.dims);
            auto result = run.make(a.type, dims);
            Spread x(a.dims, dims), y(b.dims, dims);
            std::visit([&](auto &to) {
                using Value = typename std::decay_t<decltype(to)>::value_type;
                if constexpr (std::is_same_v<Value, std::string>) wrong("no calculations with texts");
                else {
                    const auto &from_a = std::get<std::vector<Value>>(a.data);
                    const auto &from_b = std::get<std::vector<Value>>(b.data);
                    for (auto &value : to) {
                        value = calculate(from_a[x.next()], from_b[y.next()]);
                        if constexpr (std::is_same_v<Value, std::int64_t>) value = fit(a.type, value);
                    }
                }
            }, result.data);
            return result;
        };
        auto result = in.size() == 1U ? input(in, 0) : one(input(in, 0), input(in, 1));
        for (std::size_t i = 2; i < in.size(); ++i) result = one(result, input(in, i));
        out.push_back(std::move(result));
    };
}

std::int64_t wrapped(std::uint64_t value) { return std::bit_cast<std::int64_t>(value); }

template <typename Compare>
Operator comparison(Compare compare) {
    return [compare](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &a = input(in, 0), &b = input(in, 1);
        same_type(a, b);
        const auto dims = joined(a.dims, b.dims);
        auto result = run.make<std::int64_t>(Type::Bool, dims);
        Spread x(a.dims, dims), y(b.dims, dims);
        std::visit([&](const auto &from_a) {
            const auto &from_b = std::get<std::decay_t<decltype(from_a)>>(b.data);
            for (auto &value : std::get<Wholes>(result.data)) value = compare(from_a[x.next()], from_b[y.next()]) ? 1 : 0;
        }, a.data);
        out.push_back(std::move(result));
    };
}

// Of each FLOAT or DOUBLE value
template <typename Calculate>
Operator each_real(Calculate calculate) {
    return [calculate](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        auto result = run.make(from.type, from.dims);
        const auto all = [&](const auto &values, auto &to) { std::transform(values.begin(), values.end(), to.begin(), calculate); };
        if (from.type == Type::Double) all(std::get<Doubles>(from.data), std::get<Doubles>(result.data));
        else all(floats(from), std::get<Floats>(result.data));
        out.push_back(std::move(result));
    };
}
// Of each number
template <typename Calculate>
Operator each_number(Calculate calculate) {
    return [calculate](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        auto result = run.make(from.type, from.dims);
        std::visit([&](const auto &values) {
            using Values = std::decay_t<decltype(values)>;
            if constexpr (std::is_same_v<Values, Texts>) wrong("no calculations with texts");
            else std::transform(values.begin(), values.end(), std::get<Values>(result.data).begin(), calculate);
        }, from.data);
        out.push_back(std::move(result));
    };
}

Operator cast(const Node &node) {
    const auto to = kept_as(node.whole("to", 0));
    return [to](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        auto result = run.make(to, from.dims);
        std::visit([&](const auto &values, auto &target) {
            using Source = typename std::decay_t<decltype(values)>::value_type;
            using Target = typename std::decay_t<decltype(target)>::value_type;
            for (std::size_t i = 0; i < values.size(); ++i) {
                if constexpr (std::is_same_v<Source, Target>) target[i] = values[i];
                else if constexpr (std::is_same_v<Target, std::string>) {
                    std::array<char, 32> text{};
                    if constexpr (std::is_same_v<Source, std::int64_t>) target[i] = std::to_string(values[i]);
                    else {
                        (void)std::snprintf(text.data(), text.size(), std::is_same_v<Source, float> ? "%.8g" : "%.17g", static_cast<double>(values[i]));
                        target[i] = text.data();
                    }
                } else if constexpr (std::is_same_v<Source, std::string>) {
                    char *end = nullptr;
                    const auto number = std::strtod(values[i].c_str(), &end);
                    if (values[i].empty() || *end != '\0') wrong("a text is not a number");
                    if constexpr (std::is_same_v<Target, std::int64_t>) target[i] = to_whole(number);
                    else target[i] = static_cast<Target>(number);
                } else if constexpr (std::is_same_v<Target, std::int64_t>) {
                    target[i] = to == Type::Bool ? (values[i] != Source{} ? 1 : 0) : to_whole(static_cast<double>(values[i]));
                } else {
                    target[i] = static_cast<Target>(values[i]);
                }
                if constexpr (std::is_same_v<Target, std::int64_t>) target[i] = fit(to, target[i]);
            }
        }, from.data, result.data);
        out.push_back(std::move(result));
    };
}

Dims shape_of(const Tensor &tensor) {
    if (tensor.dims.size() != 1U || tensor.size() > 16U) wrong("a shape needs a list of at most 16 sizes");
    return wholes(tensor);
}

Tensor with_dims(Run &run, const Tensor &from, Dims dims) {
    if (count_of(dims) != from.size()) wrong("a new shape has another number of values");
    run.take(128U + from.size() * 8U);
    run.work(from.size());
    auto out = from;
    out.dims = std::move(dims);
    return out;
}

// Copies the value at from(place of the result) to each place.
template <typename From>
Tensor picked(Run &run, const Tensor &source, Dims dims, From from) {
    auto out = run.make(source.type, std::move(dims));
    std::visit([&](const auto &values) {
        auto &to = std::get<std::decay_t<decltype(values)>>(out.data);
        for (std::size_t i = 0; i < to.size(); ++i) to[i] = values[from(i)];
    }, source.data);
    return out;
}

// Sizes before, at and behind an axis
struct Around {
    std::size_t before = 1, at = 1, behind = 1;
    Around(const Dims &dims, std::size_t axis) {
        for (std::size_t i = 0; i < dims.size(); ++i) (i < axis ? before : i == axis ? at : behind) *= static_cast<std::size_t>(dims[i]);
    }
};

Operator reshape(const Node &node) {
    const bool zero_is_zero = node.whole("allowzero", 0) != 0;
    return [zero_is_zero, own = node.wholes("shape")](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        auto dims = in.size() > 1U ? shape_of(input(in, 1)) : own;
        std::optional<std::size_t> open;
        std::size_t known = 1;
        for (std::size_t i = 0; i < dims.size(); ++i) {
            if (dims[i] == 0 && !zero_is_zero) dims[i] = i < from.dims.size() ? from.dims[i] : 0;
            if (dims[i] == -1 && !open) open = i;
            else known = count_of({static_cast<std::int64_t>(known), dims[i]});
        }
        if (open) dims[*open] = known == 0U ? 0 : static_cast<std::int64_t>(from.size() / known);
        out.push_back(with_dims(run, from, std::move(dims)));
    };
}

Operator flatten(const Node &node) {
    return [axis = node.whole("axis", 1)](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        const auto rank = static_cast<std::int64_t>(from.dims.size());
        const auto split = axis < 0 ? axis + rank : axis;
        if (split < 0 || split > rank) wrong("an axis is out of range");
        const Dims first(from.dims.begin(), from.dims.begin() + split), last(from.dims.begin() + split, from.dims.end());
        out.push_back(with_dims(run, from, {static_cast<std::int64_t>(count_of(first)), static_cast<std::int64_t>(count_of(last))}));
    };
}

Wholes axes_of(const Node &node, const Inputs &in, std::size_t i) {
    if (const auto *axes = optional_input(in, i)) return wholes(*axes);
    return node.wholes("axes");
}

Operator squeeze(const Node &node) {
    return [node](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        std::unordered_set<std::size_t> gone;
        for (const auto axis : axes_of(node, in, 1)) gone.insert(axis_of(axis, from.dims.size()));
        Dims dims;
        for (std::size_t i = 0; i < from.dims.size(); ++i) {
            if (gone.empty() ? from.dims[i] != 1 : !gone.contains(i)) dims.push_back(from.dims[i]);
        }
        out.push_back(with_dims(run, from, std::move(dims)));
    };
}

Operator unsqueeze(const Node &node) {
    return [node](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        const auto axes = axes_of(node, in, 1);
        Dims dims(from.dims.size() + axes.size(), 0);
        if (dims.size() > 16U) wrong("a tensor has more than 16 dimensions");
        for (const auto axis : axes) dims[axis_of(axis, dims.size())] = 1;
        auto next = from.dims.begin();
        for (auto &dim : dims) {
            if (dim == 1) continue;
            if (next == from.dims.end()) wrong("an axis comes twice");
            dim = *next++;
        }
        out.push_back(with_dims(run, from, std::move(dims)));
    };
}

Operator transpose(const Node &node) {
    return [order = node.wholes("perm")](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        const auto rank = from.dims.size();
        std::vector<std::size_t> axes(rank);
        for (std::size_t i = 0; i < rank; ++i) axes[i] = order.empty() ? rank - 1U - i : i < order.size() ? axis_of(order[i], rank) : rank;
        std::vector<std::size_t> steps(rank, 1);
        for (std::size_t i = rank; i-- > 1U;) steps[i - 1U] = steps[i] * static_cast<std::size_t>(from.dims[i]);
        Dims dims;
        std::unordered_set<std::size_t> seen;
        for (const auto axis : axes) {
            if (axis >= rank || !seen.insert(axis).second) wrong("Transpose needs each axis once");
            dims.push_back(from.dims[axis]);
        }
        out.push_back(picked(run, from, dims, [&](std::size_t place) {
            std::size_t source = 0;
            for (std::size_t i = rank; i-- > 0U;) {
                const auto dim = static_cast<std::size_t>(dims[i]);
                source += place % dim * steps[axes[i]];
                place /= dim;
            }
            return source;
        }));
    };
}

Operator concat(const Node &node) {
    return [axis = node.whole("axis", 0)](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &first = input(in, 0);
        const auto at = axis_of(axis, first.dims.size());
        auto dims = first.dims;
        dims[at] = 0;
        for (std::size_t i = 0; i < in.size(); ++i) {
            const auto &part = input(in, i);
            same_type(first, part);
            auto same = part.dims;
            if (same.size() != dims.size()) wrong("the sizes of two inputs do not go together");
            dims[at] += std::exchange(same[at], first.dims[at]);
            if (same != first.dims) wrong("the sizes of two inputs do not go together");
        }
        auto result = run.make(first.type, dims);
        const Around whole(dims, at);
        std::size_t begin = 0;
        for (const auto *part : in) {
            const Around around(part->dims, at);
            const auto width = around.at * around.behind;
            std::visit([&](const auto &values) {
                auto &to = std::get<std::decay_t<decltype(values)>>(result.data);
                for (std::size_t b = 0; b < around.before; ++b) {
                    std::copy_n(values.begin() + static_cast<std::ptrdiff_t>(b * width), width, to.begin() + static_cast<std::ptrdiff_t>(b * whole.at * whole.behind + begin));
                }
            }, part->data);
            begin += width;
        }
        out.push_back(std::move(result));
    };
}

std::size_t index_of(std::int64_t index, std::size_t size) {
    if (index < 0) index += static_cast<std::int64_t>(size);
    if (index < 0 || static_cast<std::uint64_t>(index) >= size) wrong("an index is out of range");
    return static_cast<std::size_t>(index);
}

Tensor gather(Run &run, const Tensor &from, const Tensor &indexes, std::int64_t axis, bool keep_axis) {
    const auto at = axis_of(axis, from.dims.size());
    const Around around(from.dims, at);
    std::vector<std::size_t> places;
    for (const auto index : wholes(indexes)) places.push_back(index_of(index, around.at));
    Dims dims(from.dims.begin(), from.dims.begin() + static_cast<std::ptrdiff_t>(at));
    if (keep_axis) dims.push_back(static_cast<std::int64_t>(places.size()));
    else dims.insert(dims.end(), indexes.dims.begin(), indexes.dims.end());
    dims.insert(dims.end(), from.dims.begin() + static_cast<std::ptrdiff_t>(at) + 1, from.dims.end());
    return picked(run, from, dims, [&](std::size_t place) {
        const auto behind = place % around.behind, rest = place / around.behind;
        return (rest / places.size() * around.at + places[rest % places.size()]) * around.behind + behind;
    });
}

Operator gather_elements(const Node &node) {
    return [axis = node.whole("axis", 0)](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0), &indexes = input(in, 1);
        const auto at = axis_of(axis, from.dims.size());
        if (indexes.dims.size() != from.dims.size()) wrong("the sizes of two inputs do not go together");
        for (std::size_t i = 0; i < from.dims.size(); ++i) {
            if (i != at && indexes.dims[i] > from.dims[i]) wrong("the sizes of two inputs do not go together");
        }
        const auto &list = wholes(indexes);
        out.push_back(picked(run, from, indexes.dims, [&](std::size_t place) {
            const auto index = index_of(list[place], static_cast<std::size_t>(from.dims[at]));
            std::size_t source = 0, step = 1;
            for (std::size_t i = from.dims.size(); i-- > 0U;) {
                const auto dim = static_cast<std::size_t>(indexes.dims[i]);
                source += (i == at ? index : place % dim) * step;
                place /= dim;
                step *= static_cast<std::size_t>(from.dims[i]);
            }
            return source;
        }));
    };
}

Operator slice(const Node &node) {
    return [node](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        auto result = input(in, 0);
        const auto rank = result.dims.size();
        const auto starts = in.size() > 1U ? wholes(input(in, 1)) : node.wholes("starts"), ends = in.size() > 2U ? wholes(input(in, 2)) : node.wholes("ends");
        const auto axes = axes_of(node, in, 3);
        const auto steps = optional_input(in, 4) != nullptr ? wholes(*in[4]) : Wholes(starts.size(), 1);
        if (ends.size() != starts.size() || steps.size() != starts.size() || (!axes.empty() && axes.size() != starts.size())) wrong("Slice needs as many ends as starts");
        for (std::size_t i = 0; i < starts.size(); ++i) {
            const auto axis = axis_of(axes.empty() ? static_cast<std::int64_t>(i) : axes[i], rank);
            const auto size = result.dims[axis], step = steps[i];
            if (step == 0 || step == std::numeric_limits<std::int64_t>::min()) wrong("Slice with a step of 0");
            const auto place = [&](std::int64_t value) {
                if (value < 0) value += size; // Not below the smallest number, because size is not negative
                return step > 0 ? std::clamp<std::int64_t>(value, 0, size) : std::clamp<std::int64_t>(value, -1, size - 1);
            };
            const auto first = place(starts[i]), last = place(ends[i]);
            const auto distance = step > 0 ? last - first : first - last, width = step > 0 ? step : -step;
            const auto count = distance <= 0 ? 0 : (distance - 1) / width + 1;
            Tensor places;
            places.type = Type::Int64;
            places.dims = {count};
            run.take(static_cast<std::size_t>(count) * 8U);
            Wholes list;
            for (std::int64_t k = 0; k < count; ++k) list.push_back(first + k * step);
            places.data = std::move(list);
            result = gather(run, result, places, static_cast<std::int64_t>(axis), true);
        }
        out.push_back(std::move(result));
    };
}

Operator split(const Node &node) {
    return [node](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        const auto axis = node.whole("axis", 0);
        const auto size = from.dims.empty() ? 0 : from.dims[axis_of(axis, from.dims.size())];
        auto sizes = optional_input(in, 1) != nullptr ? wholes(*in[1]) : node.wholes("split");
        if (sizes.empty()) {
            const auto parts = static_cast<std::int64_t>(node.outputs.size()), width = (size + parts - 1) / parts;
            for (std::int64_t left = size, i = 0; i < parts; ++i) {
                sizes.push_back(std::min(width, left));
                left -= sizes.back();
            }
        }
        std::int64_t begin = 0;
        for (const auto width : sizes) {
            if (width < 0 || width > size - begin) wrong("Split with wrong sizes");
            Tensor places;
            places.type = Type::Int64;
            places.dims = {width};
            Wholes list(static_cast<std::size_t>(width));
            std::iota(list.begin(), list.end(), begin);
            places.data = std::move(list);
            out.push_back(gather(run, from, places, axis, true));
            begin += width;
        }
    };
}

Operator expand(const Node &) {
    return [](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        const auto dims = joined(from.dims, shape_of(input(in, 1)));
        Spread spread(from.dims, dims);
        out.push_back(picked(run, from, dims, [&](std::size_t) { return spread.next(); }));
    };
}

Operator tile(const Node &) {
    return [](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        const auto times = shape_of(input(in, 1));
        if (times.size() != from.dims.size()) wrong("Tile needs a number for each axis");
        auto dims = from.dims;
        for (std::size_t i = 0; i < dims.size(); ++i) dims[i] = static_cast<std::int64_t>(count_of({dims[i], times[i]}));
        out.push_back(picked(run, from, dims, [&](std::size_t place) {
            std::size_t source = 0, step = 1;
            for (std::size_t i = dims.size(); i-- > 0U;) {
                const auto dim = static_cast<std::size_t>(dims[i]), size = static_cast<std::size_t>(from.dims[i]);
                source += place % dim % size * step;
                place /= dim;
                step *= size;
            }
            return source;
        }));
    };
}

Operator where(const Node &) {
    return [](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &condition = input(in, 0), &yes = input(in, 1), &no = input(in, 2);
        same_type(yes, no);
        const auto dims = joined(condition.dims, joined(yes.dims, no.dims));
        auto result = run.make(yes.type, dims);
        Spread c(condition.dims, dims), y(yes.dims, dims), n(no.dims, dims);
        const auto &choice = wholes(condition);
        std::visit([&](const auto &from_yes) {
            using Values = std::decay_t<decltype(from_yes)>;
            const auto &from_no = std::get<Values>(no.data);
            for (auto &value : std::get<Values>(result.data)) {
                const auto a = y.next(), b = n.next();
                value = choice[c.next()] != 0 ? from_yes[a] : from_no[b];
            }
        }, yes.data);
        out.push_back(std::move(result));
    };
}

// ---- Along axes ----

enum class Reduce { Sum, Mean, Max, Min, Product, SumSquare, L1, L2, LogSum, LogSumExp };

Operator reduce(const Node &node, Reduce kind) {
    return [node, kind](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        const auto axes = axes_of(node, in, 1);
        if (axes.empty() && node.whole("noop_with_empty_axes", 0) != 0) {
            out.push_back(from);
            return;
        }
        std::vector<bool> gone(from.dims.size(), axes.empty());
        for (const auto axis : axes) gone[axis_of(axis, from.dims.size())] = true;
        Dims kept = from.dims, dims;
        for (std::size_t i = 0; i < gone.size(); ++i) {
            if (gone[i]) kept[i] = 1;
            if (!gone[i] || node.whole("keepdims", 1) != 0) dims.push_back(kept[i]);
        }
        const auto values = numbers(run, from);
        const auto groups = count_of(kept);
        run.take(groups * 24U);
        Doubles total(groups, kind == Reduce::Product ? 1.0 : 0.0), highest(groups, -std::numeric_limits<double>::infinity());
        std::vector<std::size_t> counts(groups, 0);
        const auto each = [&](const auto &use) {
            Spread to(kept, from.dims);
            for (const double value : values) use(to.next(), value);
        };
        if (kind == Reduce::LogSumExp) each([&](std::size_t g, double value) { highest[g] = std::max(highest[g], value); });
        each([&](std::size_t g, double value) {
            auto &sum = total[g];
            const bool first = counts[g]++ == 0U;
            switch (kind) {
            case Reduce::Sum: case Reduce::Mean: case Reduce::LogSum: sum += value; break;
            case Reduce::Max: sum = first || value > sum ? value : sum; break;
            case Reduce::Min: sum = first || value < sum ? value : sum; break;
            case Reduce::Product: sum *= value; break;
            case Reduce::SumSquare: case Reduce::L2: sum += value * value; break;
            case Reduce::L1: sum += std::fabs(value); break;
            case Reduce::LogSumExp: sum += std::isfinite(highest[g]) ? std::exp(value - highest[g]) : 0.0; break;
            }
        });
        auto result = run.make(from.type, std::move(dims));
        std::visit([&](auto &to) {
            using Value = typename std::decay_t<decltype(to)>::value_type;
            for (std::size_t g = 0; g < groups; ++g) {
                double value = total[g];
                if (kind == Reduce::Mean) value /= static_cast<double>(counts[g]);
                if (kind == Reduce::L2) value = std::sqrt(value);
                if (kind == Reduce::LogSum) value = std::log(value);
                if (kind == Reduce::LogSumExp) value = std::isfinite(highest[g]) ? std::log(value) + highest[g] : highest[g];
                if constexpr (std::is_same_v<Value, std::int64_t>) to[g] = fit(from.type, to_whole(value));
                else if constexpr (!std::is_same_v<Value, std::string>) to[g] = static_cast<Value>(value);
            }
        }, result.data);
        out.push_back(std::move(result));
    };
}

Operator cumulative_sum(const Node &node) {
    return [exclusive = node.whole("exclusive", 0) != 0, reverse = node.whole("reverse", 0) != 0](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        const auto &axis = wholes(input(in, 1));
        if (axis.size() != 1U) wrong("CumSum needs one axis");
        const Around around(from.dims, axis_of(axis[0], from.dims.size()));
        auto result = run.make(from.type, from.dims);
        std::visit([&](const auto &values) {
            using Values = std::decay_t<decltype(values)>;
            using Value = typename Values::value_type;
            if constexpr (std::is_same_v<Value, std::string>) wrong("no calculations with texts");
            else {
                auto &to = std::get<Values>(result.data);
                for (std::size_t i = 0; i < around.before * around.behind; ++i) {
                    const auto first = i / around.behind * around.at * around.behind + i % around.behind;
                    Value sum{};
                    for (std::size_t k = 0; k < around.at; ++k) {
                        const auto place = first + (reverse ? around.at - 1U - k : k) * around.behind;
                        if (exclusive) to[place] = sum;
                        if constexpr (std::is_integral_v<Value>) sum = fit(from.type, wrapped(static_cast<std::uint64_t>(sum) + static_cast<std::uint64_t>(values[place])));
                        else sum += values[place];
                        if (!exclusive) to[place] = sum;
                    }
                }
            }
        }, from.data);
        out.push_back(std::move(result));
    };
}

Operator arg_best(const Node &node, bool highest) {
    return [axis = node.whole("axis", 0), keep = node.whole("keepdims", 1) != 0, last = node.whole("select_last_index", 0) != 0, highest](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        const auto at = axis_of(axis, from.dims.size());
        const Around around(from.dims, at);
        if (around.at == 0U) wrong("ArgMax and ArgMin need values");
        auto dims = from.dims;
        if (keep) dims[at] = 1;
        else dims.erase(dims.begin() + static_cast<std::ptrdiff_t>(at));
        auto result = run.make<std::int64_t>(Type::Int64, dims);
        auto &to = std::get<Wholes>(result.data);
        const auto values = numbers(run, from);
        for (std::size_t b = 0; b < around.before; ++b) {
            for (std::size_t e = 0; e < around.behind; ++e) {
                std::size_t best = 0;
                const auto value = [&](std::size_t i) { return values[(b * around.at + i) * around.behind + e]; };
                for (std::size_t i = 1; i < around.at; ++i) {
                    if ((highest ? value(i) > value(best) : value(i) < value(best)) || (last && value(i) == value(best))) best = i;
                }
                to[b * around.behind + e] = static_cast<std::int64_t>(best);
            }
        }
        out.push_back(std::move(result));
    };
}

Operator top_k(const Node &node) {
    return [node](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        const auto at = axis_of(node.whole("axis", -1), from.dims.size());
        const Around around(from.dims, at);
        const auto wanted = in.size() > 1U ? wholes(input(in, 1)) : Wholes{node.whole("k", 0)};
        if (wanted.size() != 1U || wanted[0] < 0 || static_cast<std::uint64_t>(wanted[0]) > around.at) wrong("TopK with a wrong number of values");
        const auto count = static_cast<std::size_t>(wanted[0]);
        const bool largest = node.whole("largest", 1) != 0;
        auto dims = from.dims;
        dims[at] = wanted[0];
        auto best = run.make(from.type, dims), places = run.make<std::int64_t>(Type::Int64, dims);
        const auto values = numbers(run, from);
        std::vector<std::size_t> order(around.at);
        for (std::size_t b = 0; b < around.before; ++b) {
            for (std::size_t e = 0; e < around.behind; ++e) {
                const auto place = [&](std::size_t i) { return (b * around.at + i) * around.behind + e; };
                std::iota(order.begin(), order.end(), std::size_t{0});
                run.work(around.at * 8U);
                std::stable_sort(order.begin(), order.end(), [&](std::size_t x, std::size_t y) {
                    const double p = values[place(x)], q = values[place(y)];
                    if (std::isnan(p) || std::isnan(q)) return !std::isnan(p) && std::isnan(q);
                    return largest ? p > q : p < q;
                });
                for (std::size_t i = 0; i < count; ++i) {
                    const auto to = (b * count + i) * around.behind + e;
                    std::get<Wholes>(places.data)[to] = static_cast<std::int64_t>(order[i]);
                    std::visit([&](const auto &source) { std::get<std::decay_t<decltype(source)>>(best.data)[to] = source[place(order[i])]; }, from.data);
                }
            }
        }
        out.push_back(std::move(best));
        out.push_back(std::move(places));
    };
}

template <typename Value>
void soft_max(Value *values, std::size_t count, std::size_t step, bool logarithm) {
    double highest = -std::numeric_limits<double>::infinity(), sum = 0.0;
    for (std::size_t i = 0; i < count; ++i) highest = std::max(highest, static_cast<double>(values[i * step]));
    for (std::size_t i = 0; i < count; ++i) sum += std::exp(static_cast<double>(values[i * step]) - highest);
    for (std::size_t i = 0; i < count; ++i) {
        const auto part = static_cast<double>(values[i * step]) - highest;
        values[i * step] = static_cast<Value>(logarithm ? part - std::log(sum) : std::exp(part) / sum);
    }
}

Operator soft_max(const Node &node, bool logarithm) {
    return [axis = node.whole("axis", node.version >= 13 ? -1 : 1), whole_rest = node.version < 13, logarithm](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        const auto at = axis_of(axis, from.dims.size());
        Around around(from.dims, at);
        if (whole_rest) { // Old versions take all axes from there together.
            around.at *= around.behind;
            around.behind = 1;
        }
        auto result = with_dims(run, from, from.dims);
        std::visit([&](auto &values) {
            using Value = typename std::decay_t<decltype(values)>::value_type;
            if constexpr (std::is_floating_point_v<Value>) {
                for (std::size_t b = 0; b < around.before; ++b) {
                    for (std::size_t e = 0; e < around.behind; ++e) soft_max(values.data() + b * around.at * around.behind + e, around.at, around.behind, logarithm);
                }
            } else wrong("Softmax needs FLOAT values");
        }, result.data);
        out.push_back(std::move(result));
    };
}

// ---- Matrices ----

template <typename Value>
void multiply(Run &run, const Value *a, const Value *b, Value *to, std::size_t rows, std::size_t inner, std::size_t columns) {
    for (std::size_t r = 0; r < rows; ++r) {
        for (std::size_t k = 0; k < inner; ++k) {
            const auto factor = a[r * inner + k];
            for (std::size_t c = 0; c < columns; ++c) {
                if constexpr (std::is_integral_v<Value>) to[r * columns + c] = wrapped(static_cast<std::uint64_t>(to[r * columns + c]) + static_cast<std::uint64_t>(factor) * static_cast<std::uint64_t>(b[k * columns + c]));
                else to[r * columns + c] += factor * b[k * columns + c];
            }
            run.work(columns);
        }
    }
}

Operator mat_mul(const Node &) {
    return [](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &a = input(in, 0), &b = input(in, 1);
        same_type(a, b);
        if (a.dims.empty() || b.dims.empty()) wrong("MatMul needs matrices");
        auto left = a.dims, right = b.dims;
        if (left.size() == 1U) left.insert(left.begin(), 1);
        if (right.size() == 1U) right.push_back(1);
        const auto rows = static_cast<std::size_t>(left[left.size() - 2U]), inner = static_cast<std::size_t>(left.back()), columns = static_cast<std::size_t>(right.back());
        if (right[right.size() - 2U] != left.back()) wrong("the sizes of two matrices do not go together");
        const Dims outer_left(left.begin(), left.end() - 2), outer_right(right.begin(), right.end() - 2);
        const auto outer = joined(outer_left, outer_right);
        auto dims = outer;
        if (a.dims.size() > 1U) dims.push_back(left[left.size() - 2U]);
        if (b.dims.size() > 1U) dims.push_back(right.back());
        auto result = run.make(a.type, dims);
        std::visit([&](const auto &from) {
            using Values = std::decay_t<decltype(from)>;
            if constexpr (std::is_same_v<Values, Texts>) wrong("no calculations with texts");
            else {
                const auto &other = std::get<Values>(b.data);
                auto &to = std::get<Values>(result.data);
                Spread x(outer_left, outer), y(outer_right, outer);
                for (std::size_t m = 0; m < count_of(outer); ++m) {
                    multiply(run, from.data() + x.next() * rows * inner, other.data() + y.next() * inner * columns, to.data() + m * rows * columns, rows, inner, columns);
                }
            }
        }, a.data);
        out.push_back(std::move(result));
    };
}

Operator gemm(const Node &node) {
    return [node](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &a = input(in, 0), &b = input(in, 1);
        same_type(a, b);
        if (a.dims.size() != 2U || b.dims.size() != 2U || !is_real(a.type)) wrong("Gemm needs matrices of FLOAT values");
        const bool turn_a = node.whole("transA", 0) != 0, turn_b = node.whole("transB", 0) != 0;
        const auto size = [](const Tensor &tensor, std::size_t i) { return static_cast<std::size_t>(tensor.dims[i]); };
        const auto rows = size(a, turn_a ? 1 : 0), inner = size(a, turn_a ? 0 : 1), columns = size(b, turn_b ? 0 : 1);
        if (size(b, turn_b ? 1 : 0) != inner) wrong("the sizes of two matrices do not go together");
        const Dims dims{static_cast<std::int64_t>(rows), static_cast<std::int64_t>(columns)};
        auto result = run.make(a.type, dims);
        const auto *c = optional_input(in, 2);
        if (c != nullptr) {
            same_type(a, *c);
            if (joined(c->dims, dims) != dims) wrong("the sizes of two inputs do not go together");
        }
        const double alpha = node.real("alpha", 1.0F), beta = node.real("beta", 1.0F);
        std::visit([&](const auto &from) {
            using Values = std::decay_t<decltype(from)>;
            using Value = typename Values::value_type;
            if constexpr (std::is_floating_point_v<Value>) {
                const auto &other = std::get<Values>(b.data);
                auto &to = std::get<Values>(result.data);
                for (std::size_t r = 0; r < rows; ++r) {
                    for (std::size_t s = 0; s < columns; ++s) {
                        Value sum = 0;
                        for (std::size_t k = 0; k < inner; ++k) sum += from[turn_a ? k * rows + r : r * inner + k] * other[turn_b ? s * inner + k : k * columns + s];
                        to[r * columns + s] = sum * static_cast<Value>(alpha);
                        run.work(inner);
                    }
                }
                if (c == nullptr) return;
                Spread place(c->dims, dims);
                for (auto &value : to) value += static_cast<Value>(beta) * std::get<Values>(c->data)[place.next()];
            }
        }, a.data);
        out.push_back(std::move(result));
    };
}

Operator batch_normalization(const Node &node) {
    if (node.whole("training_mode", 0) != 0) wrong("BatchNormalization can only be used after training");
    return [epsilon = static_cast<double>(node.real("epsilon", 1e-5F))](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        if (from.dims.size() < 2U || from.type != Type::Float) wrong("BatchNormalization needs FLOAT values with channels");
        const Around around(from.dims, 1);
        const auto scale = numbers(run, input(in, 1)), offset = numbers(run, input(in, 2)), mean = numbers(run, input(in, 3)), variance = numbers(run, input(in, 4));
        for (const auto *one : {&scale, &offset, &mean, &variance}) {
            if (one->size() != around.at) wrong("the sizes of two inputs do not go together");
        }
        auto result = run.make(from.type, from.dims);
        const auto &values = floats(from);
        auto &to = std::get<Floats>(result.data);
        for (std::size_t i = 0; i < values.size(); ++i) {
            const auto c = i / around.behind % around.at;
            to[i] = static_cast<float>((static_cast<double>(values[i]) - mean[c]) / std::sqrt(variance[c] + epsilon) * scale[c] + offset[c]);
        }
        out.push_back(std::move(result));
    };
}

// ---- Networks for pictures, sound and texts ----

double logistic(double value) { return 1.0 / (1.0 + std::exp(-value)); }

std::size_t at(const Dims &dims, std::size_t i) { return static_cast<std::size_t>(dims[i]); }

// How a small window moves over the places of a tensor with rows, channels and any number of axes
struct Window {
    std::size_t axes = 0;
    Dims in, size, step, spread, before, after, out;

    Window(const Node &node, const Dims &from, Dims kernel, bool pool) : axes(kernel.size()), size(std::move(kernel)) {
        if (from.size() != axes + 2U || axes == 0U || axes > 4U) wrong("a window needs rows, channels and as many axes as it has itself");
        in.assign(from.begin() + 2, from.end());
        step = node.wholes("strides");
        spread = node.wholes("dilations");
        auto pads = node.wholes("pads");
        if (step.empty()) step.assign(axes, 1);
        if (spread.empty()) spread.assign(axes, 1);
        if (pads.empty()) pads.assign(axes * 2U, 0);
        if (step.size() != axes || spread.size() != axes || pads.size() != axes * 2U) wrong("a window has too many or too few numbers");
        const auto fill = node.text("auto_pad", "NOTSET");
        for (std::size_t i = 0; i < axes; ++i) {
            for (const auto number : {size[i], step[i], spread[i], pads[i] + 1, pads[axes + i] + 1}) if (number < 1 || number > 1'000'000) wrong("a window has a size that is not possible");
            const auto reach = (size[i] - 1) * spread[i] + 1;
            if (fill == "SAME_UPPER" || fill == "SAME_LOWER") {
                const auto all = std::max<std::int64_t>(((in[i] + step[i] - 1) / step[i] - 1) * step[i] + reach - in[i], 0);
                pads[i] = fill == "SAME_UPPER" ? all / 2 : all - all / 2;
                pads[axes + i] = all - pads[i];
            }
            before.push_back(pads[i]);
            after.push_back(pads[axes + i]);
            const auto room = in[i] + pads[i] + pads[axes + i] - reach;
            if (room < 0) wrong("a window is larger than what it moves over");
            const bool more = pool && node.whole("ceil_mode", 0) != 0;
            auto count = (room + (more ? step[i] - 1 : 0)) / step[i] + 1;
            if (more && (count - 1) * step[i] >= in[i] + pads[i]) --count;
            out.push_back(count);
        }
    }

    // Calls visit(place in the input, place in the window) for what is inside, at one place of the result.
    // Counts the places that are outside but in the edge that was asked for.
    template <typename Visit>
    std::size_t each(std::size_t place, const Visit &visit) const {
        std::array<std::int64_t, 4> first{}, now{};
        for (std::size_t i = axes; i-- > 0U;) {
            first[i] = static_cast<std::int64_t>(place % at(out, i)) * step[i] - before[i];
            place /= at(out, i);
        }
        std::size_t edge = 0;
        for (std::size_t w = 0, all = count_of(size); w < all; ++w) {
            std::size_t from = 0;
            bool inside = true, padded = true;
            for (std::size_t i = 0; i < axes; ++i) {
                const auto spot = first[i] + now[i] * spread[i];
                inside = inside && spot >= 0 && spot < in[i];
                padded = padded && spot < in[i] + after[i];
                from = from * at(in, i) + static_cast<std::size_t>(spot);
            }
            if (inside) visit(from, w);
            else if (padded) ++edge;
            for (std::size_t i = axes; i-- > 0U;) {
                if (++now[i] < size[i]) break;
                now[i] = 0;
            }
        }
        return edge;
    }
};

// Lets the work be done for FLOAT and for DOUBLE values.
template <typename Work>
void with_reals(const Tensor &from, const Work &work) {
    if (from.type == Type::Double) work(std::get<Doubles>(from.data));
    else work(floats(from));
}

Operator convolution(const Node &node) {
    return [node](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &x = input(in, 0), &w = input(in, 1);
        const auto *bias = optional_input(in, 2);
        same_type(x, w);
        if (w.dims.size() < 3U) wrong("Conv needs a window");
        const Window window(node, x.dims, Dims(w.dims.begin() + 2, w.dims.end()), false);
        const auto group = static_cast<std::size_t>(std::max<std::int64_t>(node.whole("group", 1), 1));
        const auto channels = at(x.dims, 1), results = at(w.dims, 0), part = at(w.dims, 1);
        if (part * group != channels || results % group != 0U) wrong("the sizes of two inputs do not go together");
        if (bias != nullptr && (bias->size() != results || bias->data.index() != x.data.index())) wrong("the sizes of two inputs do not go together");
        Dims dims{x.dims[0], w.dims[0]};
        dims.insert(dims.end(), window.out.begin(), window.out.end());
        auto result = run.make(x.type, dims);
        const auto places = count_of(window.out), size = count_of(window.size), inner = count_of(window.in);
        std::vector<std::pair<std::size_t, std::size_t>> pairs;
        run.take(size * 16U);
        pairs.reserve(size);
        with_reals(x, [&](const auto &from) {
            using Values = std::decay_t<decltype(from)>;
            using Value = typename Values::value_type;
            const auto &factors = std::get<Values>(w.data);
            auto &to = std::get<Values>(result.data);
            for (std::size_t p = 0; p < places; ++p) {
                pairs.clear();
                (void)window.each(p, [&](std::size_t place, std::size_t one) { pairs.emplace_back(place, one); });
                run.work(size);
                for (std::size_t n = 0; n < at(x.dims, 0); ++n) {
                    for (std::size_t r = 0; r < results; ++r) {
                        const auto first = r / (results / group) * part;
                        Value sum = bias == nullptr ? Value{} : std::get<Values>(bias->data)[r];
                        for (std::size_t c = 0; c < part; ++c) {
                            const auto *source = from.data() + (n * channels + first + c) * inner;
                            const auto *factor = factors.data() + (r * part + c) * size;
                            for (const auto &[place, one] : pairs) sum += source[place] * factor[one];
                        }
                        to[(n * results + r) * places + p] = sum;
                        run.work(part * pairs.size());
                    }
                }
            }
        });
        out.push_back(std::move(result));
    };
}

Operator convolution_back(const Node &node) {
    return [node](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &x = input(in, 0), &w = input(in, 1);
        const auto *bias = optional_input(in, 2);
        same_type(x, w);
        if (w.dims.size() < 3U || x.dims.size() != w.dims.size() || x.dims[1] != w.dims[0]) wrong("the sizes of two inputs do not go together");
        const auto axes = w.dims.size() - 2U;
        const auto group = static_cast<std::size_t>(std::max<std::int64_t>(node.whole("group", 1), 1));
        const auto channels = at(x.dims, 1), part = at(w.dims, 1), results = part * group;
        if (channels % group != 0U || (bias != nullptr && (bias->size() != results || bias->data.index() != x.data.index()))) wrong("the sizes of two inputs do not go together");
        // The same window goes over the result and gives the input.
        auto steps = node.wholes("strides"), spread = node.wholes("dilations"), pads = node.wholes("pads"), more = node.wholes("output_padding"), wanted = node.wholes("output_shape");
        if (steps.empty()) steps.assign(axes, 1);
        if (spread.empty()) spread.assign(axes, 1);
        if (pads.empty()) pads.assign(axes * 2U, 0);
        if (more.empty()) more.assign(axes, 0);
        if (steps.size() != axes || spread.size() != axes || pads.size() != axes * 2U || more.size() != axes || (!wanted.empty() && wanted.size() < axes)) wrong("a window has too many or too few numbers");
        const auto fill = node.text("auto_pad", "NOTSET");
        Dims dims{x.dims[0], static_cast<std::int64_t>(results)};
        for (std::size_t i = 0; i < axes; ++i) {
            for (const auto number : {steps[i], spread[i], pads[i] + 1, pads[axes + i] + 1, more[i] + 1, w.dims[i + 2U]}) if (number < 1 || number > 1'000'000) wrong("a window has a size that is not possible");
            const auto full = (x.dims[i + 2U] - 1) * steps[i] + more[i] + (w.dims[i + 2U] - 1) * spread[i] + 1;
            const bool same = fill == "SAME_UPPER" || fill == "SAME_LOWER";
            if (same || !wanted.empty()) {
                const auto size = !wanted.empty() ? wanted[wanted.size() - axes + i] : x.dims[i + 2U] * steps[i];
                const auto all = std::max<std::int64_t>(full - size, 0);
                pads[i] = fill == "SAME_UPPER" ? all / 2 : all - all / 2;
                pads[axes + i] = all - pads[i];
            }
            dims.push_back(full - pads[i] - pads[axes + i]);
            if (dims.back() < 1) wrong("a window has a size that is not possible");
        }
        auto result = run.make(x.type, dims);
        const Dims to_dims(dims.begin() + 2, dims.end()), from_dims(x.dims.begin() + 2, x.dims.end()), size(w.dims.begin() + 2, w.dims.end());
        const auto places = count_of(from_dims), window = count_of(size), inner = count_of(to_dims);
        with_reals(x, [&](const auto &from) {
            using Values = std::decay_t<decltype(from)>;
            const auto &factors = std::get<Values>(w.data);
            auto &to = std::get<Values>(result.data);
            for (std::size_t p = 0; p < places; ++p) {
                for (std::size_t one = 0; one < window; ++one) {
                    std::size_t rest = p, other = one, place = 0, scale = 1;
                    bool inside = true;
                    for (std::size_t i = axes; i-- > 0U;) {
                        const auto spot = static_cast<std::int64_t>(rest % at(from_dims, i)) * steps[i] + static_cast<std::int64_t>(other % at(size, i)) * spread[i] - pads[i];
                        inside = inside && spot >= 0 && spot < to_dims[i];
                        place += static_cast<std::size_t>(spot) * scale;
                        scale *= at(to_dims, i);
                        rest /= at(from_dims, i);
                        other /= at(size, i);
                    }
                    run.work(axes + (inside ? at(x.dims, 0) * channels * part : 0U));
                    if (!inside) continue;
                    for (std::size_t n = 0; n < at(x.dims, 0); ++n) {
                        for (std::size_t c = 0; c < channels; ++c) {
                            const auto value = from[(n * channels + c) * places + p];
                            const auto first = c / (channels / group) * part;
                            for (std::size_t r = 0; r < part; ++r) to[(n * results + first + r) * inner + place] += value * factors[(c * part + r) * window + one];
                        }
                    }
                }
            }
            if (bias == nullptr) return;
            const auto &added = std::get<Values>(bias->data);
            for (std::size_t i = 0; i < to.size(); ++i) to[i] += added[i / inner % results];
        });
        out.push_back(std::move(result));
    };
}

enum class Pool { Max, Average };
Operator pool(const Node &node, Pool kind) {
    return [node, kind](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &x = input(in, 0);
        const Window window(node, x.dims, node.wholes("kernel_shape"), true);
        Dims dims{x.dims[0], x.dims[1]};
        dims.insert(dims.end(), window.out.begin(), window.out.end());
        auto result = run.make(x.type, dims);
        const auto planes = count_of({x.dims[0], x.dims[1]}), places = count_of(window.out), inner = count_of(window.in);
        const bool with_edge = node.whole("count_include_pad", 0) != 0;
        with_reals(x, [&](const auto &from) {
            using Values = std::decay_t<decltype(from)>;
            using Value = typename Values::value_type;
            auto &to = std::get<Values>(result.data);
            std::vector<std::size_t> found;
            for (std::size_t p = 0; p < places; ++p) {
                found.clear();
                const auto edge = window.each(p, [&](std::size_t place, std::size_t) { found.push_back(place); });
                run.work(count_of(window.size) + found.size() * planes);
                for (std::size_t c = 0; c < planes; ++c) {
                    const auto *source = from.data() + c * inner;
                    auto value = kind == Pool::Max ? -std::numeric_limits<Value>::infinity() : Value{};
                    for (const auto place : found) {
                        if (kind == Pool::Max) value = source[place] > value ? source[place] : value;
                        else value += source[place];
                    }
                    if (kind == Pool::Average) value /= static_cast<Value>(std::max<std::size_t>(found.size() + (with_edge ? edge : 0U), 1U));
                    to[c * places + p] = value;
                }
            }
        });
        out.push_back(std::move(result));
    };
}

Operator pool_all(Pool kind) {
    return [kind](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &x = input(in, 0);
        if (x.dims.size() < 3U) wrong("a pool needs rows, channels and places");
        Dims dims(x.dims.size(), 1);
        dims[0] = x.dims[0], dims[1] = x.dims[1];
        auto result = run.make(x.type, dims);
        const auto inner = count_of(Dims(x.dims.begin() + 2, x.dims.end()));
        run.work(x.size());
        with_reals(x, [&](const auto &from) {
            using Values = std::decay_t<decltype(from)>;
            using Value = typename Values::value_type;
            auto &to = std::get<Values>(result.data);
            for (std::size_t c = 0; c < to.size() && inner != 0U; ++c) {
                const auto first = from.begin() + static_cast<std::ptrdiff_t>(c * inner), last = first + static_cast<std::ptrdiff_t>(inner);
                to[c] = kind == Pool::Max ? *std::max_element(first, last) : static_cast<Value>(std::accumulate(first, last, 0.0) / static_cast<double>(inner));
            }
        });
        out.push_back(std::move(result));
    };
}

// Gives groups of values that follow each other a mean of 0 and a deviation of 1.
template <typename Values>
void normalize(const Values &from, Values &to, std::size_t group, double epsilon, bool only_size) {
    using Value = typename Values::value_type;
    for (std::size_t start = 0; group != 0U && start < from.size(); start += group) {
        double mean = 0.0, square = 0.0;
        for (std::size_t i = start; i < start + group && !only_size; ++i) mean += static_cast<double>(from[i]);
        mean /= static_cast<double>(group);
        for (std::size_t i = start; i < start + group; ++i) square += (static_cast<double>(from[i]) - mean) * (static_cast<double>(from[i]) - mean);
        const double size = std::sqrt(square / static_cast<double>(group) + epsilon);
        for (std::size_t i = start; i < start + group; ++i) to[i] = static_cast<Value>((static_cast<double>(from[i]) - mean) / size);
    }
}

// Of all values from an axis on
Operator layer_normalization(const Node &node, bool only_size) {
    return [axis = node.whole("axis", -1), epsilon = static_cast<double>(node.real("epsilon", 1e-5F)), only_size](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &x = input(in, 0), &scale = input(in, 1);
        const auto *bias = only_size ? nullptr : optional_input(in, 2);
        const auto first = axis_of(axis, x.dims.size());
        auto result = run.make(x.type, x.dims);
        if (joined(scale.dims, x.dims) != x.dims || (bias != nullptr && joined(bias->dims, x.dims) != x.dims)) wrong("the sizes of two inputs do not go together");
        same_type(x, scale);
        if (bias != nullptr) same_type(x, *bias);
        with_reals(x, [&](const auto &from) {
            using Values = std::decay_t<decltype(from)>;
            auto &to = std::get<Values>(result.data);
            normalize(from, to, count_of(Dims(x.dims.begin() + static_cast<std::ptrdiff_t>(first), x.dims.end())), epsilon, only_size);
            Spread s(scale.dims, x.dims), b(bias == nullptr ? Dims{} : bias->dims, x.dims);
            for (auto &value : to) {
                value *= std::get<Values>(scale.data)[s.next()];
                if (bias != nullptr) value += std::get<Values>(bias->data)[b.next()];
            }
        });
        out.push_back(std::move(result));
    };
}

// Of each channel, or of groups of channels
Operator channel_normalization(const Node &node, bool groups) {
    return [node, groups](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &x = input(in, 0), &scale = input(in, 1), &bias = input(in, 2);
        if (x.dims.size() < 2U) wrong("a normalization needs rows and channels");
        const auto channels = at(x.dims, 1), parts = groups ? static_cast<std::size_t>(std::max<std::int64_t>(node.whole("num_groups", 1), 1)) : channels;
        same_type(x, scale);
        same_type(x, bias);
        if (parts == 0U || channels % parts != 0U || scale.size() != bias.size() || (scale.size() != channels && scale.size() != parts)) wrong("the sizes of two inputs do not go together");
        auto result = run.make(x.type, x.dims);
        const auto inner = count_of(Dims(x.dims.begin() + 2, x.dims.end())), each = channels / scale.size();
        with_reals(x, [&](const auto &from) {
            using Values = std::decay_t<decltype(from)>;
            auto &to = std::get<Values>(result.data);
            normalize(from, to, channels / parts * inner, static_cast<double>(node.real("epsilon", 1e-5F)), false);
            for (std::size_t i = 0; i < to.size(); ++i) {
                const auto c = i / inner % channels / each;
                to[i] = to[i] * std::get<Values>(scale.data)[c] + std::get<Values>(bias.data)[c];
            }
        });
        out.push_back(std::move(result));
    };
}

// The operator Attention: how much each place of the query takes from each place of the values
Operator attention(const Node &node) {
    return [node](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &q = input(in, 0), &k = input(in, 1), &v = input(in, 2);
        const auto *mask = optional_input(in, 3);
        if (optional_input(in, 4) != nullptr || optional_input(in, 5) != nullptr) wrong("Attention with values from before is not supported");
        same_type(q, k);
        same_type(q, v);
        const bool flat = q.dims.size() == 3U;
        if ((!flat && q.dims.size() != 4U) || k.dims.size() != q.dims.size() || v.dims.size() != q.dims.size()) wrong("Attention needs three inputs with 3 or 4 axes");
        const auto heads = flat ? static_cast<std::size_t>(std::max<std::int64_t>(node.whole("q_num_heads", 0), 0)) : at(q.dims, 1);
        const auto groups = flat ? static_cast<std::size_t>(std::max<std::int64_t>(node.whole("kv_num_heads", 0), 0)) : at(k.dims, 1);
        const auto rows = at(q.dims, 0), to = at(q.dims, flat ? 1 : 2), from = at(k.dims, flat ? 1 : 2);
        if (heads == 0U || groups == 0U || heads % groups != 0U || at(k.dims, 0) != rows || at(v.dims, 0) != rows || at(v.dims, flat ? 1 : 2) != from ||
            (!flat && at(v.dims, 1) != groups) || (flat && (at(q.dims, 2) % heads != 0U || at(k.dims, 2) % groups != 0U || at(v.dims, 2) % groups != 0U))) wrong("the sizes of the inputs do not go together");
        const auto wide = flat ? at(q.dims, 2) / heads : at(q.dims, 3), key = flat ? at(k.dims, 2) / groups : at(k.dims, 3), deep = flat ? at(v.dims, 2) / groups : at(v.dims, 3);
        if (key != wide) wrong("the sizes of the inputs do not go together");
        const auto number = [](std::size_t size) { return static_cast<std::int64_t>(size); };
        const Dims pairs{number(rows), number(heads), number(to), number(from)};
        Doubles added; // To each score. A place that is not allowed gets the lowest number.
        if (mask != nullptr) {
            auto dims = mask->dims;
            if (dims.empty() || joined(dims, pairs) != pairs) wrong("the sizes of the mask and the inputs do not go together");
            const auto values = numbers(run, *mask);
            run.take(count_of(pairs) * 8U);
            Spread place(dims, pairs);
            added.resize(count_of(pairs));
            for (auto &one : added) {
                const double value = values[place.next()];
                one = mask->type == Type::Bool ? (value != 0.0 ? 0.0 : -std::numeric_limits<double>::infinity()) : value;
            }
        }
        const bool causal = node.whole("is_causal", 0) != 0;
        const double given = static_cast<double>(node.real("scale", 0.0F)), scale = given != 0.0 ? given : 1.0 / std::sqrt(static_cast<double>(wide));
        auto result = run.make(q.type, flat ? Dims{number(rows), number(to), number(heads * deep)} : Dims{number(rows), number(heads), number(to), number(deep)});
        // The first value of a place in a head
        const auto start = [&](std::size_t n, std::size_t h, std::size_t place, std::size_t all_heads, std::size_t length, std::size_t size) {
            return flat ? (n * length + place) * all_heads * size + h * size : ((n * all_heads + h) * length + place) * size;
        };
        with_reals(q, [&](const auto &queries) {
            using Values = std::decay_t<decltype(queries)>;
            using Value = typename Values::value_type;
            const auto &keys = std::get<Values>(k.data), &values = std::get<Values>(v.data);
            auto &target = std::get<Values>(result.data);
            Doubles scores(from), sums(deep);
            for (std::size_t n = 0; n < rows; ++n) {
                for (std::size_t h = 0; h < heads; ++h) {
                    const auto g = h / (heads / groups);
                    for (std::size_t t = 0; t < to; ++t) {
                        const auto *one = queries.data() + start(n, h, t, heads, to, wide);
                        for (std::size_t f = 0; f < from; ++f) {
                            const auto *other = keys.data() + start(n, g, f, groups, from, wide);
                            double sum = 0.0;
                            for (std::size_t i = 0; i < wide; ++i) sum += static_cast<double>(one[i]) * static_cast<double>(other[i]);
                            scores[f] = sum * scale;
                            if (causal && f > t) scores[f] = -std::numeric_limits<double>::infinity();
                            if (!added.empty()) scores[f] += added[((n * heads + h) * to + t) * from + f];
                        }
                        run.work(from * (wide + deep));
                        const double most = *std::max_element(scores.begin(), scores.end());
                        double all = 0.0;
                        for (auto &score : scores) all += score = std::isinf(most) ? 0.0 : std::exp(score - most);
                        std::fill(sums.begin(), sums.end(), 0.0);
                        for (std::size_t f = 0; f < from; ++f) {
                            const auto *value = values.data() + start(n, g, f, groups, from, deep);
                            for (std::size_t i = 0; i < deep && all > 0.0; ++i) sums[i] += scores[f] / all * static_cast<double>(value[i]);
                        }
                        auto *place = target.data() + start(n, h, t, heads, to, deep);
                        for (std::size_t i = 0; i < deep; ++i) place[i] = static_cast<Value>(sums[i]);
                    }
                }
            }
        });
        out.push_back(std::move(result));
    };
}

// The functions that the gates of a recurrent layer can have, with their usual constants
using Curve = double (*)(double);
Curve curve(const Node &node, const std::string &name) {
    static const std::map<std::string, Curve, std::less<>> curves{
        {"Tanh", [](double x) { return std::tanh(x); }},
        {"Sigmoid", [](double x) { return logistic(x); }},
        {"Relu", [](double x) { return std::max(x, 0.0); }},
        {"HardSigmoid", [](double x) { return std::clamp(0.2 * x + 0.5, 0.0, 1.0); }},
        {"Softsign", [](double x) { return x / (1.0 + std::abs(x)); }},
        {"Softplus", [](double x) { return std::max(x, 0.0) + std::log1p(std::exp(-std::abs(x))); }},
    };
    const auto known = curves.find(name);
    if (known == curves.end()) wrong(node.op + " with the function " + name + " is not supported");
    return known->second;
}

// RNN, GRU and LSTM: one step for each place of a sequence
enum class Memory { Simple, Gated, Long };
Operator recurrent(const Node &node, Memory kind) {
    const auto direction = node.text("direction", "forward");
    const std::size_t ways = direction == "bidirectional" ? 2 : 1;
    const auto usual = kind == Memory::Simple ? Texts{"Tanh"} : kind == Memory::Gated ? Texts{"Sigmoid", "Tanh"} : Texts{"Sigmoid", "Tanh", "Tanh"};
    const auto given = node.texts("activations");
    if (!given.empty() && given.size() != ways * usual.size()) wrong(node.op + " has a wrong number of functions");
    std::vector<Curve> curves;
    for (std::size_t i = 0; i < ways * usual.size(); ++i) curves.push_back(curve(node, given.empty() ? usual[i % usual.size()] : given[i]));
    if (node.find("activation_alpha") != nullptr || node.find("activation_beta") != nullptr) wrong(node.op + " with activation_alpha or activation_beta is not supported");
    if (node.whole("layout", 0) != 0 || node.whole("input_forget", 0) != 0) wrong(node.op + " with layout or input_forget is not supported");
    const double most = node.find("clip") != nullptr ? static_cast<double>(node.real("clip", 0.0F)) : std::numeric_limits<double>::infinity();
    if (!(most >= 0.0)) wrong(node.op + " has a clip below zero");
    return [node, kind, ways, curves, most, each = usual.size(), backward = direction == "reverse"](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &x = input(in, 0), &w = input(in, 1), &r = input(in, 2);
        if (x.dims.size() != 3U || w.dims.size() != 3U || r.dims.size() != 3U) wrong(node.op + " needs three inputs with 3 axes");
        const std::size_t gates = kind == Memory::Simple ? 1 : kind == Memory::Gated ? 3 : 4;
        const auto steps = at(x.dims, 0), rows = at(x.dims, 1), wide = at(x.dims, 2), size = at(r.dims, 2);
        const auto number = [](std::size_t count) { return static_cast<std::int64_t>(count); };
        if (w.dims != Dims{number(ways), number(gates * size), number(wide)} || r.dims != Dims{number(ways), number(gates * size), number(size)}) wrong("the sizes of the inputs do not go together");
        const auto values = numbers(run, x), from_x = numbers(run, w), from_h = numbers(run, r);
        const auto rest = [&](std::size_t i, std::size_t count) {
            const auto *one = optional_input(in, i);
            if (one != nullptr && one->size() != count) wrong("the sizes of the inputs do not go together");
            run.take(count * 8U);
            return one == nullptr ? Doubles(count) : numbers(run, *one);
        };
        const auto bias = rest(3, ways * 2U * gates * size);
        auto h = rest(5, ways * rows * size), c = rest(6, kind == Memory::Long ? ways * rows * size : 0U);
        const auto peep = rest(7, kind == Memory::Long ? ways * 3U * size : 0U); // Input, output, forget
        std::vector<std::size_t> lengths(rows, steps);
        if (const auto *some = optional_input(in, 4)) {
            const auto asked = wholes(*some);
            if (asked.size() != rows) wrong("the sizes of the inputs do not go together");
            for (std::size_t n = 0; n < rows; ++n) {
                if (asked[n] < 0 || asked[n] > number(steps)) wrong(node.op + " has a length that is not possible");
                lengths[n] = static_cast<std::size_t>(asked[n]);
            }
        }
        run.take(steps * ways * rows * size * 8U);
        Doubles all(steps * ways * rows * size), sums(gates * size), old(size);
        const bool late = node.whole("linear_before_reset", 0) != 0;
        for (std::size_t d = 0; d < ways; ++d) {
            const auto *wx = from_x.data() + d * gates * size * wide, *wh = from_h.data() + d * gates * size * size, *b = bias.data() + d * 2U * gates * size, *p = peep.data() + d * 3U * size;
            const auto *use = curves.data() + d * each;
            const auto cut = [&](double value) { return std::clamp(value, -most, most); };
            for (std::size_t s = 0; s < steps; ++s) {
                for (std::size_t n = 0; n < rows; ++n) {
                    if (s >= lengths[n]) continue; // The rest of the output is zero, and the state stays.
                    const auto t = backward || d == 1U ? lengths[n] - 1U - s : s;
                    auto *state = h.data() + (d * rows + n) * size;
                    const auto *one = values.data() + (t * rows + n) * wide;
                    std::copy(state, state + size, old.begin());
                    run.work(gates * size * (size + wide));
                    const auto sum = [&](std::size_t gate, const Doubles &before, bool with_state) {
                        for (std::size_t i = 0; i < size; ++i) {
                            const auto g = gate * size + i;
                            double value = b[g] + (with_state ? b[gates * size + g] : 0.0);
                            for (std::size_t j = 0; j < wide; ++j) value += wx[g * wide + j] * one[j];
                            for (std::size_t j = 0; j < size && with_state; ++j) value += wh[g * size + j] * before[j];
                            sums[g] = value;
                        }
                    };
                    if (kind == Memory::Simple) {
                        sum(0, old, true);
                        for (std::size_t i = 0; i < size; ++i) state[i] = use[0](cut(sums[i]));
                    } else if (kind == Memory::Gated) { // Update, reset, new
                        sum(0, old, true);
                        sum(1, old, true);
                        for (std::size_t i = 0; i < 2U * size; ++i) sums[i] = use[0](cut(sums[i]));
                        auto kept = old;
                        for (std::size_t i = 0; i < size && !late; ++i) kept[i] *= sums[size + i];
                        sum(2, kept, !late);
                        for (std::size_t i = 0; i < size; ++i) {
                            double value = sums[2U * size + i];
                            if (late) {
                                double part = b[gates * size + 2U * size + i];
                                for (std::size_t j = 0; j < size; ++j) part += wh[(2U * size + i) * size + j] * old[j];
                                value += sums[size + i] * part;
                            }
                            state[i] = (1.0 - sums[i]) * use[1](cut(value)) + sums[i] * old[i];
                        }
                    } else { // Input, output, forget, new
                        auto *cell = c.data() + (d * rows + n) * size;
                        for (std::size_t gate = 0; gate < 4U; ++gate) sum(gate, old, true);
                        for (std::size_t i = 0; i < size; ++i) {
                            const double before = cell[i];
                            cell[i] = use[0](cut(sums[2U * size + i] + p[2U * size + i] * before)) * before + use[0](cut(sums[i] + p[i] * before)) * use[1](cut(sums[3U * size + i]));
                            state[i] = use[0](cut(sums[size + i] + p[size + i] * cell[i])) * use[2](cell[i]);
                        }
                    }
                    std::copy(state, state + size, all.begin() + static_cast<std::ptrdiff_t>(((t * ways + d) * rows + n) * size));
                }
            }
        }
        const auto give = [&](const Doubles &from, Dims dims) {
            auto result = run.make(x.type, std::move(dims));
            std::visit([&](auto &to) {
                using Value = typename std::decay_t<decltype(to)>::value_type;
                if constexpr (std::is_floating_point_v<Value>) std::transform(from.begin(), from.end(), to.begin(), [](double value) { return static_cast<Value>(value); });
            }, result.data);
            out.push_back(std::move(result));
        };
        give(all, {number(steps), number(ways), number(rows), number(size)});
        give(h, {number(ways), number(rows), number(size)});
        if (kind == Memory::Long) give(c, {number(ways), number(rows), number(size)});
    };
}

Operator pad(const Node &node) {
    return [node](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        const auto rank = from.dims.size();
        const auto given = node.version >= 11 ? wholes(input(in, 1)) : node.wholes("pads");
        std::vector<std::size_t> axes;
        if (const auto *some = optional_input(in, 3)) for (const auto axis : wholes(*some)) axes.push_back(axis_of(axis, rank));
        else for (std::size_t i = 0; i < rank; ++i) axes.push_back(i);
        if (given.size() != axes.size() * 2U) wrong("Pad needs two numbers for each axis");
        Dims before(rank, 0), dims = from.dims;
        for (std::size_t i = 0; i < axes.size(); ++i) {
            if (std::abs(given[i]) > 1'000'000 || std::abs(given[axes.size() + i]) > 1'000'000) wrong("Pad has a size that is not possible");
            before[axes[i]] = given[i];
            dims[axes[i]] += given[i] + given[axes.size() + i];
        }
        const auto mode = node.text("mode", "constant");
        if (mode != "constant" && mode != "edge" && mode != "reflect") wrong("Pad with the mode " + mode + " is not supported");
        const auto *fill = node.version >= 11 ? optional_input(in, 2) : nullptr;
        if (fill != nullptr) same_type(from, *fill);
        auto result = run.make(from.type, dims);
        std::visit([&](const auto &values) {
            using Values = std::decay_t<decltype(values)>;
            using Value = typename Values::value_type;
            Value other{};
            if (fill != nullptr && fill->size() == 1U) other = std::get<Values>(fill->data)[0];
            else if constexpr (std::is_floating_point_v<Value>) other = static_cast<Value>(node.real("value", 0.0F));
            auto &to = std::get<Values>(result.data);
            for (std::size_t p = 0; p < to.size(); ++p) {
                std::size_t rest = p, place = 0, step = 1;
                bool inside = true;
                for (std::size_t i = rank; i-- > 0U;) {
                    auto spot = static_cast<std::int64_t>(rest % at(dims, i)) - before[i];
                    const auto size = from.dims[i];
                    rest /= at(dims, i);
                    if (spot < 0 || spot >= size) {
                        if (mode == "constant" || size == 0) inside = false;
                        else if (mode == "edge") spot = spot < 0 ? 0 : size - 1;
                        else {
                            spot = spot < 0 ? -spot : 2 * (size - 1) - spot;
                            if (spot < 0 || spot >= size) wrong("Pad reflects more than there is");
                        }
                    }
                    if (inside) place += static_cast<std::size_t>(spot) * step;
                    step *= static_cast<std::size_t>(size);
                }
                to[p] = inside ? values[place] : other;
            }
            run.work(to.size() * rank);
        }, from.data);
        out.push_back(std::move(result));
    };
}

Operator triangle(const Node &node) {
    return [upper = node.whole("upper", 1) != 0](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        auto result = with_dims(run, input(in, 0), input(in, 0).dims);
        if (result.dims.size() < 2U) wrong("Trilu needs matrices");
        const auto *k = optional_input(in, 1);
        const auto side = k == nullptr || wholes(*k).empty() ? 0 : wholes(*k)[0];
        const auto columns = at(result.dims, result.dims.size() - 1U), rows = at(result.dims, result.dims.size() - 2U);
        std::visit([&](auto &values) {
            for (std::size_t i = 0; i < values.size(); ++i) {
                const auto away = static_cast<std::int64_t>(i % columns) - static_cast<std::int64_t>(i / columns % rows);
                if (upper ? away < side : away > side) values[i] = {};
            }
        }, result.data);
        out.push_back(std::move(result));
    };
}

Operator range(const Node &) {
    return [](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &type = input(in, 0);
        const auto from = numbers(run, input(in, 0)), to = numbers(run, input(in, 1)), step = numbers(run, input(in, 2));
        if (from.size() != 1U || to.size() != 1U || step.size() != 1U || step[0] == 0.0) wrong("Range needs three numbers");
        const double count = std::max(0.0, std::ceil((to[0] - from[0]) / step[0]));
        if (!(count < 1e9)) wrong("Range is too long", UGARIT_ERR_LIMIT_EXCEEDED);
        auto result = run.make(type.type, {static_cast<std::int64_t>(count)});
        std::visit([&](auto &values) {
            using Value = typename std::decay_t<decltype(values)>::value_type;
            if constexpr (std::is_arithmetic_v<Value>) for (std::size_t i = 0; i < values.size(); ++i) values[i] = static_cast<Value>(from[0] + static_cast<double>(i) * step[0]);
        }, result.data);
        out.push_back(std::move(result));
    };
}

Operator gather_nd(const Node &node) {
    if (node.whole("batch_dims", 0) != 0) wrong("GatherND with batch_dims is not supported");
    return [](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0), &indexes = input(in, 1);
        if (indexes.dims.empty() || indexes.dims.back() < 1 || at(indexes.dims, indexes.dims.size() - 1U) > from.dims.size()) wrong("GatherND needs places");
        const auto depth = at(indexes.dims, indexes.dims.size() - 1U);
        Dims dims(indexes.dims.begin(), indexes.dims.end() - 1);
        const Dims rest(from.dims.begin() + static_cast<std::ptrdiff_t>(depth), from.dims.end());
        dims.insert(dims.end(), rest.begin(), rest.end());
        const auto block = count_of(rest);
        const auto &places = wholes(indexes);
        out.push_back(picked(run, from, dims, [&](std::size_t place) {
            std::size_t source = 0;
            for (std::size_t i = 0; i < depth; ++i) source = source * at(from.dims, i) + index_of(places[place / block * depth + i], at(from.dims, i));
            return source * block + place % block;
        }));
    };
}

Operator einsum(const Node &node) {
    auto text = node.text("equation", "");
    std::erase(text, ' ');
    // Any number of axes in front, written with one sign here
    for (auto dots = text.find("..."); dots != std::string::npos; dots = text.find("...")) text.replace(dots, 3U, "*");
    if (text.find('.') != std::string::npos) wrong("the equation of Einsum is not right");
    const auto arrow = text.find("->");
    Texts parts;
    std::string left = text.substr(0, arrow), result;
    for (std::size_t start = 0; start <= left.size();) {
        const auto end = std::min(left.find(',', start), left.size());
        parts.push_back(left.substr(start, end - start));
        start = end + 1U;
    }
    if (arrow != std::string::npos) result = text.substr(arrow + 2U);
    else if (left.find('*') != std::string::npos) result = "*";
    if (arrow == std::string::npos) for (char letter = 'A'; letter <= 'z'; ++letter) if (std::count(left.begin(), left.end(), letter) == 1) result += letter;
    return [written = parts, wanted = result](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        if (in.size() != written.size()) wrong("Einsum has another number of inputs than its equation");
        auto parts = written;
        auto result = wanted;
        std::size_t most = 0;
        const auto spell = [](std::string &part, std::size_t count) { // The last of these axes has the sign 1.
            const auto star = part.find('*');
            if (star == std::string::npos) return;
            std::string signs;
            for (auto sign = count; sign > 0U; --sign) signs += static_cast<char>(sign);
            part.replace(star, 1U, signs);
        };
        for (std::size_t i = 0; i < parts.size(); ++i) {
            const auto rank = input(in, i).dims.size();
            if (parts[i].find('*') == std::string::npos) continue;
            if (rank + 1U < parts[i].size() || rank > 30U) wrong("Einsum has another number of axes than its equation");
            most = std::max(most, rank + 1U - parts[i].size());
            spell(parts[i], rank + 1U - parts[i].size());
        }
        spell(result, most);
        std::string letters = result; // Those of the result first, the others are summed.
        std::map<char, std::int64_t> sizes;
        std::vector<Doubles> values;
        for (std::size_t i = 0; i < parts.size(); ++i) {
            const auto &one = input(in, i);
            if (one.dims.size() != parts[i].size()) wrong("Einsum has another number of axes than its equation");
            for (std::size_t a = 0; a < parts[i].size(); ++a) {
                const auto [known, added] = sizes.emplace(parts[i][a], one.dims[a]);
                const bool front = parts[i][a] < ' '; // There a size of 1 goes with every other.
                if (!added && front && known->second == 1) known->second = one.dims[a];
                if (known->second != one.dims[a] && !(front && one.dims[a] == 1)) wrong("the sizes of two inputs do not go together");
                if (letters.find(parts[i][a]) == std::string::npos) letters += parts[i][a];
            }
            values.push_back(numbers(run, one));
        }
        Dims dims, all;
        for (const char letter : letters) {
            if (!sizes.contains(letter)) wrong("Einsum has a letter that no input has");
            all.push_back(sizes[letter]);
        }
        dims.assign(all.begin(), all.begin() + static_cast<std::ptrdiff_t>(result.size()));
        std::vector<std::vector<std::size_t>> steps(parts.size(), std::vector<std::size_t>(letters.size()));
        for (std::size_t i = 0; i < parts.size(); ++i) {
            std::size_t step = 1;
            for (std::size_t a = parts[i].size(); a-- > 0U; step *= at(input(in, i).dims, a)) {
                if (parts[i][a] >= ' ' || at(input(in, i).dims, a) != 1U) steps[i][letters.find(parts[i][a])] += step;
            }
        }
        auto target = run.make(input(in, 0).type, dims);
        const auto places = count_of(dims), sum = count_of(Dims(all.begin() + static_cast<std::ptrdiff_t>(result.size()), all.end()));
        Dims now(all.size(), 0);
        std::vector<std::size_t> spots(parts.size());
        std::visit([&](auto &to) {
            using Value = typename std::decay_t<decltype(to)>::value_type;
            for (std::size_t p = 0; p < places; ++p) {
                double total = 0.0;
                for (std::size_t s = 0; s < sum; ++s) {
                    double product = 1.0;
                    for (std::size_t i = 0; i < parts.size(); ++i) product *= values[i][spots[i]];
                    total += product;
                    for (std::size_t a = all.size(); a-- > 0U;) {
                        for (std::size_t i = 0; i < parts.size(); ++i) spots[i] += steps[i][a];
                        if (++now[a] < all[a]) break;
                        for (std::size_t i = 0; i < parts.size(); ++i) spots[i] -= steps[i][a] * at(all, a);
                        now[a] = 0;
                    }
                    run.work(parts.size() + all.size());
                }
                if constexpr (std::is_arithmetic_v<Value>) to[p] = static_cast<Value>(total);
            }
        }, target.data);
        out.push_back(std::move(target));
    };
}

// ---- Models that are not networks ----

enum class After { None, SoftMax, SoftMaxZero, Logistic, Probit };

After after_of(const Node &node) {
    const auto name = node.text("post_transform", "NONE");
    if (name == "NONE") return After::None;
    if (name == "SOFTMAX") return After::SoftMax;
    if (name == "SOFTMAX_ZERO") return After::SoftMaxZero;
    if (name == "LOGISTIC") return After::Logistic;
    if (name == "PROBIT") return After::Probit;
    wrong("the transformation " + name + " is not supported");
}

double probit(double value) { // The inverse of the normal distribution, with the formula that the format names
    const double x = 2.0 * value - 1.0, log = std::log((1.0 - x) * (1.0 + x));
    const double v = 2.0 / (3.14159 * 0.147) + 0.5 * log, w = 1.0 / 0.147 * log;
    return std::sqrt(2.0) * (x < 0.0 ? -1.0 : 1.0) * std::sqrt(-v + std::sqrt(v * v - w));
}

void transform(After after, std::span<double> scores) {
    switch (after) {
    case After::None: break;
    case After::Logistic: for (auto &score : scores) score = logistic(score); break;
    case After::Probit: for (auto &score : scores) score = probit(score); break;
    case After::SoftMax: soft_max(scores.data(), scores.size(), 1U, false); break;
    case After::SoftMaxZero: {
        double highest = -std::numeric_limits<double>::infinity(), sum = 0.0;
        for (const auto score : scores) highest = std::max(highest, score);
        for (const auto score : scores) sum += score != 0.0 ? std::exp(score - highest) : 0.0;
        for (auto &score : scores) score = score != 0.0 ? std::exp(score - highest) / sum : 0.0;
        break;
    }
    }
}

// The names of the classes of a classifier
struct Classes {
    Texts texts;
    Wholes numbers;

    explicit Classes(const Node &node, const std::string &text_name, const std::string &number_name) : texts(node.texts(text_name)), numbers(node.wholes(number_name)) {
        if (texts.empty() == numbers.empty()) wrong(node.op + " needs the names of its classes");
    }
    [[nodiscard]] std::size_t size() const { return texts.empty() ? numbers.size() : texts.size(); }
    [[nodiscard]] Tensor make(Run &run, std::size_t rows) const { return run.make(texts.empty() ? Type::Int64 : Type::String, {static_cast<std::int64_t>(rows)}); }
    void put(Tensor &to, std::size_t row, std::size_t number) const {
        if (texts.empty()) std::get<Wholes>(to.data)[row] = numbers[number];
        else std::get<Texts>(to.data)[row] = texts[number];
    }
};

// Rows of numbers. A single list is one row.
struct Matrix {
    std::size_t rows, columns;
    Doubles values;
    Matrix(Run &run, const Tensor &tensor) : rows(1), columns(1), values(numbers(run, tensor)) {
        if (tensor.dims.empty() || tensor.dims.size() > 2U) wrong("a model needs rows of values");
        columns = static_cast<std::size_t>(tensor.dims.back());
        if (tensor.dims.size() == 2U) rows = static_cast<std::size_t>(tensor.dims[0]);
    }
    [[nodiscard]] const double *row(std::size_t r) const { return values.data() + r * columns; }
};

Tensor real_matrix(Run &run, std::size_t rows, std::size_t columns, const Doubles &values) {
    auto out = run.make<float>(Type::Float, {static_cast<std::int64_t>(rows), static_cast<std::int64_t>(columns)});
    if (values.size() != rows * columns) wrong("a model gives another number of values for some rows");
    std::transform(values.begin(), values.end(), std::get<Floats>(out.data).begin(), [](double value) { return static_cast<float>(value); });
    return out;
}

class Trees {
public:
    Trees(const Node &node, const std::string &leaf, std::size_t targets) : targets_(targets) {
        const auto trees = node.wholes("nodes_treeids"), ids = node.wholes("nodes_nodeids"), features = node.wholes("nodes_featureids"), yes = node.wholes("nodes_truenodeids"),
                   no = node.wholes("nodes_falsenodeids"), missing = node.wholes("nodes_missing_value_tracks_true");
        const auto modes = node.texts("nodes_modes");
        const auto values = node.reals("nodes_values");
        const auto count = trees.size();
        const auto all = [&](std::size_t size) { return size == count; };
        if (count == 0U || count > 0x7fffffffU || !all(ids.size()) || !all(features.size()) || !all(yes.size()) || !all(no.size()) || !all(modes.size()) || !all(values.size()) || (!missing.empty() && !all(missing.size()))) {
            wrong("the lists of the trees have different sizes");
        }
        std::map<std::pair<std::int64_t, std::int64_t>, std::uint32_t> places;
        for (std::size_t i = 0; i < count; ++i) {
            if (!places.emplace(std::pair{trees[i], ids[i]}, static_cast<std::uint32_t>(i)).second) wrong("a node of a tree comes twice");
        }
        std::vector<bool> child(count, false);
        for (std::size_t i = 0; i < count; ++i) {
            auto &one = nodes_.emplace_back();
            static const std::unordered_map<std::string_view, Mode> known{{"LEAF", Mode::Leaf}, {"BRANCH_LEQ", Mode::LessEqual}, {"BRANCH_LT", Mode::Less}, {"BRANCH_GTE", Mode::GreaterEqual},
                                                                         {"BRANCH_GT", Mode::Greater}, {"BRANCH_EQ", Mode::Equal}, {"BRANCH_NEQ", Mode::NotEqual}};
            const auto mode = known.find(modes[i]);
            if (mode == known.end()) wrong("a tree has the unknown node " + modes[i]);
            one.mode = mode->second;
            if (one.mode == Mode::Leaf) continue;
            if (features[i] < 0 || features[i] > 0x7fffffff) wrong("a tree has an unknown input");
            one.feature = static_cast<std::uint32_t>(features[i]);
            features_ = std::max(features_, static_cast<std::size_t>(features[i]) + 1U);
            one.value = values[i];
            one.missing_yes = !missing.empty() && missing[i] != 0;
            for (const bool way : {true, false}) {
                const auto next = places.find({trees[i], way ? yes[i] : no[i]});
                // With one parent for each node no way through the tree can be a circle.
                if (next == places.end() || child[next->second]) wrong("the nodes of a tree do not go together");
                child[next->second] = true;
                (way ? one.yes : one.no) = next->second;
            }
        }
        std::unordered_set<std::int64_t> with_root;
        for (std::size_t i = 0; i < count; ++i) {
            if (child[i]) continue;
            if (!with_root.insert(trees[i]).second) wrong("a tree has several roots");
            roots_.push_back(static_cast<std::uint32_t>(i));
        }
        const auto leaf_trees = node.wholes(leaf + "_treeids"), leaf_nodes = node.wholes(leaf + "_nodeids"), leaf_targets = node.wholes(leaf + "_ids");
        const auto weights = node.reals(leaf + "_weights");
        if (leaf_trees.size() != weights.size() || leaf_nodes.size() != weights.size() || leaf_targets.size() != weights.size()) wrong("the lists of the trees have different sizes");
        std::vector<std::pair<std::uint32_t, Weight>> found;
        for (std::size_t i = 0; i < weights.size(); ++i) {
            const auto place = places.find({leaf_trees[i], leaf_nodes[i]});
            if (place == places.end() || leaf_targets[i] < 0 || static_cast<std::uint64_t>(leaf_targets[i]) >= targets) wrong("a leaf of a tree is not known");
            found.push_back({place->second, {static_cast<std::uint32_t>(leaf_targets[i]), weights[i]}});
            used_.insert(leaf_targets[i]);
            positive_ = positive_ && weights[i] >= 0.0;
        }
        std::stable_sort(found.begin(), found.end(), [](const auto &a, const auto &b) { return a.first < b.first; });
        for (const auto &[place, weight] : found) {
            auto &one = nodes_[place];
            if (one.mode != Mode::Leaf) continue;
            if (one.yes == one.no) one.yes = one.no = static_cast<std::uint32_t>(weights_.size());
            weights_.push_back(weight);
            one.no = static_cast<std::uint32_t>(weights_.size());
        }
    }

    [[nodiscard]] std::size_t targets() const { return targets_; }
    [[nodiscard]] std::size_t trees() const { return roots_.size(); }
    [[nodiscard]] const std::unordered_set<std::int64_t> &used() const { return used_; }
    [[nodiscard]] bool positive() const { return positive_; }

    // use(target, weight) for the leaf of each tree
    template <typename Use>
    void each(Run &run, const double *row, std::size_t columns, const Use &use) const {
        if (columns < features_) wrong("the model needs " + std::to_string(features_) + " inputs and gets " + std::to_string(columns));
        for (auto at : roots_) {
            std::size_t steps = 0;
            while (nodes_[at].mode != Mode::Leaf) {
                const auto &one = nodes_[at];
                const auto value = row[one.feature];
                bool good = false;
                switch (one.mode) {
                case Mode::LessEqual: good = value <= one.value; break;
                case Mode::Less: good = value < one.value; break;
                case Mode::GreaterEqual: good = value >= one.value; break;
                case Mode::Greater: good = value > one.value; break;
                case Mode::Equal: good = value == one.value; break;
                case Mode::NotEqual: good = value != one.value; break;
                case Mode::Leaf: break;
                }
                at = good || (one.missing_yes && std::isnan(value)) ? one.yes : one.no;
                ++steps;
            }
            run.work(steps);
            for (auto w = nodes_[at].yes; w < nodes_[at].no; ++w) use(weights_[w].target, weights_[w].value);
        }
    }

private:
    enum class Mode : std::uint8_t { Leaf, LessEqual, Less, GreaterEqual, Greater, Equal, NotEqual };
    struct TreeNode {
        double value = 0.0;
        std::uint32_t feature = 0, yes = 0, no = 0; // Of a leaf: its weights from yes to no
        Mode mode = Mode::Leaf;
        bool missing_yes = false;
    };
    struct Weight {
        std::uint32_t target;
        double value;
    };
    std::vector<TreeNode> nodes_;
    std::vector<Weight> weights_;
    std::vector<std::uint32_t> roots_;
    std::unordered_set<std::int64_t> used_;
    std::size_t targets_, features_ = 0;
    bool positive_ = true;
};

Operator tree_regressor(const Node &node) {
    const auto targets = node.whole("n_targets", 1);
    if (targets < 1 || targets > 1'000'000) wrong("a model has a wrong number of results");
    const auto trees = std::make_shared<const Trees>(node, "target", static_cast<std::size_t>(targets));
    const auto how = node.text("aggregate_function", "SUM");
    if (how != "SUM" && how != "AVERAGE" && how != "MIN" && how != "MAX") wrong("trees cannot be put together with " + how);
    const auto base = node.reals("base_values");
    if (!base.empty() && base.size() != trees->targets()) wrong("the lists of the trees have different sizes");
    return [trees, how, base, after = after_of(node)](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const Matrix from(run, input(in, 0));
        Doubles all;
        for (std::size_t r = 0; r < from.rows; ++r) {
            Doubles scores(trees->targets(), 0.0);
            std::vector<bool> known(scores.size(), false);
            trees->each(run, from.row(r), from.columns, [&](std::uint32_t target, double weight) {
                auto &score = scores[target];
                if (how == "MIN") score = known[target] ? std::min(score, weight) : weight;
                else if (how == "MAX") score = known[target] ? std::max(score, weight) : weight;
                else score += weight;
                known[target] = true;
            });
            for (std::size_t t = 0; t < scores.size(); ++t) {
                if (how == "AVERAGE") scores[t] /= static_cast<double>(trees->trees());
                if (!base.empty()) scores[t] += base[t];
            }
            transform(after, scores);
            all.insert(all.end(), scores.begin(), scores.end());
        }
        out.push_back(real_matrix(run, from.rows, trees->targets(), all));
    };
}

std::size_t highest(std::span<const double> scores) { return static_cast<std::size_t>(std::max_element(scores.begin(), scores.end()) - scores.begin()); }

Operator tree_classifier(const Node &node) {
    const auto classes = std::make_shared<const Classes>(node, "classlabels_strings", "classlabels_int64s");
    const auto trees = std::make_shared<const Trees>(node, "class", classes->size());
    const auto base = node.reals("base_values");
    const auto after = after_of(node);
    // Two classes, and the trees only know one score. Its number can be 0 or 1.
    const bool one_score = classes->size() == 2U && trees->used().size() <= 1U, second = one_score && trees->used().contains(1);
    if (!base.empty() && base.size() != (one_score && !second ? 1U : classes->size())) wrong("TreeEnsembleClassifier has a wrong number of base_values");
    return [classes, trees, base, after, one_score, second](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const Matrix from(run, input(in, 0));
        auto labels = classes->make(run, from.rows);
        Doubles all;
        for (std::size_t r = 0; r < from.rows; ++r) {
            Doubles scores(classes->size(), 0.0);
            trees->each(run, from.row(r), from.columns, [&](std::uint32_t target, double weight) { scores[one_score ? 0U : target] += weight; });
            if (one_score) {
                const double score = scores[0] + (base.empty() ? 0.0 : base.back());
                classes->put(labels, r, score > (trees->positive() ? 0.5 : 0.0) ? 1U : 0U);
                if (after == After::Probit) wrong("PROBIT with one score is not supported");
                if (second) {
                    scores = {base.empty() ? 0.0 : base[0], score};
                    transform(after, scores);
                } else if (after == After::Logistic) scores = {logistic(-score), logistic(score)};
                else if (trees->positive()) scores = {1.0 - score, score};
                else scores = {-score, score};
            } else {
                for (std::size_t c = 0; c < base.size(); ++c) scores[c] += base[c];
                classes->put(labels, r, classes->size() == 2U ? (scores[1] > scores[0] ? 1U : 0U) : highest(scores));
                transform(after, scores);
            }
            all.insert(all.end(), scores.begin(), scores.end());
        }
        out.push_back(std::move(labels));
        out.push_back(real_matrix(run, from.rows, classes->size(), all));
    };
}

// Rows of coefficients, each with its own number that is added
struct Linear {
    std::size_t targets, features;
    Doubles coefficients, added;

    Linear(const Node &node, std::size_t results) : targets(results), features(0), coefficients(node.reals("coefficients")), added(node.reals("intercepts")) {
        if (targets == 0U || coefficients.empty() || coefficients.size() % targets != 0U) wrong(node.op + " has a wrong number of coefficients");
        features = coefficients.size() / targets;
        if (added.empty()) added.resize(targets, 0.0);
        if (added.size() != targets) wrong(node.op + " has a wrong number of coefficients");
    }
    [[nodiscard]] Doubles scores(Run &run, const Matrix &from, std::size_t r) const {
        if (from.columns != features) wrong("the model needs " + std::to_string(features) + " inputs and gets " + std::to_string(from.columns));
        Doubles out(added);
        run.work(coefficients.size());
        for (std::size_t t = 0; t < targets; ++t) {
            for (std::size_t f = 0; f < features; ++f) out[t] += coefficients[t * features + f] * from.row(r)[f];
        }
        return out;
    }
};

Operator linear_regressor(const Node &node) {
    const auto targets = node.whole("targets", 1);
    if (targets < 1 || targets > 1'000'000) wrong("a model has a wrong number of results");
    const auto model = std::make_shared<const Linear>(node, static_cast<std::size_t>(targets));
    return [model, after = after_of(node)](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const Matrix from(run, input(in, 0));
        Doubles all;
        for (std::size_t r = 0; r < from.rows; ++r) {
            auto scores = model->scores(run, from, r);
            transform(after, scores);
            all.insert(all.end(), scores.begin(), scores.end());
        }
        out.push_back(real_matrix(run, from.rows, model->targets, all));
    };
}

Operator linear_classifier(const Node &node) {
    const auto classes = std::make_shared<const Classes>(node, "classlabels_strings", "classlabels_ints");
    const auto model = std::make_shared<const Linear>(node, std::max<std::size_t>(node.reals("intercepts").size(), 1U));
    const bool one_score = classes->size() == 2U && model->targets == 1U;
    if (!one_score && model->targets != classes->size()) wrong(node.op + " has a wrong number of coefficients");
    const auto after = after_of(node);
    if (one_score && after != After::None && after != After::Logistic) wrong("LinearClassifier with one score can only have the transformation LOGISTIC");
    return [classes, model, one_score, after](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const Matrix from(run, input(in, 0));
        auto labels = classes->make(run, from.rows);
        Doubles all;
        for (std::size_t r = 0; r < from.rows; ++r) {
            auto scores = model->scores(run, from, r);
            classes->put(labels, r, one_score ? (scores[0] > 0.0 ? 1U : 0U) : highest(scores));
            transform(after, scores);
            if (one_score) scores = {1.0 - scores[0], scores[0]};
            all.insert(all.end(), scores.begin(), scores.end());
        }
        out.push_back(std::move(labels));
        out.push_back(real_matrix(run, from.rows, classes->size(), all));
    };
}

// Support vector machines
struct Vectors {
    enum class Kernel { Linear, Poly, Rbf, Sigmoid } kernel = Kernel::Linear;
    Doubles parameters, vectors, coefficients, rho;
    std::size_t count = 0, features = 0;

    Vectors(const Node &node, std::size_t supports) : parameters(node.reals("kernel_params")), vectors(node.reals("support_vectors")), coefficients(node.reals("coefficients")), rho(node.reals("rho")), count(supports) {
        const auto name = node.text("kernel_type", "LINEAR");
        if (name == "POLY") kernel = Kernel::Poly;
        else if (name == "RBF") kernel = Kernel::Rbf;
        else if (name == "SIGMOID") kernel = Kernel::Sigmoid;
        else if (name != "LINEAR") wrong("the kernel " + name + " is not supported");
        parameters.resize(std::max<std::size_t>(parameters.size(), 3U), 0.0); // gamma, coef0, degree
        if (count == 0U || vectors.empty() || vectors.size() % count != 0U || rho.empty()) wrong(node.op + " has a wrong number of support vectors");
        features = vectors.size() / count;
    }
    [[nodiscard]] double similar(const double *row, std::size_t vector) const {
        const auto *other = vectors.data() + vector * features;
        double sum = 0.0;
        for (std::size_t f = 0; f < features; ++f) sum += kernel == Kernel::Rbf ? (row[f] - other[f]) * (row[f] - other[f]) : row[f] * other[f];
        switch (kernel) {
        case Kernel::Linear: return sum;
        case Kernel::Rbf: return std::exp(-parameters[0] * sum);
        case Kernel::Poly: return std::pow(parameters[0] * sum + parameters[1], parameters[2]);
        case Kernel::Sigmoid: return std::tanh(parameters[0] * sum + parameters[1]);
        }
        return sum;
    }
    [[nodiscard]] Doubles all_similar(Run &run, const Matrix &from, std::size_t r) const {
        if (from.columns != features) wrong("the model needs " + std::to_string(features) + " inputs and gets " + std::to_string(from.columns));
        run.work(vectors.size() * 2U);
        Doubles out(count);
        for (std::size_t v = 0; v < count; ++v) out[v] = similar(from.row(r), v);
        return out;
    }
};

Operator svm_regressor(const Node &node) {
    const auto supports = node.whole("n_supports", 0);
    if (supports <= 0 || supports > 100'000'000) wrong("SVMRegressor needs support vectors");
    const auto model = std::make_shared<const Vectors>(node, static_cast<std::size_t>(supports));
    if (model->coefficients.size() != model->count) wrong("SVMRegressor has a wrong number of support vectors");
    return [model, one_class = node.whole("one_class", 0) != 0, after = after_of(node)](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const Matrix from(run, input(in, 0));
        Doubles all;
        for (std::size_t r = 0; r < from.rows; ++r) {
            const auto similar = model->all_similar(run, from, r);
            double sum = std::inner_product(similar.begin(), similar.end(), model->coefficients.begin(), model->rho[0]);
            if (one_class) sum = sum > 0.0 ? 1.0 : -1.0;
            else transform(after, {&sum, 1U});
            all.push_back(sum);
        }
        out.push_back(real_matrix(run, from.rows, 1U, all));
    };
}

Operator svm_classifier(const Node &node) {
    const auto classes = std::make_shared<const Classes>(node, "classlabels_strings", "classlabels_ints");
    const auto per_class = node.wholes("vectors_per_class");
    std::size_t supports = 0;
    for (const auto one : per_class) {
        if (one < 0 || one > 100'000'000) wrong("SVMClassifier has a wrong number of support vectors");
        supports += static_cast<std::size_t>(one);
    }
    const auto model = std::make_shared<const Vectors>(node, supports);
    const auto count = classes->size(), pairs = count * (count - 1U) / 2U;
    if (count < 2U || per_class.size() != count || model->rho.size() != pairs || model->coefficients.size() != supports * (count - 1U)) wrong("SVMClassifier has a wrong number of support vectors");
    if (!node.reals("prob_a").empty()) wrong("SVMClassifier with probabilities inside is not supported");
    return [classes, model, per_class, count, pairs, after = after_of(node)](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const Matrix from(run, input(in, 0));
        auto labels = classes->make(run, from.rows);
        Doubles all;
        std::vector<std::size_t> first{0};
        for (const auto one : per_class) first.push_back(first.back() + static_cast<std::size_t>(one));
        for (std::size_t r = 0; r < from.rows; ++r) {
            const auto similar = model->all_similar(run, from, r);
            Doubles scores, votes(count, 0.0);
            for (std::size_t i = 0; i < count; ++i) { // Each class against each other one
                for (std::size_t j = i + 1U; j < count; ++j) {
                    double sum = model->rho[scores.size()];
                    for (auto v = first[i]; v < first[i + 1U]; ++v) sum += model->coefficients[(j - 1U) * model->count + v] * similar[v];
                    for (auto v = first[j]; v < first[j + 1U]; ++v) sum += model->coefficients[i * model->count + v] * similar[v];
                    scores.push_back(sum);
                    votes[sum > 0.0 ? i : j] += 1.0;
                }
            }
            classes->put(labels, r, highest(votes));
            if (pairs == 1U) scores = {-scores[0], scores[0]};
            transform(after, scores);
            all.insert(all.end(), scores.begin(), scores.end());
        }
        out.push_back(std::move(labels));
        out.push_back(real_matrix(run, from.rows, pairs == 1U ? 2U : pairs, all));
    };
}

Operator scaler(const Node &node) {
    return [offset = node.reals("offset"), scale = node.reals("scale")](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const Matrix from(run, input(in, 0));
        auto values = from.values;
        const auto good = [&](std::size_t size) { return size == 1U || size == from.columns; };
        if (!good(offset.size()) || !good(scale.size())) wrong("Scaler needs a number for each column");
        for (std::size_t i = 0; i < values.size(); ++i) values[i] = (values[i] - offset[offset.size() == 1U ? 0U : i % from.columns]) * scale[scale.size() == 1U ? 0U : i % from.columns];
        auto result = real_matrix(run, from.rows, from.columns, values);
        result.dims = input(in, 0).dims;
        out.push_back(std::move(result));
    };
}

Operator normalizer(const Node &node) {
    const auto norm = node.text("norm", "MAX");
    if (norm != "MAX" && norm != "L1" && norm != "L2") wrong("the norm " + norm + " is not supported");
    return [norm](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const Matrix from(run, input(in, 0));
        auto values = from.values;
        for (std::size_t r = 0; r < from.rows; ++r) {
            double size = norm == "MAX" && from.columns != 0U ? from.row(r)[0] : 0.0;
            for (std::size_t c = 0; c < from.columns; ++c) {
                const auto value = from.row(r)[c];
                size = norm == "MAX" ? std::max(size, value) : size + (norm == "L1" ? std::fabs(value) : value * value);
            }
            if (norm == "L2") size = std::sqrt(size);
            for (std::size_t c = 0; size != 0.0 && c < from.columns; ++c) values[r * from.columns + c] /= size;
        }
        auto result = real_matrix(run, from.rows, from.columns, values);
        result.dims = input(in, 0).dims;
        out.push_back(std::move(result));
    };
}

Operator imputer(const Node &node) {
    const bool real = !node.reals("imputed_value_floats").empty();
    const auto whole = node.wholes("imputed_value_int64s");
    const auto to = real ? node.reals("imputed_value_floats") : Doubles(whole.begin(), whole.end());
    const double from_value = real ? static_cast<double>(node.real("replaced_value_float", 0.0F)) : static_cast<double>(node.whole("replaced_value_int64", 0));
    if (to.empty()) wrong("Imputer needs a value");
    return [real, whole, to, from_value](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        const auto columns = from.dims.empty() ? 1U : static_cast<std::size_t>(from.dims.back());
        if ((to.size() != 1U && to.size() != columns) || real != is_real(from.type)) wrong("Imputer needs a value for each column");
        auto result = with_dims(run, from, from.dims);
        std::visit([&](auto &values) {
            using Value = typename std::decay_t<decltype(values)>::value_type;
            if constexpr (!std::is_same_v<Value, std::string>) {
                for (std::size_t i = 0; i < values.size(); ++i) {
                    const auto value = static_cast<double>(values[i]);
                    if (value == from_value || (std::isnan(from_value) && std::isnan(value))) values[i] = static_cast<Value>(to[to.size() == 1U ? 0U : i % columns]);
                }
            }
        }, result.data);
        out.push_back(std::move(result));
    };
}

Operator label_encoder(const Node &node) {
    // The keys and the values are lists of one type each, as attributes or as tensors.
    const auto list = [&](const std::string &name) {
        Tensor out;
        if (const auto *tensor = node.find(name + "_tensor")) {
            if (!tensor->tensor) wrong("LabelEncoder needs keys and values");
            return *tensor->tensor;
        }
        if (const auto texts = node.texts(name + "_strings"); !texts.empty()) {
            out.type = Type::String;
            out.data = texts;
        } else if (const auto numbers = node.wholes(name + "_int64s"); !numbers.empty()) {
            out.type = Type::Int64;
            out.data = numbers;
        } else if (const auto *reals = node.find(name + "_floats")) {
            out.type = Type::Float;
            out.data = reals->reals;
        }
        return out;
    };
    Tensor keys = list("keys"), values = list("values"), other;
    if (keys.size() == 0U || keys.size() != values.size()) wrong("LabelEncoder needs as many values as keys");
    other.type = values.type;
    if (const auto *tensor = node.find("default_tensor"); tensor != nullptr && tensor->tensor && tensor->tensor->data.index() == values.data.index() && tensor->tensor->size() == 1U) other = *tensor->tensor;
    else if (values.type == Type::String) other.data = Texts{node.text("default_string", "_Unused")};
    else if (values.type == Type::Float) other.data = Floats{node.real("default_float", -0.0F)};
    else if (values.type == Type::Double) other.data = Doubles{0.0};
    else other.data = Wholes{node.whole("default_int64", -1)};
    std::unordered_map<std::string, std::size_t> texts;
    std::unordered_map<std::int64_t, std::size_t> whole;
    std::unordered_map<double, std::size_t> reals;
    std::optional<std::size_t> missing; // For NaN
    std::visit([&](const auto &list_of_keys) {
        using Value = typename std::decay_t<decltype(list_of_keys)>::value_type;
        for (std::size_t i = 0; i < list_of_keys.size(); ++i) {
            if constexpr (std::is_same_v<Value, std::string>) texts.emplace(list_of_keys[i], i);
            else if constexpr (std::is_same_v<Value, std::int64_t>) whole.emplace(list_of_keys[i], i);
            else if (std::isnan(list_of_keys[i])) missing = i;
            else reals.emplace(static_cast<double>(list_of_keys[i]), i);
        }
    }, keys.data);
    return [type = keys.type, values, other, texts, whole, reals, missing](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        if (is_real(from.type) != is_real(type) || (from.type == Type::String) != (type == Type::String)) wrong("LabelEncoder gets values of another type than its keys");
        auto result = run.make(values.type, from.dims);
        std::vector<std::optional<std::size_t>> places;
        const auto find = [](const auto &map, const auto &key) { return map.contains(key) ? std::optional(map.at(key)) : std::nullopt; };
        std::visit([&](const auto &source) {
            using Value = typename std::decay_t<decltype(source)>::value_type;
            for (const auto &value : source) {
                if constexpr (std::is_same_v<Value, std::string>) places.push_back(find(texts, value));
                else if constexpr (std::is_same_v<Value, std::int64_t>) places.push_back(find(whole, value));
                else places.push_back(std::isnan(value) ? missing : find(reals, static_cast<double>(value)));
            }
        }, from.data);
        std::visit([&](const auto &source) {
            using Values = std::decay_t<decltype(source)>;
            auto &to = std::get<Values>(result.data);
            for (std::size_t i = 0; i < to.size(); ++i) to[i] = places[i] ? source[*places[i]] : std::get<Values>(other.data)[0];
        }, values.data);
        out.push_back(std::move(result));
    };
}

Operator one_hot_encoder(const Node &node) {
    const auto texts = node.texts("cats_strings");
    const auto numbers_of = node.wholes("cats_int64s");
    if (texts.empty() == numbers_of.empty()) wrong("OneHotEncoder needs its categories");
    return [texts, numbers_of, zeros = node.whole("zeros", 1) != 0](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        const auto count = std::max(texts.size(), numbers_of.size());
        auto dims = from.dims;
        dims.push_back(static_cast<std::int64_t>(count));
        auto result = run.make<float>(Type::Float, dims);
        auto &to = std::get<Floats>(result.data);
        run.work(from.size() * count);
        const auto set = [&](std::size_t i, std::size_t place) {
            if (place < count) to[i * count + place] = 1.0F;
            else if (!zeros) wrong("a value is none of the known categories");
        };
        if (const auto *source = std::get_if<Texts>(&from.data)) {
            if (texts.empty()) wrong("OneHotEncoder gets texts and needs numbers");
            for (std::size_t i = 0; i < source->size(); ++i) set(i, static_cast<std::size_t>(std::find(texts.begin(), texts.end(), (*source)[i]) - texts.begin()));
        } else {
            if (numbers_of.empty()) wrong("OneHotEncoder gets numbers and needs texts");
            const auto values = numbers(run, from);
            for (std::size_t i = 0; i < values.size(); ++i) set(i, static_cast<std::size_t>(std::find(numbers_of.begin(), numbers_of.end(), to_whole(values[i])) - numbers_of.begin()));
        }
        out.push_back(std::move(result));
    };
}

Operator feature_vectorizer(const Node &) {
    return [](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        std::vector<Matrix> parts;
        std::size_t columns = 0;
        for (std::size_t i = 0; i < in.size(); ++i) {
            columns += parts.emplace_back(run, input(in, i)).columns;
            if (parts.back().rows != parts.front().rows) wrong("the sizes of two inputs do not go together");
        }
        if (parts.empty()) wrong("an operator has too few inputs");
        Doubles all;
        for (std::size_t r = 0; r < parts.front().rows; ++r) {
            for (const auto &part : parts) all.insert(all.end(), part.row(r), part.row(r) + part.columns);
        }
        out.push_back(real_matrix(run, parts.front().rows, columns, all));
    };
}

Operator zip_map(const Node &node) {
    const Classes classes(node, "classlabels_strings", "classlabels_int64s");
    auto labels = std::make_shared<Texts>(classes.texts);
    for (const auto number : classes.numbers) labels->push_back(std::to_string(number));
    return [labels = std::shared_ptr<const Texts>(std::move(labels))](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        auto result = with_dims(run, input(in, 0), input(in, 0).dims);
        if (result.dims.empty() || static_cast<std::size_t>(result.dims.back()) != labels->size()) wrong("ZipMap needs a value for each class");
        result.labels = labels;
        out.push_back(std::move(result));
    };
}

Operator constant(const Node &node) {
    Tensor value;
    const auto set = [&](Type type, Dims dims, Tensor::Data data) {
        value.type = type;
        value.dims = std::move(dims);
        value.data = std::move(data);
    };
    const auto size = [](const auto &list) { return Dims{static_cast<std::int64_t>(list.size())}; };
    if (const auto *tensor = node.find("value"); tensor != nullptr && tensor->tensor) value = *tensor->tensor;
    else if (const auto *real = node.find("value_float")) set(Type::Float, {}, Floats{real->real});
    else if (const auto *whole = node.find("value_int")) set(Type::Int64, {}, Wholes{whole->whole});
    else if (const auto *text = node.find("value_string")) set(Type::String, {}, Texts{text->text});
    else if (const auto *reals = node.find("value_floats")) set(Type::Float, size(reals->reals), reals->reals);
    else if (const auto *numbers = node.find("value_ints")) set(Type::Int64, size(numbers->wholes), numbers->wholes);
    else if (const auto *texts = node.find("value_strings")) set(Type::String, size(texts->texts), texts->texts);
    else wrong("Constant without a value");
    return [value](Run &run, const Inputs &, std::vector<Tensor> &out) { out.push_back(with_dims(run, value, value.dims)); };
}

Operator constant_of_shape(const Node &node) {
    const auto *value = node.find("value");
    Tensor filled;
    filled.data = Floats{0.0F};
    if (value != nullptr && value->tensor) filled = *value->tensor;
    if (filled.size() != 1U) wrong("ConstantOfShape needs one value");
    return [filled](Run &run, const Inputs &in, std::vector<Tensor> &out) { out.push_back(picked(run, filled, shape_of(input(in, 0)), [](std::size_t) { return 0U; })); };
}

Operator clip(const Node &node) {
    return [node](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        const auto &from = input(in, 0);
        auto result = with_dims(run, from, from.dims);
        std::visit([&](auto &values) {
            using Values = std::decay_t<decltype(values)>;
            using Value = typename Values::value_type;
            if constexpr (!std::is_same_v<Value, std::string>) {
                const auto bound = [&](std::size_t i, const char *name, Value none) {
                    if (const auto *limit = optional_input(in, i)) {
                        same_type(from, *limit);
                        if (limit->size() != 1U) wrong("Clip needs one value for each end");
                        return std::get<Values>(limit->data)[0];
                    }
                    const auto *own = node.find(name);
                    return own == nullptr ? none : static_cast<Value>(own->real);
                };
                const auto low = bound(1, "min", std::numeric_limits<Value>::lowest()), high = bound(2, "max", std::numeric_limits<Value>::max());
                for (auto &value : values) value = std::min(std::max(value, low), high);
            } else wrong("no calculations with texts");
        }, result.data);
        out.push_back(std::move(result));
    };
}

Operator logic(bool (*calculate)(bool, bool)) {
    return comparison([calculate](const auto &a, const auto &b) {
        if constexpr (std::is_same_v<std::decay_t<decltype(a)>, std::int64_t>) return calculate(a != 0, b != 0);
        else return false;
    });
}

template <typename Value>
Value divided(Value a, Value b) {
    if constexpr (std::is_integral_v<Value>) {
        if (b == 0) wrong("division by zero");
        return b == -1 ? wrapped(0U - static_cast<std::uint64_t>(a)) : a / b;
    } else return a / b;
}

template <typename Value>
Value powered(Value a, Value b) {
    if constexpr (std::is_integral_v<Value>) return to_whole(std::pow(static_cast<double>(a), static_cast<double>(b)));
    else return std::pow(a, b);
}

Operator power(const Node &) {
    const auto both = arithmetic([](auto a, auto b) { return powered(a, b); });
    return [both](Run &run, const Inputs &in, std::vector<Tensor> &out) {
        // The exponent can have another type.
        const auto &base = input(in, 0), &exponent = input(in, 1);
        if (base.data.index() == exponent.data.index()) return both(run, in, out);
        auto other = run.make(base.type, exponent.dims);
        const auto values = numbers(run, exponent);
        std::visit([&](auto &to) {
            using Value = typename std::decay_t<decltype(to)>::value_type;
            if constexpr (std::is_arithmetic_v<Value>) std::transform(values.begin(), values.end(), to.begin(), [](double value) { return static_cast<Value>(value); });
        }, other.data);
        both(run, {&base, &other}, out);
    };
}

using Maker = std::function<Operator(const Node &)>;

const std::unordered_map<std::string_view, Maker> &makers() {
    const auto simple = [](Operator made) { return Maker([made](const Node &) { return made; }); };
    static const std::unordered_map<std::string_view, Maker> known{
        {"Add", simple(arithmetic([](auto a, auto b) { if constexpr (std::is_integral_v<decltype(a)>) return wrapped(static_cast<std::uint64_t>(a) + static_cast<std::uint64_t>(b)); else return a + b; }))},
        {"Sub", simple(arithmetic([](auto a, auto b) { if constexpr (std::is_integral_v<decltype(a)>) return wrapped(static_cast<std::uint64_t>(a) - static_cast<std::uint64_t>(b)); else return a - b; }))},
        {"Mul", simple(arithmetic([](auto a, auto b) { if constexpr (std::is_integral_v<decltype(a)>) return wrapped(static_cast<std::uint64_t>(a) * static_cast<std::uint64_t>(b)); else return a * b; }))},
        {"Div", simple(arithmetic([](auto a, auto b) { return divided(a, b); }))},
        {"Sum", simple(arithmetic([](auto a, auto b) { if constexpr (std::is_integral_v<decltype(a)>) return wrapped(static_cast<std::uint64_t>(a) + static_cast<std::uint64_t>(b)); else return a + b; }))},
        {"Min", simple(arithmetic([](auto a, auto b) { return b < a || b != b ? b : a; }))},
        {"Max", simple(arithmetic([](auto a, auto b) { return b > a || b != b ? b : a; }))},
        {"Pow", power},
        {"Equal", simple(comparison([](const auto &a, const auto &b) { return a == b; }))},
        {"Less", simple(comparison([](const auto &a, const auto &b) { return a < b; }))},
        {"LessOrEqual", simple(comparison([](const auto &a, const auto &b) { return a <= b; }))},
        {"Greater", simple(comparison([](const auto &a, const auto &b) { return a > b; }))},
        {"GreaterOrEqual", simple(comparison([](const auto &a, const auto &b) { return a >= b; }))},
        {"And", simple(logic([](bool a, bool b) { return a && b; }))},
        {"Or", simple(logic([](bool a, bool b) { return a || b; }))},
        {"Xor", simple(logic([](bool a, bool b) { return a != b; }))},
        {"Not", simple(each_number([](auto value) { return static_cast<decltype(value)>(value == 0 ? 1 : 0); }))},
        {"Abs", simple(each_number([](auto value) { if constexpr (std::is_integral_v<decltype(value)>) return value < 0 ? wrapped(0U - static_cast<std::uint64_t>(value)) : value; else return std::fabs(value); }))},
        {"Neg", simple(each_number([](auto value) { if constexpr (std::is_integral_v<decltype(value)>) return wrapped(0U - static_cast<std::uint64_t>(value)); else return -value; }))},
        {"Sign", simple(each_number([](auto value) { return static_cast<decltype(value)>(value > 0 ? 1 : value < 0 ? -1 : 0); }))},
        {"Relu", simple(each_number([](auto value) { return value > 0 ? value : decltype(value){}; }))},
        {"Sqrt", simple(each_real([](auto value) { return std::sqrt(value); }))},
        {"Exp", simple(each_real([](auto value) { return std::exp(value); }))},
        {"Log", simple(each_real([](auto value) { return std::log(value); }))},
        {"Floor", simple(each_real([](auto value) { return std::floor(value); }))},
        {"Ceil", simple(each_real([](auto value) { return std::ceil(value); }))},
        {"Round", simple(each_real([](auto value) { return std::nearbyint(value); }))}, // Halves go to the even number.
        {"Reciprocal", simple(each_real([](auto value) { return 1 / value; }))},
        {"Tanh", simple(each_real([](auto value) { return std::tanh(value); }))},
        {"Sin", simple(each_real([](auto value) { return std::sin(value); }))},
        {"Cos", simple(each_real([](auto value) { return std::cos(value); }))},
        {"Erf", simple(each_real([](auto value) { return std::erf(value); }))},
        {"Softsign", simple(each_real([](auto value) { return value / (1 + std::fabs(value)); }))},
        {"Softplus", simple(each_real([](auto value) { return value > 0 ? value + std::log1p(std::exp(-value)) : std::log1p(std::exp(value)); }))},
        {"Sigmoid", simple(each_real([](auto value) { return static_cast<decltype(value)>(logistic(static_cast<double>(value))); }))},
        {"HardSigmoid", [](const Node &node) { return each_real([a = node.real("alpha", 0.2F), b = node.real("beta", 0.5F)](auto value) { return std::clamp(static_cast<decltype(value)>(a) * value + static_cast<decltype(value)>(b), decltype(value){0}, decltype(value){1}); }); }},
        {"LeakyRelu", [](const Node &node) { return each_real([a = node.real("alpha", 0.01F)](auto value) { return value < 0 ? static_cast<decltype(value)>(a) * value : value; }); }},
        {"Elu", [](const Node &node) { return each_real([a = node.real("alpha", 1.0F)](auto value) { return value < 0 ? static_cast<decltype(value)>(a) * std::expm1(value) : value; }); }},
        {"Selu", [](const Node &node) {
             return each_real([a = node.real("alpha", 1.67326319F), g = node.real("gamma", 1.05070102F)](auto value) {
                 using Value = decltype(value);
                 return static_cast<Value>(g) * (value <= 0 ? static_cast<Value>(a) * std::expm1(value) : value);
             });
         }},
        {"Gelu", [](const Node &node) {
             const bool approximate = node.text("approximate", "none") == "tanh";
             return each_real([approximate](auto value) {
                 const auto x = static_cast<double>(value);
                 const auto part = approximate ? 0.5 * (1.0 + std::tanh(std::sqrt(2.0 / 3.14159265358979323846) * (x + 0.044715 * x * x * x))) : 0.5 * (1.0 + std::erf(x / std::sqrt(2.0)));
                 return static_cast<decltype(value)>(x * part);
             });
         }},
        {"IsNaN", simple([](Run &run, const Inputs &in, std::vector<Tensor> &out) {
             const auto values = numbers(run, input(in, 0));
             auto result = run.make<std::int64_t>(Type::Bool, input(in, 0).dims);
             std::transform(values.begin(), values.end(), std::get<Wholes>(result.data).begin(), [](double value) { return std::isnan(value) ? 1 : 0; });
             out.push_back(std::move(result));
         })},
        {"Mean", simple([sum = arithmetic([](auto a, auto b) { if constexpr (std::is_integral_v<decltype(a)>) return wrapped(static_cast<std::uint64_t>(a) + static_cast<std::uint64_t>(b)); else return a + b; })](Run &run, const Inputs &in, std::vector<Tensor> &out) {
             sum(run, in, out);
             if (!is_real(out.back().type)) wrong("Mean needs FLOAT values");
             std::visit([&](auto &values) {
                 using Value = typename std::decay_t<decltype(values)>::value_type;
                 if constexpr (std::is_floating_point_v<Value>) for (auto &value : values) value /= static_cast<Value>(in.size());
             }, out.back().data);
         })},
        {"Clip", clip}, {"Cast", cast}, {"Reshape", reshape}, {"Flatten", flatten}, {"Squeeze", squeeze}, {"Unsqueeze", unsqueeze}, {"Transpose", transpose}, {"Concat", concat},
        {"Slice", slice}, {"Split", split}, {"Expand", expand}, {"Tile", tile}, {"Where", where}, {"Constant", constant}, {"ConstantOfShape", constant_of_shape},
        {"Gather", [](const Node &node) { return [axis = node.whole("axis", 0)](Run &run, const Inputs &in, std::vector<Tensor> &out) { out.push_back(gather(run, input(in, 0), input(in, 1), axis, false)); }; }},
        {"GatherElements", gather_elements},
        {"Identity", simple([](Run &run, const Inputs &in, std::vector<Tensor> &out) { out.push_back(with_dims(run, input(in, 0), input(in, 0).dims)); })},
        {"Dropout", simple([](Run &run, const Inputs &in, std::vector<Tensor> &out) { out.push_back(with_dims(run, input(in, 0), input(in, 0).dims)); })},
        {"Shape", [](const Node &node) {
             if (node.find("start") != nullptr || node.find("end") != nullptr) wrong("Shape of some axes is not supported");
             return [](Run &run, const Inputs &in, std::vector<Tensor> &out) {
                 const auto &dims = input(in, 0).dims;
                 auto result = run.make<std::int64_t>(Type::Int64, {static_cast<std::int64_t>(dims.size())});
                 result.data = dims;
                 out.push_back(std::move(result));
             };
         }},
        {"Size", simple([](Run &run, const Inputs &in, std::vector<Tensor> &out) {
             auto result = run.make<std::int64_t>(Type::Int64, {});
             std::get<Wholes>(result.data)[0] = static_cast<std::int64_t>(input(in, 0).size());
             out.push_back(std::move(result));
         })},
        {"ReduceSum", [](const Node &node) { return reduce(node, Reduce::Sum); }}, {"ReduceMean", [](const Node &node) { return reduce(node, Reduce::Mean); }},
        {"ReduceMax", [](const Node &node) { return reduce(node, Reduce::Max); }}, {"ReduceMin", [](const Node &node) { return reduce(node, Reduce::Min); }},
        {"ReduceProd", [](const Node &node) { return reduce(node, Reduce::Product); }}, {"ReduceSumSquare", [](const Node &node) { return reduce(node, Reduce::SumSquare); }},
        {"ReduceL1", [](const Node &node) { return reduce(node, Reduce::L1); }}, {"ReduceL2", [](const Node &node) { return reduce(node, Reduce::L2); }},
        {"ReduceLogSum", [](const Node &node) { return reduce(node, Reduce::LogSum); }}, {"ReduceLogSumExp", [](const Node &node) { return reduce(node, Reduce::LogSumExp); }},
        {"ArgMax", [](const Node &node) { return arg_best(node, true); }}, {"ArgMin", [](const Node &node) { return arg_best(node, false); }}, {"TopK", top_k}, {"CumSum", cumulative_sum},
        {"Softmax", [](const Node &node) { return soft_max(node, false); }}, {"LogSoftmax", [](const Node &node) { return soft_max(node, true); }},
        {"MatMul", mat_mul}, {"Gemm", gemm}, {"BatchNormalization", batch_normalization},
        {"Conv", convolution}, {"ConvTranspose", convolution_back}, {"Pad", pad}, {"Trilu", triangle}, {"Range", range}, {"GatherND", gather_nd}, {"Einsum", einsum}, {"Attention", attention},
        {"MaxPool", [](const Node &node) { return pool(node, Pool::Max); }}, {"AveragePool", [](const Node &node) { return pool(node, Pool::Average); }},
        {"GlobalMaxPool", simple(pool_all(Pool::Max))}, {"GlobalAveragePool", simple(pool_all(Pool::Average))},
        {"LayerNormalization", [](const Node &node) { return layer_normalization(node, false); }}, {"RMSNormalization", [](const Node &node) { return layer_normalization(node, true); }},
        {"InstanceNormalization", [](const Node &node) { return channel_normalization(node, false); }}, {"GroupNormalization", [](const Node &node) { return channel_normalization(node, true); }},
        {"RNN", [](const Node &node) { return recurrent(node, Memory::Simple); }}, {"GRU", [](const Node &node) { return recurrent(node, Memory::Gated); }}, {"LSTM", [](const Node &node) { return recurrent(node, Memory::Long); }},
        {"PRelu", simple(arithmetic([](auto a, auto b) { return a < 0 ? static_cast<decltype(a)>(a * b) : a; }))},
        {"HardSwish", simple(each_real([](auto value) { return static_cast<decltype(value)>(static_cast<double>(value) * std::clamp(static_cast<double>(value) / 6.0 + 0.5, 0.0, 1.0)); }))},
        {"Mish", simple(each_real([](auto value) {
             const auto x = static_cast<double>(value);
             return static_cast<decltype(value)>(x * std::tanh(x > 0.0 ? x + std::log1p(std::exp(-x)) : std::log1p(std::exp(x))));
         }))},
    };
    return known;
}

const std::unordered_map<std::string_view, Maker> &learning_makers() { // The domain ai.onnx.ml
    static const std::unordered_map<std::string_view, Maker> known{
        {"TreeEnsembleRegressor", tree_regressor}, {"TreeEnsembleClassifier", tree_classifier}, {"LinearRegressor", linear_regressor}, {"LinearClassifier", linear_classifier},
        {"SVMRegressor", svm_regressor}, {"SVMClassifier", svm_classifier}, {"Scaler", scaler}, {"Normalizer", normalizer}, {"Imputer", imputer}, {"LabelEncoder", label_encoder},
        {"OneHotEncoder", one_hot_encoder}, {"FeatureVectorizer", feature_vectorizer}, {"ZipMap", zip_map},
        {"ArrayFeatureExtractor", [](const Node &) {
             return [](Run &run, const Inputs &in, std::vector<Tensor> &out) {
                 auto result = gather(run, input(in, 0), input(in, 1), -1, true);
                 if (result.dims.size() == 1U) result.dims.insert(result.dims.begin(), 1);
                 out.push_back(std::move(result));
             };
         }},
        {"Binarizer", [](const Node &node) { return each_number([threshold = static_cast<double>(node.real("threshold", 0.0F))](auto value) { return static_cast<decltype(value)>(static_cast<double>(value) > threshold ? 1 : 0); }); }},
    };
    return known;
}

} // namespace

std::string_view name_of(Type type) {
    switch (type) {
    case Type::Float: return "FLOAT";
    case Type::Double: return "DOUBLE";
    case Type::String: return "STRING";
    case Type::Int32: return "INT32";
    case Type::Int64: return "INT64";
    case Type::Bool: return "BOOL";
    case Type::None: break;
    }
    return "UNKNOWN";
}

struct Graph {
    static constexpr std::size_t none = static_cast<std::size_t>(-1);
    struct Step {
        Operator calculate;
        std::string name;
        std::vector<std::size_t> inputs, outputs; // Places of the values, or none
    };
    std::vector<Slot> inputs, outputs;
    std::vector<std::size_t> input_places, output_places;
    std::vector<TensorPtr> constants; // By place
    std::vector<Step> steps;
    std::vector<std::vector<std::size_t>> needed; // The steps for each output
    std::size_t bytes = 0;
    std::string producer; // The program that wrote the file

    static void calculate(Run &run, const Step &step, const std::vector<TensorPtr> &values, std::vector<Tensor> &out) {
        Inputs in;
        for (const auto place : step.inputs) in.push_back(place == none ? nullptr : values[place].get());
        while (!in.empty() && in.back() == nullptr) in.pop_back();
        run.work(16U);
        try {
            step.calculate(run, in, out);
        } catch (Problem &problem) {
            if (problem.status.code == UGARIT_ERR_INVALID_ARG) problem.status.message += " (" + step.name + ")";
            throw;
        }
        if (out.size() > step.outputs.size()) out.resize(step.outputs.size());
        for (std::size_t i = out.size(); i < step.outputs.size(); ++i) {
            if (step.outputs[i] != none) wrong("the operator " + step.name + " has fewer results here");
        }
    }
};

Model::Model() : graph_(std::make_unique<Graph>()) {}
Model::~Model() = default;
const std::vector<Slot> &Model::inputs() const { return graph_->inputs; }
const std::vector<Slot> &Model::outputs() const { return graph_->outputs; }
std::size_t Model::bytes() const { return graph_->bytes; }
bool Model::trained_here() const { return graph_->producer == "UgaritDB"; }

Status Model::load(std::span<const std::uint8_t> bytes, const Limits &limits, std::shared_ptr<const Model> &out) {
    return guarded([&] {
        Run run(limits);
        std::shared_ptr<Model> model(new Model());
        auto &graph = *model->graph_;
        graph.bytes = 4096U + bytes.size() * 4U;
        std::map<std::string, std::int64_t> versions;
        std::optional<std::span<const std::uint8_t>> body;
        for (Reader in(bytes); in.next();) {
            if (in.field == 2U) {
                graph.producer = in.text();
            } else if (in.field == 7U) {
                in.need(2);
                body = in.data;
            } else if (in.field == 25U) {
                wrong("functions inside of the model are not supported");
            } else if (in.field == 8U) {
                in.need(2);
                std::string domain;
                std::int64_t version = 0;
                for (Reader part(in.data); part.next();) {
                    if (part.field == 1U) domain = part.text();
                    if (part.field == 2U) version = part.whole();
                }
                versions[domain == "ai.onnx" ? "" : domain] = version;
            }
        }
        if (!body || versions.empty()) Reader::damaged();

        std::unordered_map<std::string, std::size_t> places;
        const auto place_of = [&](const std::string &name) {
            const auto [known, added] = places.emplace(name, graph.constants.size());
            if (!added) wrong("the value " + name + " is calculated twice");
            graph.constants.emplace_back();
            return known->second;
        };
        std::vector<Node> nodes;
        std::vector<Slot> slots;
        for (Reader in(*body); in.next();) {
            if (in.field != 1U && in.field != 5U && in.field != 11U && in.field != 12U && in.field != 15U) continue;
            in.need(2);
            if (in.field == 1U) nodes.push_back(read_node(run, in.data));
            else if (in.field == 5U) {
                auto [name, tensor] = read_tensor(run, in.data);
                graph.constants[place_of(name)] = std::move(tensor);
            } else if (in.field == 11U) slots.push_back(read_slot(in.data));
            else if (in.field == 12U) graph.outputs.push_back(read_slot(in.data));
            else wrong("sparse tensors are not supported");
        }
        for (auto &slot : slots) {
            if (places.contains(slot.name)) continue; // Old files list the constants with the inputs, too.
            if (slot.type == Type::None) wrong("the input " + slot.name + " is no tensor");
            graph.input_places.push_back(place_of(slot.name));
            graph.inputs.push_back(std::move(slot));
        }
        std::vector<std::size_t> made_by(graph.constants.size(), Graph::none);
        for (auto &node : nodes) {
            const bool learning = node.domain == "ai.onnx.ml";
            const auto &known = learning ? learning_makers() : makers();
            const auto maker = known.find(node.op);
            if (maker == known.end() || (!learning && !node.domain.empty())) wrong("the operator " + (node.domain.empty() ? "" : node.domain + ".") + node.op + " is not supported");
            node.version = versions[node.domain];
            Graph::Step step;
            step.name = node.op;
            bool fixed = true;
            for (const auto &name : node.inputs) {
                const auto place = name.empty() ? Graph::none : places.contains(name) ? places[name] : Graph::none;
                if (place == Graph::none && !name.empty()) wrong("the value " + name + " is not known");
                step.inputs.push_back(place);
                fixed = fixed && (place == Graph::none || graph.constants[place] != nullptr);
            }
            for (const auto &name : node.outputs) step.outputs.push_back(name.empty() ? Graph::none : place_of(name));
            made_by.resize(graph.constants.size(), Graph::none);
            step.calculate = maker->second(node);
            if (fixed) { // The same for every row
                std::vector<Tensor> values;
                Graph::calculate(run, step, graph.constants, values);
                for (std::size_t i = 0; i < values.size(); ++i) {
                    if (step.outputs[i] == Graph::none) continue;
                    graph.bytes += 64U + values[i].size() * 8U;
                    graph.constants[step.outputs[i]] = std::make_shared<const Tensor>(std::move(values[i]));
                }
                continue;
            }
            for (const auto place : step.outputs) {
                if (place != Graph::none) made_by[place] = graph.steps.size();
            }
            graph.steps.push_back(std::move(step));
        }
        if (graph.inputs.empty() || graph.outputs.empty()) wrong("it needs inputs and outputs");
        for (const auto &slot : graph.outputs) {
            const auto place = places.find(slot.name);
            if (place == places.end()) wrong("the output " + slot.name + " is not calculated");
            graph.output_places.push_back(place->second);
            std::vector<bool> used(graph.steps.size(), false);
            if (made_by[place->second] != Graph::none) used[made_by[place->second]] = true;
            auto &list = graph.needed.emplace_back();
            for (std::size_t s = graph.steps.size(); s-- > 0U;) {
                if (!used[s]) continue;
                list.push_back(s);
                for (const auto from : graph.steps[s].inputs) {
                    if (from != Graph::none && made_by[from] != Graph::none) used[made_by[from]] = true;
                }
            }
            std::reverse(list.begin(), list.end());
        }
        out = std::move(model);
    });
}

Status Model::run(std::vector<Tensor> inputs, std::size_t output, const Limits &limits, Tensor &out) const {
    return guarded([&] {
        if (output >= graph_->outputs.size() || inputs.size() != graph_->inputs.size()) wrong("another number of inputs or outputs");
        Run run(limits);
        auto values = graph_->constants;
        for (std::size_t i = 0; i < inputs.size(); ++i) {
            if (count_of(inputs[i].dims) != inputs[i].size()) wrong("an input has another number of values than its sizes say");
            values[graph_->input_places[i]] = std::make_shared<const Tensor>(std::move(inputs[i]));
        }
        std::vector<Tensor> results;
        for (const auto s : graph_->needed[output]) {
            const auto &step = graph_->steps[s];
            results.clear();
            Graph::calculate(run, step, values, results);
            for (std::size_t i = 0; i < results.size(); ++i) {
                if (step.outputs[i] != Graph::none) values[step.outputs[i]] = std::make_shared<const Tensor>(std::move(results[i]));
            }
        }
        out = *values[graph_->output_places[output]];
    });
}

} // namespace ugarit::dbms::onnx
