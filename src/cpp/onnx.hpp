#pragma once

// Runs trained models in the ONNX format: linear models, trees, support vector machines, neural
// networks with dense, convolution, attention and recurrent layers, and what prepares their inputs. A model is data from outside. Reading or running one never
// uses more memory than allowed, asks regularly whether to stop, and cannot reach anything else.

#include "ugarit/framework/status.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace ugarit::dbms::onnx {

using framework::Status;

// The numbers of the format. Smaller whole numbers are kept as Int64 or Int32 values.
enum class Type : std::uint8_t { None = 0, Float = 1, String = 8, Int32 = 6, Int64 = 7, Bool = 9, Double = 11 };
[[nodiscard]] std::string_view name_of(Type type);

struct Tensor {
    using Data = std::variant<std::vector<float>, std::vector<double>, std::vector<std::int64_t>, std::vector<std::string>>;
    Type type = Type::Float;
    std::vector<std::int64_t> dims;
    Data data;
    std::shared_ptr<const std::vector<std::string>> labels{}; // Of ZipMap: the class of each value in a row
    [[nodiscard]] std::size_t size() const {
        return std::visit([](const auto &values) { return values.size(); }, data);
    }
};

struct Slot { // An input or an output
    std::string name;
    Type type = Type::None;
    std::vector<std::int64_t> dims; // -1 = any
};

struct Limits {
    std::size_t memory = 256U * 1024U * 1024U; // Of all values of one run
    std::function<Status()> check{};           // Whether to go on
};

struct Graph;

class Model {
public:
    // Fails when the bytes are damaged, and for operators that are not known here.
    [[nodiscard]] static Status load(std::span<const std::uint8_t> bytes, const Limits &limits, std::shared_ptr<const Model> &out);
    ~Model();

    [[nodiscard]] const std::vector<Slot> &inputs() const;
    [[nodiscard]] const std::vector<Slot> &outputs() const;
    [[nodiscard]] std::size_t bytes() const; // About as much memory as it uses
    [[nodiscard]] bool trained_here() const; // By CREATE MODEL ... TRAIN
    // Calculates one output. Several threads may do it at the same time.
    [[nodiscard]] Status run(std::vector<Tensor> inputs, std::size_t output, const Limits &limits, Tensor &out) const;

private:
    Model();
    std::unique_ptr<Graph> graph_;
};

} // namespace ugarit::dbms::onnx
