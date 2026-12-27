#pragma once

// Trained models of the database, and PREDICT, which uses them in expressions
//   __sys/models/<name>     -> what is known about a model
//   __model/<number>/<n>    -> the parts of its file

#include "onnx.hpp"
#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/catalog.hpp"
#include "ugarit/framework/mvcc.hpp"

#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms::models {

using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;
using Bytes = std::vector<std::uint8_t>;

inline constexpr std::string_view root = "__sys/models/";
inline constexpr std::string_view grants_root = "__sys/auth/models/";
inline constexpr std::size_t max_file_bytes = 64U * 1024U * 1024U;

struct Port { // An input or an output
    std::string name;
    onnx::Type type = onnx::Type::None;
    std::uint64_t count = 0; // Values for one row. 0 = not known
    bool scalar = false;     // Without dimensions
    std::vector<std::string> labels; // The classes that the values of an output belong to
};
struct Entry {
    std::uint64_t number = 0;
    std::uint64_t size = 0;
    std::string hash; // Of the file
    std::vector<Port> inputs, outputs;
};

[[nodiscard]] Status load(const MvccStore &store, const MvccTransaction &tx, std::string_view name, Entry &out);
[[nodiscard]] Status decode(const Bytes &bytes, Entry &out);
[[nodiscard]] Status create(MvccStore &store, MvccTransaction &tx, const std::string &name, std::span<const std::uint8_t> file, bool replace);
[[nodiscard]] Status drop(MvccStore &store, MvccTransaction &tx, const std::string &name);
[[nodiscard]] std::string to_text(const std::vector<Port> &ports);

// The models that were used last, for all sessions
class Cache {
public:
    [[nodiscard]] std::shared_ptr<const onnx::Model> find(const std::string &hash);
    void add(const std::string &hash, std::shared_ptr<const onnx::Model> model);

private:
    static constexpr std::size_t max_bytes = 256U * 1024U * 1024U;
    std::mutex mu_;
    std::list<std::pair<std::string, std::shared_ptr<const onnx::Model>>> models_; // The newest first
    std::size_t bytes_ = 0;
};
[[nodiscard]] Status open(const MvccStore &store, const MvccTransaction &tx, const Entry &entry, Cache &cache, std::shared_ptr<const onnx::Model> &out);

// The arguments of PREDICT before the inputs: the model, the name of the output or NULL, and the class
// or position of one of its values or NULL
inline constexpr std::size_t first_input = 3;
[[nodiscard]] Status output_of(const Entry &entry, const sql::Expr &call, std::size_t &out);
// The type of the result. Several values together are a JSON text.
[[nodiscard]] Status type_of(const Entry &entry, const sql::Expr &call, framework::ColumnType &out);
[[nodiscard]] Status predict(const Entry &entry, const onnx::Model &model, const sql::Expr &call, const std::vector<sql::Value> &inputs, sql::Value &out);

} // namespace ugarit::dbms::models
