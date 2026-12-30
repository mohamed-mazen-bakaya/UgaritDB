#pragma once

// Trained models of the database, and PREDICT, which uses them in expressions
//   __sys/models/<name>     -> what is known about a model
//   __model/<number>/<n>    -> the parts of its file

#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/catalog.hpp"
#include "onnx.hpp"
#include "ugarit/framework/models.hpp"
#include "ugarit/framework/mvcc.hpp"

#include <cstdint>
#include <memory>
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
using framework::models::max_file_bytes;
using framework::models::Port;
using framework::models::Entry;
using framework::models::Cache;
using framework::models::decode;
using framework::models::to_text;

[[nodiscard]] Status load(const MvccStore &store, const MvccTransaction &tx, std::string_view name, Entry &out);
[[nodiscard]] Status create(MvccStore &store, MvccTransaction &tx, const std::string &name, std::span<const std::uint8_t> file, bool replace);
[[nodiscard]] Status drop(MvccStore &store, MvccTransaction &tx, const std::string &name);

[[nodiscard]] Status open(const MvccStore &store, const MvccTransaction &tx, const Entry &entry, Cache &cache, std::shared_ptr<const onnx::Model> &out);

// The arguments of PREDICT before the inputs: the model, the name of the output or NULL, and the class
// or position of one of its values or NULL
inline constexpr std::size_t first_input = 3;
// The type of the result. Several values together are a JSON text.
[[nodiscard]] Status type_of(const Entry &entry, const sql::Expr &call, framework::ColumnType &out);
[[nodiscard]] Status predict(const Entry &entry, const onnx::Model &model, const sql::Expr &call, const std::vector<sql::Value> &inputs, sql::Value &out);

} // namespace ugarit::dbms::models
