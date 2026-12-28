#pragma once

// Trains models with the rows of a query, for CREATE MODEL ... TRAIN. The result is a file in the ONNX
// format, which PREDICT uses like any other model.

#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/status.hpp"

#include <cstdint>
#include <vector>

namespace ugarit::dbms::training {

// The result of the query is used up.
[[nodiscard]] framework::Status train(const sql::ModelTraining &wanted, sql::QueryResult &rows, std::vector<std::uint8_t> &file);

} // namespace ugarit::dbms::training
