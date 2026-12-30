#pragma once

// Shared internal helpers for SQL storage engines (row and column).
// Not part of public API.

#include "statement_context.hpp"
#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/keys.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/table_indexes.hpp"
#include "ugarit/framework/status.hpp"

#include <algorithm>
#include <array>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms {
namespace sql_storage {

using framework::IndexDef;
using framework::MvccRow;
using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;
using sql::Value;
using Bytes = std::vector<std::uint8_t>;

using framework::indexes::guard_table;
using framework::indexes::IndexedColumn;
using framework::indexes::load_write_indexes;
using framework::indexes::read_index_storage;
using framework::indexes::valid_number;
using framework::keys::column_index_value;
using framework::keys::key_suffix;
using framework::keys::visit_prefix;

// Reads the bytes of a row of a row table.
bool decode_stored_row(const Bytes &bytes, const framework::TableSchema &table, std::vector<Value> &out);

inline bool matches(const sql::BoundPredicate &predicate, const Value &cell) {
    const bool is_null = std::holds_alternative<std::monostate>(cell);
    if (predicate.op == sql::PredicateOp::IsNull) return is_null;
    if (predicate.op == sql::PredicateOp::IsNotNull) return !is_null;
    return !is_null && !std::holds_alternative<std::monostate>(predicate.operand.value) &&
           cell == predicate.operand.value;
}

} // namespace sql_storage
} // namespace ugarit::dbms