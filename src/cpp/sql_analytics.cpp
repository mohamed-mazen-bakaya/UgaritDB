#include "governance/governance.hpp"
#include "change_streams.hpp"
#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/column_store.hpp"
#include "ugarit/dbms/sql_executor.hpp"
#include "ugarit/framework/cpu_features.h"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/checked_arithmetic.hpp"
#include "recursion_guard.hpp"
#include "aggregates.hpp"
#include "batch.hpp"
#include "ugarit/framework/exact_sum.hpp"
#include "foreign.hpp"
#include "earth.hpp"
#include "geometry.hpp"
#include "graphs.hpp"
#include "ddl_triggers.hpp"
#include "jobs.hpp"
#include "json.hpp"
#include "ugarit/framework/parallel.hpp"
#include "row_set.hpp"
#include "ugarit/framework/cluster.hpp"
#include "pipes.hpp"
#include "scripts.hpp"
#include "sql_access.hpp"
#include "sql_codec.hpp"
#include "sql_access_path.hpp"
#include "sql_dependencies.hpp"
#include "sql_indexes.hpp"
#include "sql_partitions.hpp"
#include "sql_planner.hpp"
#include "sql_storage_helpers.hpp"
#include "sql_table_meta.hpp"
#include "statement_context.hpp"
#include "text_functions.hpp"
#include "time_series.hpp"
#include "xml.hpp"
#include "text_search.hpp"

#include <algorithm>
#include <atomic>
#include <array>
#include <bit>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <deque>
#include <functional>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace ugarit::dbms {
namespace {

using framework::ColumnDef;
using framework::ColumnType;
using framework::MvccRow;
using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;
using framework::StatusDetail;
using framework::TableSchema;
using sql::AggregateFunc;
using sql::BinaryOp;
using sql::Expr;
using sql::JoinKind;
using sql::OrderByItem;
using sql::PredicateOp;
using sql::QueryResult;
using sql::Select;
using sql::SelectItem;
using sql::UnaryOp;
using sql::Value;
using sql_planner::CombinedCol;
using sql_planner::is_source_alias;
using sql_planner::resolve_combined_column;
using batches::Batch;
using Bytes = std::vector<std::uint8_t>;

constexpr std::array<std::uint8_t, 4> row_format{'U', 'G', 'R', 1};

Status error(ugarit_status_t code, std::string message) {
    return Status::Error(code, StatusDetail::NONE, std::move(message));
}

bool decode_row_value(const Bytes &bytes, std::size_t &pos, const ColumnDef &column, Value *out) {
    if (pos == bytes.size()) return false;
    const auto present = bytes[pos++];
    if (present == 0) {
        if (out) *out = std::monostate{};
        return column.nullable && !column.primary_key;
    }
    if (present != 1) return false;
    switch (column.type) {
    case ColumnType::BOOL:
        if (pos == bytes.size() || bytes[pos] > 1) return false;
        if (out) *out = bytes[pos] != 0;
        ++pos;
        return true;
    case ColumnType::INT64: {
        if (bytes.size() - pos < 8U) return false;
        std::uint64_t raw = 0;
        for (unsigned s = 0; s < 64; s += 8) raw |= static_cast<std::uint64_t>(bytes[pos++]) << s;
        if (out) *out = std::bit_cast<std::int64_t>(raw);
        return true;
    }
    case ColumnType::DOUBLE: {
        if (bytes.size() - pos < 8U) return false;
        std::uint64_t raw = 0;
        for (unsigned s = 0; s < 64; s += 8) raw |= static_cast<std::uint64_t>(bytes[pos++]) << s;
        if (out) *out = std::bit_cast<double>(raw);
        return true;
    }
    case ColumnType::TEXT:
    case ColumnType::BLOB: {
        if (bytes.size() - pos < 8U) return false;
        std::uint64_t len = 0;
        for (unsigned s = 0; s < 64; s += 8) len |= static_cast<std::uint64_t>(bytes[pos++]) << s;
        if (len > bytes.size() - pos) return false;
        if (out) *out = std::string(reinterpret_cast<const char *>(bytes.data() + pos), static_cast<std::size_t>(len));
        pos += static_cast<std::size_t>(len);
        return true;
    }
    }
    return false;
}

// Leaves the columns that are not wanted NULL.
bool decode_row_record(const Bytes &bytes, const TableSchema &table, const std::vector<bool> &wanted, std::vector<Value> &cells) {
    if (bytes.size() < row_format.size() || !std::equal(row_format.begin(), row_format.end(), bytes.begin())) {
        return false;
    }
    std::size_t pos = row_format.size();
    cells.assign(table.columns.size(), std::monostate{});
    for (std::size_t i = 0; i < table.columns.size(); ++i) {
        if (!decode_row_value(bytes, pos, table.columns[i], wanted.empty() || wanted[i] ? &cells[i] : nullptr)) return false;
    }
    return pos == bytes.size();
}

Bytes encode_row_record(const std::vector<Value> &cells) {
    Bytes bytes(row_format.begin(), row_format.end());
    for (const auto &cell : cells) {
        const bool present = !std::holds_alternative<std::monostate>(cell);
        bytes.push_back(present ? 1 : 0);
        if (const auto *boolean = std::get_if<bool>(&cell)) {
            bytes.push_back(*boolean ? 1 : 0);
        } else if (const auto *integer = std::get_if<std::int64_t>(&cell)) {
            const auto raw = std::bit_cast<std::uint64_t>(*integer);
            for (unsigned s = 0; s < 64; s += 8) bytes.push_back(static_cast<std::uint8_t>(raw >> s));
        } else if (const auto *number = std::get_if<double>(&cell)) {
            const auto raw = std::bit_cast<std::uint64_t>(*number);
            for (unsigned s = 0; s < 64; s += 8) bytes.push_back(static_cast<std::uint8_t>(raw >> s));
        } else if (const auto *str = std::get_if<std::string>(&cell)) {
            const std::uint64_t len = str->size();
            for (unsigned s = 0; s < 64; s += 8) bytes.push_back(static_cast<std::uint8_t>(len >> s));
            bytes.insert(bytes.end(), str->begin(), str->end());
        }
    }
    return bytes;
}

struct TableSource {
    std::string alias;
    std::string table_name;
    TableSchema schema;
    std::vector<sql::ColumnExtDef> col_exts;
    TableStorageKind kind = TableStorageKind::Row;
    std::vector<Row> rows;        // Of information_schema, until data has them
    std::shared_ptr<RowSet> data; // Of what is no stored table
    bool is_cte = false;
    bool is_derived = false;
    double estimated_rows = 0.0; // For EXPLAIN, which reads nothing
    bool with_key = false;       // Each row ends with the key to lock, for FOR UPDATE
    std::shared_ptr<const graphs::Edges> paths; // For the function Paths
    std::vector<bool> wanted;    // The columns that the query uses. Others of a stored table are read as NULL. Empty: all

    [[nodiscard]] double row_count() const { return data && !data->empty() ? static_cast<double>(data->size()) : estimated_rows; }
};

// No name in a statement can be this one.
constexpr std::string_view lock_key_column = "\x01lock";

std::string row_lock_key(const TableSchema &table, TableStorageKind kind, const std::string &id) {
    // Every change of a row writes this key.
    return (kind == TableStorageKind::Column ? "__coldelta/" : "__row/") + std::to_string(table.table_id) +
           (kind == TableStorageKind::Column ? "/" : "/r/") + id;
}

// The estimate of the query that was planned last, when EXPLAIN runs nothing.
bool plan_only() { return statement_context.trace != nullptr && statement_context.trace->plan_only; }
double planned_rows() { return plan_only() ? statement_context.trace->rows : 0.0; }

std::string value_key(const Value &v) {
    if (std::holds_alternative<std::monostate>(v)) return "N";
    if (const auto *i = std::get_if<std::int64_t>(&v)) {
        return "I:" + framework::Catalog::encode_int64_ordered(*i);
    }
    if (const auto *d = std::get_if<double>(&v)) {
        // 5 and 5.0 are equal, so they are one group and one row of UNION.
        if (std::fabs(*d) <= 9007199254740992.0 && *d == std::trunc(*d)) {
            return "I:" + framework::Catalog::encode_int64_ordered(static_cast<std::int64_t>(*d));
        }
        return "D:" + framework::Catalog::encode_double_ordered(*d == 0.0 ? 0.0 : *d);
    }
    if (const auto *b = std::get_if<bool>(&v)) {
        return std::string("B:") + (*b ? "1" : "0");
    }
    if (const auto *s = std::get_if<std::string>(&v)) {
        return "S" + std::to_string(s->size()) + ":" + *s; // The size keeps texts of a row apart
    }
    return "N";
}

std::string row_key_signature(const std::vector<Value> &row) {
    std::string k;
    for (const auto &v : row) {
        k += value_key(v);
        k.push_back('\x1f');
    }
    return k;
}

bool is_null_val(const Value &v) {
    return std::holds_alternative<std::monostate>(v);
}

int compare_values(const Value &a, const Value &b, Status &out_status) {
    if (std::holds_alternative<std::int64_t>(a) && std::holds_alternative<std::int64_t>(b)) {
        const auto ia = std::get<std::int64_t>(a);
        const auto ib = std::get<std::int64_t>(b);
        return (ia < ib) ? -1 : (ia > ib ? 1 : 0);
    }
    if ((std::holds_alternative<std::int64_t>(a) || std::holds_alternative<double>(a)) &&
        (std::holds_alternative<std::int64_t>(b) || std::holds_alternative<double>(b))) {
        const double da = std::holds_alternative<double>(a) ? std::get<double>(a) : static_cast<double>(std::get<std::int64_t>(a));
        const double db = std::holds_alternative<double>(b) ? std::get<double>(b) : static_cast<double>(std::get<std::int64_t>(b));
        return (da < db) ? -1 : (da > db ? 1 : 0);
    }
    if (std::holds_alternative<std::string>(a) && std::holds_alternative<std::string>(b)) {
        const auto &sa = std::get<std::string>(a);
        const auto &sb = std::get<std::string>(b);
        return (sa < sb) ? -1 : (sa > sb ? 1 : 0);
    }
    if (std::holds_alternative<bool>(a) && std::holds_alternative<bool>(b)) {
        const auto ba = std::get<bool>(a);
        const auto bb = std::get<bool>(b);
        return (ba == bb) ? 0 : (ba ? 1 : -1);
    }
    out_status = error(UGARIT_ERR_INVALID_ARG, "Incompatible types in SQL comparison");
    return 0;
}

int compare_values_order(const Value &a, const Value &b) {
    if (is_null_val(a) && is_null_val(b)) return 0;
    if (is_null_val(a)) return -1;
    if (is_null_val(b)) return 1;
    Status st = Status::Ok();
    const int c = compare_values(a, b, st);
    if (st.ok()) return c;
    return value_key(a) < value_key(b) ? -1 : (value_key(a) > value_key(b) ? 1 : 0);
}

std::string to_sql_string(const Value &v) {
    if (std::holds_alternative<std::monostate>(v)) return "";
    if (const auto *s = std::get_if<std::string>(&v)) return *s;
    if (const auto *i = std::get_if<std::int64_t>(&v)) return std::to_string(*i);
    if (const auto *d = std::get_if<double>(&v)) {
        std::array<char, 64> buf{};
        auto [ptr, ec] = std::to_chars(buf.data(), buf.data() + buf.size(), *d);
        if (ec == std::errc{}) return std::string(buf.data(), ptr);
        return std::to_string(*d);
    }
    if (const auto *b = std::get_if<bool>(&v)) return *b ? "true" : "false";
    return "";
}

Status to_double(const Value &v, double &out) {
    if (const auto *d = std::get_if<double>(&v)) { out = *d; return Status::Ok(); }
    if (const auto *i = std::get_if<std::int64_t>(&v)) { out = static_cast<double>(*i); return Status::Ok(); }
    if (const auto *b = std::get_if<bool>(&v)) { out = *b ? 1.0 : 0.0; return Status::Ok(); }
    if (const auto *s = std::get_if<std::string>(&v)) {
        const auto *end = s->data() + s->size();
        auto [ptr, ec] = std::from_chars(s->data(), end, out);
        if (ec == std::errc{} && ptr == end && std::isfinite(out)) return Status::Ok();
    }
    return error(UGARIT_ERR_INVALID_ARG, "Cannot convert value to DOUBLE");
}

Status add_one(std::int64_t &value, bool down) {
    if (value == (down ? std::numeric_limits<std::int64_t>::min() : std::numeric_limits<std::int64_t>::max())) return error(UGARIT_ERR_INVALID_ARG, "The number is outside BIGINT range");
    value += down ? -1 : 1;
    return Status::Ok();
}

Status to_int64(const Value &v, std::int64_t &out) {
    if (const auto *i = std::get_if<std::int64_t>(&v)) { out = *i; return Status::Ok(); }
    if (const auto *d = std::get_if<double>(&v)) {
        if (!std::isfinite(*d)) return error(UGARIT_ERR_INVALID_ARG, "Non-finite DOUBLE cannot cast to BIGINT");
        if (!framework::checked_from_double(*d, out)) return error(UGARIT_ERR_INVALID_ARG, "DOUBLE value is outside BIGINT range");
        return Status::Ok();
    }
    if (const auto *b = std::get_if<bool>(&v)) { out = *b ? 1 : 0; return Status::Ok(); }
    if (const auto *s = std::get_if<std::string>(&v)) {
        const auto *end = s->data() + s->size();
        auto [ptr, ec] = std::from_chars(s->data(), end, out);
        if (ec == std::errc{} && ptr == end) return Status::Ok();
    }
    return error(UGARIT_ERR_INVALID_ARG, "Cannot convert value to BIGINT");
}

// The running total of a BIGINT SUM is kept in 128 bits, so only a final value
// that does not fit is an error, whatever order the rows arrive in.
Status bigint_sum(sql_meta::i128 total, Value &out) {
    if (total < framework::bigint_min || total > framework::bigint_max) {
        return error(UGARIT_ERR_INVALID_ARG, "BIGINT overflow in SUM");
    }
    out = static_cast<std::int64_t>(total);
    return Status::Ok();
}

Status to_bool(const Value &v, bool &out) {
    if (const auto *b = std::get_if<bool>(&v)) { out = *b; return Status::Ok(); }
    if (const auto *i = std::get_if<std::int64_t>(&v)) { out = (*i != 0); return Status::Ok(); }
    if (const auto *s = std::get_if<std::string>(&v)) {
        std::string low = *s;
        for (char &c : low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (low == "true" || low == "1" || low == "t" || low == "yes") { out = true; return Status::Ok(); }
        if (low == "false" || low == "0" || low == "f" || low == "no") { out = false; return Status::Ok(); }
    }
    return error(UGARIT_ERR_INVALID_ARG, "Cannot convert value to BOOLEAN");
}

bool decimal_result(const Expr &expr, const std::vector<CombinedCol> &cols, std::uint8_t &scale);

// The SQL types of the columns, with the languages of full-text indexes
std::vector<sql::ColumnExtDef> columns_of(const TableSchema &table, const sql_meta::TableExtendedMeta &meta) {
    auto out = meta.columns;
    for (const auto &index : meta.composite_indexes) {
        if (index.kind != sql::IndexKind::FullText) continue;
        const auto column = std::find_if(table.columns.begin(), table.columns.end(), [&](const auto &c) { return c.name == index.columns.front(); });
        if (column == table.columns.end()) continue;
        out.resize(std::max(out.size(), table.columns.size()));
        out[static_cast<std::size_t>(column - table.columns.begin())].text_language = index.language;
    }
    return out;
}

// Finds the types of subqueries and of functions that are stored in the database. Set while a query finds those of its results.
thread_local const std::function<std::optional<ColumnType>(const Expr &)> *type_finder = nullptr;

ColumnType found_type(const Expr &expr) {
    return type_finder != nullptr ? (*type_finder)(expr).value_or(ColumnType::TEXT) : ColumnType::TEXT;
}

ColumnType infer_expr_type(const Expr *e, const std::vector<CombinedCol> &cols) {
    if (!e) return ColumnType::TEXT;
    // Of a value that is one of these. NULL has no type, and whole numbers go with DOUBLE.
    const auto one_of = [&](const std::vector<const Expr *> &parts) {
        std::optional<ColumnType> type;
        for (const auto *part : parts) {
            if (part == nullptr || (part->kind == Expr::Kind::Literal && std::holds_alternative<std::monostate>(part->literal.value))) continue;
            const auto next = infer_expr_type(part, cols);
            if (!type || (*type == ColumnType::INT64 && next == ColumnType::DOUBLE)) type = next;
        }
        return type.value_or(ColumnType::TEXT);
    };
    switch (e->kind) {
    case Expr::Kind::Literal:
        if (std::holds_alternative<std::int64_t>(e->literal.value)) return ColumnType::INT64;
        if (std::holds_alternative<double>(e->literal.value)) return ColumnType::DOUBLE;
        if (std::holds_alternative<bool>(e->literal.value)) return ColumnType::BOOL;
        return e->literal.binary ? ColumnType::BLOB : ColumnType::TEXT;
    case Expr::Kind::ColumnRef: {
        std::size_t idx = 0;
        if (resolve_combined_column(cols, e->qualifier, e->column, idx).ok()) {
            return cols[idx].def.type;
        }
        return ColumnType::TEXT;
    }
    case Expr::Kind::Unary:
        if (e->unary_op == UnaryOp::Not || e->unary_op == UnaryOp::IsNull || e->unary_op == UnaryOp::IsNotNull) {
            return ColumnType::BOOL;
        }
        return infer_expr_type(e->lhs.get(), cols);
    case Expr::Kind::Binary:
        if (e->binary_op == BinaryOp::And || e->binary_op == BinaryOp::Or ||
            e->binary_op == BinaryOp::Eq || e->binary_op == BinaryOp::Ne ||
            e->binary_op == BinaryOp::Lt || e->binary_op == BinaryOp::Le ||
            e->binary_op == BinaryOp::Gt || e->binary_op == BinaryOp::Ge) {
            return ColumnType::BOOL;
        }
        if (e->binary_op == BinaryOp::Concat) return ColumnType::TEXT;
        // DECIMAL values are exact texts. Every other calculation with a text or a DOUBLE gives a DOUBLE.
        if (std::uint8_t scale = 0; e->lhs && e->rhs && decimal_result(*e, cols, scale)) return ColumnType::TEXT;
        for (const Expr *side : {e->lhs.get(), e->rhs.get()}) {
            const ColumnType type = infer_expr_type(side, cols);
            if (type == ColumnType::DOUBLE || type == ColumnType::TEXT) return ColumnType::DOUBLE;
        }
        return ColumnType::INT64;
    case Expr::Kind::Like:
    case Expr::Kind::Between:
    case Expr::Kind::InList:
    case Expr::Kind::InSubquery:
    case Expr::Kind::Exists:
        return ColumnType::BOOL;
    case Expr::Kind::Cast:
        return e->cast_type;
    case Expr::Kind::Case: {
        std::vector<const Expr *> parts;
        for (const auto &branch : e->when_clauses) parts.push_back(branch.then_expr.get());
        parts.push_back(e->third.get());
        return one_of(parts);
    }
    case Expr::Kind::WindowCall:
        if (const auto known = aggregates::type_of(e->func_name)) return *known;
        if (e->func_name == "row_number" || e->func_name == "rank" || e->func_name == "dense_rank" ||
            e->func_name == "count") {
            return ColumnType::INT64;
        }
        if (e->func_name == "avg" || e->func_name == "interpolate") return ColumnType::DOUBLE;
        if (!e->args.empty()) return infer_expr_type(e->args[0].get(), cols);
        return ColumnType::INT64;
    case Expr::Kind::FuncCall:
        if (const auto known = aggregates::type_of(e->func_name)) return *known;
        if (e->func_name == "grouping") return ColumnType::INT64;
        if (const auto *spatial = geometry::find_function(e->func_name)) return spatial->type;
        if (times::is_function(e->func_name)) return times::type_of(e->func_name, e->args.empty() ? ColumnType::TEXT : infer_expr_type(e->args[0].get(), cols));
        if (xml::is_function(e->func_name)) return xml::type_of(e->func_name);
        if (json::is_function(e->func_name)) return json::type_of(e->func_name);
        if (e->func_name == "unhex") return ColumnType::BLOB;
        if (e->func_name == "text_match" || e->func_name == "json_valid") return ColumnType::BOOL;
        if (e->func_name == "mod") {
            const bool whole = std::all_of(e->args.begin(), e->args.end(), [&](const auto &arg) { return infer_expr_type(arg.get(), cols) == ColumnType::INT64; });
            return whole ? ColumnType::INT64 : ColumnType::DOUBLE;
        }
        if (e->func_name == "coalesce" || e->func_name == "ifnull" || e->func_name == "nvl" || e->func_name == "least" || e->func_name == "greatest") {
            std::vector<const Expr *> parts;
            for (const auto &arg : e->args) parts.push_back(arg.get());
            return one_of(parts);
        }
        if (e->func_name == "count" || e->func_name == "length" || e->func_name == "octet_length" || e->func_name == "char_length" ||
            e->func_name == "instr" || e->func_name == "strpos" || e->func_name == "ascii" ||
            e->func_name == "sign" || e->func_name == "unix_timestamp" || e->func_name == "epoch_seconds" ||
            e->func_name == "nextval" || e->func_name == "currval" || e->func_name == "json_array_length") {
            return ColumnType::INT64;
        }
        if (e->func_name == "avg" || e->func_name == "sqrt" || e->func_name == "power" ||
            e->func_name == "pow" || e->func_name == "ln" || e->func_name == "log10" ||
            e->func_name == "log" || e->func_name == "exp" || e->func_name == "pi" || e->func_name == "text_rank") {
            return ColumnType::DOUBLE;
        }
        if (e->func_name == "sum" || e->func_name == "min" || e->func_name == "max" || e->func_name == "percentile_disc" ||
            e->func_name == "abs" || e->func_name == "nullif") {
            if (!e->args.empty()) return infer_expr_type(e->args[0].get(), cols);
            return ColumnType::INT64;
        }
        if (e->func_name == "round" || e->func_name == "floor" || e->func_name == "ceil" ||
            e->func_name == "ceiling" || e->func_name == "trunc" || e->func_name == "truncate") {
            if (!e->args.empty()) return infer_expr_type(e->args[0].get(), cols);
            return ColumnType::DOUBLE;
        }
        return found_type(*e);
    case Expr::Kind::ScalarSubquery:
        return found_type(*e);
    }
    return ColumnType::TEXT;
}

bool is_agg_name(std::string_view fn, AggregateFunc &out) {
    out = aggregates::find(fn);
    return out != AggregateFunc::None;
}

void collect_aggregates(const Expr *e, std::vector<const Expr *> &out) {
    if (!e) return;
    if (e->kind == Expr::Kind::ScalarSubquery || e->kind == Expr::Kind::InSubquery ||
        e->kind == Expr::Kind::Exists || e->kind == Expr::Kind::WindowCall) {
        return;
    }
    if (e->kind == Expr::Kind::FuncCall) {
        AggregateFunc fn = AggregateFunc::None;
        if (is_agg_name(e->func_name, fn)) {
            out.push_back(e);
            return;
        }
    }
    collect_aggregates(e->lhs.get(), out);
    collect_aggregates(e->rhs.get(), out);
    collect_aggregates(e->third.get(), out);
    for (const auto &a : e->args) collect_aggregates(a.get(), out);
    for (const auto &cw : e->when_clauses) {
        collect_aggregates(cw.when_expr.get(), out);
        collect_aggregates(cw.then_expr.get(), out);
    }
}

void collect_windows(const Expr *e, std::vector<const Expr *> &out) {
    if (!e) return;
    if (e->kind == Expr::Kind::ScalarSubquery || e->kind == Expr::Kind::InSubquery ||
        e->kind == Expr::Kind::Exists) {
        return;
    }
    if (e->kind == Expr::Kind::WindowCall) {
        out.push_back(e);
        return;
    }
    collect_windows(e->lhs.get(), out);
    collect_windows(e->rhs.get(), out);
    collect_windows(e->third.get(), out);
    for (const auto &a : e->args) collect_windows(a.get(), out);
    for (const auto &cw : e->when_clauses) {
        collect_windows(cw.when_expr.get(), out);
        collect_windows(cw.then_expr.get(), out);
    }
}

// Refused also when the table has no rows that would show the mistake.
Status check_operand(const ColumnDef &column, const Value &literal) {
    if (is_null_val(literal)) return Status::Ok();
    bool good = false;
    switch (column.type) {
    case ColumnType::INT64: good = std::holds_alternative<std::int64_t>(literal); break;
    case ColumnType::DOUBLE: good = std::holds_alternative<double>(literal) || std::holds_alternative<std::int64_t>(literal); break;
    case ColumnType::BOOL: good = std::holds_alternative<bool>(literal); break;
    case ColumnType::TEXT:
    case ColumnType::BLOB: good = std::holds_alternative<std::string>(literal); break;
    }
    return good ? Status::Ok() : error(UGARIT_ERR_INVALID_ARG, "Literal type does not match column " + column.name);
}

bool eval_predicate_value(const sql::Predicate &pred, const Value &cell) {
    if (pred.op == PredicateOp::IsNull) return is_null_val(cell);
    if (pred.op == PredicateOp::IsNotNull) return !is_null_val(cell);
    if (is_null_val(cell) || is_null_val(pred.operand.value)) return false;
    Status status = Status::Ok();
    return compare_values(cell, pred.operand.value, status) == 0 && status.ok();
}

std::string default_agg_name(const SelectItem &item) {
    if (item.alias) return item.alias->text;
    switch (item.agg) {
    case AggregateFunc::CountStar: return "count";
    case AggregateFunc::Count: return "count_" + item.column.text;
    case AggregateFunc::Sum: return "sum_" + item.column.text;
    case AggregateFunc::Min: return "min_" + item.column.text;
    case AggregateFunc::Max: return "max_" + item.column.text;
    case AggregateFunc::Avg: return "avg_" + item.column.text;
    default: break;
    }
    return item.column.text;
}

using CteEnv = std::unordered_map<std::string, std::shared_ptr<const TableSource>>;

struct EvalScope {
    const std::vector<CombinedCol> *cols = nullptr;
    const std::vector<Value> *row = nullptr;
    const EvalScope *outer = nullptr;
    const std::unordered_map<const Expr *, Value> *agg_values = nullptr;
    const std::unordered_map<const Expr *, Value> *win_values = nullptr;
    mutable bool used = false; // A column was read from it
};

// Of the full-text index of a column, or empty
std::string text_language(const EvalScope &scope, const Expr &expr) {
    if (expr.kind != Expr::Kind::ColumnRef) return {};
    for (const auto *level = &scope; level != nullptr; level = level->outer) {
        std::size_t column = 0;
        if (level->cols != nullptr && sql_planner::resolve_combined_column(*level->cols, expr.qualifier, expr.column, column).ok()) {
            return (*level->cols)[column].ext_def.text_language;
        }
    }
    return {};
}

// Results of subqueries that no value of the row around them changes
struct SubqueryResult {
    std::shared_ptr<const Select> query; // Keeps its address taken
    std::uint64_t calls = 0;             // Of functions of the user, before it ran
    std::size_t columns = 0;
    std::vector<Row> rows;
    bool has_null = false;
    std::optional<std::size_t> kind;     // Of the values, if keys holds them
    std::unordered_set<std::string> keys;
    sql::LogicalType type = sql::LogicalType::Native; // Of the first column
    MemoryHold held;
};
using SubqueryCache = std::unordered_map<const Select *, std::shared_ptr<const SubqueryResult>>;

// Changes when a function ran that can write or give another value each time.
thread_local std::uint64_t changing_calls = 0;

// The models that a statement has used, for all of its threads
struct OpenModels {
    struct One {
        models::Entry entry;
        std::shared_ptr<const onnx::Model> model;
    };
    std::mutex mu;
    std::map<std::string, One, std::less<>> known;
};

struct QueryContext {
    Database &db;
    MvccStore &store;
    framework::Catalog &catalog;
    MvccTransaction &tx;
    std::string_view caller_user;
    bool caller_is_admin = true;
    std::size_t result_budget = 0;
    const CteEnv &cte_env;
    std::function<Status(std::string_view, TableStorageKind &)> get_storage_kind;
    std::function<Status(std::string_view, const std::vector<Value> &, QueryResult &)> call_scalar_fn;
    SubqueryCache *subqueries = nullptr;
    const EvalScope *fixed = nullptr; // Of the queries around this one, whose rows do not change while it runs
    std::function<std::optional<script::ScalarType>(const Expr &)> type_of_call{}; // Of a function that is stored in the database
    std::shared_ptr<OpenModels> models = std::make_shared<OpenModels>();
    // The outermost query is a part of one of another server, which gets the groups or the rows.
    const sql_codec::Fragment *fragment = nullptr;
    const std::function<Status(std::string &&part)> *send = nullptr;
};

// A result, which can be larger than memory.
struct ResultRows {
    std::vector<ColumnDef> columns;
    std::vector<CombinedCol> meta; // Where the columns come from, and their SQL types
    std::vector<sql::ColumnExtDef> exts;
    RowSet rows;
    bool sorted = false;
};

Status select_rows(QueryContext &qctx, const Select &select, const EvalScope *outer, std::size_t depth, std::optional<std::size_t> cap, ResultRows &out);

// The rows that a variable of a script keeps
Status variable_source(const sql::CteDef &variable, TableSource &out) {
    const auto &from = *variable.rows;
    for (std::size_t c = 0; c < from.columns.size(); ++c) {
        const auto type = script::type_of(from, c);
        auto &ext = out.col_exts.emplace_back();
        ext.logical_type = type.logical;
        ext.precision = type.precision;
        ext.scale = type.scale;
    }
    out.schema.columns = from.columns;
    out.table_name = out.alias = out.schema.name = variable.name.text;
    out.is_cte = true;
    out.data = std::make_shared<RowSet>();
    for (const auto &row : from.rows) {
        const auto status = out.data->add(Row(row));
        if (!status.ok()) return status;
    }
    return Status::Ok();
}

Status execute_select_internal(QueryContext &qctx,
                               const Select &select,
                               const EvalScope *outer,
                               std::size_t depth,
                               QueryResult &out,
                               std::vector<sql::ColumnExtDef> *out_exts = nullptr,
                               std::optional<std::size_t> cap = std::nullopt);

// Kept out of eval_expr, whose stack frame every level of an expression pays for.
#if defined(__GNUC__)
[[gnu::noinline]]
#endif
Status eval_builtin_scalar(QueryContext &qctx,
                           const std::string &fn,
                           const std::vector<Value> &args,
                           bool &handled,
                           Value &out) {
    handled = true;
    if (fn == "coalesce" || fn == "ifnull" || fn == "nvl") {
        for (const auto &a : args) {
            if (!is_null_val(a)) { out = a; return Status::Ok(); }
        }
        out = std::monostate{};
        return Status::Ok();
    }
    if (fn == "nullif") {
        if (args.size() != 2) return error(UGARIT_ERR_INVALID_ARG, "NULLIF requires 2 arguments");
        if (is_null_val(args[0])) { out = std::monostate{}; return Status::Ok(); }
        if (!is_null_val(args[1])) {
            Status st = Status::Ok();
            if (compare_values(args[0], args[1], st) == 0 && st.ok()) {
                out = std::monostate{};
                return Status::Ok();
            }
        }
        out = args[0];
        return Status::Ok();
    }
    if (fn == "length" || fn == "char_length") {
        if (args.size() != 1) return error(UGARIT_ERR_INVALID_ARG, "LENGTH requires 1 argument");
        if (is_null_val(args[0])) { out = std::monostate{}; return Status::Ok(); }
        out = text::length(to_sql_string(args[0]));
        return Status::Ok();
    }
    if (fn == "octet_length" || fn == "hex" || fn == "unhex") {
        if (args.size() != 1) return error(UGARIT_ERR_INVALID_ARG, fn + " requires 1 argument");
        if (is_null_val(args[0])) { out = std::monostate{}; return Status::Ok(); }
        const auto bytes = to_sql_string(args[0]);
        std::string result;
        if (fn == "octet_length") {
            out = static_cast<std::int64_t>(bytes.size());
        } else if (fn == "hex") {
            if (bytes.size() > text::max_bytes / 2U) return text::too_long();
            out = framework::text::to_hex(bytes);
        } else if (framework::text::from_hex(bytes, result)) {
            out = std::move(result);
        } else {
            return error(UGARIT_ERR_INVALID_ARG, "unhex needs pairs of hexadecimal digits");
        }
        return Status::Ok();
    }
    if (fn == "upper" || fn == "ucase" || fn == "lower" || fn == "lcase") {
        if (args.size() != 1) return error(UGARIT_ERR_INVALID_ARG, fn + " requires 1 argument");
        if (is_null_val(args[0])) { out = std::monostate{}; return Status::Ok(); }
        out = text::change_case(to_sql_string(args[0]), fn.front() == 'u');
        return Status::Ok();
    }
    if (fn == "trim" || fn == "ltrim" || fn == "rtrim") {
        if (args.size() != 1) return error(UGARIT_ERR_INVALID_ARG, fn + " requires 1 argument");
        if (is_null_val(args[0])) { out = std::monostate{}; return Status::Ok(); }
        std::string s = to_sql_string(args[0]);
        if (fn != "rtrim") {
            const auto first = s.find_first_not_of(" \t\r\n");
            s = (first == std::string::npos) ? std::string{} : s.substr(first);
        }
        if (fn != "ltrim") {
            const auto last = s.find_last_not_of(" \t\r\n");
            if (last == std::string::npos) s.clear();
            else s.erase(last + 1);
        }
        out = std::move(s);
        return Status::Ok();
    }
    if (fn == "substring" || fn == "substr") {
        if (args.size() < 2 || args.size() > 3) return error(UGARIT_ERR_INVALID_ARG, "SUBSTRING requires 2 or 3 arguments");
        if (is_null_val(args[0]) || is_null_val(args[1]) || (args.size() == 3 && is_null_val(args[2]))) {
            out = std::monostate{};
            return Status::Ok();
        }
        const std::string s = to_sql_string(args[0]);
        std::int64_t pos1 = 1;
        auto st = to_int64(args[1], pos1);
        if (!st.ok()) return st;
        if (args.size() == 2) { out = text::substr(s, pos1); return Status::Ok(); }
        std::int64_t len = 0;
        st = to_int64(args[2], len);
        if (!st.ok()) return st;
        out = text::substr(s, pos1, len);
        return Status::Ok();
    }
    if (fn == "replace") {
        if (args.size() != 3) return error(UGARIT_ERR_INVALID_ARG, "REPLACE requires 3 arguments");
        if (is_null_val(args[0]) || is_null_val(args[1]) || is_null_val(args[2])) {
            out = std::monostate{};
            return Status::Ok();
        }
        std::string res;
        const auto st = text::replace(to_sql_string(args[0]), to_sql_string(args[1]), to_sql_string(args[2]), res);
        if (st.ok()) out = std::move(res);
        return st;
    }
    if (fn == "instr" || fn == "strpos") {
        if (args.size() != 2) return error(UGARIT_ERR_INVALID_ARG, fn + " requires 2 arguments");
        if (is_null_val(args[0]) || is_null_val(args[1])) { out = std::monostate{}; return Status::Ok(); }
        const std::string s = to_sql_string(args[0]);
        const std::string sub = to_sql_string(args[1]);
        out = text::position(s, sub);
        return Status::Ok();
    }
    if (fn == "left" || fn == "right") {
        if (args.size() != 2) return error(UGARIT_ERR_INVALID_ARG, fn + " requires 2 arguments");
        if (is_null_val(args[0]) || is_null_val(args[1])) { out = std::monostate{}; return Status::Ok(); }
        const std::string s = to_sql_string(args[0]);
        std::int64_t n = 0;
        auto st = to_int64(args[1], n);
        if (!st.ok()) return st;
        out = (fn == "left") ? text::left(s, n) : text::right(s, n);
        return Status::Ok();
    }
    if (fn == "concat") {
        std::string res;
        for (const auto &a : args) {
            if (is_null_val(a)) continue;
            const auto st = text::append(res, to_sql_string(a));
            if (!st.ok()) return st;
        }
        out = std::move(res);
        return Status::Ok();
    }
    if (fn == "concat_ws") {
        if (args.empty()) return error(UGARIT_ERR_INVALID_ARG, "CONCAT_WS requires separator");
        if (is_null_val(args[0])) { out = std::monostate{}; return Status::Ok(); }
        const std::string sep = to_sql_string(args[0]);
        std::string res;
        bool first = true;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (is_null_val(args[i])) continue;
            auto st = first ? Status::Ok() : text::append(res, sep);
            if (st.ok()) st = text::append(res, to_sql_string(args[i]));
            if (!st.ok()) return st;
            first = false;
        }
        out = std::move(res);
        return Status::Ok();
    }
    if (fn == "reverse") {
        if (args.size() != 1) return error(UGARIT_ERR_INVALID_ARG, "REVERSE requires 1 argument");
        if (is_null_val(args[0])) { out = std::monostate{}; return Status::Ok(); }
        out = text::reverse(to_sql_string(args[0]));
        return Status::Ok();
    }
    if (fn == "lpad" || fn == "rpad") {
        if (args.size() < 2 || args.size() > 3) return error(UGARIT_ERR_INVALID_ARG, fn + " requires 2 or 3 arguments");
        if (is_null_val(args[0]) || is_null_val(args[1]) || (args.size() == 3 && is_null_val(args[2]))) {
            out = std::monostate{};
            return Status::Ok();
        }
        std::string s = to_sql_string(args[0]);
        std::int64_t target = 0;
        auto st = to_int64(args[1], target);
        if (!st.ok()) return st;
        const std::string pad = (args.size() == 3) ? to_sql_string(args[2]) : " ";
        std::string res;
        st = text::pad(s, target, pad, fn == "lpad", res);
        if (st.ok()) out = std::move(res);
        return st;
    }
    if (geometry::find_function(fn) != nullptr) return geometry::call(fn, args, out);
    if (times::is_function(fn)) return times::call(fn, args, out);
    if (fn == "text_match" || fn == "text_rank") {
        if (args.size() < 2U || args.size() > 3U) return error(UGARIT_ERR_INVALID_ARG, fn + " requires a text, what to look for, and optionally a language");
        if (is_null_val(args[0]) || is_null_val(args[1]) || (args.size() == 3U && is_null_val(args[2]))) { out = std::monostate{}; return Status::Ok(); }
        const auto language = text_search::find_language(args.size() == 3U ? to_sql_string(args[2]) : "simple");
        if (!language) return error(UGARIT_ERR_INVALID_ARG, "The language of " + fn + " is simple, english, german or arabic, not " + to_sql_string(args[2]));
        // The same question for all rows
        struct Known {
            std::string text;
            text_search::Language language = text_search::Language::Simple;
            text_search::Query query;
        };
        static thread_local Known known;
        auto wanted = to_sql_string(args[1]);
        if (known.text != wanted || known.language != *language) known = {wanted, *language, text_search::parse(wanted, *language)};
        const auto places = text_search::find(known.query, to_sql_string(args[0]), *language);
        if (fn == "text_match") out = text_search::matches(known.query, places);
        else out = text_search::rank(known.query, places);
        return Status::Ok();
    }
    if (fn == "repeat") {
        if (args.size() != 2) return error(UGARIT_ERR_INVALID_ARG, "REPEAT requires 2 arguments");
        if (is_null_val(args[0]) || is_null_val(args[1])) { out = std::monostate{}; return Status::Ok(); }
        const std::string s = to_sql_string(args[0]);
        std::int64_t n = 0;
        auto st = to_int64(args[1], n);
        if (!st.ok()) return st;
        if (n < 0 || n > 100000) return error(UGARIT_ERR_INVALID_ARG, "REPEAT count out of range");
        std::string res;
        st = text::repeat(s, n, res);
        if (st.ok()) out = std::move(res);
        return st;
    }
    if (fn == "ascii") {
        if (args.size() != 1) return error(UGARIT_ERR_INVALID_ARG, "ASCII requires 1 argument");
        if (is_null_val(args[0])) { out = std::monostate{}; return Status::Ok(); }
        const std::string s = to_sql_string(args[0]);
        out = s.empty() ? std::int64_t{0} : static_cast<std::int64_t>(static_cast<unsigned char>(s[0]));
        return Status::Ok();
    }
    if (fn == "chr") {
        if (args.size() != 1) return error(UGARIT_ERR_INVALID_ARG, "CHR requires 1 argument");
        if (is_null_val(args[0])) { out = std::monostate{}; return Status::Ok(); }
        std::int64_t code = 0;
        auto st = to_int64(args[0], code);
        if (!st.ok()) return st;
        if (code < 0 || code > 127) return error(UGARIT_ERR_INVALID_ARG, "CHR supports ASCII 0..127");
        out = std::string(1, static_cast<char>(code));
        return Status::Ok();
    }
    if (fn == "abs") {
        if (args.size() != 1) return error(UGARIT_ERR_INVALID_ARG, "ABS requires 1 argument");
        if (is_null_val(args[0])) { out = std::monostate{}; return Status::Ok(); }
        if (const auto *iv = std::get_if<std::int64_t>(&args[0])) {
            if (*iv == framework::bigint_min) return error(UGARIT_ERR_INVALID_ARG, "BIGINT overflow in ABS");
            out = (*iv < 0) ? -(*iv) : *iv;
            return Status::Ok();
        }
        double d = 0.0;
        auto st = to_double(args[0], d);
        if (!st.ok()) return st;
        out = std::fabs(d);
        return Status::Ok();
    }
    if (fn == "round" || fn == "trunc" || fn == "truncate") {
        if (args.empty() || args.size() > 2) return error(UGARIT_ERR_INVALID_ARG, fn + " requires 1 or 2 arguments");
        if (is_null_val(args[0]) || (args.size() == 2 && is_null_val(args[1]))) {
            out = std::monostate{};
            return Status::Ok();
        }
        double d = 0.0;
        auto st = to_double(args[0], d);
        if (!st.ok()) return st;
        std::int64_t dec = 0;
        if (args.size() == 2) {
            st = to_int64(args[1], dec);
            if (!st.ok()) return st;
        }
        const double factor = std::pow(10.0, static_cast<double>(dec));
        out = (fn == "round") ? (std::round(d * factor) / factor) : (std::trunc(d * factor) / factor);
        return Status::Ok();
    }
    if (fn == "floor" || fn == "ceil" || fn == "ceiling") {
        if (args.size() != 1) return error(UGARIT_ERR_INVALID_ARG, fn + " requires 1 argument");
        if (is_null_val(args[0])) { out = std::monostate{}; return Status::Ok(); }
        if (std::holds_alternative<std::int64_t>(args[0])) { out = args[0]; return Status::Ok(); }
        double d = 0.0;
        auto st = to_double(args[0], d);
        if (!st.ok()) return st;
        out = (fn == "floor") ? std::floor(d) : std::ceil(d);
        return Status::Ok();
    }
    if (fn == "sqrt" || fn == "ln" || fn == "log10" || fn == "exp") {
        if (args.size() != 1) return error(UGARIT_ERR_INVALID_ARG, fn + " requires 1 argument");
        if (is_null_val(args[0])) { out = std::monostate{}; return Status::Ok(); }
        double d = 0.0;
        auto st = to_double(args[0], d);
        if (!st.ok()) return st;
        if (fn == "sqrt") {
            if (d < 0.0) return error(UGARIT_ERR_INVALID_ARG, "SQRT of negative number");
            out = std::sqrt(d);
        } else if (fn == "ln") {
            if (d <= 0.0) return error(UGARIT_ERR_INVALID_ARG, "LN domain error");
            out = std::log(d);
        } else if (fn == "log10") {
            if (d <= 0.0) return error(UGARIT_ERR_INVALID_ARG, "LOG10 domain error");
            out = std::log10(d);
        } else {
            out = std::exp(d);
        }
        return Status::Ok();
    }
    if (fn == "log") {
        if (args.empty() || args.size() > 2) return error(UGARIT_ERR_INVALID_ARG, "LOG requires 1 or 2 arguments");
        if (is_null_val(args[0]) || (args.size() == 2 && is_null_val(args[1]))) {
            out = std::monostate{};
            return Status::Ok();
        }
        double a = 0.0;
        auto st = to_double(args[0], a);
        if (!st.ok()) return st;
        if (args.size() == 1) {
            if (a <= 0.0) return error(UGARIT_ERR_INVALID_ARG, "LOG domain error");
            out = std::log(a);
            return Status::Ok();
        }
        double b = 0.0;
        st = to_double(args[1], b);
        if (!st.ok()) return st;
        if (a <= 0.0 || a == 1.0 || b <= 0.0) return error(UGARIT_ERR_INVALID_ARG, "LOG base/value domain error");
        out = std::log(b) / std::log(a);
        return Status::Ok();
    }
    if (fn == "power" || fn == "pow") {
        if (args.size() != 2) return error(UGARIT_ERR_INVALID_ARG, "POWER requires 2 arguments");
        if (is_null_val(args[0]) || is_null_val(args[1])) { out = std::monostate{}; return Status::Ok(); }
        double a = 0.0, b = 0.0;
        auto st = to_double(args[0], a);
        if (!st.ok()) return st;
        st = to_double(args[1], b);
        if (!st.ok()) return st;
        out = std::pow(a, b);
        return Status::Ok();
    }
    if (fn == "mod") {
        if (args.size() != 2) return error(UGARIT_ERR_INVALID_ARG, "MOD requires 2 arguments");
        if (is_null_val(args[0]) || is_null_val(args[1])) { out = std::monostate{}; return Status::Ok(); }
        if (std::holds_alternative<std::int64_t>(args[0]) && std::holds_alternative<std::int64_t>(args[1])) {
            const auto b = std::get<std::int64_t>(args[1]);
            if (b == 0) return error(UGARIT_ERR_INVALID_ARG, "Division by zero in MOD");
            std::int64_t remainder = 0;
            if (!framework::checked_mod(std::get<std::int64_t>(args[0]), b, remainder)) {
                return error(UGARIT_ERR_INVALID_ARG, "BIGINT overflow in MOD");
            }
            out = remainder;
            return Status::Ok();
        }
        double a = 0.0, b = 0.0;
        auto st = to_double(args[0], a);
        if (!st.ok()) return st;
        st = to_double(args[1], b);
        if (!st.ok()) return st;
        if (b == 0.0) return error(UGARIT_ERR_INVALID_ARG, "Division by zero in MOD");
        out = std::fmod(a, b);
        return Status::Ok();
    }
    if (fn == "sign") {
        if (args.size() != 1) return error(UGARIT_ERR_INVALID_ARG, "SIGN requires 1 argument");
        if (is_null_val(args[0])) { out = std::monostate{}; return Status::Ok(); }
        double d = 0.0;
        auto st = to_double(args[0], d);
        if (!st.ok()) return st;
        out = (d > 0.0) ? std::int64_t{1} : (d < 0.0 ? std::int64_t{-1} : std::int64_t{0});
        return Status::Ok();
    }
    if (fn == "least" || fn == "greatest") {
        if (args.empty()) return error(UGARIT_ERR_INVALID_ARG, fn + " requires at least 1 argument");
        std::optional<Value> best;
        for (const auto &a : args) {
            if (is_null_val(a)) { out = std::monostate{}; return Status::Ok(); }
            if (!best) best = a;
            else {
                Status st = Status::Ok();
                const int cmp = compare_values(a, *best, st);
                if (!st.ok()) return st;
                if ((fn == "least" && cmp < 0) || (fn == "greatest" && cmp > 0)) best = a;
            }
        }
        out = *best;
        return Status::Ok();
    }
    if (fn == "pi") {
        if (!args.empty()) return error(UGARIT_ERR_INVALID_ARG, "PI takes 0 arguments");
        out = 3.14159265358979323846;
        return Status::Ok();
    }
    if (fn == "current_timestamp" || fn == "now" || fn == "current_date") {
        const std::time_t now = std::time(nullptr);
        std::tm tm_utc{};
#if defined(_WIN32)
        gmtime_s(&tm_utc, &now);
#else
        gmtime_r(&now, &tm_utc);
#endif
        std::array<char, 32> buf{};
        std::strftime(buf.data(), buf.size(),
                      fn == "current_date" ? "%Y-%m-%d" : "%Y-%m-%d %H:%M:%S", &tm_utc);
        out = std::string(buf.data());
        return Status::Ok();
    }
    if (fn == "unix_timestamp") {
        out = static_cast<std::int64_t>(std::time(nullptr));
        return Status::Ok();
    }
    if (fn == "current_user") {
        out = std::string(qctx.caller_user.empty() ? "operator" : qctx.caller_user);
        return Status::Ok();
    }
    if (fn == "ugaritscript_version") {
        out = std::string(script::language_version);
        return Status::Ok();
    }
    if (fn == "version") {
        out = std::string("UgaritDB " UGARIT_VERSION);
        return Status::Ok();
    }
    if (fn == "nextval" || fn == "currval") {
        ++changing_calls;
        if (args.size() != 1U || !std::holds_alternative<std::string>(args[0])) {
            return error(UGARIT_ERR_INVALID_ARG, fn + " requires 1 string sequence name argument");
        }
        std::int64_t value = 0;
        const auto st = SqlAccess::sequence_value(qctx.db, qctx.tx, std::get<std::string>(args[0]), fn == "nextval",
                                                  qctx.caller_user, qctx.caller_is_admin, value);
        if (!st.ok()) return st;
        out = value;
        return Status::Ok();
    }
    if (fn == "json_valid" || fn == "json_type" || fn == "json_extract" ||
        fn == "json_array_length" || fn == "json_keys") {
        if (args.empty()) return error(UGARIT_ERR_INVALID_ARG, fn + " requires at least 1 argument");
        if (is_null_val(args[0])) { out = (fn == "json_valid") ? Value(false) : Value(std::monostate{}); return Status::Ok(); }
        const std::string jstr = to_sql_string(args[0]);
        using JsonNode = json::Node;
        using Kind = JsonNode::Kind;
        JsonNode root;
        const bool ok_json = json::parse(jstr, root);
        if (fn == "json_valid") { out = ok_json; return Status::Ok(); }
        if (!ok_json) return error(UGARIT_ERR_INVALID_ARG, "Invalid JSON document");
        if (fn == "json_type") {
            switch (root.kind) {
            case Kind::Null: out = std::string("null"); break;
            case Kind::Bool: out = std::string("boolean"); break;
            case Kind::Int:
            case Kind::Double: out = std::string("number"); break;
            case Kind::String: out = std::string("string"); break;
            case Kind::Array: out = std::string("array"); break;
            case Kind::Object: out = std::string("object"); break;
            }
            return Status::Ok();
        }
        if (fn == "json_array_length") {
            if (root.kind != Kind::Array) { out = std::monostate{}; return Status::Ok(); }
            out = static_cast<std::int64_t>(root.arr.size());
            return Status::Ok();
        }
        if (fn == "json_keys") {
            if (root.kind != Kind::Object) { out = std::monostate{}; return Status::Ok(); }
            std::string ks = "[";
            for (std::size_t i = 0; i < root.obj.size(); ++i) {
                if (i > 0) ks += ",";
                ks += json::quote(root.obj[i].first);
            }
            ks += "]";
            out = std::move(ks);
            return Status::Ok();
        }
        // json_extract(doc, '$.a.b[0]')
        if (args.size() != 2U || is_null_val(args[1])) { out = std::monostate{}; return Status::Ok(); }
        json::Path path;
        const auto parsed = json::parse_path(to_sql_string(args[1]), path);
        if (!parsed.ok()) return parsed;
        const auto found = json::find(root, path);
        if (!json::one_value(path)) return error(UGARIT_ERR_INVALID_ARG, "JSON_EXTRACT needs a path to one value. JSON_QUERY takes one with *");
        out = json::to_value(found.empty() ? nullptr : found.front());
        return Status::Ok();
    }
    handled = false;
    return Status::Ok();
}

bool decimal_column(const Expr &expr, const std::vector<CombinedCol> &cols, std::uint8_t &scale) {
    std::size_t index = 0;
    if (expr.kind != Expr::Kind::ColumnRef ||
        !resolve_combined_column(cols, expr.qualifier, expr.column, index).ok() ||
        cols[index].ext_def.logical_type != sql::LogicalType::Decimal) {
        return false;
    }
    scale = cols[index].ext_def.scale;
    return true;
}

// Whether the value is DECIMAL: a column, or arithmetic with a column.
bool decimal_result(const Expr &expr, const std::vector<CombinedCol> &cols, std::uint8_t &scale) {
    if (expr.kind != Expr::Kind::Binary) return decimal_column(expr, cols, scale);
    const auto op = expr.binary_op;
    return (op == BinaryOp::Add || op == BinaryOp::Sub || op == BinaryOp::Mul || op == BinaryOp::Div) &&
           (decimal_column(*expr.lhs, cols, scale) || decimal_column(*expr.rhs, cols, scale));
}

// Whether the value is XML or JSON. column says it of a column.
bool is_document(sql::LogicalType type, const Expr &expr, const std::function<bool(const Expr &)> &column) {
    const auto any = [&](const auto &list) { return std::any_of(list.begin(), list.end(), [&](const auto &one) { return one && is_document(type, *one, column); }); };
    switch (expr.kind) {
    case Expr::Kind::ColumnRef: return column(expr);
    case Expr::Kind::Case:
        return (expr.third && is_document(type, *expr.third, column)) ||
               std::any_of(expr.when_clauses.begin(), expr.when_clauses.end(), [&](const auto &branch) { return is_document(type, *branch.then_expr, column); });
    case Expr::Kind::ScalarSubquery: {
        const auto &items = expr.subquery->items;
        return items.size() == 1U && items[0].expr && is_document(type, *items[0].expr, [](const Expr &) { return false; });
    }
    case Expr::Kind::FuncCall:
    case Expr::Kind::WindowCall: {
        const auto &name = expr.func_name;
        const bool keeps = name == "coalesce" || name == "ifnull" || name == "nvl" || name == "nullif" || name == "min" || name == "max" || name == "lag" || name == "lead" ||
                           name == "first_value" || name == "last_value";
        return keeps ? any(expr.args) : type == sql::LogicalType::Xml ? xml::gives_xml(name) : json::gives_json(name);
    }
    default: return false;
    }
}

bool is_document(sql::LogicalType type, const EvalScope &scope, const Expr &expr) {
    return is_document(type, expr, [&](const Expr &name) {
        for (const auto *level = &scope; level != nullptr; level = level->outer) {
            std::size_t column = 0;
            if (level->cols != nullptr && resolve_combined_column(*level->cols, name.qualifier, name.column, column).ok()) {
                return (*level->cols)[column].ext_def.logical_type == type;
            }
        }
        return false;
    });
}
bool is_xml(const EvalScope &scope, const Expr &expr) { return is_document(sql::LogicalType::Xml, scope, expr); }
bool is_json(const EvalScope &scope, const Expr &expr) { return is_document(sql::LogicalType::Json, scope, expr); }

// What a value is inside a JSON document
json::Content json_content(const EvalScope &scope, const Expr &expr) {
    std::uint8_t scale = 0;
    if (is_json(scope, expr)) return json::Content::Json;
    const bool one = expr.kind == Expr::Kind::FuncCall && expr.args.size() == 1U && (expr.func_name == "sum" || expr.func_name == "min" || expr.func_name == "max");
    if (one && scope.cols != nullptr && decimal_result(*expr.args[0], *scope.cols, scale)) return json::Content::Number;
    if (scope.cols != nullptr && decimal_result(expr, *scope.cols, scale)) return json::Content::Number;
    if (scope.cols != nullptr && infer_expr_type(&expr, *scope.cols) == ColumnType::BLOB) return json::Content::Binary;
    return json::Content::Plain;
}

// The same for a column of a result, which can also be SUM, MIN or MAX of DECIMAL values.
sql::ColumnExtDef result_ext(const Expr &expr, const std::vector<CombinedCol> &cols) {
    sql::ColumnExtDef ext;
    std::uint8_t scale = 0;
    const bool keeps = (expr.kind == Expr::Kind::FuncCall || expr.kind == Expr::Kind::WindowCall) &&
                       expr.args.size() == (expr.func_name == "percentile_disc" ? 2U : 1U) &&
                       (expr.func_name == "percentile_disc" || expr.func_name == "sum" || expr.func_name == "min" || expr.func_name == "max" ||
                        expr.func_name == "first_value" || expr.func_name == "last_value");
    if (decimal_result(keeps ? *expr.args.front() : expr, cols, scale)) {
        ext.logical_type = sql::LogicalType::Decimal;
        ext.precision = 18U;
        ext.scale = scale;
    } else if (const EvalScope scope{&cols, nullptr, nullptr, nullptr, nullptr}; is_xml(scope, expr)) {
        ext.logical_type = sql::LogicalType::Xml;
    } else if (is_json({&cols, nullptr, nullptr, nullptr, nullptr}, expr)) {
        ext.logical_type = sql::LogicalType::Json;
    } else if (std::size_t column = 0; keeps && expr.func_name != "sum" && expr.args.front()->kind == Expr::Kind::ColumnRef &&
               resolve_combined_column(cols, expr.args.front()->qualifier, expr.args.front()->column, column).ok()) {
        const auto type = cols[column].ext_def.logical_type;
        if (type == sql::LogicalType::Date || type == sql::LogicalType::Timestamp) ext.logical_type = type;
    }
    return ext;
}

// DECIMAL is kept as text, which sorts 10 before 9. Turns a value of ORDER BY into a number.
void decimal_sort_key(Value &key, const Expr &expr, const std::vector<CombinedCol> &out_cols, const std::vector<CombinedCol> *from_cols) {
    if (is_null_val(key)) return;
    sql::ColumnExtDef ext;
    std::size_t index = 0;
    const auto *ordinal = expr.kind == Expr::Kind::Literal ? std::get_if<std::int64_t>(&expr.literal.value) : nullptr;
    if (ordinal) {
        ext = out_cols[static_cast<std::size_t>(*ordinal - 1)].ext_def;
    } else if (expr.kind == Expr::Kind::ColumnRef && resolve_combined_column(out_cols, expr.qualifier, expr.column, index).ok()) {
        ext = out_cols[index].ext_def;
    } else {
        ext = result_ext(expr, out_cols);
        if (ext.logical_type != sql::LogicalType::Decimal && from_cols) ext = result_ext(expr, *from_cols);
    }
    if (ext.logical_type != sql::LogicalType::Decimal) return;
    sql_meta::i128 number = 0;
    double wide = 0.0;
    if (sql_meta::parse_decimal(key, 18U, ext.scale, number).ok()) key = static_cast<std::int64_t>(number);
    else if (to_double(key, wide).ok()) key = wide * static_cast<double>(sql_meta::pow10_i128(ext.scale));
}

// Runs a subquery of an expression, or takes its result for an earlier row if that
// did not depend on the row.
Status run_subquery(QueryContext &qctx, const EvalScope &scope, const std::shared_ptr<Select> &query, std::size_t depth,
                    std::optional<std::size_t> cap, std::shared_ptr<const SubqueryResult> &out) {
    if (qctx.subqueries != nullptr) {
        const auto known = qctx.subqueries->find(query.get());
        if (known != qctx.subqueries->end() && known->second->calls == changing_calls) {
            out = known->second;
            return Status::Ok();
        }
    }
    std::vector<bool> used;
    for (const auto *cur = &scope; cur != nullptr; cur = cur->outer) used.push_back(std::exchange(cur->used, false));
    auto result = std::make_shared<SubqueryResult>();
    result->calls = changing_calls;
    {
        const MemoryScope memory;
        QueryResult rows;
        std::vector<sql::ColumnExtDef> types;
        const auto status = execute_select_internal(qctx, *query, &scope, depth + 1U, rows, &types, cap);
        if (!status.ok()) return status;
        if (!types.empty()) result->type = types[0].logical_type;
        result->columns = rows.columns.size();
        result->rows = std::move(rows.rows);
    }
    bool depends = false, same_row = true;
    std::size_t i = 0;
    for (const auto *cur = &scope; cur != nullptr; cur = cur->outer, ++i) {
        same_row = same_row && cur != qctx.fixed;
        depends = depends || (same_row && cur->used);
        cur->used = cur->used || used[i];
    }
    const auto bytes = 2U * rows_bytes(result->rows);
    if (qctx.subqueries != nullptr && !depends && result->calls == changing_calls && !plan_only() && !statement_limits.tight(bytes)) {
        result->query = query;
        unsigned kinds = 0;
        for (const auto &row : result->rows) {
            if (row.size() != 1U || is_null_val(row[0])) result->has_null = true;
            else kinds |= 1U << row[0].index();
        }
        const auto exact = (1U << Value{std::int64_t{0}}.index()) | (1U << Value{false}.index()) | (1U << Value{std::string{}}.index());
        if (std::has_single_bit(kinds) && (kinds & exact) != 0U) {
            result->kind = static_cast<std::size_t>(std::countr_zero(kinds));
            for (const auto &row : result->rows) {
                if (!is_null_val(row[0])) result->keys.insert(value_key(row[0]));
            }
        }
        const auto status = result->held.add(bytes);
        if (!status.ok()) return status;
        (*qctx.subqueries)[query.get()] = result;
    }
    out = std::move(result);
    return Status::Ok();
}

Status eval_expr(QueryContext &qctx, const EvalScope &scope, const Expr &expr, std::size_t depth, Value &out);

// PREDICT
#if defined(__GNUC__)
[[gnu::noinline]]
#endif
Status eval_predict(QueryContext &qctx, const EvalScope &scope, const Expr &expr, std::size_t depth, Value &out) {
    const auto *name = expr.args.size() > models::first_input ? std::get_if<std::string>(&expr.args[0]->literal.value) : nullptr;
    if (name == nullptr) return error(UGARIT_ERR_INVALID_ARG, "PREDICT needs a model and values");
    OpenModels::One *model = nullptr;
    {
        const std::lock_guard lock(qctx.models->mu);
        auto known = qctx.models->known.find(*name);
        if (known == qctx.models->known.end()) {
            OpenModels::One one;
            const auto status = SqlAccess::open_model(qctx.db, qctx.tx, *name, qctx.caller_user, qctx.caller_is_admin, one.entry, one.model);
            if (!status.ok()) return status;
            known = qctx.models->known.emplace(*name, std::move(one)).first;
        }
        model = &known->second;
    }
    std::vector<Value> inputs(expr.args.size() - models::first_input);
    for (std::size_t i = 0; i < inputs.size(); ++i) {
        const auto status = eval_expr(qctx, scope, *expr.args[models::first_input + i], depth, inputs[i]);
        if (!status.ok()) return status;
    }
    return models::predict(model->entry, *model->model, expr, inputs, out);
}

#if defined(__GNUC__)
[[gnu::noinline]]
#endif
Status eval_xml(QueryContext &qctx, const EvalScope &scope, const Expr &expr, std::size_t depth, Value &out) {
    std::vector<Value> args(expr.args.size());
    std::vector<std::string> texts;
    std::vector<bool> known;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const auto &arg = *expr.args[i];
        const auto status = eval_expr(qctx, scope, arg, depth, args[i]);
        if (!status.ok()) return status;
        texts.push_back(to_sql_string(args[i]));
        known.push_back(is_xml(scope, arg));
        if (arg.kind == Expr::Kind::ScalarSubquery && !known.back() && !is_null_val(args[i])) {
            const auto &item = arg.subquery->items.size() == 1U ? arg.subquery->items[0].expr : nullptr;
            if (item && item->kind == Expr::Kind::ColumnRef) { // Only the result tells its type.
                std::shared_ptr<const SubqueryResult> found;
                const auto again = run_subquery(qctx, scope, arg.subquery, depth, 1U, found);
                if (!again.ok()) return again;
                known.back() = found->type == sql::LogicalType::Xml;
            }
        }
    }
    return xml::call(expr.func_name, args, texts, known, out);
}

#if defined(__GNUC__)
[[gnu::noinline]]
#endif
Status eval_json(QueryContext &qctx, const EvalScope &scope, const Expr &expr, std::size_t depth, Value &out) {
    std::vector<Value> args(expr.args.size());
    std::vector<json::Content> contents;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const auto &arg = *expr.args[i];
        const auto status = eval_expr(qctx, scope, arg, depth, args[i]);
        if (!status.ok()) return status;
        contents.push_back(json_content(scope, arg));
        if (arg.kind == Expr::Kind::ScalarSubquery && !is_null_val(args[i])) {
            std::shared_ptr<const SubqueryResult> found; // Only the result tells its type.
            const auto again = run_subquery(qctx, scope, arg.subquery, depth, 1U, found);
            if (!again.ok()) return again;
            if (found->type == sql::LogicalType::Json) contents.back() = json::Content::Json;
            else if (found->type == sql::LogicalType::Decimal) contents.back() = json::Content::Number;
        }
    }
    return json::call(expr.func_name, args, contents, out);
}

Status eval_expr(QueryContext &qctx,
                 const EvalScope &scope,
                 const Expr &expr,
                 std::size_t depth,
                 Value &out) {
    const RecursionScope recursion(evaluation_depth, max_evaluation_depth);
    if (!recursion.within_limit()) return error(UGARIT_ERR_LIMIT_EXCEEDED, "Expression evaluation depth exceeded");
    if (auto limit = statement_limits.check(); !limit.ok()) return limit;
    if (scope.agg_values) {
        const auto it = scope.agg_values->find(&expr);
        if (it != scope.agg_values->end()) {
            out = it->second;
            return Status::Ok();
        }
    }
    if (scope.win_values) {
        const auto it = scope.win_values->find(&expr);
        if (it != scope.win_values->end()) {
            out = it->second;
            return Status::Ok();
        }
    }
    switch (expr.kind) {
    case Expr::Kind::Literal:
        out = expr.literal.value;
        return Status::Ok();
    case Expr::Kind::ColumnRef: {
        for (const EvalScope *cur = &scope; cur != nullptr; cur = cur->outer) {
            if (!cur->cols || !cur->row) continue;
            std::size_t idx = 0;
            auto st = resolve_combined_column(*cur->cols, expr.qualifier, expr.column, idx);
            if (st.ok()) {
                cur->used = true;
                out = (*cur->row)[idx];
                return Status::Ok();
            }
            if (st.code != UGARIT_ERR_NOT_FOUND) return st;
        }
        return error(UGARIT_ERR_NOT_FOUND, "Unknown column " + expr.column.text);
    }
    case Expr::Kind::Unary: {
        Value v;
        auto st = eval_expr(qctx, scope, *expr.lhs, depth, v);
        if (!st.ok()) return st;
        if (expr.unary_op == UnaryOp::IsNull) { out = is_null_val(v); return Status::Ok(); }
        if (expr.unary_op == UnaryOp::IsNotNull) { out = !is_null_val(v); return Status::Ok(); }
        if (is_null_val(v)) { out = std::monostate{}; return Status::Ok(); }
        if (expr.unary_op == UnaryOp::Not) {
            bool b = false;
            st = to_bool(v, b);
            if (!st.ok()) return st;
            out = !b;
            return Status::Ok();
        }
        if (expr.unary_op == UnaryOp::Plus) {
            if (std::holds_alternative<std::int64_t>(v) || std::holds_alternative<double>(v)) {
                out = v;
                return Status::Ok();
            }
            return error(UGARIT_ERR_INVALID_ARG, "Unary + requires numeric operand");
        }
        if (const auto *iv = std::get_if<std::int64_t>(&v)) {
            if (*iv == std::numeric_limits<std::int64_t>::min()) {
                return error(UGARIT_ERR_INVALID_ARG, "Integer negation overflow");
            }
            out = -(*iv);
            return Status::Ok();
        }
        if (const auto *dv = std::get_if<double>(&v)) {
            out = -(*dv);
            return Status::Ok();
        }
        return error(UGARIT_ERR_INVALID_ARG, "Unary - requires numeric operand");
    }
    case Expr::Kind::Binary: {
        if (expr.binary_op == BinaryOp::And || expr.binary_op == BinaryOp::Or) {
            Value lv;
            auto st = eval_expr(qctx, scope, *expr.lhs, depth, lv);
            if (!st.ok()) return st;
            bool lb = false;
            const bool l_null = is_null_val(lv);
            if (!l_null) {
                st = to_bool(lv, lb);
                if (!st.ok()) return st;
                if (expr.binary_op == BinaryOp::And && !lb) { out = false; return Status::Ok(); }
                if (expr.binary_op == BinaryOp::Or && lb) { out = true; return Status::Ok(); }
            }
            Value rv;
            st = eval_expr(qctx, scope, *expr.rhs, depth, rv);
            if (!st.ok()) return st;
            if (is_null_val(rv)) { out = std::monostate{}; return Status::Ok(); }
            bool rb = false;
            st = to_bool(rv, rb);
            if (!st.ok()) return st;
            if (expr.binary_op == BinaryOp::And) out = (!rb) ? Value{false} : (l_null ? Value{std::monostate{}} : Value{true});
            else out = rb ? Value{true} : (l_null ? Value{std::monostate{}} : Value{false});
            return Status::Ok();
        }

        Value lv, rv;
        auto st = eval_expr(qctx, scope, *expr.lhs, depth, lv);
        if (!st.ok()) return st;
        st = eval_expr(qctx, scope, *expr.rhs, depth, rv);
        if (!st.ok()) return st;
        if (is_null_val(lv) || is_null_val(rv)) { out = std::monostate{}; return Status::Ok(); }

        if (expr.binary_op == BinaryOp::Concat) {
            std::string res;
            st = text::concat(to_sql_string(lv), to_sql_string(rv), res);
            if (st.ok()) out = std::move(res);
            return st;
        }
        // Check if either operand is a DECIMAL column for exact scaled arithmetic/comparison
        std::uint8_t ds = 2U;
        if (scope.cols && (decimal_column(*expr.lhs, *scope.cols, ds) || decimal_column(*expr.rhs, *scope.cols, ds))) {
            sql_meta::i128 da = 0, db = 0;
            if (sql_meta::parse_decimal(lv, 18U, ds, da).ok() &&
                sql_meta::parse_decimal(rv, 18U, ds, db).ok()) {
                if (expr.binary_op == BinaryOp::Add) { out = sql_meta::format_decimal(da + db, ds); return Status::Ok(); }
                if (expr.binary_op == BinaryOp::Sub) { out = sql_meta::format_decimal(da - db, ds); return Status::Ok(); }
                if (expr.binary_op == BinaryOp::Mul) { out = sql_meta::format_decimal((da * db) / sql_meta::pow10_i128(ds), ds); return Status::Ok(); }
                if (expr.binary_op == BinaryOp::Div) {
                    if (db == 0) return error(UGARIT_ERR_INVALID_ARG, "Division by zero");
                    out = sql_meta::format_decimal((da * sql_meta::pow10_i128(ds)) / db, ds);
                    return Status::Ok();
                }
                if (expr.binary_op == BinaryOp::Eq) { out = (da == db); return Status::Ok(); }
                if (expr.binary_op == BinaryOp::Ne) { out = (da != db); return Status::Ok(); }
                if (expr.binary_op == BinaryOp::Lt) { out = (da < db); return Status::Ok(); }
                if (expr.binary_op == BinaryOp::Le) { out = (da <= db); return Status::Ok(); }
                if (expr.binary_op == BinaryOp::Gt) { out = (da > db); return Status::Ok(); }
                if (expr.binary_op == BinaryOp::Ge) { out = (da >= db); return Status::Ok(); }
            }
        }
        if (expr.binary_op == BinaryOp::Add || expr.binary_op == BinaryOp::Sub ||
            expr.binary_op == BinaryOp::Mul || expr.binary_op == BinaryOp::Div ||
            expr.binary_op == BinaryOp::Mod) {
            if (std::holds_alternative<std::int64_t>(lv) && std::holds_alternative<std::int64_t>(rv)) {
                const auto a = std::get<std::int64_t>(lv);
                const auto b = std::get<std::int64_t>(rv);
                if (b == 0 && expr.binary_op == BinaryOp::Div) return error(UGARIT_ERR_INVALID_ARG, "Division by zero");
                if (b == 0 && expr.binary_op == BinaryOp::Mod) return error(UGARIT_ERR_INVALID_ARG, "Modulo by zero");
                std::int64_t exact = 0;
                bool fits = false;
                switch (expr.binary_op) {
                case BinaryOp::Add: fits = framework::checked_add(a, b, exact); break;
                case BinaryOp::Sub: fits = framework::checked_sub(a, b, exact); break;
                case BinaryOp::Mul: fits = framework::checked_mul(a, b, exact); break;
                case BinaryOp::Div: fits = framework::checked_div(a, b, exact); break;
                default: fits = framework::checked_mod(a, b, exact); break;
                }
                if (!fits) return error(UGARIT_ERR_INVALID_ARG, "BIGINT overflow in arithmetic");
                out = exact;
                return Status::Ok();
            }
            double da = 0.0, db = 0.0;
            st = to_double(lv, da);
            if (!st.ok()) return st;
            st = to_double(rv, db);
            if (!st.ok()) return st;
            switch (expr.binary_op) {
            case BinaryOp::Add: out = da + db; return Status::Ok();
            case BinaryOp::Sub: out = da - db; return Status::Ok();
            case BinaryOp::Mul: out = da * db; return Status::Ok();
            case BinaryOp::Div:
                if (db == 0.0) return error(UGARIT_ERR_INVALID_ARG, "Division by zero");
                out = da / db;
                return Status::Ok();
            case BinaryOp::Mod:
                if (db == 0.0) return error(UGARIT_ERR_INVALID_ARG, "Modulo by zero");
                out = std::fmod(da, db);
                return Status::Ok();
            default: break;
            }
        }
        const int cmp = compare_values(lv, rv, st);
        if (!st.ok()) return st;
        switch (expr.binary_op) {
        case BinaryOp::Eq: out = (cmp == 0); return Status::Ok();
        case BinaryOp::Ne: out = (cmp != 0); return Status::Ok();
        case BinaryOp::Lt: out = (cmp < 0); return Status::Ok();
        case BinaryOp::Le: out = (cmp <= 0); return Status::Ok();
        case BinaryOp::Gt: out = (cmp > 0); return Status::Ok();
        case BinaryOp::Ge: out = (cmp >= 0); return Status::Ok();
        default: break;
        }
        return Status::Ok();
    }
    case Expr::Kind::Like: {
        Value lv, rv;
        auto st = eval_expr(qctx, scope, *expr.lhs, depth, lv);
        if (!st.ok()) return st;
        st = eval_expr(qctx, scope, *expr.rhs, depth, rv);
        if (!st.ok()) return st;
        if (is_null_val(lv) || is_null_val(rv)) { out = std::monostate{}; return Status::Ok(); }
        const bool m = text::like(to_sql_string(lv), to_sql_string(rv));
        out = expr.negated ? !m : m;
        return Status::Ok();
    }
    case Expr::Kind::Between: {
        Value v, lo, hi;
        auto st = eval_expr(qctx, scope, *expr.lhs, depth, v);
        if (!st.ok()) return st;
        st = eval_expr(qctx, scope, *expr.rhs, depth, lo);
        if (!st.ok()) return st;
        st = eval_expr(qctx, scope, *expr.third, depth, hi);
        if (!st.ok()) return st;
        if (is_null_val(v) || is_null_val(lo) || is_null_val(hi)) {
            out = std::monostate{};
            return Status::Ok();
        }
        const int c1 = compare_values(v, lo, st);
        if (!st.ok()) return st;
        const int c2 = compare_values(v, hi, st);
        if (!st.ok()) return st;
        const bool inside = (c1 >= 0 && c2 <= 0);
        out = expr.negated ? !inside : inside;
        return Status::Ok();
    }
    case Expr::Kind::InList: {
        Value lv;
        auto st = eval_expr(qctx, scope, *expr.lhs, depth, lv);
        if (!st.ok()) return st;
        if (is_null_val(lv)) { out = std::monostate{}; return Status::Ok(); }
        bool saw_null = false;
        for (const auto &a : expr.args) {
            Value av;
            st = eval_expr(qctx, scope, *a, depth, av);
            if (!st.ok()) return st;
            if (is_null_val(av)) { saw_null = true; continue; }
            if (compare_values(lv, av, st) == 0) {
                if (!st.ok()) return st;
                out = expr.negated ? false : true;
                return Status::Ok();
            }
            if (!st.ok()) return st;
        }
        if (saw_null) { out = std::monostate{}; return Status::Ok(); }
        out = expr.negated ? true : false;
        return Status::Ok();
    }
    case Expr::Kind::InSubquery: {
        Value lv;
        auto st = eval_expr(qctx, scope, *expr.lhs, depth, lv);
        if (!st.ok()) return st;
        std::shared_ptr<const SubqueryResult> found;
        st = run_subquery(qctx, scope, expr.subquery, depth, std::nullopt, found);
        if (!st.ok()) return st;
        const auto &sub_res = *found;
        if (sub_res.columns != 1U) {
            return error(UGARIT_ERR_INVALID_ARG, "IN subquery must return exactly 1 column");
        }
        if (is_null_val(lv)) {
            out = sub_res.rows.empty() ? Value{expr.negated} : Value{std::monostate{}};
            return Status::Ok();
        }
        if (sub_res.kind == lv.index()) {
            if (sub_res.keys.contains(value_key(lv))) out = !expr.negated;
            else out = sub_res.has_null ? Value{std::monostate{}} : Value{expr.negated};
            return Status::Ok();
        }
        bool saw_null = false;
        for (const auto &r : sub_res.rows) {
            if (is_null_val(r[0])) { saw_null = true; continue; }
            if (compare_values(lv, r[0], st) == 0) {
                if (!st.ok()) return st;
                out = expr.negated ? false : true;
                return Status::Ok();
            }
            if (!st.ok()) return st;
        }
        if (saw_null) { out = std::monostate{}; return Status::Ok(); }
        out = expr.negated ? true : false;
        return Status::Ok();
    }
    case Expr::Kind::Exists: {
        std::shared_ptr<const SubqueryResult> found;
        const auto st = run_subquery(qctx, scope, expr.subquery, depth, 1U, found);
        if (!st.ok()) return st;
        out = !found->rows.empty();
        return Status::Ok();
    }
    case Expr::Kind::ScalarSubquery: {
        std::shared_ptr<const SubqueryResult> found;
        const auto st = run_subquery(qctx, scope, expr.subquery, depth, 2U, found);
        if (!st.ok()) return st;
        const auto &sub_res = *found;
        if (sub_res.columns != 1U) {
            return error(UGARIT_ERR_INVALID_ARG, "Scalar subquery must return exactly 1 column");
        }
        if (sub_res.rows.empty()) { out = std::monostate{}; return Status::Ok(); }
        if (sub_res.rows.size() > 1U) {
            return error(UGARIT_ERR_INVALID_ARG, "Scalar subquery returned more than one row");
        }
        out = sub_res.rows[0][0];
        return Status::Ok();
    }
    case Expr::Kind::Case: {
        if (expr.lhs) {
            Value base;
            auto st = eval_expr(qctx, scope, *expr.lhs, depth, base);
            if (!st.ok()) return st;
            if (!is_null_val(base)) {
                for (const auto &cw : expr.when_clauses) {
                    Value wv;
                    st = eval_expr(qctx, scope, *cw.when_expr, depth, wv);
                    if (!st.ok()) return st;
                    if (!is_null_val(wv) && compare_values(base, wv, st) == 0 && st.ok()) {
                        return eval_expr(qctx, scope, *cw.then_expr, depth, out);
                    }
                    if (!st.ok()) return st;
                }
            }
        } else {
            for (const auto &cw : expr.when_clauses) {
                Value wv;
                auto st = eval_expr(qctx, scope, *cw.when_expr, depth, wv);
                if (!st.ok()) return st;
                bool b = false;
                if (!is_null_val(wv) && to_bool(wv, b).ok() && b) {
                    return eval_expr(qctx, scope, *cw.then_expr, depth, out);
                }
            }
        }
        if (expr.third) return eval_expr(qctx, scope, *expr.third, depth, out);
        out = std::monostate{};
        return Status::Ok();
    }
    case Expr::Kind::Cast: {
        Value v;
        auto st = eval_expr(qctx, scope, *expr.lhs, depth, v);
        if (!st.ok()) return st;
        if (is_null_val(v)) { out = std::monostate{}; return Status::Ok(); }
        switch (expr.cast_type) {
        case ColumnType::INT64: {
            std::int64_t iv = 0;
            const auto *digits = std::get_if<std::string>(&v);
            if (const auto point = digits == nullptr ? std::string::npos : digits->find('.'); point != std::string::npos && point > 0U && point + 1U < digits->size() &&
                digits->find_first_not_of("0123456789", point + 1U) == std::string::npos) { // A DECIMAL is rounded.
                st = to_int64(digits->substr(0U, point), iv);
                if (st.ok() && (*digits)[point + 1U] >= '5') st = add_one(iv, digits->starts_with('-'));
            } else st = to_int64(v, iv); if (!st.ok()) return st;
            out = iv;
            return Status::Ok();
        }
        case ColumnType::DOUBLE: { double dv = 0; st = to_double(v, dv); if (!st.ok()) return st; out = dv; return Status::Ok(); }
        case ColumnType::TEXT: {
            auto value = to_sql_string(v);
            if (!framework::text::valid_utf8(value)) return error(UGARIT_ERR_INVALID_ARG, "The binary value is not UTF-8 text. Use hex() to show it");
            out = std::move(value);
            return Status::Ok();
        }
        case ColumnType::BOOL: { bool bv = false; st = to_bool(v, bv); if (!st.ok()) return st; out = bv; return Status::Ok(); }
        case ColumnType::BLOB: out = to_sql_string(v); return Status::Ok();
        }
        return Status::Ok();
    }
    case Expr::Kind::FuncCall: {
        if (expr.func_name.starts_with('x') && xml::is_function(expr.func_name)) return eval_xml(qctx, scope, expr, depth, out);
        if (expr.func_name.starts_with("json_") && json::is_function(expr.func_name)) return eval_json(qctx, scope, expr, depth, out);
        if (expr.func_name == "predict") return eval_predict(qctx, scope, expr, depth, out);
        std::vector<Value> fargs;
        fargs.reserve(expr.args.size());
        for (const auto &a : expr.args) {
            Value av;
            auto st = eval_expr(qctx, scope, *a, depth, av);
            if (!st.ok()) return st;
            fargs.push_back(std::move(av));
        }
        if (fargs.size() == 2U && (expr.func_name == "text_match" || expr.func_name == "text_rank")) {
            // The index of the column knows its language.
            const auto language = text_language(scope, *expr.args[0]);
            if (!language.empty()) fargs.emplace_back(language);
        }
        bool handled = false;
        auto st = eval_builtin_scalar(qctx, expr.func_name, fargs, handled, out);
        if (!st.ok()) return st;
        if (handled) return Status::Ok();
        QueryResult fn_out;
        ++changing_calls;
        st = qctx.call_scalar_fn(expr.func_name, fargs, fn_out);
        if (!st.ok()) return st;
        if (fn_out.rows.empty() || fn_out.rows[0].empty()) out = std::monostate{};
        else out = fn_out.rows[0][0];
        return Status::Ok();
    }
    case Expr::Kind::WindowCall:
        return error(UGARIT_ERR_INVALID_ARG, "Window function is not allowed in this clause");
    }
    return Status::Ok();
}

// The row policies and masks of one table, as they apply to the caller.
struct RowSecurity {
    bool hidden = false; // The table has policies, but none for this caller
    std::vector<std::shared_ptr<Expr>> policies;
    std::vector<std::pair<std::size_t, Value>> masks;

    bool filters() const { return hidden || !policies.empty(); }
    bool masked(std::size_t column) const {
        return std::any_of(masks.begin(), masks.end(), [&](const auto &mask) { return mask.first == column; });
    }
    void mask(std::vector<Value> &row) const {
        for (const auto &[column, value] : masks) {
            if (!is_null_val(row[column])) row[column] = value;
        }
    }
};

Status load_row_security(QueryContext &qctx, const TableSchema &table, RowSecurity &out) {
    if (qctx.caller_is_admin) return Status::Ok();
    std::unordered_set<std::string> roles;
    std::vector<MvccRow> entries;
    if (!qctx.caller_user.empty()) {
        const std::string prefix = "__sys/auth/members/" + std::string(qctx.caller_user) + "/";
        auto st = qctx.store.scan_prefix(qctx.tx, prefix, &entries);
        if (!st.ok()) return st;
        for (const auto &entry : entries) roles.insert(entry.key.substr(prefix.size()));
    }
    const auto policy_prefix = sql_meta::rls_prefix(table.name);
    auto st = qctx.store.scan_prefix(qctx.tx, policy_prefix, &entries);
    if (!st.ok()) return st;
    for (const auto &entry : entries) {
        sql_meta::StoredPolicy policy;
        st = sql_meta::decode_rls_policy(entry.value, table.name, entry.key.substr(policy_prefix.size()), policy);
        if (!st.ok()) return st;
        if (!policy.role.empty() && !roles.contains(policy.role)) continue;
        sql::Statement statement;
        st = sql::parse("SELECT " + policy.using_sql, statement);
        if (!st.ok()) return st;
        const auto *select = std::get_if<sql::Select>(&statement);
        if (!select || select->items.size() != 1U || !select->items[0].expr) {
            return error(UGARIT_ERR_CORRUPTION, "Invalid row policy " + policy.name + " on " + table.name);
        }
        out.policies.push_back(select->items[0].expr);
    }
    out.hidden = !entries.empty() && out.policies.empty();

    const auto mask_prefix = sql_meta::mask_prefix(table.name);
    st = qctx.store.scan_prefix(qctx.tx, mask_prefix, &entries);
    if (!st.ok()) return st;
    for (const auto &entry : entries) {
        sql_meta::StoredMaskingPolicy policy;
        st = sql_meta::decode_mask_policy(entry.value, table.name, entry.key.substr(mask_prefix.size()), policy);
        if (!st.ok()) return st;
        if (!policy.exempt_role.empty() && roles.contains(policy.exempt_role)) continue;
        for (std::size_t i = 0; i < table.columns.size(); ++i) {
            if (table.columns[i].name == policy.column) out.masks.emplace_back(i, policy.mask_value.value);
        }
    }
    return Status::Ok();
}

// A query keeps the names it defines out of the policies and views it uses.
const CteEnv no_ctes;

QueryContext without_ctes(const QueryContext &qctx) {
    return {qctx.db, qctx.store, qctx.catalog, qctx.tx, qctx.caller_user, qctx.caller_is_admin, qctx.result_budget,
            no_ctes, qctx.get_storage_kind, qctx.call_scalar_fn, qctx.subqueries, nullptr, qctx.type_of_call, qctx.models};
}

Status row_visible(QueryContext &qctx, const RowSecurity &security, const std::vector<CombinedCol> &cols,
                   const std::vector<Value> &row, std::size_t depth, bool &visible) {
    visible = !security.hidden;
    if (!visible || security.policies.empty()) return Status::Ok();
    auto policy_ctx = without_ctes(qctx);
    const EvalScope scope{&cols, &row, nullptr, nullptr, nullptr};
    for (const auto &policy : security.policies) {
        Value value;
        const auto st = eval_expr(policy_ctx, scope, *policy, depth, value);
        if (!st.ok()) return st;
        bool allowed = false;
        visible = !is_null_val(value) && to_bool(value, allowed).ok() && allowed;
        if (!visible) return Status::Ok();
    }
    return Status::Ok();
}

// Leaves the rows about objects on which the caller holds a privilege.
Status hide_catalog_rows(QueryContext &qctx, TableSource &src) {
    if (qctx.caller_is_admin) return Status::Ok();
    const auto view = std::string_view(src.table_name).substr(std::string_view("information_schema.").size());
    if (view == "schemata" || governance::view_columns(view)) return Status::Ok();
    SqlAccess::Visible visible;
    const auto st = SqlAccess::visible_objects(qctx.db, qctx.tx, qctx.caller_user, visible);
    if (!st.ok()) return st;
    std::erase_if(src.rows, [&](const std::vector<Value> &row) {
        const auto in = [&](std::size_t column, const SqlAccess::NameSet &names) {
            return names.contains(std::get<std::string>(row[column]));
        };
        if (view == "routines") return !(in(0, visible.routines) || (!is_null_val(row[2]) && in(2, visible.routines)));
        if (view == "sequences") return !in(0, visible.sequences);
        if (view == "triggers") return !in(1, visible.tables);
        if (view == "property_graphs") return !in(0, visible.graphs);
        if (view == "foreign_servers") return !in(0, visible.servers);
        if (view == "streams") return !in(0, visible.streams);
        if (view == "pipes" || view == "jobs") return true; // Only administrators
        if (view == "prepared_transactions") return std::get<std::string>(row[1]) != qctx.caller_user;
        if (view == "models") return !in(0, visible.models);
        if (view == "continuous_views" && !in(1, visible.tables)) return true;
        if (view == "object_dependencies") {
            const auto &kind = std::get<std::string>(row[0]);
            if (kind == "PROPERTY_GRAPH") return !in(1, visible.graphs);
            return !in(2, visible.tables) || (kind != "TRIGGER" && !in(1, visible.tables));
        }
        // Numbers about the values of a column that the caller cannot read
        const auto column = view == "table_statistics" ? 2U : view == "column_storage" ? 1U : 0U;
        if (column != 0U && !is_null_val(row[column]) && visible.hidden_columns.contains(std::get<std::string>(row[0]) + '.' + std::get<std::string>(row[column]))) return true;
        if (view == "key_column_usage" && !is_null_val(row[5]) && !in(5, visible.tables)) return true;
        return !in(0, visible.tables);
    });
    return Status::Ok();
}

Status load_information_schema(QueryContext &qctx, const sql::Name &tname, const std::optional<sql::Name> &alias_opt,
                               TableSource &src);

struct ForeignSource {
    foreign::Server server;
    foreign::Table table;
    bool in_subquery = false;
};

// The foreign tables that a statement read. A subquery that runs for each row around
// it does not ask the source each time.
struct ForeignReads {
    struct Entry {
        bool again = false;
        std::shared_ptr<const RowSet> rows{};
    };
    std::map<std::string, Entry> tables{};
};
thread_local ForeignReads *foreign_reads = nullptr;

class ForeignReadsScope {
public:
    ForeignReadsScope() : outermost_(foreign_reads == nullptr) {
        if (outermost_) foreign_reads = &own_;
    }
    ~ForeignReadsScope() {
        if (outermost_) foreign_reads = nullptr;
    }
    ForeignReadsScope(const ForeignReadsScope &) = delete;
    ForeignReadsScope &operator=(const ForeignReadsScope &) = delete;

private:
    ForeignReads own_;
    bool outermost_;
};

// What is needed to read a stored table once the plan is made.
struct StoredTable {
    bool used = false; // Else the rows are in memory already
    std::shared_ptr<const ForeignSource> foreign{}; // When they are elsewhere
    sql_meta::TableExtendedMeta meta;
    RowSecurity security;
};

// A value of XMLTABLE or JSON_TABLE as its column wants it
Status to_column(const sql::TableFunction &function, std::size_t c, const std::string &table, Value &value) {
    const auto &name = function.columns[c].name;
    if (is_null_val(value)) {
        if (!function.xml[c].required) return Status::Ok();
        return error(UGARIT_ERR_INVALID_ARG, "Column " + name + " of " + table + " is NOT NULL, and a row has no value for it");
    }
    auto status = Status::Ok();
    const auto type = function.columns[c].type;
    if (type == ColumnType::TEXT) {
        if (function.types[c].logical_type != sql::LogicalType::Native) {
            Value normal;
            status = sql_meta::normalize_logical_value(function.types[c], value, normal);
            value = std::move(normal);
        } else if (!std::holds_alternative<std::string>(value)) {
            value = to_sql_string(value);
        }
    } else {
        if (auto *text = std::get_if<std::string>(&value)) {
            constexpr std::string_view spaces = " \t\r\n";
            text->erase(text->find_last_not_of(spaces) + 1U);
            text->erase(0U, std::min(text->find_first_not_of(spaces), text->size()));
        }
        std::int64_t whole = 0;
        double real = 0.0;
        bool yes = false;
        if (type == ColumnType::INT64) {
            status = to_int64(value, whole);
            value = whole;
        } else if (type == ColumnType::DOUBLE) {
            status = to_double(value, real);
            value = real;
        } else {
            status = to_bool(value, yes);
            value = yes;
        }
    }
    return status.ok() ? status : error(status.code, "Column " + name + " of " + table + ": " + status.message);
}

// args: the path of the rows, the document, and the values of DEFAULT
Status xml_rows(const sql::TableFunction &function, const std::vector<Value> &args, const RowVisitor &visit) {
    if (is_null_val(args[0]) || is_null_val(args[1])) return Status::Ok();
    xml::Path rows;
    auto status = rows.parse(function.spaces + to_sql_string(args[0]));
    std::vector<xml::Path> paths(function.xml.size());
    for (std::size_t c = 0; c < paths.size() && status.ok(); ++c) {
        if (!function.xml[c].number) status = paths[c].parse(function.spaces + function.xml[c].path);
    }
    xml::Document document;
    if (status.ok()) status = document.parse(to_sql_string(args[1]), false);
    xml::Result found;
    if (status.ok()) status = rows.run(document, 0U, found);
    if (!status.ok()) return status;
    const auto *nodes = std::get_if<xml::Nodes>(&found);
    if (nodes == nullptr) return error(UGARIT_ERR_INVALID_ARG, "The first path of XMLTABLE must find nodes, and not a number or a text");
    std::int64_t number = 0;
    bool done = false;
    for (std::size_t n = 0; n < nodes->size() && !done; ++n) {
        Row row;
        ++number;
        for (std::size_t c = 0; c < paths.size(); ++c) {
            const auto &column = function.xml[c];
            auto &value = row.emplace_back();
            if (column.number) {
                value = number;
                continue;
            }
            xml::Result here;
            status = paths[c].run(document, (*nodes)[n], here);
            if (!status.ok()) return status;
            const auto *several = std::get_if<xml::Nodes>(&here);
            const auto &name = function.columns[c].name;
            if (several != nullptr && several->empty()) {
                if (column.default_item != 0U) value = args[column.default_item];
            } else if (function.types[c].logical_type == sql::LogicalType::Xml) {
                value = xml::to_xml(document, here);
                continue;
            } else if (several != nullptr && several->size() > 1U) {
                return error(UGARIT_ERR_INVALID_ARG, "The path of column " + name + " finds more than one node. Only a column of type XML takes them");
            } else {
                value = xml::to_text(document, here);
            }
            status = to_column(function, c, "XMLTABLE", value);
            if (!status.ok()) return status;
        }
        status = visit(std::move(row), done);
        if (!status.ok()) return status;
    }
    return status;
}
// args: the document, the path of the rows, and the values of DEFAULT
Status json_rows(const sql::TableFunction &function, const std::vector<Value> &args, const RowVisitor &visit) {
    if (is_null_val(args[0]) || is_null_val(args[1])) return Status::Ok();
    json::Path rows;
    auto status = json::parse_path(to_sql_string(args[1]), rows);
    std::vector<json::Path> paths(function.xml.size());
    for (std::size_t c = 0; c < paths.size() && status.ok(); ++c) {
        if (!function.xml[c].number) status = json::parse_path(function.xml[c].path, paths[c]);
    }
    if (!status.ok()) return status;
    json::Node document;
    if (!json::parse(to_sql_string(args[0]), document)) return error(UGARIT_ERR_INVALID_ARG, "Invalid JSON document");
    std::int64_t number = 0;
    bool done = false;
    for (const auto *node : json::find(document, rows)) {
        if (done) break;
        Row row;
        ++number;
        for (std::size_t c = 0; c < paths.size(); ++c) {
            const auto &column = function.xml[c];
            auto &value = row.emplace_back();
            if (column.number) {
                value = number;
                continue;
            }
            const auto here = json::find(*node, paths[c]);
            if (column.exists) {
                value = !here.empty();
                if (function.columns[c].type == ColumnType::BOOL) continue;
            } else if (function.types[c].logical_type == sql::LogicalType::Json) {
                if (json::one_value(paths[c])) {
                    if (!here.empty()) value = json::write(*here.front());
                } else {
                    std::string all = "[";
                    for (const auto *one : here) all += (all.size() > 1U ? "," : "") + json::write(*one);
                    value = all + ']';
                }
            } else if (here.size() > 1U) {
                return error(UGARIT_ERR_INVALID_ARG, "The path of column " + function.columns[c].name + " finds more than one value. Only a column of type JSON takes them");
            } else if (!here.empty()) {
                value = json::to_value(here.front());
                // With the digits that the document has
                if (function.columns[c].type == ColumnType::TEXT && here.front()->kind == json::Node::Kind::Double) value = here.front()->sval;
            }
            if (here.empty() && column.default_item != 0U && !column.exists) value = args[column.default_item];
            status = to_column(function, c, "JSON_TABLE", value);
            if (!status.ok()) return status;
        }
        status = visit(std::move(row), done);
        if (!status.ok()) return status;
    }
    return status;
}

// STREAM_CHANGES(stream[, position[, count]])
Status stream_rows(QueryContext &qctx, const std::string &name, const std::vector<Value> &args, const RowVisitor &visit) {
    std::optional<std::string> after;
    std::size_t most = std::numeric_limits<std::size_t>::max();
    if (!args.empty() && !is_null_val(args[0])) {
        const auto *position = std::get_if<std::string>(&args[0]);
        if (position == nullptr) return error(UGARIT_ERR_INVALID_ARG, "The change_id of a stream is a text");
        after = *position;
    }
    if (args.size() > 1U && !is_null_val(args[1])) {
        const auto *count = std::get_if<std::int64_t>(&args[1]);
        if (count == nullptr || *count < 1) return error(UGARIT_ERR_INVALID_ARG, "STREAM_CHANGES needs a number of changes from 1");
        most = static_cast<std::size_t>(*count);
    }
    streams::Stream stream;
    const auto status = streams::load(qctx.store, qctx.tx, name, stream);
    if (!status.ok()) return status;
    std::size_t found = 0;
    return streams::read(qctx.store, qctx.tx, stream.number, after, [&](const streams::Position &position, streams::Change &&change, bool &done) -> Status {
        // Not those of a table that was dropped
        if (std::none_of(stream.tables.begin(), stream.tables.end(), [&](const auto &table) { return table.number == change.table_number; })) return statement_limits.check();
        const auto json = [&](const std::optional<Row> &row) { return row ? Value{streams::to_json(change, *row)} : Value{}; };
        done = ++found == most;
        return visit({streams::to_text(position), static_cast<std::int64_t>(position.commit), times::to_text({change.micros, false}), change.table,
                      std::string(streams::to_text(change.kind)), json(change.before), json(change.after)}, done);
    });
}

// FORECAST and FORECAST_CHECK. args: the past values as a JSON array of pairs, the steps, the season and the confidence
Status forecast_rows(bool check, const std::vector<Value> &args, const RowVisitor &visit) {
    forecasting::Wanted wanted;
    const auto count = [](const Value &value, const char *name, std::size_t &out) {
        const auto *number = std::get_if<std::int64_t>(&value);
        if (number == nullptr || *number < 0) return error(UGARIT_ERR_INVALID_ARG, std::string(name) + " of a forecast is a whole number");
        out = static_cast<std::size_t>(*number);
        return Status::Ok();
    };
    auto status = count(args[1], "The number of steps", wanted.steps);
    if (status.ok() && args.size() > 2U && !is_null_val(args[2])) status = count(args[2], "The season", wanted.season.emplace());
    if (status.ok() && args.size() > 3U && !is_null_val(args[3])) status = to_double(args[3], wanted.confidence);
    if (!status.ok() || is_null_val(args[0])) return status;
    json::Node all;
    if (!json::parse(to_sql_string(args[0]), all)) return error(UGARIT_ERR_INVALID_ARG, "A forecast needs finite numbers");
    if (all.arr.size() > forecasting::most_points) {
        return error(UGARIT_ERR_INVALID_ARG, "A forecast takes at most " + std::to_string(forecasting::most_points) + " points. Group them by longer times");
    }
    std::vector<Row> points;
    points.reserve(all.arr.size());
    for (const auto &pair : all.arr) {
        status = statement_limits.check();
        if (!status.ok()) return status;
        points.push_back({json::to_value(&pair.arr[0]), json::to_value(&pair.arr[1])});
        if (!std::holds_alternative<std::string>(points.back()[0])) return error(UGARIT_ERR_INVALID_ARG, "The first column of a forecast must be a DATE or a TIMESTAMP, and not NULL");
    }
    return check ? forecasting::check(std::move(points), wanted, visit) : forecasting::rows(std::move(points), wanted, visit);
}

// The rows of a function in FROM. scope has the tables that its arguments can use.
Status function_rows(QueryContext &qctx, const Select &call, const graphs::Edges *paths, const EvalScope &scope, std::size_t depth,
                     const RowVisitor &visit) {
    std::vector<Value> args(call.items.size());
    for (std::size_t i = 0; i < args.size(); ++i) {
        const auto status = eval_expr(qctx, scope, *call.items[i].expr, depth, args[i]);
        if (!status.ok()) return status;
    }
    const auto each = [&](Row &&row, bool &done) {
        const auto status = statement_limits.check();
        return status.ok() ? visit(std::move(row), done) : status;
    };
    switch (call.function->kind) {
    case sql::TableFunction::Kind::Series: return times::series(args, call.function->of_times, each);
    case sql::TableFunction::Kind::XmlTable: return xml_rows(*call.function, args, each);
    case sql::TableFunction::Kind::JsonTable: return json_rows(*call.function, args, each);
    case sql::TableFunction::Kind::Paths: return paths != nullptr ? paths->paths(args, each) : Status::Ok();
    case sql::TableFunction::Kind::Changes: return stream_rows(qctx, call.function->stream, args, each);
    case sql::TableFunction::Kind::Routine: {
        QueryResult rows;
        const auto status = SqlAccess::call_table_function(qctx.db, qctx.tx, call.function->routine, args, qctx.caller_user, qctx.caller_is_admin, rows);
        if (!status.ok()) return status;
        ++changing_calls;
        for (auto &row : rows.rows) {
            bool done = false;
            const auto visited = each(std::move(row), done);
            if (!visited.ok() || done) return visited;
        }
        return Status::Ok();
    }
    case sql::TableFunction::Kind::Forecast: return forecast_rows(false, args, each);
    case sql::TableFunction::Kind::ForecastCheck: return forecast_rows(true, args, each);
    }
    return Status::Ok();
}

Status open_table_source(QueryContext &qctx,
                         const sql::Name &tname,
                         const std::optional<sql::Name> &alias_opt,
                         const std::shared_ptr<Select> &derived,
                         const EvalScope *outer,
                         std::size_t depth,
                         bool after_others,
                         TableSource &src,
                         StoredTable &stored) {
    if (derived && derived->function) {
        src.table_name = src.alias = src.schema.name = tname.text;
        src.schema.columns = derived->function->columns;
        src.col_exts = derived->function->types;
        if (derived->function->kind == sql::TableFunction::Kind::Routine) {
            sql::RoutineSignature routine;
            auto st = scripts::load(qctx.store, qctx.tx, sql::RoutineKind::Function, derived->function->routine, routine);
            if (st.ok()) st = scripts::table_columns(*derived->function, routine, src.schema.columns, src.col_exts);
            if (!st.ok()) return st;
        }
        src.is_derived = true;
        src.estimated_rows = 100.0;
        if (derived->function->kind == sql::TableFunction::Kind::Paths && !plan_only()) {
            auto edges = std::make_shared<graphs::Edges>(*derived->function);
            for (const auto &from : derived->function->edges) {
                ResultRows rows;
                auto edge_ctx = without_ctes(qctx);
                auto st = select_rows(edge_ctx, *from.query, outer, depth + 1U, std::nullopt, rows);
                if (st.ok()) st = edges->add(from, rows.rows);
                if (!st.ok()) return st;
            }
            src.paths = std::move(edges);
        }
        if (after_others && derived->function->lateral) return Status::Ok();
        src.data = std::make_shared<RowSet>();
        const std::vector<CombinedCol> no_columns;
        const Row no_row;
        const EvalScope scope{&no_columns, &no_row, outer, nullptr, nullptr};
        return plan_only() ? Status::Ok() : function_rows(qctx, *derived, src.paths.get(), scope, depth + 1U, [&](Row &&row, bool &) { return src.data->add(std::move(row)); });
    }
    if (derived) {
        ResultRows sub_res;
        Status st;
        if (derived->graph) {
            Select expanded;
            auto graph_ctx = without_ctes(qctx);
            st = graphs::expand(qctx.store, qctx.tx, qctx.catalog, *derived->graph, expanded);
            if (st.ok()) st = select_rows(graph_ctx, expanded, outer, depth + 1U, std::nullopt, sub_res);
        } else {
            st = select_rows(qctx, *derived, outer, depth + 1U, std::nullopt, sub_res);
        }
        if (!st.ok()) return st;
        src.table_name = alias_opt ? alias_opt->text : "__subquery";
        src.alias = src.table_name;
        src.schema.name = src.table_name;
        src.schema.columns = std::move(sub_res.columns);
        src.col_exts = std::move(sub_res.exts);
        src.data = std::make_shared<RowSet>(std::move(sub_res.rows));
        src.is_derived = true;
        src.estimated_rows = planned_rows();
        return Status::Ok();
    }

    if (const auto cte_it = qctx.cte_env.find(tname.text); cte_it != qctx.cte_env.end()) {
        src = *cte_it->second;
        src.alias = alias_opt ? alias_opt->text : tname.text;
        return Status::Ok();
    }

    if (tname.text.starts_with("information_schema.")) {
        auto st = load_information_schema(qctx, tname, alias_opt, src);
        if (st.ok()) st = hide_catalog_rows(qctx, src);
        src.data = std::make_shared<RowSet>();
        for (auto &row : src.rows) {
            if (!st.ok()) return st;
            st = src.data->add(std::move(row));
        }
        src.rows = {};
        return st;
    }

    src.table_name = tname.text;
    src.alias = alias_opt ? alias_opt->text : tname.text;
    auto st = qctx.catalog.get_table(qctx.tx, tname.text, &src.schema);
    if (st.code == UGARIT_ERR_NOT_FOUND) {
        bool vfound = false;
        Bytes vbytes;
        auto vst = qctx.store.get(qctx.tx, sql_meta::view_key(tname.text), &vfound, &vbytes);
        if (!vst.ok()) return vst;
        if (vfound) {
            sql_meta::StoredView sv;
            vst = sql_meta::decode_view(vbytes, tname.text, sv);
            if (!vst.ok()) return vst;
            sql::Statement vstmt;
            vst = sql::parse(sv.select_sql, vstmt);
            if (!vst.ok()) return vst;
            SqlAccess::note_use(qctx.db, object_usage::view_key(tname.text));
            ResultRows vres;
            auto view_ctx = without_ctes(qctx);
            vst = select_rows(view_ctx, std::get<sql::Select>(vstmt), nullptr, depth + 1U, std::nullopt, vres);
            if (!vst.ok()) return vst;
            src.schema.name = src.table_name;
            src.schema.columns = std::move(vres.columns);
            src.col_exts = std::move(vres.exts);
            src.data = std::make_shared<RowSet>(std::move(vres.rows));
            src.is_derived = true;
            src.estimated_rows = planned_rows();
            return Status::Ok();
        }
    }
    if (!st.ok()) return st;
    stored.used = true;
    SqlAccess::note_use(qctx.db, object_usage::table_key(src.schema.name));
    st = sql_meta::load_table_meta(qctx.store, qctx.tx, src.schema.name, stored.meta);
    if (!st.ok()) return st;
    src.col_exts = columns_of(src.schema, stored.meta);
    st = qctx.get_storage_kind(src.schema.name, src.kind);
    if (!st.ok()) return st;
    if (src.kind == TableStorageKind::Foreign) {
        auto source = std::make_shared<ForeignSource>();
        st = foreign::load(qctx.store, qctx.tx, src.schema.name, source->table);
        if (st.ok()) st = foreign::load(qctx.store, qctx.tx, source->table.server, source->server);
        if (!st.ok()) return st;
        source->in_subquery = outer != nullptr;
        stored.foreign = std::move(source);
    }
    return load_row_security(qctx, src.schema, stored.security);
}

bool holds(const Value &condition) {
    bool truth = false;
    return !is_null_val(condition) && to_bool(condition, truth).ok() && truth;
}

void note_index(const QueryContext &qctx, const std::string &table, const sql_planner::Index &index) {
    if (index.kind != sql_planner::Index::Kind::PrimaryKey) SqlAccess::note_use(qctx.db, object_usage::index_key(table, index.name));
}
void note_indexes(const QueryContext &qctx, const std::string &table, const sql_planner::Bitmaps &bitmaps) {
    if (bitmaps.parts.empty()) note_index(qctx, table, bitmaps.index);
    for (const auto &part : bitmaps.parts) note_indexes(qctx, table, part);
}

// Visits the rows of a stored table along the way that the plan chose. With
// keys, only the rows that have one of them in the first column of the index.
Status read_table(QueryContext &qctx, TableSource &src, const StoredTable &stored, const sql_planner::Scan &scan,
                  std::uint64_t &rows_read, const RowVisitor &visit, const sql_planner::Index *index,
                  const std::vector<Value> *keys) {
    if (scan.stop_after == 0U) return Status::Ok();
    const sql_planner::TableAccess table{&src.schema, &stored.meta, src.kind};
    if (keys != nullptr) note_index(qctx, src.schema.name, *index);
    else if (scan.index && scan.index->bitmaps) note_indexes(qctx, src.schema.name, *scan.index->bitmaps);
    else if (scan.index) note_index(qctx, src.schema.name, scan.index->index);
    std::size_t passed = 0;
    const auto add_row = [&](const std::string &id, std::vector<Value> &&cells, bool &done) -> Status {
        ++rows_read;
        for (const auto &filter : scan.filters) {
            if (!filter(cells[filter.column])) return Status::Ok();
        }
        if (src.with_key) cells.push_back(row_lock_key(src.schema, src.kind, id));
        auto status = statement_limits.check();
        if (status.ok()) status = visit(std::move(cells), done);
        done = done || scan.stop_after == ++passed;
        return status;
    };
    if (stored.foreign) {
        const auto from_source = [&](const std::vector<bool> &wanted, const std::vector<sql_planner::Filter> &filters, const RowVisitor &each) {
            return foreign::read(SqlAccess::foreign_settings(qctx.db), {stored.foreign->server, stored.foreign->table, src.schema, src.col_exts, wanted, filters}, each);
        };
        const RowVisitor each = [&](Row &&row, bool &done) { return add_row({}, std::move(row), done); };
        if (foreign_reads == nullptr || !stored.foreign->in_subquery) return from_source(src.wanted, scan.filters, each);
        auto &known = foreign_reads->tables[src.schema.name];
        if (!known.again) {
            known.again = true;
            return from_source(src.wanted, scan.filters, each);
        }
        if (!known.rows) {
            auto rows = std::make_shared<RowSet>();
            const auto status = from_source({}, {}, [&](Row &&row, bool &) { return rows->add(std::move(row)); });
            if (!status.ok()) return status;
            known.rows = std::move(rows);
        }
        const auto rows = known.rows;
        return rows->read(each);
    }
    const std::string prefix = "__row/" + std::to_string(src.schema.table_id) + "/r/";
    const auto decode = [&](const std::string &id, const Bytes &data, bool &done) -> Status {
        std::vector<Value> cells;
        if (!decode_row_record(data, src.schema, src.wanted, cells)) {
            return error(UGARIT_ERR_CORRUPTION, "Invalid persisted SQL row in " + src.table_name);
        }
        return add_row(id, std::move(cells), done);
    };

    bool done = false;
    Status st = Status::Ok();
    std::vector<std::string> ids; // Of a column table, or for keys
    if (keys != nullptr) {
        for (const auto &key : *keys) {
            sql_planner::IndexScan lookup{*index, {key}, {}, {}};
            st = sql_planner::visit_index(qctx.store, qctx.tx, table, lookup, [&](std::string &&id, bool &) {
                if (sql_partitions::is_among(id, scan.among.get())) ids.push_back(std::move(id));
                return Status::Ok();
            });
            if (!st.ok()) return st;
        }
        std::sort(ids.begin(), ids.end());
    } else if (scan.index) {
        const bool columnar = src.kind == TableStorageKind::Column;
        st = sql_planner::visit_index(qctx.store, qctx.tx, table, *scan.index, [&](std::string &&id, bool &stop) -> Status {
            if (!sql_partitions::is_among(id, scan.among.get())) return Status::Ok();
            if (columnar) {
                ids.push_back(std::move(id));
                stop = scan.filters.empty() && scan.stop_after == ids.size();
                return Status::Ok();
            }
            bool found = false;
            Bytes data;
            auto status = qctx.store.get(qctx.tx, prefix + id, &found, &data);
            if (!status.ok()) return status;
            if (!found) return error(UGARIT_ERR_CORRUPTION, "SQL index points to a missing row");
            return decode(id, data, stop);
        });
        if (!st.ok()) return st;
    }
    if (src.kind == TableStorageKind::Column) {
        const bool some = keys != nullptr || scan.index;
        const std::set<std::string> only(ids.begin(), ids.end());
        ColumnStore col_store(qctx.store, qctx.catalog);
        ColumnScan wanted;
        wanted.only = some ? &only : nullptr;
        if (some && scan.index && scan.index->ordered) {
            std::map<std::string, std::vector<Value>> exported;
            if (!only.empty()) st = col_store.export_rows(qctx.tx, src.schema, exported, &only);
            if (!st.ok()) return st;
            for (const auto &id : ids) {
                const auto row = exported.find(id);
                if (row == exported.end()) return error(UGARIT_ERR_CORRUPTION, "SQL index points to a missing row");
                st = add_row(id, std::move(row->second), done);
                if (!st.ok()) return st;
                if (done) break;
            }
        } else if (!some || !only.empty()) {
            wanted.filters = &scan.filters;
            wanted.among = scan.among.get();
            wanted.columns = src.wanted.empty() ? nullptr : &src.wanted;
            wanted.ids = src.with_key;
            st = col_store.scan(qctx.tx, src.schema, wanted, add_row);
            if (!st.ok()) return st;
            rows_read = wanted.rows_read;
        }
    } else if (keys != nullptr) {
        for (const auto &id : ids) {
            bool found = false;
            Bytes data;
            st = qctx.store.get(qctx.tx, prefix + id, &found, &data);
            if (!st.ok()) return st;
            if (!found) return error(UGARIT_ERR_CORRUPTION, "SQL index points to a missing row");
            st = decode(id, data, done);
            if (!st.ok() || done) return st;
        }
    } else if (!scan.index) {
        sql_partitions::Partitioning partitions;
        st = sql_partitions::load(qctx.store, qctx.tx, src.schema, partitions);
        if (!st.ok()) return st;
        for (const auto &part : sql_partitions::only_among(partitions.prefixes(scan.filters), scan.among.get())) {
            st = sql_storage::visit_prefix(qctx.store, qctx.tx, prefix + part, done,
                                           [&](MvccRow &&row, bool &stop) { return decode(row.key.substr(prefix.size()), row.value, stop); });
            if (!st.ok()) return st;
        }
    }
    return Status::Ok();
}

Status load_information_schema(QueryContext &qctx, const sql::Name &tname, const std::optional<sql::Name> &alias_opt,
                               TableSource &src) {
    if (!qctx.caller_is_admin &&
        (tname.text == "information_schema.audit_log" || tname.text == "information_schema.slow_queries" ||
         tname.text == "information_schema.metrics" || tname.text == "information_schema.locks" || tname.text == "information_schema.health" || tname.text == "information_schema.components" ||
         tname.text == "information_schema.object_usage" ||
         tname.text == "information_schema.cluster_servers" || tname.text == "information_schema.cluster_partitions" ||
         tname.text == "information_schema.roles" || tname.text == "information_schema.governance_changes")) {
        return error(UGARIT_ERR_PERMISSION_DENIED, tname.text + " requires administrator permission");
    }
    src.table_name = tname.text;
    src.alias = alias_opt ? alias_opt->text : tname.text;
    src.schema.name = src.table_name;
    src.is_derived = true;
    if (const auto view = tname.text.substr(std::string_view("information_schema.").size()); const auto *columns = governance::view_columns(view)) {
        src.schema.columns = *columns;
        return governance::view_rows(qctx.store, qctx.tx, qctx.catalog, view, qctx.caller_user, qctx.caller_is_admin, src.rows);
    }
    if (tname.text == "information_schema.tables") {
        src.schema.columns = {
            {"table_name", ColumnType::TEXT, false, false},
            {"table_type", ColumnType::TEXT, false, false},
            {"storage_kind", ColumnType::TEXT, false, false},
        };
        std::vector<TableSchema> tables;
        auto st = qctx.catalog.list_tables(qctx.tx, &tables);
        if (!st.ok()) return st;
        for (const auto &t : tables) {
            TableStorageKind k = TableStorageKind::Row;
            st = qctx.get_storage_kind(t.name, k);
            if (!st.ok()) return st;
            const bool elsewhere = k == TableStorageKind::Foreign;
            src.rows.push_back({t.name, std::string(elsewhere ? "FOREIGN TABLE" : "BASE TABLE"),
                                std::string(elsewhere ? "FOREIGN" : k == TableStorageKind::Column ? "COLUMN" : "ROW")});
        }
        std::vector<MvccRow> views;
        st = qctx.store.scan_prefix(qctx.tx, "__sys/views/", &views);
        if (!st.ok()) return st;
        for (const auto &v : views) {
            src.rows.push_back({v.key.substr(std::string_view("__sys/views/").size()),
                                std::string("VIEW"), std::string("VIRTUAL")});
        }
        return Status::Ok();
    }
    if (tname.text == "information_schema.columns") {
        src.schema.columns = {
            {"table_name", ColumnType::TEXT, false, false},
            {"column_name", ColumnType::TEXT, false, false},
            {"ordinal_position", ColumnType::INT64, false, false},
            {"data_type", ColumnType::TEXT, false, false},
            {"is_nullable", ColumnType::TEXT, false, false},
            {"column_default", ColumnType::TEXT, true, false},
            {"sensitivity_label", ColumnType::TEXT, true, false},
        };
        std::vector<TableSchema> tables;
        auto st = qctx.catalog.list_tables(qctx.tx, &tables);
        if (!st.ok()) return st;
        for (const auto &t : tables) {
            sql_meta::TableExtendedMeta meta;
            st = sql_meta::load_table_meta(qctx.store, qctx.tx, t.name, meta);
            if (!st.ok()) return st;
            for (std::size_t i = 0; i < t.columns.size(); ++i) {
                const auto &c = t.columns[i];
                std::string dt = c.type == ColumnType::INT64 ? "BIGINT" :
                                 c.type == ColumnType::DOUBLE ? "DOUBLE" :
                                 c.type == ColumnType::BOOL ? "BOOLEAN" :
                                 c.type == ColumnType::BLOB ? "BLOB" : "TEXT";
                Value def_v = std::monostate{};
                if (i < meta.columns.size()) {
                    const auto &ce = meta.columns[i];
                    if (ce.logical_type == sql::LogicalType::Decimal) {
                        dt = "DECIMAL(" + std::to_string(ce.precision) + "," + std::to_string(ce.scale) + ")";
                    } else if (ce.logical_type == sql::LogicalType::Date) {
                        dt = "DATE";
                    } else if (ce.logical_type == sql::LogicalType::Timestamp) {
                        dt = "TIMESTAMP";
                    } else if (ce.logical_type == sql::LogicalType::Geometry) {
                        dt = "GEOMETRY";
                    } else if (ce.logical_type == sql::LogicalType::Xml) {
                        dt = "XML";
                    } else if (ce.logical_type == sql::LogicalType::Json) {
                        dt = "JSON";
                    }
                    if (ce.default_value) def_v = to_sql_string(ce.default_value->value);
                }
                Value lbl_v = std::monostate{};
                bool lfound = false;
                Bytes lbytes;
                st = qctx.store.get(qctx.tx, sql_meta::label_key(t.name, c.name), &lfound, &lbytes);
                if (!st.ok()) return st;
                if (const auto level = sql_meta::decode_label(lbytes); lfound && level) lbl_v = std::string(sql_meta::label_levels[*level]);
                else if (lfound) lbl_v = std::string(lbytes.begin(), lbytes.end());
                src.rows.push_back({t.name, c.name, static_cast<std::int64_t>(i + 1),
                                    std::move(dt), std::string(c.nullable ? "YES" : "NO"),
                                    std::move(def_v), std::move(lbl_v)});
            }
        }
        return Status::Ok();
    }
    if (tname.text == "information_schema.roles") {
        src.schema.columns = {{"role_name", ColumnType::TEXT, false, false}, {"sensitivity_label", ColumnType::TEXT, false, false}};
        constexpr std::string_view root = "__sys/auth/roles/";
        std::vector<MvccRow> rows;
        auto st = qctx.store.scan_prefix(qctx.tx, root, &rows);
        for (const auto &row : rows) {
            const auto role = row.key.substr(root.size());
            bool found = false;
            Bytes label;
            if (st.ok()) st = qctx.store.get(qctx.tx, std::string(sql_meta::role_levels_root) + role, &found, &label);
            const auto level = found ? sql_meta::decode_label(label).value_or(0U) : std::uint8_t{0};
            src.rows.push_back({role, std::string(sql_meta::label_levels[level])});
        }
        return st;
    }
    if (tname.text == "information_schema.audit_log") {
        src.schema.columns = {
            {"seq", ColumnType::INT64, false, false},
            {"event_time", ColumnType::TEXT, false, false},
            {"username", ColumnType::TEXT, false, false},
            {"action", ColumnType::TEXT, false, false},
            {"target", ColumnType::TEXT, false, false},
            {"status", ColumnType::TEXT, false, false},
        };
        std::vector<MvccRow> rows;
        auto st = qctx.store.scan_prefix(qctx.tx, "__sys/gov/audit_log/", &rows);
        if (!st.ok()) return st;
        for (const auto &r : rows) {
            sql_meta::StoredAuditEntry e{};
            st = sql_meta::decode_audit_entry(r.value, e);
            if (!st.ok()) return st;
            src.rows.push_back({static_cast<std::int64_t>(e.seq), e.event_time,
                                e.username, e.action, e.target, e.status});
        }
        return Status::Ok();
    }
    if (tname.text == "information_schema.partitions") {
        src.schema.columns = {
            {"table_name", ColumnType::TEXT, false, false},
            {"partition_name", ColumnType::TEXT, false, false},
            {"strategy", ColumnType::TEXT, false, false},
            {"partition_column", ColumnType::TEXT, false, false},
            {"bound_detail", ColumnType::TEXT, false, false},
            {"retention", ColumnType::TEXT, true, false},
        };
        std::vector<MvccRow> rows;
        auto st = qctx.store.scan_prefix(qctx.tx, "__sys/gov/partitions/", &rows);
        if (!st.ok()) return st;
        for (const auto &r : rows) {
            const std::string tbl = r.key.substr(std::string_view("__sys/gov/partitions/").size());
            sql_meta::PartitionMeta pm;
            st = sql_meta::decode_partition_meta(r.value, pm);
            if (!st.ok()) return st;
            const std::string strat = (pm.kind == sql::PartitionKind::Range) ? "RANGE" : "HASH";
            if (pm.kind == sql::PartitionKind::Hash) {
                for (std::uint32_t b = 0; b < pm.hash_buckets; ++b) {
                    src.rows.push_back({tbl, tbl + "_h" + std::to_string(b), strat, pm.column,
                                        "MODULUS " + std::to_string(pm.hash_buckets) + " REMAINDER " + std::to_string(b), std::monostate{}});
                }
            } else if (pm.ranges.empty()) {
                src.rows.push_back({tbl, std::string("(default)"), strat, pm.column, std::string("UNBOUNDED"),
                                    pm.retention.empty() ? Value{std::monostate{}} : Value{pm.retention}});
            } else {
                for (const auto &rp : pm.ranges) {
                    const auto bound = [](const Value &value, const char *open) {
                        return std::holds_alternative<std::monostate>(value) ? std::string(open) : to_sql_string(value);
                    };
                    src.rows.push_back({tbl, rp.name, strat, pm.column,
                                        "FROM " + bound(rp.from_val.value, "MINVALUE") + " TO " + bound(rp.to_val.value, "MAXVALUE")});
                    src.rows.back().push_back(pm.retention.empty() ? Value{std::monostate{}} : Value{pm.retention});
                }
            }
        }
        return Status::Ok();
    }
    if (tname.text == "information_schema.routines") {
        src.schema.columns = {
            {"routine_name", ColumnType::TEXT, false, false},
            {"routine_type", ColumnType::TEXT, false, false},
            {"package_name", ColumnType::TEXT, true, false},
            {"security", ColumnType::TEXT, false, false},
            {"language", ColumnType::TEXT, false, false},
            {"language_version", ColumnType::TEXT, false, false}, // Of UgaritScript: v1, or "old" for a routine from before UgaritScript had versions
        };
        const auto add = [&](std::string name, const char *kind, Value package, sql::RoutineSecurity security, int revision, script::Language language = script::Language::UgaritScript) {
            src.rows.push_back({std::move(name), std::string(kind), std::move(package), std::string(security == sql::RoutineSecurity::Definer ? "DEFINER" : "INVOKER"),
                                std::string(language == script::Language::Python ? "PYTHON" : "UGARITSCRIPT"), std::string(revision == 0 ? "old" : script::language_version)});
        };
        for (const char *kind_str : {"PROCEDURE", "FUNCTION"}) {
            const std::string pfx = std::string("__sys/routines/") +
                (std::string_view(kind_str) == "PROCEDURE" ? "procedures/" : "functions/");
            std::vector<MvccRow> rows;
            auto st = qctx.store.scan_prefix(qctx.tx, pfx, &rows);
            if (!st.ok()) return st;
            for (const auto &r : rows) {
                sql::RoutineSignature routine;
                const auto name = r.key.substr(pfx.size());
                st = scripts::load(qctx.store, qctx.tx, kind_str[0] == 'P' ? sql::RoutineKind::Procedure : sql::RoutineKind::Function, name, routine);
                if (!st.ok()) return st;
                add(name, kind_str, {}, routine.security, routine.revision, routine.language);
            }
        }
        std::vector<MvccRow> packages;
        auto st = qctx.store.scan_prefix(qctx.tx, std::string(scripts::packages_root), &packages);
        for (const auto &r : packages) {
            const auto name = r.key.substr(scripts::packages_root.size());
            sql::CreatePackage stored;
            script::Package package;
            int revision = 0;
            if (st.ok()) st = scripts::load_package(qctx.store, qctx.tx, name, stored, revision);
            if (st.ok()) st = script::read_package(name, stored.body, package);
            if (!st.ok()) return st;
            for (const auto &routine : package.routines) {
                if (package.is_private(routine.kind, routine.name)) continue;
                add(name + "." + routine.name, routine.kind == script::RoutineKind::Procedure ? "PROCEDURE" : "FUNCTION", name, stored.security, revision);
            }
        }
        return st;
    }
    if (tname.text == "information_schema.jobs") {
        src.schema.columns = {
            {"job_name", ColumnType::TEXT, false, false},   {"owner", ColumnType::TEXT, false, false},        {"schedule", ColumnType::TEXT, false, false},
            {"paused", ColumnType::BOOL, false, false},     {"next_run", ColumnType::TEXT, true, false},      {"last_run", ColumnType::TEXT, true, false},
            {"milliseconds", ColumnType::DOUBLE, true, false}, {"runs", ColumnType::INT64, false, false},     {"failures", ColumnType::INT64, false, false},
            {"last_error", ColumnType::TEXT, true, false},  {"statement", ColumnType::TEXT, false, false},
        };
        std::vector<MvccRow> rows;
        auto st = qctx.store.scan_prefix(qctx.tx, std::string(jobs::root), &rows);
        for (const auto &r : rows) {
            jobs::Job job;
            jobs::Runs runs;
            const auto name = r.key.substr(jobs::root.size());
            if (st.ok()) st = jobs::load(qctx.store, qctx.tx, name, job, runs);
            if (!st.ok()) return st;
            const auto time = [](std::int64_t micros) { return Value{times::to_text({micros, false})}; };
            src.rows.push_back({name, job.owner, job.every, job.paused, job.paused ? Value{} : time(runs.due), runs.count == 0U ? Value{} : time(runs.last),
                                runs.count == 0U ? Value{} : Value{static_cast<double>(runs.micros) / 1000.0}, static_cast<std::int64_t>(runs.count), static_cast<std::int64_t>(runs.failures),
                                runs.error.empty() ? Value{} : Value{runs.error}, job.statement});
        }
        return st;
    }
    if (tname.text == "information_schema.views") {
        src.schema.columns = {
            {"table_name", ColumnType::TEXT, false, false},
            {"view_definition", ColumnType::TEXT, false, false},
        };
        std::vector<MvccRow> rows;
        auto st = qctx.store.scan_prefix(qctx.tx, "__sys/views/", &rows);
        if (!st.ok()) return st;
        for (const auto &r : rows) {
            const std::string vn = r.key.substr(std::string_view("__sys/views/").size());
            sql_meta::StoredView sv;
            st = sql_meta::decode_view(r.value, vn, sv);
            if (!st.ok()) return st;
            src.rows.push_back({sv.name, sv.select_sql});
        }
        return Status::Ok();
    }
    if (tname.text == "information_schema.property_graphs") {
        src.schema.columns = {
            {"graph_name", ColumnType::TEXT, false, false},
            {"graph_definition", ColumnType::TEXT, false, false},
        };
        std::vector<MvccRow> rows;
        auto st = qctx.store.scan_prefix(qctx.tx, std::string(graphs::root), &rows);
        if (!st.ok()) return st;
        for (const auto &r : rows) src.rows.push_back({r.key.substr(graphs::root.size()), std::string(r.value.begin(), r.value.end())});
        return Status::Ok();
    }
    if (tname.text == "information_schema.foreign_servers") {
        src.schema.columns = {
            {"foreign_server_name", ColumnType::TEXT, false, false},
            {"foreign_data_wrapper_name", ColumnType::TEXT, false, false},
            {"options", ColumnType::TEXT, false, false},
        };
        std::vector<MvccRow> rows;
        auto st = qctx.store.scan_prefix(qctx.tx, std::string(foreign::servers_root), &rows);
        for (const auto &r : rows) {
            foreign::Server server;
            if (st.ok()) st = foreign::decode(r.value, server);
            if (!st.ok()) return st;
            src.rows.push_back({r.key.substr(foreign::servers_root.size()), server.source, foreign::to_text(server.options)});
        }
        return st;
    }
    if (tname.text == "information_schema.models") {
        src.schema.columns = {
            {"model_name", ColumnType::TEXT, false, false},
            {"inputs", ColumnType::TEXT, false, false},
            {"outputs", ColumnType::TEXT, false, false},
            {"size_bytes", ColumnType::INT64, false, false},
        };
        std::vector<MvccRow> rows;
        auto st = qctx.store.scan_prefix(qctx.tx, std::string(models::root), &rows);
        for (const auto &r : rows) {
            models::Entry entry;
            if (st.ok()) st = models::decode(r.value, entry);
            if (!st.ok()) return st;
            src.rows.push_back({r.key.substr(models::root.size()), models::to_text(entry.inputs), models::to_text(entry.outputs), static_cast<std::int64_t>(entry.size)});
        }
        return st;
    }
    if (tname.text == "information_schema.streams") {
        src.schema.columns = {
            {"stream_name", ColumnType::TEXT, false, false},
            {"table_names", ColumnType::TEXT, false, false},
            {"keep", ColumnType::TEXT, true, false},
            {"last_change_id", ColumnType::TEXT, true, false},
        };
        std::vector<MvccRow> rows;
        auto st = qctx.store.scan_prefix(qctx.tx, std::string(streams::root), &rows);
        for (const auto &r : rows) {
            streams::Stream stream;
            std::optional<streams::Position> last;
            if (st.ok()) st = streams::decode(r.value, stream);
            if (st.ok()) st = streams::last_position(qctx.store, qctx.tx, stream.number, last);
            if (!st.ok()) return st;
            std::string names;
            for (const auto &table : stream.tables) names += (names.empty() ? "" : ", ") + table.name;
            src.rows.push_back({r.key.substr(streams::root.size()), std::move(names), stream.keep.empty() ? Value{} : Value{stream.keep},
                                last ? Value{streams::to_text(*last)} : Value{}});
        }
        return st;
    }
    if (tname.text == "information_schema.prepared_transactions") {
        src.schema.columns = {
            {"transaction_name", ColumnType::TEXT, false, false},
            {"username", ColumnType::TEXT, false, false},
            {"prepared_at", ColumnType::TEXT, false, false},
            {"changes", ColumnType::INT64, false, false},
        };
        std::vector<framework::prepared::Entry> entries;
        const auto st = framework::prepared::list(qctx.store, qctx.tx, entries);
        for (const auto &one : entries) src.rows.push_back({one.name, one.owner, times::to_text({one.micros, false}), static_cast<std::int64_t>(one.changes)});
        return st;
    }
    if (tname.text == "information_schema.pipes") {
        src.schema.columns = {
            {"pipe_name", ColumnType::TEXT, false, false},   {"server_name", ColumnType::TEXT, false, false}, {"topic", ColumnType::TEXT, false, false},
            {"paused", ColumnType::BOOL, false, false},      {"messages", ColumnType::INT64, false, false},   {"skipped", ColumnType::INT64, false, false},
            {"places", ColumnType::TEXT, false, false},      {"last_error", ColumnType::TEXT, true, false},   {"statement", ColumnType::TEXT, true, false},
            {"stream_name", ColumnType::TEXT, true, false},
        };
        std::vector<MvccRow> rows;
        auto st = qctx.store.scan_prefix(qctx.tx, std::string(pipes::root), &rows);
        for (const auto &r : rows) {
            pipes::Pipe pipe;
            std::map<std::int32_t, pipes::Place> places;
            const auto name = r.key.substr(pipes::root.size());
            if (st.ok()) st = pipes::decode(r.value, pipe);
            pipes::Sent sent;
            if (st.ok()) st = pipe.sends() ? pipes::load_sent(qctx.store, qctx.tx, name, sent) : pipes::load_places(qctx.store, qctx.tx, name, places);
            if (!st.ok()) return st;
            std::uint64_t messages = sent.messages, skipped = sent.skipped;
            std::string where = sent.position; // Or the next offset of each partition
            for (const auto &[partition, place] : places) {
                messages += place.messages;
                skipped += place.skipped;
                where += (where.empty() ? "" : ", ") + std::to_string(partition) + ":" + std::to_string(place.next);
            }
            auto problem = SqlAccess::pipe_error(qctx.db, name);
            src.rows.push_back({name, pipe.server, pipe.topic, pipe.paused, static_cast<std::int64_t>(messages), static_cast<std::int64_t>(skipped), std::move(where),
                                problem.empty() ? Value{} : Value{std::move(problem)}, pipe.sends() ? Value{} : Value{pipe.statement}, pipe.sends() ? Value{pipe.stream} : Value{}});
        }
        return st;
    }
    if (tname.text == "information_schema.continuous_views") {
        src.schema.columns = {
            {"view_name", ColumnType::TEXT, false, false},
            {"table_name", ColumnType::TEXT, false, false},
            {"up_to_date", ColumnType::BOOL, false, false},
            {"last_error", ColumnType::TEXT, true, false},
        };
        std::vector<MvccRow> rows;
        auto st = qctx.store.scan_prefix(qctx.tx, std::string(streams::views_root), &rows);
        for (const auto &r : rows) {
            streams::ContinuousView view;
            bool behind = false;
            if (st.ok()) st = streams::decode(r.value, view);
            if (st.ok()) st = streams::is_behind(qctx.store, qctx.tx, view.number, behind);
            if (!st.ok()) return st;
            auto name = r.key.substr(streams::views_root.size());
            const auto problem = SqlAccess::view_error(qctx.db, name);
            // The text can have values of rows.
            src.rows.push_back({std::move(name), view.table, !behind, problem.empty() ? Value{} : Value{qctx.caller_is_admin ? problem : "The view could not be brought up to date"}});
        }
        return st;
    }
    if (tname.text == "information_schema.foreign_tables") {
        src.schema.columns = {
            {"foreign_table_name", ColumnType::TEXT, false, false},
            {"foreign_server_name", ColumnType::TEXT, false, false},
            {"options", ColumnType::TEXT, false, false},
        };
        std::vector<MvccRow> rows;
        auto st = qctx.store.scan_prefix(qctx.tx, std::string(foreign::tables_root), &rows);
        for (const auto &r : rows) {
            foreign::Table table;
            if (st.ok()) st = foreign::decode(r.value, table);
            if (!st.ok()) return st;
            src.rows.push_back({r.key.substr(foreign::tables_root.size()), table.server, foreign::to_text(table.options)});
        }
        return st;
    }
    if (tname.text == "information_schema.triggers") {
        src.schema.columns = {
            {"trigger_name", ColumnType::TEXT, false, false},
            {"event_object_table", ColumnType::TEXT, false, false},
            {"action_timing", ColumnType::TEXT, false, false},
            {"event_manipulation", ColumnType::TEXT, false, false},
            {"action_orientation", ColumnType::TEXT, false, false},
            {"language_version", ColumnType::TEXT, false, false},
        };
        std::vector<MvccRow> rows;
        auto st = qctx.store.scan_prefix(qctx.tx, "__sys/triggers/", &rows);
        if (!st.ok()) return st;
        for (const auto &r : rows) {
            const std::string rest = r.key.substr(std::string_view("__sys/triggers/").size());
            const auto slash = rest.find('/');
            if (slash == std::string::npos) continue;
            const std::string tbl = rest.substr(0, slash);
            const std::string tnm = rest.substr(slash + 1);
            sql_meta::StoredTrigger tr;
            st = sql_meta::decode_trigger(r.value, tbl, tnm, tr);
            if (!st.ok()) return st;
            src.rows.push_back({tr.name, tr.table,
                                std::string(tr.timing == sql::TriggerTiming::Before ? "BEFORE" : "AFTER"),
                                std::string(tr.event == sql::TriggerEvent::Insert ? "INSERT" :
                                            tr.event == sql::TriggerEvent::Update ? "UPDATE" : "DELETE"),
                                std::string(tr.for_statement ? "STATEMENT" : "ROW"), std::string(tr.revision == 0 ? "old" : script::language_version)});
        }
        std::vector<ddl_triggers::Trigger> of_database;
        st = ddl_triggers::load(qctx.store, qctx.tx, of_database);
        for (const auto &trigger : of_database) {
            src.rows.push_back({trigger.script.name, std::string("DATABASE"), std::string(trigger.script.timing == sql::TriggerTiming::Before ? "BEFORE" : "AFTER"),
                                ddl_triggers::names_of(trigger.events), std::string("STATEMENT"), std::string(script::language_version)});
        }
        return st;
    }
    if (tname.text == "information_schema.spatial_ref_sys") {
        src.schema.columns = {{"srid", ColumnType::INT64, false, false}, {"name", ColumnType::TEXT, false, false}, {"unit", ColumnType::TEXT, false, false}};
        for (const auto &system : earth::systems()) src.rows.push_back({std::int64_t{system.srid}, system.name, std::string(system.degrees ? "degree" : "metre")});
        return Status::Ok();
    }
    if (tname.text == "information_schema.table_constraints") {
        src.schema.columns = {
            {"table_name", ColumnType::TEXT, false, false},
            {"constraint_type", ColumnType::TEXT, false, false},
            {"detail", ColumnType::TEXT, false, false},
            {"constraint_name", ColumnType::TEXT, false, false}, // What ALTER TABLE knows it by
        };
        std::vector<TableSchema> tables;
        auto st = qctx.catalog.list_tables(qctx.tx, &tables);
        if (!st.ok()) return st;
        for (const auto &t : tables) {
            for (const auto &c : t.columns) {
                if (c.primary_key) src.rows.push_back({t.name, std::string("PRIMARY KEY"), c.name, std::string("PRIMARY")});
            }
            sql_meta::TableExtendedMeta meta;
            st = sql_meta::load_table_meta(qctx.store, qctx.tx, t.name, meta);
            if (!st.ok()) return st;
            if (!meta.composite_pk.empty()) {
                src.rows.push_back({t.name, std::string("PRIMARY KEY"), std::string("COMPOSITE"), std::string("PRIMARY")});
            }
            for (std::size_t i = 0; i < meta.foreign_keys.size(); ++i) {
                src.rows.push_back({t.name, std::string("FOREIGN KEY"), meta.foreign_keys[i].ref_table, meta.key_name(i)});
            }
            for (std::size_t i = 0; i < meta.table_checks.size(); ++i) {
                if (meta.check_name(i).starts_with(governance::refusing_prefix)) continue; // See quality_rules
                src.rows.push_back({t.name, std::string("CHECK"), meta.table_checks[i], meta.check_name(i)});
            }
            for (const auto &column : meta.columns) {
                if (!column.check_sql.empty()) src.rows.push_back({t.name, std::string("CHECK"), column.check_sql, "check_" + column.name});
            }
        }
        return Status::Ok();
    }
    if (tname.text == "information_schema.key_column_usage") {
        src.schema.columns = {
            {"table_name", ColumnType::TEXT, false, false},
            {"constraint_name", ColumnType::TEXT, false, false},
            {"constraint_type", ColumnType::TEXT, false, false},
            {"column_name", ColumnType::TEXT, false, false},
            {"ordinal_position", ColumnType::INT64, false, false},
            {"referenced_table_name", ColumnType::TEXT, true, false},
            {"referenced_column_name", ColumnType::TEXT, true, false},
            {"delete_rule", ColumnType::TEXT, true, false},
        };
        std::vector<TableSchema> tables;
        auto st = qctx.catalog.list_tables(qctx.tx, &tables);
        if (!st.ok()) return st;
        const Value none = std::monostate{};
        for (const auto &t : tables) {
            sql_meta::TableExtendedMeta meta;
            st = sql_meta::load_table_meta(qctx.store, qctx.tx, t.name, meta);
            if (!st.ok()) return st;
            auto key = meta.composite_pk;
            for (const auto &c : t.columns) {
                if (key.empty() && c.primary_key) key.push_back(c.name);
            }
            for (std::size_t i = 0; i < key.size(); ++i) {
                src.rows.push_back({t.name, std::string("PRIMARY"), std::string("PRIMARY KEY"), key[i],
                                    static_cast<std::int64_t>(i + 1U), none, none, none});
            }
            for (std::size_t f = 0; f < meta.foreign_keys.size(); ++f) {
                const auto &fk = meta.foreign_keys[f];
                const auto name = meta.key_name(f);
                for (std::size_t i = 0; i < fk.columns.size(); ++i) {
                    src.rows.push_back({t.name, name, std::string("FOREIGN KEY"), fk.columns[i], static_cast<std::int64_t>(i + 1U),
                                        fk.ref_table, i < fk.ref_columns.size() ? Value(fk.ref_columns[i]) : none,
                                        std::string(fk.on_delete == sql::OnDeleteAction::Cascade ? "CASCADE" : "RESTRICT")});
                }
            }
        }
        return Status::Ok();
    }
    if (tname.text == "information_schema.indexes") {
        src.schema.columns = {
            {"table_name", ColumnType::TEXT, false, false},
            {"index_name", ColumnType::TEXT, false, false},
            {"column_name", ColumnType::TEXT, false, false},
            {"ordinal_position", ColumnType::INT64, false, false},
            {"is_unique", ColumnType::BOOL, false, false},
            {"index_type", ColumnType::TEXT, false, false},
            {"language", ColumnType::TEXT, true, false},
        };
        std::vector<TableSchema> tables;
        auto st = qctx.catalog.list_tables(qctx.tx, &tables);
        if (!st.ok()) return st;
        for (const auto &t : tables) {
            const auto add = [&](const std::string &name, const std::vector<std::string> &columns, bool unique,
                                 sql::IndexKind kind = sql::IndexKind::BTree, const std::string &language = {}) {
                for (std::size_t i = 0; i < columns.size(); ++i) {
                    src.rows.push_back({t.name, name, columns[i], static_cast<std::int64_t>(i + 1U), unique, std::string(sql_indexes::name_of(kind)),
                                        language.empty() ? Value{std::monostate{}} : Value{language}});
                }
            };
            for (const auto &index : t.indexes) add(index.name, index.column_names, index.unique);
            sql_meta::TableExtendedMeta meta;
            st = sql_meta::load_table_meta(qctx.store, qctx.tx, t.name, meta);
            if (!st.ok()) return st;
            for (const auto &index : meta.composite_indexes) add(index.name, index.columns, index.unique, index.kind, index.language);
        }
        return Status::Ok();
    }
    if (tname.text == "information_schema.column_storage") {
        src.schema.columns = {
            {"table_name", ColumnType::TEXT, false, false},
            {"column_name", ColumnType::TEXT, false, false},
            {"methods", ColumnType::TEXT, false, false},
            {"block_count", ColumnType::INT64, false, false},
            {"row_count", ColumnType::INT64, false, false},
            {"stored_bytes", ColumnType::INT64, false, false},
            {"raw_bytes", ColumnType::INT64, false, false},
        };
        std::vector<TableSchema> tables;
        auto st = qctx.catalog.list_tables(qctx.tx, &tables);
        for (std::size_t t = 0; t < tables.size() && st.ok(); ++t) {
            TableStorageKind kind = TableStorageKind::Row;
            st = qctx.get_storage_kind(tables[t].name, kind);
            if (!st.ok() || kind != TableStorageKind::Column) continue;
            std::vector<ColumnUse> uses;
            st = ColumnStore(qctx.store, qctx.catalog).describe(qctx.tx, tables[t], uses);
            for (std::size_t c = 0; c < uses.size() && st.ok(); ++c) {
                const auto &use = uses[c];
                src.rows.push_back({tables[t].name, tables[t].columns[c].name, use.methods, static_cast<std::int64_t>(use.blocks),
                                    static_cast<std::int64_t>(use.rows), static_cast<std::int64_t>(use.bytes),
                                    static_cast<std::int64_t>(use.raw_bytes)});
            }
        }
        return st;
    }
    if (tname.text == "information_schema.table_statistics") {
        src.schema.columns = {
            {"table_name", ColumnType::TEXT, false, false},
            {"row_count", ColumnType::INT64, false, false},
            {"column_name", ColumnType::TEXT, false, false},
            {"ndv", ColumnType::INT64, false, false},
            {"null_fraction", ColumnType::DOUBLE, false, false},
        };
        std::vector<MvccRow> srows;
        auto st = qctx.store.scan_prefix(qctx.tx, "__sys/stats/", &srows);
        if (!st.ok()) return st;
        for (const auto &r : srows) {
            const std::string tbl = r.key.substr(std::string_view("__sys/stats/").size());
            sql_meta::StoredTableStats sts;
            st = sql_meta::decode_table_stats(r.value, sts);
            if (!st.ok()) return st;
            for (const auto &cs : sts.columns) {
                src.rows.push_back({tbl, static_cast<std::int64_t>(sts.row_count), cs.name,
                                    static_cast<std::int64_t>(cs.ndv), cs.null_fraction});
            }
        }
        return Status::Ok();
    }
    if (tname.text == "information_schema.metrics") {
        src.schema.columns = {
            {"metric_name", ColumnType::TEXT, false, false},
            {"metric_value", ColumnType::INT64, false, false},
        };
        const auto ms = qctx.db.monitor().snapshot();
        src.rows.push_back({std::string("queries_total"), static_cast<std::int64_t>(ms.queries_total)});
        src.rows.push_back({std::string("errors_total"), static_cast<std::int64_t>(ms.errors_total)});
        src.rows.push_back({std::string("tx_commits"), static_cast<std::int64_t>(ms.tx_commits)});
        src.rows.push_back({std::string("tx_rollbacks"), static_cast<std::int64_t>(ms.tx_rollbacks)});
        src.rows.push_back({std::string("plan_cache_hits"), static_cast<std::int64_t>(ms.plan_cache_hits)});
        src.rows.push_back({std::string("plan_cache_misses"), static_cast<std::int64_t>(ms.plan_cache_misses)});
        src.rows.push_back({std::string("slow_queries_total"), static_cast<std::int64_t>(ms.slow_queries_total)});
        src.rows.push_back({std::string("vacuum_runs"), static_cast<std::int64_t>(ms.vacuum_runs)});
        src.rows.push_back({std::string("analyze_runs"), static_cast<std::int64_t>(ms.analyze_runs)});
        src.rows.push_back({std::string("shared_queries"), static_cast<std::int64_t>(ms.shared_queries)});
        return Status::Ok();
    }
    if (tname.text == "information_schema.locks") {
        src.schema.columns = {
            {"transaction_id", ColumnType::INT64, false, false},
            {"username", ColumnType::TEXT, false, false},
            {"table_name", ColumnType::TEXT, true, false},
            {"lock_target", ColumnType::TEXT, false, false},
            {"lock_mode", ColumnType::TEXT, false, false},
            {"is_granted", ColumnType::BOOL, false, false},
            {"lock_count", ColumnType::INT64, false, false},
            {"waiting_ms", ColumnType::INT64, true, false},
        };
        std::vector<TableSchema> tables;
        const auto status = qctx.catalog.list_tables(qctx.tx, &tables);
        if (!status.ok()) return status;
        std::map<std::string, std::string, std::less<>> names;
        for (const auto &table : tables) names[std::to_string(table.table_id)] = table.name;
        constexpr std::string_view table_key = "__sys/tables/";
        std::map<std::vector<Value>, std::pair<std::int64_t, std::int64_t>> groups; // Number of locks, longest wait
        for (const auto &lock : qctx.store.locks(100000U)) {
            const std::string_view key = lock.key;
            Value table = std::monostate{};
            std::string target = "INTERNAL";
            if (key.starts_with(table_key)) {
                table = std::string(key.substr(table_key.size()));
                target = "TABLE";
            } else if (const auto slash = key.find('/'); slash != std::string_view::npos) {
                const auto id = key.substr(slash + 1U, key.find('/', slash + 1U) - slash - 1U);
                const auto name = names.find(id);
                if (name != names.end()) table = name->second;
                const auto kind = key.substr(0, slash);
                if (kind == "__row" || kind == "__coldelta") target = "ROW";
                else if (kind == "__idx" || kind == "__midx" || kind == "__colidx") target = "INDEX";
            }
            // Whoever changes rows of a table keeps its definition as it is.
            const char *mode = lock.mode == framework::LockMode::EXCLUSIVE ? "EXCLUSIVE"
                             : lock.mode == framework::LockMode::GUARD && target == "TABLE" ? "ROWS" : "SHARE";
            auto &[number, wait] = groups[{static_cast<std::int64_t>(lock.tx_id), lock.owner, std::move(table), std::move(target),
                                           std::string(mode), lock.granted}];
            ++number;
            wait = std::max(wait, static_cast<std::int64_t>(lock.waiting.count()));
        }
        for (const auto &[group, numbers] : groups) {
            auto &row = src.rows.emplace_back(group);
            row.push_back(numbers.first);
            row.push_back(std::get<bool>(group.back()) ? Value{std::monostate{}} : Value{numbers.second});
        }
        return Status::Ok();
    }
    if (tname.text == "information_schema.slow_queries") {
        src.schema.columns = {
            {"seq", ColumnType::INT64, false, false},
            {"timestamp_utc", ColumnType::TEXT, false, false},
            {"username", ColumnType::TEXT, false, false},
            {"duration_us", ColumnType::INT64, false, false},
            {"sql_text", ColumnType::TEXT, false, false},
        };
        for (const auto &sq : qctx.db.monitor().slow_queries()) {
            src.rows.push_back({static_cast<std::int64_t>(sq.seq), sq.timestamp_utc, sq.username,
                                static_cast<std::int64_t>(sq.duration_us), sq.sql_text});
        }
        return Status::Ok();
    }
    if (tname.text == "information_schema.cluster_partitions") {
        src.schema.columns = {
            {"table_name", ColumnType::TEXT, false, false},
            {"partition_name", ColumnType::TEXT, false, false},
            {"server_name", ColumnType::TEXT, false, false},
            {"state", ColumnType::TEXT, false, false},
        };
        return SqlAccess::cluster_partitions(qctx.db, qctx.tx, src.rows);
    }
    if (tname.text == "information_schema.cluster_servers") {
        src.schema.columns = {
            {"server_name", ColumnType::TEXT, false, false},
            {"role", ColumnType::TEXT, false, false},
            {"state", ColumnType::TEXT, false, false},
            {"client_address", ColumnType::TEXT, false, false},
            {"cluster_address", ColumnType::TEXT, false, false},
            {"votes", ColumnType::BOOL, false, false},
            {"applied_index", ColumnType::INT64, false, false},
            {"delay_ms", ColumnType::INT64, true, false},
            {"running_statements", ColumnType::INT64, true, false},
        };
        for (const auto &s : SqlAccess::cluster_servers(qctx.db)) {
            src.rows.push_back({s.name, s.role, s.state, s.client_address, s.address, s.votes, static_cast<std::int64_t>(s.applied_index),
                                s.delay_ms < 0 ? Value{} : Value{s.delay_ms}, s.running < 0 ? Value{} : Value{s.running}});
        }
        return Status::Ok();
    }
    if (tname.text == "information_schema.object_usage") {
        src.schema.columns = {
            {"object_type", ColumnType::TEXT, false, false},
            {"object_name", ColumnType::TEXT, false, false},
            {"table_name", ColumnType::TEXT, true, false},
            {"size_bytes", ColumnType::INT64, true, false},
            {"known_since", ColumnType::TEXT, true, false},
            {"last_read", ColumnType::TEXT, true, false},
            {"last_write", ColumnType::TEXT, true, false},
            {"unused_days", ColumnType::INT64, true, false},
            {"needed_for", ColumnType::TEXT, true, false},
        };
        std::vector<ObjectUsage> objects;
        const auto st = SqlAccess::object_usage(qctx.db, qctx.tx, objects);
        if (!st.ok()) return st;
        const auto now = times::now().micros;
        const auto text = [](const std::string &value) { return value.empty() ? Value{} : Value{value}; };
        const auto moment = [](std::int64_t micros) { return micros == 0 ? Value{} : Value{times::to_text(times::Moment{micros, false})}; };
        for (const auto &object : objects) {
            const auto days = object_usage::unused_days(object.use, now);
            src.rows.push_back({object.type, object.name, text(object.table), object.bytes ? Value{static_cast<std::int64_t>(*object.bytes)} : Value{}, moment(object.use.since),
                                moment(object.use.read), moment(object.use.written), days ? Value{*days} : Value{}, text(object.needed_for)});
        }
        return Status::Ok();
    }
    if (tname.text == "information_schema.components") {
        src.schema.columns = {
            {"name", ColumnType::TEXT, false, false},
            {"version", ColumnType::TEXT, false, false},
            {"status", ColumnType::TEXT, false, false},
            {"problem_id", ColumnType::TEXT, true, false},
            {"severity", ColumnType::TEXT, true, false},
            {"fixed_in", ColumnType::TEXT, true, false},
            {"summary", ColumnType::TEXT, true, false},
        };
        const auto text = [](const std::string &value) { return value.empty() ? Value{} : Value{value}; };
        for (const auto &line : SqlAccess::components(qctx.db).lines) {
            const auto problem = line.problem.value_or(framework::SecurityProblem{});
            src.rows.push_back({line.component.name, line.component.version, std::string(framework::to_text(line.state)), text(problem.id), text(problem.severity),
                                text(problem.fixed), text(problem.summary)});
        }
        return Status::Ok();
    }
    if (tname.text == "information_schema.health") {
        auto health = SqlAccess::health(qctx.db);
        src.schema.columns = std::move(health.columns);
        src.rows = std::move(health.rows);
        return Status::Ok();
    }
    if (tname.text == "information_schema.schemata") {
        src.schema.columns = {
            {"schema_name", ColumnType::TEXT, false, false},
            {"owner", ColumnType::TEXT, false, false},
        };
        src.rows.push_back({std::string("public"), std::string("system")});
        src.rows.push_back({std::string("information_schema"), std::string("system")});
        std::vector<MvccRow> srows;
        auto st = qctx.store.scan_prefix(qctx.tx, "__sys/schemas/", &srows);
        if (!st.ok()) return st;
        for (const auto &r : srows) {
            src.rows.push_back({r.key.substr(std::string_view("__sys/schemas/").size()),
                                std::string(r.value.begin(), r.value.end())});
        }
        return Status::Ok();
    }
    if (tname.text == "information_schema.sequences") {
        src.schema.columns = {
            {"sequence_name", ColumnType::TEXT, false, false},
            {"current_value", ColumnType::INT64, false, false},
            {"increment_by", ColumnType::INT64, false, false},
        };
        std::vector<MvccRow> srows;
        auto st = qctx.store.scan_prefix(qctx.tx, "__sys/sequences/", &srows);
        if (!st.ok()) return st;
        for (const auto &r : srows) {
            sql_meta::StoredSequence sq;
            st = sql_meta::decode_sequence(r.value, sq);
            if (!st.ok()) return st;
            src.rows.push_back({sq.name, sq.current_value, sq.increment_by});
        }
        return Status::Ok();
    }
    if (tname.text == "information_schema.object_dependencies") {
        src.schema.columns = {
            {"object_type", ColumnType::TEXT, false, false},
            {"object_name", ColumnType::TEXT, false, false},
            {"depends_on_table", ColumnType::TEXT, false, false},
        };
        std::vector<TableSchema> tables;
        auto st = qctx.catalog.list_tables(qctx.tx, &tables);
        if (!st.ok()) return st;
        for (const auto &t : tables) {
            sql_meta::TableExtendedMeta meta;
            st = sql_meta::load_table_meta(qctx.store, qctx.tx, t.name, meta);
            if (!st.ok()) return st;
            for (const auto &fk : meta.foreign_keys) {
                src.rows.push_back({std::string("FOREIGN_KEY"), t.name, fk.ref_table});
            }
        }
        std::vector<MvccRow> trows;
        st = qctx.store.scan_prefix(qctx.tx, "__sys/triggers/", &trows);
        if (!st.ok()) return st;
        for (const auto &r : trows) {
            const std::string rest = r.key.substr(std::string_view("__sys/triggers/").size());
            const auto slash = rest.find('/');
            if (slash == std::string::npos) continue;
            src.rows.push_back({std::string("TRIGGER"), rest.substr(slash + 1), rest.substr(0, slash)});
        }
        std::vector<MvccRow> grows;
        st = qctx.store.scan_prefix(qctx.tx, std::string(graphs::root), &grows);
        if (!st.ok()) return st;
        for (const auto &r : grows) {
            const auto sources = sql_deps::query_sources(std::string(r.value.begin(), r.value.end()));
            for (const auto &t : tables) {
                if (sources.contains(t.name)) src.rows.push_back({std::string("PROPERTY_GRAPH"), r.key.substr(graphs::root.size()), t.name});
            }
        }
        std::vector<MvccRow> vrows;
        st = qctx.store.scan_prefix(qctx.tx, "__sys/views/", &vrows);
        if (!st.ok()) return st;
        for (const auto &r : vrows) {
            const std::string vn = r.key.substr(std::string_view("__sys/views/").size());
            sql_meta::StoredView sv;
            if (sql_meta::decode_view(r.value, vn, sv).ok()) {
                const auto sources = sql_deps::query_sources(sv.select_sql);
                for (const auto &t : tables) {
                    if (sources.contains(t.name)) src.rows.push_back({std::string("VIEW"), vn, t.name});
                }
            }
        }
        return Status::Ok();
    }
    return error(UGARIT_ERR_NOT_FOUND, "Unknown information_schema table: " + tname.text);
}

// Cells one join or recursive CTE may hold.

// Whether two expressions of one query always have the same value.
bool same_expression(const Expr &a, const Expr &b, const std::vector<CombinedCol> &cols) {
    if (a.kind != b.kind) return false;
    const auto same = [&](const std::shared_ptr<Expr> &x, const std::shared_ptr<Expr> &y) {
        return x && y ? same_expression(*x, *y, cols) : !x && !y;
    };
    switch (a.kind) {
    case Expr::Kind::Literal:
        return a.literal.value == b.literal.value;
    case Expr::Kind::ColumnRef: {
        std::size_t x = 0, y = 0;
        return resolve_combined_column(cols, a.qualifier, a.column, x).ok() &&
               resolve_combined_column(cols, b.qualifier, b.column, y).ok() && x == y;
    }
    case Expr::Kind::Unary:
        if (a.unary_op != b.unary_op) return false;
        break;
    case Expr::Kind::Binary:
        if (a.binary_op != b.binary_op) return false;
        break;
    case Expr::Kind::Cast:
        if (a.cast_type != b.cast_type) return false;
        break;
    case Expr::Kind::FuncCall:
        if (a.func_name != b.func_name || a.distinct != b.distinct || a.star_arg != b.star_arg || a.window || b.window) return false;
        break;
    case Expr::Kind::Like:
    case Expr::Kind::Between:
    case Expr::Kind::InList:
        if (a.negated != b.negated) return false;
        break;
    case Expr::Kind::Case:
        if (a.when_clauses.size() != b.when_clauses.size()) return false;
        for (std::size_t i = 0; i < a.when_clauses.size(); ++i) {
            if (!same(a.when_clauses[i].when_expr, b.when_clauses[i].when_expr) ||
                !same(a.when_clauses[i].then_expr, b.when_clauses[i].then_expr)) return false;
        }
        break;
    default: // Subqueries and window functions
        return false;
    }
    if (!same(a.lhs, b.lhs) || !same(a.rhs, b.rhs) || !same(a.third, b.third) || a.args.size() != b.args.size()) return false;
    for (std::size_t i = 0; i < a.args.size(); ++i) {
        if (!same(a.args[i], b.args[i])) return false;
    }
    return true;
}

// Names of columns in a query, also in the queries inside it
struct Mentioned {
    std::unordered_set<std::string> names;

    void add(const Expr *expr) {
        if (expr == nullptr) return;
        if (expr->kind == Expr::Kind::ColumnRef) names.insert(expr->column.text);
        for (const auto *part : {expr->lhs.get(), expr->rhs.get(), expr->third.get()}) add(part);
        for (const auto &arg : expr->args) add(arg.get());
        for (const auto &branch : expr->when_clauses) {
            add(branch.when_expr.get());
            add(branch.then_expr.get());
        }
        if (expr->window) {
            for (const auto &part : expr->window->partition_by) add(part.get());
            for (const auto &key : expr->window->order_by) add(key.expr.get());
        }
        if (expr->subquery) add(*expr->subquery);
    }
    void add(const Select &select) {
        if (select.graph) { // Its conditions can use columns of the query around it.
            for (const auto &pattern : select.graph->patterns) {
                for (const auto &element : pattern.elements) add(element.where.get());
            }
            add(select.graph->where.get());
            for (const auto &item : select.graph->columns) add(item.expr.get());
        }
        for (const auto &cte : select.ctes) {
            if (cte.query) add(*cte.query);
        }
        if (select.from_subquery) add(*select.from_subquery);
        for (const auto &join : select.joins) {
            if (join.derived_subquery) add(*join.derived_subquery);
            names.insert(join.left_column.text);
            names.insert(join.right_column.text);
            add(join.on_expr.get());
        }
        for (const auto &item : select.items) {
            names.insert(item.column.text);
            add(item.expr.get());
        }
        for (const auto &name : select.columns) names.insert(name.text);
        for (const auto &item : select.group_by) names.insert(item.column.text);
        if (select.where) names.insert(select.where->column.text);
        add(select.where_expr.get());
        for (const auto &expr : select.group_by_exprs) add(expr.get());
        add(select.having_expr.get());
        for (const auto &key : select.order_by) add(key.expr.get());
        for (const auto &other : select.unions) {
            if (other.right) add(*other.right);
        }
    }
};

// Finds the rows with a value in one column. Equal values are in the order of the rows.
class KeyIndex {
public:
    static constexpr std::uint32_t none = batches::HashTable::none;

    // Mixed numbers are compared as DOUBLE.
    KeyIndex(const std::vector<Row> &rows, std::size_t column, bool only_bigint, bool as_double)
        : only_bigint_(only_bigint), as_double_(as_double), column_(column), next_(rows.size(), none), last_(rows.size(), none) {
        for (std::size_t i = 0; i < rows.size(); ++i) {
            const auto &value = rows[i][column];
            if (is_null_val(value) || (only_bigint_ && !std::holds_alternative<std::int64_t>(value))) continue;
            const auto row = static_cast<std::uint32_t>(i);
            const auto hash = hash_of(value);
            const auto head = table_.find(hash, [&](std::uint32_t other) { return same(rows[other][column], value); });
            if (head == none) table_.add(hash, row);
            else next_[last_[head]] = row;
            last_[head == none ? row : head] = row;
        }
    }

    // rows: those that the index was made of
    [[nodiscard]] std::uint32_t first(const Value &value, const std::vector<Row> &rows) const {
        if (is_null_val(value)) return none;
        return table_.find(hash_of(value), [&](std::uint32_t row) { return same(rows[row][column_], value); });
    }
    [[nodiscard]] std::uint32_t next(std::size_t row) const { return next_[row]; }

    // The first match for each row of a batch
    void first(const batches::Vector &keys, const std::vector<std::uint8_t> &on, const std::vector<Row> &rows, std::vector<std::uint32_t> &out) const {
        const auto *used = &keys;
        batches::Vector real;
        if (as_double_ && keys.kind == batches::Kind::Whole) {
            real.start(batches::Kind::Real, keys.rows);
            for (std::size_t i = 0; i < keys.rows; ++i) real.real[i] = static_cast<double>(keys.whole[i]);
            real.nulls = keys.nulls;
            used = &real;
        }
        std::vector<std::uint64_t> hashes;
        batches::hash_all(*used, hashes);
        out.assign(keys.rows, none);
        for (std::size_t i = 0; i < keys.rows; ++i) {
            if (on[i] == 0U || used->null(i)) continue;
            out[i] = table_.find(hashes[i], [&](std::uint32_t row) {
                const auto &value = rows[row][column_];
                const auto *whole = as_double_ ? std::get_if<std::int64_t>(&value) : nullptr;
                return whole != nullptr ? batches::same_value(*used, i, static_cast<double>(*whole)) : batches::same_value(*used, i, value);
            });
        }
    }

    [[nodiscard]] static std::string text_of(const Value &value, bool as_double) {
        const auto *whole = std::get_if<std::int64_t>(&value);
        return value_key(as_double && whole ? Value{static_cast<double>(*whole)} : value);
    }
    [[nodiscard]] static std::size_t memory(std::size_t rows) { return 64U * rows; }

private:
    [[nodiscard]] Value plain(const Value &value) const {
        const auto *whole = as_double_ ? std::get_if<std::int64_t>(&value) : nullptr;
        return whole != nullptr ? Value{static_cast<double>(*whole)} : value;
    }
    [[nodiscard]] std::uint64_t hash_of(const Value &value) const { return as_double_ ? batches::hash_of(plain(value)) : batches::hash_of(value); }
    [[nodiscard]] bool same(const Value &a, const Value &b) const {
        return as_double_ ? batches::same_value(plain(a), plain(b)) : batches::same_value(a, b);
    }

    bool only_bigint_;
    bool as_double_;
    std::size_t column_;
    std::vector<std::uint32_t> next_;
    std::vector<std::uint32_t> last_; // Of the rows with the same key, for the first of them
    batches::HashTable table_;
};

// Into how many parts rows are divided so that one part fits in memory
std::size_t part_count(std::size_t bytes) { return std::clamp<std::size_t>(2U * bytes / statement_limits.room() + 1U, 4U, 64U); }

std::size_t part_of(std::uint64_t hash, std::size_t level, std::size_t parts) {
    // Each level divides in another way.
    std::uint64_t mixed = hash + (level + 1U) * 0x9E3779B97F4A7C15ULL;
    mixed = (mixed ^ (mixed >> 30U)) * 0xBF58476D1CE4E5B9ULL;
    mixed = (mixed ^ (mixed >> 27U)) * 0x94D049BB133111EBULL;
    return static_cast<std::size_t>((mixed ^ (mixed >> 31U)) % parts);
}

std::size_t part_of(std::string_view key, std::size_t level, std::size_t parts) {
    return part_of(std::uint64_t{std::hash<std::string_view>{}(key)}, level, parts);
}

// A function with another result each time
bool changes_by_itself(const Expr &call) {
    static const std::unordered_set<std::string_view> names{"now", "current_date", "current_time", "current_timestamp"};
    return names.contains(call.func_name) || (call.args.empty() && (call.func_name == "unix_timestamp" || call.func_name == "epoch_seconds"));
}

std::vector<RowSet> new_parts(std::size_t count) {
    std::vector<RowSet> parts;
    for (std::size_t i = 0; i < count; ++i) parts.emplace_back(RowSet::Place::Disk);
    return parts;
}

// The rows of the FROM clause, one after the other. Only the smaller sides of
// the joins are held in memory. If they do not fit, both sides are divided by
// the key into parts on disk that do.
class FromRows {
public:
    FromRows(QueryContext &qctx, const Select &select, const EvalScope *outer, std::size_t depth)
        : qctx_(qctx), select_(select), outer_(outer), depth_(depth) {}

    sql_planner::Plan plan;
    std::vector<CombinedCol> cols;

    // Opens the tables and makes the plan.
    Status open(const sql_planner::LogicalPlan &logical);
    // Lets other servers read the partitions that only they have, when that saves something. Null: this one reads
    // everything. here: whether there is something left to read. groups: they send groups, else rows
    Status send_parts(bool grouped, bool windows, std::unique_ptr<cluster::RemoteParts> &parts, bool &here);
    // Reads only these partitions of a table.
    void read_only(std::size_t source, const std::vector<std::string> &partitions) {
        if (source < plan.scans.size()) plan.scans[source].among = std::make_shared<const std::vector<std::string>>(partitions);
    }
    // Reads the sides of the joins that must be complete before the first row.
    Status prepare();
    // Whether the rows come in the order that the plan promises. Known after prepare.
    [[nodiscard]] bool in_order() const { return in_order_; }
    // One visitor for each thread. ended is called after each part of the rows. Those with
    // higher numbers come later in the order of the rows, and all numbers from 0 on are used.
    using Ended = std::function<Status(std::size_t lane, std::uint64_t part)>;
    // Gets many rows at once, if it can work with them. Else the visitor for rows gets those that are still on.
    using BatchVisitor = std::function<Status(std::size_t lane, Batch &batch, bool &handled)>;
    Status read(const std::vector<RowVisitor> &visits, const BatchVisitor &visit_batch, const Ended &ended);
    // Null: the thread of the session reads, one row after the other.
    [[nodiscard]] framework::Parallel *parallel() const { return parallel_.get(); }
    void stops_early() { parallel_.reset(); } // The visitor does not want all rows.
    // Of the row that the visitor of a lane has. Grows in the order of the rows. In a
    // batch, the first row has the next position.
    [[nodiscard]] std::uint64_t position(std::size_t lane) const { return lanes_[lane].part << part_bits | lanes_[lane].row; }

private:
    static constexpr unsigned part_bits = 36U;
    // Expressions that must all be true, for batches
    struct Conditions {
        Conditions(const std::vector<CombinedCol> &cols, batches::Program::ByRow by_row) : program(cols, std::move(by_row)) {}
        batches::Program program;
        std::vector<std::size_t> numbers;
        bool good = true;
    };
    // What one thread works with
    struct Lane {
        const RowVisitor *visit = nullptr;
        std::size_t until = std::numeric_limits<std::size_t>::max(); // Rows before this join are only collected.
        RowSet collected;
        std::vector<std::vector<bool>> matched; // For each join, the right rows with a partner
        std::vector<std::uint64_t> after;       // Rows of each join
        std::uint64_t part = 0, row = 0;
        std::uint64_t read = 0, kept = 0;
        const BatchVisitor *visit_batch = nullptr;
        std::vector<std::unique_ptr<Conditions>> conditions; // Of the joins
    };
    using LaneVisitor = std::function<Status(Lane &lane, Row &&row, bool &done)>;
    using LaneBatches = std::function<Status(Lane &lane, Batch &batch, bool &done)>;

    using JoinMethod = sql_planner::JoinMethod;

    // Rows in memory that are looked up by their key
    struct Side {
        std::vector<Row> rows;
        std::optional<KeyIndex> index;
        MemoryHold held;
    };
    enum class Way { Probe, Merge, CollectLeft, ByIndex, Parts, Blocks, Lateral };
    struct Join {
        const sql_planner::Step *step = nullptr;
        std::vector<CombinedCol> cols; // Of the rows so far and the new ones
        std::size_t left_width = 0, left_key = 0, right_key = 0;
        std::vector<const Expr *> conditions;
        bool keyed = false, only_bigint = true, as_double = false;
        std::vector<CombinedCol> left_cols; // For Lateral
        const Select *call = nullptr;
        Way way = Way::Probe;
        Side right;
        std::size_t right_count = 0; // When rows without a partner are part of the result
        std::size_t first = 0; // For Merge: of the right rows with the key of the row before
        RowSet left;
        RowSet right_rows;
        std::vector<RowSet> left_parts, right_parts;

        [[nodiscard]] bool keeps_left() const { return step->kind == JoinKind::Left || step->kind == JoinKind::Full; }
        [[nodiscard]] bool keeps_right() const { return step->kind == JoinKind::Right || step->kind == JoinKind::Full; }
    };
    static constexpr std::size_t batch_rows = 4096U; // Whose keys are looked up together
    static constexpr std::size_t max_level = 4U;

    // Reads a table in batches, with several threads if it is large enough. ended gets numbers
    // from 0 on.
    Status share(std::size_t source, const LaneVisitor &visit, const LaneBatches &visit_batch, const Ended &ended, bool &shared);
    // Sends the rows of a table through the joins from number first on. enter pushes a row into them, and enter_batch many.
    Status flow(std::size_t source, std::size_t first, const LaneVisitor &enter, const LaneBatches &enter_batch, const Ended &ended, bool &done);
    Status push(Lane &lane, std::size_t number, Batch &batch, bool &done);
    // The rows of a batch with their matches among rows in memory, which can be the left side
    Status join_batch(Lane &lane, std::size_t number, const Side &side, bool side_is_left, Batch &batch, bool &done);
    Status finish_pairs(Lane &lane, std::size_t number, const Side &side, bool side_is_left, Batch &batch, std::vector<std::uint32_t> &places,
                        std::vector<std::uint32_t> &matches, std::vector<std::uint8_t> &matched, bool &done);
    // Turns off the rows of a batch that do not pass.
    Status apply(const std::vector<CombinedCol> &cols, const std::vector<const Expr *> &conditions, std::unique_ptr<Conditions> &made, Batch &batch);
    Status end_part(const Ended &ended);
    Status probe_collected(std::size_t number, const Ended &ended, bool &finished, bool &done);
    void count(std::size_t source, Lane &lane);
    // The names of the columns of one table, for its policies and for conditions
    struct Checked {
        std::vector<CombinedCol> plain, named;
    };
    Checked names_of(std::size_t source) const;
    Status check(std::size_t source, const Checked &names, Row &row, bool &good);

    Status scan(std::size_t source, const RowVisitor &visit, const sql_planner::Index *index = nullptr,
                const std::vector<Value> *keys = nullptr);
    Status build_right(Join &join);
    Status build(const Join &join, std::vector<Row> &&rows, std::size_t key, Side &side) const;
    [[nodiscard]] std::size_t part(const Join &join, const Value &key, std::size_t level, std::size_t parts) const;
    Status divide(const Join &join, RowSet &rows, std::size_t key, std::size_t level, std::vector<RowSet> &parts) const;

    Status push(Lane &lane, std::size_t number, Row &&row, bool &done);
    Status complete(Lane &lane, std::size_t number, bool &done);
    Status add(Lane &lane, std::size_t number, Row &&row, bool &done);
    Status pair(Lane &lane, std::size_t number, const Row &a, const Row &b, bool &matched, bool &done);
    Status match(Lane &lane, std::size_t number, const Side &right, std::vector<bool> &right_matched, Row &a, bool &matched, bool &done);
    Status probe(Lane &lane, std::size_t number, const Side &right, std::vector<bool> &right_matched, Row &&a, bool &done);
    Status unmatched(Lane &lane, std::size_t number, const Side &right, const std::vector<bool> &right_matched, bool &done);
    Status lateral(Lane &lane, std::size_t number, Row &&a, bool &done);
    Status probe_left(Lane &lane, std::size_t number, const Side &left, const Row &b, bool &done);
    Status look_up_batch(Lane &lane, std::size_t number, bool &done);
    Status join_sets(Lane &lane, std::size_t number, RowSet &left, RowSet &right, std::size_t level, bool &done);
    Status join_blocks(Lane &lane, std::size_t number, RowSet &left, RowSet &right, bool &done);
    [[nodiscard]] bool same_key(const Join &join, const Row &a, const Row &b) const {
        Status compared = Status::Ok(); // Large BIGINT values can share a DOUBLE.
        return join.only_bigint || compare_values(a[join.left_key], b[join.right_key], compared) == 0;
    }
    Status may_write(bool &out);

    QueryContext &qctx_;
    const Select &select_;
    const EvalScope *outer_;
    std::size_t depth_;
    std::vector<TableSource> tables_;
    std::vector<StoredTable> stored_;
    std::vector<sql_planner::Source> sources_;
    std::vector<std::size_t> key_column_; // After all others, for each table whose rows get locked
    std::vector<std::size_t> place_;      // Where a column of FROM stands in the joined rows
    std::deque<Join> joins_;
    bool in_order_ = true;
    bool collects_ = false; // All rows are read before the first one is used
    bool plain_ = false;    // No expression needs the thread of the session
    bool divisible_ = false; // Several threads can read parts of the rows.
    bool fixed_ = true;     // All expressions have the same value on every server.
    std::unique_ptr<framework::Parallel> parallel_;
    std::vector<Lane> lanes_;
    std::uint64_t next_part_ = 0;
};

Status FromRows::open(const sql_planner::LogicalPlan &logical) {
    auto *trace = statement_context.trace;
    const bool traced = trace != nullptr && !trace->filled && depth_ == 0U;
    if (!select_.has_from) {
        const auto status = sql_planner::make_plan(qctx_.store, qctx_.tx, logical, cols, {}, plan);
        if (!status.ok()) return status;
        if (traced) {
            trace->filled = true;
            trace->plan = plan;
            plan.traced = true;
        }
        if (plan_only()) trace->rows = plan.rows;
        return Status::Ok();
    }
    const std::size_t count = 1U + select_.joins.size();
    tables_ = std::vector<TableSource>(count);
    stored_ = std::vector<StoredTable>(count);
    sources_ = std::vector<sql_planner::Source>(count);
    // An alias of a query around this one hides the name of a table with another alias.
    const auto visible_name = [&](const TableSource &source) {
        for (const auto *scope = outer_; scope != nullptr && source.alias != source.table_name; scope = scope->outer) {
            if (scope->cols && is_source_alias(*scope->cols, source.table_name)) return std::string{};
        }
        return source.table_name;
    };
    for (std::size_t s = 0; s < count; ++s) {
        auto &table = tables_[s];
        auto status = s == 0U ? open_table_source(qctx_, select_.table, select_.table_alias, select_.from_subquery, outer_, depth_, false, table, stored_[s])
                              : open_table_source(qctx_, select_.joins[s - 1U].table, select_.joins[s - 1U].alias,
                                                  select_.joins[s - 1U].derived_subquery, outer_, depth_, true, table, stored_[s]);
        if (!status.ok()) return status;
        auto &source = sources_[s];
        source.alias = table.alias;
        source.table = table.table_name;
        source.first_column = cols.size();
        source.columns = table.schema.columns.size();
        source.rows = table.row_count();
        source.lateral = table.is_derived && !table.data;
        if (stored_[s].used) {
            source.stored = sql_planner::TableAccess{&table.schema, &stored_[s].meta, table.kind};
            source.hides_rows = stored_[s].security.filters();
            for (const auto &[column, value] : stored_[s].security.masks) source.masked.push_back(column);
            if (const auto *places = SqlAccess::places(qctx_.db); places != nullptr && places->divides()) {
                const auto placed = places->at(qctx_.tx.snapshot_ts());
                if (const auto found = placed->tables.find(table.schema.table_id); found != placed->tables.end() && !found->second.partitions.empty()) {
                    const auto &all = found->second.partitions;
                    source.away = static_cast<double>(std::count_if(all.begin(), all.end(), [&](const auto &p) { return !p.second.has(places->self()); })) /
                                  static_cast<double>(all.size());
                }
            }
            // Estimates would tell something about the rows that the caller does not see.
            if (!source.hides_rows) {
                status = SqlAccess::table_statistics(qctx_.db, qctx_.tx, table.table_name, source.stats);
                if (!status.ok()) return status;
            }
        }
        for (std::size_t c = 0; c < source.columns; ++c) {
            cols.push_back({table.alias, visible_name(table), table.schema.columns[c],
                            c < table.col_exts.size() ? table.col_exts[c] : sql::ColumnExtDef{}});
        }
    }
    auto status = sql_planner::make_plan(qctx_.store, qctx_.tx, logical, cols, sources_, plan);
    if (!status.ok()) return status;
    if (traced) {
        trace->filled = true;
        trace->plan = plan;
        plan.traced = true;
        trace->sources = sources_;
        for (auto &source : trace->sources) {
            if (source.stored) source.stored = sql_planner::TableAccess{nullptr, nullptr, source.stored->kind}; // They end with this query.
        }
        trace->columns = cols;
        trace->rows_read.assign(count, 0U);
        trace->rows_kept.assign(count, 0U);
        trace->rows_after.assign(plan.steps.size(), 0U);
    }
    if (plan_only()) {
        trace->rows = plan.rows;
        if (!traced) return Status::Ok();
        status = may_write(collects_);
        divisible_ = plain_ && !collects_ && outer_ == nullptr && !select_.locks && statement_limits.shared == nullptr;
        return status;
    }

    if (!select_.all_columns && std::none_of(select_.items.begin(), select_.items.end(), [](const auto &item) { return item.is_star; })) {
        Mentioned mentioned;
        mentioned.add(select_);
        for (const auto &table : stored_) {
            for (const auto &policy : table.security.policies) mentioned.add(policy.get());
        }
        for (auto &table : tables_) {
            for (const auto &column : table.schema.columns) table.wanted.push_back(mentioned.names.contains(column.name));
        }
    }

    key_column_.assign(count, 0U);
    for (std::size_t s = 0; select_.locks && s < count; ++s) {
        const auto &of = select_.locks->of;
        if (!of.empty() && std::none_of(of.begin(), of.end(), [&](const auto &name) { return name.text == tables_[s].alias; })) continue;
        if (!stored_[s].used || stored_[s].foreign) {
            return error(UGARIT_ERR_INVALID_ARG, "FOR UPDATE and FOR SHARE lock rows of tables in this database, and " + tables_[s].alias +
                                                     " is none. Name the tables with OF");
        }
        // Holds off LOCK TABLE and changes of the table's definition.
        status = qctx_.store.lock_key(qctx_.tx, "__sys/tables/" + tables_[s].schema.name, framework::LockMode::GUARD);
        if (!status.ok()) return status;
        tables_[s].with_key = true;
        key_column_[s] = cols.size();
        cols.push_back({tables_[s].alias, tables_[s].table_name, {std::string(lock_key_column), ColumnType::TEXT, true, false}, {}});
    }
    status = may_write(collects_);
    if (!status.ok()) return status;
    divisible_ = plain_ && !collects_ && outer_ == nullptr && !select_.locks && statement_limits.shared == nullptr;
    if (divisible_) {
        parallel_ = std::make_unique<framework::Parallel>(statement_limits.scheduler != nullptr ? std::max<std::size_t>(plan.workers, 1U) : 1U);
    }
    return status;
}

Status FromRows::send_parts(bool grouped, bool windows, std::unique_ptr<cluster::RemoteParts> &parts, bool &here) {
    here = true;
    const auto *places = SqlAccess::places(qctx_.db);
    if (places == nullptr || !places->divides() || !divisible_ || !fixed_ || !select_.has_from || qctx_.tx.has_writes()) return Status::Ok();
    for (const auto &table : stored_) {
        if (!table.used || table.foreign || table.security.filters() || !table.security.masks.empty()) return Status::Ok();
    }
    // Each row of the result has one row of such a table, so its partitions can be read apart from each other.
    std::vector<std::size_t> sources{plan.first};
    for (const auto &step : plan.steps) {
        if (step.kind != JoinKind::Inner && step.kind != JoinKind::Cross && step.kind != JoinKind::Left) return Status::Ok();
        if (step.kind != JoinKind::Left) sources.push_back(step.source);
    }
    const auto placed = places->at(qctx_.tx.snapshot_ts());
    std::optional<std::size_t> best;
    double most = 0.0;
    std::vector<std::string> own;
    std::vector<cluster::Piece> pieces;
    for (const auto s : sources) {
        const auto &scan = plan.scans[s];
        const auto &schema = tables_[s].schema;
        // One or two rows that an index finds are read as fast as a query is sent.
        if ((scan.index && scan.rows <= 2.0) || scan.stop_after || (best && scan.read_rows <= most) || !placed->tables.contains(schema.table_id)) continue;
        sql_partitions::Partitioning partitions;
        const auto status = sql_partitions::load(qctx_.store, qctx_.tx, schema, partitions);
        if (!status.ok()) return status;
        if (!partitions.split()) continue;
        std::vector<std::string> all;
        for (const auto number : sql_partitions::numbers_of(*partitions.meta)) all.push_back(sql_partitions::prefix_of(number));
        std::sort(all.begin(), all.end());
        std::vector<std::string> stay;
        std::vector<cluster::Piece> go;
        for (auto &prefix : sql_partitions::only_among(partitions.prefixes(scan.filters), &all)) {
            std::uint32_t number = 0;
            for (const char c : prefix) number = number << 8U | static_cast<std::uint8_t>(c);
            const auto *place = placed->find(schema.table_id, number);
            if (place == nullptr || place->nowhere() || place->has(places->self())) stay.push_back(std::move(prefix));
            else go.push_back({std::move(prefix), place->complete});
        }
        if (go.empty()) continue;
        best = s;
        most = scan.read_rows;
        own = std::move(stay);
        pieces = std::move(go);
    }
    if (!best) return Status::Ok();
    if (plan.traced) {
        std::set<std::string> names;
        for (const auto &piece : pieces) {
            for (const auto &name : piece.holders) names.insert(name.substr(0U, name.find('#')));
        }
        std::string text = std::to_string(pieces.size()) + (pieces.size() == 1U ? " partition" : " partitions") + " read by other servers:";
        for (const auto &name : names) text += (text.ends_with(':') ? " " : ", ") + name;
        auto &shown = statement_context.trace->plan.scans[*best].partitions;
        shown += (shown.empty() ? "" : ". ") + text;
    }
    if (plan_only()) return Status::Ok();
    auto fragment = std::make_shared<sql_codec::Fragment>();
    fragment->snapshot = qctx_.tx.snapshot_ts();
    fragment->user = std::string(qctx_.caller_user);
    fragment->admin = qctx_.caller_is_admin;
    fragment->source = *best;
    if (const auto deadline = statement_limits.deadline; deadline != StatementLimits::Clock::time_point::max()) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - StatementLimits::Clock::now()).count();
        fragment->time_ms = static_cast<std::uint64_t>(std::max<std::int64_t>(left, 1));
    }
    auto &select = fragment->select;
    select = select_;
    const bool plain = select.unions.empty() && !select.distinct;
    select.ctes.clear(); // No table of FROM is one.
    select.unions.clear();
    if (!grouped && !windows && plain && !select.order_by.empty()) {
        if (select.limit) select.limit = *select.limit + std::min(select.offset, std::numeric_limits<std::size_t>::max() - *select.limit);
    } else {
        if (!grouped) select.order_by.clear();
        select.limit.reset();
    }
    select.offset = 0U;
    here = !own.empty();
    read_only(*best, own);
    parts = SqlAccess::cluster(qctx_.db)->run_elsewhere(fragment->snapshot, std::move(pieces), [fragment](const std::vector<std::string> &prefixes) {
        auto copy = *fragment;
        copy.partitions = prefixes;
        return sql_codec::encode(copy);
    });
    return Status::Ok();
}

// A function of the user can change the tables that this query reads. Then all rows
// are read first, so that the query does not see its own changes.
Status FromRows::may_write(bool &out) {
    out = false;
    std::vector<MvccRow> functions;
    const auto status = qctx_.store.scan_prefix_page(qctx_.tx, "__sys/routines/functions/", {}, 1U, &functions);
    if (!status.ok()) return status;
    plain_ = true;
    const auto calls = [&](const auto &self, const Expr *expr) -> bool {
        if (expr == nullptr) return false;
        if (expr->subquery) {
            plain_ = false;
            return !functions.empty();
        }
        if (expr->kind == Expr::Kind::FuncCall) {
            AggregateFunc aggregate = AggregateFunc::None;
            bool found = false;
            Bytes data;
            if (expr->func_name == "nextval" || expr->func_name == "currval") plain_ = false;
            if (changes_by_itself(*expr) || expr->func_name == "predict") fixed_ = false;
            if (expr->func_name.find('.') != std::string::npos) return true; // Of a package
            if (!functions.empty() && !is_agg_name(expr->func_name, aggregate) &&
                (!qctx_.store.get(qctx_.tx, "__sys/routines/functions/" + expr->func_name, &found, &data).ok() || found)) return true;
        }
        if (expr->window && std::any_of(expr->window->order_by.begin(), expr->window->order_by.end(), [&](const auto &key) { return self(self, key.expr.get()); })) return true;
        return self(self, expr->lhs.get()) || self(self, expr->rhs.get()) || self(self, expr->third.get()) ||
               std::any_of(expr->args.begin(), expr->args.end(), [&](const auto &arg) { return self(self, arg.get()); }) ||
               std::any_of(expr->when_clauses.begin(), expr->when_clauses.end(), [&](const auto &branch) {
                   return self(self, branch.when_expr.get()) || self(self, branch.then_expr.get());
               });
    };
    const auto any = [&](const auto &list) { return std::any_of(list.begin(), list.end(), [&](const auto &expr) { return calls(calls, expr.get()); }); };
    for (const auto &join : select_.joins) out = calls(calls, join.on_expr.get()) || out;
    out = out || calls(calls, select_.where_expr.get()) || calls(calls, select_.having_expr.get()) || any(select_.group_by_exprs) ||
          std::any_of(select_.items.begin(), select_.items.end(), [&](const auto &item) { return calls(calls, item.expr.get()); }) ||
          std::any_of(select_.order_by.begin(), select_.order_by.end(), [&](const auto &key) { return calls(calls, key.expr.get()); }) ||
          std::any_of(stored_.begin(), stored_.end(), [&](const auto &table) { return any(table.security.policies); });
    return Status::Ok();
}

FromRows::Checked FromRows::names_of(std::size_t source) const {
    Checked out;
    const auto &table = tables_[source];
    if (!stored_[source].security.filters() && plan.scans[source].conditions.empty()) return out;
    for (std::size_t c = 0; c < table.schema.columns.size(); ++c) {
        sql::ColumnExtDef ext = c < table.col_exts.size() ? table.col_exts[c] : sql::ColumnExtDef{};
        out.plain.push_back({table.schema.name, table.schema.name, table.schema.columns[c], ext});
        out.named.push_back({table.alias, table.table_name, table.schema.columns[c], std::move(ext)});
    }
    return out;
}

// The row policies, the masks and the conditions that need only this table
Status FromRows::check(std::size_t source, const Checked &names, Row &row, bool &good) {
    const auto &security = stored_[source].security;
    good = false;
    if (security.filters()) {
        bool visible = false;
        const auto status = row_visible(qctx_, security, names.plain, row, depth_ + 1U, visible);
        if (!status.ok() || !visible) return status;
    }
    security.mask(row);
    const EvalScope scope{&names.named, &row, nullptr, nullptr, nullptr};
    for (const auto &condition : plan.scans[source].conditions) {
        Value value;
        const auto status = eval_expr(qctx_, scope, *condition, depth_, value);
        if (!status.ok() || !holds(value)) return status;
    }
    good = true;
    return Status::Ok();
}

void FromRows::count(std::size_t source, Lane &lane) {
    if (plan.traced) {
        auto &trace = *statement_context.trace;
        trace.rows_read[source] += lane.read;
        trace.rows_kept[source] += lane.kept;
        for (std::size_t i = 0; i < lane.after.size(); ++i) trace.rows_after[i] += std::exchange(lane.after[i], 0U);
    }
    lane.read = lane.kept = 0U;
}

// Reads one table in the thread of the session.
Status FromRows::scan(std::size_t source, const RowVisitor &visit, const sql_planner::Index *index, const std::vector<Value> *keys) {
    auto &table = tables_[source];
    const auto names = names_of(source);
    Lane counts;
    const RowVisitor each = [&](Row &&row, bool &done) -> Status {
        bool good = false;
        const auto status = check(source, names, row, good);
        if (!status.ok() || !good) return status;
        ++counts.kept;
        return visit(std::move(row), done);
    };
    auto status = Status::Ok();
    if (stored_[source].used) {
        status = read_table(qctx_, table, stored_[source], plan.scans[source], counts.read, each, index, keys);
    } else if (table.data) {
        counts.read = table.data->size();
        status = table.data.use_count() == 1 ? table.data->drain(each) : table.data->read(each);
    }
    count(source, counts);
    return status;
}

// The rows of a table in parts, for several threads. Only the search for the parts is done by
// one at a time.
class RowPages {
public:
    static constexpr std::size_t part_rows = 512U;

    RowPages(const QueryContext &qctx, const std::string &prefix, const std::vector<std::string> &partitions) : qctx_(qctx) {
        for (const auto &partition : partitions) {
            auto end = prefix + partition;
            ranges_.push_back({end, {}});
            ++end.back(); // Prefixes end with a character that has a next one.
            ranges_.back().end = std::move(end);
        }
    }

    // Whether there are about so many rows or more
    Status prepare(std::size_t rows, bool &enough) {
        while (ahead_.size() * part_rows < rows && !ranges_.empty()) {
            const auto status = find();
            if (!status.ok()) return status;
        }
        enough = ahead_.size() * part_rows >= rows;
        return Status::Ok();
    }
    // There can be no rows in a part.
    Status next(std::vector<MvccRow> &rows, std::uint64_t &number, bool &more) {
        Range part;
        {
            const std::lock_guard lock(mu_);
            more = !ahead_.empty() || !ranges_.empty();
            if (!more) return Status::Ok();
            if (ahead_.empty()) {
                const auto status = find();
                if (!status.ok()) return status;
            }
            part = std::move(ahead_.front());
            ahead_.pop_front();
            number = number_++;
        }
        return qctx_.store.scan(qctx_.tx, part.start, part.end, &rows);
    }

private:
    struct Range {
        std::string start, end;
    };
    Status find() {
        auto &range = ranges_.front();
        std::string middle;
        const auto status = qctx_.store.split(qctx_.tx, range.start, range.end, part_rows, &middle);
        if (!status.ok()) return status;
        if (middle.empty()) {
            ahead_.push_back(std::move(range));
            ranges_.pop_front();
        } else {
            ahead_.push_back({std::exchange(range.start, middle), middle});
        }
        return statement_limits.check_now();
    }

    const QueryContext &qctx_;
    std::mutex mu_;
    std::deque<Range> ranges_, ahead_;
    std::uint64_t number_ = 0;
};

// The columns of some rows as they are stored
class PageColumns final : public batches::Columns {
public:
    Status open(const std::vector<MvccRow> &page, const TableSource &table) {
        const auto &columns = table.schema.columns;
        columns_.resize(columns.size());
        for (std::size_t c = 0; c < columns.size(); ++c) {
            const bool wanted = table.wanted.empty() || table.wanted[c];
            using batches::Kind;
            auto kind = Kind::Text;
            switch (columns[c].type) {
            case ColumnType::BOOL: kind = Kind::Bool; break;
            case ColumnType::INT64: kind = Kind::Whole; break;
            case ColumnType::DOUBLE: kind = Kind::Real; break;
            default: break;
            }
            columns_[c].start(wanted ? kind : Kind::Null, page.size());
        }
        for (std::size_t row = 0; row < page.size(); ++row) {
            if (!read(page[row].value, table.schema, row)) return error(UGARIT_ERR_CORRUPTION, "Invalid persisted SQL row in " + table.table_name);
        }
        return Status::Ok();
    }
    bool load(std::size_t column, batches::Vector &out) override {
        out = columns_[column]; // Its texts are in the page.
        return true;
    }
    Value at(std::size_t column, std::size_t row) override { return columns_[column].at(row); }

private:
    bool read(const Bytes &bytes, const TableSchema &table, std::size_t row) {
        if (bytes.size() < row_format.size() || !std::equal(row_format.begin(), row_format.end(), bytes.begin())) return false;
        std::size_t pos = row_format.size();
        const auto number = [&](std::uint64_t &out) {
            if (bytes.size() - pos < 8U) return false;
            out = 0;
            for (unsigned b = 0; b < 8U; ++b) out |= static_cast<std::uint64_t>(bytes[pos + b]) << (8U * b);
            pos += 8U;
            return true;
        };
        for (std::size_t c = 0; c < columns_.size(); ++c) {
            auto &to = columns_[c];
            const bool wanted = to.kind != batches::Kind::Null;
            if (pos == bytes.size()) return false;
            const auto present = bytes[pos++];
            if (present == 0U) {
                if (!table.columns[c].nullable || table.columns[c].primary_key) return false;
                if (wanted) to.set_null(row);
                continue;
            }
            if (present != 1U) return false;
            std::uint64_t raw = 0;
            switch (table.columns[c].type) {
            case ColumnType::BOOL:
                if (pos == bytes.size() || bytes[pos] > 1U) return false;
                if (wanted) to.truth[row] = bytes[pos];
                ++pos;
                break;
            case ColumnType::INT64:
                if (!number(raw)) return false;
                if (wanted) to.whole[row] = std::bit_cast<std::int64_t>(raw);
                break;
            case ColumnType::DOUBLE:
                if (!number(raw)) return false;
                if (wanted) to.real[row] = std::bit_cast<double>(raw);
                break;
            case ColumnType::TEXT:
            case ColumnType::BLOB:
                if (!number(raw) || raw > bytes.size() - pos) return false;
                if (wanted) to.text[row] = {reinterpret_cast<const char *>(bytes.data() + pos), static_cast<std::size_t>(raw)};
                pos += static_cast<std::size_t>(raw);
                break;
            }
        }
        return pos == bytes.size();
    }

    std::vector<batches::Vector> columns_;
};

Status FromRows::apply(const std::vector<CombinedCol> &cols, const std::vector<const Expr *> &conditions, std::unique_ptr<Conditions> &made,
                       Batch &batch) {
    if (conditions.empty()) return Status::Ok();
    const auto by_row = [this, &cols](const Expr &expr, const Row &row, Value &out) {
        const EvalScope scope{&cols, &row, nullptr, nullptr, nullptr};
        return eval_expr(qctx_, scope, expr, depth_, out);
    };
    if (!made) {
        made = std::make_unique<Conditions>(cols, by_row);
        for (const auto *condition : conditions) {
            const auto number = made->program.add(*condition);
            made->good = made->good && number;
            made->numbers.push_back(number.value_or(0U));
        }
    }
    if (made->good) {
        made->program.start(batch);
        if (std::all_of(made->numbers.begin(), made->numbers.end(), [&](std::size_t number) { return made->program.filter(number); })) return Status::Ok();
    }
    for (std::size_t i = 0; i < batch.rows(); ++i) {
        if (batch.on[i] == 0U) continue;
        const auto row = batch.row(i);
        for (const auto *condition : conditions) {
            Value value;
            const auto status = by_row(*condition, row, value);
            if (!status.ok()) return status;
            if (holds(value)) continue;
            batch.on[i] = 0U;
            break;
        }
    }
    return Status::Ok();
}

Status FromRows::share(std::size_t source, const LaneVisitor &visit, const LaneBatches &visit_batch, const Ended &ended, bool &shared) {
    shared = false;
    auto &table = tables_[source];
    const auto &scan = plan.scans[source];
    if (!parallel_ || stored_[source].foreign || (stored_[source].used ? scan.index.has_value() || scan.stop_after.has_value() : !table.data || table.data->on_disk())) return Status::Ok();
    const auto least = std::max<std::size_t>(statement_limits.parallel_rows, 1U);
    const auto names = names_of(source);
    const auto &security = stored_[source].security;
    const bool secured = security.filters() || !security.masks.empty();
    std::vector<const Expr *> conditions;
    for (const auto &condition : scan.conditions) conditions.push_back(condition.get());
    if (lanes_.size() < parallel_->lanes()) lanes_.resize(parallel_->lanes());
    std::vector<std::unique_ptr<Conditions>> made(lanes_.size());
    const bool columnar = stored_[source].used && table.kind == TableStorageKind::Column;

    const auto send = [&](Lane &lane, Batch &batch) -> Status {
        const auto count = batch.count();
        lane.kept += count;
        bool done = false;
        if (count == 0U) return Status::Ok();
        if (batches::enabled()) return visit_batch(lane, batch, done);
        for (std::size_t i = 0; i < batch.rows(); ++i) {
            if (batch.on[i] == 0U) continue;
            const auto status = visit(lane, batch.row(i), done);
            if (!status.ok()) return status;
        }
        return Status::Ok();
    };
    const auto each = [&](std::size_t number, Batch &batch) -> Status {
        auto &lane = lanes_[number];
        if (!columnar) lane.read += batch.count(); // Else the storage counts them.
        auto status = statement_limits.check_now();
        if (!status.ok()) return status;
        for (const auto &filter : scan.filters) {
            if (columnar) break; // The storage did it.
            if (const auto *values = batch.column(filter.column)) {
                batches::filter(*values, filter, batch.on);
                continue;
            }
            for (std::size_t i = 0; i < batch.rows(); ++i) {
                if (batch.on[i] != 0U && !filter(batch.at(filter.column, i))) batch.on[i] = 0U;
            }
        }
        if (!secured) {
            status = apply(names.named, conditions, made[number], batch);
            return status.ok() ? send(lane, batch) : status;
        }
        std::vector<Row> visible;
        for (std::size_t i = 0; i < batch.rows(); ++i) {
            if (batch.on[i] == 0U) continue;
            auto row = batch.row(i);
            bool good = false;
            status = check(source, names, row, good);
            if (!status.ok()) return status;
            if (good) visible.push_back(std::move(row));
        }
        batches::RowColumns columns(visible.data(), visible.size());
        Batch rest(columns, batch.width(), visible.size());
        return send(lane, rest);
    };
    const auto first_part = next_part_;
    const auto start = [&](Lane &lane, std::uint64_t number) {
        lane.part = first_part + number;
        lane.row = 0U;
    };
    std::atomic<std::uint64_t> parts = 0;
    const auto end = [&](std::size_t number) {
        ++parts;
        return ended(number, lanes_[number].part - first_part);
    };
    // Few rows need no other thread.
    const auto run = [&](bool enough, const framework::Parallel::Piece &piece) {
        auto status = Status::Ok();
        if (enough) return parallel_->run(piece);
        for (bool more = true; more && status.ok();) status = piece(0U, more);
        return status;
    };
    auto status = Status::Ok();
    if (!stored_[source].used) {
        shared = true;
        const auto &rows = table.data->rows();
        constexpr std::size_t part_rows = 1024U;
        std::atomic<std::size_t> next = 0;
        status = run(rows.size() >= least, [&](std::size_t number, bool &more) -> Status {
            const auto part = next++;
            more = part * part_rows < rows.size();
            if (!more) return Status::Ok();
            start(lanes_[number], part);
            batches::RowColumns columns(rows.data() + part * part_rows, std::min(part_rows, rows.size() - part * part_rows));
            Batch batch(columns, table.schema.columns.size(), std::min(part_rows, rows.size() - part * part_rows));
            const auto sent = each(number, batch);
            return sent.ok() ? end(number) : sent;
        });
        if (table.data.use_count() == 1) *table.data = {};
    } else if (columnar) {
        const ColumnStore columns(qctx_.store, qctx_.catalog);
        ColumnScan wanted;
        wanted.filters = &scan.filters;
        wanted.among = scan.among.get();
        wanted.columns = table.wanted.empty() ? nullptr : &table.wanted;
        wanted.ids = false;
        std::unique_ptr<ColumnParts> divided;
        status = columns.divide(qctx_.tx, table.schema, wanted, divided);
        if (!status.ok() || !divided) return status;
        shared = true;
        status = run(divided->rows() >= least, [&](std::size_t number, bool &more) -> Status {
            auto own = wanted;
            std::optional<std::uint64_t> part;
            const auto read = columns.scan_part(qctx_.tx, table.schema, own, *divided, more, part, [&](Batch &batch) { return each(number, batch); },
                                                [&](std::uint64_t at) { start(lanes_[number], at); });
            lanes_[number].read += own.rows_read;
            return read.ok() && part ? end(number) : read;
        });
    } else {
        sql_partitions::Partitioning partitions;
        status = sql_partitions::load(qctx_.store, qctx_.tx, table.schema, partitions);
        if (!status.ok()) return status;
        const std::string prefix = "__row/" + std::to_string(table.schema.table_id) + "/r/";
        RowPages pages(qctx_, prefix, sql_partitions::only_among(partitions.prefixes(scan.filters), scan.among.get()));
        bool enough = false;
        if (parallel_->lanes() > 1U) status = pages.prepare(least, enough);
        if (!status.ok()) return status;
        shared = true;
        status = run(enough, [&](std::size_t number, bool &more) -> Status {
            std::vector<MvccRow> page;
            std::uint64_t part = 0;
            auto read = pages.next(page, part, more);
            if (!read.ok() || !more) return read;
            start(lanes_[number], part);
            PageColumns columns;
            read = columns.open(page, table);
            if (!read.ok()) return read;
            Batch batch(columns, table.schema.columns.size(), page.size());
            read = each(number, batch);
            return read.ok() ? end(number) : read;
        });
    }
    next_part_ += parts;
    for (auto &lane : lanes_) count(source, lane);
    return status;
}

Status FromRows::prepare() {
    if (!select_.has_from) {
        lanes_.resize(1U);
        return Status::Ok();
    }
    // One bit for each alternative of Value that a column of FROM can hold. A
    // computed column can hold others than it declares, so go by its values.
    std::vector<unsigned> kinds(cols.size(), 0U);
    const auto bit = [](const Value &value) { return 1U << value.index(); };
    for (std::size_t s = 0; s < sources_.size(); ++s) {
        for (std::size_t c = 0; c < sources_[s].columns; ++c) {
            auto &kind = kinds[sources_[s].first_column + c];
            if (!stored_[s].used && !sources_[s].lateral) {
                if (tables_[s].data) kind = tables_[s].data->kinds(c);
                continue;
            }
            switch (tables_[s].schema.columns[c].type) {
            case ColumnType::INT64: kind = bit(std::int64_t{0}); break;
            case ColumnType::DOUBLE: kind = bit(0.0); break;
            case ColumnType::BOOL: kind = bit(false); break;
            case ColumnType::TEXT:
            case ColumnType::BLOB: kind = bit(std::string{}); break;
            }
            if (sources_[s].lateral) kind |= bit(std::monostate{});
            for (const auto &[column, value] : stored_[s].security.masks) {
                if (column == c) kind |= bit(value);
            }
        }
    }

    constexpr auto unplaced = std::numeric_limits<std::size_t>::max();
    place_.assign(cols.size(), unplaced);
    std::vector<CombinedCol> now;
    const auto append = [&](std::size_t s) {
        for (std::size_t c = 0; c < sources_[s].columns; ++c) {
            place_[sources_[s].first_column + c] = now.size();
            now.push_back(cols[sources_[s].first_column + c]);
        }
        if (tables_[s].with_key) {
            place_[key_column_[s]] = now.size();
            now.push_back(cols[key_column_[s]]);
        }
    };
    append(plan.first);
    for (const auto &step : plan.steps) {
        auto &join = joins_.emplace_back();
        join.step = &step;
        join.left_width = now.size();
        unsigned left_kinds = 0;
        if (step.key) {
            join.left_key = place_[step.key->first];
            join.right_key = step.key->second - sources_[step.source].first_column;
            // The key must find the same matches as the = operator. What it cannot
            // match goes to the general join.
            left_kinds = kinds[step.key->first] & ~bit(std::monostate{});
            const unsigned right_kinds = kinds[step.key->second] & ~bit(std::monostate{});
            const unsigned both = left_kinds | right_kinds;
            join.only_bigint = (both & ~bit(std::int64_t{0})) == 0U;
            join.as_double = !join.only_bigint && (both & ~(bit(std::int64_t{0}) | bit(0.0))) == 0U;
            join.keyed = join.only_bigint || join.as_double || left_kinds == 0U || right_kinds == 0U ||
                         (left_kinds == right_kinds && std::has_single_bit(both));
            if (!join.keyed) join.conditions.push_back(step.key_condition.get());
        }
        for (const auto &condition : step.conditions) join.conditions.push_back(condition.get());
        if (step.method == JoinMethod::Lateral) {
            join.left_cols = now;
            join.call = select_.joins[step.source - 1U].derived_subquery.get();
        }
        append(step.source);
        join.cols = now;
        if (step.method == JoinMethod::Lateral) {
            join.way = Way::Lateral;
            continue;
        }
        if (join.keyed && step.method == JoinMethod::HashLeft) {
            join.way = Way::CollectLeft;
            in_order_ = false; // Whether the left rows fit is known too late.
            continue;
        }
        if (join.keyed && step.method == JoinMethod::IndexLoop && (left_kinds & ~kinds[step.key->second]) == 0U) {
            join.way = Way::ByIndex;
            continue;
        }
        const auto status = build_right(join);
        if (!status.ok()) return status;
    }
    lanes_.resize(parallel_ ? parallel_->lanes() : 1U);
    for (auto &lane : lanes_) {
        lane.after.assign(joins_.size(), 0U);
        for (const auto &join : joins_) lane.matched.emplace_back(join.right_count, false);
        lane.conditions.resize(joins_.size());
    }
    return Status::Ok();
}

Status FromRows::build(const Join &join, std::vector<Row> &&rows, std::size_t key, Side &side) const {
    side.rows = std::move(rows);
    if (!join.keyed) return Status::Ok();
    side.index.emplace(side.rows, key, join.only_bigint, join.as_double);
    return side.held.add(KeyIndex::memory(side.rows.size()));
}

Status FromRows::build_right(Join &join) {
    auto &rows = join.right_rows;
    bool shared = false;
    OrderedRows ordered;
    // An index join can need this in the middle of its rows.
    const auto part = lanes_.empty() ? 0U : lanes_[0].part, row = lanes_.empty() ? 0U : lanes_[0].row, next_part = next_part_;
    auto status = share(join.step->source, [](Lane &lane, Row &&row, bool &) { return lane.collected.add(std::move(row)); },
                        [](Lane &lane, Batch &batch, bool &) {
                            auto added = Status::Ok();
                            for (std::size_t i = 0; i < batch.rows() && added.ok(); ++i) {
                                if (batch.on[i] != 0U) added = lane.collected.add(batch.row(i));
                            }
                            return added;
                        },
                        [&](std::size_t lane, std::uint64_t part) { return ordered.add(part, std::exchange(lanes_[lane].collected, {})); }, shared);
    if (!lanes_.empty()) {
        lanes_[0].part = part;
        lanes_[0].row = row;
    }
    next_part_ = next_part;
    if (shared) rows = std::move(ordered.rows());
    else if (status.ok()) status = scan(join.step->source, [&](Row &&row, bool &) { return rows.add(std::move(row)); });
    if (status.ok() && join.keyed && RowSet::worth_spilling(KeyIndex::memory(rows.size()))) status = rows.spill();
    if (!status.ok()) return status;
    if (rows.on_disk()) {
        in_order_ = false;
        join.way = join.keyed ? Way::Parts : Way::Blocks;
        if (!join.keyed) return Status::Ok();
        const auto parts = part_count(rows.bytes());
        join.left_parts = new_parts(parts);
        join.right_parts = new_parts(parts);
        return divide(join, rows, join.right_key, 0U, join.right_parts);
    }
    join.way = join.keyed && join.step->method == JoinMethod::Merge ? Way::Merge : Way::Probe;
    if (join.keeps_right()) join.right_count = rows.size();
    if (join.way == Way::Merge) {
        join.right.rows = std::move(rows.rows());
        return Status::Ok();
    }
    return build(join, std::move(rows.rows()), join.right_key, join.right); // right_rows still counts their memory.
}

std::size_t FromRows::part(const Join &join, const Value &key, std::size_t level, std::size_t parts) const {
    return is_null_val(key) ? 0U : part_of(KeyIndex::text_of(key, join.as_double), level, parts);
}

Status FromRows::divide(const Join &join, RowSet &rows, std::size_t key, std::size_t level, std::vector<RowSet> &parts) const {
    return rows.drain([&](Row &&row, bool &) {
        auto &to = parts[part(join, row[key], level, parts.size())];
        return to.add(std::move(row));
    });
}

Status FromRows::end_part(const Ended &ended) {
    lanes_[0].part = next_part_;
    const auto status = ended(0U, next_part_++);
    lanes_[0].part = next_part_;
    lanes_[0].row = 0U;
    return status;
}

Status FromRows::flow(std::size_t source, std::size_t first, const LaneVisitor &enter, const LaneBatches &enter_batch, const Ended &ended, bool &done) {
    // Joins with a table in memory can run in all threads. The others get their rows from this one.
    std::size_t until = first;
    while (until < joins_.size() && joins_[until].way == Way::Probe) ++until;
    const bool to_end = until == joins_.size() || !parallel_ || parallel_->lanes() == 1U;
    OrderedRows ordered;
    bool shared = false;
    const auto first_part = next_part_;
    if (parallel_) {
        for (auto &lane : lanes_) lane.until = to_end ? std::numeric_limits<std::size_t>::max() : until;
    }
    const Ended own = to_end ? Ended([&](std::size_t lane, std::uint64_t part) { return ended(lane, first_part + part); })
                             : Ended([&](std::size_t lane, std::uint64_t part) { return ordered.add(part, std::exchange(lanes_[lane].collected, {})); });
    auto status = share(source, enter, enter_batch, own, shared);
    auto &main = lanes_[0];
    for (auto &lane : lanes_) {
        lane.until = std::numeric_limits<std::size_t>::max();
        if (&lane == &main || !shared) continue;
        for (std::size_t i = 0; i < lane.matched.size(); ++i) {
            for (std::size_t row = 0; row < lane.matched[i].size(); ++row) {
                if (lane.matched[i][row]) main.matched[i][row] = true;
            }
        }
    }
    if (!status.ok() || (shared && to_end)) return status;
    if (shared) next_part_ = first_part; // Those parts were not for the caller.
    main.part = next_part_;
    main.row = 0U;
    const auto each = [&](const auto &use) {
        return [&](Row &&row, bool &stop) {
            const auto pushed = use(std::move(row));
            stop = done;
            return pushed;
        };
    };
    if (shared) status = ordered.rows().drain(each([&](Row &&row) { return push(main, until, std::move(row), done); }));
    else status = scan(source, each([&](Row &&row) { return enter(main, std::move(row), done); }));
    count(source, main);
    return status.ok() ? end_part(ended) : status;
}

Status FromRows::read(const std::vector<RowVisitor> &visits, const BatchVisitor &visit_batch, const Ended &ended) {
    if (!select_.has_from) {
        bool done = false;
        const auto status = visits[0]({}, done);
        return status.ok() ? ended(0U, 0U) : status;
    }
    if (parallel_) parallel_->use_at_most(visits.size());
    RowSet all;
    const RowVisitor keep = [&](Row &&row, bool &) { return all.add(std::move(row)); };
    for (std::size_t lane = 0; lane < visits.size() && lane < lanes_.size(); ++lane) {
        lanes_[lane].visit = collects_ ? &keep : &visits[lane];
        lanes_[lane].visit_batch = collects_ || !visit_batch ? nullptr : &visit_batch;
    }
    next_part_ = 0;
    bool done = false;
    const Ended none = [](std::size_t, std::uint64_t) { return Status::Ok(); };
    const auto &to = collects_ ? none : ended;
    auto status = flow(plan.first, 0U, [&](Lane &lane, Row &&row, bool &stop) { return push(lane, 0U, std::move(row), stop); },
                       [&](Lane &lane, Batch &batch, bool &stop) { return push(lane, 0U, batch, stop); }, to, done);
    for (std::size_t i = 0; i < joins_.size() && status.ok() && !done; ++i) {
        if (joins_[i].way == Way::CollectLeft && !joins_[i].left.on_disk()) {
            bool finished = false;
            status = probe_collected(i, to, finished, done);
            if (!status.ok() || finished) continue;
        }
        status = complete(lanes_[0], i, done);
        count(joins_[i].step->source, lanes_[0]);
        if (status.ok()) status = end_part(to);
    }
    if (!status.ok() || !collects_) return status;
    status = all.drain(visits[0]);
    return status.ok() ? ended(0U, 0U) : status;
}

// The rows so far are the smaller side, and fit in memory. The new ones look into them.
Status FromRows::probe_collected(std::size_t number, const Ended &ended, bool &finished, bool &done) {
    auto &join = joins_[number];
    if (RowSet::worth_spilling(KeyIndex::memory(join.left.size()))) return Status::Ok();
    finished = true;
    Side left;
    const auto status = build(join, std::move(join.left.rows()), join.left_key, left);
    if (!status.ok()) return status;
    return flow(join.step->source, number + 1U, [&](Lane &lane, Row &&row, bool &stop) { return probe_left(lane, number, left, row, stop); },
                [&](Lane &lane, Batch &batch, bool &stop) { return join_batch(lane, number, left, true, batch, stop); }, ended, done);
}

// Takes a row of the tables before join number.
Status FromRows::push(Lane &lane, std::size_t number, Row &&row, bool &done) {
    if (number == joins_.size()) {
        if (plan.reordered || (select_.locks && tables_.size() > 1U)) {
            // The columns stand in the order of the statement again.
            Row ordered(row.size());
            for (std::size_t c = 0; c < place_.size(); ++c) ordered[c] = std::move(row[place_[c]]);
            row = std::move(ordered);
        }
        ++lane.row;
        return (*lane.visit)(std::move(row), done);
    }
    if (number == lane.until) return lane.collected.add(std::move(row));
    auto &join = joins_[number];
    switch (join.way) {
    case Way::Probe: return probe(lane, number, join.right, lane.matched[number], std::move(row), done);
    case Way::Merge: {
        const auto &right = join.right.rows;
        const auto &key = row[join.left_key];
        if (is_null_val(key)) return Status::Ok();
        while (join.first < right.size() && (is_null_val(right[join.first][join.right_key]) || right[join.first][join.right_key] < key)) ++join.first;
        for (std::size_t i = join.first; i < right.size() && right[i][join.right_key] == key && !done; ++i) {
            bool matched = false;
            const auto status = pair(lane, number, row, right[i], matched, done);
            if (!status.ok()) return status;
        }
        return Status::Ok();
    }
    case Way::ByIndex: {
        const auto status = join.left.add(std::move(row));
        return status.ok() && join.left.size() >= batch_rows ? look_up_batch(lane, number, done) : status;
    }
    case Way::Parts: {
        auto &to = join.left_parts[part(join, row[join.left_key], 0U, join.left_parts.size())];
        return to.add(std::move(row));
    }
    case Way::CollectLeft:
    case Way::Blocks: return join.left.add(std::move(row));
    case Way::Lateral: return lateral(lane, number, std::move(row), done);
    }
    return Status::Ok();
}

// The same for the rows of a batch that are on
Status FromRows::push(Lane &lane, std::size_t number, Batch &batch, bool &done) {
    if (number < joins_.size() && number != lane.until && joins_[number].way == Way::Probe) {
        return join_batch(lane, number, joins_[number].right, false, batch, done);
    }
    if (number == joins_.size() && lane.visit_batch != nullptr) {
        const auto visit = [&](Batch &rows) -> Status {
            const auto before = lane.row;
            bool handled = false;
            auto status = (*lane.visit_batch)(static_cast<std::size_t>(&lane - lanes_.data()), rows, handled);
            for (std::size_t i = 0; i < rows.rows() && status.ok() && !handled && !done; ++i) {
                lane.row = before + i + 1U;
                if (rows.on[i] != 0U) status = (*lane.visit)(rows.row(i), done);
            }
            lane.row = before + rows.rows();
            return status;
        };
        if (!plan.reordered) return visit(batch);
        // The columns stand in the order of the statement again.
        batches::OrderedColumns ordered(batch, place_);
        Batch rows(ordered, place_.size(), batch.rows());
        rows.on = batch.on;
        return visit(rows);
    }
    for (std::size_t i = 0; i < batch.rows() && !done; ++i) {
        if (batch.on[i] == 0U) continue;
        const auto status = push(lane, number, batch.row(i), done);
        if (!status.ok()) return status;
    }
    return Status::Ok();
}

Status FromRows::join_batch(Lane &lane, std::size_t number, const Side &side, bool side_is_left, Batch &batch, bool &done) {
    const auto &join = joins_[number];
    constexpr std::size_t most_pairs = 4096U;
    std::vector<std::uint32_t> firsts;
    if (side.index) {
        const auto *keys = batch.column(side_is_left ? join.right_key : join.left_key);
        if (keys == nullptr) {
            for (std::size_t i = 0; i < batch.rows() && !done; ++i) {
                if (batch.on[i] == 0U) continue;
                const auto status = side_is_left ? probe_left(lane, number, side, batch.row(i), done)
                                                 : probe(lane, number, side, lane.matched[number], batch.row(i), done);
                if (!status.ok()) return status;
            }
            return Status::Ok();
        }
        side.index->first(*keys, batch.on, side.rows, firsts);
    }
    const bool keeps = !side_is_left && join.keeps_left();
    std::vector<std::uint32_t> places, matches;
    std::vector<std::uint8_t> matched(keeps ? batch.rows() : 0U, 0U);
    for (std::size_t i = 0; i < batch.rows(); ++i) {
        if (batch.on[i] == 0U) continue;
        const auto add = [&](std::uint32_t match) {
            places.push_back(static_cast<std::uint32_t>(i));
            matches.push_back(match);
            return places.size() < most_pairs ? Status::Ok() : finish_pairs(lane, number, side, side_is_left, batch, places, matches, matched, done);
        };
        auto status = Status::Ok();
        if (side.index) {
            for (auto match = firsts[i]; match != KeyIndex::none && status.ok(); match = side.index->next(match)) status = add(match);
        } else {
            for (std::size_t match = 0; match < side.rows.size() && status.ok(); ++match) status = add(static_cast<std::uint32_t>(match));
        }
        // It counts if none of them holds.
        if (status.ok() && keeps) status = add(batches::JoinedColumns::none);
        if (!status.ok()) return status;
    }
    return finish_pairs(lane, number, side, side_is_left, batch, places, matches, matched, done);
}

Status FromRows::finish_pairs(Lane &lane, std::size_t number, const Side &side, bool side_is_left, Batch &batch, std::vector<std::uint32_t> &places,
                              std::vector<std::uint32_t> &matches, std::vector<std::uint8_t> &matched, bool &done) {
    if (places.empty()) return Status::Ok();
    constexpr auto none = batches::JoinedColumns::none;
    const auto &join = joins_[number];
    const batches::JoinedColumns::Side of_batch{&batch, nullptr, &places}, in_memory{nullptr, &side.rows, &matches};
    batches::JoinedColumns columns(side_is_left ? in_memory : of_batch, side_is_left ? of_batch : in_memory, join.left_width);
    Batch pairs(columns, join.cols.size(), places.size());
    if (!matched.empty()) {
        for (std::size_t i = 0; i < matches.size(); ++i) pairs.on[i] = matches[i] != none ? 1U : 0U;
    }
    auto status = apply(join.cols, join.conditions, lane.conditions[number], pairs);
    if (!status.ok()) return status;
    auto &partners = lane.matched[number];
    for (std::size_t i = 0; i < places.size() && (!matched.empty() || (!side_is_left && !partners.empty())); ++i) {
        if (matches[i] == none) {
            pairs.on[i] = matched[places[i]] ^ 1U;
        } else if (pairs.on[i] != 0U) {
            if (!matched.empty()) matched[places[i]] = 1U;
            if (!partners.empty()) partners[matches[i]] = true;
        }
    }
    const auto count = pairs.count();
    lane.after[number] += count;
    status = statement_limits.check_now();
    if (status.ok() && count != 0U) status = push(lane, number + 1U, pairs, done);
    places.clear();
    matches.clear();
    return status;
}

// After the last row of the tables before join number
Status FromRows::complete(Lane &lane, std::size_t number, bool &done) {
    auto &join = joins_[number];
    auto status = Status::Ok();
    switch (join.way) {
    case Way::Probe:
    case Way::Merge: return unmatched(lane, number, join.right, lane.matched[number], done);
    case Way::ByIndex:
        status = look_up_batch(lane, number, done);
        return !status.ok() || done || join.way == Way::ByIndex ? status : complete(lane, number, done);
    case Way::Parts:
        for (std::size_t p = 0; p < join.left_parts.size() && status.ok() && !done; ++p) {
            status = join_sets(lane, number, join.left_parts[p], join.right_parts[p], 1U, done);
        }
        return status;
    case Way::Blocks: return join_blocks(lane, number, join.left, join.right_rows, done);
    case Way::Lateral: return status;
    case Way::CollectLeft: break;
    }
    // It did not fit in memory.
    if (!join.left.on_disk()) status = join.left.spill();
    if (status.ok()) status = scan(join.step->source, [&](Row &&row, bool &) { return join.right_rows.add(std::move(row)); });
    return status.ok() ? join_sets(lane, number, join.left, join.right_rows, 0U, done) : status;
}

Status FromRows::add(Lane &lane, std::size_t number, Row &&row, bool &done) {
    ++lane.after[number];
    const auto status = statement_limits.check();
    return status.ok() ? push(lane, number + 1U, std::move(row), done) : status;
}

// Adds one pair if the other conditions hold too.
Status FromRows::pair(Lane &lane, std::size_t number, const Row &a, const Row &b, bool &matched, bool &done) {
    const auto &join = joins_[number];
    Row row;
    row.reserve(join.cols.size());
    row.insert(row.end(), a.begin(), a.end());
    row.insert(row.end(), b.begin(), b.end());
    const EvalScope scope{&join.cols, &row, outer_, nullptr, nullptr};
    for (const auto *condition : join.conditions) {
        Value value;
        const auto status = eval_expr(qctx_, scope, *condition, depth_, value);
        if (!status.ok() || !holds(value)) return status;
    }
    matched = true;
    return add(lane, number, std::move(row), done);
}

Status FromRows::match(Lane &lane, std::size_t number, const Side &right, std::vector<bool> &right_matched, Row &a, bool &matched, bool &done) {
    const auto &join = joins_[number];
    const auto found = [&](std::size_t i) {
        matched = true;
        if (!right_matched.empty()) right_matched[i] = true;
    };
    if (!right.index) {
        for (std::size_t i = 0; i < right.rows.size() && !done; ++i) {
            bool good = false;
            const auto status = pair(lane, number, a, right.rows[i], good, done);
            if (!status.ok()) return status;
            if (good) found(i);
        }
        return Status::Ok();
    }
    for (std::uint32_t i = right.index->first(a[join.left_key], right.rows); i != KeyIndex::none && !done;) {
        const auto next = right.index->next(i);
        if (!same_key(join, a, right.rows[i])) {
            i = next;
            continue;
        }
        if (next == KeyIndex::none && join.conditions.empty()) {
            // The last match can take the row itself.
            a.insert(a.end(), right.rows[i].begin(), right.rows[i].end());
            found(i);
            return add(lane, number, std::move(a), done);
        }
        bool good = false;
        const auto status = pair(lane, number, a, right.rows[i], good, done);
        if (!status.ok()) return status;
        if (good) found(i);
        i = next;
    }
    return Status::Ok();
}

Status FromRows::probe(Lane &lane, std::size_t number, const Side &right, std::vector<bool> &right_matched, Row &&a, bool &done) {
    bool matched = false;
    const auto status = match(lane, number, right, right_matched, a, matched, done);
    if (!status.ok() || matched || done || !joins_[number].keeps_left()) return status;
    a.resize(joins_[number].cols.size());
    return add(lane, number, std::move(a), done);
}

// Runs a function for one row, and adds the rows that it gives.
Status FromRows::lateral(Lane &lane, std::size_t number, Row &&a, bool &done) {
    const auto &join = joins_[number];
    const auto source = join.step->source;
    const auto names = names_of(source);
    const EvalScope scope{&join.left_cols, &a, outer_, nullptr, nullptr};
    bool matched = false;
    std::uint64_t read = 0, kept = 0;
    const auto status = function_rows(qctx_, *join.call, tables_[source].paths.get(), scope, depth_ + 1U, [&](Row &&b, bool &stop) -> Status {
        ++read;
        bool good = false;
        auto checked = check(source, names, b, good);
        if (!checked.ok() || !good) return checked;
        ++kept;
        checked = pair(lane, number, a, b, matched, done);
        stop = done;
        return checked;
    });
    if (plan.traced) {
        statement_context.trace->rows_read[source] += read;
        statement_context.trace->rows_kept[source] += kept;
    }
    if (!status.ok() || matched || done || !join.keeps_left()) return status;
    a.resize(join.cols.size());
    return add(lane, number, std::move(a), done);
}

// The new rows without a partner, for RIGHT and FULL JOIN
Status FromRows::unmatched(Lane &lane, std::size_t number, const Side &right, const std::vector<bool> &right_matched, bool &done) {
    const auto &join = joins_[number];
    for (std::size_t i = 0; i < right_matched.size() && !done; ++i) {
        if (right_matched[i]) continue;
        Row row(join.left_width);
        row.insert(row.end(), right.rows[i].begin(), right.rows[i].end());
        const auto status = add(lane, number, std::move(row), done);
        if (!status.ok()) return status;
    }
    return Status::Ok();
}

Status FromRows::probe_left(Lane &lane, std::size_t number, const Side &left, const Row &b, bool &done) {
    const auto &join = joins_[number];
    for (auto i = left.index->first(b[join.right_key], left.rows); i != KeyIndex::none && !done; i = left.index->next(i)) {
        if (!same_key(join, left.rows[i], b)) continue;
        bool matched = false;
        const auto status = pair(lane, number, left.rows[i], b, matched, done);
        if (!status.ok()) return status;
    }
    return Status::Ok();
}

// Reads the rows that have a key of the collected ones, and joins both.
Status FromRows::look_up_batch(Lane &lane, std::size_t number, bool &done) {
    auto &join = joins_[number];
    const auto &step = *join.step;
    RowSet batch = std::move(join.left);
    if (batch.empty()) return Status::Ok();
    std::set<Value> distinct;
    bool by_key = true;
    auto status = batch.read([&](Row &&row, bool &) {
        auto &value = row[join.left_key];
        if (is_null_val(value)) return Status::Ok();
        const auto *text = std::get_if<std::string>(&value);
        // A column index keeps such texts in another form.
        by_key = by_key && !(text && tables_[step.source].kind == TableStorageKind::Column &&
                             text->find_first_of(std::string_view("/\0", 2U)) != std::string::npos);
        distinct.insert(std::move(value));
        return Status::Ok();
    });
    if (!status.ok()) return status;
    if (!by_key) {
        // This batch and all later ones use the whole table.
        const bool promised = in_order_;
        status = build_right(join);
        if (status.ok() && promised && !in_order_) {
            return error(UGARIT_ERR_LIMIT_EXCEEDED, "Table " + tables_[step.source].table_name + " does not fit in the memory of the statement");
        }
        if (status.ok()) status = batch.drain([&](Row &&row, bool &stop) {
            const auto pushed = push(lane, number, std::move(row), done);
            stop = done;
            return pushed;
        });
        return status;
    }
    const std::vector<Value> keys(distinct.begin(), distinct.end());
    RowSet found;
    status = scan(step.source, [&](Row &&row, bool &) { return found.add(std::move(row)); }, &*step.index, &keys);
    if (!status.ok()) return status;
    if (found.on_disk() && batch.size() > 1U) {
        // The order of the rows stays as it is.
        const std::size_t half = batch.size() / 2U;
        found = {};
        return batch.drain([&](Row &&row, bool &stop) {
            auto status = join.left.add(std::move(row));
            if (status.ok() && join.left.size() == half) status = look_up_batch(lane, number, done);
            stop = done;
            return status;
        });
    }
    if (found.on_disk()) return join_sets(lane, number, batch, found, 0U, done);
    Side right;
    status = build(join, std::move(found.rows()), join.right_key, right);
    if (!status.ok()) return status;
    if (parallel_ && batches::enabled() && !batch.on_disk()) {
        const auto &rows = batch.rows();
        batches::RowColumns columns(rows.data(), rows.size());
        Batch many(columns, join.left_width, rows.size());
        return join_batch(lane, number, right, false, many, done);
    }
    std::vector<bool> none;
    return batch.drain([&](Row &&row, bool &stop) {
        const auto probed = probe(lane, number, right, none, std::move(row), done);
        stop = done;
        return probed;
    });
}

// Joins two sets, at least one of which did not fit in memory.
Status FromRows::join_sets(Lane &lane, std::size_t number, RowSet &left, RowSet &right, std::size_t level, bool &done) {
    const auto &join = joins_[number];
    const auto fits = [](RowSet &rows, bool &out) {
        const auto status = rows.load();
        out = status.ok() && !rows.on_disk() && !RowSet::worth_spilling(KeyIndex::memory(rows.size()));
        return status;
    };
    bool in_memory = false;
    auto status = fits(right, in_memory);
    if (!status.ok()) return status;
    if (in_memory) {
        Side side;
        std::vector<bool> right_matched(join.keeps_right() ? right.size() : 0U, false);
        status = build(join, std::move(right.rows()), join.right_key, side);
        if (status.ok()) status = left.drain([&](Row &&row, bool &stop) {
            const auto probed = probe(lane, number, side, right_matched, std::move(row), done);
            stop = done;
            return probed;
        });
        if (status.ok() && !done) status = unmatched(lane, number, side, right_matched, done);
        right = {};
        return status;
    }
    if (join.keyed && !join.keeps_left() && !join.keeps_right()) {
        status = fits(left, in_memory);
        if (!status.ok()) return status;
        if (in_memory) {
            Side side;
            status = build(join, std::move(left.rows()), join.left_key, side);
            if (status.ok()) status = right.drain([&](Row &&row, bool &stop) {
                const auto probed = probe_left(lane, number, side, row, done);
                stop = done;
                return probed;
            });
            left = {};
            return status;
        }
    }
    if (!join.keyed || level >= max_level) return join_blocks(lane, number, left, right, done);
    const auto count = part_count(right.bytes());
    auto left_parts = new_parts(count), right_parts = new_parts(count);
    status = divide(join, left, join.left_key, level, left_parts);
    if (status.ok()) status = divide(join, right, join.right_key, level, right_parts);
    for (std::size_t p = 0; p < count && status.ok() && !done; ++p) {
        status = join_sets(lane, number, left_parts[p], right_parts[p], level + 1U, done);
    }
    return status;
}

// Without a key, or when too many rows share one: the left rows are read again for
// each block of right rows.
Status FromRows::join_blocks(Lane &lane, std::size_t number, RowSet &left, RowSet &right, bool &done) {
    const auto &join = joins_[number];
    std::vector<bool> left_matched(left.size(), false);
    RowReader reader(right);
    bool end = false;
    while (!end && !done) {
        Side block;
        std::vector<Row> rows;
        auto status = Status::Ok();
        while (status.ok() && (rows.size() < 64U || !statement_limits.tight(statement_limits.room() / 4U))) {
            Row row;
            status = reader.next(row, end);
            if (!status.ok() || end) break;
            status = block.held.add(row_bytes(row));
            rows.push_back(std::move(row));
        }
        if (status.ok()) status = build(join, std::move(rows), join.right_key, block);
        std::vector<bool> right_matched(join.keeps_right() ? block.rows.size() : 0U, false);
        std::size_t at = 0;
        if (status.ok() && !block.rows.empty()) status = left.read([&](Row &&row, bool &stop) {
            bool matched = false;
            const auto probed = match(lane, number, block, right_matched, row, matched, done);
            if (matched) left_matched[at] = true;
            ++at;
            stop = done;
            return probed;
        });
        if (status.ok() && !done) status = unmatched(lane, number, block, right_matched, done);
        if (!status.ok()) return status;
    }
    if (done || !join.keeps_left()) return Status::Ok();
    std::size_t at = 0;
    return left.read([&](Row &&row, bool &stop) {
        if (left_matched[at++]) return Status::Ok();
        row.resize(join.cols.size());
        const auto added = add(lane, number, std::move(row), done);
        stop = done;
        return added;
    });
}

int compare_keys(const Row &a, const Row &b, std::size_t first, const std::vector<OrderByItem> &order_by) {
    for (std::size_t k = 0; k < order_by.size(); ++k) {
        const auto &va = a[first + k];
        const auto &vb = b[first + k];
        const bool na = is_null_val(va);
        const bool nb = is_null_val(vb);
        if (na != nb) return order_by[k].nulls_first.value_or(order_by[k].desc) == na ? -1 : 1;
        if (na && nb) continue;
        const int order = compare_values_order(va, vb);
        if (order != 0) return order_by[k].desc ? -order : order;
    }
    return 0;
}

template <typename Visit>
void visit_parts(const Expr &expr, const Visit &visit) {
    const auto each = [&](const std::shared_ptr<Expr> &part) {
        if (part) visit(*part);
    };
    each(expr.lhs);
    each(expr.rhs);
    each(expr.third);
    for (const auto &arg : expr.args) each(arg);
    for (const auto &branch : expr.when_clauses) {
        each(branch.when_expr);
        each(branch.then_expr);
    }
}

// Passes each different row on once, the first time it comes.
class Distinct {
public:
    explicit Distinct(std::size_t level = 0U) : level_(level) {}

    Status add(Row &&row, const RowVisitor &visit, bool &done) {
        auto key = row_key_signature(row);
        if (parts_.empty() || seen_.contains(key)) {
            const auto bytes = 96U + key.size();
            if (!seen_.contains(key) && level_ < max_level && held_.bytes() + bytes >= RowSet::least_spilled() && statement_limits.tight(bytes)) {
                // New rows wait on disk from now on.
                parts_ = new_parts(16U);
            } else {
                if (!seen_.insert(std::move(key)).second) return Status::Ok();
                const auto status = held_.add(bytes);
                return status.ok() ? visit(std::move(row), done) : status;
            }
        }
        return parts_[part_of(key, level_, parts_.size())].add(std::move(row));
    }

    Status finish(const RowVisitor &visit, bool &done) {
        seen_ = {};
        held_.release();
        for (auto &part : parts_) {
            if (done) break;
            Distinct next(level_ + 1U);
            auto status = part.drain([&](Row &&row, bool &stop) {
                const auto added = next.add(std::move(row), visit, done);
                stop = done;
                return added;
            });
            if (status.ok() && !done) status = next.finish(visit, done);
            if (!status.ok()) return status;
        }
        parts_.clear();
        return Status::Ok();
    }

private:
    static constexpr std::size_t max_level = 5U;
    std::size_t level_;
    std::unordered_set<std::string> seen_;
    MemoryHold held_;
    std::vector<RowSet> parts_;
};

// Of ROLLUP, CUBE and GROUPING SETS: which keys each set has
using GroupSets = std::vector<std::vector<bool>>;

// The values of aggregate functions for each group, calculated while the rows come.
class Aggregation {
public:
    using Values = std::unordered_map<const Expr *, Value>;
    // first is a row of the group.
    using Output = std::function<Status(const Row &first, const Values &values, bool &done)>;

    Aggregation(QueryContext &qctx, const std::vector<std::shared_ptr<Expr>> &group_by, const std::vector<const Expr *> &calls,
                const std::vector<CombinedCol> &cols, const EvalScope *outer, std::size_t depth, bool in_order, const Output &output,
                std::size_t level = 0U, const GroupSets *sets = nullptr)
        : qctx_(qctx), group_by_(group_by), calls_(calls), cols_(cols), outer_(outer), depth_(depth), in_order_(in_order),
          output_(output), level_(level), sets_(sets), key_size_(group_by.size() + (sets != nullptr ? 1U : 0U)) {
        for (const auto *call : calls) {
            auto &known = kinds_.emplace_back();
            (void)is_agg_name(call->func_name, known.function);
            known.truth = aggregates::of_bools(call->func_name);
            if (known.function == AggregateFunc::XmlAgg || aggregates::statistical(known.function) || aggregates::keeps_values(known.function)) continue;
            known.decimal = call->args.size() == 1U && decimal_result(*call->args[0], cols, known.scale);
        }
    }

    // position grows in the order of the rows.
    Status add(Row &&row, bool &done, std::uint64_t position = 0U) {
        const EvalScope scope{&cols_, &row, outer_, nullptr, nullptr};
        Row key(key_size_);
        std::uint64_t hash = 0;
        const std::vector<bool> *set = nullptr;
        if (sets_ != nullptr) { // The row ends with the number of its set.
            key.back() = row.back();
            hash = batches::hash_of(key.back());
            set = &(*sets_)[static_cast<std::size_t>(std::get<std::int64_t>(row.back()))];
        }
        for (std::size_t k = 0; k < group_by_.size(); ++k) {
            if (set != nullptr && !(*set)[k]) continue;
            const auto status = eval_expr(qctx_, scope, *group_by_[k], depth_, key[k]);
            if (!status.ok()) return status;
            hash = batches::join_hashes(hash, batches::hash_of(key[k]));
        }
        Group *group = nullptr;
        if (in_order_) {
            // The rows of a group follow each other.
            if (groups_.empty() || !same_key(key, last_key_)) {
                const auto status = put_out(done);
                if (!status.ok() || done) return status;
                groups_.emplace_back();
                last_key_ = std::move(key);
            }
            group = &groups_.back();
        } else if (const auto known = find(hash, key); known != batches::HashTable::none) {
            group = &groups_[known];
        } else {
            if (!parts_.empty() || full(key)) return parts_[part_of(hash, level_, parts_.size())].add(std::move(row));
            const auto status = open(hash, std::move(key), group);
            if (!status.ok()) return status;
        }
        if (group->states.empty()) group->states.resize(calls_.size());
        for (std::size_t c = 0; c < calls_.size(); ++c) {
            const auto status = update(scope, c, group->states[c], position);
            if (!status.ok()) return status;
        }
        if (group->has_row) return Status::Ok();
        group->has_row = true;
        group->position = position;
        group->first = std::move(row);
        return in_order_ ? Status::Ok() : held_.add(row_bytes(group->first));
    }

    // Adds the rows of a batch that are on. first: the position before the first one. When handled stays
    // false, nothing was added, and they must come one by one.
    Status add(Batch &batch, std::uint64_t first, bool &handled) {
        if (in_order_ || sets_ != nullptr) return Status::Ok();
        if (!program_) {
            program_ = std::make_unique<batches::Program>(cols_, [this](const Expr &expr, const Row &row, Value &out) {
                const EvalScope scope{&cols_, &row, outer_, nullptr, nullptr};
                return eval_expr(qctx_, scope, expr, depth_, out);
            });
            const auto take = [&](const Expr &expr, std::vector<std::size_t> &to) {
                const auto number = program_->add(expr);
                for_batches_ = for_batches_ && number;
                to.push_back(number.value_or(0U));
            };
            for (const auto &expr : group_by_) take(*expr, key_numbers_);
            for (const auto *call : calls_) {
                if (call->star_arg && call->func_name == "count") call_numbers_.push_back(0U);
                else if (const auto function = aggregates::find(call->func_name); call->args.size() != 1U || function == AggregateFunc::XmlAgg ||
                         aggregates::statistical(function) || aggregates::keeps_values(function)) for_batches_ = false;
                else take(*call->args[0], call_numbers_);
            }
        }
        if (!for_batches_) return Status::Ok();
        const auto rows = batch.rows();
        program_->start(batch);
        std::vector<const batches::Vector *> keys, values;
        for (const auto number : key_numbers_) {
            keys.push_back(program_->get(number));
            if (keys.back() == nullptr) return Status::Ok();
        }
        std::vector<std::vector<std::uint8_t>> used(calls_.size());
        std::vector<std::vector<std::int64_t>> decimals(calls_.size());
        for (std::size_t c = 0; c < calls_.size(); ++c) {
            if (calls_[c]->star_arg) {
                values.push_back(nullptr);
                used[c] = batch.on;
                continue;
            }
            const auto *value = values.emplace_back(program_->get(call_numbers_[c]));
            if (value == nullptr) return Status::Ok();
            if (kinds_[c].truth && value->kind != batches::Kind::Bool) return Status::Ok();
            batches::used_rows(*value, batch.on, used[c]);
            const bool adds = kinds_[c].function == AggregateFunc::Sum || kinds_[c].function == AggregateFunc::Avg;
            if (kinds_[c].decimal && kinds_[c].function != AggregateFunc::Count) {
                if (!batches::to_decimal(*value, kinds_[c].scale, used[c].data(), decimals[c])) return Status::Ok();
            } else if (adds && (value->kind == batches::Kind::Text || value->kind == batches::Kind::Bool)) {
                return Status::Ok(); // Not possible, which the first row tells
            }
        }
        handled = true;

        // The group of each row
        std::vector<std::uint64_t> hashes(rows, 0U), next;
        for (const auto *key : keys) {
            batches::hash_all(*key, next);
            batches::join_all(next, hashes);
        }
        constexpr auto none = batches::HashTable::none;
        std::vector<std::uint32_t> group_of(rows, none);
        for (std::size_t i = 0; i < rows; ++i) {
            if (batch.on[i] == 0U) continue;
            auto &number = group_of[i];
            if (keys.empty() && !groups_.empty()) {
                number = 0U;
                break; // All rows are in this one.
            }
            number = index_.find(hashes[i], [&](std::uint32_t other) {
                const auto &key = groups_[other].key;
                for (std::size_t k = 0; k < keys.size(); ++k) {
                    if (!batches::same_value(*keys[k], i, key[k])) return false;
                }
                return true;
            });
            if (number != none) continue;
            Row key;
            for (const auto *part : keys) key.push_back(part->at(i));
            if (!parts_.empty() || full(key)) {
                const auto status = parts_[part_of(hashes[i], level_, parts_.size())].add(batch.row(i));
                if (!status.ok()) return status;
                for (auto &one : used) one[i] = 0U;
                continue;
            }
            Group *group = nullptr;
            auto status = open(hashes[i], std::move(key), group);
            if (!status.ok()) return status;
            number = static_cast<std::uint32_t>(groups_.size() - 1U);
            group->states.resize(calls_.size());
            group->has_row = true;
            group->position = first + i + 1U;
            group->first = batch.row(i);
            status = held_.add(row_bytes(group->first));
            if (!status.ok()) return status;
        }
        if (groups_.empty()) return Status::Ok();
        for (std::size_t c = 0; c < calls_.size(); ++c) {
            const auto status = keys.empty() ? add_all(c, values[c], used[c], decimals[c], first) : add_each(c, values[c], used[c], decimals[c], group_of, first);
            if (!status.ok()) return status;
        }
        return Status::Ok();
    }

    Status finish(bool &done) {
        if (sets_ != nullptr && level_ == 0U && groups_.empty() && parts_.empty()) {
            for (std::size_t s = 0; s < sets_->size(); ++s) { // The sets without keys have a group also without rows.
                if (std::find((*sets_)[s].begin(), (*sets_)[s].end(), true) != (*sets_)[s].end()) continue;
                auto &all = groups_.emplace_back();
                all.first.resize(cols_.size());
                all.first.back() = static_cast<std::int64_t>(s);
                all.states.resize(calls_.size());
            }
        } else if (sets_ == nullptr && groups_.empty() && group_by_.empty()) {
            auto &all = groups_.emplace_back(); // Aggregates of no rows
            all.first.resize(cols_.size());
            all.states.resize(calls_.size());
        }
        auto status = put_out(done);
        for (std::size_t p = 0; p < parts_.size(); ++p) {
            if (!status.ok() || done) return status;
            Aggregation next(qctx_, group_by_, calls_, cols_, outer_, depth_, false, output_, level_ + 1U, sets_);
            status = parts_[p].drain([&](Row &&row, bool &stop) { return next.add(std::move(row), stop); });
            if (status.ok() && !apart_.empty()) status = next.put(apart_[p]);
            if (status.ok() && !next.groups_.empty()) status = next.finish(done);
        }
        return status;
    }

private:
    struct Kind {
        AggregateFunc function = AggregateFunc::None;
        bool decimal = false;
        std::uint8_t scale = 2U;
        bool truth = false; // Takes only BOOLEAN
    };
    struct State {
        std::int64_t count = 0;
        sql_meta::i128 sum = 0; // BIGINT, or DECIMAL without its point
        framework::ExactSum real_sum;
        bool any_double = false;
        Value best;
        sql_meta::i128 best_decimal = 0;
        std::uint64_t best_position = 0; // Equal values can look different, such as 1.5 and 1.50.
        std::unique_ptr<std::unordered_set<std::string>> seen; // For DISTINCT
        struct Piece {
            Row keys; // Of ORDER BY, and behind them what else is needed
            std::uint64_t position = 0;
            std::string text;
        };
        std::vector<Piece> pieces; // For functions that need all values at the end
        std::unique_ptr<aggregates::Moments> moments; // For STDDEV and the like
    };
    struct Group {
        bool has_row = false;
        std::uint64_t position = 0; // Of the first row
        std::uint64_t hash = 0;     // Of the key
        Row key, first;
        std::vector<State> states;
    };
    static constexpr std::size_t max_level = 5U;

    static bool same_key(const Row &a, const Row &b) {
        return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](const Value &x, const Value &y) { return batches::same_value(x, y); });
    }
    std::uint32_t find(std::uint64_t hash, const Row &key) const {
        return index_.find(hash, [&](std::uint32_t other) { return same_key(groups_[other].key, key); });
    }
    std::size_t group_bytes(const Row &key) const { return 96U + row_bytes(key) + calls_.size() * sizeof(State); }
    // Whether rows of new groups wait on disk from now on
    bool full(const Row &key) {
        const auto bytes = group_bytes(key);
        if (level_ >= max_level || held_.bytes() + bytes < RowSet::least_spilled() || !statement_limits.tight(bytes)) return false;
        parts_ = new_parts(16U);
        return true;
    }
    Status open(std::uint64_t hash, Row &&key, Group *&out) {
        const auto status = held_.add(group_bytes(key));
        if (!status.ok()) return status;
        index_.add(hash, static_cast<std::uint32_t>(groups_.size()));
        out = &groups_.emplace_back();
        out->hash = hash;
        out->key = std::move(key);
        return status;
    }

    // Adds the values of a batch that are used to the only group.
    Status add_all(std::size_t c, const batches::Vector *values, const std::vector<std::uint8_t> &used, const std::vector<std::int64_t> &decimals,
                   std::uint64_t first) {
        auto &state = groups_.front().states[c];
        const auto &kind = kinds_[c];
        const auto rows = used.size();
        if (!calls_[c]->distinct && kind.function == AggregateFunc::Count) {
            state.count += static_cast<std::int64_t>(batches::count_used(used.data(), rows));
            return Status::Ok();
        }
        const bool whole = kind.decimal || (values != nullptr && values->kind == batches::Kind::Whole);
        if (!calls_[c]->distinct && whole) {
            const auto *numbers = kind.decimal ? decimals.data() : values->whole.data();
            if (kind.function == AggregateFunc::Sum || kind.function == AggregateFunc::Avg) {
                const auto sum = batches::sum_whole(numbers, used.data(), rows);
                state.sum += sum.value();
                state.count += static_cast<std::int64_t>(sum.count);
                return Status::Ok();
            }
            const auto count = batches::count_used(used.data(), rows);
            if (count == 0U) return Status::Ok();
            std::int64_t low = 0, high = 0;
            batches::bounds_whole(numbers, used.data(), rows, low, high);
            const auto best = kind.function == AggregateFunc::Min ? low : high;
            std::size_t at = 0;
            while (used[at] == 0U || numbers[at] != best) ++at;
            const auto status = apply(c, state, values->at(at), first + at + 1U);
            state.count += static_cast<std::int64_t>(count) - 1;
            return status;
        }
        const std::vector<std::uint32_t> group_of(rows, 0U);
        return add_each(c, values, used, decimals, group_of, first);
    }

    Status add_each(std::size_t c, const batches::Vector *values, const std::vector<std::uint8_t> &used, const std::vector<std::int64_t> &decimals,
                    const std::vector<std::uint32_t> &group_of, std::uint64_t first) {
        const auto &kind = kinds_[c];
        const auto rows = used.size();
        const auto each = [&](const auto &add) {
            for (std::size_t i = 0; i < rows; ++i) {
                if (used[i] != 0U) add(groups_[group_of[i]].states[c], i);
            }
            return Status::Ok();
        };
        const bool adds = kind.function == AggregateFunc::Sum || kind.function == AggregateFunc::Avg;
        if (!calls_[c]->distinct) {
            if (kind.function == AggregateFunc::Count) return each([](State &state, std::size_t) { ++state.count; });
            if (adds && kind.decimal) {
                return each([&](State &state, std::size_t i) {
                    state.sum += decimals[i];
                    ++state.count;
                });
            }
            if (adds && values->kind == batches::Kind::Whole) {
                return each([&](State &state, std::size_t i) {
                    state.sum += values->whole[i];
                    ++state.count;
                });
            }
            if (adds && values->kind == batches::Kind::Real) {
                return each([&](State &state, std::size_t i) {
                    state.real_sum.add(values->real[i]);
                    state.any_double = true;
                    ++state.count;
                });
            }
        }
        auto status = Status::Ok();
        const bool least = kind.function == AggregateFunc::Min;
        for (std::size_t i = 0; i < rows && status.ok(); ++i) {
            if (used[i] == 0U) continue;
            auto &state = groups_[group_of[i]].states[c];
            if (!calls_[c]->distinct && !adds && state.count > 0) {
                // Most values are not better than the best one so far.
                bool worse = false;
                if (kind.decimal) {
                    worse = least ? decimals[i] >= state.best_decimal : decimals[i] <= state.best_decimal;
                } else if (const auto *number = std::get_if<std::int64_t>(&state.best); number != nullptr && values->kind == batches::Kind::Whole) {
                    worse = least ? values->whole[i] >= *number : values->whole[i] <= *number;
                } else if (const auto *text = std::get_if<std::string>(&state.best); text != nullptr && values->kind == batches::Kind::Text) {
                    worse = least ? values->text[i] >= *text : values->text[i] <= *text;
                }
                if (worse) {
                    ++state.count;
                    continue;
                }
            }
            status = apply(c, state, values->at(i), first + i + 1U);
        }
        return status;
    }

    Status update(const EvalScope &scope, std::size_t c, State &state, std::uint64_t position) {
        const auto &call = *calls_[c];
        if (kinds_[c].function == AggregateFunc::Count && call.star_arg) {
            ++state.count;
            return Status::Ok();
        }
        if (aggregates::statistical(kinds_[c].function)) return add_numbers(scope, c, state);
        if (aggregates::keeps_values(kinds_[c].function)) return add_kept(scope, c, state, position);
        if (call.args.size() != 1U) return error(UGARIT_ERR_INVALID_ARG, "Aggregate function requires 1 argument");
        Value value;
        const auto status = eval_expr(qctx_, scope, *call.args[0], depth_, value);
        if (kinds_[c].function == AggregateFunc::XmlAgg) return status.ok() && !is_null_val(value) ? add_piece(scope, call, state, value, position) : status;
        return status.ok() && !is_null_val(value) ? apply(c, state, std::move(value), position) : status;
    }

    // For DISTINCT: whether the value is a new one
    Status is_new(State &state, const Value &value, bool &out) {
        auto key = value_key(value);
        const auto bytes = 64U + key.size();
        if (!state.seen) state.seen = std::make_unique<std::unordered_set<std::string>>();
        out = state.seen->insert(std::move(key)).second;
        return out ? held_.add(bytes) : Status::Ok();
    }

    // A number of an argument. Texts are only numbers when they are DECIMAL.
    Status number_of(const EvalScope &scope, const Expr &call, std::size_t arg, bool &null, double &out) {
        Value value;
        const auto status = eval_expr(qctx_, scope, *call.args[arg], depth_, value);
        null = status.ok() && is_null_val(value);
        if (!status.ok() || null) return status;
        std::uint8_t scale = 0;
        if (std::holds_alternative<bool>(value) || (std::holds_alternative<std::string>(value) && !decimal_result(*call.args[arg], cols_, scale))) {
            return error(UGARIT_ERR_INVALID_ARG, "The function " + call.func_name + " needs numbers");
        }
        return to_double(value, out);
    }

    Status add_numbers(const EvalScope &scope, std::size_t c, State &state) {
        const auto &call = *calls_[c];
        const bool pairs = aggregates::of_pairs(kinds_[c].function);
        if (call.args.size() != (pairs ? 2U : 1U)) return error(UGARIT_ERR_INVALID_ARG, "The function " + call.func_name + " takes " + (pairs ? "2 arguments" : "1 argument"));
        if (pairs && call.distinct) return error(UGARIT_ERR_INVALID_ARG, "The function " + call.func_name + " does not go with DISTINCT");
        double a = 0.0, b = 0.0;
        bool null = false;
        auto status = number_of(scope, call, 0U, null, a);
        if (status.ok() && pairs && !null) status = number_of(scope, call, 1U, null, b);
        if (!status.ok() || null) return status;
        if (call.distinct) {
            bool good = false;
            status = is_new(state, a, good);
            if (!status.ok() || !good) return status;
        }
        if (!state.moments) {
            state.moments = std::make_unique<aggregates::Moments>();
            status = held_.add(sizeof(aggregates::Moments) + 128U);
        }
        state.moments->add(a, b, pairs);
        ++state.count;
        return status;
    }

    Status add_kept(const EvalScope &scope, std::size_t c, State &state, std::uint64_t position) {
        const auto &call = *calls_[c];
        const auto function = kinds_[c].function;
        const bool percentile = function == AggregateFunc::PercentileCont || function == AggregateFunc::PercentileDisc;
        if (call.args.size() != (function == AggregateFunc::JsonObjectAgg ? 3U : 2U)) return error(UGARIT_ERR_INVALID_ARG, "The function " + call.func_name + " has other arguments");
        typename State::Piece piece{{}, position, {}};
        Value value;
        auto status = eval_expr(qctx_, scope, *call.args[0], depth_, value);
        if (!status.ok()) return status;
        const bool null = is_null_val(value);
        if (null && function != AggregateFunc::JsonArrayAgg) {
            return function == AggregateFunc::JsonObjectAgg ? error(UGARIT_ERR_INVALID_ARG, "A key of JSON_OBJECTAGG is NULL") : status;
        }
        if (function == AggregateFunc::JsonArrayAgg || function == AggregateFunc::JsonObjectAgg) {
            const bool object = function == AggregateFunc::JsonObjectAgg;
            if (object) {
                piece.text = json::quote(to_sql_string(value)) + ":";
                status = eval_expr(qctx_, scope, *call.args[1], depth_, value);
                if (!status.ok()) return status;
            }
            const bool absent = call.args.back()->literal.value == Value{true};
            if (absent && is_null_val(value)) return status;
            json::add_value(piece.text, value, json_content(scope, *call.args[object ? 1U : 0U]));
        }
        if (call.distinct) {
            bool good = false;
            status = is_new(state, value, good);
            if (!status.ok() || !good) return status;
        }
        if (percentile) {
            double number = 0.0, part = 0.0;
            bool missing = false;
            if (function == AggregateFunc::PercentileCont) {
                status = number_of(scope, call, 0U, missing, number);
                piece.keys.emplace_back(number);
            } else {
                piece.keys.push_back(value);
                decimal_sort_key(piece.keys.back(), *call.args[0], cols_, nullptr);
            }
            if (status.ok()) status = number_of(scope, call, 1U, missing, part);
            if (!status.ok()) return status;
            if (!missing && !(part >= 0.0 && part <= 1.0)) return error(UGARIT_ERR_INVALID_ARG, "A percentile is a number from 0 to 1");
            piece.keys.push_back(missing ? Value{} : Value{part});
            if (function == AggregateFunc::PercentileDisc) piece.keys.push_back(std::move(value));
        } else {
            for (std::size_t k = 0; call.window && k < call.window->order_by.size(); ++k) {
                const auto &expr = *call.window->order_by[k].expr;
                status = eval_expr(qctx_, scope, expr, depth_, piece.keys.emplace_back());
                if (!status.ok()) return status;
                if (expr.kind != Expr::Kind::Literal) decimal_sort_key(piece.keys.back(), expr, cols_, nullptr);
            }
            if (function == AggregateFunc::StringAgg) {
                piece.text = to_sql_string(value);
                status = eval_expr(qctx_, scope, *call.args[1], depth_, piece.keys.emplace_back());
                if (!status.ok()) return status;
            }
        }
        ++state.count;
        const auto bytes = sizeof(piece) + piece.text.size() + row_bytes(piece.keys);
        state.pieces.push_back(std::move(piece));
        return held_.add(bytes);
    }

    Status add_piece(const EvalScope &scope, const Expr &call, State &state, const Value &value, std::uint64_t position) {
        typename State::Piece piece{{}, position, to_sql_string(value)};
        if (!is_xml(scope, *call.args[0])) {
            const auto status = xml::check(piece.text, false);
            if (!status.ok()) return status;
        }
        for (std::size_t k = 0; call.window && k < call.window->order_by.size(); ++k) {
            const auto &expr = *call.window->order_by[k].expr;
            const auto status = eval_expr(qctx_, scope, expr, depth_, piece.keys.emplace_back());
            if (!status.ok()) return status;
            if (expr.kind != Expr::Kind::Literal) decimal_sort_key(piece.keys.back(), expr, cols_, nullptr);
        }
        ++state.count;
        const auto bytes = sizeof(piece) + piece.text.size() + row_bytes(piece.keys);
        state.pieces.push_back(std::move(piece));
        return held_.add(bytes);
    }

    Status apply(std::size_t c, State &state, Value &&value, std::uint64_t position) {
        const auto &call = *calls_[c];
        const auto &kind = kinds_[c];
        auto status = Status::Ok();
        if (kind.truth && !std::holds_alternative<bool>(value)) return error(UGARIT_ERR_INVALID_ARG, "The function " + call.func_name + " needs values of BOOLEAN");
        if (call.distinct) {
            bool good = false;
            status = is_new(state, value, good);
            if (!status.ok() || !good) return status;
        }
        const bool adds = kind.function == AggregateFunc::Sum || kind.function == AggregateFunc::Avg;
        const bool first = state.count++ == 0;
        if (kind.function == AggregateFunc::Count) return Status::Ok();
        if (kind.decimal) {
            sql_meta::i128 number = 0;
            status = sql_meta::parse_decimal(value, 18U, kind.scale, number);
            if (!status.ok()) return status;
            if (adds) {
                state.sum += number;
            } else if (first || (kind.function == AggregateFunc::Min ? number < state.best_decimal : number > state.best_decimal)) {
                state.best_decimal = number;
                state.best = std::move(value);
                state.best_position = position;
            }
            return Status::Ok();
        }
        if (adds) {
            if (const auto *whole = std::get_if<std::int64_t>(&value)) {
                state.sum += *whole;
            } else if (const auto *real = std::get_if<double>(&value)) {
                state.any_double = true;
                state.real_sum.add(*real);
            } else {
                return error(UGARIT_ERR_INVALID_ARG, "SUM/AVG requires numeric argument");
            }
            return Status::Ok();
        }
        if (!first) {
            const int order = compare_values(value, state.best, status);
            if (!status.ok() || (kind.function == AggregateFunc::Min ? order >= 0 : order <= 0)) return status;
        }
        state.best = std::move(value);
        state.best_position = position;
        return Status::Ok();
    }

    static void write(framework::bytes::Writer &out, sql_meta::i128 number) {
        out.number(static_cast<std::uint64_t>(static_cast<sql_meta::u128>(number))).number(static_cast<std::uint64_t>(static_cast<sql_meta::u128>(number) >> 64U));
    }
    static sql_meta::i128 read_whole(framework::bytes::Reader &in) {
        const auto low = in.number(), high = in.number();
        return static_cast<sql_meta::i128>(static_cast<sql_meta::u128>(high) << 64U | low);
    }
    static void write(framework::bytes::Writer &out, const framework::ExactSum &sum) {
        out.number(sum.parts().size());
        for (const double part : sum.parts()) out.number(std::bit_cast<std::uint64_t>(part));
        out.number(std::bit_cast<std::uint64_t>(sum.special()));
    }
    static framework::ExactSum read_sum(framework::bytes::Reader &in) {
        std::vector<double> parts;
        for (auto count = in.number(); count > 0U && in.good; --count) parts.push_back(std::bit_cast<double>(in.number()));
        const auto special = std::bit_cast<double>(in.number());
        return framework::ExactSum(std::move(parts), special);
    }
    static void write(framework::bytes::Writer &out, const Group &group) {
        out.number(group.position);
        sql_codec::write(out, group.key);
        sql_codec::write(out, group.first);
        for (const auto &state : group.states) {
            out.number(static_cast<std::uint64_t>(state.count));
            if (state.count == 0) continue;
            write(out, state.sum);
            write(out, state.real_sum);
            out.yes(state.any_double).yes(state.moments != nullptr);
            if (state.moments) {
                const auto &m = *state.moments;
                out.number(static_cast<std::uint64_t>(m.count)).number(static_cast<std::uint64_t>(m.special));
                for (const auto *sum : {&m.x, &m.y, &m.xx, &m.yy, &m.xy}) write(out, *sum);
            }
            sql_codec::write(out, state.best);
            write(out, state.best_decimal);
            out.number(state.best_position).yes(state.seen != nullptr);
            if (state.seen) {
                out.number(state.seen->size());
                for (const auto &value : *state.seen) out.text(value);
            }
            out.number(state.pieces.size());
            for (const auto &piece : state.pieces) {
                sql_codec::write(out, piece.keys);
                out.number(piece.position).text(piece.text);
            }
        }
    }
    bool read(framework::bytes::Reader &in, Group &group) const {
        group.has_row = true;
        group.position = in.number();
        group.key = sql_codec::read_row(in);
        group.first = sql_codec::read_row(in);
        group.states.resize(calls_.size());
        for (auto &state : group.states) {
            state.count = static_cast<std::int64_t>(in.number());
            if (state.count == 0 || !in.good) continue;
            state.sum = read_whole(in);
            state.real_sum = read_sum(in);
            state.any_double = in.yes();
            if (in.yes()) {
                state.moments = std::make_unique<aggregates::Moments>();
                auto &m = *state.moments;
                m.count = static_cast<std::int64_t>(in.number());
                m.special = static_cast<std::int64_t>(in.number());
                for (auto *sum : {&m.x, &m.y, &m.xx, &m.yy, &m.xy}) *sum = read_sum(in);
            }
            state.best = sql_codec::read_value(in);
            state.best_decimal = read_whole(in);
            state.best_position = in.number();
            if (in.yes()) {
                state.seen = std::make_unique<std::unordered_set<std::string>>();
                for (auto count = in.number(); count > 0U && in.good; --count) state.seen->insert(in.text());
            }
            for (auto count = in.number(); count > 0U && in.good; --count) {
                auto &piece = state.pieces.emplace_back();
                piece.keys = sql_codec::read_row(in);
                piece.position = in.number();
                piece.text = in.text();
            }
        }
        return in.good && group.key.size() == key_size_ && group.first.size() == cols_.size();
    }

    // Adds what another thread found for the same group.
    Status merge(const Kind &kind, State &state, State &&other) const {
        if (other.count == 0) return Status::Ok();
        if (state.count == 0) {
            state = std::move(other);
            return Status::Ok();
        }
        state.count += other.count;
        if (other.seen) {
            state.seen->merge(*other.seen);
            state.count = static_cast<std::int64_t>(state.seen->size());
        }
        state.sum += other.sum;
        state.real_sum.add(other.real_sum);
        state.any_double = state.any_double || other.any_double;
        if (state.moments && other.moments) state.moments->add(*other.moments);
        std::move(other.pieces.begin(), other.pieces.end(), std::back_inserter(state.pieces));
        if (kind.function != AggregateFunc::Min && kind.function != AggregateFunc::Max) return Status::Ok();
        auto status = Status::Ok();
        int order = 0;
        if (kind.decimal) order = other.best_decimal < state.best_decimal ? -1 : other.best_decimal > state.best_decimal ? 1 : 0;
        else order = compare_values(other.best, state.best, status);
        if (kind.function == AggregateFunc::Max) order = -order;
        if (!status.ok() || order > 0 || (order == 0 && other.best_position > state.best_position)) return status;
        state.best = std::move(other.best);
        state.best_decimal = other.best_decimal;
        state.best_position = other.best_position;
        return status;
    }

    // Like merge, and groups that find no room wait like rows.
    Status put(Group &&group) {
        group.hash = 0U;
        for (const auto &value : group.key) group.hash = batches::join_hashes(group.hash, batches::hash_of(value));
        std::size_t bytes = 0;
        for (const auto &state : group.states) {
            if (state.seen) bytes += 64U * state.seen->size();
            for (const auto &piece : state.pieces) bytes += sizeof(piece) + piece.text.size() + row_bytes(piece.keys);
        }
        if (find(group.hash, group.key) == batches::HashTable::none) {
            if (!parts_.empty() || full(group.key)) {
                if (apart_.empty()) apart_ = new_parts(parts_.size());
                framework::bytes::Writer out;
                write(out, group);
                Row row;
                row.emplace_back(std::move(out.out));
                return apart_[part_of(group.hash, level_, parts_.size())].add(std::move(row));
            }
            bytes += group_bytes(group.key) + row_bytes(group.first);
        }
        const auto status = held_.add(bytes);
        return status.ok() ? merge(std::move(group)) : status;
    }
    Status put(RowSet &groups) {
        return groups.drain([&](Row &&row, bool &) {
            framework::bytes::Reader in{std::get<std::string>(row.front())};
            Group group;
            return read(in, group) ? put(std::move(group)) : error(UGARIT_ERR_CORRUPTION, "A temporary file is damaged");
        });
    }

    Status merge(Group &&other) {
        const auto known = find(other.hash, other.key);
        if (known == batches::HashTable::none) {
            index_.add(other.hash, static_cast<std::uint32_t>(groups_.size()));
            groups_.push_back(std::move(other));
            return Status::Ok();
        }
        auto &group = groups_[known];
        if (other.position < group.position) {
            group.position = other.position;
            group.first = std::move(other.first);
        }
        for (std::size_t c = 0; c < calls_.size(); ++c) {
            const auto status = merge(kinds_[c], group.states[c], std::move(other.states[c]));
            if (!status.ok()) return status;
        }
        return Status::Ok();
    }

    Status result(const Kind &kind, const Expr &call, State &state, Value &out) const {
        if (aggregates::statistical(kind.function)) {
            const auto number = state.moments ? state.moments->result(kind.function) : std::nullopt;
            out = number ? Value{*number} : Value{};
            return Status::Ok();
        }
        if ((kind.function != AggregateFunc::XmlAgg && !aggregates::keeps_values(kind.function)) || state.count == 0) {
            return value_of(kind.function, kind.decimal, kind.scale, state.count, state.sum, state.real_sum, state.any_double, std::move(state.best), out);
        }
        std::stable_sort(state.pieces.begin(), state.pieces.end(), [&](const auto &a, const auto &b) {
            const int order = call.window ? compare_keys(a.keys, b.keys, 0U, call.window->order_by) : 0;
            return order != 0 ? order < 0 : a.position < b.position;
        });
        auto &pieces = state.pieces;
        if (kind.function == AggregateFunc::PercentileCont || kind.function == AggregateFunc::PercentileDisc) {
            if (!call.window) std::sort(pieces.begin(), pieces.end(), [](const auto &a, const auto &b) { return std::get<double>(a.keys[0]) < std::get<double>(b.keys[0]); });
            const auto *part = std::get_if<double>(&pieces.front().keys[1]);
            out = std::monostate{};
            if (part == nullptr) return Status::Ok();
            if (kind.function == AggregateFunc::PercentileDisc) {
                const auto place = std::ceil(*part * static_cast<double>(pieces.size()));
                out = std::move(pieces[place < 1.0 ? 0U : std::min(static_cast<std::size_t>(place), pieces.size()) - 1U].keys[2]);
                return Status::Ok();
            }
            const double place = *part * static_cast<double>(pieces.size() - 1U);
            const auto below = static_cast<std::size_t>(place);
            const double low = std::get<double>(pieces[below].keys[0]), high = std::get<double>(pieces[std::min(below + 1U, pieces.size() - 1U)].keys[0]);
            const double rest = place - static_cast<double>(below);
            out = rest == 0.0 || low == high ? low : low * (1.0 - rest) + high * rest;
            return Status::Ok();
        }
        if (aggregates::keeps_values(kind.function)) {
            const bool text = kind.function == AggregateFunc::StringAgg;
            std::string all = text ? "" : kind.function == AggregateFunc::JsonArrayAgg ? "[" : "{";
            for (std::size_t i = 0; i < pieces.size(); ++i) {
                if (i > 0U) all += text ? to_sql_string(pieces[i].keys.back()) : ",";
                all += pieces[i].text;
            }
            if (!text) all += kind.function == AggregateFunc::JsonArrayAgg ? "]" : "}";
            out = std::move(all);
            return Status::Ok();
        }
        const std::vector<Value> known(state.pieces.size(), true); // None is NULL.
        std::vector<std::string> texts;
        for (auto &piece : state.pieces) texts.push_back(std::move(piece.text));
        return xml::call("xmlconcat", known, texts, std::vector<bool>(texts.size(), true), out);
    }

    Status put_out(bool &done) {
        index_.clear();
        std::vector<Group *> ordered;
        for (auto &group : groups_) ordered.push_back(&group);
        if (merged_) std::sort(ordered.begin(), ordered.end(), [](const Group *a, const Group *b) { return a->position < b->position; });
        for (auto *each : ordered) {
            auto &group = *each;
            if (statement_context.trace != nullptr && counts_) ++statement_context.trace->groups;
            Values values;
            for (std::size_t c = 0; c < calls_.size(); ++c) {
                const auto status = result(kinds_[c], *calls_[c], group.states[c], values[calls_[c]]);
                if (!status.ok()) return status;
            }
            const auto status = output_(group.first, values, done);
            if (!status.ok() || done) return status;
            group = {};
        }
        groups_.clear();
        held_.release();
        return Status::Ok();
    }

public:
    // The result of an aggregate function without DISTINCT, or with only its different values
    static Status value_of(AggregateFunc function, bool decimal, std::uint8_t scale, std::int64_t count, sql_meta::i128 sum, const framework::ExactSum &reals, bool any_real,
                           Value best, Value &out) {
        const auto real_sum = [&] { // With the whole numbers, in two parts that a DOUBLE can hold
            constexpr sql_meta::i128 half = sql_meta::i128{1} << 40U;
            auto all = reals;
            all.add(static_cast<double>(sum / half) * static_cast<double>(half));
            all.add(static_cast<double>(sum % half));
            return all.value();
        };
        if (function == AggregateFunc::Count) out = count;
        else if (count == 0) out = std::monostate{};
        else if (function == AggregateFunc::Avg) {
            const auto rows = static_cast<double>(count);
            out = decimal ? static_cast<double>(sum) / (static_cast<double>(sql_meta::pow10_i128(scale)) * rows) : (any_real ? real_sum() : static_cast<double>(sum)) / rows;
        } else if (function != AggregateFunc::Sum) out = std::move(best);
        else if (decimal) out = sql_meta::format_decimal(sum, scale);
        else if (any_real) out = real_sum();
        else return bigint_sum(sum, out);
        return Status::Ok();
    }

    void count_groups() { counts_ = true; } // For EXPLAIN ANALYZE

    // Whether threads can group some rows each. The values of others are needed one by one.
    static bool divisible(const std::vector<const Expr *> &calls) {
        return std::none_of(calls.begin(), calls.end(), [](const Expr *call) {
            const auto function = aggregates::find(call->func_name);
            return call->distinct && (function == AggregateFunc::Sum || function == AggregateFunc::Avg || aggregates::statistical(function) || aggregates::keeps_values(function));
        });
    }

    // The groups in parts of a message, for another server
    Status send(const std::function<Status(std::string &&part)> &sink) {
        constexpr std::size_t part_bytes = 1U << 20U;
        framework::bytes::Writer part;
        for (auto &group : groups_) {
            write(part, group);
            group = {};
            if (part.out.size() < part_bytes) continue;
            const auto status = sink(std::exchange(part.out, {}));
            if (!status.ok()) return status;
        }
        index_.clear();
        groups_.clear();
        held_.release();
        auto status = part.out.empty() ? Status::Ok() : sink(std::move(part.out));
        for (auto &rows : parts_) {
            if (!status.ok()) return status;
            Aggregation next(qctx_, group_by_, calls_, cols_, outer_, depth_, false, output_, level_ + 1U, sets_);
            bool done = false;
            status = rows.drain([&](Row &&row, bool &) { return next.add(std::move(row), done); });
            if (status.ok()) status = next.send(sink);
        }
        parts_.clear();
        return status;
    }

    // Adds groups that another server has sent. base: comes before their positions
    Status receive(std::string_view part, std::uint64_t base) {
        framework::bytes::Reader in{part};
        while (in.good && !in.in.empty()) {
            Group group;
            if (!read(in, group)) break;
            group.position += base;
            for (auto &state : group.states) {
                state.best_position += base;
                for (auto &piece : state.pieces) piece.position += base;
            }
            const auto status = put(std::move(group));
            if (!status.ok()) return status;
        }
        return in.ended() ? Status::Ok() : error(UGARIT_ERR_IO, "Another server has sent groups that cannot be read");
    }

    // Takes over the groups of other threads.
    Status take(std::vector<std::unique_ptr<Aggregation>> &others, framework::Parallel &parallel, bool &done) {
        merged_ = true;
        std::vector<Aggregation *> all{this};
        for (auto &other : others) all.push_back(other.get());
        std::vector<RowSet> waiting, apart; // Rows of groups that found no room, and such groups of other servers
        std::size_t count = 0;
        for (auto *one : all) {
            std::move(one->parts_.begin(), one->parts_.end(), std::back_inserter(waiting));
            one->parts_.clear();
            std::move(one->apart_.begin(), one->apart_.end(), std::back_inserter(apart));
            one->apart_.clear();
            count += one->groups_.size();
        }
        constexpr std::size_t many = 20000U;
        if (count >= many) {
            // Each thread merges the groups with some of the keys.
            const std::size_t pieces = 4U * parallel.lanes();
            std::vector<std::unique_ptr<Aggregation>> merged;
            for (std::size_t p = 0; p < pieces; ++p) {
                merged.push_back(std::make_unique<Aggregation>(qctx_, group_by_, calls_, cols_, outer_, depth_, false, output_, level_, sets_));
            }
            std::atomic<std::size_t> next = 0;
            const auto status = parallel.run([&](std::size_t, bool &more) -> Status {
                const auto piece = next++;
                more = piece < pieces;
                if (!more) return Status::Ok();
                for (auto *one : all) {
                    for (auto &group : one->groups_) {
                        if (part_of(group.hash, max_level + 1U, pieces) != piece) continue;
                        auto merged_one = merged[piece]->merge(std::move(group));
                        if (merged_one.ok()) merged_one = statement_limits.check();
                        if (!merged_one.ok()) return merged_one;
                    }
                }
                return Status::Ok();
            });
            if (!status.ok()) return status;
            index_.clear();
            groups_.clear();
            for (auto &piece : merged) {
                std::move(piece->groups_.begin(), piece->groups_.end(), std::back_inserter(groups_));
            }
            for (std::size_t i = 0; i < groups_.size() && !(waiting.empty() && apart.empty()); ++i) index_.add(groups_[i].hash, static_cast<std::uint32_t>(i));
        } else {
            for (auto &other : others) {
                for (auto &group : other->groups_) {
                    const auto status = merge(std::move(group));
                    if (!status.ok()) return status;
                }
            }
        }
        for (auto &other : others) held_.take(other->held_);
        for (auto &rows : waiting) {
            const auto status = rows.drain([&](Row &&row, bool &) { return add(std::move(row), done, std::numeric_limits<std::uint64_t>::max()); });
            if (!status.ok()) return status;
        }
        for (auto &groups : apart) {
            const auto status = put(groups);
            if (!status.ok()) return status;
        }
        return Status::Ok();
    }

private:
    QueryContext &qctx_;
    const std::vector<std::shared_ptr<Expr>> &group_by_;
    const std::vector<const Expr *> &calls_;
    const std::vector<CombinedCol> &cols_;
    const EvalScope *outer_;
    std::size_t depth_;
    bool in_order_;
    const Output &output_;
    std::size_t level_;
    const GroupSets *sets_;
    std::size_t key_size_;
    bool counts_ = false;
    bool merged_ = false;
    std::vector<Kind> kinds_;
    batches::HashTable index_;
    std::deque<Group> groups_;
    Row last_key_;
    std::unique_ptr<batches::Program> program_;
    std::vector<std::size_t> key_numbers_, call_numbers_;
    bool for_batches_ = true;
    MemoryHold held_;
    std::vector<RowSet> parts_;
    std::vector<RowSet> apart_; // Groups of other servers for the same parts
};

// cap: more rows are not needed.
Status execute_select_single(QueryContext &qctx,
                             const Select &select,
                             const EvalScope *outer,
                             std::size_t depth,
                             ResultRows &out,
                             std::vector<OrderByItem> *order_by = nullptr,
                             std::optional<std::size_t> cap = std::nullopt) {
    if (depth > 16U) return error(UGARIT_ERR_LIMIT_EXCEEDED, "Subquery recursion depth exceeded");
    if (select.locks) {
        std::vector<const Expr *> calls;
        for (const auto &item : select.items) collect_aggregates(item.expr.get(), calls);
        if (!select.has_from || select.distinct || !select.unions.empty() || !select.group_by_exprs.empty() || select.having_expr || !calls.empty()) {
            return error(UGARIT_ERR_INVALID_ARG, "FOR UPDATE and FOR SHARE need a query whose rows are rows of its tables, without "
                                                 "DISTINCT, UNION, GROUP BY or aggregate functions");
        }
        for (const auto &name : select.locks->of) {
            const auto names = [&](const sql::Name &table, const std::optional<sql::Name> &alias) { return name.text == (alias ? alias->text : table.text); };
            if (!names(select.table, select.table_alias) &&
                std::none_of(select.joins.begin(), select.joins.end(), [&](const auto &join) { return names(join.table, join.alias); })) {
                return error(UGARIT_ERR_NOT_FOUND, "FOR UPDATE OF names no table of FROM: " + name.text);
            }
        }
    }

    CteEnv local_ctes = qctx.cte_env;
    const ForeignReadsScope foreign_scope;
    SubqueryCache subqueries;
    QueryContext local_ctx{qctx.db, qctx.store, qctx.catalog, qctx.tx, qctx.caller_user,
                           qctx.caller_is_admin, qctx.result_budget, local_ctes,
                           qctx.get_storage_kind, qctx.call_scalar_fn, &subqueries, outer, qctx.type_of_call, qctx.models};
    for (const auto &cte : select.ctes) {
        const auto rename = [&](TableSource &source) -> Status {
            source.table_name = source.alias = source.schema.name = cte.name.text;
            source.is_cte = true;
            if (cte.column_aliases.empty()) return Status::Ok();
            if (cte.column_aliases.size() != source.schema.columns.size()) return error(UGARIT_ERR_INVALID_ARG, "CTE column alias count mismatch");
            for (std::size_t i = 0; i < cte.column_aliases.size(); ++i) source.schema.columns[i].name = cte.column_aliases[i].text;
            return Status::Ok();
        };
        TableSource source;
        ResultRows result;
        auto st = Status::Ok();
        if (!cte.recursive || cte.rows) {
            if (cte.rows) {
                st = variable_source(cte, source);
                if (!st.ok()) return st;
                local_ctes[cte.name.text] = std::make_shared<const TableSource>(std::move(source));
                continue;
            }
            st = select_rows(local_ctx, *cte.query, outer, depth + 1U, std::nullopt, result);
            source.schema.columns = std::move(result.columns);
            source.col_exts = std::move(result.exts);
            if (st.ok()) st = rename(source);
            if (!st.ok()) return st;
            source.data = std::make_shared<RowSet>(std::move(result.rows));
            source.estimated_rows = planned_rows();
            local_ctes[cte.name.text] = std::make_shared<const TableSource>(std::move(source));
            continue;
        }
        Select anchor = *cte.query;
        anchor.unions.clear();
        st = select_rows(local_ctx, anchor, outer, depth + 1U, std::nullopt, result);
        source.schema.columns = std::move(result.columns);
        source.col_exts = std::move(result.exts);
        if (st.ok()) st = rename(source);
        if (!st.ok()) return st;
        source.estimated_rows = 10.0 * planned_rows();
        if (cte.query->unions.size() > 1U) {
            return error(UGARIT_ERR_INVALID_ARG, "Recursive CTE " + cte.name.text + " needs one starting query and one recursive query");
        }
        const bool all = !cte.query->unions.empty() && cte.query->unions[0].all;
        std::unordered_set<std::string> seen;
        MemoryHold seen_bytes;
        RowSet found, working;
        const auto take = [&](Row &&row, bool &) -> Status {
            if (!all) {
                auto key = row_key_signature(row);
                const auto bytes = 96U + key.size();
                if (!seen.insert(std::move(key)).second) return Status::Ok();
                const auto status = seen_bytes.add(bytes);
                if (!status.ok()) return status;
            }
            const auto status = working.add(Row(row));
            return status.ok() ? found.add(std::move(row)) : status;
        };
        st = result.rows.drain(take);
        if (!st.ok()) return st;
        if (!cte.query->unions.empty()) {
            constexpr std::size_t max_steps = 100000U, max_rows = 1000000U;
            const auto &rec_term = *cte.query->unions[0].right;
            for (std::size_t steps = 0; !working.empty(); ++steps) {
                if (steps == max_steps) {
                    return error(UGARIT_ERR_LIMIT_EXCEEDED, "Recursive CTE " + cte.name.text + " did not finish in " +
                                                                std::to_string(max_steps) + " steps");
                }
                TableSource last;
                last.table_name = source.table_name;
                last.alias = source.alias;
                last.schema = source.schema;
                last.col_exts = source.col_exts;
                last.is_cte = true;
                last.data = std::make_shared<RowSet>(std::move(working));
                working = {};
                local_ctes[cte.name.text] = std::make_shared<const TableSource>(std::move(last));
                ResultRows step;
                st = select_rows(local_ctx, rec_term, outer, depth + 1U, std::nullopt, step);
                if (!st.ok()) return st;
                if (step.columns.size() != source.schema.columns.size()) return error(UGARIT_ERR_INVALID_ARG, "Recursive CTE column count mismatch");
                st = step.rows.drain(take);
                if (!st.ok()) return st;
                if (found.size() > max_rows) {
                    return error(UGARIT_ERR_LIMIT_EXCEEDED, "Recursive CTE " + cte.name.text + " exceeds its limit of " +
                                                                std::to_string(max_rows) + " rows");
                }
            }
        }
        source.data = std::make_shared<RowSet>(std::move(found));
        local_ctes[cte.name.text] = std::make_shared<const TableSource>(std::move(source));
    }

    const auto logical = sql_planner::build_logical_plan(select);
    FromRows from(local_ctx, select, outer, depth);
    Status status = from.open(logical);
    if (!status.ok()) return status;
    const auto &combined_cols = from.cols;

    // GROUP BY can name an output column. A column of the tables with that name comes first.
    auto group_keys = select.group_by_exprs;
    for (auto &key : group_keys) {
        std::size_t column = 0;
        if (key->kind != Expr::Kind::ColumnRef || key->qualifier || resolve_combined_column(combined_cols, key->qualifier, key->column, column).code != UGARIT_ERR_NOT_FOUND) continue;
        const auto named = std::find_if(select.items.begin(), select.items.end(), [&](const auto &item) { return item.expr && item.alias && item.alias->text == key->column.text; });
        if (named != select.items.end()) key = named->expr;
    }
    for (const auto &key : group_keys) {
        std::vector<const Expr *> calls;
        collect_aggregates(key.get(), calls);
        collect_windows(key.get(), calls);
        if (!calls.empty()) return error(UGARIT_ERR_INVALID_ARG, "GROUP BY takes no aggregate functions and no windows");
    }

    // ROLLUP, CUBE and GROUPING SETS: each row goes to one group of each set. Keys that a set does not have are NULL in the result.
    GroupSets sets;
    std::vector<CombinedCol> set_cols; // Also with the number of the set
    std::vector<std::pair<const Expr *, std::size_t>> key_uses; // Parts of the result that are a key and no column
    std::vector<std::pair<const Expr *, std::vector<std::size_t>>> grouping_uses;
    std::vector<std::optional<std::size_t>> key_columns(group_keys.size());
    {
        std::vector<std::size_t> same(group_keys.size()); // The first one that is the same
        for (std::size_t k = 0; k < group_keys.size(); ++k) {
            while (same[k] < k && !same_expression(*group_keys[same[k]], *group_keys[k], combined_cols)) ++same[k];
            std::size_t column = 0;
            if (group_keys[k]->kind == Expr::Kind::ColumnRef && resolve_combined_column(combined_cols, group_keys[k]->qualifier, group_keys[k]->column, column).ok()) key_columns[k] = column;
        }
        const auto find = [&](const auto &self, const Expr &expr) -> Status {
            AggregateFunc function = AggregateFunc::None;
            if (expr.kind == Expr::Kind::WindowCall || (expr.kind == Expr::Kind::FuncCall && is_agg_name(expr.func_name, function))) return Status::Ok();
            const auto key_of = [&](const Expr &one) {
                std::size_t k = 0;
                while (k < group_keys.size() && !same_expression(one, *group_keys[k], combined_cols)) ++k;
                return k;
            };
            if (expr.kind == Expr::Kind::FuncCall && expr.func_name == "grouping") {
                std::vector<std::size_t> keys;
                for (const auto &arg : expr.args) {
                    keys.push_back(key_of(*arg));
                    if (keys.back() == group_keys.size()) return error(UGARIT_ERR_INVALID_ARG, "GROUPING takes keys of GROUP BY");
                }
                if (keys.empty() || keys.size() > 31U) return error(UGARIT_ERR_INVALID_ARG, "GROUPING takes 1 to 31 keys of GROUP BY");
                grouping_uses.emplace_back(&expr, std::move(keys));
                return Status::Ok();
            }
            if (expr.kind != Expr::Kind::ColumnRef && expr.kind != Expr::Kind::Literal) {
                if (const auto k = key_of(expr); k < group_keys.size()) {
                    key_uses.emplace_back(&expr, k);
                    return Status::Ok();
                }
            }
            auto found = Status::Ok();
            visit_parts(expr, [&](const Expr &part) { if (found.ok()) found = self(self, part); });
            return found;
        };
        for (const auto &item : select.items) {
            if (status.ok() && item.expr) status = find(find, *item.expr);
        }
        if (status.ok() && select.having_expr) status = find(find, *select.having_expr);
        for (const auto &item : select.order_by) {
            if (status.ok() && item.expr) status = find(find, *item.expr);
        }
        if (!status.ok()) return status;
        for (const auto &keys : select.group_sets) {
            auto &set = sets.emplace_back(group_keys.size(), false);
            for (const auto k : keys) set[same[k]] = true;
        }
        if (sets.empty() && !grouping_uses.empty()) sets.emplace_back(group_keys.size(), true);
        for (auto &set : sets) {
            for (std::size_t k = 0; k < set.size(); ++k) set[k] = set[same[k]];
        }
        if (!sets.empty()) {
            set_cols = combined_cols;
            set_cols.push_back({{}, {}, {"\x02set", ColumnType::INT64, false, false}, {}});
        }
    }

    // The condition of WHERE. One comparison with a value needs no evaluation.
    std::size_t wcol = 0;
    bool simple = select.has_from && select.where;
    if (simple) {
        status = resolve_combined_column(combined_cols, select.where->qualifier, select.where->column, wcol);
        if (!status.ok()) return status;
        // 9.5 and 9.50 are the same DECIMAL.
        simple = !select.where_expr || combined_cols[wcol].ext_def.logical_type != sql::LogicalType::Decimal;
        if (simple && select.where->op == PredicateOp::Equal) status = check_operand(combined_cols[wcol].def, select.where->operand.value);
        if (!status.ok()) return status;
    }
    const auto passes = [&](const Row &row, bool &good) -> Status {
        good = true;
        if (simple) {
            good = eval_predicate_value(*select.where, row[wcol]);
        } else if (select.has_from && select.where_expr) {
            const EvalScope scope{&combined_cols, &row, outer, nullptr, nullptr};
            Value condition;
            const auto evaluated = eval_expr(local_ctx, scope, *select.where_expr, depth, condition);
            if (!evaluated.ok()) return evaluated;
            good = false;
            if (!is_null_val(condition)) return to_bool(condition, good);
        }
        return Status::Ok();
    };

    // Detect aggregates & windows
    std::vector<const Expr *> agg_exprs;
    for (const auto &it : select.items) collect_aggregates(it.expr.get(), agg_exprs);
    collect_aggregates(select.having_expr.get(), agg_exprs);
    for (const auto &ob : select.order_by) collect_aggregates(ob.expr.get(), agg_exprs);
    const bool is_grouped = !agg_exprs.empty() || !select.group_by_exprs.empty() ||
                            !select.group_by.empty() || !sets.empty() || select.having_expr != nullptr;

    std::vector<const Expr *> win_exprs;
    for (const auto &it : select.items) collect_windows(it.expr.get(), win_exprs);

    // The type of a subquery is that of its column. It is only planned for that.
    const std::function<std::optional<ColumnType>(const Expr &)> find_type = [&](const Expr &expr) -> std::optional<ColumnType> {
        if (expr.kind == Expr::Kind::FuncCall) {
            const auto type = local_ctx.type_of_call ? local_ctx.type_of_call(expr) : std::nullopt;
            return type ? std::optional(type->storage) : std::nullopt;
        }
        if (expr.kind != Expr::Kind::ScalarSubquery || !expr.subquery || expr.subquery->all_columns || depth >= 64U) return std::nullopt;
        sql_planner::Trace trace;
        trace.plan_only = true;
        auto context = statement_context;
        context.trace = &trace;
        const StatementContextScope planning(context);
        const MemoryScope memory;
        const Row nothing(combined_cols.size());
        const EvalScope scope{&combined_cols, &nothing, outer, nullptr, nullptr};
        std::vector<bool> used;
        for (const auto *cur = outer; cur != nullptr; cur = cur->outer) used.push_back(cur->used);
        ResultRows result;
        const auto planned = select_rows(local_ctx, *expr.subquery, &scope, depth + 1U, std::nullopt, result);
        std::size_t i = 0;
        for (const auto *cur = outer; cur != nullptr; cur = cur->outer) cur->used = used[i++];
        if (!planned.ok() || result.columns.empty()) return std::nullopt; // A mistake is reported when the subquery runs.
        return result.columns.front().type;
    };
    struct FinderScope {
        const std::function<std::optional<ColumnType>(const Expr &)> *previous;
        explicit FinderScope(const std::function<std::optional<ColumnType>(const Expr &)> *finder) : previous(std::exchange(type_finder, finder)) {}
        ~FinderScope() { type_finder = previous; }
        FinderScope(const FinderScope &) = delete;
        FinderScope &operator=(const FinderScope &) = delete;
    };

    // Expand output columns
    struct OutItem {
        std::string name;
        std::string source_alias;
        std::string source_table;
        ColumnDef def;
        sql::ColumnExtDef ext_def{};
        std::size_t star_col_idx = 0;
        bool is_star_col = false;
        std::shared_ptr<Expr> expr;
    };
    std::vector<OutItem> out_items;
    if (select.all_columns) {
        for (std::size_t i = 0; i < combined_cols.size(); ++i) {
            if (combined_cols[i].def.name == lock_key_column) continue;
            OutItem oi;
            oi.source_alias = combined_cols[i].source_alias;
            oi.source_table = combined_cols[i].source_table;
            oi.def = combined_cols[i].def;
            oi.ext_def = combined_cols[i].ext_def;
            oi.name = oi.def.name;
            oi.star_col_idx = i;
            oi.is_star_col = true;
            out_items.push_back(std::move(oi));
        }
    } else {
        for (const auto &item : select.items) {
            if (item.is_star) {
                bool any = false;
                const auto source = item.qualifier && is_source_alias(combined_cols, item.qualifier->text)
                                        ? &CombinedCol::source_alias : &CombinedCol::source_table;
                for (std::size_t i = 0; i < combined_cols.size(); ++i) {
                    if (item.qualifier && combined_cols[i].*source != item.qualifier->text) continue;
                    if (combined_cols[i].def.name == lock_key_column) continue;
                    any = true;
                    OutItem oi;
                    oi.source_alias = combined_cols[i].source_alias;
                    oi.source_table = combined_cols[i].source_table;
                    oi.def = combined_cols[i].def;
                    oi.ext_def = combined_cols[i].ext_def;
                    oi.name = oi.def.name;
                    oi.star_col_idx = i;
                    oi.is_star_col = true;
                    out_items.push_back(std::move(oi));
                }
                if (!any) return error(UGARIT_ERR_NOT_FOUND, "Unknown table qualifier in *");
            } else {
                OutItem oi;
                if (item.alias) {
                    oi.name = item.alias->text;
                } else if (item.agg != AggregateFunc::None) {
                    oi.name = default_agg_name(item);
                } else if (item.expr && item.expr->kind == Expr::Kind::ColumnRef) {
                    oi.name = item.expr->column.text;
                } else if (item.expr && (item.expr->kind == Expr::Kind::FuncCall || item.expr->kind == Expr::Kind::WindowCall)) {
                    oi.name = item.expr->func_name;
                } else {
                    oi.name = item.column.text;
                }
                if (item.expr && item.expr->kind == Expr::Kind::ColumnRef) {
                    std::size_t cidx = 0;
                    if (resolve_combined_column(combined_cols, item.expr->qualifier, item.expr->column, cidx).ok()) {
                        oi.source_alias = combined_cols[cidx].source_alias;
                        oi.source_table = combined_cols[cidx].source_table;
                        oi.ext_def = combined_cols[cidx].ext_def;
                    }
                }
                const FinderScope finding(&find_type);
                ColumnType ctype = infer_expr_type(item.expr.get(), combined_cols);
                oi.def = {oi.name, ctype, true, false};
                if (item.expr && item.expr->kind != Expr::Kind::ColumnRef) oi.ext_def = result_ext(*item.expr, combined_cols);
                if (oi.ext_def.logical_type == sql::LogicalType::Native && item.expr && item.expr->kind == Expr::Kind::FuncCall && local_ctx.type_of_call) {
                    if (const auto type = local_ctx.type_of_call(*item.expr)) {
                        oi.ext_def.logical_type = type->logical;
                        oi.ext_def.precision = type->precision;
                        oi.ext_def.scale = type->scale;
                    }
                }
                oi.expr = item.expr;
                out_items.push_back(std::move(oi));
            }
        }
    }
    for (std::size_t i = 0; select.locks && i < combined_cols.size(); ++i) {
        if (combined_cols[i].def.name != lock_key_column) continue;
        OutItem key;
        key.name = lock_key_column;
        key.def = combined_cols[i].def;
        key.star_col_idx = i;
        key.is_star_col = true;
        out_items.push_back(std::move(key));
    }
    for (const auto &oi : out_items) out.columns.push_back(oi.def);
    if (is_grouped && select.all_columns) {
        return error(UGARIT_ERR_INVALID_ARG, "SELECT * cannot be combined with GROUP BY");
    }

    const auto *fragment = qctx.fragment;
    std::unique_ptr<cluster::RemoteParts> elsewhere;
    bool here = true;
    if (fragment != nullptr) from.read_only(fragment->source, fragment->partitions);
    else if (!cap && !(select.limit && select.order_by.empty()) && (!is_grouped || Aggregation::divisible(agg_exprs))) {
        status = from.send_parts(is_grouped, !win_exprs.empty(), elsewhere, here);
        if (!status.ok()) return status;
    }
    const bool in_parts_elsewhere = fragment != nullptr || elsewhere;
    status = plan_only() || !here ? Status::Ok() : from.prepare();
    if (!status.ok()) return status;
    // Each server has a range of positions of its own, behind those of this one.
    std::uint64_t remote_part = 0;
    const auto receive = [&](const std::function<Status(std::string_view part, std::uint64_t base)> &use) -> Status {
        while (elsewhere) {
            std::string part;
            bool end = false;
            auto got = elsewhere->next(part, end);
            if (!got.ok() || end) return got;
            got = use(part, ++remote_part << 40U | std::uint64_t{1} << 61U);
            if (!got.ok()) return got;
        }
        return Status::Ok();
    };
    const auto receive_rows = [&](const std::function<Status(Row &&row, std::uint64_t position)> &use) {
        return receive([&](std::string_view part, std::uint64_t base) -> Status {
            framework::bytes::Reader in{part};
            while (in.good && !in.in.empty()) {
                auto row = sql_codec::read_row(in);
                if (!in.good) break;
                const auto used = use(std::move(row), ++base);
                if (!used.ok()) return used;
            }
            return in.ended() ? Status::Ok() : error(UGARIT_ERR_IO, "Another server has sent rows that cannot be read");
        });
    };
    // The same on the other side
    framework::bytes::Writer sent;
    const auto send_row = [&](const Row &row) {
        sql_codec::write(sent, row);
        return sent.out.size() < (std::size_t{1} << 20U) ? Status::Ok() : (*qctx.send)(std::exchange(sent.out, {}));
    };
    const auto send_rest = [&] { return sent.out.empty() ? Status::Ok() : (*qctx.send)(std::exchange(sent.out, {})); };

    // What happens to each row of the result
    const bool plain = select.unions.empty() && !select.distinct;
    const bool sort_here = plain && !select.order_by.empty();
    const bool by_index = sort_here && !is_grouped && win_exprs.empty() && !in_parts_elsewhere && from.plan.sort == sql_planner::SortMethod::Index && from.in_order();
    const std::size_t width = out_items.size();
    std::optional<std::size_t> top; // As many rows of the sorted result are needed
    if (select.limit && plain) {
        top = *select.limit + std::min(select.offset, std::numeric_limits<std::size_t>::max() - *select.limit);
        if (!sort_here || by_index) cap = std::min(cap.value_or(*top), *top);
    }
    std::vector<CombinedCol> out_cols;
    for (const auto &oi : out_items) {
        if (is_grouped) out_cols.push_back({oi.source_alias, oi.source_table, oi.def, oi.ext_def});
        else out_cols.push_back({{}, {}, oi.def, oi.ext_def});
    }
    if (cap) from.stops_early();
    bool done = cap == 0U;
    Aggregation::Output output;
    const bool in_order = !in_parts_elsewhere && sets.empty() && from.plan.group == sql_planner::GroupMethod::Sorted && from.in_order();
    const std::size_t lanes = from.parallel() == nullptr || cap || (is_grouped && (in_order || !Aggregation::divisible(agg_exprs))) ? 1U : from.parallel()->lanes();
    // Rows that threads sort have their position in the unsorted result at the end, which decides when the keys are equal.
    const bool in_parts = lanes > 1U && !is_grouped;
    const bool numbered = in_parts && win_exprs.empty(); // Window functions need all rows first.
    std::deque<RowSorter> sorters;
    for (std::size_t lane = 0; lane < (is_grouped ? 1U : lanes); ++lane) {
        sorters.emplace_back(
            [&](const Row &a, const Row &b) {
                const int order = compare_keys(a, b, width, select.order_by);
                if (order != 0 || !numbered) return order;
                return std::get<std::int64_t>(a.back()) < std::get<std::int64_t>(b.back()) ? -1 : 1;
            },
            top);
    }
    std::vector<RowSet> found(lanes); // Of the part that a thread reads now
    OrderedRows ordered;
    Distinct distinct;
    const RowVisitor keep = [&](Row &&row, bool &done) {
        const auto added = out.rows.add(std::move(row));
        done = done || (cap && out.rows.size() >= *cap);
        return added;
    };
    // source is the scope of the row, or of the group, that the values come from.
    const auto put = [&](const EvalScope &source, bool &done, std::size_t lane = 0U) -> Status {
        Row row;
        row.reserve(width + (sort_here ? select.order_by.size() : 0U));
        for (const auto &oi : out_items) {
            if (oi.is_star_col) {
                row.push_back((*source.row)[oi.star_col_idx]);
                continue;
            }
            Value value;
            const auto evaluated = eval_expr(local_ctx, source, *oi.expr, depth, value);
            if (!evaluated.ok()) return evaluated;
            // Such as a branch of CASE with whole numbers beside one with DOUBLE
            if (const auto *whole = oi.def.type == ColumnType::DOUBLE ? std::get_if<std::int64_t>(&value) : nullptr; whole != nullptr) value = static_cast<double>(*whole);
            row.push_back(std::move(value));
        }
        if (!sort_here || by_index) {
            if (numbered) return found[lane].add(std::move(row));
            return select.distinct ? distinct.add(std::move(row), keep, done) : keep(std::move(row), done);
        }
        const EvalScope scope{&out_cols, &row, &source, source.agg_values, source.win_values};
        Row keys;
        for (const auto &ob : select.order_by) {
            Value key;
            if (ob.expr->kind == Expr::Kind::Literal && std::holds_alternative<std::int64_t>(ob.expr->literal.value)) {
                const auto ord = std::get<std::int64_t>(ob.expr->literal.value);
                if (ord < 1 || static_cast<std::size_t>(ord) > width) return error(UGARIT_ERR_INVALID_ARG, "ORDER BY column ordinal out of range");
                key = row[static_cast<std::size_t>(ord - 1)];
            } else {
                const auto evaluated = eval_expr(local_ctx, scope, *ob.expr, depth, key);
                if (!evaluated.ok()) return evaluated;
            }
            decimal_sort_key(key, *ob.expr, out_cols, &combined_cols);
            keys.push_back(std::move(key));
        }
        std::move(keys.begin(), keys.end(), std::back_inserter(row));
        if (numbered) row.emplace_back(static_cast<std::int64_t>(from.position(lane)));
        return sorters[lane].add(std::move(row));
    };
    // The same for many rows
    struct ForBatches {
        std::unique_ptr<batches::Program> program;
        std::optional<std::size_t> where;
        std::vector<std::size_t> items;
        struct Key {
            bool of_result = false; // Else an expression of the program
            std::size_t number = 0;
        };
        std::vector<Key> keys;
        bool filters = true, puts = true;
    };
    std::vector<ForBatches> for_batches(lanes);
    for (auto &one : for_batches) {
        one.program = std::make_unique<batches::Program>(combined_cols, [&](const Expr &expr, const Row &row, Value &value) {
            const EvalScope scope{&combined_cols, &row, outer, nullptr, nullptr};
            return eval_expr(local_ctx, scope, expr, depth, value);
        });
        if (select.where_expr) one.where = one.program->add(*select.where_expr);
        one.filters = select.where_expr ? one.where.has_value() : !simple;
        one.puts = !is_grouped && win_exprs.empty();
        const auto calculated = [&](const Expr &expr) {
            const auto number = one.program->add(expr);
            one.puts = one.puts && number;
            return number.value_or(0U);
        };
        for (std::size_t i = 0; i < out_items.size() && one.puts; ++i) {
            one.items.push_back(out_items[i].is_star_col ? one.program->add_column(out_items[i].star_col_idx) : calculated(*out_items[i].expr));
        }
        for (std::size_t k = 0; k < select.order_by.size() && sort_here && one.puts; ++k) {
            const auto &expr = *select.order_by[k].expr;
            const auto *ordinal = expr.kind == Expr::Kind::Literal ? std::get_if<std::int64_t>(&expr.literal.value) : nullptr;
            std::size_t column = 0;
            if (ordinal != nullptr) {
                if (*ordinal < 1 || static_cast<std::size_t>(*ordinal) > width) one.puts = false;
                else one.keys.push_back({true, static_cast<std::size_t>(*ordinal - 1)});
            } else if (expr.kind == Expr::Kind::ColumnRef && resolve_combined_column(out_cols, expr.qualifier, expr.column, column).ok()) {
                one.keys.push_back({true, column});
            } else {
                // An alias of the result inside an expression
                Mentioned names;
                names.add(&expr);
                one.puts = std::none_of(out_cols.begin(), out_cols.end(), [&](const auto &col) { return names.names.contains(col.def.name); });
                if (one.puts) one.keys.push_back({false, calculated(expr)});
            }
        }
    }
    const auto put_batch = [&](std::size_t lane, Batch &batch, bool &handled) -> Status {
        auto &how = for_batches[lane];
        if (!how.puts) return Status::Ok();
        how.program->start(batch);
        std::vector<const batches::Vector *> values, keys;
        for (const auto number : how.items) values.push_back(how.program->get(number));
        for (const auto &key : how.keys) keys.push_back(key.of_result ? values[key.number] : how.program->get(key.number));
        const auto missing = [](const auto *one) { return one == nullptr; };
        if (std::any_of(values.begin(), values.end(), missing) || std::any_of(keys.begin(), keys.end(), missing)) return Status::Ok();
        handled = true;
        const auto first = from.position(lane);
        for (std::size_t i = 0; i < batch.rows() && !done; ++i) {
            if (batch.on[i] == 0U) continue;
            Row row;
            row.reserve(width + keys.size() + 1U);
            for (const auto *value : values) row.push_back(value->at(i));
            auto status = Status::Ok();
            if (!sort_here || by_index) {
                if (numbered) status = found[lane].add(std::move(row));
                else status = select.distinct ? distinct.add(std::move(row), keep, done) : keep(std::move(row), done);
            } else {
                for (std::size_t k = 0; k < keys.size(); ++k) {
                    auto key = keys[k]->at(i);
                    decimal_sort_key(key, *select.order_by[k].expr, out_cols, &combined_cols);
                    row.push_back(std::move(key));
                }
                if (numbered) row.emplace_back(static_cast<std::int64_t>(first + i + 1U));
                status = sorters[lane].add(std::move(row));
            }
            if (!status.ok()) return status;
        }
        return Status::Ok();
    };
    // Reads the rows with all threads that may do it. use gets those that pass WHERE.
    const auto read = [&](const std::function<Status(std::size_t lane, Row &&row, bool &stop)> &use, const FromRows::BatchVisitor &use_batch) {
        std::vector<RowVisitor> visits;
        for (std::size_t lane = 0; lane < lanes; ++lane) {
            visits.emplace_back([&, lane](Row &&row, bool &stop) -> Status {
                bool good = false;
                const auto checked = passes(row, good);
                return checked.ok() && good ? use(lane, std::move(row), stop) : checked;
            });
        }
        const FromRows::BatchVisitor visit_batch = [&](std::size_t lane, Batch &batch, bool &handled) -> Status {
            auto &how = for_batches[lane];
            if (!how.filters) return Status::Ok();
            if (how.where) {
                how.program->start(batch);
                if (!how.program->filter(*how.where)) return Status::Ok();
                handled = batch.count() == 0U;
            }
            return handled || !use_batch ? Status::Ok() : use_batch(lane, batch, handled);
        };
        return from.read(visits, visit_batch, [&](std::size_t lane, std::uint64_t part) {
            return in_parts ? ordered.add(part, std::exchange(found[lane], {})) : Status::Ok();
        });
    };

    if (plan_only() || (done && !from.plan.traced)) {
        // Nothing is read.
    } else if (is_grouped) {
        output = [&](const Row &group_row, const Aggregation::Values &group_values, bool &stop) -> Status {
            Row set_row;
            Aggregation::Values set_values;
            if (!sets.empty()) {
                const auto &set = sets[static_cast<std::size_t>(std::get<std::int64_t>(group_row.back()))];
                set_row = group_row;
                set_row.pop_back();
                set_values = group_values;
                for (const auto &[expr, k] : key_uses) {
                    auto &value = set_values[expr];
                    if (!set[k]) continue;
                    const EvalScope whole{&combined_cols, &set_row, outer, nullptr, nullptr};
                    const auto evaluated = eval_expr(local_ctx, whole, *group_keys[k], depth, value);
                    if (!evaluated.ok()) return evaluated;
                }
                for (const auto &[expr, keys] : grouping_uses) {
                    std::int64_t bits = 0;
                    for (const auto k : keys) bits = bits * 2 + (set[k] ? 0 : 1);
                    set_values[expr] = bits;
                }
                for (std::size_t k = 0; k < set.size(); ++k) {
                    if (!set[k] && key_columns[k]) set_row[*key_columns[k]] = std::monostate{};
                }
            }
            const auto &first = sets.empty() ? group_row : set_row;
            const auto &values = sets.empty() ? group_values : set_values;
            const EvalScope scope{&combined_cols, &first, outer, &values, nullptr};
            if (select.having_expr) {
                Value condition;
                const auto evaluated = eval_expr(local_ctx, scope, *select.having_expr, depth, condition);
                if (!evaluated.ok()) return evaluated;
                if (!holds(condition)) return Status::Ok();
            }
            return put(scope, stop);
        };
        const auto &group_cols = sets.empty() ? combined_cols : set_cols;
        const auto *group_sets = sets.empty() ? nullptr : &sets;
        std::vector<std::unique_ptr<Aggregation>> groups;
        for (std::size_t lane = 0; lane < lanes; ++lane) {
            groups.push_back(std::make_unique<Aggregation>(local_ctx, group_keys, agg_exprs, group_cols, outer, depth, in_order, output, 0U, group_sets));
        }
        auto &all = *groups.front();
        if (from.plan.traced) all.count_groups();
        if (here) status = read([&](std::size_t lane, Row &&row, bool &stop) {
            for (std::size_t s = 0; s < sets.size(); ++s) {
                auto copy = s + 1U < sets.size() ? row : std::move(row);
                copy.emplace_back(static_cast<std::int64_t>(s));
                const auto added = groups[lane]->add(std::move(copy), stop, from.position(lane));
                if (!added.ok()) return added;
            }
            if (!sets.empty()) return Status::Ok();
            if (lanes > 1U) return groups[lane]->add(std::move(row), stop, from.position(lane));
            const auto added = all.add(std::move(row), done, from.position(lane));
            stop = done;
            return added;
        }, [&](std::size_t lane, Batch &batch, bool &handled) { return groups[lane]->add(batch, from.position(lane), handled); });
        if (status.ok() && elsewhere) {
            auto &others = *groups.emplace_back(std::make_unique<Aggregation>(local_ctx, group_keys, agg_exprs, group_cols, outer, depth, false, output, 0U, group_sets));
            status = receive([&](std::string_view part, std::uint64_t base) { return others.receive(part, base); });
        }
        if (status.ok() && groups.size() > 1U) {
            std::vector<std::unique_ptr<Aggregation>> others(std::move_iterator(groups.begin() + 1), std::move_iterator(groups.end()));
            status = all.take(others, *from.parallel(), done);
        }
        if (fragment != nullptr) return status.ok() ? all.send(*qctx.send) : status;
        if (status.ok() && !done) status = all.finish(done);
    } else if (win_exprs.empty()) {
        if (here) status = read([&](std::size_t lane, Row &&row, bool &stop) {
            const EvalScope scope{&combined_cols, &row, outer, nullptr, nullptr};
            if (lanes > 1U) return put(scope, stop, lane);
            const auto added = put(scope, done);
            stop = done;
            return added;
        }, put_batch);
        if (status.ok() && numbered && sort_here && !by_index) {
            std::atomic<std::size_t> next = 0;
            status = from.parallel()->run([&](std::size_t, bool &more) {
                const auto lane = next++;
                more = lane < sorters.size();
                return more ? sorters[lane].prepare() : Status::Ok();
            });
            for (std::size_t lane = 1; lane < sorters.size(); ++lane) sorters.front().take(std::move(sorters[lane]));
        } else if (status.ok() && numbered && select.distinct) {
            status = ordered.rows().drain([&](Row &&row, bool &stop) {
                const auto added = distinct.add(std::move(row), keep, done);
                stop = done;
                return added;
            });
        } else if (numbered) {
            out.rows = std::move(ordered.rows());
        }
        if (status.ok()) status = receive_rows([&](Row &&row, std::uint64_t position) {
            if (!sort_here) return select.distinct ? distinct.add(std::move(row), keep, done) : keep(std::move(row), done);
            if (numbered) row.emplace_back(static_cast<std::int64_t>(position));
            return sorters.front().add(std::move(row));
        });
    } else {
        RowSet all;
        if (here) status = read([&](std::size_t lane, Row &&row, bool &) { return in_parts ? found[lane].add(std::move(row)) : all.add(std::move(row)); }, {});
        if (in_parts) all = std::move(ordered.rows());
        if (fragment != nullptr) {
            if (status.ok()) status = all.drain([&](Row &&row, bool &) { return send_row(row); });
            return status.ok() ? send_rest() : status;
        }
        if (status.ok()) status = receive_rows([&](Row &&row, std::uint64_t) { return all.add(std::move(row)); });
        const auto calculate = [&](RowSet &set) -> Status {
            auto status = set.load();
            if (!status.ok()) return status;
            if (set.on_disk()) {
                return error(UGARIT_ERR_LIMIT_EXCEEDED, "The rows of one window function do not fit in the memory of the statement");
            }
            const auto &filtered_rows = set.rows();
            constexpr std::size_t window_value_bytes = 96U;
            MemoryHold held;
            status = held.add(filtered_rows.size() * (1U + win_exprs.size()) * window_value_bytes);
            if (!status.ok()) return status;
            std::vector<std::unordered_map<const Expr *, Value>> win_maps(filtered_rows.size());
            for (const Expr *we : win_exprs) {
                const auto &ws = *we->window;
                std::unordered_map<std::string, std::vector<std::size_t>> parts;
                for (std::size_t ri = 0; ri < filtered_rows.size(); ++ri) {
                    EvalScope sc{&combined_cols, &filtered_rows[ri], outer, nullptr, nullptr};
                    std::string pkey;
                    for (const auto &pe : ws.partition_by) {
                        Value pv;
                        status = eval_expr(local_ctx, sc, *pe, depth, pv);
                        if (!status.ok()) return status;
                        pkey += value_key(pv);
                        pkey.push_back('\x1f');
                    }
                    parts[pkey].push_back(ri);
                }
                for (auto &[pkey, p_indices] : parts) {
                    (void)pkey;
                    std::vector<std::vector<Value>> order_keys(p_indices.size());
                    if (!ws.order_by.empty()) {
                        for (std::size_t pi = 0; pi < p_indices.size(); ++pi) {
                            EvalScope sc{&combined_cols, &filtered_rows[p_indices[pi]], outer, nullptr, nullptr};
                            for (const auto &ob : ws.order_by) {
                                Value ov;
                                status = eval_expr(local_ctx, sc, *ob.expr, depth, ov);
                                if (!status.ok()) return status;
                                // DECIMAL is kept as text, which sorts 10 before 9.
                                std::uint8_t scale = 0;
                                sql_meta::i128 number = 0;
                                if (!is_null_val(ov) && decimal_result(*ob.expr, combined_cols, scale) &&
                                    sql_meta::parse_decimal(ov, 18U, scale, number).ok()) {
                                    ov = static_cast<std::int64_t>(number);
                                }
                                order_keys[pi].push_back(std::move(ov));
                            }
                        }
                        std::vector<std::size_t> perm(p_indices.size());
                        for (std::size_t i = 0; i < perm.size(); ++i) perm[i] = i;
                        std::stable_sort(perm.begin(), perm.end(), [&](std::size_t a, std::size_t b) {
                            return compare_keys(order_keys[a], order_keys[b], 0U, ws.order_by) < 0;
                        });
                        std::vector<std::size_t> sorted_idx;
                        std::vector<std::vector<Value>> sorted_keys;
                        sorted_idx.reserve(perm.size());
                        sorted_keys.reserve(perm.size());
                        for (const auto p : perm) {
                            sorted_idx.push_back(p_indices[p]);
                            sorted_keys.push_back(std::move(order_keys[p]));
                        }
                        p_indices = std::move(sorted_idx);
                        order_keys = std::move(sorted_keys);
                    }

                    auto same_order_key = [&](std::size_t i, std::size_t j) {
                        if (ws.order_by.empty()) return true;
                        for (std::size_t k = 0; k < ws.order_by.size(); ++k) {
                            if (compare_values_order(order_keys[i][k], order_keys[j][k]) != 0) return false;
                        }
                        return true;
                    };

                    if (we->func_name == "row_number") {
                        for (std::size_t i = 0; i < p_indices.size(); ++i) {
                            win_maps[p_indices[i]][we] = static_cast<std::int64_t>(i + 1);
                        }
                    } else if (we->func_name == "rank" || we->func_name == "dense_rank") {
                        std::int64_t rank_val = 1;
                        std::int64_t dense_val = 1;
                        for (std::size_t i = 0; i < p_indices.size(); ++i) {
                            if (i > 0 && !same_order_key(i - 1, i)) {
                                rank_val = static_cast<std::int64_t>(i + 1);
                                ++dense_val;
                            }
                            win_maps[p_indices[i]][we] = (we->func_name == "rank") ? rank_val : dense_val;
                        }
                    } else if (we->func_name == "lag" || we->func_name == "lead") {
                        if (we->args.empty() || we->args.size() > 3U || we->star_arg) {
                            return error(UGARIT_ERR_INVALID_ARG, "LAG and LEAD take a value, an offset and a default");
                        }
                        const auto argument = [&](std::size_t row, std::size_t number, Value &value) {
                            EvalScope sc{&combined_cols, &filtered_rows[p_indices[row]], outer, nullptr, nullptr};
                            return eval_expr(local_ctx, sc, *we->args[number], depth, value);
                        };
                        for (std::size_t i = 0; i < p_indices.size(); ++i) {
                            Value offset = std::int64_t{1};
                            if (we->args.size() > 1U) {
                                status = argument(i, 1U, offset);
                                if (!status.ok()) return status;
                            }
                            const auto *steps = std::get_if<std::int64_t>(&offset);
                            if (!steps || *steps < 0) {
                                return error(UGARIT_ERR_INVALID_ARG, "The offset of LAG and LEAD must be a BIGINT of 0 or more");
                            }
                            const auto distance = static_cast<std::uint64_t>(*steps);
                            const bool lag = we->func_name == "lag";
                            Value value = std::monostate{};
                            if (distance <= (lag ? i : p_indices.size() - 1U - i)) {
                                status = argument(lag ? i - distance : i + distance, 0U, value);
                            } else if (we->args.size() == 3U) {
                                status = argument(i, 2U, value);
                            }
                            if (!status.ok()) return status;
                            win_maps[p_indices[i]][we] = std::move(value);
                        }
                    } else if (const auto statistic = aggregates::find(we->func_name); aggregates::keeps_values(statistic) || statistic == AggregateFunc::XmlAgg) {
                        return error(UGARIT_ERR_INVALID_ARG, "The function " + we->func_name + " does not go with OVER");
                    } else if (aggregates::statistical(statistic)) {
                        const std::size_t count = aggregates::of_pairs(statistic) ? 2U : 1U;
                        if (we->args.size() != count || we->distinct) return error(UGARIT_ERR_INVALID_ARG, we->func_name + " in a window takes " + (count == 2U ? "2 arguments" : "1 argument"));
                        std::vector<std::optional<std::array<double, 2>>> values(p_indices.size());
                        for (std::size_t i = 0; i < values.size(); ++i) {
                            const EvalScope sc{&combined_cols, &filtered_rows[p_indices[i]], outer, nullptr, nullptr};
                            std::array<double, 2> numbers{};
                            bool null = false;
                            for (std::size_t n = 0; n < count && !null; ++n) {
                                Value value;
                                std::uint8_t scale = 0;
                                status = eval_expr(local_ctx, sc, *we->args[n], depth, value);
                                null = is_null_val(value);
                                if (status.ok() && (std::holds_alternative<bool>(value) || (std::holds_alternative<std::string>(value) && !decimal_result(*we->args[n], combined_cols, scale)))) {
                                    status = error(UGARIT_ERR_INVALID_ARG, "The function " + we->func_name + " needs numbers");
                                }
                                if (status.ok() && !null) status = to_double(value, numbers[n]);
                                if (!status.ok()) return status;
                            }
                            if (!null) values[i] = numbers;
                        }
                        std::uint8_t scale = 0;
                        const bool exact_key = !ws.order_by.empty() && decimal_result(*ws.order_by.front().expr, combined_cols, scale);
                        times::Frames frames;
                        status = times::frames_of({ws.frame, ws.order_by.size(), !ws.order_by.empty() && ws.order_by.front().desc}, order_keys, exact_key ? std::optional{scale} : std::nullopt, frames);
                        if (!status.ok()) return status;
                        aggregates::Moments moments;
                        std::size_t begin = 0, end = 0; // Both only grow.
                        for (std::size_t i = 0; i < frames.size(); ++i) {
                            for (; end < frames[i].second; ++end) {
                                if (values[end]) moments.add((*values[end])[0], (*values[end])[1], count == 2U);
                            }
                            for (; begin < frames[i].first && begin < end; ++begin) {
                                if (values[begin]) moments.add((*values[begin])[0], (*values[begin])[1], count == 2U, -1);
                            }
                            const auto number = moments.result(statistic);
                            win_maps[p_indices[i]][we] = number ? Value{*number} : Value{};
                        }
                    } else if (we->func_name == "first_value" || we->func_name == "last_value" || we->func_name == "interpolate" || ws.frame) {
                        AggregateFunc afn = AggregateFunc::None;
                        const bool aggregates = is_agg_name(we->func_name, afn);
                        const bool all_rows = afn == AggregateFunc::Count && we->star_arg;
                        if (!all_rows && we->args.size() != 1U) return error(UGARIT_ERR_INVALID_ARG, we->func_name + " in a window takes 1 argument");
                        std::vector<Value> values(p_indices.size(), std::monostate{}), results;
                        for (std::size_t i = 0; i < values.size() && !all_rows; ++i) {
                            EvalScope sc{&combined_cols, &filtered_rows[p_indices[i]], outer, nullptr, nullptr};
                            status = eval_expr(local_ctx, sc, *we->args[0], depth, values[i]);
                            if (!status.ok()) return status;
                        }
                        const auto scale_of = [&](const Expr &expr) {
                            std::uint8_t scale = 0;
                            return decimal_result(expr, combined_cols, scale) ? std::optional{scale} : std::nullopt;
                        };
                        if (we->func_name == "interpolate") {
                            if (ws.order_by.size() != 1U || ws.frame) return error(UGARIT_ERR_INVALID_ARG, "INTERPOLATE needs one key in ORDER BY, and no frame");
                            status = times::interpolate(values, order_keys, results);
                        } else {
                            times::Frames frames;
                            status = times::frames_of({ws.frame, ws.order_by.size(), !ws.order_by.empty() && ws.order_by.front().desc}, order_keys, ws.order_by.empty() ? std::nullopt : scale_of(*ws.order_by.front().expr), frames);
                            if (!status.ok()) return status;
                            if (aggregates) {
                                auto compared = Status::Ok();
                                const auto compare = [&](const Value &a, const Value &b) { return compare_values(a, b, compared); };
                                status = times::aggregate(afn, all_rows, values, we->args.empty() ? std::nullopt : scale_of(*we->args[0]), frames, compare, results);
                                if (status.ok()) status = compared;
                            } else {
                                // The nearest row with a value, from each row on and back to it
                                const bool first = we->func_name == "first_value";
                                std::vector<std::size_t> nearest(values.size());
                                for (std::size_t n = 0; n < values.size(); ++n) {
                                    const std::size_t i = first ? values.size() - 1U - n : n;
                                    const bool skip = we->ignore_nulls && is_null_val(values[i]);
                                    nearest[i] = !skip ? i : n == 0U ? values.size() : nearest[first ? i + 1U : i - 1U];
                                }
                                results.assign(values.size(), std::monostate{});
                                for (std::size_t i = 0; i < values.size(); ++i) {
                                    if (frames[i].first >= frames[i].second) continue;
                                    const auto at = nearest[first ? frames[i].first : frames[i].second - 1U];
                                    if (at >= frames[i].first && at < frames[i].second) results[i] = values[at];
                                }
                            }
                        }
                        if (!status.ok()) return status;
                        for (std::size_t i = 0; i < results.size(); ++i) win_maps[p_indices[i]][we] = std::move(results[i]);
                    } else {
                        AggregateFunc afn = AggregateFunc::None;
                        if (!is_agg_name(we->func_name, afn)) {
                            return error(UGARIT_ERR_INVALID_ARG, "Unsupported window function: " + we->func_name);
                        }
                        std::vector<Value> arg_vals(p_indices.size(), std::monostate{});
                        if (!(afn == AggregateFunc::Count && we->star_arg)) {
                            if (we->args.size() != 1) {
                                return error(UGARIT_ERR_INVALID_ARG, "Window aggregate requires 1 argument");
                            }
                            for (std::size_t i = 0; i < p_indices.size(); ++i) {
                                EvalScope sc{&combined_cols, &filtered_rows[p_indices[i]], outer, nullptr, nullptr};
                                status = eval_expr(local_ctx, sc, *we->args[0], depth, arg_vals[i]);
                                if (!status.ok()) return status;
                            }
                        }
                        std::uint8_t dec_scale = 2U;
                        const bool decimal = !we->args.empty() && decimal_result(*we->args[0], combined_cols, dec_scale);
                        // The frame runs to the last peer of the row. Without ORDER BY all rows are peers.
                        std::int64_t cnt = 0;
                        sql_meta::i128 exact_sum = 0; // BIGINT, or DECIMAL without its point
                        double dsum = 0.0;
                        bool any_double = false;
                        std::optional<Value> best;
                        sql_meta::i128 best_decimal = 0;
                        for (std::size_t i = 0, j = 0; i < p_indices.size(); i = j) {
                            for (j = i; j < p_indices.size() && same_order_key(i, j); ++j) {
                                const Value &value = arg_vals[j];
                                if (!(afn == AggregateFunc::Count && we->star_arg) && is_null_val(value)) continue;
                                ++cnt;
                                const bool adds = afn == AggregateFunc::Sum || afn == AggregateFunc::Avg;
                                if (afn == AggregateFunc::Count) continue;
                                if (decimal) {
                                    sql_meta::i128 number = 0;
                                    status = sql_meta::parse_decimal(value, 18U, dec_scale, number);
                                    if (!status.ok()) return status;
                                    if (adds) {
                                        exact_sum += number;
                                    } else if (!best || (afn == AggregateFunc::Min ? number < best_decimal : number > best_decimal)) {
                                        best = value;
                                        best_decimal = number;
                                    }
                                } else if (adds) {
                                    if (const auto *iv = std::get_if<std::int64_t>(&value)) {
                                        exact_sum += *iv;
                                        dsum += static_cast<double>(*iv);
                                    } else {
                                        any_double = true;
                                        double dv = 0.0;
                                        status = to_double(value, dv);
                                        if (!status.ok()) return status;
                                        dsum += dv;
                                    }
                                } else if (!best) {
                                    best = value;
                                } else {
                                    const int cmp = compare_values(value, *best, status);
                                    if (!status.ok()) return status;
                                    if (afn == AggregateFunc::Min ? cmp < 0 : cmp > 0) best = value;
                                }
                            }
                            Value res_val = std::monostate{};
                            if (afn == AggregateFunc::Count) {
                                res_val = cnt;
                            } else if (cnt > 0) {
                                if (afn == AggregateFunc::Avg) {
                                    res_val = decimal ? static_cast<double>(exact_sum) /
                                                            (static_cast<double>(sql_meta::pow10_i128(dec_scale)) * static_cast<double>(cnt))
                                                      : dsum / static_cast<double>(cnt);
                                } else if (afn != AggregateFunc::Sum) {
                                    res_val = *best;
                                } else if (decimal) {
                                    res_val = sql_meta::format_decimal(exact_sum, dec_scale);
                                } else if (any_double) {
                                    res_val = dsum;
                                } else {
                                    status = bigint_sum(exact_sum, res_val);
                                    if (!status.ok()) return status;
                                }
                            }
                            for (std::size_t k = i; k < j; ++k) win_maps[p_indices[k]][we] = res_val;
                        }
                    }
                }
            }
            for (std::size_t ri = 0; ri < filtered_rows.size() && !done; ++ri) {
                const EvalScope scope{&combined_cols, &filtered_rows[ri], outer, nullptr, &win_maps[ri]};
                status = put(scope, done);
                if (!status.ok()) return status;
            }
            return Status::Ok();
        };
        // Rows of different windows can be calculated one part after the other.
        const auto &partition_by = win_exprs.front()->window->partition_by;
        const bool divisible = !partition_by.empty() && std::all_of(win_exprs.begin(), win_exprs.end(), [&](const Expr *call) {
            const auto &own = call->window->partition_by;
            return std::equal(own.begin(), own.end(), partition_by.begin(), partition_by.end(),
                              [&](const auto &a, const auto &b) { return same_expression(*a, *b, combined_cols); });
        });
        if (status.ok() && all.on_disk() && divisible) {
            auto parts = new_parts(part_count(all.bytes()));
            status = all.drain([&](Row &&row, bool &) -> Status {
                const EvalScope scope{&combined_cols, &row, outer, nullptr, nullptr};
                std::string key;
                for (const auto &expr : partition_by) {
                    Value value;
                    const auto evaluated = eval_expr(local_ctx, scope, *expr, depth, value);
                    if (!evaluated.ok()) return evaluated;
                    key += value_key(value);
                    key.push_back('\x1f');
                }
                return parts[part_of(key, 0U, parts.size())].add(std::move(row));
            });
            for (auto &part : parts) {
                if (!status.ok() || done) break;
                status = calculate(part);
                part = {};
            }
        } else if (status.ok()) {
            status = calculate(all);
        }
    }
    if (status.ok() && select.distinct && !done) status = distinct.finish(keep, done);
    if (status.ok() && sort_here && !by_index) {
        status = sorters.front().finish([&](Row &&row, bool &) {
            row.resize(fragment != nullptr ? width + select.order_by.size() : width); // The server with the query sorts them again.
            return fragment != nullptr ? send_row(row) : out.rows.add(std::move(row));
        });
    }
    if (!status.ok()) return status;
    if (fragment != nullptr) {
        status = out.rows.drain([&](Row &&row, bool &) { return send_row(row); });
        return status.ok() ? send_rest() : status;
    }
    out.sorted = sort_here;

    if (select.distinct && order_by) {
        // Only the selected values are left to sort by, so SELECT DISTINCT a AS b
        // ... ORDER BY a means the first column. A name of the result comes first.
        for (auto &key : *order_by) {
            const auto named = [&](const OutItem &item) {
                return key.expr->kind == Expr::Kind::ColumnRef && !key.expr->qualifier && item.name == key.expr->column.text;
            };
            if (std::any_of(out_items.begin(), out_items.end(), named)) continue;
            for (std::size_t i = 0; i < out_items.size(); ++i) {
                const auto &item = out_items[i];
                std::size_t column = 0;
                const bool same = item.is_star_col
                    ? key.expr->kind == Expr::Kind::ColumnRef &&
                          resolve_combined_column(combined_cols, key.expr->qualifier, key.expr->column, column).ok() &&
                          column == item.star_col_idx
                    : same_expression(*key.expr, *item.expr, combined_cols);
                if (!same) continue;
                auto ordinal = std::make_shared<Expr>();
                ordinal->offset = key.expr->offset;
                ordinal->literal.value = static_cast<std::int64_t>(i + 1U);
                key.expr = std::move(ordinal);
                break;
            }
        }
    }
    for (const auto &oi : out_items) out.meta.push_back({oi.source_alias, oi.source_table, oi.def, oi.ext_def});
    return Status::Ok();
}

Status select_rows(QueryContext &qctx, const Select &select, const EvalScope *outer, std::size_t depth, std::optional<std::size_t> cap, ResultRows &out) {
    auto order_by = select.order_by;
    const bool one = select.unions.empty();
    if (!one || !order_by.empty() || select.limit || select.offset != 0U) cap.reset();
    ResultRows base;
    auto status = execute_select_single(qctx, select, outer, depth, base, one ? &order_by : nullptr, cap);
    if (!status.ok()) return status;

    double estimate = planned_rows();
    if (!one) {
        std::vector<ResultRows> branches;
        branches.push_back(std::move(base));
        base = {};
        base.columns = branches[0].columns;
        base.meta = branches[0].meta;
        std::size_t distinct_until = 0; // UNION removes all duplicates of the rows before it, too.
        for (const auto &u : select.unions) {
            auto &branch = branches.emplace_back();
            status = execute_select_single(qctx, *u.right, outer, depth, branch);
            if (!status.ok()) return status;
            estimate += planned_rows();
            if (branch.columns.size() != base.columns.size()) {
                return error(UGARIT_ERR_INVALID_ARG, "UNION queries must have the same number of columns");
            }
            if (!u.all) distinct_until = branches.size();
            for (std::size_t i = 0; i < base.columns.size(); ++i) {
                auto &ext = base.meta[i].ext_def;
                if (ext.logical_type != branch.meta[i].ext_def.logical_type) ext = {};
                else ext.scale = std::max(ext.scale, branch.meta[i].ext_def.scale);
                if (base.columns[i].type == ColumnType::INT64 && branch.columns[i].type == ColumnType::DOUBLE) {
                    base.columns[i].type = base.meta[i].def.type = ColumnType::DOUBLE;
                }
            }
        }
        Distinct distinct;
        bool done = false;
        const RowVisitor keep = [&](Row &&row, bool &) { return base.rows.add(std::move(row)); };
        for (std::size_t b = 0; b < branches.size(); ++b) {
            std::vector<std::size_t> whole; // Columns of whole numbers in a DOUBLE column
            for (std::size_t i = 0; i < base.columns.size(); ++i) {
                if (base.columns[i].type == ColumnType::DOUBLE && branches[b].columns[i].type == ColumnType::INT64) whole.push_back(i);
            }
            status = branches[b].rows.drain([&](Row &&row, bool &) {
                for (const auto i : whole) {
                    if (const auto *number = std::get_if<std::int64_t>(&row[i])) row[i] = static_cast<double>(*number);
                }
                return b < distinct_until ? distinct.add(std::move(row), keep, done) : base.rows.add(std::move(row));
            });
            if (status.ok() && b + 1U == distinct_until) status = distinct.finish(keep, done);
            if (!status.ok()) return status;
        }
    }

    // Only the kind of the values. Defaults and checks belong to the table.
    for (const auto &col : base.meta) {
        auto &ext = base.exts.emplace_back();
        ext.logical_type = col.ext_def.logical_type;
        ext.precision = col.ext_def.precision;
        ext.scale = col.ext_def.scale;
    }

    std::size_t skipped = 0;
    const bool cuts = select.limit || select.offset != 0U;
    RowSet cut;
    const RowVisitor take = [&](Row &&row, bool &done) {
        if (skipped < select.offset) {
            ++skipped;
            return Status::Ok();
        }
        const auto added = cut.add(std::move(row));
        done = select.limit && cut.size() >= *select.limit;
        return added;
    };
    if (!order_by.empty() && !base.sorted) {
        std::vector<CombinedCol> out_cols;
        if (one) {
            out_cols = base.meta;
        } else {
            for (std::size_t i = 0; i < base.columns.size(); ++i) out_cols.push_back({{}, {}, base.columns[i], base.meta[i].ext_def});
        }
        const std::size_t width = base.columns.size();
        RowSorter sorter([&](const Row &a, const Row &b) { return compare_keys(a, b, width, order_by); }, std::nullopt);
        status = base.rows.drain([&](Row &&row, bool &) -> Status {
            Row keys;
            const EvalScope scope{&out_cols, &row, outer, nullptr, nullptr};
            for (const auto &ob : order_by) {
                Value key;
                if (ob.expr->kind == Expr::Kind::Literal && std::holds_alternative<std::int64_t>(ob.expr->literal.value)) {
                    const auto ord = std::get<std::int64_t>(ob.expr->literal.value);
                    if (ord < 1 || static_cast<std::size_t>(ord) > width) return error(UGARIT_ERR_INVALID_ARG, "ORDER BY column ordinal out of range");
                    key = row[static_cast<std::size_t>(ord - 1)];
                } else {
                    const auto evaluated = eval_expr(qctx, scope, *ob.expr, depth, key);
                    if (!evaluated.ok()) return evaluated;
                }
                decimal_sort_key(key, *ob.expr, out_cols, nullptr);
                keys.push_back(std::move(key));
            }
            std::move(keys.begin(), keys.end(), std::back_inserter(row));
            return sorter.add(std::move(row));
        });
        if (status.ok() && select.limit != 0U) status = sorter.finish([&](Row &&row, bool &done) {
            row.resize(width);
            return take(std::move(row), done);
        });
        base.rows = std::move(cut);
    } else if (cuts) {
        if (select.limit != 0U) status = base.rows.drain(take);
        base.rows = std::move(cut);
    }
    if (status.ok()) status = statement_limits.check_now();
    if (!status.ok()) return status;
    if (plan_only()) statement_context.trace->rows = estimate;
    out = std::move(base);
    return Status::Ok();
}

// The result for the caller, which must fit in one answer.
Status execute_select_internal(QueryContext &qctx, const Select &select, const EvalScope *outer, std::size_t depth, QueryResult &out,
                               std::vector<sql::ColumnExtDef> *out_exts, std::optional<std::size_t> cap) {
    ResultRows result;
    auto status = select_rows(qctx, select, outer, depth, cap, result);
    if (!status.ok()) return status;
    std::size_t budget = qctx.result_budget;
    const auto charge = [&](std::size_t bytes) {
        if (bytes > budget) return false;
        budget -= bytes;
        return true;
    };
    const auto too_large = [] { return error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit"); };
    if (!charge(16U)) return too_large();
    for (const auto &column : result.columns) {
        if (!charge(6U + column.name.size())) return too_large();
    }
    QueryResult final_result;
    final_result.columns = std::move(result.columns);
    status = result.rows.drain([&](Row &&row, bool &) {
        std::size_t bytes = 0;
        for (const auto &value : row) {
            if (const auto *text = std::get_if<std::string>(&value)) bytes += 5U + text->size();
            else if (std::holds_alternative<bool>(value)) bytes += 2U;
            else bytes += is_null_val(value) ? 1U : 9U;
        }
        if (!charge(bytes)) return too_large();
        const auto held = row_bytes(row);
        final_result.rows.push_back(std::move(row));
        return statement_limits.charge(held);
    });
    if (!status.ok()) return status;
    for (const auto &ext : result.exts) final_result.kinds.push_back({ext.logical_type, ext.scale});
    if (out_exts) *out_exts = std::move(result.exts);
    out = std::move(final_result);
    return Status::Ok();
}

} // namespace

NativeFilterDiagnostics Database::native_filter_diagnostics() const {
    NativeFilterDiagnostics diag;
    ugarit_cpu_features_t f{};
    const ugarit_status_t rc = ugarit_cpu_detect(&f);
    if (rc != UGARIT_OK) {
        diag.selected_routine = "ugarit_scalar_filter_eq_i64";
        diag.fallback_reason = "ugarit_cpu_detect failed";
        return diag;
    }
    diag.has_avx2 = f.has_avx2 != 0U;
    diag.osxsave_verified = f.osxsave_verified != 0U;
    diag.avx2_selected = diag.has_avx2 && diag.osxsave_verified;
    if (diag.avx2_selected) {
        diag.selected_routine = "ugarit_avx2_filter_eq_i64";
    } else if (!diag.has_avx2) {
        diag.selected_routine = "ugarit_scalar_filter_eq_i64";
        diag.fallback_reason = "CPU does not report AVX2 support";
    } else {
        diag.selected_routine = "ugarit_scalar_filter_eq_i64";
        diag.fallback_reason = "OSXSAVE/XGETBV YMM state not enabled";
    }
    return diag;
}

std::optional<script::ScalarType> Database::type_of_call_locked(const MvccTransaction &tx, const Expr &call) const {
    if (call.func_name == "predict") {
        models::Entry model;
        ColumnType type = ColumnType::TEXT;
        const auto *name = call.args.empty() ? nullptr : std::get_if<std::string>(&call.args[0]->literal.value);
        return name != nullptr && models::load(*store_, tx, *name, model).ok() && models::type_of(model, call, type).ok() ? std::optional(script::ScalarType{type}) : std::nullopt;
    }
    sql::RoutineSignature function;
    if (!get_routine_locked(tx, sql::RoutineKind::Function, call.func_name, function).ok() || !function.returns) return std::nullopt;
    const auto type = scripts::type_of(*function.returns);
    return type.shape == script::Type::Shape::Scalar && type.like_table.empty() ? std::optional(type.scalar) : std::nullopt;
}

Status Database::execute_analytics_select_locked(MvccTransaction &tx,
                                                 const Select &select,
                                                 QueryResult &out,
                                                 std::size_t result_budget,
                                                 std::string_view caller_user,
                                                 bool caller_is_admin,
                                                 std::vector<sql::ColumnExtDef> *out_exts) {
    CteEnv root_ctes;
    QueryContext qctx{
        *this,
        *store_,
        *catalog_,
        tx,
        caller_user,
        caller_is_admin,
        result_budget,
        root_ctes,
        [&](std::string_view tname, TableStorageKind &out_kind) -> Status {
            return get_table_storage_kind_locked(tx, tname, out_kind);
        },
        [&](std::string_view fn_name, const std::vector<Value> &fargs, QueryResult &fn_out) -> Status {
            if (!caller_is_admin) {
                auto st = authorize_routine_execute_locked(tx, caller_user, sql::RoutineKind::Function, fn_name);
                if (!st.ok()) return st;
            }
            sql::RoutineSignature fn_sig;
            auto st = get_routine_locked(tx, sql::RoutineKind::Function, fn_name, fn_sig);
            if (!st.ok()) return st;
            if (!fn_sig.returns || scripts::type_of(*fn_sig.returns).shape != script::Type::Shape::Scalar) {
                return error(UGARIT_ERR_INVALID_ARG, "SQL SELECT requires a scalar-returning FUNCTION: " + std::string(fn_name));
            }
            return call_routine_as(tx, sql::RoutineKind::Function, fn_name, fargs,
                                   caller_user, caller_is_admin, 0U, fn_out, result_budget);
        }};
    qctx.type_of_call = [&](const Expr &call) { return type_of_call_locked(tx, call); };
    const auto status = execute_select_internal(qctx, select, nullptr, 0U, out, out_exts);
    if (!status.ok() || !select.locks) return status;
    std::size_t columns = out.columns.size();
    while (columns > 0U && out.columns[columns - 1U].name == lock_key_column) --columns;
    out.columns.resize(columns);
    if (out.kinds.size() > columns) out.kinds.resize(columns);
    if (out_exts && out_exts->size() > columns) out_exts->resize(columns);
    const auto mode = select.locks->exclusive ? framework::LockMode::EXCLUSIVE : framework::LockMode::GUARD;
    for (auto &row : out.rows) {
        for (std::size_t i = columns; i < row.size(); ++i) {
            const auto *key = std::get_if<std::string>(&row[i]); // None where an outer join found no row
            if (key == nullptr) continue;
            const auto locked = store_->lock_key(tx, *key, mode);
            if (!locked.ok()) return locked;
        }
        row.resize(columns);
    }
    return Status::Ok();
}

Status Database::execute_fragment_locked(MvccTransaction &tx, const sql_codec::Fragment &fragment, const std::function<Status(std::string &&part)> &send) {
    CteEnv no_ctes;
    QueryContext qctx{
        *this, *store_, *catalog_, tx, fragment.user, fragment.admin, std::numeric_limits<std::size_t>::max(), no_ctes,
        [&](std::string_view name, TableStorageKind &kind) { return get_table_storage_kind_locked(tx, name, kind); },
        [](std::string_view name, const std::vector<Value> &, QueryResult &) { return error(UGARIT_ERR_INVALID_ARG, "Another server cannot run the function " + std::string(name)); }};
    qctx.type_of_call = [&](const Expr &call) { return type_of_call_locked(tx, call); };
    qctx.fragment = &fragment;
    qctx.send = &send;
    ResultRows none;
    return execute_select_single(qctx, fragment.select, nullptr, 0U, none);
}

Status Database::eval_for_rows_locked(MvccTransaction &tx, const TableSchema &table, std::string_view expression,
                                      const std::map<std::string, std::vector<Value>> &rows,
                                      const std::function<Status(const std::string &, Value &&)> &each) {
    sql::Statement stmt;
    auto st = sql::parse("SELECT " + std::string(expression), stmt);
    if (!st.ok()) return st;
    const auto *sel = std::get_if<sql::Select>(&stmt);
    if (!sel || sel->items.size() != 1U || !sel->items[0].expr) return error(UGARIT_ERR_INVALID_ARG, "Expected one expression");
    sql_meta::TableExtendedMeta meta;
    st = sql_meta::load_table_meta(*store_, tx, table.name, meta);
    if (!st.ok()) return st;
    std::vector<CombinedCol> cols;
    cols.reserve(table.columns.size());
    const auto exts = columns_of(table, meta);
    for (std::size_t i = 0; i < table.columns.size(); ++i) {
        sql::ColumnExtDef ext = i < exts.size() ? exts[i] : sql::ColumnExtDef{};
        cols.push_back({table.name.substr(table.name.find('.') + 1U), table.name, table.columns[i], std::move(ext)});
    }
    CteEnv empty_ctes;
    QueryContext qctx{
        *this, *store_, *catalog_, tx, {}, true, std::numeric_limits<std::size_t>::max(), empty_ctes,
        [&](std::string_view tn, TableStorageKind &okind) -> Status {
            return get_table_storage_kind_locked(tx, tn, okind);
        },
        [&](std::string_view fn_name, const std::vector<Value> &fargs, QueryResult &fn_out) -> Status {
            return call_routine_as(tx, sql::RoutineKind::Function, fn_name, fargs,
                                   {}, true, 0U, fn_out, std::numeric_limits<std::size_t>::max());
        }};
    for (const auto &[id, row] : rows) {
        const EvalScope sc{&cols, &row, nullptr, nullptr, nullptr};
        Value value;
        st = eval_expr(qctx, sc, *sel->items[0].expr, 0U, value);
        if (st.ok()) st = each(id, std::move(value));
        if (st.ok()) st = statement_limits.check();
        if (!st.ok()) return st;
    }
    return st;
}

Status Database::eval_row_check_locked(MvccTransaction &tx,
                                        const TableSchema &table,
                                        const std::vector<Value> &row,
                                        std::string_view check_sql,
                                        bool &out_passed) {
    return eval_for_rows_locked(tx, table, check_sql, {{std::string(), row}}, [&](const std::string &, Value &&value) {
        out_passed = true; // SQL CHECK passes when UNKNOWN
        return is_null_val(value) ? Status::Ok() : to_bool(value, out_passed);
    });
}

namespace {

Status coerce_cell(const ColumnDef &col, const sql::ColumnExtDef &ext, const Value &v, Value &out_val) {
    if (is_null_val(v)) {
        if (!col.nullable || col.primary_key) {
            return error(UGARIT_ERR_INVALID_ARG, "Column " + col.name + " requires a non-NULL value");
        }
        out_val = std::monostate{};
        return Status::Ok();
    }
    if (ext.logical_type != sql::LogicalType::Native) {
        return sql_meta::normalize_logical_value(ext, v, out_val);
    }
    switch (col.type) {
    case ColumnType::INT64:
        if (const auto *iv = std::get_if<std::int64_t>(&v)) { out_val = *iv; return Status::Ok(); }
        break;
    case ColumnType::DOUBLE:
        if (const auto *dv = std::get_if<double>(&v)) { out_val = *dv; return Status::Ok(); }
        if (const auto *iv = std::get_if<std::int64_t>(&v)) { out_val = static_cast<double>(*iv); return Status::Ok(); }
        break;
    case ColumnType::TEXT:
    case ColumnType::BLOB:
        if (const auto *sv = std::get_if<std::string>(&v)) { out_val = *sv; return Status::Ok(); }
        break;
    case ColumnType::BOOL:
        if (const auto *bv = std::get_if<bool>(&v)) { out_val = *bv; return Status::Ok(); }
        break;
    }
    return error(UGARIT_ERR_INVALID_ARG, "Expression type does not match column " + col.name);
}

// The rows of a table that can pass these comparisons, with their IDs
Status read_stored_rows(MvccStore &store, framework::Catalog &catalog, const MvccTransaction &tx, const TableSchema &table, const sql_meta::TableExtendedMeta &meta, bool columnar,
                        const std::vector<sql_access_path::Comparison> &wanted, const std::function<Status(std::string &&rid, Row &&cells, bool &done)> &visit,
                        std::string *used_index = nullptr) {
    if (columnar) {
        ColumnScan scan;
        std::vector<sql_planner::Filter> filters;
        for (const auto &one : wanted) filters.push_back({one.column, one.op, one.value});
        if (!filters.empty()) scan.filters = &filters;
        return ColumnStore(store, catalog).scan(tx, table, scan, [&](const std::string &rid, Row &&cells, bool &done) { return visit(std::string(rid), std::move(cells), done); });
    }
    sql_access_path::Path path;
    const auto status = sql_access_path::choose(store, tx, table, meta, wanted, path);
    if (!status.ok()) return status;
    const auto prefix = ("__row/" + std::to_string(table.table_id) + "/r/").size();
    return sql_access_path::visit(store, tx, table, path, [&](MvccRow &&entry, bool &done) -> Status {
        Row cells;
        if (!decode_row_record(entry.value, table, {}, cells)) return error(UGARIT_ERR_CORRUPTION, "Invalid persisted SQL row in " + table.name);
        return visit(entry.key.substr(prefix), std::move(cells), done);
    }, used_index);
}

// The query of a continuous materialized view: groups of one table with aggregates that can also take a row back.
struct ContinuousQuery {
    Select select;
    TableSchema table;
    sql_meta::TableExtendedMeta meta;
    std::vector<sql::ColumnExtDef> exts;
    std::vector<CombinedCol> cols;
    std::vector<std::shared_ptr<Expr>> keys;
    std::vector<const Expr *> calls;
    std::vector<std::pair<const Expr *, std::size_t>> key_uses; // Parts of the result that are a key

    Status open(const MvccStore &store, const framework::Catalog &catalog, const MvccTransaction &tx) {
        const auto refuse = [](const std::string &why) { return error(UGARIT_ERR_INVALID_ARG, "A continuous materialized view " + why); };
        if (!select.has_from || select.function || select.graph || select.from_subquery || select.join || !select.joins.empty() || !select.ctes.empty() || !select.unions.empty()) {
            return refuse("reads one stored table, without joins, subqueries, WITH and UNION");
        }
        if (!select.group_sets.empty()) return refuse("has no ROLLUP, CUBE and GROUPING SETS");
        if (select.distinct || !select.order_by.empty() || select.limit || select.offset != 0U || select.locks) return refuse("has no DISTINCT, ORDER BY, LIMIT and FOR UPDATE. Use them in queries of the view");
        auto status = catalog.get_table(tx, select.table.text, &table);
        std::string server;
        if (status.ok()) status = foreign::server_of(store, tx, table.name, server);
        if (status.code == UGARIT_ERR_NOT_FOUND || !server.empty()) return refuse("needs a stored table, which " + select.table.text + " is not");
        if (status.ok()) status = sql_meta::load_table_meta(store, tx, table.name, meta);
        if (!status.ok()) return status;
        exts = columns_of(table, meta);
        exts.resize(table.columns.size());
        const auto alias = select.table_alias ? select.table_alias->text : table.name.substr(table.name.find('.') + 1U);
        for (std::size_t i = 0; i < table.columns.size(); ++i) cols.push_back({alias, table.name, table.columns[i], exts[i]});

        keys = select.group_by_exprs;
        for (auto &key : keys) { // It can name an output column, as in any query.
            std::size_t column = 0;
            if (key->kind != Expr::Kind::ColumnRef || key->qualifier || resolve_combined_column(cols, key->qualifier, key->column, column).code != UGARIT_ERR_NOT_FOUND) continue;
            const auto named = std::find_if(select.items.begin(), select.items.end(), [&](const auto &item) { return item.expr && item.alias && item.alias->text == key->column.text; });
            if (named != select.items.end()) key = named->expr;
        }
        const auto check = [&](const auto &self, const Expr &expr) -> void {
            if (expr.kind == Expr::Kind::ScalarSubquery || expr.kind == Expr::Kind::InSubquery || expr.kind == Expr::Kind::Exists || expr.kind == Expr::Kind::WindowCall) {
                status = refuse("has no subqueries and no window functions");
            } else if (expr.kind == Expr::Kind::FuncCall) {
                static const std::unordered_set<std::string_view> changing{"current_user", "nextval", "currval", "predict"};
                const auto &name = expr.func_name;
                AggregateFunc function = AggregateFunc::None;
                if (is_agg_name(name, function)) {
                    if (expr.distinct || function > AggregateFunc::Avg || aggregates::of_bools(name)) status = refuse("takes COUNT, SUM, AVG, MIN and MAX without DISTINCT");
                } else if (!sql::is_builtin_scalar_function(name)) {
                    status = refuse("takes no functions of users, because they can change: " + name);
                } else if (changing.contains(name) || changes_by_itself(expr)) {
                    status = refuse("takes no functions with another result each time: " + name);
                }
            }
            visit_parts(expr, [&](const Expr &part) { self(self, part); });
        };
        if (select.where_expr) check(check, *select.where_expr);
        for (const auto &key : keys) check(check, *key);
        // The result has aggregates and keys, and no other columns.
        const auto find = [&](const auto &self, const Expr &expr) -> void {
            AggregateFunc function = AggregateFunc::None;
            if (expr.kind == Expr::Kind::FuncCall && is_agg_name(expr.func_name, function)) {
                calls.push_back(&expr);
                return;
            }
            for (std::size_t k = 0; k < keys.size(); ++k) {
                if (!same_expression(expr, *keys[k], cols)) continue;
                key_uses.emplace_back(&expr, k);
                return;
            }
            if (expr.kind == Expr::Kind::ColumnRef && status.ok()) status = refuse("needs the column " + expr.column.text + " in GROUP BY or in an aggregate function");
            visit_parts(expr, [&](const Expr &part) { self(self, part); });
        };
        const auto add = [&](const Expr &expr) {
            check(check, expr);
            find(find, expr);
        };
        if (select.all_columns) return refuse("needs GROUP BY or aggregate functions, not all columns");
        for (const auto &item : select.items) {
            if (item.is_star || !item.expr) return refuse("needs GROUP BY or aggregate functions, not all columns");
            add(*item.expr);
        }
        if (select.having_expr) add(*select.having_expr);
        if (status.ok() && keys.empty() && calls.empty()) return refuse("needs GROUP BY or an aggregate function");
        return status;
    }
};

// What the aggregates of a view know about its groups. Rows come and go.
class ContinuousGroups {
public:
    struct State {
        std::int64_t count = 0, reals = 0; // Of these DOUBLE
        sql_meta::i128 sum = 0;
        framework::ExactSum real_sum;
        Value best;
    };
    struct Group {
        Row key;
        std::int64_t rows = 0;
        std::vector<State> states;
        bool stored = false;
        bool unknown = false; // Its rows must be read again, for example without its largest value.
    };

    ContinuousGroups(QueryContext &qctx, const ContinuousQuery &query, std::string prefix) : qctx_(qctx), query_(query), prefix_(std::move(prefix)) {
        for (const auto *call : query.calls) {
            auto &kind = kinds_.emplace_back();
            (void)is_agg_name(call->func_name, kind.function);
            kind.decimal = call->args.size() == 1U && decimal_result(*call->args[0], query.cols, kind.scale);
        }
    }

    std::map<std::string, Group> groups; // By the ID of their row
    bool any_unknown = false;

    // reading: the row comes from the table, for groups that are unknown, or for all groups.
    Status add(const Row &row, bool comes, bool reading = false, bool all = false) {
        const EvalScope scope{&query_.cols, &row, nullptr, nullptr, nullptr};
        const auto &select = query_.select;
        if (select.where_expr) {
            Value condition;
            const auto status = eval_expr(qctx_, scope, *select.where_expr, 0U, condition);
            if (!status.ok()) return status;
            bool good = false;
            if (!is_null_val(condition)) {
                const auto known = to_bool(condition, good);
                if (!known.ok()) return known;
            }
            if (!good) return Status::Ok();
        }
        Row key(query_.keys.size());
        for (std::size_t k = 0; k < key.size(); ++k) {
            const auto status = eval_expr(qctx_, scope, *query_.keys[k], 0U, key[k]);
            if (!status.ok()) return status;
        }
        const auto id = id_of(key);
        auto known = groups.find(id);
        if (known == groups.end()) {
            if (reading && !all) return Status::Ok();
            const auto status = open(id, std::move(key), !all, known);
            if (!status.ok()) return status;
        }
        auto &group = known->second;
        if (group.unknown != (reading && !all)) return Status::Ok();
        group.rows += comes ? 1 : -1;
        if (group.rows < 0) return error(UGARIT_ERR_CORRUPTION, "A group of the view lost more rows than it had");
        for (std::size_t c = 0; c < kinds_.size(); ++c) {
            const auto &call = *query_.calls[c];
            auto &state = group.states[c];
            if (call.star_arg) continue;
            if (call.args.size() != 1U) return error(UGARIT_ERR_INVALID_ARG, "Aggregate function requires 1 argument");
            Value value;
            auto status = eval_expr(qctx_, scope, *call.args[0], 0U, value);
            if (status.ok() && !is_null_val(value)) status = change(kinds_[c], state, std::move(value), comes, group);
            if (!status.ok()) return status;
        }
        return Status::Ok();
    }

    Status open_only() { // Without GROUP BY there is one group, even without rows.
        auto known = groups.begin();
        return query_.keys.empty() && groups.empty() ? open(id_of({}), {}, true, known) : Status::Ok();
    }

    // Groups whose rows are read again start from nothing.
    void clear_unknown() {
        for (auto &[_, group] : groups) {
            if (!group.unknown) continue;
            group.rows = 0;
            group.states.assign(kinds_.size(), {});
        }
    }
    void all_known() {
        for (auto &[_, group] : groups) group.unknown = false;
        any_unknown = false;
    }

    // The values of a group for the expressions of the result
    Status values(const Group &group, std::unordered_map<const Expr *, Value> &out) const {
        for (const auto &[expr, key] : query_.key_uses) out[expr] = group.key[key];
        for (std::size_t c = 0; c < kinds_.size(); ++c) {
            const auto &state = group.states[c];
            const auto &call = *query_.calls[c];
            const auto status = Aggregation::value_of(kinds_[c].function, kinds_[c].decimal, kinds_[c].scale, call.star_arg ? group.rows : state.count,
                                                      state.sum, state.real_sum, state.reals != 0, state.best, out[&call]);
            if (!status.ok()) return status;
        }
        return Status::Ok();
    }

    static streams::Bytes encode(const Group &group) {
        Row out = group.key;
        out.emplace_back(group.rows);
        for (const auto &state : group.states) {
            const auto sum = static_cast<sql_meta::u128>(state.sum);
            out.emplace_back(state.count);
            out.emplace_back(state.reals);
            out.emplace_back(std::bit_cast<std::int64_t>(static_cast<std::uint64_t>(sum >> 64U)));
            out.emplace_back(std::bit_cast<std::int64_t>(static_cast<std::uint64_t>(sum)));
            out.push_back(state.best);
            out.emplace_back(state.real_sum.special());
            out.emplace_back(static_cast<std::int64_t>(state.real_sum.parts().size()));
            for (const double part : state.real_sum.parts()) out.emplace_back(part);
        }
        return streams::encode(out);
    }

private:
    struct Kind {
        AggregateFunc function = AggregateFunc::None;
        bool decimal = false;
        std::uint8_t scale = 2U;
    };

    static std::string id_of(const Row &key) {
        const auto text = row_key_signature(key);
        std::array<std::uint8_t, 32> hash{};
        (void)ugarit_crypto_sha256(reinterpret_cast<const std::uint8_t *>(text.data()), text.size(), hash.data());
        constexpr std::string_view digits = "0123456789abcdef";
        std::string out;
        for (std::size_t i = 0; i < 16U; ++i) {
            out += digits[hash[i] >> 4U];
            out += digits[hash[i] & 15U];
        }
        return out;
    }

    Status open(const std::string &id, Row &&key, bool load, std::map<std::string, Group>::iterator &out) {
        auto status = statement_limits.charge(256U + id.size() + 2U * row_bytes(key) + kinds_.size() * sizeof(State));
        Bytes bytes;
        Group group;
        if (status.ok() && load) status = qctx_.store.get(qctx_.tx, prefix_ + id, &group.stored, &bytes);
        if (!status.ok()) return status;
        group.key = std::move(key);
        group.states.resize(kinds_.size());
        if (group.stored && !decode(bytes, group)) return error(UGARIT_ERR_CORRUPTION, "Invalid group of a continuous view");
        out = groups.emplace(id, std::move(group)).first;
        return status;
    }

    bool decode(const Bytes &bytes, Group &group) const {
        Row row;
        if (!streams::decode(bytes, row).ok()) return false;
        std::size_t at = group.key.size();
        const auto take = [&](auto &to) {
            const auto *value = at < row.size() ? std::get_if<std::remove_reference_t<decltype(to)>>(&row[at++]) : nullptr;
            if (value != nullptr) to = *value;
            return value != nullptr;
        };
        if (!take(group.rows)) return false;
        for (auto &state : group.states) {
            std::int64_t high = 0, low = 0, count = 0;
            double special = 0.0;
            if (!take(state.count) || !take(state.reals) || !take(high) || !take(low) || at >= row.size()) return false;
            state.best = row[at++];
            if (!take(special) || !take(count) || count < 0 || static_cast<std::size_t>(count) > row.size() - at) return false;
            std::vector<double> parts(static_cast<std::size_t>(count));
            for (auto &part : parts) {
                if (!take(part)) return false;
            }
            state.sum = static_cast<sql_meta::i128>(static_cast<sql_meta::u128>(std::bit_cast<std::uint64_t>(high)) << 64U | std::bit_cast<std::uint64_t>(low));
            state.real_sum = framework::ExactSum(std::move(parts), special);
        }
        return at == row.size();
    }

    Status change(const Kind &kind, State &state, Value &&value, bool comes, Group &group) {
        state.count += comes ? 1 : -1;
        if (kind.function == AggregateFunc::Count) return Status::Ok();
        const auto lost = [&] {
            group.unknown = any_unknown = true;
            return Status::Ok();
        };
        auto status = Status::Ok();
        if (kind.function == AggregateFunc::Sum || kind.function == AggregateFunc::Avg) {
            if (kind.decimal) {
                sql_meta::i128 number = 0;
                status = sql_meta::parse_decimal(value, 18U, kind.scale, number);
                state.sum += comes ? number : -number;
            } else if (const auto *whole = std::get_if<std::int64_t>(&value)) {
                state.sum += comes ? sql_meta::i128{*whole} : -sql_meta::i128{*whole};
            } else if (const auto *real = std::get_if<double>(&value)) {
                if (!comes && (!std::isfinite(*real) || !state.real_sum.finite())) return lost(); // Infinity minus infinity is no number.
                state.reals += comes ? 1 : -1;
                state.real_sum.add(comes ? *real : -*real);
            } else {
                return error(UGARIT_ERR_INVALID_ARG, "SUM/AVG requires numeric argument");
            }
            return status;
        }
        if (state.count == (comes ? 1 : 0)) {
            state.best = comes ? std::move(value) : Value{};
            return status;
        }
        int order = 0;
        if (kind.decimal) {
            sql_meta::i128 a = 0, b = 0;
            status = sql_meta::parse_decimal(value, 18U, kind.scale, a);
            if (status.ok()) status = sql_meta::parse_decimal(state.best, 18U, kind.scale, b);
            order = a < b ? -1 : a > b ? 1 : 0;
        } else {
            order = compare_values(value, state.best, status);
        }
        if (!status.ok()) return status;
        const bool better = kind.function == AggregateFunc::Min ? order < 0 : order > 0;
        if (!comes) return order == 0 || better ? lost() : status;
        if (better) state.best = std::move(value);
        return status;
    }

    QueryContext &qctx_;
    const ContinuousQuery &query_;
    std::string prefix_;
    std::vector<Kind> kinds_;
};

} // namespace

Status Database::check_continuous_locked(MvccTransaction &tx, const Select &select) {
    ContinuousQuery query;
    query.select = select;
    return query.open(*store_, *catalog_, tx);
}

Status Database::keep_view_locked(MvccTransaction &tx, const std::string &name, bool from_table) {
    constexpr std::size_t most_records = 100'000U; // At once, but always whole transactions
    const bool changed_before = tx.has_writes();
    std::optional<streams::ContinuousView> view;
    auto status = streams::find_view(*store_, tx, name, view);
    if (!status.ok()) return status;
    if (!view) return error(UGARIT_ERR_NOT_FOUND, "Materialized view not found: " + name);
    bool found = false;
    Bytes bytes;
    sql_meta::StoredMatView stored;
    status = store_->get(tx, sql_meta::matview_key(name), &found, &bytes);
    if (status.ok()) status = sql_meta::decode_matview(bytes, stored);
    sql::Statement parsed;
    if (status.ok()) status = sql::parse(stored.query_sql, parsed);
    if (!status.ok()) return status;
    auto *select = std::get_if<Select>(&parsed);
    if (select == nullptr) return error(UGARIT_ERR_CORRUPTION, "Materialized view query is not SELECT");
    ContinuousQuery query;
    query.select = std::move(*select);
    status = query.open(*store_, *catalog_, tx);
    TableSchema target;
    if (status.ok()) status = catalog_->get_table(tx, name, &target);
    sql_meta::TableExtendedMeta target_meta;
    if (status.ok()) status = sql_meta::load_table_meta(*store_, tx, name, target_meta);
    TableStorageKind storage = TableStorageKind::Row;
    if (status.ok()) status = get_table_storage_kind_locked(tx, query.table.name, storage);
    if (!status.ok()) return status;
    auto target_exts = columns_of(target, target_meta);
    target_exts.resize(target.columns.size());

    CteEnv empty_ctes;
    QueryContext qctx{
        *this, *store_, *catalog_, tx, {}, true, std::numeric_limits<std::size_t>::max(), empty_ctes,
        [&](std::string_view table, TableStorageKind &kind) { return get_table_storage_kind_locked(tx, table, kind); },
        [](std::string_view, const std::vector<Value> &, QueryResult &) { return error(UGARIT_ERR_INVALID_ARG, "A continuous materialized view takes no functions of users"); }};
    ContinuousGroups groups(qctx, query, streams::groups_of(view->number));

    // The changes since the last time. When the table is read, they are part of what is found there.
    const auto position_key = streams::position_of(view->number);
    const auto records = streams::records_of(view->number);
    status = store_->get(tx, position_key, &found, &bytes);
    if (!status.ok()) return status;
    std::string next = found ? std::string(bytes.begin(), bytes.end()) : std::string{}, last = next;
    std::uint64_t commit = 0;
    std::size_t count = 0;
    std::vector<std::size_t> places; // Of the columns of the table in a record
    std::vector<ColumnDef> columns;
    status = streams::read_from(*store_, tx, view->number, next, [&](const streams::Position &position, streams::Change &&change, bool &done) {
        if (count >= most_records && position.commit != commit && !from_table && !groups.any_unknown) {
            done = true;
            return Status::Ok();
        }
        ++count;
        commit = position.commit;
        last = MvccStore::appended_key(records, position.commit, position.number);
        const auto removed = store_->del(tx, last);
        if (!removed.ok() || from_table) return removed;
        const auto same = [](const ColumnDef &a, const ColumnDef &b) { return a.name == b.name; };
        if (places.empty() || !std::equal(columns.begin(), columns.end(), change.columns.begin(), change.columns.end(), same)) {
            columns = change.columns;
            places.clear();
            for (const auto &column : query.table.columns) {
                places.push_back(static_cast<std::size_t>(std::find_if(columns.begin(), columns.end(), [&](const auto &one) { return one.name == column.name; }) - columns.begin()));
            }
        }
        for (const bool comes : {false, true}) {
            auto &row = comes ? change.after : change.before;
            if (!row) continue;
            Row now(places.size());
            for (std::size_t c = 0; c < now.size(); ++c) {
                if (places[c] < row->size()) now[c] = (*row)[places[c]];
            }
            const auto added = groups.add(now, comes);
            if (!added.ok()) return added;
        }
        return Status::Ok();
    });
    if (!status.ok()) return status;
    if (count != 0U) status = store_->put(tx, position_key, Bytes(last.begin(), last.end()));
    if (!status.ok() || (count == 0U && !from_table)) return status;

    if (from_table || groups.any_unknown) {
        if (changed_before && !from_table) return error(UGARIT_ERR_INVALID_ARG, "REFRESH of a continuous materialized view must come before the changes of its transaction");
        Select conditions;
        conditions.table = query.select.table;
        conditions.table_alias = query.select.table_alias;
        conditions.where_expr = query.select.where_expr;
        const auto alias = query.cols.empty() ? std::string{} : query.cols[0].source_alias;
        const auto wanted = sql_access_path::comparisons(conditions, conditions.table_alias ? alias : conditions.table.text, query.table, query.exts);
        const bool columnar = storage == TableStorageKind::Column;
        // Few groups can be found with an index, or with the bounds of blocks.
        std::vector<std::vector<sql_access_path::Comparison>> each;
        std::vector<std::size_t> key_columns;
        for (const auto &key : query.keys) {
            std::size_t column = 0;
            if (key->kind == Expr::Kind::ColumnRef && resolve_combined_column(query.cols, key->qualifier, key->column, column).ok() &&
                query.exts[column].logical_type == sql::LogicalType::Native && query.table.columns[column].type != ColumnType::DOUBLE && query.table.columns[column].type != ColumnType::BLOB) {
                key_columns.push_back(column);
            }
        }
        groups.clear_unknown();
        for (const auto &[_, group] : groups.groups) {
            if (from_table || !group.unknown || each.size() > 16U) continue;
            auto &filters = each.emplace_back(wanted);
            for (const auto column : key_columns) {
                const auto k = static_cast<std::size_t>(std::find_if(query.keys.begin(), query.keys.end(), [&](const auto &key) {
                    std::size_t other = 0;
                    return key->kind == Expr::Kind::ColumnRef && resolve_combined_column(query.cols, key->qualifier, key->column, other).ok() && other == column;
                }) - query.keys.begin());
                if (!is_null_val(group.key[k])) filters.push_back({column, BinaryOp::Eq, group.key[k]});
            }
        }
        bool by_index = !from_table && !each.empty() && each.size() <= 16U;
        for (const auto &filters : each) {
            if (!by_index || columnar) break;
            sql_access_path::Path path;
            status = sql_access_path::choose(*store_, tx, query.table, query.meta, filters, path);
            if (!status.ok()) return status;
            by_index = !path.name.empty();
        }
        if (!by_index || (columnar && each.size() != 1U)) each = {wanted};
        for (std::size_t g = 0; g < each.size() && status.ok(); ++g) {
            // A group that was already read must not get its rows again.
            std::string used;
            status = read_stored_rows(*store_, *catalog_, tx, query.table, query.meta, columnar, each[g], [&](std::string &&, Row &&cells, bool &) {
                if (each.size() > 1U) {
                    const auto passes = [&](const auto &filter) { return filter(cells[filter.column]); };
                    if (!std::all_of(each[g].begin(), each[g].end(), passes)) return Status::Ok();
                    if (std::any_of(each.begin(), each.begin() + static_cast<std::ptrdiff_t>(g), [&](const auto &filters) { return std::all_of(filters.begin(), filters.end(), passes); })) return Status::Ok();
                }
                return groups.add(cells, true, true, from_table);
            }, &used);
            if (!used.empty()) SqlAccess::note_use(*this, object_usage::index_key(query.table.name, used));
        }
        if (!status.ok()) return status;
        groups.all_known();
    }
    status = groups.open_only();
    if (!status.ok()) return status;

    if (from_table) {
        // Groups that are not there any more
        std::vector<std::string> gone;
        bool done = false;
        for (const auto &prefix : {streams::groups_of(view->number), "__row/" + std::to_string(target.table_id) + "/r/"}) {
            if (status.ok()) status = sql_storage::visit_prefix(*store_, tx, prefix, done, [&](MvccRow &&entry, bool &) {
                auto id = entry.key.substr(prefix.size());
                if (!groups.groups.contains(id)) gone.push_back(std::move(id));
                return Status::Ok();
            });
        }
        for (const auto &id : gone) {
            if (status.ok()) status = store_->del(tx, streams::groups_of(view->number) + id);
            if (status.ok()) status = replace_row_locked(tx, target, id, nullptr);
        }
    }
    const Row nothing(query.cols.size());
    for (const auto &[id, group] : groups.groups) {
        if (status.ok()) status = statement_limits.check();
        if (!status.ok()) return status;
        const auto key = streams::groups_of(view->number) + id;
        if (group.rows == 0 && !query.keys.empty()) {
            if (group.stored) status = store_->del(tx, key);
            if (status.ok()) status = replace_row_locked(tx, target, id, nullptr);
            continue;
        }
        status = store_->put(tx, key, ContinuousGroups::encode(group));
        std::unordered_map<const Expr *, Value> values;
        if (status.ok()) status = groups.values(group, values);
        const EvalScope scope{&query.cols, &nothing, nullptr, &values, nullptr};
        if (status.ok() && query.select.having_expr) {
            Value condition;
            status = eval_expr(qctx, scope, *query.select.having_expr, 0U, condition);
            if (status.ok() && !holds(condition)) {
                status = replace_row_locked(tx, target, id, nullptr);
                continue;
            }
        }
        Row row(target.columns.size());
        for (std::size_t c = 0; c < row.size() && status.ok(); ++c) {
            Value value;
            status = eval_expr(qctx, scope, *query.select.items[c].expr, 0U, value);
            if (status.ok()) status = coerce_cell(target.columns[c], target_exts[c], value, row[c]);
        }
        if (status.ok()) status = replace_row_locked(tx, target, id, &row);
    }
    return status;
}

namespace {

// The caller would store the mask, not the value it hides.
bool reads_masked(const Expr *expr, const std::vector<CombinedCol> &cols, const RowSecurity &security) {
    if (!expr || security.masks.empty()) return false;
    if (expr->kind == Expr::Kind::ColumnRef) {
        std::size_t column = 0;
        return resolve_combined_column(cols, expr->qualifier, expr->column, column).ok() && security.masked(column);
    }
    const auto reads = [&](const std::shared_ptr<Expr> &part) { return reads_masked(part.get(), cols, security); };
    return reads(expr->lhs) || reads(expr->rhs) || reads(expr->third) || std::any_of(expr->args.begin(), expr->args.end(), reads) ||
           std::any_of(expr->when_clauses.begin(), expr->when_clauses.end(), [&](const auto &branch) { return reads(branch.when_expr) || reads(branch.then_expr); });
}

// The ID of a changed row, which has its partition and its key
template <typename Change>
Status place_changed_row(const sql_partitions::Partitioning &partitions, std::optional<std::size_t> pk, Change &change) {
    const bool new_key = pk && change.after[*pk] != change.before[*pk];
    const auto status = partitions.place(change.before, change.after, change.rid, change.new_rid);
    if (status.ok()) change.new_rid += new_key ? sql_storage::key_suffix(change.after[*pk]) : change.rid.substr(change.new_rid.size());
    return status;
}

} // namespace

Status Database::execute_expr_mutation_locked(MvccTransaction &tx,
                                              const sql::Statement &statement,
                                              QueryResult &out,
                                              std::size_t result_budget,
                                              std::string_view caller_user,
                                              bool caller_is_admin) {
    const bool is_update = std::holds_alternative<sql::Update>(statement);
    const sql::Name &tname = is_update ? std::get<sql::Update>(statement).table : std::get<sql::Delete>(statement).table;
    const auto &where_expr = is_update ? std::get<sql::Update>(statement).where_expr : std::get<sql::Delete>(statement).where_expr;
    const std::optional<std::size_t> limit = is_update ? std::nullopt : std::get<sql::Delete>(statement).limit;

    if (limit == 0U) { out = {}; return Status::Ok(); }

    TableSchema table;
    auto status = catalog_->get_table(tx, tname.text, &table);
    if (!status.ok()) return status;
    TableStorageKind kind = TableStorageKind::Row;
    status = get_table_storage_kind_locked(tx, table.name, kind);
    if (!status.ok()) return status;

    sql_meta::TableExtendedMeta tmeta;
    status = sql_meta::load_table_meta(*store_, tx, table.name, tmeta);
    if (!status.ok()) return status;

    std::vector<CombinedCol> cols;
    cols.reserve(table.columns.size());
    const auto exts = columns_of(table, tmeta);
    for (std::size_t i = 0; i < table.columns.size(); ++i) {
        sql::ColumnExtDef ext = i < exts.size() ? exts[i] : sql::ColumnExtDef{};
        cols.push_back({table.name.substr(table.name.find('.') + 1U), table.name, table.columns[i], std::move(ext)});
    }

    CteEnv variables; // Of a script
    for (const auto &variable : is_update ? std::get<sql::Update>(statement).tables : std::get<sql::Delete>(statement).tables) {
        TableSource source;
        status = variable_source(variable, source);
        if (!status.ok()) return status;
        variables[variable.name.text] = std::make_shared<const TableSource>(std::move(source));
    }
    SubqueryCache subqueries; // All of them run before the first change.
    QueryContext qctx{
        *this, *store_, *catalog_, tx, caller_user, caller_is_admin, result_budget, variables,
        [&](std::string_view tn, TableStorageKind &okind) -> Status {
            return get_table_storage_kind_locked(tx, tn, okind);
        },
        [&](std::string_view fn_name, const std::vector<Value> &fargs, QueryResult &fn_out) -> Status {
            if (!caller_is_admin) {
                auto st = authorize_routine_execute_locked(tx, caller_user, sql::RoutineKind::Function, fn_name);
                if (!st.ok()) return st;
            }
            return call_routine_as(tx, sql::RoutineKind::Function, fn_name, fargs,
                                   caller_user, caller_is_admin, 0U, fn_out, result_budget);
        }, &subqueries};
    qctx.type_of_call = [&](const Expr &call) { return type_of_call_locked(tx, call); };

    std::vector<std::size_t> targets;
    if (is_update) {
        for (const auto &a : std::get<sql::Update>(statement).assignments) {
            status = resolve_combined_column(cols, std::nullopt, a.column, targets.emplace_back());
            if (!status.ok()) return status;
        }
    }

    RowSecurity security;
    status = load_row_security(qctx, table, security);
    if (!status.ok()) return status;
    if (is_update) {
        for (const auto &assignment : std::get<sql::Update>(statement).assignments) {
            if (reads_masked(assignment.expr.get(), cols, security)) return error(UGARIT_ERR_PERMISSION_DENIED, "UPDATE cannot copy from a masked column");
        }
    }

    sql_partitions::Partitioning partitions;
    status = sql_partitions::load(*store_, tx, table, partitions);
    if (!status.ok()) return status;

    // Read everything first: no expression sees a row this statement changed.
    const auto primary = std::find_if(table.columns.begin(), table.columns.end(),
                                      [](const auto &col) { return col.primary_key; });
    const auto pk = static_cast<std::size_t>(primary - table.columns.begin());
    std::vector<RowChange> changes;
    const auto visit = [&](std::string rid, std::vector<Value> cells) -> Status {
        if (security.filters()) {
            bool visible = false;
            const auto st = row_visible(qctx, security, cols, cells, 0U, visible);
            if (!st.ok() || !visible) return st;
        }
        std::vector<Value> shown = cells;
        security.mask(shown);
        EvalScope sc{&cols, &shown, nullptr, nullptr, nullptr};
        if (where_expr) {
            Value cond;
            auto st = eval_expr(qctx, sc, *where_expr, 0U, cond);
            if (!st.ok()) return st;
            bool b = false;
            if (is_null_val(cond) || !to_bool(cond, b).ok() || !b) return Status::Ok();
        }
        RowChange change{rid, rid, cells, {}};
        if (is_update) {
            const auto &assignments = std::get<sql::Update>(statement).assignments;
            change.after = cells;
            for (std::size_t i = 0; i < targets.size(); ++i) {
                Value value = assignments[i].value.value;
                if (assignments[i].expr) {
                    auto st = eval_expr(qctx, sc, *assignments[i].expr, 0U, value);
                    if (!st.ok()) return st;
                }
                const auto column = targets[i];
                const auto &literal = assignments[i].expr && assignments[i].expr->kind == Expr::Kind::Literal ? assignments[i].expr->literal : assignments[i].value;
                if (literal.rounded && cols[column].ext_def.logical_type == sql::LogicalType::Decimal) {
                    return error(UGARIT_ERR_INVALID_ARG, "A number with more than 15 digits for column " + table.columns[column].name + " must be in quotes");
                }
                auto st = coerce_cell(table.columns[column], cols[column].ext_def, value, change.after[column]);
                if (!st.ok()) return st;
            }
            if (security.filters()) {
                bool visible = false;
                const auto st = row_visible(qctx, security, cols, change.after, 0U, visible);
                if (!st.ok()) return st;
                if (!visible) {
                    return error(UGARIT_ERR_PERMISSION_DENIED, "A row policy on " + table.name + " refuses the new row");
                }
            }
            const auto st = place_changed_row(partitions, primary == table.columns.end() ? std::nullopt : std::optional(pk), change);
            if (!st.ok()) return st;
        }
        changes.push_back(std::move(change));
        return statement_limits.charge(row_bytes(changes.back().before) + row_bytes(changes.back().after));
    };

    const bool columnar = kind == TableStorageKind::Column;
    std::vector<sql_access_path::Comparison> wanted;
    if (security.masks.empty()) { // WHERE sees the masks and not the values.
        Select conditions;
        conditions.table = tname;
        conditions.where_expr = where_expr;
        wanted = sql_access_path::comparisons(conditions, tname.text, table, exts);
    }
    std::string used;
    status = read_stored_rows(*store_, *catalog_, tx, table, tmeta, columnar, wanted, [&](std::string &&rid, std::vector<Value> &&cells, bool &done) {
        const auto st = visit(std::move(rid), std::move(cells));
        done = limit && changes.size() == *limit;
        return st;
    }, &used);
    if (!used.empty()) SqlAccess::note_use(*this, object_usage::index_key(table.name, used));
    if (!status.ok()) return status;
    out = QueryResult{{}, {}, 0U};
    return change_rows_locked(tx, table, kind, changes, is_update, targets, false, caller_user, caller_is_admin, out.affected_rows);
}

Status Database::change_rows_locked(MvccTransaction &tx, const TableSchema &table, TableStorageKind kind, std::vector<RowChange> &changes, bool is_update,
                                    const std::vector<std::size_t> &targets, bool may_be_gone, std::string_view caller_user, bool caller_is_admin,
                                    std::size_t &affected) {
    if (changes.empty()) return Status::Ok();
    sql_meta::TableExtendedMeta tmeta;
    auto status = sql_meta::load_table_meta(*store_, tx, table.name, tmeta);
    if (!status.ok()) return status;
    sql_partitions::Partitioning partitions;
    status = sql_partitions::load(*store_, tx, table, partitions);
    if (!status.ok()) return status;
    const auto primary = std::find_if(table.columns.begin(), table.columns.end(),
                                      [](const auto &col) { return col.primary_key; });
    const bool columnar = kind == TableStorageKind::Column;
    ColumnStore col_store(*store_, *catalog_);
    const std::string row_pfx = "__row/" + std::to_string(table.table_id) + "/r/";

    for (auto change = changes.begin(); may_be_gone && change != changes.end();) {
        bool found = false;
        status = row_exists_locked(tx, table, change->rid, columnar, found);
        if (!status.ok()) return status;
        change = found ? std::next(change) : changes.erase(change);
    }

    std::vector<sql_storage::IndexedColumn> indexes;
    if (!columnar) {
        status = sql_storage::load_write_indexes(*store_, tx, table, indexes);
        if (!status.ok()) return status;
    }
    std::unordered_set<std::string> referenced;
    status = fk_referenced_columns_locked(tx, table.name, referenced);
    if (!status.ok()) return status;
    std::vector<MvccRow> triggers;
    status = store_->scan_prefix_page(tx, sql_meta::trigger_prefix(table.name), {}, 1U, &triggers);
    if (!status.ok()) return status;

    // Rows that change a unique value go through each step together, so that one
    // can take the value another gives up. Otherwise triggers see the changes
    // one row at a time.
    std::unordered_set<std::string> unique_columns(tmeta.composite_pk.begin(), tmeta.composite_pk.end());
    if (primary != table.columns.end()) unique_columns.insert(primary->name);
    for (const auto &index : table.indexes) {
        if (index.unique) unique_columns.insert(index.column_names.begin(), index.column_names.end());
    }
    for (const auto &index : tmeta.composite_indexes) {
        if (index.unique) unique_columns.insert(index.columns.begin(), index.columns.end());
    }
    const bool moves_unique = std::any_of(targets.begin(), targets.end(), [&](std::size_t column) {
        return unique_columns.contains(table.columns[column].name);
    });
    const bool together = is_update ? moves_unique || triggers.empty() : triggers.empty() && referenced.empty();
    const std::size_t step = together ? changes.size() : 1U;

    const auto fire = [&](sql::TriggerTiming timing, RowChange &change) {
        if (triggers.empty()) return Status::Ok();
        return fire_triggers_locked(tx, table.name, timing,
                                    is_update ? sql::TriggerEvent::Update : sql::TriggerEvent::Delete, table,
                                    &change.before, is_update ? &change.after : nullptr,
                                    caller_user, caller_is_admin, 0U, is_update && timing == sql::TriggerTiming::Before ? &change.after : nullptr);
    };
    const auto same_entry = [&](const RowChange &change, std::size_t column) {
        return is_update && change.rid == change.new_rid && change.before[column] == change.after[column];
    };
    const auto index_key = [&](const sql_storage::IndexedColumn &index, const Value &value, const std::string &rid) {
        const std::string row_key = row_pfx + rid;
        return framework::Catalog::encode_index_key(table.table_id, index.physical_name, sql_storage::key_suffix(value),
                                                    index.index.unique ? std::string_view{} : std::string_view(row_key));
    };
    const auto erase_row = [&](const RowChange &change) -> Status {
        for (const auto &index : indexes) {
            const auto &value = change.before[index.column];
            if (is_null_val(value) || same_entry(change, index.column)) continue;
            auto st = store_->del(tx, index_key(index, value, change.rid));
            if (!st.ok()) return st;
        }
        if (is_update && change.rid == change.new_rid) return Status::Ok();
        if (partitions.keyed()) {
            auto st = partitions.erase_key(*store_, tx, change.rid);
            if (!st.ok()) return st;
        }
        return store_->del(tx, row_pfx + change.rid);
    };
    const auto store_row = [&](const RowChange &change) -> Status {
        const std::string row_key = row_pfx + change.new_rid;
        bool found = false;
        Bytes existing;
        if (change.rid != change.new_rid) {
            auto st = store_->get(tx, row_key, &found, &existing);
            if (!st.ok()) return st;
            if (found) return error(UGARIT_ERR_ALREADY_EXISTS, "Duplicate row key in " + table.name);
            if (partitions.keyed()) st = partitions.add_key(*store_, tx, change.new_rid);
            if (!st.ok()) return st;
        }
        auto st = store_->put(tx, row_key, encode_row_record(change.after));
        if (!st.ok()) return st;
        for (const auto &index : indexes) {
            const auto &value = change.after[index.column];
            if (is_null_val(value) || same_entry(change, index.column)) continue;
            const auto key = index_key(index, value, change.new_rid);
            if (index.index.unique) {
                st = store_->get(tx, key, &found, &existing);
                if (!st.ok()) return st;
                if (found) {
                    return error(UGARIT_ERR_ALREADY_EXISTS, "Duplicate value for unique index " + index.index.name);
                }
            }
            st = store_->put(tx, key, Bytes(row_key.begin(), row_key.end()));
            if (!st.ok()) return st;
        }
        return Status::Ok();
    };

    streams::Recorder recorder(*store_, tx);
    status = recorder.open(table.name);
    if (!status.ok()) return status;
    const auto apply = [&](std::span<RowChange> group) -> Status {
        if (!is_update && !referenced.empty()) {
            // An earlier row of this statement may have deleted this one by CASCADE.
            bool found = false;
            auto st = row_exists_locked(tx, table, group.front().rid, columnar, found);
            if (!st.ok() || !found) return st;
        }
        for (auto &change : group) {
            Status st = Status::Ok();
            if (is_update) {
                st = check_write_constraints_locked(tx, table, change.after);
                if (!st.ok()) return st;
            }
            st = fire(sql::TriggerTiming::Before, change);
            if (!st.ok()) return st;
            if (is_update && !triggers.empty()) { // A trigger can have changed the key.
                st = place_changed_row(partitions, primary == table.columns.end() ? std::nullopt : std::optional(static_cast<std::size_t>(primary - table.columns.begin())), change);
                if (!st.ok()) return st;
            }
            if (!referenced.empty()) {
                st = enforce_parent_fk_locked(tx, table, change.rid, change.before,
                                              is_update ? &change.after : nullptr, caller_user, caller_is_admin, 0U);
                if (!st.ok()) return st;
            }
        }
        for (const auto &change : group) {
            auto st = update_composite_indexes_locked(tx, table, change.rid, &change.before, nullptr,
                                                      is_update && change.rid == change.new_rid ? &change.after : nullptr);
            if (!st.ok()) return st;
            if (columnar) continue;
            st = erase_row(change);
            if (!st.ok()) return st;
            ++affected;
        }
        if (columnar) {
            std::size_t count = 0;
            Status st = Status::Ok();
            if (is_update) {
                std::vector<std::pair<std::string, std::vector<Value>>> updates;
                updates.reserve(group.size());
                for (const auto &change : group) updates.emplace_back(change.rid, change.after);
                st = col_store.update_rows_by_id(tx, table, updates, count);
            } else {
                std::vector<std::string> row_ids;
                for (const auto &change : group) row_ids.push_back(change.rid);
                st = col_store.delete_row_ids(tx, table, row_ids, count);
            }
            if (!st.ok()) return st;
            affected += count;
        }
        for (const auto &change : group) {
            if (!is_update) break;
            if (!columnar) {
                auto st = store_row(change);
                if (!st.ok()) return st;
            }
            auto st = update_composite_indexes_locked(tx, table, change.new_rid, nullptr, &change.after,
                                                      change.rid == change.new_rid ? &change.before : nullptr);
            if (!st.ok()) return st;
        }
        for (const auto &change : group) {
            auto st = recorder.add(table, &change.before, is_update ? &change.after : nullptr);
            if (st.ok()) st = note_changed(table.name, is_update ? sql::TriggerEvent::Update : sql::TriggerEvent::Delete, &change.before, is_update ? &change.after : nullptr);
            if (!st.ok()) return st;
        }
        for (auto &change : group) {
            if (is_update) {
                auto st = check_foreign_keys_locked(tx, table, change.after);
                if (!st.ok()) return st;
            }
            auto st = fire(sql::TriggerTiming::After, change);
            if (!st.ok()) return st;
        }
        return Status::Ok();
    };

    status = sql_storage::guard_table(*store_, tx, table);
    for (std::size_t next = 0; status.ok() && next < changes.size(); next += step) {
        status = apply(std::span(changes).subspan(next, step));
    }
    if (!status.ok()) discard_locked(tx);
    return status;
}

// INSERT ... ON CONFLICT is a MERGE whose condition is a key of the table. Everything is read and
// calculated first: no expression sees a row that this statement changes. Then rows are deleted,
// changed and added with the code of DELETE, UPDATE and INSERT.
Status Database::execute_merge_locked(MvccTransaction &tx, const sql::Statement &statement, QueryResult &out, std::string_view caller_user, bool caller_is_admin) {
    using Action = sql::MergeAction;
    const auto *merge = std::get_if<sql::Merge>(&statement);
    const auto *insert = std::get_if<sql::Insert>(&statement);
    const auto *conflict = insert ? insert->on_conflict.get() : nullptr;
    const std::string what = merge ? "MERGE" : "ON CONFLICT";
    const sql::Name &tname = merge ? merge->table : insert->table;

    TableSchema table;
    auto status = catalog_->get_table(tx, tname.text, &table);
    TableStorageKind kind = TableStorageKind::Row;
    if (status.ok()) status = get_table_storage_kind_locked(tx, table.name, kind);
    sql_meta::TableExtendedMeta meta;
    if (status.ok()) status = sql_meta::load_table_meta(*store_, tx, table.name, meta);
    sql_partitions::Partitioning partitions;
    if (status.ok()) status = sql_partitions::load(*store_, tx, table, partitions);
    if (!status.ok()) return status;
    const bool columnar = kind == TableStorageKind::Column;
    const std::size_t width = table.columns.size();
    auto exts = columns_of(table, meta);
    exts.resize(width);

    // The new rows
    std::vector<Row> source;
    std::vector<ColumnDef> source_columns;
    std::vector<sql::ColumnExtDef> source_exts;
    std::vector<std::size_t> given; // Of ON CONFLICT: the columns of the table that the new rows have
    const auto *query = merge ? merge->source.get() : insert->select_source.get();
    if (query) {
        QueryResult read;
        status = execute_analytics_select_locked(tx, *query, read, std::numeric_limits<std::size_t>::max(), caller_user, caller_is_admin, &source_exts);
        if (!status.ok()) return status;
        source_columns = std::move(read.columns);
        source = std::move(read.rows);
    }
    source_exts.resize(source_columns.size());
    if (insert) {
        for (const auto &name : insert->columns) {
            const auto column = std::find_if(table.columns.begin(), table.columns.end(), [&](const auto &one) { return one.name == name.text; });
            if (column == table.columns.end()) return error(UGARIT_ERR_NOT_FOUND, "Unknown column " + name.text);
            given.push_back(static_cast<std::size_t>(column - table.columns.begin()));
            if (std::count(given.begin(), given.end(), given.back()) > 1) return error(UGARIT_ERR_INVALID_ARG, "Duplicate INSERT column " + name.text);
        }
        if (insert->columns.empty()) {
            given.resize(width);
            std::iota(given.begin(), given.end(), std::size_t{0});
        }
        for (const auto &literals : insert->rows) {
            auto &row = source.emplace_back();
            for (std::size_t i = 0; i < literals.size(); ++i) {
                if (i < given.size()) {
                    const auto &column = table.columns[given[i]];
                    if (literals[i].rounded && exts[given[i]].logical_type == sql::LogicalType::Decimal) {
                        return error(UGARIT_ERR_INVALID_ARG, "A number with more than 15 digits for column " + column.name + " must be in quotes");
                    }
                    if (literals[i].binary && column.type != ColumnType::BLOB) return error(UGARIT_ERR_INVALID_ARG, "Literal type does not match column " + column.name);
                }
                row.push_back(literals[i].value);
            }
        }
        const auto wrong = [&](const Row &row) { return row.size() != given.size(); };
        if ((query && source_columns.size() != given.size()) || std::any_of(source.begin(), source.end(), wrong)) {
            return error(UGARIT_ERR_INVALID_ARG, "INSERT value count does not match the target columns");
        }
    }

    const auto bare_name = table.name.substr(table.name.find('.') + 1U);
    const auto target_name = merge && merge->alias ? merge->alias->text : bare_name;
    const std::string source_name = merge ? merge->source_name : "excluded";
    if (target_name == source_name) return error(UGARIT_ERR_INVALID_ARG, what + " needs different names for the table and the new rows: " + target_name);
    std::vector<CombinedCol> target_cols, new_cols;
    for (std::size_t c = 0; c < width; ++c) target_cols.push_back({target_name, table.name, table.columns[c], exts[c]});
    if (merge) {
        for (std::size_t c = 0; c < source_columns.size(); ++c) new_cols.push_back({source_name, source_name, source_columns[c], source_exts[c]});
    } else {
        for (std::size_t c = 0; c < width; ++c) new_cols.push_back({source_name, source_name, table.columns[c], exts[c]});
    }
    auto both_cols = target_cols;
    both_cols.insert(both_cols.end(), new_cols.begin(), new_cols.end());

    CteEnv empty_ctes;
    SubqueryCache subqueries;
    QueryContext qctx{
        *this, *store_, *catalog_, tx, caller_user, caller_is_admin, std::numeric_limits<std::size_t>::max(), empty_ctes,
        [&](std::string_view name, TableStorageKind &found) { return get_table_storage_kind_locked(tx, name, found); },
        [&](std::string_view name, const std::vector<Value> &args, QueryResult &result) -> Status {
            if (!caller_is_admin) {
                const auto st = authorize_routine_execute_locked(tx, caller_user, sql::RoutineKind::Function, name);
                if (!st.ok()) return st;
            }
            return call_routine_as(tx, sql::RoutineKind::Function, name, args, caller_user, caller_is_admin, 0U, result, std::numeric_limits<std::size_t>::max());
        }, &subqueries};
    qctx.type_of_call = [&](const Expr &call) { return type_of_call_locked(tx, call); };
    RowSecurity security;
    status = load_row_security(qctx, table, security);
    if (!status.ok()) return status;

    // What happens with a row that is there, and with a new one
    std::vector<sql::MergeWhen> whens;
    if (merge) {
        whens = merge->whens;
    } else {
        whens.push_back({true, conflict->where, conflict->update ? Action::Update : Action::Nothing, conflict->assignments, {}, {}});
    }
    std::vector<std::vector<std::size_t>> assigned(whens.size()); // The columns that each one sets
    std::vector<std::size_t> changed; // By any WHEN
    for (std::size_t w = 0; w < whens.size(); ++w) {
        const auto &when = whens[w];
        const auto add = [&](const sql::Name &name) -> Status {
            std::size_t column = 0;
            const auto st = resolve_combined_column(target_cols, std::nullopt, name, column);
            if (!st.ok()) return st;
            auto &columns = assigned[w];
            if (std::find(columns.begin(), columns.end(), column) != columns.end()) return error(UGARIT_ERR_INVALID_ARG, what + " sets the column " + name.text + " twice");
            columns.push_back(column);
            return st;
        };
        for (const auto &assignment : when.assignments) {
            status = add(assignment.column);
            if (!status.ok()) return status;
            changed.push_back(assigned[w].back());
            if (reads_masked(assignment.expr.get(), both_cols, security)) return error(UGARIT_ERR_PERMISSION_DENIED, what + " cannot copy from a masked column");
        }
        for (const auto &name : when.columns) {
            status = add(name);
            if (!status.ok()) return status;
        }
        if (when.action == Action::Insert) {
            if (when.columns.empty()) {
                assigned[w].resize(width);
                std::iota(assigned[w].begin(), assigned[w].end(), std::size_t{0});
            }
            if (assigned[w].size() != when.values.size()) return error(UGARIT_ERR_INVALID_ARG, "INSERT value count does not match the target columns");
        }
    }

    const auto holds_for = [&](const std::vector<CombinedCol> &cols, const Row &row, const std::shared_ptr<Expr> &condition, bool &yes) -> Status {
        yes = true;
        if (!condition) return Status::Ok();
        const EvalScope scope{&cols, &row, nullptr, nullptr, nullptr};
        Value value;
        const auto st = eval_expr(qctx, scope, *condition, 0U, value);
        yes = false;
        return !st.ok() || is_null_val(value) ? st : to_bool(value, yes);
    };
    const auto calculate = [&](const std::vector<CombinedCol> &cols, const Row &row, const Expr &expr, std::size_t column, Value &result) -> Status {
        const EvalScope scope{&cols, &row, nullptr, nullptr, nullptr};
        Value value;
        const auto st = eval_expr(qctx, scope, expr, 0U, value);
        if (!st.ok()) return st;
        if (expr.kind == Expr::Kind::Literal && expr.literal.rounded && exts[column].logical_type == sql::LogicalType::Decimal) {
            return error(UGARIT_ERR_INVALID_ARG, "A number with more than 15 digits for column " + table.columns[column].name + " must be in quotes");
        }
        return coerce_cell(table.columns[column], exts[column], value, result);
    };
    // A row with the defaults of the columns that it does not get
    const auto new_row = [&](const std::vector<std::size_t> &columns, const std::function<Status(std::size_t place, Value &value)> &value_of, Row &row) -> Status {
        row.assign(width, Value{});
        std::vector<bool> has(width);
        for (std::size_t i = 0; i < columns.size(); ++i) {
            has[columns[i]] = true;
            const auto st = value_of(i, row[columns[i]]);
            if (!st.ok()) return st;
        }
        for (std::size_t c = 0; c < width; ++c) {
            if (has[c]) continue;
            const auto st = coerce_cell(table.columns[c], exts[c], exts[c].default_value ? exts[c].default_value->value : Value{}, row[c]);
            if (!st.ok()) return st;
        }
        return Status::Ok();
    };

    std::vector<Row> inserts;
    std::vector<RowChange> updates, deletes;
    std::unordered_set<std::string> touched;
    // The first WHEN that fits a row that is there
    const auto change = [&](std::string rid, Row cells, const Row &shown, const Row &fresh) -> Status {
        auto both = shown;
        both.insert(both.end(), fresh.begin(), fresh.end());
        for (std::size_t w = 0; w < whens.size(); ++w) {
            const auto &when = whens[w];
            if (!when.matched) continue;
            bool yes = false;
            auto st = holds_for(both_cols, both, when.condition, yes);
            if (!st.ok()) return st;
            if (!yes) continue;
            if (when.action == Action::Nothing) return Status::Ok();
            if (!touched.insert(rid).second) {
                return error(UGARIT_ERR_INVALID_ARG, what + " cannot change a row of " + table.name + " twice. Two of the new rows fit the same one");
            }
            RowChange one{rid, rid, std::move(cells), {}};
            if (when.action == Action::Delete) {
                deletes.push_back(std::move(one));
                return statement_limits.charge(row_bytes(deletes.back().before));
            }
            one.after = one.before;
            for (std::size_t i = 0; i < when.assignments.size() && st.ok(); ++i) {
                st = calculate(both_cols, both, *when.assignments[i].expr, assigned[w][i], one.after[assigned[w][i]]);
            }
            if (st.ok() && security.filters()) {
                bool visible = false;
                st = row_visible(qctx, security, target_cols, one.after, 0U, visible);
                if (st.ok() && !visible) st = error(UGARIT_ERR_PERMISSION_DENIED, "A row policy on " + table.name + " refuses the new row");
            }
            if (!st.ok()) return st;
            const auto primary = std::find_if(table.columns.begin(), table.columns.end(), [](const auto &column) { return column.primary_key; });
            st = place_changed_row(partitions, primary == table.columns.end() ? std::nullopt : std::optional(static_cast<std::size_t>(primary - table.columns.begin())), one);
            updates.push_back(std::move(one));
            return st.ok() ? statement_limits.charge(row_bytes(updates.back().before) + row_bytes(updates.back().after)) : st;
        }
        return Status::Ok();
    };

    using Stored = std::pair<std::string, Row>;
    // Few rows are looked up one by one, and many with one reading of the table.
    constexpr std::size_t few = 64;
    // Whether an index of a row table has the rows with these values. DOUBLE is left out,
    // because 0.0 and -0.0 are equal but have two keys.
    const auto indexed = [&](const std::vector<std::size_t> &columns, bool &yes) -> Status {
        yes = false;
        std::vector<sql_access_path::Comparison> wanted;
        for (const auto column : columns) {
            if (table.columns[column].type == ColumnType::DOUBLE) return Status::Ok();
            wanted.push_back({column, BinaryOp::Eq, table.columns[column].type == ColumnType::INT64 ? Value{std::int64_t{0}} : Value{std::string{}}});
        }
        if (columnar || wanted.empty()) return Status::Ok();
        sql_access_path::Path path;
        const auto st = sql_access_path::choose(*store_, tx, table, meta, wanted, path);
        yes = !path.name.empty();
        return st;
    };

    if (insert) {
        // The keys that a new row can hit
        std::vector<std::vector<std::size_t>> keys;
        const auto add_key = [&](const std::vector<std::string> &names) {
            std::vector<std::size_t> key;
            for (const auto &name : names) {
                for (std::size_t c = 0; c < width; ++c) if (table.columns[c].name == name) key.push_back(c);
            }
            if (!key.empty()) keys.push_back(std::move(key));
        };
        for (const auto &column : table.columns) if (column.primary_key) add_key({column.name});
        add_key(meta.composite_pk);
        for (const auto &index : table.indexes) if (index.unique) add_key(index.column_names);
        for (const auto &index : meta.composite_indexes) if (index.unique) add_key(index.columns);
        if (!conflict->columns.empty()) {
            std::vector<std::size_t> named;
            for (const auto &name : conflict->columns) {
                status = resolve_combined_column(target_cols, std::nullopt, name, named.emplace_back());
                if (!status.ok()) return status;
            }
            std::sort(named.begin(), named.end());
            const auto found = std::find_if(keys.begin(), keys.end(), [&](auto key) {
                std::sort(key.begin(), key.end());
                return key == named;
            });
            if (found == keys.end()) return error(UGARIT_ERR_INVALID_ARG, "ON CONFLICT needs the columns of a primary key or of a unique index of " + table.name);
            keys = {*found};
        }

        std::vector<Row> fresh(source.size());
        for (std::size_t n = 0; n < source.size(); ++n) {
            status = new_row(given, [&](std::size_t i, Value &value) {
                if (query && source_columns[i].type == ColumnType::BLOB && table.columns[given[i]].type != ColumnType::BLOB && !is_null_val(source[n][i])) {
                    return error(UGARIT_ERR_INVALID_ARG, "Literal type does not match column " + table.columns[given[i]].name);
                }
                return coerce_cell(table.columns[given[i]], exts[given[i]], source[n][i], value);
            }, fresh[n]);
            if (status.ok()) status = statement_limits.charge(row_bytes(fresh[n]));
            if (!status.ok()) return status;
            source[n].clear();
        }
        // A key with a NULL never hits another one.
        const auto key_of = [](const std::vector<std::size_t> &key, const Row &row) {
            std::optional<Row> values(std::in_place);
            for (const auto column : key) {
                if (is_null_val(row[column])) return std::optional<Row>{};
                values->push_back(row[column]);
            }
            return values;
        };
        std::vector<std::map<Row, std::optional<Stored>>> there(keys.size()); // By their key: what is in the table
        for (std::size_t k = 0; k < keys.size(); ++k) {
            for (const auto &row : fresh) {
                if (auto values = key_of(keys[k], row)) there[k].try_emplace(std::move(*values));
            }
            bool one_by_one = false;
            status = indexed(keys[k], one_by_one);
            if (!status.ok()) return status;
            if (one_by_one || there[k].size() <= few) {
                for (auto &[values, stored] : there[k]) {
                    std::vector<Stored> found;
                    status = find_rows_locked(tx, table, columnar, keys[k], values, found);
                    if (status.ok()) status = statement_limits.check();
                    if (!status.ok()) return status;
                    if (!found.empty()) stored = std::move(found.front());
                }
            } else {
                status = read_stored_rows(*store_, *catalog_, tx, table, meta, columnar, {}, [&](std::string &&rid, Row &&cells, bool &) {
                    const auto values = key_of(keys[k], cells);
                    const auto wanted = values ? there[k].find(*values) : there[k].end();
                    if (wanted == there[k].end()) return Status::Ok();
                    wanted->second.emplace(std::move(rid), std::move(cells));
                    return statement_limits.charge(row_bytes(wanted->second->second));
                });
                if (!status.ok()) return status;
            }
        }
        std::vector<std::set<Row>> added(keys.size());
        for (auto &row : fresh) {
            const Stored *stored = nullptr;
            bool again = false; // An earlier new row has the same key
            for (std::size_t k = 0; k < keys.size() && stored == nullptr && !again; ++k) {
                const auto values = key_of(keys[k], row);
                if (!values) continue;
                const auto &found = there[k].at(*values);
                if (found) stored = &*found;
                else again = added[k].contains(*values);
            }
            if (again && conflict->update) return error(UGARIT_ERR_INVALID_ARG, "ON CONFLICT cannot change a row of " + table.name + " twice. Two of the new rows have the same key");
            if (again) continue;
            if (stored != nullptr) {
                if (!conflict->update) continue;
                if (security.filters()) {
                    bool visible = false;
                    status = row_visible(qctx, security, target_cols, stored->second, 0U, visible);
                    if (status.ok() && !visible) status = error(UGARIT_ERR_PERMISSION_DENIED, "A row policy on " + table.name + " hides the row with this key");
                    if (!status.ok()) return status;
                }
                auto shown = stored->second;
                security.mask(shown);
                status = change(stored->first, stored->second, shown, row);
                if (!status.ok()) return status;
                continue;
            }
            for (std::size_t k = 0; k < keys.size(); ++k) {
                if (auto values = key_of(keys[k], row)) added[k].insert(std::move(*values));
            }
            inserts.push_back(std::move(row));
        }
    } else {
        // Equal columns of both sides find the pairs, and the whole condition decides.
        std::vector<std::size_t> left, right;
        const std::function<void(const Expr *)> equal = [&](const Expr *expr) {
            if (!expr || expr->kind != Expr::Kind::Binary) return;
            if (expr->binary_op == BinaryOp::And) {
                equal(expr->lhs.get());
                equal(expr->rhs.get());
            }
            if (expr->binary_op != BinaryOp::Eq || expr->lhs->kind != Expr::Kind::ColumnRef || expr->rhs->kind != Expr::Kind::ColumnRef) return;
            std::size_t a = 0, b = 0;
            if (!resolve_combined_column(both_cols, expr->lhs->qualifier, expr->lhs->column, a).ok() || !resolve_combined_column(both_cols, expr->rhs->qualifier, expr->rhs->column, b).ok()) return;
            if (a > b) std::swap(a, b);
            if (a >= width || b < width || security.masked(a)) return;
            // Other types can be equal although their values are stored in different ways.
            const auto &x = both_cols[a], &y = both_cols[b];
            const bool plain = x.ext_def.logical_type == sql::LogicalType::Native && y.ext_def.logical_type == sql::LogicalType::Native;
            const bool decimal = x.ext_def.logical_type == sql::LogicalType::Decimal && y.ext_def.logical_type == sql::LogicalType::Decimal && x.ext_def.scale == y.ext_def.scale;
            const bool date = x.ext_def.logical_type == sql::LogicalType::Date && y.ext_def.logical_type == sql::LogicalType::Date;
            if (x.def.type != y.def.type || x.def.type == ColumnType::DOUBLE || !(plain || decimal || date) || std::find(left.begin(), left.end(), a) != left.end()) return;
            left.push_back(a);
            right.push_back(b - width);
        };
        equal(merge->on.get());

        const auto values_of = [](const std::vector<std::size_t> &columns, const Row &row) {
            Row values;
            for (const auto column : columns) values.push_back(row[column]);
            return values;
        };
        const auto has_null = [](const Row &values) { return std::any_of(values.begin(), values.end(), [](const auto &value) { return is_null_val(value); }); };
        std::map<Row, std::vector<std::size_t>> by_key; // Without equal columns all are under one empty key
        for (std::size_t n = 0; n < source.size(); ++n) {
            auto values = values_of(right, source[n]);
            if (!has_null(values)) by_key[std::move(values)].push_back(n);
        }
        std::vector<bool> matched(source.size());
        const auto meet = [&](std::string &&rid, Row &&cells) -> Status {
            const auto rows = by_key.find(values_of(left, cells));
            if (rows == by_key.end()) return Status::Ok();
            if (security.filters()) {
                bool visible = false;
                const auto st = row_visible(qctx, security, target_cols, cells, 0U, visible);
                if (!st.ok() || !visible) return st;
            }
            auto shown = cells;
            security.mask(shown);
            for (const auto n : rows->second) {
                auto both = shown;
                both.insert(both.end(), source[n].begin(), source[n].end());
                bool yes = false;
                auto st = holds_for(both_cols, both, merge->on, yes);
                if (st.ok()) st = statement_limits.check();
                if (st.ok() && yes) {
                    matched[n] = true;
                    st = change(rid, cells, shown, source[n]);
                }
                if (!st.ok()) return st;
            }
            return Status::Ok();
        };
        bool one_by_one = false;
        status = indexed(left, one_by_one);
        if (!status.ok()) return status;
        if (source.empty()) {
        } else if (one_by_one || (!left.empty() && by_key.size() <= few)) {
            for (const auto &[values, rows] : by_key) {
                std::vector<Stored> found;
                status = find_rows_locked(tx, table, columnar, left, values, found);
                for (auto &[rid, cells] : found) if (status.ok()) status = meet(std::move(rid), std::move(cells));
                if (status.ok()) status = statement_limits.check();
                if (!status.ok()) return status;
            }
        } else {
            status = read_stored_rows(*store_, *catalog_, tx, table, meta, columnar, {}, [&](std::string &&rid, Row &&cells, bool &) { return meet(std::move(rid), std::move(cells)); });
            if (!status.ok()) return status;
        }
        for (std::size_t n = 0; n < source.size(); ++n) {
            if (matched[n]) continue;
            for (std::size_t w = 0; w < whens.size(); ++w) {
                const auto &when = whens[w];
                if (when.matched) continue;
                bool yes = false;
                status = holds_for(new_cols, source[n], when.condition, yes);
                if (!status.ok()) return status;
                if (!yes) continue;
                if (when.action != Action::Insert) break;
                Row row;
                status = new_row(assigned[w], [&](std::size_t i, Value &value) { return calculate(new_cols, source[n], *when.values[i], assigned[w][i], value); }, row);
                if (status.ok()) status = statement_limits.charge(row_bytes(row));
                if (!status.ok()) return status;
                inserts.push_back(std::move(row));
                break;
            }
        }
    }

    out = QueryResult{{}, {}, 0U};
    status = change_rows_locked(tx, table, kind, deletes, false, {}, false, caller_user, caller_is_admin, out.affected_rows);
    if (status.ok()) status = change_rows_locked(tx, table, kind, updates, true, changed, !deletes.empty(), caller_user, caller_is_admin, out.affected_rows);
    governance::RowCount::add(table.name, out.affected_rows);
    if (!status.ok() || inserts.empty()) return status;
    sql::Insert rest;
    rest.table = tname;
    for (auto &row : inserts) {
        auto &literals = rest.rows.emplace_back();
        for (std::size_t c = 0; c < width; ++c) literals.push_back({std::move(row[c]), tname.offset, table.columns[c].type == ColumnType::BLOB});
    }
    QueryResult inserted;
    status = execute_dml_locked(tx, sql::Statement{std::move(rest)}, inserted, std::numeric_limits<std::size_t>::max(), caller_user, caller_is_admin);
    out.affected_rows += inserted.affected_rows;
    return status;
}

} // namespace ugarit::dbms
