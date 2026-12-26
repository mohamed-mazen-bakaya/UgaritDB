#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/column_store.hpp"
#include "ugarit/dbms/sql_executor.hpp"
#include "ugarit/framework/cpu_features.h"
#include "checked_arithmetic.hpp"
#include "recursion_guard.hpp"
#include "row_set.hpp"
#include "sql_access.hpp"
#include "sql_dependencies.hpp"
#include "sql_indexes.hpp"
#include "sql_partitions.hpp"
#include "sql_planner.hpp"
#include "sql_storage_helpers.hpp"
#include "sql_table_meta.hpp"
#include "statement_context.hpp"
#include "text_functions.hpp"
#include "text_search.hpp"

#include <algorithm>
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
using Bytes = std::vector<std::uint8_t>;

constexpr std::array<std::uint8_t, 4> row_format{'U', 'G', 'R', 1};

Status error(ugarit_status_t code, std::string message) {
    return Status::Error(code, StatusDetail::NONE, std::move(message));
}

bool decode_row_value(const Bytes &bytes, std::size_t &pos, const ColumnDef &column, Value &out) {
    if (pos == bytes.size()) return false;
    const auto present = bytes[pos++];
    if (present == 0) {
        out = std::monostate{};
        return column.nullable && !column.primary_key;
    }
    if (present != 1) return false;
    switch (column.type) {
    case ColumnType::BOOL:
        if (pos == bytes.size() || bytes[pos] > 1) return false;
        out = bytes[pos++] != 0;
        return true;
    case ColumnType::INT64: {
        if (bytes.size() - pos < 8U) return false;
        std::uint64_t raw = 0;
        for (unsigned s = 0; s < 64; s += 8) raw |= static_cast<std::uint64_t>(bytes[pos++]) << s;
        out = std::bit_cast<std::int64_t>(raw);
        return true;
    }
    case ColumnType::DOUBLE: {
        if (bytes.size() - pos < 8U) return false;
        std::uint64_t raw = 0;
        for (unsigned s = 0; s < 64; s += 8) raw |= static_cast<std::uint64_t>(bytes[pos++]) << s;
        out = std::bit_cast<double>(raw);
        return true;
    }
    case ColumnType::TEXT:
    case ColumnType::BLOB: {
        if (bytes.size() - pos < 8U) return false;
        std::uint64_t len = 0;
        for (unsigned s = 0; s < 64; s += 8) len |= static_cast<std::uint64_t>(bytes[pos++]) << s;
        if (len > bytes.size() - pos) return false;
        out = std::string(reinterpret_cast<const char *>(bytes.data() + pos), static_cast<std::size_t>(len));
        pos += static_cast<std::size_t>(len);
        return true;
    }
    }
    return false;
}

bool decode_row_record(const Bytes &bytes, const TableSchema &table, std::vector<Value> &cells) {
    if (bytes.size() < row_format.size() || !std::equal(row_format.begin(), row_format.end(), bytes.begin())) {
        return false;
    }
    std::size_t pos = row_format.size();
    cells.assign(table.columns.size(), std::monostate{});
    for (std::size_t i = 0; i < table.columns.size(); ++i) {
        if (!decode_row_value(bytes, pos, table.columns[i], cells[i])) return false;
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

void append_utf8(std::string &out, std::uint32_t code) {
    const auto tail = [&](std::uint32_t shift) { out.push_back(static_cast<char>(0x80U | ((code >> shift) & 0x3FU))); };
    if (code < 0x80U) {
        out.push_back(static_cast<char>(code));
    } else if (code < 0x800U) {
        out.push_back(static_cast<char>(0xC0U | (code >> 6U)));
        tail(0U);
    } else if (code < 0x10000U) {
        out.push_back(static_cast<char>(0xE0U | (code >> 12U)));
        tail(6U);
        tail(0U);
    } else {
        out.push_back(static_cast<char>(0xF0U | (code >> 18U)));
        tail(12U);
        tail(6U);
        tail(0U);
    }
}

std::string json_quote(std::string_view text) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out = "\"";
    for (const char c : text) {
        const auto byte = static_cast<unsigned char>(c);
        if (c == '"' || c == '\\') {
            out += '\\';
            out += c;
        } else if (byte < 0x20U) {
            out += "\\u00";
            out += digits[byte >> 4U];
            out += digits[byte & 15U];
        } else {
            out += c;
        }
    }
    return out + '"';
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

Status to_int64(const Value &v, std::int64_t &out) {
    if (const auto *i = std::get_if<std::int64_t>(&v)) { out = *i; return Status::Ok(); }
    if (const auto *d = std::get_if<double>(&v)) {
        if (!std::isfinite(*d)) return error(UGARIT_ERR_INVALID_ARG, "Non-finite DOUBLE cannot cast to BIGINT");
        if (!checked_from_double(*d, out)) return error(UGARIT_ERR_INVALID_ARG, "DOUBLE value is outside BIGINT range");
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
    if (total < bigint_min || total > bigint_max) {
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

ColumnType infer_expr_type(const Expr *e, const std::vector<CombinedCol> &cols) {
    if (!e) return ColumnType::TEXT;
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
    case Expr::Kind::Case:
        if (!e->when_clauses.empty()) return infer_expr_type(e->when_clauses.front().then_expr.get(), cols);
        return ColumnType::TEXT;
    case Expr::Kind::WindowCall:
        if (e->func_name == "row_number" || e->func_name == "rank" || e->func_name == "dense_rank" ||
            e->func_name == "count") {
            return ColumnType::INT64;
        }
        if (e->func_name == "avg") return ColumnType::DOUBLE;
        if (!e->args.empty()) return infer_expr_type(e->args[0].get(), cols);
        return ColumnType::INT64;
    case Expr::Kind::FuncCall:
        if (e->func_name == "unhex") return ColumnType::BLOB;
        if (e->func_name == "text_match") return ColumnType::BOOL;
        if (e->func_name == "count" || e->func_name == "length" || e->func_name == "octet_length" || e->func_name == "char_length" ||
            e->func_name == "instr" || e->func_name == "strpos" || e->func_name == "ascii" ||
            e->func_name == "sign" || e->func_name == "unix_timestamp" || e->func_name == "epoch_seconds") {
            return ColumnType::INT64;
        }
        if (e->func_name == "avg" || e->func_name == "sqrt" || e->func_name == "power" ||
            e->func_name == "pow" || e->func_name == "ln" || e->func_name == "log10" ||
            e->func_name == "log" || e->func_name == "exp" || e->func_name == "pi" || e->func_name == "text_rank") {
            return ColumnType::DOUBLE;
        }
        if (e->func_name == "sum" || e->func_name == "min" || e->func_name == "max" ||
            e->func_name == "abs" || e->func_name == "coalesce" || e->func_name == "ifnull" ||
            e->func_name == "nvl" || e->func_name == "nullif" || e->func_name == "least" ||
            e->func_name == "greatest") {
            if (!e->args.empty()) return infer_expr_type(e->args[0].get(), cols);
            return ColumnType::INT64;
        }
        if (e->func_name == "round" || e->func_name == "floor" || e->func_name == "ceil" ||
            e->func_name == "ceiling" || e->func_name == "trunc" || e->func_name == "truncate") {
            if (!e->args.empty()) return infer_expr_type(e->args[0].get(), cols);
            return ColumnType::DOUBLE;
        }
        return ColumnType::TEXT;
    case Expr::Kind::ScalarSubquery:
        return ColumnType::TEXT;
    }
    return ColumnType::TEXT;
}

bool is_agg_name(std::string_view fn, AggregateFunc &out) {
    if (fn == "count") { out = AggregateFunc::Count; return true; }
    if (fn == "sum") { out = AggregateFunc::Sum; return true; }
    if (fn == "min") { out = AggregateFunc::Min; return true; }
    if (fn == "max") { out = AggregateFunc::Max; return true; }
    if (fn == "avg") { out = AggregateFunc::Avg; return true; }
    return false;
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
    case AggregateFunc::None: return item.column.text;
    case AggregateFunc::CountStar: return "count";
    case AggregateFunc::Count: return "count_" + item.column.text;
    case AggregateFunc::Sum: return "sum_" + item.column.text;
    case AggregateFunc::Min: return "min_" + item.column.text;
    case AggregateFunc::Max: return "max_" + item.column.text;
    case AggregateFunc::Avg: return "avg_" + item.column.text;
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
    MemoryHold held;
};
using SubqueryCache = std::unordered_map<const Select *, std::shared_ptr<const SubqueryResult>>;

// Changes when a function ran that can write or give another value each time.
thread_local std::uint64_t changing_calls = 0;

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
            out = text::to_hex(bytes);
        } else if (text::from_hex(bytes, result)) {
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
            if (*iv == bigint_min) return error(UGARIT_ERR_INVALID_ARG, "BIGINT overflow in ABS");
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
            if (!checked_mod(std::get<std::int64_t>(args[0]), b, remainder)) {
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
    if (fn == "unix_timestamp" || fn == "epoch_seconds") {
        out = static_cast<std::int64_t>(std::time(nullptr));
        return Status::Ok();
    }
    if (fn == "current_user") {
        out = std::string(qctx.caller_user.empty() ? "operator" : qctx.caller_user);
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
        struct JsonNode {
            enum Kind { Null, Bool, Int, Double, String, Array, Object } kind = Null;
            bool bval = false;
            std::int64_t ival = 0;
            double dval = 0.0;
            std::string sval;
            std::vector<JsonNode> arr;
            std::vector<std::pair<std::string, std::shared_ptr<JsonNode>>> obj;
        };
        auto parse_json = [](std::string_view src, JsonNode &root) -> bool {
            std::size_t pos = 0;
            auto skip_ws = [&]() {
                while (pos < src.size() && (src[pos] == ' ' || src[pos] == '\t' || src[pos] == '\n' || src[pos] == '\r')) ++pos;
            };
            auto parse_hex4 = [&](std::uint32_t &value) -> bool {
                if (src.size() - pos < 4U) return false;
                const auto rc = std::from_chars(src.data() + pos, src.data() + pos + 4, value, 16);
                pos += 4;
                return rc.ec == std::errc{} && rc.ptr == src.data() + pos;
            };
            auto parse_str = [&](std::string &out_s) -> bool {
                if (pos >= src.size() || src[pos] != '"') return false;
                ++pos;
                out_s.clear();
                while (pos < src.size()) {
                    char c = src[pos++];
                    if (c == '"') return true;
                    if (c == '\\') {
                        if (pos >= src.size()) return false;
                        char esc = src[pos++];
                        if (esc == '"' || esc == '\\' || esc == '/') out_s.push_back(esc);
                        else if (esc == 'n') out_s.push_back('\n');
                        else if (esc == 'r') out_s.push_back('\r');
                        else if (esc == 't') out_s.push_back('\t');
                        else if (esc == 'b') out_s.push_back('\b');
                        else if (esc == 'f') out_s.push_back('\f');
                        else if (esc == 'u') {
                            std::uint32_t code = 0;
                            if (!parse_hex4(code)) return false;
                            if (code >= 0xD800U && code < 0xDC00U && src.substr(pos, 2) == "\\u") {
                                const auto after_first = pos;
                                pos += 2;
                                std::uint32_t low = 0;
                                if (!parse_hex4(low)) return false;
                                if (low >= 0xDC00U && low < 0xE000U) code = 0x10000U + ((code - 0xD800U) << 10U) + (low - 0xDC00U);
                                else pos = after_first;
                            }
                            // Half a pair stands for no character.
                            if (code >= 0xD800U && code < 0xE000U) code = 0xFFFDU;
                            append_utf8(out_s, code);
                        } else return false;
                    } else if (static_cast<unsigned char>(c) < 0x20U) {
                        return false;
                    } else {
                        out_s.push_back(c);
                    }
                }
                return false;
            };
            std::function<bool(JsonNode &, int)> parse_val = [&](JsonNode &node, int depth) -> bool {
                if (depth > 64) return false;
                skip_ws();
                if (pos >= src.size()) return false;
                char c = src[pos];
                if (c == 'n' && src.substr(pos, 4) == "null") { pos += 4; node.kind = JsonNode::Null; return true; }
                if (c == 't' && src.substr(pos, 4) == "true") { pos += 4; node.kind = JsonNode::Bool; node.bval = true; return true; }
                if (c == 'f' && src.substr(pos, 5) == "false") { pos += 5; node.kind = JsonNode::Bool; node.bval = false; return true; }
                if (c == '"') { node.kind = JsonNode::String; return parse_str(node.sval); }
                if (c == '[') {
                    ++pos;
                    node.kind = JsonNode::Array;
                    skip_ws();
                    if (pos < src.size() && src[pos] == ']') { ++pos; return true; }
                    while (true) {
                        JsonNode el;
                        if (!parse_val(el, depth + 1)) return false;
                        node.arr.push_back(std::move(el));
                        skip_ws();
                        if (pos >= src.size()) return false;
                        if (src[pos] == ']') { ++pos; return true; }
                        if (src[pos] != ',') return false;
                        ++pos;
                    }
                }
                if (c == '{') {
                    ++pos;
                    node.kind = JsonNode::Object;
                    skip_ws();
                    if (pos < src.size() && src[pos] == '}') { ++pos; return true; }
                    while (true) {
                        skip_ws();
                        std::string k;
                        if (!parse_str(k)) return false;
                        skip_ws();
                        if (pos >= src.size() || src[pos] != ':') return false;
                        ++pos;
                        auto v = std::make_shared<JsonNode>();
                        if (!parse_val(*v, depth + 1)) return false;
                        node.obj.emplace_back(std::move(k), std::move(v));
                        skip_ws();
                        if (pos >= src.size()) return false;
                        if (src[pos] == '}') { ++pos; return true; }
                        if (src[pos] != ',') return false;
                        ++pos;
                    }
                }
                if (c == '-' || (c >= '0' && c <= '9')) {
                    const std::size_t nstart = pos;
                    if (src[pos] == '-') ++pos;
                    if (pos >= src.size() || !std::isdigit(static_cast<unsigned char>(src[pos]))) return false;
                    if (src[pos] == '0' && pos + 1U < src.size() && std::isdigit(static_cast<unsigned char>(src[pos + 1U]))) return false;
                    while (pos < src.size() && std::isdigit(static_cast<unsigned char>(src[pos]))) ++pos;
                    bool is_float = false;
                    if (pos < src.size() && src[pos] == '.') {
                        is_float = true; ++pos;
                        if (pos >= src.size() || !std::isdigit(static_cast<unsigned char>(src[pos]))) return false;
                        while (pos < src.size() && std::isdigit(static_cast<unsigned char>(src[pos]))) ++pos;
                    }
                    if (pos < src.size() && (src[pos] == 'e' || src[pos] == 'E')) {
                        is_float = true; ++pos;
                        if (pos < src.size() && (src[pos] == '+' || src[pos] == '-')) ++pos;
                        if (pos >= src.size() || !std::isdigit(static_cast<unsigned char>(src[pos]))) return false;
                        while (pos < src.size() && std::isdigit(static_cast<unsigned char>(src[pos]))) ++pos;
                    }
                    std::string num_s(src.substr(nstart, pos - nstart));
                    if (is_float) {
                        node.kind = JsonNode::Double;
                        auto rc = std::from_chars(num_s.data(), num_s.data() + num_s.size(), node.dval);
                        return rc.ec == std::errc{};
                    }
                    node.kind = JsonNode::Int;
                    if (std::from_chars(num_s.data(), num_s.data() + num_s.size(), node.ival).ec == std::errc{}) return true;
                    // Valid JSON, but too large for BIGINT.
                    node.kind = JsonNode::Double;
                    return std::from_chars(num_s.data(), num_s.data() + num_s.size(), node.dval).ec == std::errc{};
                }
                return false;
            };
            if (!parse_val(root, 0)) return false;
            skip_ws();
            return pos == src.size();
        };
        JsonNode root;
        const bool ok_json = parse_json(jstr, root);
        if (fn == "json_valid") { out = ok_json; return Status::Ok(); }
        if (!ok_json) return error(UGARIT_ERR_INVALID_ARG, "Invalid JSON document");
        if (fn == "json_type") {
            switch (root.kind) {
            case JsonNode::Null: out = std::string("null"); break;
            case JsonNode::Bool: out = std::string("boolean"); break;
            case JsonNode::Int:
            case JsonNode::Double: out = std::string("number"); break;
            case JsonNode::String: out = std::string("string"); break;
            case JsonNode::Array: out = std::string("array"); break;
            case JsonNode::Object: out = std::string("object"); break;
            }
            return Status::Ok();
        }
        if (fn == "json_array_length") {
            if (root.kind != JsonNode::Array) { out = std::monostate{}; return Status::Ok(); }
            out = static_cast<std::int64_t>(root.arr.size());
            return Status::Ok();
        }
        if (fn == "json_keys") {
            if (root.kind != JsonNode::Object) { out = std::monostate{}; return Status::Ok(); }
            std::string ks = "[";
            for (std::size_t i = 0; i < root.obj.size(); ++i) {
                if (i > 0) ks += ",";
                ks += json_quote(root.obj[i].first);
            }
            ks += "]";
            out = std::move(ks);
            return Status::Ok();
        }
        // json_extract(doc, '$.a.b[0]')
        if (args.size() != 2U || is_null_val(args[1])) { out = std::monostate{}; return Status::Ok(); }
        std::string path = to_sql_string(args[1]);
        if (path.empty() || path[0] != '$') return error(UGARIT_ERR_INVALID_ARG, "JSON path must start with '$'");
        const JsonNode *cur = &root;
        std::size_t pp = 1U;
        while (pp < path.size() && cur != nullptr) {
            if (path[pp] == '.') {
                ++pp;
                const std::size_t ks = pp;
                while (pp < path.size() && path[pp] != '.' && path[pp] != '[') ++pp;
                std::string key = path.substr(ks, pp - ks);
                if (cur->kind != JsonNode::Object) { cur = nullptr; break; }
                const JsonNode *next_n = nullptr;
                for (const auto &kv : cur->obj) {
                    if (kv.first == key) { next_n = kv.second.get(); break; }
                }
                cur = next_n;
            } else if (path[pp] == '[') {
                ++pp;
                const std::size_t is = pp;
                while (pp < path.size() && path[pp] != ']') ++pp;
                if (pp >= path.size()) return error(UGARIT_ERR_INVALID_ARG, "Unterminated JSON array index");
                std::size_t idx = 0;
                auto rc = std::from_chars(path.data() + is, path.data() + pp, idx);
                if (rc.ec != std::errc{}) return error(UGARIT_ERR_INVALID_ARG, "Invalid JSON array index");
                ++pp;
                if (cur->kind != JsonNode::Array || idx >= cur->arr.size()) { cur = nullptr; break; }
                cur = &cur->arr[idx];
            } else {
                return error(UGARIT_ERR_INVALID_ARG, "Invalid JSON path syntax");
            }
        }
        if (!cur || cur->kind == JsonNode::Null) out = std::monostate{};
        else if (cur->kind == JsonNode::Bool) out = cur->bval;
        else if (cur->kind == JsonNode::Int) out = cur->ival;
        else if (cur->kind == JsonNode::Double) out = cur->dval;
        else if (cur->kind == JsonNode::String) out = cur->sval;
        else out = std::string(cur->kind == JsonNode::Array ? "[array]" : "{object}");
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

// The same for a column of a result, which can also be SUM, MIN or MAX of DECIMAL values.
sql::ColumnExtDef result_ext(const Expr &expr, const std::vector<CombinedCol> &cols) {
    sql::ColumnExtDef ext;
    std::uint8_t scale = 0;
    const bool keeps = (expr.kind == Expr::Kind::FuncCall || expr.kind == Expr::Kind::WindowCall) && expr.args.size() == 1U &&
                       (expr.func_name == "sum" || expr.func_name == "min" || expr.func_name == "max");
    if (decimal_result(keeps ? *expr.args.front() : expr, cols, scale)) {
        ext.logical_type = sql::LogicalType::Decimal;
        ext.precision = 18U;
        ext.scale = scale;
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
        const auto status = execute_select_internal(qctx, *query, &scope, depth + 1U, rows, nullptr, cap);
        if (!status.ok()) return status;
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
                case BinaryOp::Add: fits = checked_add(a, b, exact); break;
                case BinaryOp::Sub: fits = checked_sub(a, b, exact); break;
                case BinaryOp::Mul: fits = checked_mul(a, b, exact); break;
                case BinaryOp::Div: fits = checked_div(a, b, exact); break;
                default: fits = checked_mod(a, b, exact); break;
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
        case ColumnType::INT64: { std::int64_t iv = 0; st = to_int64(v, iv); if (!st.ok()) return st; out = iv; return Status::Ok(); }
        case ColumnType::DOUBLE: { double dv = 0; st = to_double(v, dv); if (!st.ok()) return st; out = dv; return Status::Ok(); }
        case ColumnType::TEXT: {
            auto value = to_sql_string(v);
            if (!text::valid_utf8(value)) return error(UGARIT_ERR_INVALID_ARG, "The binary value is not UTF-8 text. Use hex() to show it");
            out = std::move(value);
            return Status::Ok();
        }
        case ColumnType::BOOL: { bool bv = false; st = to_bool(v, bv); if (!st.ok()) return st; out = bv; return Status::Ok(); }
        case ColumnType::BLOB: out = to_sql_string(v); return Status::Ok();
        }
        return Status::Ok();
    }
    case Expr::Kind::FuncCall: {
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
            no_ctes, qctx.get_storage_kind, qctx.call_scalar_fn, qctx.subqueries};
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
    if (view == "schemata") return Status::Ok();
    SqlAccess::Visible visible;
    const auto st = SqlAccess::visible_objects(qctx.db, qctx.tx, qctx.caller_user, visible);
    if (!st.ok()) return st;
    std::erase_if(src.rows, [&](const std::vector<Value> &row) {
        const auto in = [&](std::size_t column, const SqlAccess::NameSet &names) {
            return names.contains(std::get<std::string>(row[column]));
        };
        if (view == "routines") return !in(0, visible.routines);
        if (view == "sequences") return !in(0, visible.sequences);
        if (view == "triggers") return !in(1, visible.tables);
        if (view == "object_dependencies") {
            return !in(2, visible.tables) || (std::get<std::string>(row[0]) != "TRIGGER" && !in(1, visible.tables));
        }
        if (view == "key_column_usage" && !is_null_val(row[5]) && !in(5, visible.tables)) return true;
        return !in(0, visible.tables);
    });
    return Status::Ok();
}

Status load_information_schema(QueryContext &qctx, const sql::Name &tname, const std::optional<sql::Name> &alias_opt,
                               TableSource &src);

// What is needed to read a stored table once the plan is made.
struct StoredTable {
    bool used = false; // Else the rows are in memory already
    sql_meta::TableExtendedMeta meta;
    RowSecurity security;
};

Status open_table_source(QueryContext &qctx,
                         const sql::Name &tname,
                         const std::optional<sql::Name> &alias_opt,
                         const std::shared_ptr<Select> &derived,
                         const EvalScope *outer,
                         std::size_t depth,
                         TableSource &src,
                         StoredTable &stored) {
    if (derived) {
        ResultRows sub_res;
        const auto st = select_rows(qctx, *derived, outer, depth + 1U, std::nullopt, sub_res);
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
    st = sql_meta::load_table_meta(qctx.store, qctx.tx, src.schema.name, stored.meta);
    if (!st.ok()) return st;
    src.col_exts = columns_of(src.schema, stored.meta);
    st = qctx.get_storage_kind(src.schema.name, src.kind);
    if (!st.ok()) return st;
    return load_row_security(qctx, src.schema, stored.security);
}

bool holds(const Value &condition) {
    bool truth = false;
    return !is_null_val(condition) && to_bool(condition, truth).ok() && truth;
}

// Visits the rows of a stored table along the way that the plan chose. With
// keys, only the rows that have one of them in the first column of the index.
Status read_table(QueryContext &qctx, TableSource &src, const StoredTable &stored, const sql_planner::Scan &scan,
                  std::uint64_t &rows_read, const RowVisitor &visit, const sql_planner::Index *index,
                  const std::vector<Value> *keys) {
    if (scan.stop_after == 0U) return Status::Ok();
    const sql_planner::TableAccess table{&src.schema, &stored.meta, src.kind};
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
    const std::string prefix = "__row/" + std::to_string(src.schema.table_id) + "/r/";
    const auto decode = [&](const std::string &id, const Bytes &data, bool &done) -> Status {
        std::vector<Value> cells;
        if (!decode_row_record(data, src.schema, cells)) {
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
                ids.push_back(std::move(id));
                return Status::Ok();
            });
            if (!st.ok()) return st;
        }
        std::sort(ids.begin(), ids.end());
    } else if (scan.index) {
        const bool columnar = src.kind == TableStorageKind::Column;
        st = sql_planner::visit_index(qctx.store, qctx.tx, table, *scan.index, [&](std::string &&id, bool &stop) -> Status {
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
        for (const auto &part : partitions.prefixes(scan.filters).value_or(std::vector<std::string>{std::string{}})) {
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
         tname.text == "information_schema.metrics" || tname.text == "information_schema.locks" || tname.text == "information_schema.health")) {
        return error(UGARIT_ERR_PERMISSION_DENIED, tname.text + " requires administrator permission");
    }
    src.table_name = tname.text;
    src.alias = alias_opt ? alias_opt->text : tname.text;
    src.schema.name = src.table_name;
    src.is_derived = true;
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
            src.rows.push_back({t.name, std::string("BASE TABLE"),
                                std::string(k == TableStorageKind::Column ? "COLUMN" : "ROW")});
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
                    }
                    if (ce.default_value) def_v = to_sql_string(ce.default_value->value);
                }
                Value lbl_v = std::monostate{};
                bool lfound = false;
                Bytes lbytes;
                st = qctx.store.get(qctx.tx, sql_meta::label_key(t.name, c.name), &lfound, &lbytes);
                if (!st.ok()) return st;
                if (lfound) lbl_v = std::string(lbytes.begin(), lbytes.end());
                src.rows.push_back({t.name, c.name, static_cast<std::int64_t>(i + 1),
                                    std::move(dt), std::string(c.nullable ? "YES" : "NO"),
                                    std::move(def_v), std::move(lbl_v)});
            }
        }
        return Status::Ok();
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
                                        "MODULUS " + std::to_string(pm.hash_buckets) + " REMAINDER " + std::to_string(b)});
                }
            } else if (pm.ranges.empty()) {
                src.rows.push_back({tbl, std::string("(default)"), strat, pm.column, std::string("UNBOUNDED")});
            } else {
                for (const auto &rp : pm.ranges) {
                    const auto bound = [](const Value &value, const char *open) {
                        return std::holds_alternative<std::monostate>(value) ? std::string(open) : to_sql_string(value);
                    };
                    src.rows.push_back({tbl, rp.name, strat, pm.column,
                                        "FROM " + bound(rp.from_val.value, "MINVALUE") + " TO " + bound(rp.to_val.value, "MAXVALUE")});
                }
            }
        }
        return Status::Ok();
    }
    if (tname.text == "information_schema.routines") {
        src.schema.columns = {
            {"routine_name", ColumnType::TEXT, false, false},
            {"routine_type", ColumnType::TEXT, false, false},
        };
        for (const char *kind_str : {"PROCEDURE", "FUNCTION"}) {
            const std::string pfx = std::string("__sys/routines/") +
                (std::string_view(kind_str) == "PROCEDURE" ? "procedures/" : "functions/");
            std::vector<MvccRow> rows;
            auto st = qctx.store.scan_prefix(qctx.tx, pfx, &rows);
            if (!st.ok()) return st;
            for (const auto &r : rows) {
                src.rows.push_back({r.key.substr(pfx.size()), std::string(kind_str)});
            }
        }
        return Status::Ok();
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
    if (tname.text == "information_schema.triggers") {
        src.schema.columns = {
            {"trigger_name", ColumnType::TEXT, false, false},
            {"event_object_table", ColumnType::TEXT, false, false},
            {"action_timing", ColumnType::TEXT, false, false},
            {"event_manipulation", ColumnType::TEXT, false, false},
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
                                            tr.event == sql::TriggerEvent::Update ? "UPDATE" : "DELETE")});
        }
        return Status::Ok();
    }
    if (tname.text == "information_schema.table_constraints") {
        src.schema.columns = {
            {"table_name", ColumnType::TEXT, false, false},
            {"constraint_type", ColumnType::TEXT, false, false},
            {"detail", ColumnType::TEXT, false, false},
        };
        std::vector<TableSchema> tables;
        auto st = qctx.catalog.list_tables(qctx.tx, &tables);
        if (!st.ok()) return st;
        for (const auto &t : tables) {
            for (const auto &c : t.columns) {
                if (c.primary_key) src.rows.push_back({t.name, std::string("PRIMARY KEY"), c.name});
            }
            sql_meta::TableExtendedMeta meta;
            st = sql_meta::load_table_meta(qctx.store, qctx.tx, t.name, meta);
            if (!st.ok()) return st;
            if (!meta.composite_pk.empty()) {
                src.rows.push_back({t.name, std::string("PRIMARY KEY"), std::string("COMPOSITE")});
            }
            for (const auto &fk : meta.foreign_keys) {
                src.rows.push_back({t.name, std::string("FOREIGN KEY"), fk.ref_table});
            }
            for (const auto &chk : meta.table_checks) {
                src.rows.push_back({t.name, std::string("CHECK"), chk});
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
                const auto name = fk.name.empty() ? "foreign_key_" + std::to_string(f + 1U) : fk.name;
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
        if (a.func_name != b.func_name || a.distinct != b.distinct || a.star_arg != b.star_arg) return false;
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

// Finds the rows with a value in one column. Equal values are in the order of the rows.
class KeyIndex {
public:
    static constexpr std::size_t none = std::numeric_limits<std::size_t>::max();

    // Whole numbers need no text, and mixed ones are compared as DOUBLE.
    KeyIndex(const std::vector<Row> &rows, std::size_t column, bool only_bigint, bool as_double)
        : only_bigint_(only_bigint), as_double_(as_double), next_(rows.size(), none) {
        if (only_bigint_) numbers_.reserve(rows.size());
        else texts_.reserve(rows.size());
        for (std::size_t i = 0; i < rows.size(); ++i) {
            const auto &value = rows[i][column];
            if (is_null_val(value)) continue;
            if (only_bigint_) {
                if (const auto *whole = std::get_if<std::int64_t>(&value)) add(numbers_, *whole, i);
            } else {
                add(texts_, text_of(value, as_double_), i);
            }
        }
    }

    [[nodiscard]] std::size_t first(const Value &value) const {
        if (is_null_val(value)) return none;
        if (only_bigint_) {
            const auto *whole = std::get_if<std::int64_t>(&value);
            const auto it = whole ? numbers_.find(*whole) : numbers_.end();
            return it == numbers_.end() ? none : it->second.first;
        }
        const auto it = texts_.find(text_of(value, as_double_));
        return it == texts_.end() ? none : it->second.first;
    }
    [[nodiscard]] std::size_t next(std::size_t row) const { return next_[row]; }

    [[nodiscard]] static std::string text_of(const Value &value, bool as_double) {
        const auto *whole = std::get_if<std::int64_t>(&value);
        return value_key(as_double && whole ? Value{static_cast<double>(*whole)} : value);
    }
    [[nodiscard]] static std::size_t memory(std::size_t rows) { return 64U * rows; }

private:
    using Chain = std::pair<std::size_t, std::size_t>;

    template <typename Map, typename Key>
    void add(Map &map, Key &&key, std::size_t row) {
        auto [it, inserted] = map.emplace(std::forward<Key>(key), Chain{row, row});
        if (inserted) return;
        next_[it->second.second] = row;
        it->second.second = row;
    }

    bool only_bigint_;
    bool as_double_;
    std::vector<std::size_t> next_;
    std::unordered_map<std::int64_t, Chain> numbers_;
    std::unordered_map<std::string, Chain> texts_;
};

// Into how many parts rows are divided so that one part fits in memory
std::size_t part_count(std::size_t bytes) { return std::clamp<std::size_t>(2U * bytes / statement_limits.room() + 1U, 4U, 64U); }

std::size_t part_of(std::string_view key, std::size_t level, std::size_t parts) {
    // Each level divides in another way.
    std::uint64_t mixed = std::hash<std::string_view>{}(key) + (level + 1U) * 0x9E3779B97F4A7C15ULL;
    mixed = (mixed ^ (mixed >> 30U)) * 0xBF58476D1CE4E5B9ULL;
    mixed = (mixed ^ (mixed >> 27U)) * 0x94D049BB133111EBULL;
    return static_cast<std::size_t>((mixed ^ (mixed >> 31U)) % parts);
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
    // Reads the sides of the joins that must be complete before the first row.
    Status prepare();
    // Whether the rows come in the order that the plan promises. Known after prepare.
    [[nodiscard]] bool in_order() const { return in_order_; }
    Status read(const RowVisitor &visit);

private:
    using JoinMethod = sql_planner::JoinMethod;

    // Rows in memory that are looked up by their key
    struct Side {
        std::vector<Row> rows;
        std::optional<KeyIndex> index;
        MemoryHold held;
    };
    enum class Way { Probe, Merge, CollectLeft, ByIndex, Parts, Blocks };
    struct Join {
        const sql_planner::Step *step = nullptr;
        std::vector<CombinedCol> cols; // Of the rows so far and the new ones
        std::size_t left_width = 0, left_key = 0, right_key = 0;
        std::vector<const Expr *> conditions;
        bool keyed = false, only_bigint = true, as_double = false;
        Way way = Way::Probe;
        Side right;
        std::vector<bool> right_matched;
        std::size_t first = 0; // For Merge: of the right rows with the key of the row before
        RowSet left;
        RowSet right_rows;
        std::vector<RowSet> left_parts, right_parts;

        [[nodiscard]] bool keeps_left() const { return step->kind == JoinKind::Left || step->kind == JoinKind::Full; }
        [[nodiscard]] bool keeps_right() const { return step->kind == JoinKind::Right || step->kind == JoinKind::Full; }
    };
    static constexpr std::size_t batch_rows = 4096U; // Whose keys are looked up together
    static constexpr std::size_t max_level = 4U;

    Status scan(std::size_t source, const RowVisitor &visit, const sql_planner::Index *index = nullptr,
                const std::vector<Value> *keys = nullptr);
    Status build_right(Join &join);
    Status build(const Join &join, std::vector<Row> &&rows, std::size_t key, Side &side) const;
    [[nodiscard]] std::size_t part(const Join &join, const Value &key, std::size_t level, std::size_t parts) const;
    Status divide(const Join &join, RowSet &rows, std::size_t key, std::size_t level, std::vector<RowSet> &parts) const;

    Status push(std::size_t number, Row &&row, bool &done);
    Status complete(std::size_t number, bool &done);
    Status add(std::size_t number, Row &&row, bool &done);
    Status pair(std::size_t number, const Row &a, const Row &b, bool &matched, bool &done);
    Status match(std::size_t number, const Side &right, std::vector<bool> &right_matched, Row &a, bool &matched, bool &done);
    Status probe(std::size_t number, const Side &right, std::vector<bool> &right_matched, Row &&a, bool &done);
    Status unmatched(std::size_t number, const Side &right, const std::vector<bool> &right_matched, bool &done);
    Status probe_left(std::size_t number, const Side &left, const Row &b, bool &done);
    Status look_up_batch(std::size_t number, bool &done);
    Status join_sets(std::size_t number, RowSet &left, RowSet &right, std::size_t level, bool &done);
    Status join_blocks(std::size_t number, RowSet &left, RowSet &right, bool &done);
    [[nodiscard]] bool same_key(const Join &join, const Row &a, const Row &b) const {
        Status compared = Status::Ok(); // Large BIGINT values can share a DOUBLE.
        return join.only_bigint || compare_values(a[join.left_key], b[join.right_key], compared) == 0;
    }
    Status may_write(bool &out) const;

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
    const RowVisitor *visit_ = nullptr;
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
        auto status = s == 0U ? open_table_source(qctx_, select_.table, select_.table_alias, select_.from_subquery, outer_, depth_, table, stored_[s])
                              : open_table_source(qctx_, select_.joins[s - 1U].table, select_.joins[s - 1U].alias,
                                                  select_.joins[s - 1U].derived_subquery, outer_, depth_, table, stored_[s]);
        if (!status.ok()) return status;
        auto &source = sources_[s];
        source.alias = table.alias;
        source.table = table.table_name;
        source.first_column = cols.size();
        source.columns = table.schema.columns.size();
        source.rows = table.row_count();
        if (stored_[s].used) {
            source.stored = sql_planner::TableAccess{&table.schema, &stored_[s].meta, table.kind};
            source.hides_rows = stored_[s].security.filters();
            for (const auto &[column, value] : stored_[s].security.masks) source.masked.push_back(column);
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
        return Status::Ok();
    }

    key_column_.assign(count, 0U);
    for (std::size_t s = 0; select_.locks && s < count; ++s) {
        const auto &of = select_.locks->of;
        if (!of.empty() && std::none_of(of.begin(), of.end(), [&](const auto &name) { return name.text == tables_[s].alias; })) continue;
        if (!stored_[s].used) {
            return error(UGARIT_ERR_INVALID_ARG, "FOR UPDATE and FOR SHARE lock rows of tables, and " + tables_[s].alias +
                                                     " is none. Name the tables with OF");
        }
        // Holds off LOCK TABLE and changes of the table's definition.
        status = qctx_.store.lock_key(qctx_.tx, "__sys/tables/" + tables_[s].schema.name, framework::LockMode::GUARD);
        if (!status.ok()) return status;
        tables_[s].with_key = true;
        key_column_[s] = cols.size();
        cols.push_back({tables_[s].alias, tables_[s].table_name, {std::string(lock_key_column), ColumnType::TEXT, true, false}, {}});
    }
    return may_write(collects_);
}

// A function of the user can change the tables that this query reads. Then all rows
// are read first, so that the query does not see its own changes.
Status FromRows::may_write(bool &out) const {
    out = false;
    std::vector<MvccRow> functions;
    const auto status = qctx_.store.scan_prefix_page(qctx_.tx, "__sys/routines/functions/", {}, 1U, &functions);
    if (!status.ok() || functions.empty()) return status;
    const auto calls = [&](const auto &self, const Expr *expr) -> bool {
        if (expr == nullptr) return false;
        if (expr->subquery) return true;
        if (expr->kind == Expr::Kind::FuncCall) {
            AggregateFunc aggregate = AggregateFunc::None;
            bool found = false;
            Bytes data;
            if (!is_agg_name(expr->func_name, aggregate) &&
                (!qctx_.store.get(qctx_.tx, "__sys/routines/functions/" + expr->func_name, &found, &data).ok() || found)) return true;
        }
        return self(self, expr->lhs.get()) || self(self, expr->rhs.get()) || self(self, expr->third.get()) ||
               std::any_of(expr->args.begin(), expr->args.end(), [&](const auto &arg) { return self(self, arg.get()); }) ||
               std::any_of(expr->when_clauses.begin(), expr->when_clauses.end(), [&](const auto &branch) {
                   return self(self, branch.when_expr.get()) || self(self, branch.then_expr.get());
               });
    };
    const auto any = [&](const auto &list) { return std::any_of(list.begin(), list.end(), [&](const auto &expr) { return calls(calls, expr.get()); }); };
    out = calls(calls, select_.where_expr.get()) || calls(calls, select_.having_expr.get()) || any(select_.group_by_exprs) ||
          std::any_of(select_.items.begin(), select_.items.end(), [&](const auto &item) { return calls(calls, item.expr.get()); }) ||
          std::any_of(select_.order_by.begin(), select_.order_by.end(), [&](const auto &key) { return calls(calls, key.expr.get()); }) ||
          std::any_of(stored_.begin(), stored_.end(), [&](const auto &table) { return any(table.security.policies); });
    return Status::Ok();
}

// Reads one table, with the row policies, the masks and the conditions that need only it.
Status FromRows::scan(std::size_t source, const RowVisitor &visit, const sql_planner::Index *index, const std::vector<Value> *keys) {
    auto &table = tables_[source];
    const auto &security = stored_[source].security;
    const auto &conditions = plan.scans[source].conditions;
    std::vector<CombinedCol> plain, named;
    const bool checks = security.filters() || !conditions.empty();
    for (std::size_t c = 0; checks && c < table.schema.columns.size(); ++c) {
        sql::ColumnExtDef ext = c < table.col_exts.size() ? table.col_exts[c] : sql::ColumnExtDef{};
        plain.push_back({table.schema.name, table.schema.name, table.schema.columns[c], ext});
        named.push_back({table.alias, table.table_name, table.schema.columns[c], std::move(ext)});
    }
    std::uint64_t read = 0, kept = 0;
    const RowVisitor each = [&](Row &&row, bool &done) -> Status {
        if (security.filters()) {
            bool visible = false;
            const auto status = row_visible(qctx_, security, plain, row, depth_ + 1U, visible);
            if (!status.ok() || !visible) return status;
        }
        security.mask(row);
        const EvalScope scope{&named, &row, nullptr, nullptr, nullptr};
        for (const auto &condition : conditions) {
            Value value;
            const auto status = eval_expr(qctx_, scope, *condition, depth_, value);
            if (!status.ok()) return status;
            if (!holds(value)) return Status::Ok();
        }
        ++kept;
        return visit(std::move(row), done);
    };
    auto status = Status::Ok();
    if (stored_[source].used) {
        status = read_table(qctx_, table, stored_[source], plan.scans[source], read, each, index, keys);
    } else if (table.data) {
        read = table.data->size();
        status = table.data.use_count() == 1 ? table.data->drain(each) : table.data->read(each);
    }
    if (plan.traced) {
        statement_context.trace->rows_read[source] += read;
        statement_context.trace->rows_kept[source] += kept;
    }
    return status;
}

Status FromRows::prepare() {
    if (!select_.has_from) return Status::Ok();
    // One bit for each alternative of Value that a column of FROM can hold. A
    // computed column can hold others than it declares, so go by its values.
    std::vector<unsigned> kinds(cols.size(), 0U);
    const auto bit = [](const Value &value) { return 1U << value.index(); };
    for (std::size_t s = 0; s < sources_.size(); ++s) {
        for (std::size_t c = 0; c < sources_[s].columns; ++c) {
            auto &kind = kinds[sources_[s].first_column + c];
            if (!stored_[s].used) {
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
        append(step.source);
        join.cols = now;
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
    auto status = scan(join.step->source, [&](Row &&row, bool &) { return rows.add(std::move(row)); });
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
    if (join.keeps_right()) join.right_matched.assign(rows.size(), false);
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

Status FromRows::read(const RowVisitor &visit) {
    if (!select_.has_from) {
        bool done = false;
        return visit({}, done);
    }
    const auto run = [&](const RowVisitor &to) -> Status {
        visit_ = &to;
        bool done = false;
        auto status = scan(plan.first, [&](Row &&row, bool &stop) {
            const auto pushed = push(0U, std::move(row), stop);
            done = done || stop;
            return pushed;
        });
        for (std::size_t i = 0; i < joins_.size() && status.ok() && !done; ++i) status = complete(i, done);
        visit_ = nullptr;
        return status;
    };
    if (!collects_) return run(visit);
    RowSet all;
    const auto status = run([&](Row &&row, bool &) { return all.add(std::move(row)); });
    return status.ok() ? all.drain(visit) : status;
}

// Takes a row of the tables before join number.
Status FromRows::push(std::size_t number, Row &&row, bool &done) {
    if (number == joins_.size()) {
        if (plan.reordered || (select_.locks && tables_.size() > 1U)) {
            // The columns stand in the order of the statement again.
            Row ordered(row.size());
            for (std::size_t c = 0; c < place_.size(); ++c) ordered[c] = std::move(row[place_[c]]);
            row = std::move(ordered);
        }
        return (*visit_)(std::move(row), done);
    }
    auto &join = joins_[number];
    switch (join.way) {
    case Way::Probe: return probe(number, join.right, join.right_matched, std::move(row), done);
    case Way::Merge: {
        const auto &right = join.right.rows;
        const auto &key = row[join.left_key];
        if (is_null_val(key)) return Status::Ok();
        while (join.first < right.size() && (is_null_val(right[join.first][join.right_key]) || right[join.first][join.right_key] < key)) ++join.first;
        for (std::size_t i = join.first; i < right.size() && right[i][join.right_key] == key && !done; ++i) {
            bool matched = false;
            const auto status = pair(number, row, right[i], matched, done);
            if (!status.ok()) return status;
        }
        return Status::Ok();
    }
    case Way::ByIndex: {
        const auto status = join.left.add(std::move(row));
        return status.ok() && join.left.size() >= batch_rows ? look_up_batch(number, done) : status;
    }
    case Way::Parts: {
        auto &to = join.left_parts[part(join, row[join.left_key], 0U, join.left_parts.size())];
        return to.add(std::move(row));
    }
    case Way::CollectLeft:
    case Way::Blocks: return join.left.add(std::move(row));
    }
    return Status::Ok();
}

// After the last row of the tables before join number
Status FromRows::complete(std::size_t number, bool &done) {
    auto &join = joins_[number];
    auto status = Status::Ok();
    switch (join.way) {
    case Way::Probe:
    case Way::Merge: return unmatched(number, join.right, join.right_matched, done);
    case Way::ByIndex:
        status = look_up_batch(number, done);
        return !status.ok() || done || join.way == Way::ByIndex ? status : complete(number, done);
    case Way::Parts:
        for (std::size_t p = 0; p < join.left_parts.size() && status.ok() && !done; ++p) {
            status = join_sets(number, join.left_parts[p], join.right_parts[p], 1U, done);
        }
        return status;
    case Way::Blocks: return join_blocks(number, join.left, join.right_rows, done);
    case Way::CollectLeft: break;
    }
    if (!join.left.on_disk() && RowSet::worth_spilling(KeyIndex::memory(join.left.size()))) status = join.left.spill();
    if (!status.ok()) return status;
    if (join.left.on_disk()) {
        status = scan(join.step->source, [&](Row &&row, bool &) { return join.right_rows.add(std::move(row)); });
        return status.ok() ? join_sets(number, join.left, join.right_rows, 0U, done) : status;
    }
    Side left;
    status = build(join, std::move(join.left.rows()), join.left_key, left);
    if (!status.ok()) return status;
    return scan(join.step->source, [&](Row &&b, bool &stop) {
        const auto probed = probe_left(number, left, b, done);
        stop = done;
        return probed;
    });
}

Status FromRows::add(std::size_t number, Row &&row, bool &done) {
    if (plan.traced) ++statement_context.trace->rows_after[number];
    const auto status = statement_limits.check();
    return status.ok() ? push(number + 1U, std::move(row), done) : status;
}

// Adds one pair if the other conditions hold too.
Status FromRows::pair(std::size_t number, const Row &a, const Row &b, bool &matched, bool &done) {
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
    return add(number, std::move(row), done);
}

Status FromRows::match(std::size_t number, const Side &right, std::vector<bool> &right_matched, Row &a, bool &matched, bool &done) {
    const auto &join = joins_[number];
    const auto found = [&](std::size_t i) {
        matched = true;
        if (!right_matched.empty()) right_matched[i] = true;
    };
    if (!right.index) {
        for (std::size_t i = 0; i < right.rows.size() && !done; ++i) {
            bool good = false;
            const auto status = pair(number, a, right.rows[i], good, done);
            if (!status.ok()) return status;
            if (good) found(i);
        }
        return Status::Ok();
    }
    for (std::size_t i = right.index->first(a[join.left_key]); i != KeyIndex::none && !done;) {
        const std::size_t next = right.index->next(i);
        if (!same_key(join, a, right.rows[i])) {
            i = next;
            continue;
        }
        if (next == KeyIndex::none && join.conditions.empty()) {
            // The last match can take the row itself.
            a.insert(a.end(), right.rows[i].begin(), right.rows[i].end());
            found(i);
            return add(number, std::move(a), done);
        }
        bool good = false;
        const auto status = pair(number, a, right.rows[i], good, done);
        if (!status.ok()) return status;
        if (good) found(i);
        i = next;
    }
    return Status::Ok();
}

Status FromRows::probe(std::size_t number, const Side &right, std::vector<bool> &right_matched, Row &&a, bool &done) {
    bool matched = false;
    const auto status = match(number, right, right_matched, a, matched, done);
    if (!status.ok() || matched || done || !joins_[number].keeps_left()) return status;
    a.resize(joins_[number].cols.size());
    return add(number, std::move(a), done);
}

// The new rows without a partner, for RIGHT and FULL JOIN
Status FromRows::unmatched(std::size_t number, const Side &right, const std::vector<bool> &right_matched, bool &done) {
    const auto &join = joins_[number];
    for (std::size_t i = 0; i < right_matched.size() && !done; ++i) {
        if (right_matched[i]) continue;
        Row row(join.left_width);
        row.insert(row.end(), right.rows[i].begin(), right.rows[i].end());
        const auto status = add(number, std::move(row), done);
        if (!status.ok()) return status;
    }
    return Status::Ok();
}

Status FromRows::probe_left(std::size_t number, const Side &left, const Row &b, bool &done) {
    const auto &join = joins_[number];
    for (std::size_t i = left.index->first(b[join.right_key]); i != KeyIndex::none && !done; i = left.index->next(i)) {
        if (!same_key(join, left.rows[i], b)) continue;
        bool matched = false;
        const auto status = pair(number, left.rows[i], b, matched, done);
        if (!status.ok()) return status;
    }
    return Status::Ok();
}

// Reads the rows that have a key of the collected ones, and joins both.
Status FromRows::look_up_batch(std::size_t number, bool &done) {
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
            const auto pushed = push(number, std::move(row), done);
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
            if (status.ok() && join.left.size() == half) status = look_up_batch(number, done);
            stop = done;
            return status;
        });
    }
    if (found.on_disk()) return join_sets(number, batch, found, 0U, done);
    Side right;
    status = build(join, std::move(found.rows()), join.right_key, right);
    if (!status.ok()) return status;
    std::vector<bool> none;
    return batch.drain([&](Row &&row, bool &stop) {
        const auto probed = probe(number, right, none, std::move(row), done);
        stop = done;
        return probed;
    });
}

// Joins two sets, at least one of which did not fit in memory.
Status FromRows::join_sets(std::size_t number, RowSet &left, RowSet &right, std::size_t level, bool &done) {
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
            const auto probed = probe(number, side, right_matched, std::move(row), done);
            stop = done;
            return probed;
        });
        if (status.ok() && !done) status = unmatched(number, side, right_matched, done);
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
                const auto probed = probe_left(number, side, row, done);
                stop = done;
                return probed;
            });
            left = {};
            return status;
        }
    }
    if (!join.keyed || level >= max_level) return join_blocks(number, left, right, done);
    const auto count = part_count(right.bytes());
    auto left_parts = new_parts(count), right_parts = new_parts(count);
    status = divide(join, left, join.left_key, level, left_parts);
    if (status.ok()) status = divide(join, right, join.right_key, level, right_parts);
    for (std::size_t p = 0; p < count && status.ok() && !done; ++p) {
        status = join_sets(number, left_parts[p], right_parts[p], level + 1U, done);
    }
    return status;
}

// Without a key, or when too many rows share one: the left rows are read again for
// each block of right rows.
Status FromRows::join_blocks(std::size_t number, RowSet &left, RowSet &right, bool &done) {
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
            const auto probed = match(number, block, right_matched, row, matched, done);
            if (matched) left_matched[at] = true;
            ++at;
            stop = done;
            return probed;
        });
        if (status.ok() && !done) status = unmatched(number, block, right_matched, done);
        if (!status.ok()) return status;
    }
    if (done || !join.keeps_left()) return Status::Ok();
    std::size_t at = 0;
    return left.read([&](Row &&row, bool &stop) {
        if (left_matched[at++]) return Status::Ok();
        row.resize(join.cols.size());
        const auto added = add(number, std::move(row), done);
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

// The values of aggregate functions for each group, calculated while the rows come.
class Aggregation {
public:
    using Values = std::unordered_map<const Expr *, Value>;
    // first is a row of the group.
    using Output = std::function<Status(const Row &first, const Values &values, bool &done)>;

    Aggregation(QueryContext &qctx, const std::vector<std::shared_ptr<Expr>> &group_by, const std::vector<const Expr *> &calls,
                const std::vector<CombinedCol> &cols, const EvalScope *outer, std::size_t depth, bool in_order, const Output &output,
                std::size_t level = 0U)
        : qctx_(qctx), group_by_(group_by), calls_(calls), cols_(cols), outer_(outer), depth_(depth), in_order_(in_order),
          output_(output), level_(level) {
        for (const auto *call : calls) {
            auto &known = kinds_.emplace_back();
            (void)is_agg_name(call->func_name, known.function);
            known.decimal = call->args.size() == 1U && decimal_result(*call->args[0], cols, known.scale);
        }
    }

    Status add(Row &&row, bool &done) {
        const EvalScope scope{&cols_, &row, outer_, nullptr, nullptr};
        std::string key;
        for (const auto &expr : group_by_) {
            Value value;
            const auto status = eval_expr(qctx_, scope, *expr, depth_, value);
            if (!status.ok()) return status;
            key += value_key(value);
            key.push_back('\x1f');
        }
        Group *group = nullptr;
        if (in_order_) {
            // The rows of a group follow each other.
            if (groups_.empty() || key != last_key_) {
                const auto status = put_out(done);
                if (!status.ok() || done) return status;
                groups_.emplace_back();
                last_key_ = std::move(key);
            }
            group = &groups_.back();
        } else if (const auto known = index_.find(key); known != index_.end()) {
            group = &groups_[known->second];
        } else {
            const auto bytes = 160U + 2U * key.size() + calls_.size() * sizeof(State);
            if (parts_.empty() && level_ < max_level && held_.bytes() + bytes >= RowSet::least_spilled() && statement_limits.tight(bytes)) {
                parts_ = new_parts(16U); // Rows of new groups wait on disk from now on.
            }
            if (!parts_.empty()) return parts_[part_of(key, level_, parts_.size())].add(std::move(row));
            const auto status = held_.add(bytes);
            if (!status.ok()) return status;
            index_.emplace(std::move(key), groups_.size());
            group = &groups_.emplace_back();
        }
        if (group->states.empty()) group->states.resize(calls_.size());
        for (std::size_t c = 0; c < calls_.size(); ++c) {
            const auto status = update(scope, c, group->states[c]);
            if (!status.ok()) return status;
        }
        if (group->has_row) return Status::Ok();
        group->has_row = true;
        group->first = std::move(row);
        return in_order_ ? Status::Ok() : held_.add(row_bytes(group->first));
    }

    Status finish(bool &done) {
        if (groups_.empty() && group_by_.empty()) {
            auto &all = groups_.emplace_back(); // Aggregates of no rows
            all.first.resize(cols_.size());
            all.states.resize(calls_.size());
        }
        auto status = put_out(done);
        for (auto &part : parts_) {
            if (!status.ok() || done) return status;
            Aggregation next(qctx_, group_by_, calls_, cols_, outer_, depth_, false, output_, level_ + 1U);
            status = part.drain([&](Row &&row, bool &stop) { return next.add(std::move(row), stop); });
            if (status.ok() && !next.groups_.empty()) status = next.finish(done);
        }
        return status;
    }

private:
    struct Kind {
        AggregateFunc function = AggregateFunc::None;
        bool decimal = false;
        std::uint8_t scale = 2U;
    };
    struct State {
        std::int64_t count = 0;
        sql_meta::i128 sum = 0; // BIGINT, or DECIMAL without its point
        double real_sum = 0.0;
        bool any_double = false;
        Value best;
        sql_meta::i128 best_decimal = 0;
        std::unique_ptr<std::unordered_set<std::string>> seen; // For DISTINCT
    };
    struct Group {
        bool has_row = false;
        Row first;
        std::vector<State> states;
    };
    static constexpr std::size_t max_level = 5U;

    Status update(const EvalScope &scope, std::size_t c, State &state) {
        const auto &call = *calls_[c];
        const auto &kind = kinds_[c];
        if (kind.function == AggregateFunc::Count && call.star_arg) {
            ++state.count;
            return Status::Ok();
        }
        if (call.args.size() != 1U) return error(UGARIT_ERR_INVALID_ARG, "Aggregate function requires 1 argument");
        Value value;
        auto status = eval_expr(qctx_, scope, *call.args[0], depth_, value);
        if (!status.ok() || is_null_val(value)) return status;
        if (call.distinct) {
            auto key = value_key(value);
            const auto bytes = 64U + key.size();
            if (!state.seen) state.seen = std::make_unique<std::unordered_set<std::string>>();
            if (!state.seen->insert(std::move(key)).second) return Status::Ok();
            status = held_.add(bytes);
            if (!status.ok()) return status;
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
            }
            return Status::Ok();
        }
        if (adds) {
            if (const auto *whole = std::get_if<std::int64_t>(&value)) {
                state.sum += *whole;
                state.real_sum += static_cast<double>(*whole);
            } else if (const auto *real = std::get_if<double>(&value)) {
                state.any_double = true;
                state.real_sum += *real;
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
        return Status::Ok();
    }

    Status result(const Kind &kind, State &state, Value &out) const {
        if (kind.function == AggregateFunc::Count) out = state.count;
        else if (state.count == 0) out = std::monostate{};
        else if (kind.function == AggregateFunc::Avg) {
            const auto count = static_cast<double>(state.count);
            out = kind.decimal ? static_cast<double>(state.sum) / (static_cast<double>(sql_meta::pow10_i128(kind.scale)) * count)
                               : state.real_sum / count;
        } else if (kind.function != AggregateFunc::Sum) out = std::move(state.best);
        else if (kind.decimal) out = sql_meta::format_decimal(state.sum, kind.scale);
        else if (state.any_double) out = state.real_sum;
        else return bigint_sum(state.sum, out);
        return Status::Ok();
    }

    Status put_out(bool &done) {
        index_.clear();
        for (auto &group : groups_) {
            if (statement_context.trace != nullptr && counts_) ++statement_context.trace->groups;
            Values values;
            for (std::size_t c = 0; c < calls_.size(); ++c) {
                const auto status = result(kinds_[c], group.states[c], values[calls_[c]]);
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
    void count_groups() { counts_ = true; } // For EXPLAIN ANALYZE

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
    bool counts_ = false;
    std::vector<Kind> kinds_;
    std::unordered_map<std::string, std::size_t> index_;
    std::deque<Group> groups_;
    std::string last_key_;
    MemoryHold held_;
    std::vector<RowSet> parts_;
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
    SubqueryCache subqueries;
    QueryContext local_ctx{qctx.db, qctx.store, qctx.catalog, qctx.tx, qctx.caller_user,
                           qctx.caller_is_admin, qctx.result_budget, local_ctes,
                           qctx.get_storage_kind, qctx.call_scalar_fn, &subqueries, outer};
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
                result.columns = cte.rows->columns;
                for (const auto &row : cte.rows->rows) {
                    st = result.rows.add(Row(row));
                    if (!st.ok()) return st;
                }
            } else {
                st = select_rows(local_ctx, *cte.query, outer, depth + 1U, std::nullopt, result);
            }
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
                            !select.group_by.empty() || select.having_expr != nullptr;

    std::vector<const Expr *> win_exprs;
    for (const auto &it : select.items) collect_windows(it.expr.get(), win_exprs);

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
                ColumnType ctype = infer_expr_type(item.expr.get(), combined_cols);
                oi.def = {oi.name, ctype, true, false};
                if (item.expr && item.expr->kind != Expr::Kind::ColumnRef) oi.ext_def = result_ext(*item.expr, combined_cols);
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

    status = plan_only() ? Status::Ok() : from.prepare();
    if (!status.ok()) return status;

    // What happens to each row of the result
    const bool plain = select.unions.empty() && !select.distinct;
    const bool sort_here = plain && !select.order_by.empty();
    const bool by_index = sort_here && !is_grouped && win_exprs.empty() && from.plan.sort == sql_planner::SortMethod::Index && from.in_order();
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
    RowSorter sorter([&](const Row &a, const Row &b) { return compare_keys(a, b, width, select.order_by); }, top);
    Distinct distinct;
    const RowVisitor keep = [&](Row &&row, bool &done) {
        const auto added = out.rows.add(std::move(row));
        done = done || (cap && out.rows.size() >= *cap);
        return added;
    };
    // source is the scope of the row, or of the group, that the values come from.
    const auto put = [&](const EvalScope &source, bool &done) -> Status {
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
            row.push_back(std::move(value));
        }
        if (!sort_here || by_index) return select.distinct ? distinct.add(std::move(row), keep, done) : keep(std::move(row), done);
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
        return sorter.add(std::move(row));
    };

    bool done = cap == 0U;
    if (plan_only() || (done && !from.plan.traced)) {
        // Nothing is read.
    } else if (is_grouped) {
        const Aggregation::Output output = [&](const Row &first, const Aggregation::Values &values, bool &stop) -> Status {
            const EvalScope scope{&combined_cols, &first, outer, &values, nullptr};
            if (select.having_expr) {
                Value condition;
                const auto evaluated = eval_expr(local_ctx, scope, *select.having_expr, depth, condition);
                if (!evaluated.ok()) return evaluated;
                if (!holds(condition)) return Status::Ok();
            }
            return put(scope, stop);
        };
        Aggregation groups(local_ctx, select.group_by_exprs, agg_exprs, combined_cols, outer, depth,
                           from.plan.group == sql_planner::GroupMethod::Sorted && from.in_order(), output);
        if (from.plan.traced) groups.count_groups();
        status = from.read([&](Row &&row, bool &stop) -> Status {
            bool good = false;
            const auto checked = passes(row, good);
            if (!checked.ok() || !good) return checked;
            const auto added = groups.add(std::move(row), done);
            stop = done;
            return added;
        });
        if (status.ok() && !done) status = groups.finish(done);
    } else if (win_exprs.empty()) {
        status = from.read([&](Row &&row, bool &stop) -> Status {
            bool good = false;
            const auto checked = passes(row, good);
            if (!checked.ok() || !good) return checked;
            const EvalScope scope{&combined_cols, &row, outer, nullptr, nullptr};
            const auto added = put(scope, done);
            stop = done;
            return added;
        });
    } else {
        RowSet all;
        status = from.read([&](Row &&row, bool &) -> Status {
            bool good = false;
            const auto checked = passes(row, good);
            return checked.ok() && good ? all.add(std::move(row)) : checked;
        });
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
                            for (std::size_t k = 0; k < ws.order_by.size(); ++k) {
                                const int cmp = compare_values_order(order_keys[a][k], order_keys[b][k]);
                                if (cmp != 0) return ws.order_by[k].desc ? (cmp > 0) : (cmp < 0);
                            }
                            return false;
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
        status = sorter.finish([&](Row &&row, bool &) {
            row.resize(width);
            return out.rows.add(std::move(row));
        });
    }
    if (!status.ok()) return status;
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
            if (!fn_sig.returns || !std::holds_alternative<ColumnType>(*fn_sig.returns)) {
                return error(UGARIT_ERR_INVALID_ARG, "SQL SELECT requires a scalar-returning FUNCTION: " + std::string(fn_name));
            }
            return call_routine_as(tx, sql::RoutineKind::Function, fn_name, fargs,
                                   caller_user, caller_is_admin, 0U, fn_out, result_budget);
        }};
    const auto status = execute_select_internal(qctx, select, nullptr, 0U, out, out_exts);
    if (!status.ok() || !select.locks) return status;
    std::size_t columns = out.columns.size();
    while (columns > 0U && out.columns[columns - 1U].name == lock_key_column) --columns;
    out.columns.resize(columns);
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

Status Database::eval_row_check_locked(MvccTransaction &tx,
                                        const TableSchema &table,
                                        const std::vector<Value> &row,
                                        std::string_view check_sql,
                                        bool &out_passed) {
    sql::Statement stmt;
    auto st = sql::parse("SELECT " + std::string(check_sql), stmt);
    if (!st.ok()) return st;
    const auto *sel = std::get_if<sql::Select>(&stmt);
    if (!sel || sel->items.size() != 1U || !sel->items[0].expr) {
        return error(UGARIT_ERR_INVALID_ARG, "Invalid CHECK constraint expression");
    }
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
    EvalScope sc{&cols, &row, nullptr, nullptr, nullptr};
    Value res;
    st = eval_expr(qctx, sc, *sel->items[0].expr, 0U, res);
    if (!st.ok()) return st;
    if (is_null_val(res)) {
        out_passed = true; // SQL CHECK passes when UNKNOWN
        return Status::Ok();
    }
    return to_bool(res, out_passed);
}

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

    CteEnv empty_ctes;
    QueryContext qctx{
        *this, *store_, *catalog_, tx, caller_user, caller_is_admin, result_budget, empty_ctes,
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
        }};

    auto coerce_cell = [](const ColumnDef &col, const sql::ColumnExtDef &ext, const Value &v, Value &out_val) -> Status {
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
    };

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
    if (is_update && !security.masks.empty()) {
        // The caller would store the mask, not the value it hides.
        std::function<bool(const Expr *)> reads_masked = [&](const Expr *expr) -> bool {
            if (!expr) return false;
            if (expr->kind == Expr::Kind::ColumnRef) {
                std::size_t column = 0;
                return resolve_combined_column(cols, expr->qualifier, expr->column, column).ok() && security.masked(column);
            }
            return reads_masked(expr->lhs.get()) || reads_masked(expr->rhs.get()) || reads_masked(expr->third.get()) ||
                   std::any_of(expr->args.begin(), expr->args.end(), [&](const auto &arg) { return reads_masked(arg.get()); }) ||
                   std::any_of(expr->when_clauses.begin(), expr->when_clauses.end(), [&](const auto &branch) {
                       return reads_masked(branch.when_expr.get()) || reads_masked(branch.then_expr.get());
                   });
        };
        for (const auto &assignment : std::get<sql::Update>(statement).assignments) {
            if (reads_masked(assignment.expr.get())) {
                return error(UGARIT_ERR_PERMISSION_DENIED, "UPDATE cannot copy from a masked column");
            }
        }
    }

    sql_partitions::Partitioning partitions;
    status = sql_partitions::load(*store_, tx, table, partitions);
    if (!status.ok()) return status;

    // Read everything first: no expression sees a row this statement changed.
    struct Change {
        std::string rid;
        std::string new_rid;
        std::vector<Value> before;
        std::vector<Value> after; // Empty for DELETE
    };
    const auto primary = std::find_if(table.columns.begin(), table.columns.end(),
                                      [](const auto &col) { return col.primary_key; });
    const auto pk = static_cast<std::size_t>(primary - table.columns.begin());
    std::vector<Change> changes;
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
        Change change{rid, rid, cells, {}};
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
            const bool new_key = primary != table.columns.end() && change.after[pk] != cells[pk];
            auto st = partitions.place(cells, change.after, rid, change.new_rid);
            if (!st.ok()) return st;
            change.new_rid += new_key ? sql_storage::key_suffix(change.after[pk]) : rid.substr(change.new_rid.size());
        }
        changes.push_back(std::move(change));
        return statement_limits.charge(row_bytes(changes.back().before) + row_bytes(changes.back().after));
    };

    const bool columnar = kind == TableStorageKind::Column;
    ColumnStore col_store(*store_, *catalog_);
    const std::string row_pfx = "__row/" + std::to_string(table.table_id) + "/r/";
    if (columnar) {
        ColumnScan scan;
        status = col_store.scan(tx, table, scan, [&](const std::string &rid, std::vector<Value> &&cells, bool &done) {
            const auto st = visit(rid, std::move(cells));
            done = limit && changes.size() == *limit;
            return st;
        });
        if (!status.ok()) return status;
    } else {
        std::vector<MvccRow> entries;
        status = store_->scan_prefix(tx, row_pfx, &entries);
        if (!status.ok()) return status;
        for (const auto &entry : entries) {
            std::vector<Value> cells;
            if (!decode_row_record(entry.value, table, cells)) {
                return error(UGARIT_ERR_CORRUPTION, "Invalid persisted SQL row in " + table.name);
            }
            status = visit(entry.key.substr(row_pfx.size()), std::move(cells));
            if (!status.ok()) return status;
            if (limit && changes.size() == *limit) break;
        }
    }
    out = QueryResult{{}, {}, 0U};
    if (changes.empty()) return Status::Ok();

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

    const auto fire = [&](sql::TriggerTiming timing, const Change &change) {
        if (triggers.empty()) return Status::Ok();
        return fire_triggers_locked(tx, table.name, timing,
                                    is_update ? sql::TriggerEvent::Update : sql::TriggerEvent::Delete, table,
                                    &change.before, is_update ? &change.after : nullptr,
                                    caller_user, caller_is_admin, 0U);
    };
    const auto same_entry = [&](const Change &change, std::size_t column) {
        return is_update && change.rid == change.new_rid && change.before[column] == change.after[column];
    };
    const auto index_key = [&](const sql_storage::IndexedColumn &index, const Value &value, const std::string &rid) {
        const std::string row_key = row_pfx + rid;
        return framework::Catalog::encode_index_key(table.table_id, index.physical_name, sql_storage::key_suffix(value),
                                                    index.index.unique ? std::string_view{} : std::string_view(row_key));
    };
    const auto erase_row = [&](const Change &change) -> Status {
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
    const auto store_row = [&](const Change &change) -> Status {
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

    std::size_t affected = 0;
    const auto apply = [&](std::span<Change> group) -> Status {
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
    if (!status.ok()) {
        discard_locked(tx);
        return status;
    }
    out.affected_rows = affected;
    return Status::Ok();
}

} // namespace ugarit::dbms
