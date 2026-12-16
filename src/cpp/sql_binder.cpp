#include "ugarit/dbms/sql.hpp"

#include <numeric>
#include <unordered_map>
#include <utility>

namespace ugarit::dbms::sql {
namespace {

using framework::ColumnDef;
using framework::ColumnType;
using framework::Status;
using framework::StatusDetail;

using ColumnIndexes = std::unordered_map<std::string_view, std::size_t>;

Status at(std::size_t offset, std::string message, ugarit_status_t code = UGARIT_ERR_INVALID_ARG) {
    return Status::Error(code, StatusDetail::NONE, "SQL at byte " + std::to_string(offset) + ": " + message);
}

ColumnIndexes index_columns(const framework::TableSchema &table) {
    ColumnIndexes columns;
    for (std::size_t i = 0; i < table.columns.size(); ++i) {
        columns.emplace(table.columns[i].name, i);
    }
    return columns;
}

Status resolve(const ColumnIndexes &columns, const Name &name, std::size_t &out) {
    const auto found = columns.find(name.text);
    if (found == columns.end()) {
        return at(name.offset, "Unknown column " + name.text, UGARIT_ERR_NOT_FOUND);
    }
    out = found->second;
    return Status::Ok();
}

Status bind_literal(const ColumnDef &column, Literal &literal, bool writing) {
    auto &value = literal.value;
    if (std::holds_alternative<std::monostate>(value)) {
        if (writing && (!column.nullable || column.primary_key)) {
            return at(literal.offset, "Column " + column.name + " requires a non-NULL value");
        }
        return Status::Ok();
    }
    switch (column.type) {
    case ColumnType::INT64:
        if (std::holds_alternative<std::int64_t>(value)) return Status::Ok();
        break;
    case ColumnType::DOUBLE:
        if (const auto *integer = std::get_if<std::int64_t>(&value)) {
            value = static_cast<double>(*integer);
        }
        if (std::holds_alternative<double>(value)) return Status::Ok();
        break;
    case ColumnType::TEXT:
        if (std::holds_alternative<std::string>(value)) return Status::Ok();
        break;
    case ColumnType::BOOL:
        if (std::holds_alternative<bool>(value)) return Status::Ok();
        break;
    case ColumnType::BLOB:
        break; // This grammar has no binary literal.
    }
    return at(literal.offset, "Literal type does not match column " + column.name);
}

Status bind_where(const framework::TableSchema &table, const ColumnIndexes &columns,
                  const std::optional<Predicate> &where, std::optional<BoundPredicate> &out) {
    if (!where) return Status::Ok();
    std::size_t index = 0;
    auto status = resolve(columns, where->column, index);
    if (!status.ok()) return status;
    BoundPredicate predicate{index, where->op, where->operand};
    if (predicate.op == PredicateOp::Equal) {
        status = bind_literal(table.columns[index], predicate.operand, false);
        if (!status.ok()) return status;
    }
    out = std::move(predicate);
    return Status::Ok();
}

} // namespace

Status bind_select(const Select &statement,
                   const framework::Catalog &catalog,
                   const framework::MvccTransaction &tx,
                   BoundSelect &out) {
    BoundSelect result;
    auto status = catalog.get_table(tx, statement.table.text, &result.table);
    if (!status.ok()) return status;
    const auto columns = index_columns(result.table);

    if (statement.all_columns) {
        result.projection.resize(result.table.columns.size());
        std::iota(result.projection.begin(), result.projection.end(), std::size_t{0});
    } else {
        for (const auto &name : statement.columns) {
            std::size_t index = 0;
            status = resolve(columns, name, index);
            if (!status.ok()) return status;
            result.projection.push_back(index);
        }
    }
    status = bind_where(result.table, columns, statement.where, result.where);
    if (!status.ok()) return status;
    result.limit = statement.limit;
    result.offset = statement.offset;
    out = std::move(result);
    return Status::Ok();
}

Status bind_insert(const Insert &statement,
                   const framework::Catalog &catalog,
                   const framework::MvccTransaction &tx,
                   BoundInsert &out) {
    BoundInsert result;
    auto status = catalog.get_table(tx, statement.table.text, &result.table);
    if (!status.ok()) return status;
    const auto &schema_columns = result.table.columns;

    if (statement.columns.empty()) {
        result.columns.resize(schema_columns.size());
        std::iota(result.columns.begin(), result.columns.end(), std::size_t{0});
    } else {
        const auto columns = index_columns(result.table);
        std::vector<bool> included(schema_columns.size());
        for (const auto &name : statement.columns) {
            std::size_t index = 0;
            status = resolve(columns, name, index);
            if (!status.ok()) return status;
            if (included[index]) return at(name.offset, "Duplicate INSERT column " + name.text);
            included[index] = true;
            result.columns.push_back(index);
        }
        for (std::size_t i = 0; i < schema_columns.size(); ++i) {
            const auto &column = schema_columns[i];
            if (!included[i] && (!column.nullable || column.primary_key)) {
                return at(statement.table.offset, "INSERT omits required column " + column.name);
            }
        }
    }

    for (const auto &row : statement.rows) {
        if (row.size() != result.columns.size()) {
            return at(row.empty() ? statement.table.offset : row.front().offset,
                      "INSERT value count does not match the target columns");
        }
        auto &bound_row = result.rows.emplace_back(row);
        for (std::size_t i = 0; i < bound_row.size(); ++i) {
            status = bind_literal(schema_columns[result.columns[i]], bound_row[i], true);
            if (!status.ok()) return status;
        }
    }
    out = std::move(result);
    return Status::Ok();
}

Status bind_update(const Update &statement,
                   const framework::Catalog &catalog,
                   const framework::MvccTransaction &tx,
                   BoundMutation &out) {
    BoundMutation result;
    auto status = catalog.get_table(tx, statement.table.text, &result.table);
    if (!status.ok()) return status;
    const auto columns = index_columns(result.table);
    std::vector<bool> assigned(result.table.columns.size());
    for (const auto &assignment : statement.assignments) {
        std::size_t index = 0;
        status = resolve(columns, assignment.column, index);
        if (!status.ok()) return status;
        if (assigned[index]) return at(assignment.column.offset, "Duplicate UPDATE column " + assignment.column.text);
        assigned[index] = true;
        auto value = assignment.value;
        status = bind_literal(result.table.columns[index], value, true);
        if (!status.ok()) return status;
        result.assignments.push_back({index, std::move(value.value)});
    }
    status = bind_where(result.table, columns, statement.where, result.where);
    if (!status.ok()) return status;
    out = std::move(result);
    return Status::Ok();
}

Status bind_delete(const Delete &statement,
                   const framework::Catalog &catalog,
                   const framework::MvccTransaction &tx,
                   BoundMutation &out) {
    BoundMutation result;
    result.kind = MutationKind::Delete;
    auto status = catalog.get_table(tx, statement.table.text, &result.table);
    if (!status.ok()) return status;
    status = bind_where(result.table, index_columns(result.table), statement.where, result.where);
    if (!status.ok()) return status;
    result.limit = statement.limit;
    out = std::move(result);
    return Status::Ok();
}

} // namespace ugarit::dbms::sql
