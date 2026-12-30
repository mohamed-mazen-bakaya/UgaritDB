#pragma once

#include "sql_table_meta.hpp"
#include "ugarit/framework/partitions.hpp"

// The partitions of a table are a part of the framework. The types of its columns are here.
namespace ugarit::dbms::sql_partitions {

using namespace framework::partitions;

inline framework::Status load(const framework::MvccStore &store, const framework::MvccTransaction &tx, const framework::TableSchema &table, Partitioning &out) {
    auto status = framework::partitions::load(store, tx, table, out);
    if (!status.ok() || !out.meta || table.columns[out.column].type != framework::ColumnType::TEXT) return status;
    sql_meta::TableExtendedMeta extended;
    status = sql_meta::load_table_meta(store, tx, table.name, extended);
    if (!status.ok() || extended.columns.size() != table.columns.size()) return status;
    if (const auto &type = extended.columns[out.column]; type.logical_type == sql::LogicalType::Decimal) out.digits = {type.precision, type.scale};
    return status;
}

} // namespace ugarit::dbms::sql_partitions
