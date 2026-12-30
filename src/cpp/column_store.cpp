#include "ugarit/dbms/column_store.hpp"

#include "sql_partitions.hpp"
#include "sql_storage_helpers.hpp"
#include "statement_context.hpp"

namespace ugarit::dbms {

using framework::Status;
using sql::Value;

ColumnStore::ColumnStore(framework::MvccStore &store, framework::Catalog &) : framework::ColumnStore(store, sql_partitions::load) {}

Status ColumnStore::insert(framework::MvccTransaction &tx, const framework::TableSchema &table, const sql::BoundInsert &query,
                           sql::QueryResult &out, std::vector<std::string> *out_row_ids) {
    const auto status = framework::ColumnStore::insert(tx, table, query.rows.size(), [&](std::size_t number, framework::Row &row) {
        statement_context.at_row(number, query.rows.size());
        for (std::size_t i = 0; i < query.columns.size(); ++i) row[query.columns[i]] = query.rows[number][i].value;
    }, out_row_ids);
    if (status.ok()) out = sql::QueryResult{{}, {}, query.rows.size()};
    return status;
}

Status ColumnStore::update(framework::MvccTransaction &tx,
                           const framework::TableSchema &table,
                           const sql::BoundMutation &query,
                           sql::QueryResult &out) {
    std::vector<std::pair<std::string, std::vector<Value>>> updates;
    auto status = find_matches(tx, table, query, [&](const std::string &row_id, std::vector<Value> &&cells) {
        for (const auto &assignment : query.assignments) cells[assignment.column_index] = assignment.value;
        const auto bytes = row_bytes(cells);
        updates.emplace_back(row_id, std::move(cells));
        return statement_limits.charge(bytes);
    });
    std::size_t affected = 0;
    if (status.ok()) status = update_rows_by_id(tx, table, updates, affected);
    if (status.ok()) out = sql::QueryResult{{}, {}, affected};
    return status;
}

Status ColumnStore::delete_rows(framework::MvccTransaction &tx,
                                const framework::TableSchema &table,
                                const sql::BoundMutation &query,
                                sql::QueryResult &out) {
    std::vector<std::string> row_ids;
    auto status = find_matches(tx, table, query, [&](const std::string &row_id, std::vector<Value> &&) {
        row_ids.push_back(row_id);
        return statement_limits.charge(sizeof(std::string) + row_id.size());
    });
    std::size_t affected = 0;
    if (status.ok()) status = delete_row_ids(tx, table, row_ids, affected);
    if (status.ok()) out = sql::QueryResult{{}, {}, affected};
    return status;
}

// The rows that a simple UPDATE or DELETE changes
Status ColumnStore::find_matches(const framework::MvccTransaction &tx, const framework::TableSchema &table, const sql::BoundMutation &query,
                                 const std::function<Status(const std::string &, std::vector<Value> &&)> &visit) const {
    if (query.limit == 0U) return Status::Ok();
    std::vector<framework::Filter> filters;
    if (query.where && query.where->op == sql::PredicateOp::Equal) {
        filters.push_back({query.where->column_index, sql::BinaryOp::Eq, query.where->operand.value});
    }
    ColumnScan scan;
    scan.filters = &filters;
    std::size_t found = 0;
    return this->scan(tx, table, scan, [&](const std::string &row_id, std::vector<Value> &&cells, bool &done) {
        if (query.where && !sql_storage::matches(*query.where, cells[query.where->column_index])) return Status::Ok();
        done = query.limit == ++found;
        return visit(row_id, std::move(cells));
    });
}

} // namespace ugarit::dbms
