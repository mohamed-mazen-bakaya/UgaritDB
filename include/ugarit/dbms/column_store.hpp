#pragma once

// Tables that are stored by columns are a part of the framework. Here are the SQL statements that change them.

#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/column_store.hpp"

namespace ugarit::dbms {

using framework::ColumnIndexSpec;
using framework::ColumnParts;
using framework::ColumnScan;
using framework::ColumnUse;

class ColumnStore : public framework::ColumnStore {
public:
    explicit ColumnStore(framework::MvccStore &store, framework::Catalog &catalog);

    // INSERT multiple rows
    [[nodiscard]] framework::Status insert(framework::MvccTransaction &tx,
                                           const framework::TableSchema &table,
                                           const sql::BoundInsert &query,
                                           sql::QueryResult &out,
                                           std::vector<std::string> *out_row_ids = nullptr);

    // UPDATE rows matching predicate
    [[nodiscard]] framework::Status update(framework::MvccTransaction &tx,
                                           const framework::TableSchema &table,
                                           const sql::BoundMutation &query,
                                           sql::QueryResult &out);

    // DELETE rows matching predicate
    [[nodiscard]] framework::Status delete_rows(framework::MvccTransaction &tx,
                                                const framework::TableSchema &table,
                                                const sql::BoundMutation &query,
                                                sql::QueryResult &out);

private:
    [[nodiscard]] framework::Status find_matches(
        const framework::MvccTransaction &tx, const framework::TableSchema &table, const sql::BoundMutation &query,
        const std::function<framework::Status(const std::string &, std::vector<sql::Value> &&)> &visit) const;
};

} // namespace ugarit::dbms
