// Rows over ODBC. The framework has the connection.

#include "foreign.hpp"
#include "ugarit/framework/odbc.hpp"

namespace ugarit::dbms::foreign {

using framework::ColumnType;
using framework::Status;

Status read_odbc(const Request &request, const RowVisitor &visit) {
    framework::odbc::Connection connection("The foreign server");
    auto status = connection.open(*find(request.server.options, "connection"));
    if (status.ok()) status = connection.execute(query(request, connection.quote(), true));
    for (bool done = false; status.ok() && !done;) {
        status = statement_limits.check_now();
        bool end = false;
        if (status.ok()) status = connection.fetch(end);
        if (!status.ok() || end) return status;
        Row row(request.table.columns.size());
        std::size_t at = 0;
        for (std::size_t c = 0; c < row.size() && status.ok(); ++c) {
            if (!request.wants(c)) continue;
            const auto &column = request.schema.columns[c];
            bool null = false;
            ++at;
            if (column.type == ColumnType::INT64) {
                std::int64_t value = 0;
                status = connection.get(at, value, null);
                row[c] = value;
            } else if (column.type == ColumnType::DOUBLE) {
                double value = 0.0;
                status = connection.get(at, value, null);
                row[c] = value;
            } else if (column.type == ColumnType::BOOL) {
                bool value = false;
                status = connection.get(at, value, null);
                row[c] = value;
            } else if (column.type == ColumnType::BLOB) {
                std::string value;
                status = connection.get_bytes(at, value, null);
                row[c] = std::move(value);
            } else {
                std::string value;
                status = connection.get_text(at, value, null);
                if (status.ok() && !null) status = from_text(request, c, std::move(value), row[c]);
            }
            if (null) {
                row[c] = std::monostate{};
                if (!column.nullable) status = Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, "The column " + column.name + " of the foreign table is NOT NULL, but its source has a NULL");
            }
        }
        if (status.ok()) status = visit(std::move(row), done);
    }
    return status;
}

} // namespace ugarit::dbms::foreign
