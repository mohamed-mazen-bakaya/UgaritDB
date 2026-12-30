// Rows from a PostgreSQL server. The framework has the client.

#include "foreign.hpp"
#include "ugarit/framework/postgres_client.hpp"

#include <algorithm>
#include <optional>

namespace ugarit::dbms::foreign {

framework::Status read_postgres(const Request &request, const RowVisitor &visit) {
    framework::postgres::Reader reader(request.server.options, "The foreign server", "UgaritDB");
    const auto status = reader.open();
    if (!status.ok()) return status;
    std::vector<std::size_t> columns;
    for (std::size_t c = 0; c < request.table.columns.size(); ++c) {
        if (request.wants(c)) columns.push_back(c);
    }
    return reader.read(query(request, "\"", true), std::max<std::size_t>(columns.size(), 1U), [&](const auto &values, bool &done) {
        Row row(request.table.columns.size());
        for (std::size_t i = 0; i < columns.size(); ++i) {
            const auto column = columns[i];
            if (!values[i]) {
                if (request.schema.columns[column].nullable) continue;
                return framework::Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE,
                                                "The column " + request.schema.columns[column].name + " of the foreign table is NOT NULL, but its source has a NULL");
            }
            const auto converted = from_text(request, column, std::string(*values[i]), row[column]);
            if (!converted.ok()) return converted;
        }
        return visit(std::move(row), done);
    });
}

} // namespace ugarit::dbms::foreign
