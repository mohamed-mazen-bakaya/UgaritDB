#include "ugarit/dbms/sql.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
    namespace sql = ugarit::dbms::sql;
    sql::Statement statement = sql::DropRole{{"unchanged", 0}};
    const auto text = std::string_view(reinterpret_cast<const char *>(data), size);
    if (!sql::parse(text, statement).ok()) {
        const auto *role = std::get_if<sql::DropRole>(&statement);
        if (role == nullptr || role->role.text != "unchanged" || role->role.offset != 0) std::abort();
        return 0;
    }
    // Added outer whitespace must leave a successful parse's statement type and
    // SELECT shape intact. Stay below the parser's request size limit.
    if (size <= 1024U * 1024U - 2U) {
        auto padded = std::string(" ") + std::string(text) + "\n";
        sql::Statement repeated;
        if (!sql::parse(padded, repeated).ok() || statement.index() != repeated.index()) std::abort();
        if (const auto *read = std::get_if<sql::Select>(&statement)) {
            const auto &again = std::get<sql::Select>(repeated);
            if (read->table.text != again.table.text || read->all_columns != again.all_columns ||
                read->columns.size() != again.columns.size() || read->where.has_value() != again.where.has_value() ||
                read->limit != again.limit || read->offset != again.offset) std::abort();
            for (std::size_t i = 0; i < read->columns.size(); ++i) {
                if (read->columns[i].text != again.columns[i].text) std::abort();
            }
            if (read->where && (read->where->column.text != again.where->column.text ||
                                read->where->op != again.where->op ||
                                read->where->operand.value != again.where->operand.value)) std::abort();
        }
    }
    return 0;
}
