#pragma once

// Triggers for CREATE, ALTER and DROP of anything in the database.
//   __sys/ddl_triggers/<name>

#include "sql_table_meta.hpp"
#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/mvcc.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms::ddl_triggers {

using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;

inline constexpr std::string_view root = "__sys/ddl_triggers/";

struct Trigger {
    sql_meta::StoredTrigger script; // Its table and event have no meaning.
    std::uint8_t events = 0;        // Of sql::DdlEvent
};

[[nodiscard]] std::string names_of(std::uint8_t events); // CREATE OR DROP
[[nodiscard]] Status load(const MvccStore &store, const MvccTransaction &tx, std::vector<Trigger> &out);
[[nodiscard]] Status store_trigger(MvccStore &store, MvccTransaction &tx, const sql::CreateDdlTrigger &trigger);
[[nodiscard]] Status drop(MvccStore &store, MvccTransaction &tx, std::string_view name, bool &found);

// The columns of the row EVENT
[[nodiscard]] const std::vector<script::Column> &event_columns();

} // namespace ugarit::dbms::ddl_triggers
