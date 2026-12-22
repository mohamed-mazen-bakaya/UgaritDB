#pragma once

#include "ugarit/dbms/sql.hpp"

#include <string_view>

namespace ugarit::dbms::sql {

// L2 SQL Parser Module (pure lexical + syntactic analysis -> AST).
// Performs zero catalog, storage, or execution work.
// parse() is declared in ugarit/dbms/sql.hpp and implemented in src/cpp/sql_parser.cpp.

} // namespace ugarit::dbms::sql
