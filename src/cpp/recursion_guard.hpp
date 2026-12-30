#pragma once

#include "ugarit/framework/recursion_guard.hpp"

namespace ugarit::dbms {
using framework::evaluation_depth;
using framework::max_evaluation_depth;
using framework::max_expression_height;
using framework::max_script_nesting;
using framework::max_view_nesting;
using framework::RecursionScope;
using framework::script_nesting;
using framework::view_nesting;
} // namespace ugarit::dbms
