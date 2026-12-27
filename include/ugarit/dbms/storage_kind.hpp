#pragma once

namespace ugarit::dbms {

// The rows of a foreign table are elsewhere.
enum class TableStorageKind { Row = 0, Column = 1, Foreign = 2 };

} // namespace ugarit::dbms
