#pragma once

#include "ugarit/framework/catalog.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace ugarit::dbms::sql {

struct Name {
    std::string text;
    std::size_t offset = 0;
};

using Value = std::variant<std::monostate, bool, std::int64_t, double, std::string>;

struct Literal {
    // std::monostate is SQL NULL. A quoted string always remains text.
    Value value;
    std::size_t offset = 0;
};

struct QueryResult {
    std::vector<framework::ColumnDef> columns;
    std::vector<std::vector<Value>> rows;
    std::size_t affected_rows = 0;
};

enum class PredicateOp { Equal, IsNull, IsNotNull };

struct Predicate {
    Name column;
    PredicateOp op;
    Literal operand;
};

struct CreateTable {
    Name table;
    std::vector<framework::ColumnDef> columns;
};

struct DropTable {
    Name table;
};

struct CreateIndex {
    Name name;
    Name table;
    Name column;
    bool unique;
};

struct DropIndex {
    Name name;
    Name table;
};

struct CreateUser {
    Name user;
    bool admin = false;
};

struct AlterUserPassword {
    Name user;
};

struct DropUser {
    Name user;
};

struct CreateRole {
    Name role;
};

struct DropRole {
    Name role;
};

enum class TablePrivilege : std::uint8_t { Select = 1, Insert = 2, Update = 4, Delete = 8 };

struct ChangeMembership {
    Name role;
    Name user;
    bool revoke;
};

struct ChangeTablePrivileges {
    Name table;
    Name role;
    std::uint8_t privileges;
    bool revoke;
};

struct Select {
    Name table;
    bool all_columns = false;
    std::vector<Name> columns;
    std::optional<Predicate> where;
    std::optional<std::size_t> limit = std::nullopt;
    std::size_t offset = 0;
};

struct Insert {
    Name table;
    // An empty list means the schema's column order.
    std::vector<Name> columns;
    std::vector<std::vector<Literal>> rows;
};

struct Assignment {
    Name column;
    Literal value;
};

struct Update {
    Name table;
    std::vector<Assignment> assignments;
    std::optional<Predicate> where;
};

struct Delete {
    Name table;
    std::optional<Predicate> where;
    std::optional<std::size_t> limit = std::nullopt;
};

enum class RoutineKind { Procedure, Function };
enum class ParameterMode : std::uint8_t { In = 0, Out = 1, InOut = 2 };

struct TableType {
    std::vector<framework::ColumnDef> columns;
};

using RoutineType = std::variant<framework::ColumnType, TableType>;

struct RoutineParameter {
    Name name;
    ParameterMode mode;
    RoutineType type;
};

struct RoutineSignature {
    RoutineKind kind;
    Name name;
    std::vector<RoutineParameter> parameters;
    std::optional<RoutineType> returns;
};

struct DropRoutine {
    RoutineKind kind;
    Name name;
};

using Statement = std::variant<CreateTable, DropTable, Select, Insert, RoutineSignature, DropRoutine,
                               Update, Delete, CreateIndex, DropIndex, CreateUser, CreateRole,
                               ChangeMembership, ChangeTablePrivileges, AlterUserPassword, DropUser, DropRole>;

// Parses one statement. The output is replaced only on success.
[[nodiscard]] framework::Status parse(std::string_view input, Statement &out);

struct BoundPredicate {
    std::size_t column_index;
    PredicateOp op;
    Literal operand;
};

struct BoundSelect {
    framework::TableSchema table;
    std::vector<std::size_t> projection;
    std::optional<BoundPredicate> where;
    std::optional<std::size_t> limit = std::nullopt;
    std::size_t offset = 0;
};

struct BoundInsert {
    framework::TableSchema table;
    // Each row follows these schema indexes. Omitted nullable columns imply NULL.
    std::vector<std::size_t> columns;
    std::vector<std::vector<Literal>> rows;
};

enum class MutationKind { Update, Delete };

struct BoundAssignment {
    std::size_t column_index;
    Value value;
};

struct BoundMutation {
    framework::TableSchema table;
    MutationKind kind = MutationKind::Update;
    std::vector<BoundAssignment> assignments;
    std::optional<BoundPredicate> where;
    std::optional<std::size_t> limit = std::nullopt;
};

// Binds names and types against the caller's catalog transaction snapshot.
[[nodiscard]] framework::Status bind_select(const Select &statement,
                                            const framework::Catalog &catalog,
                                            const framework::MvccTransaction &tx,
                                            BoundSelect &out);

[[nodiscard]] framework::Status bind_insert(const Insert &statement,
                                            const framework::Catalog &catalog,
                                            const framework::MvccTransaction &tx,
                                            BoundInsert &out);

[[nodiscard]] framework::Status bind_update(const Update &statement,
                                            const framework::Catalog &catalog,
                                            const framework::MvccTransaction &tx,
                                            BoundMutation &out);

[[nodiscard]] framework::Status bind_delete(const Delete &statement,
                                            const framework::Catalog &catalog,
                                            const framework::MvccTransaction &tx,
                                            BoundMutation &out);

} // namespace ugarit::dbms::sql
