#pragma once

#include "ugarit/dbms/storage_kind.hpp"
#include "ugarit/framework/catalog.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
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
    std::optional<Name> qualifier = std::nullopt;
};

struct CreateTable {
    Name table;
    std::vector<framework::ColumnDef> columns;
    ugarit::dbms::TableStorageKind storage_kind = ugarit::dbms::TableStorageKind::Column;
};

struct DropTable {
    Name table;
};

struct AlterTableStorage {
    Name table;
    ugarit::dbms::TableStorageKind storage_kind = ugarit::dbms::TableStorageKind::Column;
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

enum class JoinKind { Inner, Left, Right, Full, Cross };
enum class AggregateFunc { None, CountStar, Count, Sum, Min, Max, Avg };

struct Expr;
struct Select;

enum class UnaryOp { Neg, Plus, Not, IsNull, IsNotNull };
enum class BinaryOp { Or, And, Eq, Ne, Lt, Le, Gt, Ge, Add, Sub, Mul, Div, Mod, Concat };

struct OrderByItem {
    std::shared_ptr<Expr> expr;
    bool desc = false;
    std::optional<bool> nulls_first;
};

struct WindowSpec {
    std::vector<std::shared_ptr<Expr>> partition_by;
    std::vector<OrderByItem> order_by;
};

struct CaseWhen {
    std::shared_ptr<Expr> when_expr;
    std::shared_ptr<Expr> then_expr;
};

struct Expr {
    enum class Kind {
        Literal,
        ColumnRef,
        Unary,
        Binary,
        Like,
        Between,
        InList,
        InSubquery,
        Exists,
        ScalarSubquery,
        Case,
        Cast,
        FuncCall,
        WindowCall
    };

    Kind kind = Kind::Literal;
    std::size_t offset = 0;
    Literal literal{};
    std::optional<Name> qualifier;
    Name column{};
    UnaryOp unary_op = UnaryOp::Neg;
    BinaryOp binary_op = BinaryOp::Eq;
    std::shared_ptr<Expr> lhs;
    std::shared_ptr<Expr> rhs;
    std::shared_ptr<Expr> third; // BETWEEN upper bound or CASE ELSE
    bool negated = false;        // NOT LIKE, NOT BETWEEN, NOT IN
    std::vector<std::shared_ptr<Expr>> args;
    std::string func_name;
    bool distinct = false;
    bool star_arg = false;
    std::shared_ptr<Select> subquery;
    std::vector<CaseWhen> when_clauses;
    framework::ColumnType cast_type = framework::ColumnType::INT64;
    std::optional<WindowSpec> window;
};

struct SelectArg {
    bool is_column = false;
    std::optional<Name> qualifier;
    Name column;
    Literal literal;
};

struct SelectItem {
    AggregateFunc agg = AggregateFunc::None;
    std::optional<Name> qualifier;
    Name column;
    std::optional<Name> alias;
    bool is_func_call = false;
    std::vector<SelectArg> func_args{};
    std::shared_ptr<Expr> expr;
    bool is_star = false;
};

struct JoinClause {
    JoinKind kind = JoinKind::Inner;
    Name table;
    std::optional<Name> alias;
    std::optional<Name> left_qualifier;
    Name left_column;
    std::optional<Name> right_qualifier;
    Name right_column;
    std::shared_ptr<Select> derived_subquery;
    std::shared_ptr<Expr> on_expr;
};

struct CteDef {
    Name name;
    std::vector<Name> column_aliases;
    std::shared_ptr<Select> query;
    bool recursive = false;
};

struct SetOp {
    bool all = false;
    std::shared_ptr<Select> right;
};

struct Select {
    Name table;
    bool all_columns = false;
    std::vector<Name> columns;
    std::optional<Predicate> where;
    std::optional<std::size_t> limit = std::nullopt;
    std::size_t offset = 0;
    std::optional<Name> table_alias = std::nullopt;
    std::vector<SelectItem> items{};
    std::optional<JoinClause> join = std::nullopt;
    std::vector<SelectItem> group_by{};
    bool has_from = true;

    bool distinct = false;
    std::vector<CteDef> ctes{};
    std::shared_ptr<Select> from_subquery;
    std::vector<JoinClause> joins{};
    std::shared_ptr<Expr> where_expr;
    std::vector<std::shared_ptr<Expr>> group_by_exprs{};
    std::shared_ptr<Expr> having_expr;
    std::vector<OrderByItem> order_by{};
    std::vector<SetOp> unions{};
};

struct Insert {
    Name table;
    // An empty list means the schema's column order.
    std::vector<Name> columns;
    std::vector<std::vector<Literal>> rows;
    std::shared_ptr<Select> select_source;
};

struct Assignment {
    Name column;
    Literal value;
    std::shared_ptr<Expr> expr;
};

struct Update {
    Name table;
    std::vector<Assignment> assignments;
    std::optional<Predicate> where;
    std::shared_ptr<Expr> where_expr;
};

struct Delete {
    Name table;
    std::optional<Predicate> where;
    std::optional<std::size_t> limit = std::nullopt;
    std::shared_ptr<Expr> where_expr;
};

struct Explain {
    std::shared_ptr<Select> select;
};

enum class RoutineKind { Procedure, Function };
enum class RoutineSecurity : std::uint8_t { Invoker = 0, Definer = 1 };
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
    RoutineSecurity security = RoutineSecurity::Invoker;
    std::string definer;
    std::string body;
    bool replace = false;
};

struct DropRoutine {
    RoutineKind kind;
    Name name;
};

struct CallRoutine {
    Name routine;
    std::vector<Literal> args;
};

struct ChangeRoutinePrivilege {
    RoutineKind kind = RoutineKind::Procedure;
    Name routine;
    Name role;
    bool revoke = false;
};

using Statement = std::variant<CreateTable, DropTable, AlterTableStorage, Select, Insert, RoutineSignature, DropRoutine,
                               CallRoutine, ChangeRoutinePrivilege, Update, Delete, CreateIndex, DropIndex, CreateUser,
                               CreateRole, ChangeMembership, ChangeTablePrivileges, AlterUserPassword, DropUser, DropRole,
                               Explain>;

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
