#pragma once

#include "ugarit/dbms/storage_kind.hpp"
#include "ugarit/framework/options.hpp"
#include "ugarit/framework/partitions.hpp"
#include "ugarit/framework/aggregates.hpp"
#include "ugarit/framework/catalog.hpp"
#include "ugarit/framework/filter.hpp"
#include "ugarit/framework/index_kind.hpp"
#include "ugarit/framework/logical_types.hpp"
#include "ugarit/framework/times.hpp"
#include "ugarit/framework/training.hpp"
#include "ugarit/framework/value.hpp"
#include "ugaritscript/types.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace ugarit::script {
struct Package;
}

namespace ugarit::dbms::sql {

struct Select;

struct Name {
    std::string text;
    std::size_t offset = 0;
};

using framework::Value;

struct Literal {
    // std::monostate is SQL NULL. A quoted string always remains text.
    Value value;
    std::size_t offset = 0;
    bool binary = false; // X'00FF': the text holds bytes, for a BLOB column
    bool rounded = false; // A number with more digits than a DOUBLE keeps
};

using framework::ColumnKind;
using framework::LogicalType;
using framework::QueryResult;

enum class PredicateOp { Equal, IsNull, IsNotNull };

struct Predicate {
    Name column;
    PredicateOp op;
    Literal operand;
    std::optional<Name> qualifier = std::nullopt;
};

enum class OnDeleteAction : std::uint8_t { Restrict = 0, Cascade = 1 };

struct ColumnExtDef {
    std::string name;
    LogicalType logical_type = LogicalType::Native;
    std::uint8_t precision = 0;
    std::uint8_t scale = 0;
    std::optional<Literal> default_value;
    std::string check_sql;
    std::string text_language{}; // Of its full-text index. Not stored here.
};

struct ForeignKeyDef {
    std::string name;
    std::vector<std::string> columns;
    std::string ref_table;
    std::vector<std::string> ref_columns;
    OnDeleteAction on_delete = OnDeleteAction::Restrict;
};

using PartitionKind = framework::partitions::Kind;

// On which servers of a cluster the rows of a partition are
struct Copies {
    std::uint32_t count = 0;          // 0: on all of them
    std::vector<std::string> servers; // Only on these. Empty: on any
};

struct PartitionSpec {
    PartitionKind kind = PartitionKind::None;
    std::string column;
    std::uint32_t hash_buckets = 4;
    std::optional<Copies> copies{};
};

struct CreateTable {
    Name table;
    std::vector<framework::ColumnDef> columns;
    ugarit::dbms::TableStorageKind storage_kind = ugarit::dbms::TableStorageKind::Column;
    std::vector<ColumnExtDef> column_ext{};
    std::vector<std::string> composite_pk{};
    std::vector<ForeignKeyDef> foreign_keys{};
    std::vector<std::string> table_checks{};
    std::vector<std::string> check_names{}; // Of the same checks. Empty: it has none.
    std::optional<PartitionSpec> partition_by = std::nullopt;
};

struct CreatePartition {
    Name name;
    Name parent_table;
    Literal from_value; // NULL: MINVALUE, or MAXVALUE below
    Literal to_value;
};

// Removes a partition with its rows, or makes a table of its own of it
struct AlterPartition {
    Name table;
    Name partition;
    bool detach = false;
};

// Partitions whose times are all older are removed by themselves.
struct AlterRetention {
    Name table;
    std::string interval; // Empty: they stay
};

// Divides the partitions of a table over the servers of a cluster.
struct AlterCopies {
    Name table;
    std::optional<Name> partition; // Only this one, which has no number of copies of its own
    Copies copies;
};

struct DropTable {
    Name table;
    bool cascade = false;
    bool foreign = false;
};

using ForeignOptions = framework::Options;

// Where foreign tables are
struct CreateServer {
    Name name;
    std::string source; // csv, parquet, postgresql or odbc
    ForeignOptions options{};
};

struct DropServer {
    Name name;
    bool cascade = false;
};

struct CreateForeignTable {
    CreateTable table;
    std::vector<std::string> source_columns{}; // Empty: as the file has them
    std::string server{};
    ForeignOptions options{};
};

// Keeps the changes of tables for other programs
struct CreateStream {
    Name name;
    std::vector<Name> tables;
    std::string keep{}; // An interval. Empty: all of them
};

struct DropStream {
    Name name;
};

struct CreatePipe {
    Name name;
    Name server;
    std::string topic;
    std::string statement{}; // INSERT ... SELECT, which reads the table messages
    bool from_last = false;  // Only messages from now on
    bool skips_errors = false;
    std::string stream{};    // Instead of the statement: its changes go to the topic
};

struct AlterPipe {
    enum class Action { Pause, Resume, StartFirst, StartLast };
    Name name;
    Action action;
};

struct DropPipe {
    Name name;
};

using ModelTraining = framework::training::Wanted;

// A trained model in the ONNX format, from a file of the server or from a query with one value. Or
// one that is trained now, with all rows of the query.
struct CreateModel {
    Name name;
    std::string file{};
    std::shared_ptr<Select> query{};
    bool replace = false;
    std::optional<ModelTraining> training{};
};

struct DropModel {
    Name name;
};

struct AlterTableStorage {
    Name table;
    ugarit::dbms::TableStorageKind storage_kind = ugarit::dbms::TableStorageKind::Column;
};

struct AlterTableAddColumn {
    Name table;
    framework::ColumnDef column;
    ColumnExtDef column_ext;
    std::optional<ForeignKeyDef> fk;
};

struct AlterTableDropColumn {
    Name table;
    Name column;
};

// The other changes of a table: names, the type and the rules of a column, and constraints
struct AlterTableChange {
    enum class Kind : std::uint8_t {
        RenameTable, RenameColumn, RenameConstraint, SetType, SetDefault, DropDefault, SetNotNull, DropNotNull,
        AddCheck, AddForeignKey, AddUnique, AddPrimaryKey, DropConstraint
    };
    Name table;
    Kind kind = Kind::RenameTable;
    Name name{};     // The column or the constraint
    Name new_name{};
    framework::ColumnDef type{};
    ColumnExtDef type_ext{}; // Also the new DEFAULT
    std::string using_sql{}; // What gives the values of the new type
    ForeignKeyDef key{};
    std::string check{};
    std::vector<std::string> columns{};
    bool if_exists = false;
    bool quality = false; // A quality rule, which leaves the rows that are there
};

using framework::indexes::IndexKind;

struct CreateIndex {
    Name name;
    Name table;
    Name column;
    bool unique;
    std::vector<Name> columns{};
    IndexKind kind = IndexKind::BTree;
    std::string language{}; // Of a full-text index
};

struct CreateView {
    Name name;
    std::string select_sql;
    bool replace = false;
};

struct DropView {
    Name name;
};

// A table of vertices or edges in a property graph
struct GraphElement {
    struct Label {
        std::string name;
        bool all_columns = true;
        std::vector<std::string> except{};
        std::vector<std::pair<std::string, std::string>> properties{}; // Name and column
    };
    struct End { // Of an edge
        std::string vertex{};
        std::vector<std::string> columns{};    // Of the edge
        std::vector<std::string> references{}; // Of the vertex
    };
    Name table;
    std::string alias{};
    std::vector<std::string> key{};
    std::vector<Label> labels{};
    End source{}, destination{};
};

struct CreateGraph {
    Name name;
    std::vector<GraphElement> vertices{};
    std::vector<GraphElement> edges{};
    bool replace = false;
};

struct DropGraph {
    Name name;
};

// Which vertices and edges a path can use more than once
enum class PathMode { Walk, Trail, Acyclic, Simple };

enum class TriggerTiming : std::uint8_t { Before = 0, After = 1 };
enum class TriggerEvent : std::uint8_t { Insert = 0, Update = 1, Delete = 2 };

struct CreateTrigger {
    Name name;
    Name table;
    TriggerTiming timing = TriggerTiming::After;
    TriggerEvent event = TriggerEvent::Insert;
    std::string definer;
    std::string body;
    bool replace = false;
    bool for_statement = false; // Once for a statement, with the tables new_table and old_table
    std::size_t first_line = 1;
};

struct DropTrigger {
    Name name;
    std::optional<Name> table;
    bool of_database = false; // ON DATABASE, unless a table has this name
};

enum class DdlEvent : std::uint8_t { Create = 1, Alter = 2, Drop = 4 };

// Runs before or after each statement that creates, alters or drops something. It sees the row EVENT.
struct CreateDdlTrigger {
    Name name;
    TriggerTiming timing = TriggerTiming::After;
    std::uint8_t events = 0; // DdlEvent
    std::string definer;
    std::string body;
    bool replace = false;
    std::size_t first_line = 1;
};

struct CopyTable {
    Name table; // Empty for COPY (SELECT ...) TO
    std::vector<Name> columns;
    std::string path; // Empty for TO STDOUT, which gives the lines as rows
    bool from_file = true;
    bool header = false;
    std::shared_ptr<Select> query; // What COPY TO writes
    char delimiter = ',';
    std::optional<std::string> null_text; // Without it, an empty field without quotes is NULL.
    // Of COPY FROM
    bool skip_errors = false;
    std::optional<Name> reject_table; // Gets the lines that are left out
    std::optional<std::uint64_t> reject_limit;
    std::uint64_t batch = 0; // Lines in each transaction. 0: all in one
};

struct ShowTables {};

// ---- Governance ----

struct CreateQualityRule {
    Name name, table;
    std::string condition;     // Of CHECK
    std::vector<Name> columns; // Of UNIQUE
    bool refuse = false;
    std::optional<double> at_least; // Percent
    std::string every;
    bool replace = false;
};
struct DropQualityRule {
    Name name, table;
};
struct CheckQuality {
    std::optional<Name> table; // None: all tables
};

struct DomainRequirements {
    bool key = false, labels = false, audit = false, retention = false;
    std::optional<double> quality;
};
struct DomainGuard {
    bool requirements = false, drops = false, where = false;
    std::optional<std::uint64_t> rows;
};
// CREATE and ALTER DATA DOMAIN. Of ALTER only the parts that it names are there.
struct DefineDomain {
    Name name;
    std::optional<Name> owner{};
    std::optional<std::string> purpose{};
    std::optional<DomainRequirements> requirements{};
    std::optional<DomainGuard> guard{};
    bool alter = false, replace = false;
};
struct DropDomain {
    Name name;
};
struct SetTableDomain {
    Name table;
    std::optional<Name> domain; // None: NULL
};

// Session settings, not stored. An empty list means the default, public.
struct SetSearchPath {
    std::vector<std::string> schemas;
};
struct ShowSearchPath {};

// How long a statement waits for a lock. 0 means an error at once.
struct SetLockTimeout {
    std::int64_t milliseconds = 0;
};
struct ShowLockTimeout {};

// How many threads a query may use. Empty: as many as the server allows.
struct SetParallelWorkers {
    std::optional<std::size_t> count;
};
struct ShowParallelWorkers {};
// "main" or "standby". For drivers that look for one of them, so every user may ask.
struct ShowServerRole {};

// Held until the transaction ends.
struct LockTable {
    std::vector<Name> tables;
    bool exclusive = true;
    std::optional<std::int64_t> wait_ms = std::nullopt;
};

struct DropIndex {
    Name name;
    Name table;
};

struct CreateUser {
    Name user;
    bool admin = false;
    std::string verifier; // Empty when the password comes beside the statement
};

struct AlterUserPassword {
    Name user;
    std::string verifier;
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
    std::vector<Name> columns{};
};

enum class TxControlKind : std::uint8_t { Begin, Commit, Rollback, Savepoint, RollbackTo, Release, Prepare, CommitPrepared, RollbackPrepared };

struct TxControl {
    TxControlKind kind = TxControlKind::Begin;
    std::string savepoint_name; // Or that of a prepared transaction
};

struct CreatePolicy {
    Name name;
    Name table;
    std::optional<Name> role;
    std::string using_sql;
    bool replace = false;
};

struct DropPolicy {
    Name name;
    Name table;
};

struct CreateMaskingPolicy {
    Name name;
    Name table;
    Name column;
    Literal mask_value;
    std::optional<Name> exempt_role;
    bool replace = false;
};

struct DropMaskingPolicy {
    Name name;
    Name table;
};

// LABEL ON COLUMN table.column IS 'level', or LABEL ON ROLE role IS 'level'
struct LabelColumn {
    Name table; // Or the role
    Name column;
    std::optional<std::string> label; // Without one, IS NULL removes the label.
    bool on_role = false;
};

struct CreateAuditPolicy {
    Name name;
    std::optional<Name> table;
};

struct DropAuditPolicy {
    Name name;
};

enum class JoinKind { Inner, Left, Right, Full, Cross };
using AggregateFunc = framework::aggregates::AggregateFunc;

struct Expr;

enum class UnaryOp { Neg, Plus, Not, IsNull, IsNotNull };
using framework::BinaryOp;

struct OrderByItem {
    std::shared_ptr<Expr> expr;
    bool desc = false;
    std::optional<bool> nulls_first;
};

using framework::times::FrameBound;
using framework::times::WindowFrame;

struct WindowSpec {
    std::vector<std::shared_ptr<Expr>> partition_by;
    std::vector<OrderByItem> order_by;
    std::optional<WindowFrame> frame{};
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
    std::optional<WindowSpec> window; // Of an aggregate function: only its ORDER BY
    bool ignore_nulls = false; // FIRST_VALUE and LAST_VALUE
    std::uint32_t height = 1; // Levels in this tree, including subqueries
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
    std::shared_ptr<const QueryResult> rows; // A table variable of a script. There is no query then
};

struct SetOp {
    bool all = false;
    std::shared_ptr<Select> right;
};

// FOR UPDATE and FOR SHARE. No list means the rows of every table in FROM.
struct RowLocks {
    bool exclusive = true;
    std::vector<Name> of{};
    std::optional<std::int64_t> wait_ms = std::nullopt; // NOWAIT is 0. Without a value the session decides.
};

// A function in FROM. It is a query without FROM of its own, whose items are the arguments.
// GRAPH_TABLE as it is written
struct GraphPattern {
    enum class Direction { Right, Left, Any };
    struct Element {
        bool edge = false;
        std::string variable{}; // Empty without a name
        std::vector<std::string> labels{};
        std::shared_ptr<Expr> where{};
        Direction direction = Direction::Right;
        bool repeated = false; // An edge with a quantifier such as {1,3} or +
        std::uint32_t least = 1;
        std::optional<std::uint32_t> most = 1U;
        std::size_t offset = 0;
    };
    std::string name{}; // Of the path
    PathMode mode = PathMode::Walk;
    bool shortest = false;
    std::vector<Element> elements{}; // Vertex, edge, vertex and so on
};

struct GraphTable {
    Name graph;
    std::vector<GraphPattern> patterns{};
    std::shared_ptr<Expr> where{};
    std::vector<SelectItem> columns{};
};

// Edges of one table, for paths
struct PathEdges {
    std::shared_ptr<Select> query{}; // The key of the vertex where it begins, that where it ends, and the values
    std::size_t source = 0, destination = 0; // Numbers of the tables of vertices
    std::size_t source_columns = 0, destination_columns = 0;
    bool forward = true, backward = false;   // Ways in which a path can use them
};

struct TableFunction {
    enum class Kind { Series, XmlTable, Paths, Changes, JsonTable, Routine, Forecast, ForecastCheck };
    struct PathValue {
        enum class Kind { Count, Sum, Avg, Min, Max, List };
        Kind kind = Kind::Count;
        std::string separator{}; // List
    };
    struct XmlColumn {
        std::string path;
        bool number = false;          // FOR ORDINALITY
        bool required = false;        // NOT NULL
        bool exists = false;          // JSON_TABLE: whether the path finds something
        std::size_t default_item = 0; // Or 0
    };
    Kind kind = Kind::Series;
    std::vector<framework::ColumnDef> columns; // Of its rows
    std::vector<ColumnExtDef> types{};         // Of the columns, when they have others than those of columns
    std::vector<XmlColumn> xml{};
    std::string spaces{};                      // The namespaces, for the beginning of each path
    // Paths: the arguments are the key of the first vertex. The rows have the key of the last one, the length and the values.
    std::vector<PathEdges> edges{};
    std::vector<PathValue> values{};
    std::size_t first_table = 0, last_table = 0;
    PathMode mode = PathMode::Walk;
    bool shortest = false;
    bool reversed = false; // The query is written from the last vertex to the first one.
    std::uint32_t least = 1;
    std::optional<std::uint32_t> most{};
    bool of_times = false;                     // Series: times, else numbers
    std::string stream{};                      // Changes
    std::string routine{};                     // Routine: a FUNCTION that RETURNS TABLE. The columns are looked up.
    std::vector<std::string> names{};          // Routine: other names for the columns
    bool lateral = false; // An argument can depend on the tables before it. Then it runs for each of their rows.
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
    // Of ROLLUP, CUBE and GROUPING SETS: the keys of each set, as places in group_by_exprs. Empty: one set with all
    std::vector<std::vector<std::uint32_t>> group_sets{};
    std::shared_ptr<Expr> having_expr;
    std::vector<OrderByItem> order_by{};
    std::vector<SetOp> unions{};
    std::optional<RowLocks> locks = std::nullopt;
    std::shared_ptr<const TableFunction> function{};
    std::shared_ptr<const GraphTable> graph{}; // Then all the rest is empty.
};

struct Assignment {
    Name column;
    Literal value;
    std::shared_ptr<Expr> expr;
};

// ON CONFLICT (columns) DO NOTHING, or DO UPDATE SET ... WHERE ...
struct OnConflict {
    std::vector<Name> columns; // Of a unique key. Empty: any of them, for DO NOTHING
    bool update = false;
    std::vector<Assignment> assignments; // excluded is the new row.
    std::shared_ptr<Expr> where;
};

struct Insert {
    Name table;
    // An empty list means the schema's column order.
    std::vector<Name> columns;
    std::vector<std::vector<Literal>> rows;
    std::shared_ptr<Select> select_source;
    std::shared_ptr<OnConflict> on_conflict{};
};

enum class MergeAction : std::uint8_t { Nothing, Update, Delete, Insert };

// WHEN [NOT] MATCHED [AND condition] THEN ...
struct MergeWhen {
    bool matched = true;
    std::shared_ptr<Expr> condition;
    MergeAction action = MergeAction::Nothing;
    std::vector<Assignment> assignments;
    std::vector<Name> columns; // Of INSERT. Empty: all of them
    std::vector<std::shared_ptr<Expr>> values;
};

struct Merge {
    Name table;
    std::optional<Name> alias;
    std::shared_ptr<Select> source; // SELECT * FROM what stands after USING
    std::string source_name;
    std::shared_ptr<Expr> on;
    std::vector<MergeWhen> whens;
};

struct Update {
    Name table;
    std::vector<Assignment> assignments;
    std::optional<Predicate> where;
    std::shared_ptr<Expr> where_expr;
    std::vector<CteDef> tables{}; // Variables of a script that its queries read
};

struct Delete {
    Name table;
    std::optional<Predicate> where;
    std::optional<std::size_t> limit = std::nullopt;
    std::shared_ptr<Expr> where_expr;
    std::vector<CteDef> tables{};
};

struct Explain {
    std::shared_ptr<Select> select;
    bool analyze = false;
    bool logical = false; // What is calculated, not how
};

struct PrepareStmt {
    Name name;
    std::string sql_template;
};

struct ExecuteStmt {
    Name name;
    std::vector<Literal> params;
};

struct DeallocateStmt {
    Name name;
};

struct AnalyzeTable {
    Name table;
};

// Without a table: the whole database
struct VacuumStmt {
    std::optional<Name> table = std::nullopt;
};

// REINDEX and CHECK, of one index or of all indexes of a table
struct Reindex {
    Name table;
    std::optional<Name> index = std::nullopt;
    bool only_check = false;
};

struct ShowHealth {};

// ALTER DATABASE CHANGE KEY
struct ChangeKey {};

struct BackupDatabase {
    std::string path; // On the server
};

struct CreateSchema {
    Name name;
};

struct DropSchema {
    Name name;
};

struct CreateSequence {
    Name name;
    std::int64_t start_with = 1;
    std::int64_t increment_by = 1;
};

struct DropSequence {
    Name name;
};

struct CreateMaterializedView {
    Name name;
    std::string query_sql;
    std::shared_ptr<Select> query;
    bool replace = false;
    bool continuous = false; // It follows the changes of its table.
};

struct RefreshMaterializedView {
    Name name;
};

struct DropMaterializedView {
    Name name;
    bool cascade = false;
};

enum class RoutineKind { Procedure, Function };
enum class RoutineSecurity : std::uint8_t { Invoker = 0, Definer = 1 };
enum class ParameterMode : std::uint8_t { In = 0, Out = 1, InOut = 2 };

struct TableType {
    std::vector<framework::ColumnDef> columns;
};

// The last one is for types that only UgaritScript has, such as DECIMAL(10,2) or a list.
using RoutineType = std::variant<framework::ColumnType, TableType, script::Type>;

struct RoutineParameter {
    Name name;
    ParameterMode mode;
    RoutineType type;
    std::string default_value{}; // An expression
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
    int revision = script::current_revision; // Of UgaritScript, when the routine was created
    std::size_t first_line = 1;              // Of the body in the statement
    std::shared_ptr<const script::Package> package{}; // It is a part of this one.
    script::Language language = script::Language::UgaritScript;
};

struct DropRoutine {
    RoutineKind kind;
    Name name;
};

// Routines and variables under one name. Its routines are called package.routine.
struct CreatePackage {
    Name name;
    RoutineSecurity security = RoutineSecurity::Invoker;
    std::string definer;
    std::string body;
    std::size_t first_line = 1;
    bool replace = false;
};

struct DropPackage {
    Name name;
};

struct CallRoutine {
    enum class Watch : std::uint8_t { None, Profile, Debug };
    Name routine;
    std::vector<Literal> args;
    std::vector<std::string> expressions{}; // Those that are not literals, or empty ones
    Watch watch = Watch::None;
};

// DO BEGIN ... END: a script without a name
struct DoBlock {
    std::string body;
    std::size_t first_line = 1;
    CallRoutine::Watch watch = CallRoutine::Watch::None;
};

// DEBUG START CALL or DO, and what is said to a script that stands still
struct DebugCommand {
    enum class Kind : std::uint8_t { Start, Into, Over, Out, Continue, Show, Print, Set, BreakAt, BreakList, BreakDrop, End };
    Kind kind = Kind::Show;
    std::string text{};    // Start: CALL or DO, at its place in the statement. Else an expression
    std::string target{};  // Set
    std::string routine{}; // BreakAt: empty for the one that stands still
    std::size_t number = 0; // BreakAt: the line. BreakDrop: the breakpoint, or 0 for all
};

// CHECK ROUTINES, or a single one: the tables, columns and routines that scripts name and that do not exist
struct CheckRoutines {
    enum class Kind : std::uint8_t { All, Procedure, Function, Package };
    Kind kind = Kind::All;
    std::string name{};
};

// RUN TESTS: calls the procedures test_... and takes their changes back
struct RunTests {
    std::string pattern{}; // For LIKE
};

// SET script_max_steps and script_max_iterations. Without a value the usual one.
struct SetScriptLimit {
    enum class Limit : std::uint8_t { Steps, Iterations };
    Limit limit = Limit::Steps;
    std::optional<std::size_t> value{};
};

struct ShowScriptLimit {
    SetScriptLimit::Limit limit = SetScriptLimit::Limit::Steps;
};

// A statement that runs again and again
struct CreateJob {
    Name name;
    std::string every;     // An interval
    std::string first{};   // A timestamp, or now
    std::string statement; // CALL or DO
    bool replace = false;
};

struct AlterJob {
    enum class Action : std::uint8_t { Pause, Resume, Run };
    Name name;
    Action action = Action::Pause;
};

struct DropJob {
    Name name;
};

struct ChangeRoutinePrivilege {
    RoutineKind kind = RoutineKind::Procedure;
    Name routine;
    Name role;
    bool revoke = false;
    bool package = false; // All public routines of one
};

struct ChangeSequencePrivilege {
    Name sequence;
    Name role;
    bool revoke = false;
};

struct ChangeModelPrivilege {
    Name model;
    Name role;
    bool revoke = false;
};

struct ChangeStreamPrivilege {
    Name stream;
    Name role;
    bool revoke = false;
};

struct ChangeServerPrivilege {
    Name server;
    Name role;
    bool revoke = false;
};

using Statement = std::variant<CreateTable, DropTable, AlterTableStorage, Select, Insert, Merge, RoutineSignature, DropRoutine,
                               CallRoutine, ChangeRoutinePrivilege, Update, Delete, CreateIndex, DropIndex, CreateUser,
                               CreateRole, ChangeMembership, ChangeTablePrivileges, AlterUserPassword, DropUser, DropRole,
                               Explain, AlterTableAddColumn, AlterTableDropColumn, AlterTableChange, CreateView, DropView,
                               CreateTrigger, DropTrigger, CopyTable, ShowTables,
                               TxControl, CreatePolicy, DropPolicy, CreateMaskingPolicy, DropMaskingPolicy,
                               LabelColumn, CreateAuditPolicy, DropAuditPolicy, CreatePartition, AlterPartition, AlterRetention, AlterCopies,
                               PrepareStmt, ExecuteStmt, DeallocateStmt, AnalyzeTable, VacuumStmt, ShowHealth,
                               CreateSchema, DropSchema, CreateSequence, DropSequence,
                               CreateMaterializedView, RefreshMaterializedView, DropMaterializedView,
                               ChangeSequencePrivilege, SetSearchPath, ShowSearchPath, BackupDatabase, ChangeKey,
                               SetLockTimeout, ShowLockTimeout, SetParallelWorkers, ShowParallelWorkers, ShowServerRole, LockTable, Reindex,
                               CreateGraph, DropGraph, CreateServer, DropServer, CreateForeignTable, ChangeServerPrivilege,
                               CreateStream, DropStream, CreatePipe, AlterPipe, DropPipe, ChangeStreamPrivilege, CreateModel, DropModel, ChangeModelPrivilege,
                               CreateQualityRule, DropQualityRule, CheckQuality, DefineDomain, DropDomain, SetTableDomain,
                               CreatePackage, DropPackage, DoBlock, RunTests, SetScriptLimit, ShowScriptLimit, CreateJob, AlterJob, DropJob,
                               CreateDdlTrigger, DebugCommand, CheckRoutines>;

// A table or view that a statement names without a schema.
struct BareTableName {
    std::string text;
    bool declared = false; // The statement creates it
};

// Parses one statement. The output is replaced only on success. bare_names
// receives the table names without a schema by their offset.
[[nodiscard]] framework::Status parse(std::string_view input, Statement &out,
                                      std::map<std::size_t, BareTableName> *bare_names = nullptr);

// In the text of an expression about the rows of one table, such as a CHECK
[[nodiscard]] bool mentions(std::string_view text, std::string_view name);
[[nodiscard]] std::string rename_column(std::string_view text, std::string_view column, std::string_view new_name);
[[nodiscard]] std::string quoted_name(std::string_view name);

struct BoundPredicate {
    std::size_t column_index;
    PredicateOp op;
    Literal operand;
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
[[nodiscard]] framework::Status bind_insert(const Insert &statement,
                                            const framework::Catalog &catalog,
                                            const framework::MvccTransaction &tx,
                                            BoundInsert &out,
                                            const std::vector<ColumnExtDef> &exts = {});

[[nodiscard]] framework::Status bind_update(const Update &statement,
                                            const framework::Catalog &catalog,
                                            const framework::MvccTransaction &tx,
                                            BoundMutation &out);

[[nodiscard]] framework::Status bind_delete(const Delete &statement,
                                            const framework::Catalog &catalog,
                                            const framework::MvccTransaction &tx,
                                            BoundMutation &out);

} // namespace ugarit::dbms::sql
