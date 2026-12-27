#include "graphs.hpp"

#include "sql_table_meta.hpp"
#include "statement_context.hpp"

#include <algorithm>
#include <bit>
#include <cmath>
#include <deque>
#include <map>
#include <set>

namespace ugarit::dbms::graphs {
namespace {

using framework::Catalog;
using framework::ColumnType;
using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;
using framework::TableSchema;
using sql::BinaryOp;
using sql::CreateGraph;
using sql::Expr;
using sql::GraphElement;
using sql::GraphPattern;
using sql::GraphTable;
using sql::Name;
using sql::PathMode;
using sql::Select;
using sql::TableFunction;
using sql::Value;
using ExprPtr = std::shared_ptr<Expr>;
using Direction = GraphPattern::Direction;
using PathValue = TableFunction::PathValue;

Status failure(ugarit_status_t code, std::string message) { return Status::Error(code, framework::StatusDetail::NONE, std::move(message)); }
Status invalid(std::string message) { return failure(UGARIT_ERR_INVALID_ARG, std::move(message)); }

constexpr const char *source_alias = "\x01s", *destination_alias = "\x01" "d";

bool has(const std::vector<std::string> &names, const std::string &name) { return std::ranges::find(names, name) != names.end(); }

const framework::ColumnDef *column_of(const TableSchema &table, const std::string &name) {
    const auto it = std::ranges::find(table.columns, name, &framework::ColumnDef::name);
    return it == table.columns.end() ? nullptr : &*it;
}

template <typename Elements>
std::size_t find_element(const Elements &elements, const std::string &alias) {
    return static_cast<std::size_t>(std::ranges::find(elements, alias, &GraphElement::alias) - elements.begin());
}

// ---- The definition ----

struct StoredTable {
    TableSchema schema;
    sql_meta::TableExtendedMeta meta;
};

Status complete_element(GraphElement &element, const StoredTable &table) {
    const auto exist = [&](const std::vector<std::string> &columns) {
        std::set<std::string> seen;
        for (const auto &column : columns) {
            if (column_of(table.schema, column) == nullptr) return failure(UGARIT_ERR_NOT_FOUND, "Unknown column " + element.table.text + "." + column);
            if (!seen.insert(column).second) return invalid("Duplicate column " + column);
        }
        return Status::Ok();
    };
    if (element.key.empty()) {
        element.key = table.meta.composite_pk;
        for (const auto &column : table.schema.columns) {
            if (element.key.empty() && column.primary_key) element.key.push_back(column.name);
        }
        if (element.key.empty()) return invalid("Table " + element.table.text + " has no primary key, so it needs KEY (columns)");
    }
    auto status = exist(element.key);
    if (element.labels.empty()) element.labels.push_back({element.alias});
    std::set<std::string> labels;
    std::map<std::string, std::string> properties;
    for (auto &label : element.labels) {
        if (!labels.insert(label.name).second) return invalid("Label " + label.name + " is given twice");
        if (status.ok()) status = exist(label.except);
        if (label.all_columns) {
            for (const auto &column : table.schema.columns) {
                if (!has(label.except, column.name)) label.properties.emplace_back(column.name, column.name);
            }
            label.all_columns = false;
            label.except.clear();
        }
        std::set<std::string> names;
        for (const auto &[property, column] : label.properties) {
            if (status.ok()) status = exist({column});
            if (!names.insert(property).second) return invalid("Duplicate property " + property);
            if (properties.emplace(property, column).first->second != column) {
                return invalid("Property " + property + " of " + element.alias + " means different columns in two labels");
            }
        }
    }
    return status;
}

Status complete_end(GraphElement::End &end, const GraphElement &edge, const StoredTable &table, const CreateGraph &graph,
                    const std::vector<StoredTable> &vertices) {
    const auto number = find_element(graph.vertices, end.vertex);
    if (number == graph.vertices.size()) return failure(UGARIT_ERR_NOT_FOUND, "Unknown table of vertices " + end.vertex + " at " + edge.alias);
    const auto &vertex = graph.vertices[number];
    if (end.columns.empty()) {
        const sql::ForeignKeyDef *found = nullptr;
        for (const auto &key : table.meta.foreign_keys) {
            if (key.ref_table != vertex.table.text) continue;
            if (found != nullptr) return invalid("Table " + edge.table.text + " has more than one foreign key to " + end.vertex + ", so name the columns with KEY");
            found = &key;
        }
        if (found == nullptr) return invalid("Table " + edge.table.text + " has no foreign key to " + end.vertex + ", so name the columns with KEY");
        end.columns = found->columns;
        end.references = found->ref_columns;
    }
    if (end.references.empty()) end.references = vertex.key;
    if (end.columns.size() != end.references.size()) return invalid("An edge of " + edge.alias + " and the key of " + end.vertex + " have different numbers of columns");
    for (std::size_t i = 0; i < end.columns.size(); ++i) {
        const auto *from = column_of(table.schema, end.columns[i]);
        const auto *to = column_of(vertices[number].schema, end.references[i]);
        if (from == nullptr) return failure(UGARIT_ERR_NOT_FOUND, "Unknown column " + edge.table.text + "." + end.columns[i]);
        if (to == nullptr) return failure(UGARIT_ERR_NOT_FOUND, "Unknown column " + vertex.table.text + "." + end.references[i]);
        if (from->type != to->type) return invalid("Columns " + end.columns[i] + " and " + end.references[i] + " have different types");
    }
    return Status::Ok();
}

std::string as_identifier(std::string_view name) {
    std::string text = "\"";
    for (const char c : name) text.append(c == '"' ? 2U : 1U, c);
    return text + '"';
}

std::string object(std::string_view name) {
    const auto dot = name.find('.');
    return dot == std::string_view::npos ? as_identifier(name) : as_identifier(name.substr(0, dot)) + '.' + as_identifier(name.substr(dot + 1U));
}

std::string list(const std::vector<std::string> &names) {
    std::string text = "(";
    for (const auto &name : names) text += (text.size() > 1U ? ", " : "") + as_identifier(name);
    return text + ')';
}

std::string elements_text(const std::vector<GraphElement> &elements, bool edges) {
    std::string text;
    for (const auto &element : elements) {
        text += (text.empty() ? "" : ", ") + object(element.table.text) + " AS " + as_identifier(element.alias) + " KEY " + list(element.key);
        if (edges) {
            text += " SOURCE KEY " + list(element.source.columns) + " REFERENCES " + as_identifier(element.source.vertex) + ' ' + list(element.source.references);
            text += " DESTINATION KEY " + list(element.destination.columns) + " REFERENCES " + as_identifier(element.destination.vertex) + ' ' +
                    list(element.destination.references);
        }
        for (const auto &label : element.labels) {
            text += " LABEL " + as_identifier(label.name);
            if (label.properties.empty()) text += " NO PROPERTIES";
            std::string properties;
            for (const auto &[property, column] : label.properties) {
                properties += (properties.empty() ? "" : ", ") + as_identifier(column) + (property == column ? "" : " AS " + as_identifier(property));
            }
            if (!properties.empty()) text += " PROPERTIES (" + properties + ')';
        }
    }
    return '(' + text + ')';
}

// ---- The query ----

ExprPtr column(const std::string &source, const std::string &name) {
    auto expr = std::make_shared<Expr>();
    expr->kind = Expr::Kind::ColumnRef;
    expr->qualifier = Name{source, 0};
    expr->column = Name{name, 0};
    return expr;
}

ExprPtr constant(Value value) {
    auto expr = std::make_shared<Expr>();
    expr->literal.value = std::move(value);
    return expr;
}

ExprPtr binary(BinaryOp op, ExprPtr left, ExprPtr right) {
    auto expr = std::make_shared<Expr>();
    expr->kind = Expr::Kind::Binary;
    expr->binary_op = op;
    expr->height = std::max(left->height, right->height) + 1U;
    expr->lhs = std::move(left);
    expr->rhs = std::move(right);
    return expr;
}

ExprPtr both(ExprPtr left, ExprPtr right) { return !left ? right : !right ? left : binary(BinaryOp::And, std::move(left), std::move(right)); }

ExprPtr same(const std::string &left, const std::vector<std::string> &left_columns, const std::string &right,
             const std::vector<std::string> &right_columns) {
    ExprPtr result;
    for (std::size_t i = 0; i < left_columns.size(); ++i) {
        result = both(std::move(result), binary(BinaryOp::Eq, column(left, left_columns[i]), column(right, right_columns[i])));
    }
    return result;
}

ExprPtr cast(ExprPtr operand, ColumnType type) {
    auto expr = std::make_shared<Expr>();
    expr->kind = Expr::Kind::Cast;
    expr->cast_type = type;
    expr->height = operand->height + 1U;
    expr->lhs = std::move(operand);
    return expr;
}

sql::SelectItem item(ExprPtr expr, const std::string &alias) {
    sql::SelectItem result;
    if (expr->kind == Expr::Kind::ColumnRef) {
        result.qualifier = expr->qualifier;
        result.column = expr->column;
    } else {
        result.column = Name{"expr", expr->offset};
    }
    result.expr = std::move(expr);
    result.alias = Name{alias, 0};
    return result;
}

void add_source(Select &query, const std::string &table, const std::string &alias, std::shared_ptr<Select> derived, ExprPtr condition) {
    if (!query.has_from) {
        query.has_from = true;
        query.table = Name{table, 0};
        query.table_alias = Name{alias, 0};
        query.from_subquery = std::move(derived);
        query.where_expr = both(std::move(query.where_expr), std::move(condition));
        return;
    }
    sql::JoinClause join;
    join.kind = condition ? sql::JoinKind::Inner : sql::JoinKind::Cross;
    join.table = Name{table, 0};
    join.alias = Name{alias, 0};
    join.derived_subquery = std::move(derived);
    join.on_expr = std::move(condition);
    query.joins.push_back(std::move(join));
    query.join = query.joins.front();
}

// A vertex, edge or path of the pattern, under all of its names
struct Variable {
    std::string name; // Also the alias in the query
    bool edge = false;
    bool path = false;
    std::size_t offset = 0;
    std::vector<std::vector<std::string>> labels{}; // One of each list
    std::vector<std::size_t> choices{};             // Tables of the graph that fit
    std::size_t from = 0, to = 0;                   // Of an edge: the variables of its vertices
    GraphPattern::Element element{};                // Of an edge
    PathMode mode = PathMode::Walk;
    bool shortest = false;
    bool reversed = false;
    std::vector<std::pair<PathValue, std::string>> values{}; // Of a path, with the property
};

struct Choice {
    std::size_t table = 0;
    bool backward = false;
    bool no_loops = false;
};

class Expansion {
public:
    Expansion(const MvccStore &store, const MvccTransaction &tx, const Catalog &catalog, const GraphTable &query)
        : store_(store), tx_(tx), catalog_(catalog), query_(query) {}

    Status run(Select &out) {
        auto status = load(store_, tx_, query_.graph, graph_);
        if (!status.ok()) return status;
        for (const auto *elements : {&graph_.vertices, &graph_.edges}) {
            for (const auto &element : *elements) {
                if (tables_.contains(element.table.text)) continue;
                auto &table = tables_[element.table.text];
                status = catalog_.get_table(tx_, element.table.text, &table.schema);
                if (status.ok()) status = sql_meta::load_table_meta(store_, tx_, element.table.text, table.meta);
                if (!status.ok()) return status;
            }
        }
        status = read_patterns();
        if (status.ok()) status = find_values(query_.where.get());
        for (const auto &column : query_.columns) {
            if (status.ok()) status = find_values(column.expr.get());
        }
        if (!status.ok()) return status;
        chosen_.resize(variables_.size());
        status = choose(0);
        if (!status.ok()) return status;
        if (queries_.empty()) { // No edge joins such vertices.
            for (std::size_t i = 0; i < variables_.size(); ++i) chosen_[i] = {variables_[i].choices.empty() ? 0U : variables_[i].choices.front()};
            status = build(true);
            if (!status.ok()) return status;
        }
        out = std::move(*queries_.front());
        for (std::size_t i = 1; i < queries_.size(); ++i) out.unions.push_back({true, std::move(queries_[i])});
        return Status::Ok();
    }

private:
    const std::vector<GraphElement> &elements(bool edges) const { return edges ? graph_.edges : graph_.vertices; }
    const GraphElement &element(std::size_t variable) const { return elements(variables_[variable].edge)[chosen_[variable].table]; }

    Status variable(const GraphPattern::Element &element, std::size_t &out) {
        const auto known = element.variable.empty() ? names_.end() : names_.find(element.variable);
        if (known != names_.end()) {
            out = known->second;
            if (element.edge || variables_[out].edge) return invalid("Variable " + element.variable + " is used twice for an edge");
        } else {
            out = variables_.size();
            auto &added = variables_.emplace_back();
            // No name in a statement can begin like this.
            added.name = element.variable.empty() ? "\x01" + std::to_string(out) : element.variable;
            added.edge = element.edge;
            added.offset = element.offset;
            if (!element.variable.empty()) names_.emplace(element.variable, out);
        }
        if (!element.labels.empty()) variables_[out].labels.push_back(element.labels);
        if (element.where && !element.repeated) conditions_.push_back(element.where.get());
        return Status::Ok();
    }

    // Whether a condition may leave few vertices to begin with
    bool is_selective(const GraphPattern::Element &element) const {
        if (element.where) return true;
        const std::function<bool(const Expr *)> pinned = [&](const Expr *expr) {
            if (expr == nullptr || expr->kind != Expr::Kind::Binary) return false;
            if (expr->binary_op == BinaryOp::And) return pinned(expr->lhs.get()) || pinned(expr->rhs.get());
            if (expr->binary_op != BinaryOp::Eq) return false;
            for (const auto &[one, other] : {std::pair{expr->lhs.get(), expr->rhs.get()}, std::pair{expr->rhs.get(), expr->lhs.get()}}) {
                if (one->kind == Expr::Kind::ColumnRef && one->qualifier && one->qualifier->text == element.variable && other->kind == Expr::Kind::Literal) return true;
            }
            return false;
        };
        return !element.variable.empty() && pinned(query_.where.get());
    }

    Status read_patterns() {
        for (const auto &pattern : query_.patterns) {
            auto elements = pattern.elements;
            // A search from the end that has the condition is shorter.
            const bool reversed = elements.size() == 3U && elements[1].repeated && !names_.contains(elements[0].variable) &&
                                  (names_.contains(elements[2].variable) || (is_selective(elements[2]) && !is_selective(elements[0])));
            if (reversed) {
                std::swap(elements[0], elements[2]);
                auto &direction = elements[1].direction;
                if (direction != Direction::Any) direction = direction == Direction::Left ? Direction::Right : Direction::Left;
            }
            std::vector<std::size_t> numbers(elements.size());
            std::uint32_t length = 0;
            std::vector<std::size_t> paths;
            // An edge comes after both of its vertices, so that few tables are tried for it.
            for (std::size_t i = 0; i < elements.size(); i += i == 0U ? 2U : i % 2U == 0U ? static_cast<std::size_t>(-1) : 3U) {
                auto status = variable(elements[i], numbers[i]);
                if (!status.ok()) return status;
                if (i % 2U == 0U) continue;
                auto &edge = variables_[numbers[i]];
                edge.from = numbers[i - 1U];
                edge.to = numbers[i + 1U];
                edge.element = elements[i];
                edge.path = elements[i].repeated;
                edge.mode = pattern.mode;
                edge.shortest = pattern.shortest;
                edge.reversed = reversed;
                if (edge.path) paths.push_back(numbers[i]);
                else ++length;
            }
            if (!pattern.name.empty()) {
                if (names_.contains(pattern.name) || !lengths_.emplace(pattern.name, std::pair{length, paths}).second) {
                    return invalid("Name " + pattern.name + " is used twice");
                }
            }
        }
        for (const auto &[name, length] : lengths_) {
            if (names_.contains(name)) return invalid("Name " + name + " is used twice");
        }
        for (auto &variable : variables_) {
            for (const auto &labels : variable.labels) {
                for (const auto &label : labels) {
                    if (std::ranges::none_of(elements(variable.edge), [&](const auto &element) { return element_has(element, label); })) {
                        return failure(UGARIT_ERR_NOT_FOUND, "The graph has no " + std::string(variable.edge ? "edges" : "vertices") + " with the label " + label);
                    }
                }
            }
            for (std::size_t i = 0; i < elements(variable.edge).size(); ++i) {
                const auto &element = elements(variable.edge)[i];
                if (std::ranges::all_of(variable.labels, [&](const auto &labels) {
                        return std::ranges::any_of(labels, [&](const auto &label) { return element_has(element, label); });
                    })) variable.choices.push_back(i);
            }
            if (elements(variable.edge).empty()) return invalid("The graph has no edges");
        }
        if (query_.where) conditions_.push_back(query_.where.get());
        return Status::Ok();
    }

    static bool element_has(const GraphElement &element, const std::string &label) {
        return std::ranges::find(element.labels, label, &GraphElement::Label::name) != element.labels.end();
    }

    // The column of a property, or nothing if the labels of the pattern do not have it
    static const std::string *property(const Variable &variable, const GraphElement &element, const std::string &name) {
        for (const auto &label : element.labels) {
            const bool asked = variable.labels.empty() || std::ranges::any_of(variable.labels, [&](const auto &labels) { return has(labels, label.name); });
            if (!asked) continue;
            for (const auto &[property, column] : label.properties) {
                if (property == name) return &column;
            }
        }
        return nullptr;
    }

    const Variable *path_of(const Expr &expr) const {
        if (expr.kind != Expr::Kind::ColumnRef || !expr.qualifier) return nullptr;
        const auto it = names_.find(expr.qualifier->text);
        return it != names_.end() && variables_[it->second].path ? &variables_[it->second] : nullptr;
    }

    // Notes the values that the query computes along paths.
    Status find_values(const Expr *expr) {
        if (expr == nullptr) return Status::Ok();
        if (expr->kind == Expr::Kind::FuncCall && !expr->args.empty() && path_of(*expr->args[0]) != nullptr) {
            std::size_t number = 0;
            return value_of(*expr, number);
        }
        for (const auto *part : {expr->lhs.get(), expr->rhs.get(), expr->third.get()}) {
            const auto status = find_values(part);
            if (!status.ok()) return status;
        }
        for (const auto &arg : expr->args) {
            const auto status = find_values(arg.get());
            if (!status.ok()) return status;
        }
        for (const auto &branch : expr->when_clauses) {
            auto status = find_values(branch.when_expr.get());
            if (status.ok()) status = find_values(branch.then_expr.get());
            if (!status.ok()) return status;
        }
        return Status::Ok();
    }

    // Such as SUM(e.weight), where e is an edge with a quantifier
    Status value_of(const Expr &call, std::size_t &number) {
        auto &variable = variables_[names_.at(call.args[0]->qualifier->text)];
        PathValue value;
        const std::map<std::string_view, PathValue::Kind> kinds{{"count", PathValue::Kind::Count}, {"sum", PathValue::Kind::Sum}, {"avg", PathValue::Kind::Avg},
                                                                {"min", PathValue::Kind::Min},     {"max", PathValue::Kind::Max}, {"listagg", PathValue::Kind::List}};
        const auto kind = kinds.find(call.func_name);
        const bool separated = kind != kinds.end() && kind->second == PathValue::Kind::List && call.args.size() == 2U &&
                               call.args[1]->kind == Expr::Kind::Literal && std::holds_alternative<std::string>(call.args[1]->literal.value);
        if (kind == kinds.end() || call.distinct || (call.args.size() != 1U && !separated)) {
            return invalid("Edges of a path take only COUNT, SUM, AVG, MIN, MAX and LISTAGG(property, 'separator')");
        }
        value.kind = kind->second;
        if (separated) value.separator = std::get<std::string>(call.args[1]->literal.value);
        const auto &name = call.args[0]->column.text;
        for (number = 0; number < variable.values.size(); ++number) {
            const auto &[known, property] = variable.values[number];
            if (known.kind == value.kind && known.separator == value.separator && property == name) return Status::Ok();
        }
        variable.values.emplace_back(std::move(value), name);
        return Status::Ok();
    }

    Status unknown_property(const Variable &variable, const std::string &name) const {
        return failure(UGARIT_ERR_NOT_FOUND, "No property " + name + " of " + variable.name + " in the graph");
    }

    // The type of a property in the first table that has it
    std::optional<ColumnType> type_of(const Variable &variable, const std::string &name) const {
        for (const auto choice : variable.choices) {
            const auto &from = elements(variable.edge)[choice];
            if (const auto *found = property(variable, from, name)) {
                if (const auto *definition = column_of(tables_.at(from.table.text).schema, *found)) return definition->type;
            }
        }
        return std::nullopt;
    }

    // Copies an expression, with columns in place of properties. inside: the variable of a path, whose edges the condition is for.
    Status rewrite(const Expr &from, const Variable *inside, const GraphElement *edge, ExprPtr &out) const {
        if (from.subquery) return invalid("GRAPH_TABLE takes no subqueries in its conditions and columns");
        if (from.kind == Expr::Kind::WindowCall || (from.window && from.func_name != "xmlagg")) return invalid("GRAPH_TABLE takes no window functions");
        if (from.kind == Expr::Kind::ColumnRef) {
            if (!from.qualifier) {
                return invalid(names_.contains(from.column.text) || lengths_.contains(from.column.text)
                                   ? from.column.text + " is not a value. Write a property, as in " + from.column.text + ".name"
                                   : "Write the variable before the property " + from.column.text);
            }
            const auto it = names_.find(from.qualifier->text);
            if (inside != nullptr && (it == names_.end() || &variables_[it->second] != inside)) {
                return invalid("The condition of an edge with a quantifier can use only that edge");
            }
            if (it == names_.end()) { // Perhaps a column of the query around this one
                out = std::make_shared<Expr>(from);
                return Status::Ok();
            }
            const auto &variable = variables_[it->second];
            if (variable.path && inside == nullptr) {
                return invalid(variable.name + " stands for many edges. Use COUNT, SUM, AVG, MIN, MAX or LISTAGG");
            }
            const auto type = type_of(variable, from.column.text);
            if (!type) return unknown_property(variable, from.column.text);
            const auto *found = property(variable, edge != nullptr ? *edge : element(it->second), from.column.text);
            out = found != nullptr ? column(variable.name, *found) : cast(constant(std::monostate{}), *type);
            return Status::Ok();
        }
        if (from.kind == Expr::Kind::FuncCall && inside == nullptr) {
            if (from.func_name == "path_length") {
                const auto *argument = from.args.size() == 1U ? from.args[0].get() : nullptr;
                const auto it = argument != nullptr && argument->kind == Expr::Kind::ColumnRef && !argument->qualifier ? lengths_.find(argument->column.text) : lengths_.end();
                if (it == lengths_.end()) return invalid("PATH_LENGTH takes the name of a path, as in p = (a)-[e]->(b)");
                out = constant(static_cast<std::int64_t>(it->second.first));
                for (const auto path : it->second.second) out = binary(BinaryOp::Add, std::move(out), column(variables_[path].name, "length"));
                return Status::Ok();
            }
            if (!from.args.empty() && path_of(*from.args[0]) != nullptr) {
                const auto &variable = *path_of(*from.args[0]);
                if (!type_of(variable, from.args[0]->column.text)) return unknown_property(variable, from.args[0]->column.text);
                std::size_t number = 0;
                const auto status = const_cast<Expansion *>(this)->value_of(from, number); // Known since find_values
                if (status.ok()) out = column(variable.name, "v" + std::to_string(number));
                return status;
            }
            if (from.star_arg || from.func_name == "count" || from.func_name == "sum" || from.func_name == "avg" || from.func_name == "min" ||
                from.func_name == "max" || from.func_name == "listagg" || from.func_name == "xmlagg") {
                return invalid("In GRAPH_TABLE " + from.func_name + " takes only edges with a quantifier. Group the rows outside of it");
            }
        }
        out = std::make_shared<Expr>(from);
        for (auto *part : {&out->lhs, &out->rhs, &out->third}) {
            if (!*part) continue;
            const auto status = rewrite(*std::shared_ptr<Expr>(*part), inside, edge, *part);
            if (!status.ok()) return status;
        }
        for (auto &arg : out->args) {
            const auto status = rewrite(*std::shared_ptr<Expr>(arg), inside, edge, arg);
            if (!status.ok()) return status;
        }
        for (auto &branch : out->when_clauses) {
            auto status = rewrite(*std::shared_ptr<Expr>(branch.when_expr), inside, edge, branch.when_expr);
            if (status.ok()) status = rewrite(*std::shared_ptr<Expr>(branch.then_expr), inside, edge, branch.then_expr);
            if (!status.ok()) return status;
        }
        return Status::Ok();
    }

    // Tries all tables for each variable. Each way that fits is a query of its own.
    Status choose(std::size_t number) {
        if (number == variables_.size()) {
            if (queries_.size() == 256U) return failure(UGARIT_ERR_LIMIT_EXCEEDED, "The pattern fits too many tables of the graph. Give labels with IS");
            return build(false);
        }
        if (auto status = statement_limits.check(); !status.ok()) return status;
        const auto &variable = variables_[number];
        if (variable.path) return choose(number + 1U);
        for (const auto table : variable.choices) {
            chosen_[number] = {table};
            if (!variable.edge) {
                const auto status = choose(number + 1U);
                if (!status.ok()) return status;
                continue;
            }
            const auto &edge = graph_.edges[table];
            const auto source = find_element(graph_.vertices, edge.source.vertex), destination = find_element(graph_.vertices, edge.destination.vertex);
            const auto from = chosen_[variable.from].table, to = chosen_[variable.to].table;
            const auto direction = variable.element.direction;
            const bool forward = direction != Direction::Left && source == from && destination == to;
            const bool backward = direction != Direction::Right && source == to && destination == from;
            for (const bool back : {false, true}) {
                if (back ? !backward : !forward) continue;
                chosen_[number] = {table, back, back && forward};
                const auto status = choose(number + 1U);
                if (!status.ok()) return status;
            }
        }
        return Status::Ok();
    }

    Status build(bool empty) {
        auto query = std::make_shared<Select>();
        query->has_from = false;
        if (empty) query->where_expr = constant(false);
        std::vector<bool> added(variables_.size(), false);
        const auto vertex = [&](std::size_t number, ExprPtr condition) {
            if (added[number]) {
                if (condition) query->where_expr = both(std::move(query->where_expr), std::move(condition));
                return;
            }
            added[number] = true;
            add_source(*query, element(number).table.text, variables_[number].name, nullptr, std::move(condition));
        };
        for (std::size_t number = 0; number < variables_.size(); ++number) {
            const auto &variable = variables_[number];
            if (!variable.edge) continue;
            if (!added[variable.from] && added[variable.to] && !variable.path) {
                // Begins with the end that is there already.
                const auto status = edge(*query, number, variable.to, variable.from, vertex);
                if (!status.ok()) return status;
                continue;
            }
            vertex(variable.from, nullptr);
            const auto status = variable.path ? path(*query, number, vertex) : edge(*query, number, variable.from, variable.to, vertex);
            if (!status.ok()) return status;
        }
        for (std::size_t number = 0; number < variables_.size(); ++number) {
            if (!variables_[number].edge) vertex(number, nullptr);
        }
        if (query->joins.size() >= 73U) return failure(UGARIT_ERR_LIMIT_EXCEEDED, "The pattern joins more than 73 tables");
        for (const auto *condition : conditions_) {
            ExprPtr rewritten;
            const auto status = rewrite(*condition, nullptr, nullptr, rewritten);
            if (!status.ok()) return status;
            query->where_expr = both(std::move(query->where_expr), std::move(rewritten));
        }
        for (const auto &from : query_.columns) {
            ExprPtr rewritten;
            const auto status = rewrite(*from.expr, nullptr, nullptr, rewritten);
            if (!status.ok()) return status;
            query->items.push_back(item(std::move(rewritten), from.alias->text));
        }
        queries_.push_back(std::move(query));
        return Status::Ok();
    }

    template <typename AddVertex>
    Status edge(Select &query, std::size_t number, std::size_t near, std::size_t far, const AddVertex &vertex) {
        const auto &variable = variables_[number];
        const auto &table = graph_.edges[chosen_[number].table];
        // The end of the edge at a vertex. An edge from a vertex to itself has both there.
        const auto joined = [&](std::size_t at, bool is_from) {
            const auto &end = is_from != chosen_[number].backward ? table.source : table.destination;
            return same(variables_[at].name, end.references, variable.name, end.columns);
        };
        auto condition = joined(near, near == variable.from);
        if (chosen_[number].no_loops) {
            const auto &source = graph_.vertices[find_element(graph_.vertices, table.source.vertex)];
            if (table.source.references == table.destination.references) {
                auto loop = std::make_shared<Expr>();
                loop->kind = Expr::Kind::Unary;
                loop->unary_op = sql::UnaryOp::Not;
                loop->lhs = same(variable.name, table.source.columns, variable.name, table.destination.columns);
                loop->height = loop->lhs->height + 1U;
                condition = both(std::move(condition), std::move(loop));
            } else {
                auto loop = std::make_shared<Expr>();
                loop->kind = Expr::Kind::Unary;
                loop->unary_op = sql::UnaryOp::Not;
                loop->lhs = same(variables_[near].name, source.key, variables_[far].name, source.key);
                loop->height = loop->lhs->height + 1U;
                query.where_expr = both(std::move(query.where_expr), std::move(loop));
            }
        }
        add_source(query, table.table.text, variable.name, nullptr, std::move(condition));
        vertex(far, near == far ? joined(near, near != variable.from) : joined(far, far == variable.from));
        return Status::Ok();
    }

    template <typename AddVertex>
    Status path(Select &query, std::size_t number, const AddVertex &vertex) {
        const auto &variable = variables_[number];
        const auto &first = element(variable.from), &last = element(variable.to);
        TableFunction function;
        function.kind = TableFunction::Kind::Paths;
        function.lateral = true;
        function.first_table = chosen_[variable.from].table;
        function.last_table = chosen_[variable.to].table;
        function.mode = variable.mode;
        function.shortest = variable.shortest;
        function.reversed = variable.reversed;
        function.least = variable.element.least;
        function.most = variable.element.most;
        const auto &last_table = tables_.at(last.table.text).schema;
        std::vector<std::string> key;
        for (const auto &name : last.key) {
            key.push_back("k" + std::to_string(key.size()));
            const auto *definition = column_of(last_table, name);
            if (definition == nullptr) return failure(UGARIT_ERR_NOT_FOUND, "Unknown column " + last.table.text + "." + name);
            function.columns.push_back({key.back(), definition->type, false, false});
        }
        function.columns.push_back({"length", ColumnType::INT64, false, false});
        for (std::size_t v = 0; v < variable.values.size(); ++v) {
            const auto &[value, name] = variable.values[v];
            function.values.push_back(value);
            const auto type = type_of(variable, name);
            if (!type) return unknown_property(variable, name);
            const auto result = value.kind == PathValue::Kind::Count  ? ColumnType::INT64
                                : value.kind == PathValue::Kind::List ? ColumnType::TEXT
                                : value.kind == PathValue::Kind::Avg  ? ColumnType::DOUBLE
                                : value.kind == PathValue::Kind::Sum  ? (*type == ColumnType::INT64 ? ColumnType::INT64 : ColumnType::DOUBLE)
                                : is_decimal(variable, name)          ? ColumnType::DOUBLE
                                                                      : *type;
            function.columns.push_back({"v" + std::to_string(v), result, true, false});
        }
        for (const auto choice : variable.choices) {
            const auto status = path_edges(variable, choice, function);
            if (!status.ok()) return status;
        }
        auto derived = std::make_shared<Select>();
        derived->has_from = false;
        for (const auto &name : first.key) derived->items.push_back(item(column(variables_[variable.from].name, name), name));
        derived->function = std::make_shared<const TableFunction>(std::move(function));
        // Its conditions are those of the last vertex.
        add_source(query, variable.name, variable.name, std::move(derived), constant(true));
        vertex(variable.to, same(variable.name, key, variables_[variable.to].name, last.key));
        return Status::Ok();
    }

    bool is_decimal(const Variable &variable, const std::string &name) const {
        for (const auto choice : variable.choices) {
            const auto &from = graph_.edges[choice];
            const auto *found = property(variable, from, name);
            if (found == nullptr) continue;
            const auto &table = tables_.at(from.table.text);
            for (std::size_t c = 0; c < table.schema.columns.size() && c < table.meta.columns.size(); ++c) {
                if (table.schema.columns[c].name == *found) return table.meta.columns[c].logical_type == sql::LogicalType::Decimal;
            }
        }
        return false;
    }

    Status path_edges(const Variable &variable, std::size_t choice, TableFunction &function) const {
        const auto &edge = graph_.edges[choice];
        sql::PathEdges edges;
        edges.source = find_element(graph_.vertices, edge.source.vertex);
        edges.destination = find_element(graph_.vertices, edge.destination.vertex);
        const auto &source = graph_.vertices[edges.source], &destination = graph_.vertices[edges.destination];
        edges.source_columns = source.key.size();
        edges.destination_columns = destination.key.size();
        edges.forward = variable.element.direction != Direction::Left;
        edges.backward = variable.element.direction != Direction::Right;
        // An edge counts only with both of its vertices, which the caller may not all see.
        auto query = std::make_shared<Select>();
        query->has_from = false;
        add_source(*query, edge.table.text, variable.name, nullptr, nullptr);
        add_source(*query, source.table.text, source_alias, nullptr, same(variable.name, edge.source.columns, source_alias, edge.source.references));
        add_source(*query, destination.table.text, destination_alias, nullptr,
                   same(variable.name, edge.destination.columns, destination_alias, edge.destination.references));
        if (variable.element.where) {
            const auto status = rewrite(*variable.element.where, &variable, &edge, query->where_expr);
            if (!status.ok()) return status;
        }
        const auto add = [&](ExprPtr expr) {
            auto alias = "c" + std::to_string(query->items.size());
            query->items.push_back(item(std::move(expr), alias));
        };
        for (const auto &name : source.key) add(column(source_alias, name));
        for (const auto &name : destination.key) add(column(destination_alias, name));
        for (const auto &[value, name] : variable.values) {
            Expr reference;
            reference.kind = Expr::Kind::ColumnRef;
            reference.qualifier = Name{variable.name, 0};
            reference.column = Name{name, 0};
            ExprPtr rewritten;
            const auto status = rewrite(reference, &variable, &edge, rewritten);
            if (!status.ok()) return status;
            const bool number = value.kind == PathValue::Kind::Avg || (value.kind == PathValue::Kind::Sum && type_of(variable, name) != ColumnType::INT64) ||
                                ((value.kind == PathValue::Kind::Min || value.kind == PathValue::Kind::Max) && is_decimal(variable, name));
            if (number) rewritten = cast(std::move(rewritten), ColumnType::DOUBLE);
            if (value.kind == PathValue::Kind::List) rewritten = cast(std::move(rewritten), ColumnType::TEXT);
            add(std::move(rewritten));
        }
        edges.query = std::move(query);
        function.edges.push_back(std::move(edges));
        return Status::Ok();
    }

    const MvccStore &store_;
    const MvccTransaction &tx_;
    const Catalog &catalog_;
    const GraphTable &query_;
    CreateGraph graph_;
    std::map<std::string, StoredTable> tables_;
    std::vector<Variable> variables_;
    std::map<std::string, std::size_t> names_;
    std::map<std::string, std::pair<std::uint32_t, std::vector<std::size_t>>> lengths_; // Of a path: the single edges, and those with a quantifier
    std::vector<const Expr *> conditions_;
    std::vector<Choice> chosen_;
    std::vector<std::shared_ptr<Select>> queries_;
};

// ---- Paths ----

std::string key_text(std::size_t table, const Row &key) {
    std::string text = std::to_string(table);
    for (const auto &value : key) {
        text += '/';
        text += static_cast<char>('0' + value.index());
        if (const auto *number = std::get_if<std::int64_t>(&value)) text += std::to_string(*number);
        else if (const auto *truth = std::get_if<bool>(&value)) text += *truth ? '1' : '0';
        else if (const auto *wide = std::get_if<double>(&value)) text += std::to_string(std::bit_cast<std::uint64_t>(*wide == 0.0 ? 0.0 : *wide));
        else if (const auto *string = std::get_if<std::string>(&value)) text += std::to_string(string->size()) + ':' + *string;
    }
    return text;
}

Status compute(const PathValue &value, const std::vector<const Value *> &from, Value &out) {
    std::int64_t count = 0, sum = 0;
    double wide = 0.0;
    std::string text;
    out = std::monostate{};
    for (const auto *next : from) {
        if (std::holds_alternative<std::monostate>(*next)) continue;
        ++count;
        switch (value.kind) {
        case PathValue::Kind::Count: break;
        case PathValue::Kind::Sum:
        case PathValue::Kind::Avg:
            if (const auto *number = std::get_if<std::int64_t>(next)) {
                if (__builtin_add_overflow(sum, *number, &sum)) return invalid("The sum along a path is too large");
            } else if (const auto *part = std::get_if<double>(next)) {
                wide += *part;
            }
            out = value.kind == PathValue::Kind::Avg            ? Value{wide / static_cast<double>(count)}
                  : std::holds_alternative<std::int64_t>(*next) ? Value{sum}
                                                                : Value{wide};
            break;
        case PathValue::Kind::Min:
        case PathValue::Kind::Max:
            if (count == 1 || (value.kind == PathValue::Kind::Min ? *next < out : out < *next)) out = *next;
            break;
        case PathValue::Kind::List:
            if (count > 1) text += value.separator;
            if (const auto *part = std::get_if<std::string>(next)) text += *part;
            out = text;
            break;
        }
    }
    if (value.kind == PathValue::Kind::Count) out = count;
    return Status::Ok();
}

} // namespace

Status complete(const MvccStore &store, const MvccTransaction &tx, const Catalog &catalog, CreateGraph &graph) {
    std::set<std::string> aliases;
    std::vector<StoredTable> vertices;
    for (auto *elements : {&graph.vertices, &graph.edges}) {
        const bool edges = elements == &graph.edges;
        for (auto &element : *elements) {
            if (!aliases.insert(element.alias).second) return invalid("Two tables of the graph have the name " + element.alias + ". Use AS");
            StoredTable table;
            auto status = catalog.get_table(tx, element.table.text, &table.schema);
            if (status.ok()) status = sql_meta::load_table_meta(store, tx, element.table.text, table.meta);
            if (status.ok()) status = complete_element(element, table);
            if (edges) {
                for (auto *end : {&element.source, &element.destination}) {
                    if (status.ok()) status = complete_end(*end, element, table, graph, vertices);
                }
            }
            if (!status.ok()) return status;
            if (!edges) vertices.push_back(std::move(table));
        }
    }
    return Status::Ok();
}

std::string to_text(const CreateGraph &graph) {
    auto text = "CREATE PROPERTY GRAPH " + object(graph.name.text) + " VERTEX TABLES " + elements_text(graph.vertices, false);
    if (!graph.edges.empty()) text += " EDGE TABLES " + elements_text(graph.edges, true);
    return text;
}

Status load(const MvccStore &store, const MvccTransaction &tx, const Name &name, CreateGraph &out) {
    bool found = false;
    std::vector<std::uint8_t> data;
    auto status = store.get(tx, key_of(name.text), &found, &data);
    if (!status.ok()) return status;
    if (!found) return failure(UGARIT_ERR_NOT_FOUND, "Property graph not found: " + name.text);
    sql::Statement statement;
    status = sql::parse(std::string_view(reinterpret_cast<const char *>(data.data()), data.size()), statement);
    auto *graph = std::get_if<CreateGraph>(&statement);
    if (!status.ok() || graph == nullptr) return failure(UGARIT_ERR_CORRUPTION, "Invalid definition of the property graph " + name.text);
    out = std::move(*graph);
    return Status::Ok();
}

Status expand(const MvccStore &store, const MvccTransaction &tx, const Catalog &catalog, const GraphTable &query, Select &out) {
    return Expansion(store, tx, catalog, query).run(out);
}

Status find_reader(const MvccStore &store, const MvccTransaction &tx, const std::string &table, const std::string &column, std::string &out) {
    std::vector<framework::MvccRow> rows;
    auto status = store.scan_prefix(tx, std::string(root), &rows);
    for (const auto &row : rows) {
        if (!status.ok()) return status;
        CreateGraph graph;
        const auto name = row.key.substr(root.size());
        status = load(store, tx, Name{name, 0}, graph);
        for (const auto *elements : {&graph.vertices, &graph.edges}) {
            for (const auto &element : *elements) {
                const auto refers = [&](const GraphElement::End &end) {
                    const auto vertex = std::ranges::find(graph.vertices, end.vertex, &GraphElement::alias);
                    return vertex != graph.vertices.end() && vertex->table.text == table && has(end.references, column);
                };
                bool used = refers(element.source) || refers(element.destination);
                if (element.table.text == table) {
                    used = used || has(element.key, column) || has(element.source.columns, column) || has(element.destination.columns, column);
                    for (const auto &label : element.labels) used = used || std::ranges::any_of(label.properties, [&](const auto &property) { return property.second == column; });
                }
                if (used) out = name;
            }
        }
    }
    return status;
}

std::uint32_t Edges::vertex(std::size_t table, Row &&key) {
    const auto [it, added] = numbers_.try_emplace(key_text(table, key), static_cast<std::uint32_t>(vertices_.size()));
    if (added) vertices_.push_back({table, std::move(key), {}});
    return it->second;
}

Status Edges::add(const sql::PathEdges &from, const RowSet &rows) {
    RowReader reader(rows);
    Row row;
    for (;;) {
        bool end = false;
        auto status = reader.next(row, end);
        if (status.ok()) status = statement_limits.check();
        if (!status.ok() || end) return status;
        std::size_t bytes = 256U;
        for (const auto &value : row) {
            bytes += sizeof(Value);
            if (const auto *text = std::get_if<std::string>(&value)) bytes += 2U * text->size();
        }
        status = held_.add(bytes);
        if (!status.ok()) return status;
        if (values_.size() >= none || vertices_.size() >= none - 2U) return failure(UGARIT_ERR_LIMIT_EXCEEDED, "Too many edges for paths");
        const auto at = row.begin(), middle = at + static_cast<std::ptrdiff_t>(from.source_columns),
                   last = middle + static_cast<std::ptrdiff_t>(from.destination_columns);
        const auto source = vertex(from.source, Row(std::make_move_iterator(at), std::make_move_iterator(middle)));
        const auto destination = vertex(from.destination, Row(std::make_move_iterator(middle), std::make_move_iterator(last)));
        const auto edge = static_cast<std::uint32_t>(values_.size());
        values_.emplace_back(std::make_move_iterator(last), std::make_move_iterator(row.end()));
        if (from.forward) vertices_[source].next.emplace_back(edge, destination);
        if (from.backward && !(from.forward && source == destination)) vertices_[destination].next.emplace_back(edge, source);
    }
}

Status Edges::result(const Vertex &end, const std::vector<std::uint32_t> &edges, std::size_t length, const RowVisitor &visit, bool &done) const {
    if (end.table != function_.last_table) return Status::Ok();
    Row row = end.key;
    row.push_back(static_cast<std::int64_t>(length));
    std::vector<const Value *> values(edges.size());
    for (std::size_t v = 0; v < function_.values.size(); ++v) {
        for (std::size_t i = 0; i < edges.size(); ++i) values[function_.reversed ? edges.size() - 1U - i : i] = &values_[edges[i]][v];
        const auto status = compute(function_.values[v], values, row.emplace_back());
        if (!status.ok()) return status;
    }
    return visit(std::move(row), done);
}

Status Edges::paths(const Row &start, const RowVisitor &visit) const {
    if (std::ranges::any_of(start, [](const auto &value) { return std::holds_alternative<std::monostate>(value); })) return Status::Ok();
    const auto known = numbers_.find(key_text(function_.first_table, start));
    if (known != numbers_.end()) return function_.shortest ? shortest(known->second, visit) : all(known->second, visit);
    bool done = false; // No edges. Only the path without any is left.
    return function_.least == 0U ? result({function_.first_table, start, {}}, {}, 0U, visit, done) : Status::Ok();
}

// Goes from each vertex to those next to it. A path can need more edges than the shortest
// one has, so a vertex counts again for each number of edges below the least one.
Status Edges::shortest(std::uint32_t start, const RowVisitor &visit) const {
    MemoryHold held;
    std::vector<Step> steps{{start, none, none, 0U}};
    const std::uint64_t levels = function_.least + 1ULL;
    std::unordered_set<std::uint64_t> seen{start * levels};
    std::vector<std::uint32_t> edges;
    std::size_t charged = 0;
    bool done = false;
    for (std::uint32_t at = 0; at < steps.size() && !done; ++at) {
        const auto step = steps[at];
        auto status = statement_limits.check();
        if (status.ok() && steps.size() > charged) {
            status = held.add((steps.size() - charged) * (sizeof(Step) + 48U));
            charged = steps.size();
        }
        if (status.ok() && step.length >= function_.least) {
            edges.clear();
            if (!function_.values.empty()) {
                for (auto back = at; steps[back].before != none; back = steps[back].before) edges.push_back(steps[back].edge);
                std::ranges::reverse(edges);
            }
            status = result(vertices_[step.vertex], edges, step.length, visit, done);
        }
        if (!status.ok()) return status;
        if (function_.most && step.length >= *function_.most) continue;
        const auto length = step.length + 1U;
        for (const auto &[edge, vertex] : vertices_[step.vertex].next) {
            if (!seen.insert(vertex * levels + std::min<std::uint64_t>(length, function_.least)).second) continue;
            if (steps.size() >= none) return failure(UGARIT_ERR_LIMIT_EXCEEDED, "The search for paths is too large");
            steps.push_back({vertex, edge, at, length});
        }
    }
    return Status::Ok();
}

Status Edges::all(std::uint32_t start, const RowVisitor &visit) const {
    MemoryHold held;
    struct Place {
        std::uint32_t vertex;
        std::size_t next;
    };
    std::vector<Place> places{{start, 0U}};
    std::vector<std::uint32_t> edges;
    std::unordered_set<std::uint32_t> used; // Edges of a trail, else vertices
    const auto mode = function_.mode;
    if (mode == PathMode::Acyclic || mode == PathMode::Simple) used.insert(start);
    std::size_t charged = 0;
    bool done = false;
    if (function_.least == 0U) {
        const auto status = result(vertices_[start], edges, 0U, visit, done);
        if (!status.ok()) return status;
    }
    while (!places.empty() && !done) {
        auto status = statement_limits.check();
        if (status.ok() && places.size() > charged) {
            status = held.add((places.size() - charged) * 96U);
            charged = places.size();
        }
        if (!status.ok()) return status;
        auto &place = places.back();
        const auto &next = vertices_[place.vertex].next;
        const bool closed = mode == PathMode::Simple && places.size() > 1U && place.vertex == start;
        if (closed || place.next == next.size() || (function_.most && edges.size() >= *function_.most)) {
            if (mode == PathMode::Trail && !edges.empty()) used.erase(edges.back());
            if ((mode == PathMode::Acyclic || mode == PathMode::Simple) && !closed) used.erase(place.vertex);
            places.pop_back();
            if (!edges.empty()) edges.pop_back();
            continue;
        }
        const auto [edge, vertex] = next[place.next++];
        if (mode == PathMode::Trail && !used.insert(edge).second) continue;
        if (mode == PathMode::Acyclic && !used.insert(vertex).second) continue;
        if (mode == PathMode::Simple && vertex != start && !used.insert(vertex).second) continue;
        edges.push_back(edge);
        places.push_back({vertex, 0U});
        if (edges.size() < function_.least) continue;
        status = result(vertices_[vertex], edges, edges.size(), visit, done);
        if (!status.ok()) return status;
    }
    return Status::Ok();
}

} // namespace ugarit::dbms::graphs
