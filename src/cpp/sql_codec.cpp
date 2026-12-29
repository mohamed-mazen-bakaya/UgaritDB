#include "sql_codec.hpp"

#include <bit>
#include <memory>
#include <optional>
#include <type_traits>
#include <variant>

namespace ugarit::dbms::sql_codec {

using framework::bytes::Reader;
using framework::bytes::Writer;
using sql::Value;

void write(Writer &out, const Value &value) {
    out.out.push_back(static_cast<char>(value.index()));
    std::visit([&](const auto &v) {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, bool>) out.yes(v);
        else if constexpr (std::is_same_v<T, std::int64_t>) out.number(std::bit_cast<std::uint64_t>(v));
        else if constexpr (std::is_same_v<T, double>) out.number(std::bit_cast<std::uint64_t>(v));
        else if constexpr (std::is_same_v<T, std::string>) out.text(v);
    }, value);
}

Value read_value(Reader &in) {
    if (!in.has(1U)) return {};
    const auto kind = static_cast<unsigned char>(in.in.front());
    in.in.remove_prefix(1U);
    switch (kind) {
    case 0: return {};
    case 1: return in.yes();
    case 2: return std::bit_cast<std::int64_t>(in.number());
    case 3: return std::bit_cast<double>(in.number());
    case 4: return in.text();
    default: in.good = false; return {};
    }
}

void write(Writer &out, const std::vector<Value> &row) {
    out.number(row.size());
    for (const auto &value : row) write(out, value);
}

std::vector<Value> read_row(Reader &in) {
    std::vector<Value> row;
    for (auto count = in.number(); count > 0U && in.good; --count) row.push_back(read_value(in));
    return row;
}

namespace {

constexpr char part_mark = 'P', whole_mark = 'W';

// Each struct lists its members once, for both ways.
struct Out {
    Writer w;
    void value(const Value &v) { write(w, v); }
    void value(const std::string &v) { w.text(v); }
    void value(bool v) { w.yes(v); }
    void value(std::uint64_t v) { w.number(v); }
    [[nodiscard]] bool good() const { return true; }
    static constexpr bool reads = false;
};

struct In {
    Reader r;
    void value(Value &v) { v = read_value(r); }
    void value(std::string &v) { v = r.text(); }
    void value(bool &v) { v = r.yes(); }
    void value(std::uint64_t &v) { v = r.number(); }
    [[nodiscard]] bool good() const { return r.good; }
    static constexpr bool reads = true;
};

template <typename A> void fields(A &a, sql::Name &v);
template <typename A> void fields(A &a, sql::Literal &v);
template <typename A> void fields(A &a, sql::Predicate &v);
template <typename A> void fields(A &a, sql::OrderByItem &v);
template <typename A> void fields(A &a, sql::FrameBound &v);
template <typename A> void fields(A &a, sql::WindowFrame &v);
template <typename A> void fields(A &a, sql::WindowSpec &v);
template <typename A> void fields(A &a, sql::CaseWhen &v);
template <typename A> void fields(A &a, sql::Expr &v);
template <typename A> void fields(A &a, sql::SelectArg &v);
template <typename A> void fields(A &a, sql::SelectItem &v);
template <typename A> void fields(A &a, sql::JoinClause &v);
template <typename A> void fields(A &a, sql::Select &v);
template <typename A> void fields(A &a, Fragment &v);
template <typename A> void fields(A &a, Whole &v);
template <typename A> void fields(A &a, framework::ColumnDef &v);
template <typename A> void fields(A &a, sql::ColumnKind &v);

template <typename A, typename T>
void one(A &a, T &v) {
    if constexpr (std::is_same_v<T, Value> || std::is_same_v<T, std::string> || std::is_same_v<T, bool>) {
        a.value(v);
    } else if constexpr (std::is_enum_v<T> || std::is_integral_v<T>) {
        auto number = static_cast<std::uint64_t>(v);
        a.value(number);
        if constexpr (A::reads) v = static_cast<T>(number);
    } else {
        fields(a, v);
    }
}

template <typename A, typename T>
void one(A &a, std::optional<T> &v) {
    bool is = v.has_value();
    a.value(is);
    if (!is) return;
    if constexpr (A::reads) v.emplace();
    one(a, *v);
}

template <typename A, typename T>
void one(A &a, std::shared_ptr<T> &v) {
    bool is = v != nullptr;
    a.value(is);
    if (!is) return;
    if constexpr (A::reads) v = std::make_shared<T>();
    one(a, *v);
}

template <typename A, typename T>
void one(A &a, std::vector<T> &v) {
    std::uint64_t count = v.size();
    a.value(count);
    for (std::uint64_t i = 0; i < count && a.good(); ++i) {
        if constexpr (A::reads) v.emplace_back();
        one(a, v[static_cast<std::size_t>(i)]);
    }
}

template <typename A, typename... T>
void all(A &a, T &...v) { (one(a, v), ...); }

template <typename A> void fields(A &a, sql::Name &v) { all(a, v.text, v.offset); }
template <typename A> void fields(A &a, sql::Literal &v) { all(a, v.value, v.offset, v.binary); }
template <typename A> void fields(A &a, sql::Predicate &v) { all(a, v.column, v.op, v.operand, v.qualifier); }
template <typename A> void fields(A &a, sql::OrderByItem &v) { all(a, v.expr, v.desc, v.nulls_first); }
template <typename A> void fields(A &a, sql::FrameBound &v) { all(a, v.kind, v.distance); }
template <typename A> void fields(A &a, sql::WindowFrame &v) { all(a, v.rows, v.start, v.end); }
template <typename A> void fields(A &a, sql::WindowSpec &v) { all(a, v.partition_by, v.order_by, v.frame); }
template <typename A> void fields(A &a, sql::CaseWhen &v) { all(a, v.when_expr, v.then_expr); }
template <typename A> void fields(A &a, sql::Expr &v) {
    all(a, v.kind, v.offset, v.literal, v.qualifier, v.column, v.unary_op, v.binary_op, v.lhs, v.rhs, v.third, v.negated, v.args, v.func_name, v.distinct,
        v.star_arg, v.when_clauses, v.cast_type, v.window, v.ignore_nulls, v.height);
}
template <typename A> void fields(A &a, sql::SelectArg &v) { all(a, v.is_column, v.qualifier, v.column, v.literal); }
template <typename A> void fields(A &a, sql::SelectItem &v) { all(a, v.agg, v.qualifier, v.column, v.alias, v.is_func_call, v.func_args, v.expr, v.is_star); }
template <typename A> void fields(A &a, sql::JoinClause &v) {
    all(a, v.kind, v.table, v.alias, v.left_qualifier, v.left_column, v.right_qualifier, v.right_column, v.on_expr);
}
template <typename A> void fields(A &a, sql::Select &v) {
    all(a, v.table, v.all_columns, v.columns, v.where, v.limit, v.offset, v.table_alias, v.items, v.join, v.group_by, v.has_from, v.distinct, v.joins,
        v.where_expr, v.group_by_exprs, v.group_sets, v.having_expr, v.order_by);
}
template <typename A> void fields(A &a, Whole &v) { all(a, v.snapshot, v.user, v.admin, v.time_ms, v.result_budget, v.text); }
template <typename A> void fields(A &a, framework::ColumnDef &v) { all(a, v.name, v.type, v.nullable, v.primary_key); }
template <typename A> void fields(A &a, sql::ColumnKind &v) { all(a, v.type, v.scale); }
template <typename A> void fields(A &a, Fragment &v) { all(a, v.snapshot, v.user, v.admin, v.time_ms, v.source, v.partitions, v.select); }

} // namespace

std::string encode(const Fragment &fragment) {
    Out out;
    out.w.out.push_back(part_mark);
    auto copy = fragment; // The members are only read, but by the same code.
    fields(out, copy);
    return std::move(out.w.out);
}

bool decode(std::string_view bytes, Fragment &out) {
    if (bytes.empty() || bytes[0] != part_mark) return false;
    In in{{bytes.substr(1U)}};
    fields(in, out);
    return in.r.ended();
}

std::string encode(const Whole &whole) {
    Out out;
    out.w.out.push_back(whole_mark);
    auto copy = whole;
    fields(out, copy);
    return std::move(out.w.out);
}

bool is_whole(std::string_view bytes) { return !bytes.empty() && bytes[0] == whole_mark; }

bool decode(std::string_view bytes, Whole &out) {
    if (!is_whole(bytes)) return false;
    In in{{bytes.substr(1U)}};
    fields(in, out);
    return in.r.ended();
}

std::string write_columns(const sql::QueryResult &result) {
    Out out;
    auto columns = result.columns;
    auto kinds = result.kinds;
    std::uint64_t affected = result.affected_rows;
    all(out, columns, kinds, affected);
    return std::move(out.w.out);
}

bool read_columns(std::string_view part, sql::QueryResult &out) {
    In in{{part}};
    all(in, out.columns, out.kinds, out.affected_rows);
    return in.r.ended();
}

std::string write_rows(const sql::QueryResult &result, std::size_t from, std::size_t to) {
    Writer out;
    out.number(to - from);
    for (; from < to; ++from) write(out, result.rows[from]);
    return std::move(out.out);
}

bool read_rows(std::string_view part, sql::QueryResult &out) {
    Reader in{part};
    for (auto count = in.number(); count > 0U && in.good; --count) {
        out.rows.push_back(read_row(in));
        if (out.rows.back().size() != out.columns.size()) return false;
    }
    return in.ended();
}

} // namespace ugarit::dbms::sql_codec
