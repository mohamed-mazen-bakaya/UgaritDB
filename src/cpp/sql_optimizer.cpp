#include "ugarit/dbms/sql_optimizer.hpp"
#include "checked_arithmetic.hpp"
#include "sql_table_meta.hpp"
#include "text_functions.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <unordered_set>

namespace ugarit::dbms::sql {
namespace {

using framework::ColumnType;
using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;

std::string lower_str(std::string_view s) {
    std::string out(s);
    for (char &c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string value_to_key(const Value &v) {
    if (std::holds_alternative<std::monostate>(v)) return "NULL";
    if (const auto *b = std::get_if<bool>(&v)) return *b ? "true" : "false";
    if (const auto *i = std::get_if<std::int64_t>(&v)) return std::to_string(*i);
    if (const auto *d = std::get_if<double>(&v)) return std::to_string(*d);
    return std::get<std::string>(v);
}

int compare_const_values(const Value &a, const Value &b) {
    if (const auto *ia = std::get_if<std::int64_t>(&a)) {
        if (const auto *ib = std::get_if<std::int64_t>(&b)) return (*ia < *ib) ? -1 : (*ia > *ib ? 1 : 0);
        if (const auto *db = std::get_if<double>(&b)) {
            const double da = static_cast<double>(*ia);
            return (da < *db) ? -1 : (da > *db ? 1 : 0);
        }
    }
    if (const auto *da = std::get_if<double>(&a)) {
        if (const auto *ib = std::get_if<std::int64_t>(&b)) {
            const double db = static_cast<double>(*ib);
            return (*da < db) ? -1 : (*da > db ? 1 : 0);
        }
        if (const auto *db = std::get_if<double>(&b)) return (*da < *db) ? -1 : (*da > *db ? 1 : 0);
    }
    if (const auto *sa = std::get_if<std::string>(&a)) {
        if (const auto *sb = std::get_if<std::string>(&b)) return sa->compare(*sb);
    }
    if (const auto *ba = std::get_if<bool>(&a)) {
        if (const auto *bb = std::get_if<bool>(&b)) return (*ba == *bb) ? 0 : (*ba ? 1 : -1);
    }
    return value_to_key(a).compare(value_to_key(b));
}

bool as_number(const Value &v, double &d, bool &is_int, std::int64_t &iv) {
    if (const auto *i = std::get_if<std::int64_t>(&v)) {
        iv = *i;
        d = static_cast<double>(*i);
        is_int = true;
        return true;
    }
    if (const auto *dv = std::get_if<double>(&v)) {
        d = *dv;
        is_int = false;
        return true;
    }
    return false;
}

std::shared_ptr<Expr> clone_expr(const std::shared_ptr<Expr> &e);
Select clone_select(const Select &s);

std::shared_ptr<Expr> clone_expr(const std::shared_ptr<Expr> &e) {
    if (!e) return nullptr;
    auto c = std::make_shared<Expr>(*e);
    c->lhs = clone_expr(e->lhs);
    c->rhs = clone_expr(e->rhs);
    c->third = clone_expr(e->third);
    for (auto &a : c->args) a = clone_expr(a);
    if (e->subquery) c->subquery = std::make_shared<Select>(clone_select(*e->subquery));
    for (auto &wc : c->when_clauses) {
        wc.when_expr = clone_expr(wc.when_expr);
        wc.then_expr = clone_expr(wc.then_expr);
    }
    if (e->window) {
        for (auto &pb : c->window->partition_by) pb = clone_expr(pb);
        for (auto &ob : c->window->order_by) ob.expr = clone_expr(ob.expr);
    }
    return c;
}

Select clone_select(const Select &s) {
    Select c = s;
    if (s.from_subquery) c.from_subquery = std::make_shared<Select>(clone_select(*s.from_subquery));
    for (auto &it : c.items) it.expr = clone_expr(it.expr);
    if (c.join) {
        if (c.join->derived_subquery) c.join->derived_subquery = std::make_shared<Select>(clone_select(*c.join->derived_subquery));
        c.join->on_expr = clone_expr(c.join->on_expr);
    }
    for (auto &jc : c.joins) {
        if (jc.derived_subquery) jc.derived_subquery = std::make_shared<Select>(clone_select(*jc.derived_subquery));
        jc.on_expr = clone_expr(jc.on_expr);
    }
    c.where_expr = clone_expr(s.where_expr);
    for (auto &gb : c.group_by_exprs) gb = clone_expr(gb);
    c.having_expr = clone_expr(s.having_expr);
    for (auto &ob : c.order_by) ob.expr = clone_expr(ob.expr);
    for (auto &u : c.unions) {
        if (u.right) u.right = std::make_shared<Select>(clone_select(*u.right));
    }
    for (auto &cte : c.ctes) {
        if (cte.query) cte.query = std::make_shared<Select>(clone_select(*cte.query));
    }
    return c;
}

std::shared_ptr<Expr> make_lit_expr(Value v, std::size_t off) {
    auto e = std::make_shared<Expr>();
    e->kind = Expr::Kind::Literal;
    e->offset = off;
    e->literal = Literal{std::move(v), off};
    return e;
}

std::shared_ptr<Expr> fold_expr(const std::shared_ptr<Expr> &e, bool &folded) {
    if (!e) return nullptr;
    auto cur = e;
    if (cur->lhs) cur->lhs = fold_expr(cur->lhs, folded);
    if (cur->rhs) cur->rhs = fold_expr(cur->rhs, folded);
    if (cur->third) cur->third = fold_expr(cur->third, folded);
    for (auto &a : cur->args) a = fold_expr(a, folded);

    if (cur->kind == Expr::Kind::Unary && cur->lhs && cur->lhs->kind == Expr::Kind::Literal) {
        const Value &v = cur->lhs->literal.value;
        if (cur->unary_op == UnaryOp::IsNull) {
            folded = true;
            return make_lit_expr(std::holds_alternative<std::monostate>(v), cur->offset);
        }
        if (cur->unary_op == UnaryOp::IsNotNull) {
            folded = true;
            return make_lit_expr(!std::holds_alternative<std::monostate>(v), cur->offset);
        }
        if (std::holds_alternative<std::monostate>(v)) {
            folded = true;
            return make_lit_expr(std::monostate{}, cur->offset);
        }
        if (cur->unary_op == UnaryOp::Neg) {
            if (const auto *iv = std::get_if<std::int64_t>(&v); iv && *iv != bigint_min) {
                folded = true;
                return make_lit_expr(static_cast<std::int64_t>(-(*iv)), cur->offset);
            }
            if (const auto *dv = std::get_if<double>(&v)) {
                folded = true;
                return make_lit_expr(-(*dv), cur->offset);
            }
        } else if (cur->unary_op == UnaryOp::Not) {
            if (const auto *bv = std::get_if<bool>(&v)) {
                folded = true;
                return make_lit_expr(!(*bv), cur->offset);
            }
        }
    }

    if (cur->kind == Expr::Kind::Binary && cur->lhs && cur->rhs) {
        const bool l_lit = cur->lhs->kind == Expr::Kind::Literal;
        const bool r_lit = cur->rhs->kind == Expr::Kind::Literal;
        if (cur->binary_op == BinaryOp::And) {
            if (l_lit) {
                const auto *lb = std::get_if<bool>(&cur->lhs->literal.value);
                if (lb && !*lb) { folded = true; return make_lit_expr(false, cur->offset); }
                if (lb && *lb) { folded = true; return cur->rhs; }
            }
            if (r_lit) {
                const auto *rb = std::get_if<bool>(&cur->rhs->literal.value);
                if (rb && !*rb) { folded = true; return make_lit_expr(false, cur->offset); }
                if (rb && *rb) { folded = true; return cur->lhs; }
            }
        } else if (cur->binary_op == BinaryOp::Or) {
            if (l_lit) {
                const auto *lb = std::get_if<bool>(&cur->lhs->literal.value);
                if (lb && *lb) { folded = true; return make_lit_expr(true, cur->offset); }
                if (lb && !*lb) { folded = true; return cur->rhs; }
            }
            if (r_lit) {
                const auto *rb = std::get_if<bool>(&cur->rhs->literal.value);
                if (rb && *rb) { folded = true; return make_lit_expr(true, cur->offset); }
                if (rb && !*rb) { folded = true; return cur->lhs; }
            }
        }
        if (l_lit && r_lit) {
            const Value &lv = cur->lhs->literal.value;
            const Value &rv = cur->rhs->literal.value;
            if (std::holds_alternative<std::monostate>(lv) || std::holds_alternative<std::monostate>(rv)) {
                folded = true;
                return make_lit_expr(std::monostate{}, cur->offset);
            }
            if (cur->binary_op == BinaryOp::Concat) {
                if (const auto *ls = std::get_if<std::string>(&lv)) {
                    if (const auto *rs = std::get_if<std::string>(&rv)) {
                        folded = true;
                        return make_lit_expr(*ls + *rs, cur->offset);
                    }
                }
            }
            double ld = 0.0, rd = 0.0;
            bool li = false, ri = false;
            std::int64_t liv = 0, riv = 0;
            if (as_number(lv, ld, li, liv) && as_number(rv, rd, ri, riv)) {
                // An operation that overflows stays in the plan, and evaluating
                // it reports the error.
                const bool ints = li && ri;
                std::int64_t exact = 0;
                switch (cur->binary_op) {
                case BinaryOp::Add:
                    if (ints && !checked_add(liv, riv, exact)) return cur;
                    folded = true;
                    return make_lit_expr(ints ? Value(exact) : Value(ld + rd), cur->offset);
                case BinaryOp::Sub:
                    if (ints && !checked_sub(liv, riv, exact)) return cur;
                    folded = true;
                    return make_lit_expr(ints ? Value(exact) : Value(ld - rd), cur->offset);
                case BinaryOp::Mul:
                    if (ints && !checked_mul(liv, riv, exact)) return cur;
                    folded = true;
                    return make_lit_expr(ints ? Value(exact) : Value(ld * rd), cur->offset);
                case BinaryOp::Div:
                    if (rd != 0.0) {
                        if (ints && !checked_div(liv, riv, exact)) return cur;
                        folded = true;
                        return make_lit_expr(ints ? Value(exact) : Value(ld / rd), cur->offset); // As with columns
                    }
                    break;
                case BinaryOp::Mod:
                    if (ints && riv != 0) {
                        if (!checked_mod(liv, riv, exact)) return cur;
                        folded = true;
                        return make_lit_expr(exact, cur->offset);
                    }
                    break;
                default:
                    break;
                }
            }
            switch (cur->binary_op) {
            case BinaryOp::Eq: folded = true; return make_lit_expr(compare_const_values(lv, rv) == 0, cur->offset);
            case BinaryOp::Ne: folded = true; return make_lit_expr(compare_const_values(lv, rv) != 0, cur->offset);
            case BinaryOp::Lt: folded = true; return make_lit_expr(compare_const_values(lv, rv) < 0, cur->offset);
            case BinaryOp::Le: folded = true; return make_lit_expr(compare_const_values(lv, rv) <= 0, cur->offset);
            case BinaryOp::Gt: folded = true; return make_lit_expr(compare_const_values(lv, rv) > 0, cur->offset);
            case BinaryOp::Ge: folded = true; return make_lit_expr(compare_const_values(lv, rv) >= 0, cur->offset);
            default: break;
            }
        }
    }

    if (cur->kind == Expr::Kind::FuncCall && cur->args.size() == 1U &&
        cur->args[0] && cur->args[0]->kind == Expr::Kind::Literal) {
        const std::string fn = lower_str(cur->func_name);
        const Value &av = cur->args[0]->literal.value;
        if (const auto *s = std::get_if<std::string>(&av)) {
            if (fn == "upper" || fn == "ucase") {
                folded = true;
                return make_lit_expr(text::change_case(*s, true), cur->offset);
            }
            if (fn == "lower" || fn == "lcase") {
                folded = true;
                return make_lit_expr(text::change_case(*s, false), cur->offset);
            }
            if (fn == "length" || fn == "char_length") {
                folded = true;
                return make_lit_expr(text::length(*s), cur->offset);
            }
        }
        if (const auto *iv = std::get_if<std::int64_t>(&av)) {
            if (fn == "abs" && *iv != bigint_min) {
                folded = true;
                return make_lit_expr(*iv < 0 ? -(*iv) : *iv, cur->offset);
            }
        }
        if (const auto *dv = std::get_if<double>(&av)) {
            if (fn == "abs") { folded = true; return make_lit_expr(std::fabs(*dv), cur->offset); }
            if (fn == "floor") { folded = true; return make_lit_expr(std::floor(*dv), cur->offset); }
            if (fn == "ceil" || fn == "ceiling") { folded = true; return make_lit_expr(std::ceil(*dv), cur->offset); }
        }
    }

    return cur;
}

} // namespace

Status optimize_query(
    const BoundQuery &bound,
    const MvccStore &store,
    const MvccTransaction &tx,
    OptimizedQuery &out) {
    OptimizedQuery plan;
    plan.bound = bound;
    if (bound.ast) {
        plan.optimized_select = clone_select(*bound.ast);
    }
    auto &sel = plan.optimized_select;

    // 1. RBO: Constant Folding
    bool folded = false;
    for (auto &it : sel.items) it.expr = fold_expr(it.expr, folded);
    sel.where_expr = fold_expr(sel.where_expr, folded);
    sel.having_expr = fold_expr(sel.having_expr, folded);
    if (folded) {
        plan.constant_folded = true;
        plan.applied_passes.emplace_back("ConstantFolding");
    }

    if (sel.where_expr && sel.where_expr->kind == Expr::Kind::Literal) {
        const auto *b = std::get_if<bool>(&sel.where_expr->literal.value);
        const bool always_false = (b != nullptr && !*b) || std::holds_alternative<std::monostate>(sel.where_expr->literal.value);
        if (always_false && !bound.has_aggregates && sel.group_by.empty() &&
            sel.group_by_exprs.empty() && sel.unions.empty()) {
            plan.short_circuit_empty = true;
            plan.applied_passes.emplace_back("EmptyResultShortCircuit");
        }
    }

    for (std::size_t i = 0; i < bound.cte_names.size(); ++i) {
        plan.ctes.emplace_back(bound.cte_names[i], i < bound.cte_recursive.size() ? bound.cte_recursive[i] : false);
    }

    if (bound.from) {
        // 2. Partition Pruning on base table
        if (bound.from->kind == BoundSource::Kind::BaseTable) {
            bool pfound = false;
            std::vector<std::uint8_t> praw;
            if (store.get(tx, sql_meta::partition_key(bound.from->name), &pfound, &praw).ok() && pfound) {
                sql_meta::PartitionMeta pm;
                if (sql_meta::decode_partition_meta(praw, pm).ok()) {
                    std::optional<Value> eq_val, lo_val, hi_val;
                    auto check_p = [&](const Expr *e) {
                        if (!e) return;
                        if (e->kind == Expr::Kind::Binary && e->lhs && e->rhs &&
                            e->lhs->kind == Expr::Kind::ColumnRef && e->lhs->column.text == pm.column &&
                            e->rhs->kind == Expr::Kind::Literal) {
                            if (e->binary_op == BinaryOp::Eq) eq_val = e->rhs->literal.value;
                            else if (e->binary_op == BinaryOp::Ge || e->binary_op == BinaryOp::Gt) lo_val = e->rhs->literal.value;
                            else if (e->binary_op == BinaryOp::Le || e->binary_op == BinaryOp::Lt) hi_val = e->rhs->literal.value;
                        } else if (e->kind == Expr::Kind::Between && !e->negated &&
                                   e->lhs && e->rhs && e->third &&
                                   e->lhs->kind == Expr::Kind::ColumnRef && e->lhs->column.text == pm.column &&
                                   e->rhs->kind == Expr::Kind::Literal && e->third->kind == Expr::Kind::Literal) {
                            lo_val = e->rhs->literal.value;
                            hi_val = e->third->literal.value;
                        }
                    };
                    if (sel.where && sel.where->op == PredicateOp::Equal && sel.where->column.text == pm.column) {
                        eq_val = sel.where->operand.value;
                    } else {
                        check_p(sel.where_expr.get());
                    }
                    if (pm.kind == PartitionKind::Hash && eq_val) {
                        const std::size_t h = std::hash<std::string>{}(value_to_key(*eq_val)) % pm.hash_buckets;
                        plan.partition_prune.pruned = true;
                        plan.partition_prune.strategy = PartitionKind::Hash;
                        plan.partition_prune.hash_bucket = h;
                        plan.partition_prune.detail =
                            "HASH bucket=" + std::to_string(h) + " of " + std::to_string(pm.hash_buckets);
                        plan.applied_passes.emplace_back("PartitionPruning");
                    } else if (pm.kind == PartitionKind::Range && !pm.ranges.empty() && (eq_val || lo_val || hi_val)) {
                        std::string pruned;
                        for (const auto &rp : pm.ranges) {
                            bool ok = true;
                            if (eq_val) {
                                ok = (compare_const_values(*eq_val, rp.from_val.value) >= 0 &&
                                      compare_const_values(*eq_val, rp.to_val.value) < 0);
                            } else {
                                if (lo_val && compare_const_values(*lo_val, rp.to_val.value) >= 0) ok = false;
                                if (hi_val && compare_const_values(*hi_val, rp.from_val.value) < 0) ok = false;
                            }
                            if (ok) {
                                plan.partition_prune.selected_partitions.push_back(rp.name);
                                if (!pruned.empty()) pruned += ", ";
                                pruned += rp.name;
                            }
                        }
                        plan.partition_prune.pruned = true;
                        plan.partition_prune.strategy = PartitionKind::Range;
                        plan.partition_prune.detail = "RANGE pruned=[" + pruned + "]";
                        plan.applied_passes.emplace_back("PartitionPruning");
                    }
                }
            }
        }
    }

    out = std::move(plan);
    return Status::Ok();
}

bool SqlPlanCache::lookup(const std::string &sql_key, std::uint64_t schema_epoch, OptimizedQuery &out) {
    if (sql_key.empty()) return false;
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(sql_key);
    if (it == index_.end()) return false;
    if (it->second->epoch != schema_epoch) {
        lru_.erase(it->second);
        index_.erase(it);
        return false;
    }
    lru_.splice(lru_.begin(), lru_, it->second);
    out = it->second->plan;
    return true;
}

void SqlPlanCache::insert(const std::string &sql_key, std::uint64_t schema_epoch, const OptimizedQuery &plan) {
    if (sql_key.empty() || capacity_ == 0U) return;
    std::lock_guard<std::mutex> lk(mu_);
    if (auto it = index_.find(sql_key); it != index_.end()) {
        it->second->epoch = schema_epoch;
        it->second->plan = plan;
        lru_.splice(lru_.begin(), lru_, it->second);
        return;
    }
    if (lru_.size() >= capacity_) {
        auto &back = lru_.back();
        index_.erase(back.key);
        lru_.pop_back();
    }
    lru_.push_front(Entry{sql_key, schema_epoch, plan});
    index_[sql_key] = lru_.begin();
}

void SqlPlanCache::clear() {
    std::lock_guard<std::mutex> lk(mu_);
    lru_.clear();
    index_.clear();
}

} // namespace ugarit::dbms::sql
