#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/column_store.hpp"
#include "ugarit/framework/cpu_features.h"

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
#include <map>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace ugarit::dbms {
namespace {

using framework::ColumnDef;
using framework::ColumnType;
using framework::MvccRow;
using framework::MvccTransaction;
using framework::Status;
using framework::StatusDetail;
using framework::TableSchema;
using sql::AggregateFunc;
using sql::JoinKind;
using sql::PredicateOp;
using sql::QueryResult;
using sql::Select;
using sql::SelectItem;
using sql::Value;
using Bytes = std::vector<std::uint8_t>;

constexpr std::array<std::uint8_t, 4> row_format{'U', 'G', 'R', 1};

Status error(ugarit_status_t code, std::string message) {
    return Status::Error(code, StatusDetail::NONE, std::move(message));
}

bool decode_row_value(const Bytes &bytes, std::size_t &pos, const ColumnDef &column, Value &out) {
    if (pos == bytes.size()) return false;
    const auto present = bytes[pos++];
    if (present == 0) {
        out = std::monostate{};
        return column.nullable && !column.primary_key;
    }
    if (present != 1) return false;
    switch (column.type) {
    case ColumnType::BOOL:
        if (pos == bytes.size() || bytes[pos] > 1) return false;
        out = bytes[pos++] != 0;
        return true;
    case ColumnType::INT64: {
        if (bytes.size() - pos < 8U) return false;
        std::uint64_t raw = 0;
        for (unsigned s = 0; s < 64; s += 8) raw |= static_cast<std::uint64_t>(bytes[pos++]) << s;
        out = std::bit_cast<std::int64_t>(raw);
        return true;
    }
    case ColumnType::DOUBLE: {
        if (bytes.size() - pos < 8U) return false;
        std::uint64_t raw = 0;
        for (unsigned s = 0; s < 64; s += 8) raw |= static_cast<std::uint64_t>(bytes[pos++]) << s;
        out = std::bit_cast<double>(raw);
        return true;
    }
    case ColumnType::TEXT: {
        if (bytes.size() - pos < 8U) return false;
        std::uint64_t len = 0;
        for (unsigned s = 0; s < 64; s += 8) len |= static_cast<std::uint64_t>(bytes[pos++]) << s;
        if (len > bytes.size() - pos) return false;
        out = std::string(reinterpret_cast<const char *>(bytes.data() + pos), static_cast<std::size_t>(len));
        pos += static_cast<std::size_t>(len);
        return true;
    }
    case ColumnType::BLOB:
        return false;
    }
    return false;
}

bool decode_row_record(const Bytes &bytes, const TableSchema &table, std::vector<Value> &cells) {
    if (bytes.size() < row_format.size() || !std::equal(row_format.begin(), row_format.end(), bytes.begin())) {
        return false;
    }
    std::size_t pos = row_format.size();
    cells.assign(table.columns.size(), std::monostate{});
    for (std::size_t i = 0; i < table.columns.size(); ++i) {
        if (!decode_row_value(bytes, pos, table.columns[i], cells[i])) return false;
    }
    return pos == bytes.size();
}

struct TableSource {
    std::string alias;
    std::string table_name;
    TableSchema schema;
    TableStorageKind kind = TableStorageKind::Row;
    std::vector<std::vector<Value>> rows;
};

struct CombinedCol {
    std::string source_alias;
    std::string source_table;
    ColumnDef def;
};

Status resolve_combined_column(const std::vector<CombinedCol> &cols,
                               const std::optional<sql::Name> &qualifier,
                               const sql::Name &name,
                               std::size_t &out_idx) {
    std::optional<std::size_t> match;
    for (std::size_t i = 0; i < cols.size(); ++i) {
        if (cols[i].def.name != name.text) continue;
        if (qualifier) {
            if (cols[i].source_alias != qualifier->text && cols[i].source_table != qualifier->text) continue;
        }
        if (match) {
            return error(UGARIT_ERR_INVALID_ARG, "Ambiguous column reference: " + name.text);
        }
        match = i;
    }
    if (!match) {
        return error(UGARIT_ERR_NOT_FOUND, "Unknown column " + name.text);
    }
    out_idx = *match;
    return Status::Ok();
}

std::string value_key(const Value &v) {
    if (std::holds_alternative<std::monostate>(v)) return "N";
    if (const auto *i = std::get_if<std::int64_t>(&v)) {
        return "I:" + framework::Catalog::encode_int64_ordered(*i);
    }
    if (const auto *d = std::get_if<double>(&v)) {
        return "D:" + framework::Catalog::encode_double_ordered(*d == 0.0 ? 0.0 : *d);
    }
    if (const auto *b = std::get_if<bool>(&v)) {
        return std::string("B:") + (*b ? "1" : "0");
    }
    if (const auto *s = std::get_if<std::string>(&v)) {
        return "S:" + *s;
    }
    return "N";
}

bool eval_predicate_value(const ColumnDef &col, const sql::Predicate &pred, const Value &cell, Status &out_status) {
    const bool is_null = std::holds_alternative<std::monostate>(cell);
    if (pred.op == PredicateOp::IsNull) return is_null;
    if (pred.op == PredicateOp::IsNotNull) return !is_null;
    if (is_null) return false;
    const auto &lit = pred.operand.value;
    if (std::holds_alternative<std::monostate>(lit)) return false;

    if (col.type == ColumnType::INT64) {
        const auto *iv = std::get_if<std::int64_t>(&lit);
        if (!iv) {
            out_status = error(UGARIT_ERR_INVALID_ARG, "Literal type does not match INT64 column " + col.name);
            return false;
        }
        return std::get<std::int64_t>(cell) == *iv;
    }
    if (col.type == ColumnType::DOUBLE) {
        double target = 0.0;
        if (const auto *dv = std::get_if<double>(&lit)) target = *dv;
        else if (const auto *iv = std::get_if<std::int64_t>(&lit)) target = static_cast<double>(*iv);
        else {
            out_status = error(UGARIT_ERR_INVALID_ARG, "Literal type does not match DOUBLE column " + col.name);
            return false;
        }
        return std::get<double>(cell) == target;
    }
    if (col.type == ColumnType::TEXT) {
        const auto *sv = std::get_if<std::string>(&lit);
        if (!sv) {
            out_status = error(UGARIT_ERR_INVALID_ARG, "Literal type does not match TEXT column " + col.name);
            return false;
        }
        return std::get<std::string>(cell) == *sv;
    }
    if (col.type == ColumnType::BOOL) {
        const auto *bv = std::get_if<bool>(&lit);
        if (!bv) {
            out_status = error(UGARIT_ERR_INVALID_ARG, "Literal type does not match BOOL column " + col.name);
            return false;
        }
        return std::get<bool>(cell) == *bv;
    }
    return false;
}

int compare_non_null(const Value &a, const Value &b) {
    if (const auto *ia = std::get_if<std::int64_t>(&a)) {
        const auto ib = std::get<std::int64_t>(b);
        return (*ia < ib) ? -1 : (*ia > ib ? 1 : 0);
    }
    if (const auto *da = std::get_if<double>(&a)) {
        const auto db = std::get<double>(b);
        return (*da < db) ? -1 : (*da > db ? 1 : 0);
    }
    if (const auto *sa = std::get_if<std::string>(&a)) {
        const auto &sb = std::get<std::string>(b);
        return (*sa < sb) ? -1 : (*sa > sb ? 1 : 0);
    }
    if (const auto *ba = std::get_if<bool>(&a)) {
        const auto bb = std::get<bool>(b);
        return (*ba == bb) ? 0 : (*ba ? 1 : -1);
    }
    return 0;
}

std::string default_agg_name(const SelectItem &item) {
    if (item.alias) return item.alias->text;
    switch (item.agg) {
    case AggregateFunc::None: return item.column.text;
    case AggregateFunc::CountStar: return "count";
    case AggregateFunc::Count: return "count_" + item.column.text;
    case AggregateFunc::Sum: return "sum_" + item.column.text;
    case AggregateFunc::Min: return "min_" + item.column.text;
    case AggregateFunc::Max: return "max_" + item.column.text;
    case AggregateFunc::Avg: return "avg_" + item.column.text;
    }
    return item.column.text;
}

} // namespace

NativeFilterDiagnostics Database::native_filter_diagnostics() const {
    NativeFilterDiagnostics diag;
    ugarit_cpu_features_t f{};
    const ugarit_status_t rc = ugarit_cpu_detect(&f);
    if (rc != UGARIT_OK) {
        diag.selected_routine = "ugarit_scalar_filter_eq_i64";
        diag.fallback_reason = "ugarit_cpu_detect failed";
        return diag;
    }
    diag.has_avx2 = f.has_avx2 != 0U;
    diag.osxsave_verified = f.osxsave_verified != 0U;
    diag.avx2_selected = diag.has_avx2 && diag.osxsave_verified;
    if (diag.avx2_selected) {
        diag.selected_routine = "ugarit_avx2_filter_eq_i64";
    } else if (!diag.has_avx2) {
        diag.selected_routine = "ugarit_scalar_filter_eq_i64";
        diag.fallback_reason = "CPU does not report AVX2 support";
    } else {
        diag.selected_routine = "ugarit_scalar_filter_eq_i64";
        diag.fallback_reason = "OSXSAVE/XGETBV YMM state not enabled";
    }
    return diag;
}

Status Database::execute_analytics_select_locked(MvccTransaction &tx,
                                                 const Select &select,
                                                 QueryResult &out,
                                                 std::size_t result_budget,
                                                 std::string_view caller_user,
                                                 bool caller_is_admin) {
    auto load_source = [&](const sql::Name &tname,
                           const std::optional<sql::Name> &alias_opt,
                           TableSource &src) -> Status {
        src.table_name = tname.text;
        src.alias = alias_opt ? alias_opt->text : tname.text;
        auto st = catalog_->get_table(tx, tname.text, &src.schema);
        if (!st.ok()) return st;
        st = get_table_storage_kind_locked(tx, tname.text, src.kind);
        if (!st.ok()) return st;

        if (src.kind == TableStorageKind::Column) {
            ColumnStore col_store(*store_, *catalog_);
            std::map<std::string, std::vector<Value>> exported;
            st = col_store.export_rows(tx, src.schema, exported);
            if (!st.ok()) return st;
            src.rows.reserve(exported.size());
            for (auto &[rid, cells] : exported) {
                (void)rid;
                src.rows.push_back(std::move(cells));
            }
        } else {
            const std::string pfx = "__row/" + std::to_string(src.schema.table_id) + "/r/";
            std::string after;
            std::vector<MvccRow> page;
            while (true) {
                st = store_->scan_prefix_page(tx, pfx, after, 64U, &page);
                if (!st.ok()) return st;
                if (page.empty()) break;
                after = page.back().key;
                for (const auto &r : page) {
                    std::vector<Value> cells;
                    if (!decode_row_record(r.value, src.schema, cells)) {
                        return error(UGARIT_ERR_CORRUPTION, "Invalid persisted SQL row in " + src.table_name);
                    }
                    src.rows.push_back(std::move(cells));
                }
                if (page.size() < 64U) break;
            }
        }
        return Status::Ok();
    };

    Status status = Status::Ok();
    std::vector<CombinedCol> combined_cols;
    std::vector<std::vector<Value>> filtered_rows;
    if (!select.has_from) {
        filtered_rows.emplace_back();
    } else {
    TableSource left;
    status = load_source(select.table, select.table_alias, left);
    if (!status.ok()) return status;

    for (const auto &c : left.schema.columns) {
        combined_cols.push_back({left.alias, left.table_name, c});
    }

    std::vector<std::vector<Value>> joined_rows;
    if (select.join) {
        TableSource right;
        status = load_source(select.join->table, select.join->alias, right);
        if (!status.ok()) return status;
        const std::size_t left_width = left.schema.columns.size();
        for (const auto &c : right.schema.columns) {
            combined_cols.push_back({right.alias, right.table_name, c});
        }

        // Resolve join ON columns
        std::size_t left_join_col = 0;
        std::size_t right_join_col = 0;
        status = resolve_combined_column(combined_cols, select.join->left_qualifier, select.join->left_column, left_join_col);
        if (!status.ok()) return status;
        status = resolve_combined_column(combined_cols, select.join->right_qualifier, select.join->right_column, right_join_col);
        if (!status.ok()) return status;
        if (left_join_col >= left_width && right_join_col < left_width) {
            std::swap(left_join_col, right_join_col);
        }
        if (left_join_col >= left_width || right_join_col < left_width) {
            return error(UGARIT_ERR_INVALID_ARG, "JOIN ON must reference one column from each table");
        }
        const std::size_t right_local_col = right_join_col - left_width;
        if (left.schema.columns[left_join_col].type != right.schema.columns[right_local_col].type) {
            return error(UGARIT_ERR_INVALID_ARG, "JOIN ON column types do not match");
        }

        std::unordered_map<std::string, std::vector<std::size_t>> hash_right;
        hash_right.reserve(right.rows.size());
        for (std::size_t ri = 0; ri < right.rows.size(); ++ri) {
            const auto &rv = right.rows[ri][right_local_col];
            if (std::holds_alternative<std::monostate>(rv)) continue;
            hash_right[value_key(rv)].push_back(ri);
        }

        for (const auto &lrow : left.rows) {
            const auto &lv = lrow[left_join_col];
            bool matched_any = false;
            if (!std::holds_alternative<std::monostate>(lv)) {
                const auto hit = hash_right.find(value_key(lv));
                if (hit != hash_right.end()) {
                    for (const auto ri : hit->second) {
                        auto row = lrow;
                        row.insert(row.end(), right.rows[ri].begin(), right.rows[ri].end());
                        joined_rows.push_back(std::move(row));
                        matched_any = true;
                    }
                }
            }
            if (!matched_any && select.join->kind == JoinKind::Left) {
                auto row = lrow;
                row.resize(left_width + right.schema.columns.size(), std::monostate{});
                joined_rows.push_back(std::move(row));
            }
        }
    } else {
        joined_rows = std::move(left.rows);
    }

    // Apply WHERE filter (with AVX2 INT64 equality fast-path when applicable)
    if (select.where) {
        std::size_t wcol = 0;
        status = resolve_combined_column(combined_cols, select.where->qualifier, select.where->column, wcol);
        if (!status.ok()) return status;

        if (select.where->op == PredicateOp::Equal &&
            combined_cols[wcol].def.type == ColumnType::INT64 &&
            std::holds_alternative<std::int64_t>(select.where->operand.value)) {
            const auto target = std::get<std::int64_t>(select.where->operand.value);
            std::vector<std::int64_t> values;
            std::vector<std::uint8_t> mask;
            values.reserve(joined_rows.size());
            mask.reserve(joined_rows.size());
            for (const auto &r : joined_rows) {
                if (const auto *iv = std::get_if<std::int64_t>(&r[wcol])) {
                    values.push_back(*iv);
                    mask.push_back(1U);
                } else {
                    values.push_back(0);
                    mask.push_back(0U);
                }
            }
            std::vector<std::uint32_t> indices;
            status = ColumnStore::filter_eq_i64_with_nulls(values.data(), mask.data(), values.size(), target, false, indices);
            if (!status.ok()) return status;
            filtered_rows.reserve(indices.size());
            for (const auto idx : indices) filtered_rows.push_back(std::move(joined_rows[idx]));
        } else {
            for (auto &r : joined_rows) {
                Status pred_status = Status::Ok();
                if (eval_predicate_value(combined_cols[wcol].def, *select.where, r[wcol], pred_status)) {
                    filtered_rows.push_back(std::move(r));
                } else if (!pred_status.ok()) {
                    return pred_status;
                }
            }
        }
    } else {
        filtered_rows = std::move(joined_rows);
    }
    }

    // Determine projection / aggregation
    const bool has_agg = std::any_of(select.items.begin(), select.items.end(),
                                     [](const SelectItem &it) { return it.agg != AggregateFunc::None; });
    const bool is_grouped = has_agg || !select.group_by.empty();

    QueryResult result;
    const auto charge = [&](std::size_t bytes) {
        if (bytes > result_budget) return false;
        result_budget -= bytes;
        return true;
    };
    if (!charge(16U)) return error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit");

    std::vector<std::vector<Value>> final_rows;
    if (is_grouped) {
        if (select.all_columns) {
            return error(UGARIT_ERR_INVALID_ARG, "SELECT * cannot be combined with GROUP BY");
        }
        std::vector<std::size_t> group_cols;
        group_cols.reserve(select.group_by.size());
        for (const auto &g : select.group_by) {
            std::size_t gi = 0;
            status = resolve_combined_column(combined_cols, g.qualifier, g.column, gi);
            if (!status.ok()) return status;
            group_cols.push_back(gi);
        }

        struct ResolvedItem {
            AggregateFunc agg;
            std::size_t col_idx = 0;
            ColumnDef out_def;
        };
        std::vector<ResolvedItem> ritems;
        ritems.reserve(select.items.size());
        for (const auto &item : select.items) {
            ResolvedItem ri;
            ri.agg = item.agg;
            if (item.agg == AggregateFunc::CountStar) {
                ri.out_def = {default_agg_name(item), ColumnType::INT64, false, false};
            } else {
                status = resolve_combined_column(combined_cols, item.qualifier, item.column, ri.col_idx);
                if (!status.ok()) return status;
                const auto &base_def = combined_cols[ri.col_idx].def;
                if (item.agg == AggregateFunc::None) {
                    if (std::find(group_cols.begin(), group_cols.end(), ri.col_idx) == group_cols.end()) {
                        return error(UGARIT_ERR_INVALID_ARG, "Non-aggregated column must appear in GROUP BY: " + item.column.text);
                    }
                    ri.out_def = {item.alias ? item.alias->text : base_def.name, base_def.type, base_def.nullable, false};
                } else if (item.agg == AggregateFunc::Count) {
                    ri.out_def = {default_agg_name(item), ColumnType::INT64, false, false};
                } else if (item.agg == AggregateFunc::Sum) {
                    if (base_def.type != ColumnType::INT64 && base_def.type != ColumnType::DOUBLE) {
                        return error(UGARIT_ERR_INVALID_ARG, "SUM requires numeric column: " + base_def.name);
                    }
                    ri.out_def = {default_agg_name(item), base_def.type, true, false};
                } else if (item.agg == AggregateFunc::Avg) {
                    if (base_def.type != ColumnType::INT64 && base_def.type != ColumnType::DOUBLE) {
                        return error(UGARIT_ERR_INVALID_ARG, "AVG requires numeric column: " + base_def.name);
                    }
                    ri.out_def = {default_agg_name(item), ColumnType::DOUBLE, true, false};
                } else {
                    ri.out_def = {default_agg_name(item), base_def.type, true, false};
                }
            }
            if (!charge(6U) || !charge(ri.out_def.name.size())) {
                return error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit");
            }
            result.columns.push_back(ri.out_def);
            ritems.push_back(std::move(ri));
        }

        std::unordered_map<std::string, std::size_t> group_index;
        std::vector<std::vector<std::size_t>> groups;
        for (std::size_t row_i = 0; row_i < filtered_rows.size(); ++row_i) {
            std::string gkey;
            for (const auto gi : group_cols) {
                gkey += value_key(filtered_rows[row_i][gi]);
                gkey.push_back('\x1f');
            }
            auto [it, inserted] = group_index.emplace(std::move(gkey), groups.size());
            if (inserted) groups.emplace_back();
            groups[it->second].push_back(row_i);
        }
        if (groups.empty() && group_cols.empty()) {
            groups.emplace_back();
        }

        for (const auto &grp : groups) {
            std::vector<Value> out_row;
            out_row.reserve(ritems.size());
            for (const auto &ri : ritems) {
                if (ri.agg == AggregateFunc::None) {
                    out_row.push_back(filtered_rows[grp.front()][ri.col_idx]);
                } else if (ri.agg == AggregateFunc::CountStar) {
                    out_row.push_back(static_cast<std::int64_t>(grp.size()));
                } else if (ri.agg == AggregateFunc::Count) {
                    std::int64_t cnt = 0;
                    for (const auto r_i : grp) {
                        if (!std::holds_alternative<std::monostate>(filtered_rows[r_i][ri.col_idx])) ++cnt;
                    }
                    out_row.push_back(cnt);
                } else if (ri.agg == AggregateFunc::Sum || ri.agg == AggregateFunc::Avg) {
                    std::int64_t isum = 0;
                    double dsum = 0.0;
                    std::int64_t cnt = 0;
                    for (const auto r_i : grp) {
                        const auto &v = filtered_rows[r_i][ri.col_idx];
                        if (std::holds_alternative<std::monostate>(v)) continue;
                        ++cnt;
                        if (const auto *iv = std::get_if<std::int64_t>(&v)) {
                            isum += *iv;
                            dsum += static_cast<double>(*iv);
                        } else {
                            dsum += std::get<double>(v);
                        }
                    }
                    if (cnt == 0) out_row.push_back(std::monostate{});
                    else if (ri.agg == AggregateFunc::Avg) out_row.push_back(dsum / static_cast<double>(cnt));
                    else if (ri.out_def.type == ColumnType::INT64) out_row.push_back(isum);
                    else out_row.push_back(dsum);
                } else {
                    std::optional<Value> best;
                    for (const auto r_i : grp) {
                        const auto &v = filtered_rows[r_i][ri.col_idx];
                        if (std::holds_alternative<std::monostate>(v)) continue;
                        if (!best) {
                            best = v;
                        } else {
                            const int cmp = compare_non_null(v, *best);
                            if ((ri.agg == AggregateFunc::Min && cmp < 0) ||
                                (ri.agg == AggregateFunc::Max && cmp > 0)) {
                                best = v;
                            }
                        }
                    }
                    out_row.push_back(best ? *best : Value{std::monostate{}});
                }
            }
            final_rows.push_back(std::move(out_row));
        }
    } else {
        struct ProjSpec {
            bool is_func = false;
            std::size_t col_idx = 0;
            std::string func_name;
            std::vector<std::pair<bool, std::size_t>> arg_col_idx;
            std::vector<Value> arg_lits;
        };
        std::vector<ProjSpec> specs;
        if (select.all_columns) {
            for (std::size_t i = 0; i < combined_cols.size(); ++i) {
                if (!charge(6U) || !charge(combined_cols[i].def.name.size())) {
                    return error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit");
                }
                result.columns.push_back(combined_cols[i].def);
                specs.push_back({false, i, {}, {}, {}});
            }
        } else {
            for (const auto &item : select.items) {
                if (item.is_func_call) {
                    if (!caller_is_admin) {
                        status = authorize_routine_execute_locked(tx, caller_user, sql::RoutineKind::Function, item.column.text);
                        if (!status.ok()) return status;
                    }
                    sql::RoutineSignature fn_sig;
                    status = get_routine_locked(tx, sql::RoutineKind::Function, item.column.text, fn_sig);
                    if (!status.ok()) return status;
                    if (!fn_sig.returns || !std::holds_alternative<ColumnType>(*fn_sig.returns)) {
                        return error(UGARIT_ERR_INVALID_ARG, "SQL SELECT requires a scalar-returning FUNCTION: " + item.column.text);
                    }
                    ColumnDef col_def{item.alias ? item.alias->text : item.column.text,
                                      std::get<ColumnType>(*fn_sig.returns), true, false};
                    if (!charge(6U) || !charge(col_def.name.size())) {
                        return error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit");
                    }
                    ProjSpec spec;
                    spec.is_func = true;
                    spec.func_name = item.column.text;
                    for (const auto &arg : item.func_args) {
                        if (arg.is_column) {
                            std::size_t aidx = 0;
                            status = resolve_combined_column(combined_cols, arg.qualifier, arg.column, aidx);
                            if (!status.ok()) return status;
                            spec.arg_col_idx.push_back({true, aidx});
                            spec.arg_lits.emplace_back();
                        } else {
                            spec.arg_col_idx.push_back({false, 0});
                            spec.arg_lits.push_back(arg.literal.value);
                        }
                    }
                    result.columns.push_back(std::move(col_def));
                    specs.push_back(std::move(spec));
                } else {
                    std::size_t idx = 0;
                    status = resolve_combined_column(combined_cols, item.qualifier, item.column, idx);
                    if (!status.ok()) return status;
                    auto col_def = combined_cols[idx].def;
                    if (item.alias) col_def.name = item.alias->text;
                    if (!charge(6U) || !charge(col_def.name.size())) {
                        return error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit");
                    }
                    result.columns.push_back(std::move(col_def));
                    specs.push_back({false, idx, {}, {}, {}});
                }
            }
        }
        final_rows.reserve(filtered_rows.size());
        for (const auto &fr : filtered_rows) {
            std::vector<Value> row;
            row.reserve(specs.size());
            for (const auto &sp : specs) {
                if (!sp.is_func) {
                    row.push_back(fr[sp.col_idx]);
                } else {
                    std::vector<Value> fargs;
                    fargs.reserve(sp.arg_col_idx.size());
                    for (std::size_t ai = 0; ai < sp.arg_col_idx.size(); ++ai) {
                        fargs.push_back(sp.arg_col_idx[ai].first ? fr[sp.arg_col_idx[ai].second] : sp.arg_lits[ai]);
                    }
                    QueryResult fn_out;
                    status = call_routine_as(tx, sql::RoutineKind::Function, sp.func_name, fargs,
                                             caller_user, caller_is_admin, 0U, fn_out, result_budget);
                    if (!status.ok()) return status;
                    if (fn_out.rows.empty() || fn_out.rows[0].empty()) {
                        row.emplace_back(std::monostate{});
                    } else {
                        row.push_back(fn_out.rows[0][0]);
                    }
                }
            }
            final_rows.push_back(std::move(row));
        }
    }

    if (select.limit != 0U) {
        std::size_t skipped = 0;
        for (auto &row : final_rows) {
            if (skipped < select.offset) {
                ++skipped;
                continue;
            }
            for (const auto &value : row) {
                if (!charge(1U)) return error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit");
                if (const auto *text = std::get_if<std::string>(&value)) {
                    if (!charge(4U) || !charge(text->size())) return error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit");
                } else if (std::holds_alternative<bool>(value)) {
                    if (!charge(1U)) return error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit");
                } else if (!std::holds_alternative<std::monostate>(value) && !charge(8U)) {
                    return error(UGARIT_ERR_LIMIT_EXCEEDED, "SQL result exceeds the frame limit");
                }
            }
            result.rows.push_back(std::move(row));
            if (select.limit && *select.limit == result.rows.size()) break;
        }
    }

    out = std::move(result);
    return Status::Ok();
}

} // namespace ugarit::dbms
