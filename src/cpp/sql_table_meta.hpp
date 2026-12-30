#pragma once

#include "ugarit/dbms/sql.hpp"
#include "geometry.hpp"
#include "json.hpp"
#include "xml.hpp"
#include "ugarit/framework/bytes.hpp"
#include "ugarit/framework/catalog.hpp"
#include "ugarit/framework/decimal.hpp"
#include "ugarit/framework/indexes.hpp"
#include "ugarit/framework/keys.hpp"
#include "ugarit/framework/logical_types.hpp"
#include "ugarit/framework/statistics.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/partitions.hpp"
#include "ugarit/framework/value_bytes.hpp"
#include "ugarit/framework/status.hpp"
#include "ugarit/framework/times.hpp"

#include <optional>
#include <map>
#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms::sql_meta {

using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;
using framework::StatusDetail;
using Bytes = std::vector<std::uint8_t>;

using CompositeIndexMeta = framework::indexes::Definition;

struct TableExtendedMeta {
    std::vector<sql::ColumnExtDef> columns;
    std::vector<std::string> composite_pk;
    std::vector<sql::ForeignKeyDef> foreign_keys;
    std::vector<std::string> table_checks;
    std::vector<CompositeIndexMeta> composite_indexes;
    std::vector<std::string> check_names{}; // Of table_checks, as far as they have one

    // Every constraint can be named, also one that was made without a name.
    std::string key_name(std::size_t i) const { return foreign_keys[i].name.empty() ? "foreign_key_" + std::to_string(i + 1U) : foreign_keys[i].name; }
    std::string check_name(std::size_t i) const { return i < check_names.size() && !check_names[i].empty() ? check_names[i] : "check_" + std::to_string(i + 1U); }
    std::string row_numbers{};         // Storage of the numbers of the rows, for bitmap indexes
    std::vector<std::string> rebuild{}; // Storages that REINDEX fills. In the first one writers list the rows they change.

    bool empty() const noexcept {
        if (!row_numbers.empty() || !rebuild.empty()) return false;
        if (!composite_pk.empty() || !foreign_keys.empty() ||
            !table_checks.empty() || !composite_indexes.empty()) {
            return false;
        }
        for (const auto &c : columns) {
            if (c.logical_type != sql::LogicalType::Native || c.default_value.has_value() || !c.check_sql.empty()) {
                return false;
            }
        }
        return true;
    }
};

struct StoredView {
    std::string name;
    std::string select_sql;
};

struct StoredTrigger {
    std::string name;
    std::string table;
    sql::TriggerTiming timing = sql::TriggerTiming::After;
    sql::TriggerEvent event = sql::TriggerEvent::Insert;
    std::string definer;
    std::string body;
    int revision = 0; // Of UgaritScript
    std::size_t first_line = 1;
    bool for_statement = false;
};

inline std::string table_meta_key(std::string_view table_name) {
    return "__sys/table_meta/" + std::string(table_name);
}

inline std::string view_key(std::string_view view_name) {
    return "__sys/views/" + std::string(view_name);
}

inline std::string trigger_prefix(std::string_view table_name) {
    return "__sys/triggers/" + std::string(table_name) + "/";
}

inline std::string trigger_key(std::string_view table_name, std::string_view trigger_name) {
    return trigger_prefix(table_name) + std::string(trigger_name);
}

using framework::bytes::read_str;
using framework::bytes::read_u32;
using framework::bytes::read_u64;
using framework::bytes::write_str;
using framework::bytes::write_u32;
using framework::bytes::write_u64;

inline void write_literal(Bytes &b, const std::optional<sql::Literal> &lit) {
    framework::bytes::write_value(b, lit ? std::optional(lit->value) : std::nullopt);
}

inline bool read_literal(const Bytes &b, std::size_t &pos, std::optional<sql::Literal> &lit) {
    std::optional<sql::Value> value;
    if (!framework::bytes::read_value(b, pos, value)) return false;
    lit.reset();
    if (value) lit.emplace().value = std::move(*value);
    return true;
}

inline Bytes encode_table_meta(const TableExtendedMeta &meta) {
    const bool named = std::any_of(meta.check_names.begin(), meta.check_names.end(), [](const auto &name) { return !name.empty(); });
    const bool newer = named || !meta.row_numbers.empty() || !meta.rebuild.empty() ||
                       std::any_of(meta.composite_indexes.begin(), meta.composite_indexes.end(), [](const auto &index) { return !index.storage.empty(); });
    Bytes b{'U', 'G', 'T', 'M', static_cast<std::uint8_t>(named ? 3U : newer ? 2U : 1U)};
    write_u32(b, static_cast<std::uint32_t>(meta.columns.size()));
    for (const auto &c : meta.columns) {
        write_str(b, c.name);
        b.push_back(static_cast<std::uint8_t>(c.logical_type));
        b.push_back(c.precision);
        b.push_back(c.scale);
        write_literal(b, c.default_value);
        write_str(b, c.check_sql);
    }
    write_u32(b, static_cast<std::uint32_t>(meta.composite_pk.size()));
    for (const auto &pk : meta.composite_pk) write_str(b, pk);
    write_u32(b, static_cast<std::uint32_t>(meta.foreign_keys.size()));
    for (const auto &fk : meta.foreign_keys) {
        write_str(b, fk.name);
        write_u32(b, static_cast<std::uint32_t>(fk.columns.size()));
        for (const auto &c : fk.columns) write_str(b, c);
        write_str(b, fk.ref_table);
        write_u32(b, static_cast<std::uint32_t>(fk.ref_columns.size()));
        for (const auto &rc : fk.ref_columns) write_str(b, rc);
        b.push_back(static_cast<std::uint8_t>(fk.on_delete));
    }
    write_u32(b, static_cast<std::uint32_t>(meta.table_checks.size()));
    for (const auto &chk : meta.table_checks) write_str(b, chk);
    write_u32(b, static_cast<std::uint32_t>(meta.composite_indexes.size()));
    for (const auto &idx : meta.composite_indexes) {
        write_str(b, idx.name);
        b.push_back(idx.unique ? 1U : 0U);
        write_u32(b, static_cast<std::uint32_t>(idx.columns.size()));
        for (const auto &c : idx.columns) write_str(b, c);
        if (!newer) continue;
        b.push_back(static_cast<std::uint8_t>(idx.kind));
        write_str(b, idx.language);
        write_str(b, idx.storage);
    }
    if (!newer) return b;
    write_str(b, meta.row_numbers);
    write_u32(b, static_cast<std::uint32_t>(meta.rebuild.size()));
    for (const auto &storage : meta.rebuild) write_str(b, storage);
    for (std::size_t i = 0; named && i < meta.table_checks.size(); ++i) write_str(b, i < meta.check_names.size() ? meta.check_names[i] : std::string());
    return b;
}

inline Status decode_table_meta(const Bytes &b, TableExtendedMeta &meta) {
    if (b.size() < 5U || b[0] != 'U' || b[1] != 'G' || b[2] != 'T' || b[3] != 'M' || b[4] < 1U || b[4] > 3U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid table extended metadata");
    }
    std::size_t pos = 5U;
    std::uint32_t n = 0;
    if (!read_u32(b, pos, n)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM columns");
    meta = {};
    meta.columns.resize(n);
    for (std::uint32_t i = 0; i < n; ++i) {
        if (!read_str(b, pos, meta.columns[i].name) || pos + 3U > b.size()) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM column");
        }
        meta.columns[i].logical_type = static_cast<sql::LogicalType>(b[pos++]);
        meta.columns[i].precision = b[pos++];
        meta.columns[i].scale = b[pos++];
        if (!read_literal(b, pos, meta.columns[i].default_value) || !read_str(b, pos, meta.columns[i].check_sql)) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM column constraint");
        }
    }
    if (!read_u32(b, pos, n)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM PK");
    meta.composite_pk.resize(n);
    for (std::uint32_t i = 0; i < n; ++i) {
        if (!read_str(b, pos, meta.composite_pk[i])) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM PK name");
        }
    }
    if (!read_u32(b, pos, n)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM FKs");
    meta.foreign_keys.resize(n);
    for (std::uint32_t i = 0; i < n; ++i) {
        auto &fk = meta.foreign_keys[i];
        std::uint32_t cnt = 0;
        if (!read_str(b, pos, fk.name) || !read_u32(b, pos, cnt)) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM FK");
        }
        fk.columns.resize(cnt);
        for (std::uint32_t j = 0; j < cnt; ++j) {
            if (!read_str(b, pos, fk.columns[j])) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM FK col");
            }
        }
        if (!read_str(b, pos, fk.ref_table) || !read_u32(b, pos, cnt)) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM FK ref");
        }
        fk.ref_columns.resize(cnt);
        for (std::uint32_t j = 0; j < cnt; ++j) {
            if (!read_str(b, pos, fk.ref_columns[j])) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM FK ref col");
            }
        }
        if (pos >= b.size()) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM FK action");
        fk.on_delete = static_cast<sql::OnDeleteAction>(b[pos++]);
    }
    if (!read_u32(b, pos, n)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM checks");
    meta.table_checks.resize(n);
    for (std::uint32_t i = 0; i < n; ++i) {
        if (!read_str(b, pos, meta.table_checks[i])) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM check");
        }
    }
    if (!read_u32(b, pos, n)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM indexes");
    meta.composite_indexes.resize(n);
    for (std::uint32_t i = 0; i < n; ++i) {
        auto &idx = meta.composite_indexes[i];
        std::uint32_t cnt = 0;
        if (!read_str(b, pos, idx.name) || pos >= b.size()) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM index");
        }
        idx.unique = (b[pos++] != 0U);
        if (!read_u32(b, pos, cnt)) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM index cols");
        }
        idx.columns.resize(cnt);
        for (std::uint32_t j = 0; j < cnt; ++j) {
            if (!read_str(b, pos, idx.columns[j])) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM index col");
            }
        }
        if (b[4] == 1U) continue;
        if (pos >= b.size() || b[pos] > static_cast<std::uint8_t>(sql::IndexKind::Spatial)) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM index kind");
        }
        idx.kind = static_cast<sql::IndexKind>(b[pos++]);
        if (!read_str(b, pos, idx.language) || !read_str(b, pos, idx.storage)) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM index storage");
        }
    }
    if (b[4] >= 2U) {
        if (!read_str(b, pos, meta.row_numbers) || !read_u32(b, pos, n) || n > b.size()) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM storages");
        }
        meta.rebuild.resize(n);
        for (auto &storage : meta.rebuild) {
            if (!read_str(b, pos, storage)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM storages");
        }
        if (b[4] == 3U) meta.check_names.resize(meta.table_checks.size());
        for (auto &name : meta.check_names) {
            if (!read_str(b, pos, name)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTM names");
        }
    }
    if (pos != b.size()) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Trailing UGTM bytes");
    return Status::Ok();
}

inline Status load_table_meta(const MvccStore &store, const MvccTransaction &tx,
                              std::string_view table_name, TableExtendedMeta &out, bool *out_found = nullptr) {
    bool found = false;
    Bytes data;
    auto st = store.get(tx, table_meta_key(table_name), &found, &data);
    if (!st.ok()) return st;
    if (out_found) *out_found = found;
    if (!found) {
        out = {};
        return Status::Ok();
    }
    return decode_table_meta(data, out);
}

inline Status save_table_meta(MvccStore &store, MvccTransaction &tx,
                              std::string_view table_name, const TableExtendedMeta &meta) {
    if (meta.empty()) return store.del(tx, table_meta_key(table_name));
    return store.put(tx, table_meta_key(table_name), encode_table_meta(meta));
}

// Changes of indexes and of the storage of a table have to wait for REINDEX.
inline Status ready_for_new_index(const TableExtendedMeta &meta, std::string_view table) {
    if (meta.rebuild.empty()) return Status::Ok();
    return Status::Error(UGARIT_ERR_WRITE_BUSY, StatusDetail::NONE, "The indexes of " + std::string(table) + " are being rebuilt. Repeat this afterwards");
}

inline Bytes encode_view(const StoredView &v) {
    Bytes b{'U', 'G', 'V', 'W', 1};
    write_str(b, v.select_sql);
    return b;
}

inline Status decode_view(const Bytes &b, std::string_view name, StoredView &out) {
    if (b.size() < 5U || b[0] != 'U' || b[1] != 'G' || b[2] != 'V' || b[3] != 'W' || b[4] != 1U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid view metadata");
    }
    std::size_t pos = 5U;
    out.name = std::string(name);
    if (!read_str(b, pos, out.select_sql) || pos != b.size()) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGVW payload");
    }
    return Status::Ok();
}

inline Bytes encode_trigger(const StoredTrigger &t) {
    Bytes b{'U', 'G', 'T', 'R', 2};
    b.push_back(static_cast<std::uint8_t>(t.timing));
    b.push_back(static_cast<std::uint8_t>(t.event));
    write_str(b, t.definer);
    write_str(b, t.body);
    b.push_back(static_cast<std::uint8_t>(t.revision));
    b.push_back(t.for_statement ? 1U : 0U);
    write_u32(b, static_cast<std::uint32_t>(t.first_line));
    return b;
}

// Format 1 has no revision, which was 0, and only triggers for each row.
inline Status decode_trigger(const Bytes &b, std::string_view table, std::string_view name, StoredTrigger &out) {
    if (b.size() < 7U || b[0] != 'U' || b[1] != 'G' || b[2] != 'T' || b[3] != 'R' || b[4] < 1U || b[4] > 2U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid trigger metadata");
    }
    std::size_t pos = 5U;
    out.name = std::string(name);
    out.table = std::string(table);
    out.timing = static_cast<sql::TriggerTiming>(b[pos++]);
    out.event = static_cast<sql::TriggerEvent>(b[pos++]);
    bool good = read_str(b, pos, out.definer) && read_str(b, pos, out.body);
    if (good && b[4] == 2U) {
        std::uint32_t line = 0;
        good = b.size() == pos + 6U && b[pos + 1U] <= 1U;
        if (good) {
            out.revision = b[pos];
            out.for_statement = b[pos + 1U] == 1U;
            pos += 2U;
            good = read_u32(b, pos, line);
            out.first_line = line;
        }
    }
    if (!good || pos != b.size()) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTR payload");
    }
    return Status::Ok();
}

using framework::decimal::format_decimal;
using framework::decimal::i128;
using framework::decimal::parse_decimal;
using framework::decimal::pow10_i128;
using framework::decimal::u128;
using framework::times::normalize_date;
using framework::times::normalize_timestamp;
using framework::times::valid_ymd;

inline Status normalize_logical_value(const sql::ColumnExtDef &ext, const sql::Value &in, sql::Value &out) {
    return framework::normalize(ext.logical_type, ext.precision, ext.scale, in, out);
}

// Present once the rows have their entries under this key plus "/". The value
// composite_pk_complete says that no row shares its key with another one.
inline constexpr std::uint8_t composite_pk_complete = 2U;
inline std::string composite_pk_marker(std::uint64_t table_id) {
    return "__midx/" + std::to_string(table_id) + "/__pk";
}

using framework::keys::encode_composite_tuple;

// ---- Security, Governance & Partitioning Metadata ----

struct StoredPolicy {
    std::string name;
    std::string table;
    std::string role;
    std::string using_sql;
};

struct StoredMaskingPolicy {
    std::string name;
    std::string table;
    std::string column;
    sql::Literal mask_value{};
    std::string exempt_role;
};

struct StoredAuditPolicy {
    std::string name;
    std::string table; // empty = all tables
};

struct StoredAuditEntry {
    std::uint64_t seq = 0;
    std::string event_time;
    std::string username;
    std::string action;
    std::string target;
    std::string status;
};

using RangePartitionDef = framework::partitions::RangePartition;
using framework::partitions::PartitionMeta;

inline constexpr std::string_view col_grants_root = "__sys/gov/colgrants/";
inline constexpr std::string_view masks_root = "__sys/gov/mask/";

inline std::string rls_prefix(std::string_view table_name) {
    return "__sys/gov/rls/" + std::string(table_name) + "/";
}
inline std::string rls_key(std::string_view table_name, std::string_view name) {
    return rls_prefix(table_name) + std::string(name);
}
inline std::string col_grant_prefix(std::uint64_t table_id) {
    return std::string(col_grants_root) + std::to_string(table_id) + "/";
}
inline std::string col_grant_key(std::uint64_t table_id, std::string_view role) {
    return col_grant_prefix(table_id) + std::string(role);
}
inline std::string mask_prefix(std::string_view table_name) {
    return std::string(masks_root) + std::string(table_name) + "/";
}
inline std::string mask_key(std::string_view table_name, std::string_view name) {
    return mask_prefix(table_name) + std::string(name);
}
// Whether row policies or masks limit what a user sees of the table.
inline Status has_row_security(const framework::MvccStore &store, const framework::MvccTransaction &tx,
                               std::string_view table_name, bool &out) {
    out = false;
    for (const auto &prefix : {rls_prefix(table_name), mask_prefix(table_name)}) {
        std::vector<framework::MvccRow> page;
        const auto st = store.scan_prefix_page(tx, prefix, {}, 1U, &page);
        if (!st.ok()) return st;
        out = out || !page.empty();
    }
    return Status::Ok();
}
inline std::string label_prefix(std::string_view table_name) {
    return "__sys/gov/labels/" + std::string(table_name) + "/";
}
inline std::string label_key(std::string_view table_name, std::string_view col_name) {
    return label_prefix(table_name) + std::string(col_name);
}
inline constexpr std::string_view role_levels_root = "__sys/gov/role_levels/";

// The levels of labels, from the lowest. A column without a label and a role without one have the first.
inline constexpr std::array<std::string_view, 4> label_levels{"public", "internal", "confidential", "secret"};

inline std::optional<std::uint8_t> label_level(std::string_view name) {
    std::string lower(name);
    for (char &c : lower) c = c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c;
    const auto found = std::find(label_levels.begin(), label_levels.end(), lower);
    if (found == label_levels.end()) return std::nullopt;
    return static_cast<std::uint8_t>(found - label_levels.begin());
}
inline Bytes encode_label(std::uint8_t level) { return {1U, level}; }
// Labels from before levels are only text, and have none.
inline std::optional<std::uint8_t> decode_label(const Bytes &bytes) {
    if (bytes.size() != 2U || bytes[0] != 1U) return std::nullopt;
    // One that this version does not know limits as much as the highest.
    return std::min<std::uint8_t>(bytes[1], static_cast<std::uint8_t>(label_levels.size() - 1U));
}

// The labelled columns of a table
inline Status load_labels(const framework::MvccStore &store, const framework::MvccTransaction &tx, std::string_view table_name,
                          std::map<std::string, std::uint8_t, std::less<>> &out) {
    const auto prefix = label_prefix(table_name);
    std::vector<framework::MvccRow> rows;
    const auto st = store.scan_prefix(tx, prefix, &rows);
    for (const auto &row : rows) {
        if (const auto level = decode_label(row.value); level && *level != 0U) out.emplace(row.key.substr(prefix.size()), *level);
    }
    return st;
}
inline std::string audit_policy_key(std::string_view name) {
    return "__sys/gov/audit_policies/" + std::string(name);
}
inline std::string partition_key(std::string_view table_name) {
    return framework::partitions::key_of(table_name);
}

inline Bytes encode_rls_policy(const StoredPolicy &p) {
    Bytes b{'U', 'G', 'R', 'L', 1};
    write_str(b, p.role);
    write_str(b, p.using_sql);
    return b;
}

inline Status decode_rls_policy(const Bytes &b, std::string_view table, std::string_view name, StoredPolicy &out) {
    if (b.size() < 5U || b[0] != 'U' || b[1] != 'G' || b[2] != 'R' || b[3] != 'L' || b[4] != 1U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid RLS policy metadata");
    }
    std::size_t pos = 5U;
    out.name = std::string(name);
    out.table = std::string(table);
    if (!read_str(b, pos, out.role) || !read_str(b, pos, out.using_sql) || pos != b.size()) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGRL payload");
    }
    return Status::Ok();
}

inline Bytes encode_col_grants(const std::vector<std::string> &cols) {
    Bytes b{'U', 'G', 'C', 'G', 1};
    write_u32(b, static_cast<std::uint32_t>(cols.size()));
    for (const auto &c : cols) write_str(b, c);
    return b;
}

inline Status decode_col_grants(const Bytes &b, std::vector<std::string> &cols) {
    if (b.size() < 9U || b[0] != 'U' || b[1] != 'G' || b[2] != 'C' || b[3] != 'G' || b[4] != 1U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid column grant metadata");
    }
    std::size_t pos = 5U;
    std::uint32_t n = 0;
    if (!read_u32(b, pos, n)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGCG count");
    cols.resize(n);
    for (std::uint32_t i = 0; i < n; ++i) {
        if (!read_str(b, pos, cols[i])) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGCG col");
    }
    if (pos != b.size()) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Trailing UGCG bytes");
    return Status::Ok();
}

inline Bytes encode_mask_policy(const StoredMaskingPolicy &p) {
    Bytes b{'U', 'G', 'M', 'K', 1};
    write_str(b, p.column);
    write_literal(b, p.mask_value);
    write_str(b, p.exempt_role);
    return b;
}

inline Status decode_mask_policy(const Bytes &b, std::string_view table, std::string_view name, StoredMaskingPolicy &out) {
    if (b.size() < 5U || b[0] != 'U' || b[1] != 'G' || b[2] != 'M' || b[3] != 'K' || b[4] != 1U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid masking policy metadata");
    }
    std::size_t pos = 5U;
    out.name = std::string(name);
    out.table = std::string(table);
    std::optional<sql::Literal> mv;
    if (!read_str(b, pos, out.column) || !read_literal(b, pos, mv) || !mv ||
        !read_str(b, pos, out.exempt_role) || pos != b.size()) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGMK payload");
    }
    out.mask_value = *mv;
    return Status::Ok();
}

inline Bytes encode_audit_entry(const StoredAuditEntry &e) {
    Bytes b{'U', 'G', 'A', 'L', 1};
    write_u64(b, e.seq);
    write_str(b, e.event_time);
    write_str(b, e.username);
    write_str(b, e.action);
    write_str(b, e.target);
    write_str(b, e.status);
    return b;
}

inline Status decode_audit_entry(const Bytes &b, StoredAuditEntry &out) {
    if (b.size() < 13U || b[0] != 'U' || b[1] != 'G' || b[2] != 'A' || b[3] != 'L' || b[4] != 1U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid audit log entry");
    }
    std::size_t pos = 5U;
    if (!read_u64(b, pos, out.seq) || !read_str(b, pos, out.event_time) ||
        !read_str(b, pos, out.username) || !read_str(b, pos, out.action) ||
        !read_str(b, pos, out.target) || !read_str(b, pos, out.status) || pos != b.size()) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGAL payload");
    }
    return Status::Ok();
}

inline Bytes encode_partition_meta(const PartitionMeta &pm) { return framework::partitions::encode(pm); }
inline Status decode_partition_meta(const Bytes &b, PartitionMeta &pm) { return framework::partitions::decode(b, pm); }

// --- L3/L11 Table Statistics (__sys/stats/<table_name>) ---
using StoredColStats = framework::statistics::ColumnStats;

using StoredTableStats = framework::statistics::TableStats;

inline std::string stats_key(std::string_view table_name) {
    return "__sys/stats/" + std::string(table_name);
}

inline Bytes encode_table_stats(const StoredTableStats &st) { return framework::statistics::encode(st); }
inline Status decode_table_stats(const Bytes &b, StoredTableStats &st) { return framework::statistics::decode(b, st); }

// --- L9 Schemas (__sys/schemas/<name>) ---
inline std::string schema_key(std::string_view name) {
    return "__sys/schemas/" + std::string(name);
}

// --- L9 Sequences (__sys/sequences/<name>) ---
struct StoredSequence {
    std::string name;
    std::int64_t current_value = 1;
    std::int64_t increment_by = 1;
    bool initialized = false;
};

inline std::string sequence_key(std::string_view name) {
    return "__sys/sequences/" + std::string(name);
}

inline Bytes encode_sequence(const StoredSequence &sq) {
    Bytes b{'U', 'G', 'S', 'Q', 1};
    write_str(b, sq.name);
    write_u64(b, std::bit_cast<std::uint64_t>(sq.current_value));
    write_u64(b, std::bit_cast<std::uint64_t>(sq.increment_by));
    b.push_back(sq.initialized ? 1U : 0U);
    return b;
}

inline Status decode_sequence(const Bytes &b, StoredSequence &sq) {
    if (b.size() < 22U || b[0] != 'U' || b[1] != 'G' || b[2] != 'S' || b[3] != 'Q' || b[4] != 1U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid sequence metadata");
    }
    std::size_t pos = 5U;
    std::uint64_t cv = 0, ib = 0;
    if (!read_str(b, pos, sq.name) || !read_u64(b, pos, cv) || !read_u64(b, pos, ib) || pos >= b.size()) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGSQ record");
    }
    sq.current_value = std::bit_cast<std::int64_t>(cv);
    sq.increment_by = std::bit_cast<std::int64_t>(ib);
    sq.initialized = (b[pos++] != 0U);
    if (pos != b.size()) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Trailing UGSQ bytes");
    return Status::Ok();
}

// --- L12 Materialized Views (__sys/matviews/<name>) ---
struct StoredMatView {
    std::string name;
    std::string query_sql;
};

inline std::string matview_key(std::string_view name) {
    return "__sys/matviews/" + std::string(name);
}

inline Bytes encode_matview(const StoredMatView &mv) {
    Bytes b{'U', 'G', 'M', 'V', 1};
    write_str(b, mv.name);
    write_str(b, mv.query_sql);
    return b;
}

inline Status decode_matview(const Bytes &b, StoredMatView &mv) {
    if (b.size() < 13U || b[0] != 'U' || b[1] != 'G' || b[2] != 'M' || b[3] != 'V' || b[4] != 1U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid materialized view metadata");
    }
    std::size_t pos = 5U;
    if (!read_str(b, pos, mv.name) || !read_str(b, pos, mv.query_sql) || pos != b.size()) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGMV record");
    }
    return Status::Ok();
}

} // namespace ugarit::dbms::sql_meta
