#pragma once

#include "ugarit/dbms/sql.hpp"
#include "geometry.hpp"
#include "json.hpp"
#include "xml.hpp"
#include "ugarit/framework/catalog.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/status.hpp"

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

struct CompositeIndexMeta {
    std::string name;
    std::vector<std::string> columns;
    bool unique = false;
    sql::IndexKind kind = sql::IndexKind::BTree;
    std::string language{}; // Of a full-text index
    std::string storage{};  // Where its entries are. Empty: in the name, as 1.0.0 did
};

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

inline void write_u32(Bytes &b, std::uint32_t v) {
    for (unsigned s = 0; s < 32; s += 8) b.push_back(static_cast<std::uint8_t>(v >> s));
}

inline void write_u64(Bytes &b, std::uint64_t v) {
    for (unsigned s = 0; s < 64; s += 8) b.push_back(static_cast<std::uint8_t>(v >> s));
}

inline void write_str(Bytes &b, std::string_view s) {
    write_u32(b, static_cast<std::uint32_t>(s.size()));
    b.insert(b.end(), s.begin(), s.end());
}

inline bool read_u32(const Bytes &b, std::size_t &pos, std::uint32_t &v) {
    if (b.size() - pos < 4U) return false;
    v = 0;
    for (unsigned s = 0; s < 32; s += 8) v |= static_cast<std::uint32_t>(b[pos++]) << s;
    return true;
}

inline bool read_u64(const Bytes &b, std::size_t &pos, std::uint64_t &v) {
    if (b.size() - pos < 8U) return false;
    v = 0;
    for (unsigned s = 0; s < 64; s += 8) v |= static_cast<std::uint64_t>(b[pos++]) << s;
    return true;
}

inline bool read_str(const Bytes &b, std::size_t &pos, std::string &s) {
    std::uint32_t len = 0;
    if (!read_u32(b, pos, len) || len > b.size() - pos) return false;
    s.assign(reinterpret_cast<const char *>(b.data() + pos), len);
    pos += len;
    return true;
}

inline void write_literal(Bytes &b, const std::optional<sql::Literal> &lit) {
    if (!lit) {
        b.push_back(0U);
        return;
    }
    b.push_back(1U);
    const auto &v = lit->value;
    if (std::holds_alternative<std::monostate>(v)) {
        b.push_back(0U);
    } else if (const auto *bv = std::get_if<bool>(&v)) {
        b.push_back(1U);
        b.push_back(*bv ? 1U : 0U);
    } else if (const auto *iv = std::get_if<std::int64_t>(&v)) {
        b.push_back(2U);
        write_u64(b, std::bit_cast<std::uint64_t>(*iv));
    } else if (const auto *dv = std::get_if<double>(&v)) {
        b.push_back(3U);
        write_u64(b, std::bit_cast<std::uint64_t>(*dv));
    } else if (const auto *sv = std::get_if<std::string>(&v)) {
        b.push_back(4U);
        write_str(b, *sv);
    }
}

inline bool read_literal(const Bytes &b, std::size_t &pos, std::optional<sql::Literal> &lit) {
    if (pos >= b.size()) return false;
    const std::uint8_t present = b[pos++];
    if (present == 0U) { lit = std::nullopt; return true; }
    if (present != 1U || pos >= b.size()) return false;
    const std::uint8_t tag = b[pos++];
    sql::Literal out{};
    if (tag == 0U) out.value = std::monostate{};
    else if (tag == 1U) {
        if (pos >= b.size() || b[pos] > 1U) return false;
        out.value = (b[pos++] != 0U);
    } else if (tag == 2U) {
        std::uint64_t raw = 0;
        if (!read_u64(b, pos, raw)) return false;
        out.value = std::bit_cast<std::int64_t>(raw);
    } else if (tag == 3U) {
        std::uint64_t raw = 0;
        if (!read_u64(b, pos, raw)) return false;
        out.value = std::bit_cast<double>(raw);
    } else if (tag == 4U) {
        std::string s;
        if (!read_str(b, pos, s)) return false;
        out.value = std::move(s);
    } else {
        return false;
    }
    lit = std::move(out);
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
    Bytes b{'U', 'G', 'T', 'R', 1};
    b.push_back(static_cast<std::uint8_t>(t.timing));
    b.push_back(static_cast<std::uint8_t>(t.event));
    write_str(b, t.definer);
    write_str(b, t.body);
    return b;
}

inline Status decode_trigger(const Bytes &b, std::string_view table, std::string_view name, StoredTrigger &out) {
    if (b.size() < 7U || b[0] != 'U' || b[1] != 'G' || b[2] != 'T' || b[3] != 'R' || b[4] != 1U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid trigger metadata");
    }
    std::size_t pos = 5U;
    out.name = std::string(name);
    out.table = std::string(table);
    out.timing = static_cast<sql::TriggerTiming>(b[pos++]);
    out.event = static_cast<sql::TriggerEvent>(b[pos++]);
    if (!read_str(b, pos, out.definer) || !read_str(b, pos, out.body) || pos != b.size()) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGTR payload");
    }
    return Status::Ok();
}

#if defined(__GNUC__) || defined(__clang__)
__extension__ using i128 = __int128;
__extension__ using u128 = unsigned __int128;
#endif

inline i128 pow10_i128(std::uint8_t exp) {
    i128 v = 1;
    for (std::uint8_t i = 0; i < exp; ++i) v *= 10;
    return v;
}

inline std::string format_decimal(i128 scaled, std::uint8_t scale) {
    const bool neg = scaled < 0;
    u128 mag = neg ? static_cast<u128>(-scaled) : static_cast<u128>(scaled);
    std::string digits;
    if (mag == 0) {
        digits = "0";
    } else {
        while (mag > 0) {
            digits.push_back(static_cast<char>('0' + static_cast<int>(mag % 10)));
            mag /= 10;
        }
        std::reverse(digits.begin(), digits.end());
    }
    if (scale == 0U) return (neg ? "-" : "") + digits;
    while (digits.size() <= scale) digits.insert(digits.begin(), '0');
    const std::size_t split = digits.size() - scale;
    return (neg ? "-" : "") + digits.substr(0, split) + "." + digits.substr(split);
}

inline Status parse_decimal(const sql::Value &val, std::uint8_t precision, std::uint8_t scale, i128 &out_scaled) {
    std::string text;
    if (const auto *iv = std::get_if<std::int64_t>(&val)) {
        text = std::to_string(*iv);
    } else if (const auto *dv = std::get_if<double>(&val)) {
        if (!std::isfinite(*dv)) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Non-finite value for DECIMAL");
        }
        std::array<char, 64> buf{};
        std::snprintf(buf.data(), buf.size(), "%.*f", static_cast<int>(scale), *dv);
        text = buf.data();
    } else if (const auto *sv = std::get_if<std::string>(&val)) {
        text = *sv;
    } else {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid literal type for DECIMAL");
    }

    // Trim leading/trailing spaces
    while (!text.empty() && text.front() == ' ') text.erase(text.begin());
    while (!text.empty() && text.back() == ' ') text.pop_back();
    if (text.empty()) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Empty DECIMAL value");

    bool neg = false;
    std::size_t pos = 0;
    if (text[pos] == '-') { neg = true; ++pos; }
    else if (text[pos] == '+') { ++pos; }
    if (pos >= text.size()) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid DECIMAL value");

    const auto dot = text.find('.', pos);
    std::string_view int_part = (dot == std::string::npos) ? std::string_view(text).substr(pos)
                                                           : std::string_view(text).substr(pos, dot - pos);
    std::string_view frac_part = (dot == std::string::npos) ? std::string_view{}
                                                            : std::string_view(text).substr(dot + 1);
    if (int_part.empty() && frac_part.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid DECIMAL value");
    }
    for (char c : int_part) if (c < '0' || c > '9') return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid DECIMAL digits");
    for (char c : frac_part) if (c < '0' || c > '9') return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid DECIMAL fraction");

    while (int_part.size() > 1 && int_part.front() == '0') int_part.remove_prefix(1);
    if (frac_part.size() > scale) {
        for (std::size_t i = scale; i < frac_part.size(); ++i) {
            if (frac_part[i] != '0') {
                return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "DECIMAL scale overflow");
            }
        }
        frac_part = frac_part.substr(0, scale);
    }
    if (int_part.size() > static_cast<std::size_t>(precision - scale)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "DECIMAL precision overflow");
    }

    i128 scaled = 0;
    for (char c : int_part) scaled = scaled * 10 + (c - '0');
    for (std::uint8_t i = 0; i < scale; ++i) {
        const int d = (i < frac_part.size()) ? (frac_part[i] - '0') : 0;
        scaled = scaled * 10 + d;
    }
    out_scaled = neg ? -scaled : scaled;
    return Status::Ok();
}

inline bool valid_ymd(int y, int m, int d) {
    if (y < 1 || y > 9999 || m < 1 || m > 12 || d < 1) return false;
    static constexpr int mdays[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int maxd = mdays[m - 1];
    if (m == 2 && ((y % 4 == 0 && y % 100 != 0) || (y % 400 == 0))) maxd = 29;
    return d <= maxd;
}

inline Status normalize_date(const sql::Value &val, sql::Value &out) {
    const auto *s = std::get_if<std::string>(&val);
    if (!s || s->size() != 10U || (*s)[4] != '-' || (*s)[7] != '-') {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "DATE must be ISO-8601 YYYY-MM-DD");
    }
    int y = 0, m = 0, d = 0;
    auto [p1, e1] = std::from_chars(s->data(), s->data() + 4, y);
    auto [p2, e2] = std::from_chars(s->data() + 5, s->data() + 7, m);
    auto [p3, e3] = std::from_chars(s->data() + 8, s->data() + 10, d);
    if (e1 != std::errc{} || p1 != s->data() + 4 ||
        e2 != std::errc{} || p2 != s->data() + 7 ||
        e3 != std::errc{} || p3 != s->data() + 10 || !valid_ymd(y, m, d)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid calendar DATE");
    }
    out = *s;
    return Status::Ok();
}

inline Status normalize_timestamp(const sql::Value &val, sql::Value &out) {
    const auto *s = std::get_if<std::string>(&val);
    if (s && s->size() == 10U) { // The beginning of the day
        auto status = normalize_date(val, out);
        if (status.ok()) std::get<std::string>(out) += " 00:00:00";
        return status;
    }
    if (!s || s->size() < 19U || ((*s)[10] != ' ' && (*s)[10] != 'T')) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "TIMESTAMP must be ISO-8601 YYYY-MM-DD HH:MM:SS[.ffffff]");
    }
    sql::Value dnorm;
    auto st = normalize_date(sql::Value{s->substr(0, 10)}, dnorm);
    if (!st.ok()) return st;
    if ((*s)[13] != ':' || (*s)[16] != ':') {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid TIMESTAMP time separator");
    }
    int hh = 0, mm = 0, ss = 0;
    auto [p1, e1] = std::from_chars(s->data() + 11, s->data() + 13, hh);
    auto [p2, e2] = std::from_chars(s->data() + 14, s->data() + 16, mm);
    auto [p3, e3] = std::from_chars(s->data() + 17, s->data() + 19, ss);
    if (e1 != std::errc{} || p1 != s->data() + 13 ||
        e2 != std::errc{} || p2 != s->data() + 16 ||
        e3 != std::errc{} || p3 != s->data() + 19 ||
        hh < 0 || hh > 23 || mm < 0 || mm > 59 || ss < 0 || ss > 59) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid TIMESTAMP time");
    }
    std::string frac;
    if (s->size() > 19U) {
        if ((*s)[19] != '.' || s->size() == 20U || s->size() > 26U) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid TIMESTAMP fractional seconds");
        }
        for (std::size_t i = 20U; i < s->size(); ++i) {
            if ((*s)[i] < '0' || (*s)[i] > '9') {
                return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid TIMESTAMP fractional digits");
            }
        }
        frac = s->substr(19U);
    }
    std::string norm = *s;
    norm[10] = ' ';
    out = std::move(norm);
    return Status::Ok();
}

inline Status normalize_logical_value(const sql::ColumnExtDef &ext, const sql::Value &in, sql::Value &out) {
    if (std::holds_alternative<std::monostate>(in)) {
        out = std::monostate{};
        return Status::Ok();
    }
    switch (ext.logical_type) {
    case sql::LogicalType::Native:
        out = in;
        return Status::Ok();
    case sql::LogicalType::Decimal: {
        i128 scaled = 0;
        auto st = parse_decimal(in, ext.precision, ext.scale, scaled);
        if (!st.ok()) return st;
        out = format_decimal(scaled, ext.scale);
        return Status::Ok();
    }
    case sql::LogicalType::Date:
        return normalize_date(in, out);
    case sql::LogicalType::Timestamp:
        return normalize_timestamp(in, out);
    case sql::LogicalType::Geometry: {
        const auto *text = std::get_if<std::string>(&in);
        if (!text) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "GEOMETRY takes a text such as POINT(1 2)");
        std::string shape;
        const auto status = geometry::normalize(*text, shape);
        if (status.ok()) out = std::move(shape);
        return status;
    }
    case sql::LogicalType::Xml: {
        const auto *text = std::get_if<std::string>(&in);
        if (!text) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "XML takes a text");
        const auto status = xml::check(*text, false);
        if (status.ok()) out = in;
        return status;
    }
    case sql::LogicalType::Json: {
        const auto *text = std::get_if<std::string>(&in);
        std::string document;
        if (!text) json::add_value(document, in, false);
        else if (const auto status = json::normalize(*text, document); !status.ok()) return status;
        out = std::move(document);
        return Status::Ok();
    }
    }
    out = in;
    return Status::Ok();
}

// Present once the rows have their entries under this key plus "/". The value
// composite_pk_complete says that no row shares its key with another one.
inline constexpr std::uint8_t composite_pk_complete = 2U;
inline std::string composite_pk_marker(std::uint64_t table_id) {
    return "__midx/" + std::to_string(table_id) + "/__pk";
}

inline std::string encode_composite_tuple(const std::vector<sql::Value> &vals) {
    std::string out;
    for (const auto &v : vals) {
        if (std::holds_alternative<std::monostate>(v)) {
            out.push_back('N');
        } else if (const auto *i = std::get_if<std::int64_t>(&v)) {
            out.push_back('I');
            out += framework::Catalog::encode_int64_ordered(*i);
        } else if (const auto *d = std::get_if<double>(&v)) {
            out.push_back('D');
            out += framework::Catalog::encode_double_ordered(*d == 0.0 ? 0.0 : *d);
        } else if (const auto *b = std::get_if<bool>(&v)) {
            out.push_back('B');
            out.push_back(*b ? '1' : '0');
        } else if (const auto *s = std::get_if<std::string>(&v)) {
            out.push_back('S');
            const std::uint32_t len = static_cast<std::uint32_t>(s->size());
            out.push_back(static_cast<char>((len >> 24U) & 0xFFU));
            out.push_back(static_cast<char>((len >> 16U) & 0xFFU));
            out.push_back(static_cast<char>((len >> 8U) & 0xFFU));
            out.push_back(static_cast<char>(len & 0xFFU));
            out += *s;
        }
        out.push_back('\x1f');
    }
    return out;
}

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

struct RangePartitionDef {
    std::string name;
    sql::Literal from_val{}; // NULL: no limit
    sql::Literal to_val{};
    std::uint32_t id = 0;
};

struct PartitionMeta {
    sql::PartitionKind kind = sql::PartitionKind::None;
    std::string column;
    std::uint32_t hash_buckets = 4;
    std::vector<RangePartitionDef> ranges;
    bool split = false; // Each partition has its own storage; not in tables of version 1.0.0
    std::uint32_t next_id = 1;
    std::string retention{}; // An interval, after which partitions are removed
};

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
    return "__sys/gov/partitions/" + std::string(table_name);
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

inline Bytes encode_partition_meta(const PartitionMeta &pm) {
    Bytes b{'U', 'G', 'P', 'T', !pm.split ? std::uint8_t{1} : pm.retention.empty() ? std::uint8_t{2} : std::uint8_t{3}};
    b.push_back(static_cast<std::uint8_t>(pm.kind));
    write_str(b, pm.column);
    write_u32(b, pm.hash_buckets);
    write_u32(b, static_cast<std::uint32_t>(pm.ranges.size()));
    for (const auto &r : pm.ranges) {
        write_str(b, r.name);
        write_literal(b, r.from_val);
        write_literal(b, r.to_val);
        if (pm.split) write_u32(b, r.id);
    }
    if (pm.split) write_u32(b, pm.next_id);
    if (b[4] == 3U) write_str(b, pm.retention);
    return b;
}

inline Status decode_partition_meta(const Bytes &b, PartitionMeta &pm) {
    if (b.size() < 14U || b[0] != 'U' || b[1] != 'G' || b[2] != 'P' || b[3] != 'T' || b[4] == 0U || b[4] > 3U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid partition metadata");
    }
    std::size_t pos = 5U;
    pm = {};
    pm.split = b[4] >= 2U;
    pm.kind = static_cast<sql::PartitionKind>(b[pos++]);
    std::uint32_t cnt = 0;
    if (!read_str(b, pos, pm.column) || !read_u32(b, pos, pm.hash_buckets) || !read_u32(b, pos, cnt) || cnt > b.size() ||
        pm.hash_buckets == 0U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGPT header");
    }
    pm.ranges.resize(cnt);
    for (std::uint32_t i = 0; i < cnt; ++i) {
        std::optional<sql::Literal> fv, tv;
        if (!read_str(b, pos, pm.ranges[i].name) || !read_literal(b, pos, fv) || !fv ||
            !read_literal(b, pos, tv) || !tv || (pm.split && !read_u32(b, pos, pm.ranges[i].id))) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGPT range");
        }
        pm.ranges[i].from_val = *fv;
        pm.ranges[i].to_val = *tv;
    }
    if ((pm.split && !read_u32(b, pos, pm.next_id)) || (b[4] == 3U && !read_str(b, pos, pm.retention)) || pos != b.size()) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid end of UGPT");
    }
    return Status::Ok();
}

// --- L3/L11 Table Statistics (__sys/stats/<table_name>) ---
struct StoredColStats {
    std::string name;
    std::uint64_t ndv = 0;
    double null_fraction = 0.0;
    std::vector<std::pair<sql::Value, double>> common; // Frequent values and their part of all rows
    std::vector<sql::Value> bounds;                    // Borders of groups of equal size of the other values
};

struct StoredTableStats {
    std::uint64_t row_count = 0;
    std::vector<StoredColStats> columns;
};

inline std::string stats_key(std::string_view table_name) {
    return "__sys/stats/" + std::string(table_name);
}

inline Bytes encode_table_stats(const StoredTableStats &st) {
    Bytes b{'U', 'G', 'S', 'T', 2};
    write_u64(b, st.row_count);
    write_u32(b, static_cast<std::uint32_t>(st.columns.size()));
    for (const auto &c : st.columns) {
        write_str(b, c.name);
        write_u64(b, c.ndv);
        write_u64(b, std::bit_cast<std::uint64_t>(c.null_fraction));
        write_u32(b, static_cast<std::uint32_t>(c.common.size()));
        for (const auto &[value, fraction] : c.common) {
            write_literal(b, sql::Literal{value, 0U});
            write_u64(b, std::bit_cast<std::uint64_t>(fraction));
        }
        write_u32(b, static_cast<std::uint32_t>(c.bounds.size()));
        for (const auto &value : c.bounds) write_literal(b, sql::Literal{value, 0U});
    }
    return b;
}

inline Status decode_table_stats(const Bytes &b, StoredTableStats &st) {
    if (b.size() < 17U || b[0] != 'U' || b[1] != 'G' || b[2] != 'S' || b[3] != 'T' || b[4] < 1U || b[4] > 2U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid table statistics");
    }
    std::size_t pos = 5U;
    std::uint32_t cnt = 0;
    if (!read_u64(b, pos, st.row_count) || !read_u32(b, pos, cnt)) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGST header");
    }
    st.columns.resize(cnt);
    for (std::uint32_t i = 0; i < cnt; ++i) {
        std::uint64_t nf_bits = 0;
        if (!read_str(b, pos, st.columns[i].name) || !read_u64(b, pos, st.columns[i].ndv) ||
            !read_u64(b, pos, nf_bits)) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGST column");
        }
        st.columns[i].null_fraction = std::bit_cast<double>(nf_bits);
        if (b[4] == 1U) continue; // Written before there were lists of values
        const auto list = [&](auto add, bool fractions) {
            std::uint32_t count = 0;
            if (!read_u32(b, pos, count) || count > b.size() - pos) return false;
            for (std::uint32_t k = 0; k < count; ++k) {
                std::optional<sql::Literal> value;
                std::uint64_t fraction = 0;
                if (!read_literal(b, pos, value) || !value || (fractions && !read_u64(b, pos, fraction))) return false;
                add(std::move(value->value), std::bit_cast<double>(fraction));
            }
            return true;
        };
        if (!list([&](sql::Value &&value, double part) { st.columns[i].common.emplace_back(std::move(value), part); }, true) ||
            !list([&](sql::Value &&value, double) { st.columns[i].bounds.push_back(std::move(value)); }, false)) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGST values");
        }
    }
    if (pos != b.size()) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Trailing UGST bytes");
    return Status::Ok();
}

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
