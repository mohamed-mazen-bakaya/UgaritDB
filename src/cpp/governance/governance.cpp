#include "governance.hpp"

#include "../time_series.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <charconv>
#include <cstdio>
#include <set>

namespace ugarit::dbms::governance {
namespace {

using sql_meta::Bytes;
using sql_meta::read_str;
using sql_meta::read_u32;
using sql_meta::read_u64;
using sql_meta::write_str;
using sql_meta::write_u32;
using sql_meta::write_u64;

constexpr std::string_view rules_root = "__sys/gov/quality_rules/";
constexpr std::string_view results_root = "__sys/gov/quality_results/";
constexpr std::string_view domains_root = "__sys/gov/data_domains/";
constexpr std::string_view assigned_root = "__sys/gov/table_domains/";
constexpr std::string_view changes_root = "__sys/gov/governance_changes/";
constexpr std::string_view members_root = "__sys/auth/members/";
constexpr std::size_t kept_results = 100U;

Status error(ugarit_status_t code, std::string message) { return Status::Error(code, framework::StatusDetail::NONE, std::move(message)); }
Status corrupt(std::string_view what) { return error(UGARIT_ERR_CORRUPTION, "Invalid " + std::string(what)); }

std::string of_rule(std::string_view root, const std::string &table, const std::string &name = {}) { return std::string(root) + table + "/" + name; }

// Keys that sort by time and that no other session has
std::string moment_key(std::int64_t micros) {
    static std::atomic<std::uint32_t> number = 0;
    std::array<char, 48> text{};
    (void)std::snprintf(text.data(), text.size(), "%020lld-%08x", static_cast<long long>(micros), static_cast<unsigned>(number++));
    return text.data();
}

void write_number(Bytes &out, const std::optional<double> &number) {
    out.push_back(number ? 1U : 0U);
    write_u64(out, std::bit_cast<std::uint64_t>(number.value_or(0.0)));
}
bool read_number(const Bytes &in, std::size_t &at, std::optional<double> &out) {
    if (at >= in.size()) return false;
    const bool there = in[at++] != 0U;
    std::uint64_t raw = 0;
    if (!read_u64(in, at, raw)) return false;
    out = there ? std::optional(std::bit_cast<double>(raw)) : std::nullopt;
    return true;
}

Bytes encode(const QualityRule &rule) {
    Bytes out{1U, static_cast<std::uint8_t>(rule.refuse ? 1U : 0U)};
    write_str(out, rule.condition);
    write_u32(out, static_cast<std::uint32_t>(rule.columns.size()));
    for (const auto &column : rule.columns) write_str(out, column);
    write_number(out, rule.at_least);
    write_str(out, rule.every);
    return out;
}

Status decode(const framework::MvccRow &row, QualityRule &out) {
    const auto name = std::string_view(row.key).substr(rules_root.size());
    const auto slash = name.rfind('/');
    std::size_t at = 2U;
    std::uint32_t count = 0;
    if (slash == std::string_view::npos || row.value.size() < 2U || row.value[0] != 1U || !read_str(row.value, at, out.condition) || !read_u32(row.value, at, count) || count > row.value.size()) return corrupt("quality rule");
    out.table = name.substr(0U, slash);
    out.name = name.substr(slash + 1U);
    out.refuse = row.value[1] != 0U;
    out.columns.resize(count);
    for (auto &column : out.columns) if (!read_str(row.value, at, column)) return corrupt("quality rule");
    return read_number(row.value, at, out.at_least) && read_str(row.value, at, out.every) ? Status::Ok() : corrupt("quality rule");
}

Status decode(const Bytes &in, QualityResult &out) {
    std::size_t at = 1U;
    std::uint64_t micros = 0;
    if (in.empty() || in[0] != 1U || !read_u64(in, at, micros) || !read_u64(in, at, out.rows) || !read_u64(in, at, out.failed) || !read_str(in, at, out.problem)) return corrupt("quality result");
    out.micros = std::bit_cast<std::int64_t>(micros);
    return Status::Ok();
}

Bytes encode(const Domain &domain) {
    Bytes out{1U};
    write_str(out, domain.owner);
    write_str(out, domain.purpose);
    for (const bool flag : {domain.key, domain.labels, domain.audit, domain.retention, domain.requirements, domain.drops, domain.where, domain.rows.has_value()}) out.push_back(flag ? 1U : 0U);
    write_u64(out, domain.rows.value_or(0U));
    write_number(out, domain.quality);
    return out;
}

Status decode(std::string_view name, const Bytes &in, Domain &out) {
    std::size_t at = 1U;
    if (in.empty() || in[0] != 1U || !read_str(in, at, out.owner) || !read_str(in, at, out.purpose) || in.size() < at + 8U) return corrupt("data domain");
    out.name = name;
    for (bool *flag : {&out.key, &out.labels, &out.audit, &out.retention, &out.requirements, &out.drops, &out.where}) *flag = in[at++] != 0U;
    const bool limited = in[at++] != 0U;
    std::uint64_t rows = 0;
    if (!read_u64(in, at, rows) || !read_number(in, at, out.quality)) return corrupt("data domain");
    if (limited) out.rows = rows;
    return Status::Ok();
}

std::string text_of(double number) {
    std::array<char, 32> digits{};
    return {digits.data(), std::to_chars(digits.data(), digits.data() + digits.size(), number, std::chars_format::fixed).ptr};
}

std::string rounded(double number) {
    std::array<char, 32> digits{};
    // Down, so that 99.999 does not look like 100
    return {digits.data(), std::to_chars(digits.data(), digits.data() + digits.size(), static_cast<double>(static_cast<std::int64_t>(number * 100.0)) / 100.0).ptr};
}

std::string quoted_table(std::string_view table) {
    const auto dot = table.find('.');
    return dot == std::string_view::npos ? sql::quoted_name(table) : sql::quoted_name(table.substr(0U, dot)) + "." + sql::quoted_name(table.substr(dot + 1U));
}

std::string quoted_text(std::string_view text) {
    std::string out = "'";
    for (const char c : text) out.append(c == '\'' ? 2U : 1U, c);
    return out + "'";
}

std::string joined(const std::vector<std::string> &parts) {
    std::string out;
    for (const auto &part : parts) out += (out.empty() ? "" : ", ") + part;
    return out;
}

Status move(MvccStore &store, MvccTransaction &tx, const std::string &from, const std::string &to) {
    std::vector<framework::MvccRow> rows;
    auto status = store.scan_prefix(tx, from, &rows);
    for (const auto &row : rows) {
        if (status.ok()) status = store.put(tx, to + row.key.substr(from.size()), row.value);
        if (status.ok()) status = store.del(tx, row.key);
    }
    return status;
}

Status erase(MvccStore &store, MvccTransaction &tx, const std::string &prefix) {
    std::vector<framework::MvccRow> rows;
    auto status = store.scan_prefix(tx, prefix, &rows);
    for (const auto &row : rows) if (status.ok()) status = store.del(tx, row.key);
    return status;
}

Status refused(const Domain &domain, std::string_view guard, const std::string &what) {
    return error(UGARIT_ERR_PERMISSION_DENIED, "The guardrail " + std::string(guard) + " of the data domain " + domain.name + " refuses " + what);
}

} // namespace

// ---- Quality rules ----

std::string constraint_name(const std::string &rule) { return std::string(refusing_prefix) + rule; }

Status load_rules(const MvccStore &store, const MvccTransaction &tx, std::string_view table, std::vector<QualityRule> &out) {
    std::vector<framework::MvccRow> rows;
    auto status = store.scan_prefix(tx, table.empty() ? std::string(rules_root) : of_rule(rules_root, std::string(table)), &rows);
    for (const auto &row : rows) if (status.ok()) status = decode(row, out.emplace_back());
    return status;
}

Status find_rule(const MvccStore &store, const MvccTransaction &tx, std::string_view table, std::string_view name, std::optional<QualityRule> &out) {
    framework::MvccRow row;
    row.key = of_rule(rules_root, std::string(table), std::string(name));
    bool found = false;
    const auto status = store.get(tx, row.key, &found, &row.value);
    out.reset();
    return status.ok() && found ? decode(row, out.emplace()) : status;
}

Status save_rule(MvccStore &store, MvccTransaction &tx, const QualityRule &rule) { return store.put(tx, of_rule(rules_root, rule.table, rule.name), encode(rule)); }

Status drop_rule(MvccStore &store, MvccTransaction &tx, const QualityRule &rule) {
    const auto status = store.del(tx, of_rule(rules_root, rule.table, rule.name));
    return status.ok() ? erase(store, tx, of_rule(results_root, rule.table, rule.name) + "/") : status;
}

Status load_results(const MvccStore &store, const MvccTransaction &tx, const QualityRule &rule, std::vector<QualityResult> &out) {
    std::vector<framework::MvccRow> rows;
    auto status = store.scan_prefix(tx, of_rule(results_root, rule.table, rule.name) + "/", &rows);
    for (const auto &row : rows) if (status.ok()) status = decode(row.value, out.emplace_back());
    return status;
}

Status last_result(const MvccStore &store, const MvccTransaction &tx, const QualityRule &rule, std::optional<QualityResult> &out) {
    std::vector<QualityResult> all;
    const auto status = load_results(store, tx, rule, all);
    out = all.empty() ? std::nullopt : std::optional(std::move(all.back()));
    return status;
}

Status add_result(MvccStore &store, MvccTransaction &tx, const QualityRule &rule, const QualityResult &result) {
    const auto prefix = of_rule(results_root, rule.table, rule.name) + "/";
    std::vector<framework::MvccRow> rows;
    // The rule cannot go away while its result is on the way.
    auto status = store.lock_key(tx, of_rule(rules_root, rule.table, rule.name), framework::LockMode::SHARE);
    if (status.ok()) status = store.scan_prefix(tx, prefix, &rows);
    for (std::size_t i = 0; i + kept_results <= rows.size() && status.ok(); ++i) status = store.del(tx, rows[i].key);
    Bytes data{1U};
    write_u64(data, std::bit_cast<std::uint64_t>(result.micros));
    write_u64(data, result.rows);
    write_u64(data, result.failed);
    write_str(data, result.problem);
    return status.ok() ? store.put(tx, prefix + moment_key(result.micros), data) : status;
}

bool is_good(const QualityRule &rule, const QualityResult &result) { return result.problem.empty() && result.score() >= rule.at_least.value_or(100.0); }

std::string measuring_query(const QualityRule &rule) {
    const auto table = quoted_table(rule.table);
    // A comment can end the condition.
    if (!rule.condition.empty()) return "SELECT COUNT(*), COALESCE(SUM(CASE WHEN NOT (" + rule.condition + "\n) THEN 1 ELSE 0 END), 0) FROM " + table;
    std::string names, known;
    for (const auto &column : rule.columns) {
        names += (names.empty() ? "" : ", ") + sql::quoted_name(column);
        known += (known.empty() ? "" : " AND ") + sql::quoted_name(column) + " IS NOT NULL";
    }
    return "SELECT (SELECT COUNT(*) FROM " + table + "), COALESCE(SUM(d.n), 0) FROM (SELECT COUNT(*) AS n FROM " + table + " WHERE " + known + " GROUP BY " + names + " HAVING COUNT(*) > 1) AS d";
}

std::string to_sql(const QualityRule &rule) {
    std::vector<std::string> columns;
    for (const auto &column : rule.columns) columns.push_back(sql::quoted_name(column));
    std::string out = "CREATE OR REPLACE QUALITY RULE " + sql::quoted_name(rule.name) + " ON " + quoted_table(rule.table);
    out += rule.condition.empty() ? " UNIQUE (" + joined(columns) + ")" : " CHECK (" + rule.condition + ")";
    out += rule.refuse ? " ON FAILURE REFUSE" : " ON FAILURE WARN";
    if (rule.at_least) out += " AT LEAST " + text_of(*rule.at_least) + " PERCENT";
    if (!rule.every.empty()) out += " EVERY " + quoted_text(rule.every);
    return out;
}

// ---- Data domains ----

Status load_domains(const MvccStore &store, const MvccTransaction &tx, std::vector<Domain> &out) {
    std::vector<framework::MvccRow> rows;
    auto status = store.scan_prefix(tx, std::string(domains_root), &rows);
    for (const auto &row : rows) if (status.ok()) status = decode(std::string_view(row.key).substr(domains_root.size()), row.value, out.emplace_back());
    return status;
}

Status find_domain(const MvccStore &store, const MvccTransaction &tx, std::string_view name, std::optional<Domain> &out) {
    bool found = false;
    Bytes data;
    const auto status = store.get(tx, std::string(domains_root) + std::string(name), &found, &data);
    out.reset();
    return status.ok() && found ? decode(name, data, out.emplace()) : status;
}

Status save_domain(MvccStore &store, MvccTransaction &tx, const Domain &domain) { return store.put(tx, std::string(domains_root) + domain.name, encode(domain)); }

Status drop_domain(MvccStore &store, MvccTransaction &tx, std::string_view name) {
    std::vector<std::pair<std::string, std::string>> tables;
    auto status = tables_of(store, tx, tables);
    for (const auto &[table, domain] : tables) if (status.ok() && domain == name) status = set_domain_of(store, tx, table, {});
    return status.ok() ? store.del(tx, std::string(domains_root) + std::string(name)) : status;
}

Status domain_of(const MvccStore &store, const MvccTransaction &tx, std::string_view table, std::optional<Domain> &out) {
    bool found = false;
    Bytes data;
    out.reset();
    const auto status = store.get(tx, std::string(assigned_root) + std::string(table), &found, &data);
    return status.ok() && found ? find_domain(store, tx, std::string(data.begin(), data.end()), out) : status;
}

Status set_domain_of(MvccStore &store, MvccTransaction &tx, std::string_view table, std::string_view domain) {
    const auto key = std::string(assigned_root) + std::string(table);
    return domain.empty() ? store.del(tx, key) : store.put(tx, key, Bytes(domain.begin(), domain.end()));
}

Status tables_of(const MvccStore &store, const MvccTransaction &tx, std::vector<std::pair<std::string, std::string>> &out) {
    std::vector<framework::MvccRow> rows;
    const auto status = store.scan_prefix(tx, std::string(assigned_root), &rows);
    for (const auto &row : rows) out.emplace_back(row.key.substr(assigned_root.size()), std::string(row.value.begin(), row.value.end()));
    return status;
}

std::string requirements_sql(const Domain &domain) {
    std::vector<std::string> parts;
    if (domain.key) parts.emplace_back("KEY");
    if (domain.quality) parts.push_back("QUALITY " + text_of(*domain.quality));
    if (domain.labels) parts.emplace_back("LABELS");
    if (domain.audit) parts.emplace_back("AUDIT");
    if (domain.retention) parts.emplace_back("RETENTION");
    return parts.empty() ? "NONE" : "(" + joined(parts) + ")";
}

std::string guard_sql(const Domain &domain) {
    std::vector<std::string> parts;
    if (domain.requirements) parts.emplace_back("REQUIREMENTS");
    if (domain.drops) parts.emplace_back("DROP");
    if (domain.where) parts.emplace_back("WHERE");
    if (domain.rows) parts.push_back("ROWS " + std::to_string(*domain.rows));
    return parts.empty() ? "NONE" : "(" + joined(parts) + ")";
}

std::string to_sql(const Domain &domain) {
    return "CREATE OR REPLACE DATA DOMAIN " + sql::quoted_name(domain.name) + " OWNER " + sql::quoted_name(domain.owner) + " PURPOSE " + quoted_text(domain.purpose) + " REQUIRE " + requirements_sql(domain);
}

// ---- What is fulfilled ----

namespace {

// What the report and the levels need to know about a table
struct Facts {
    std::string table, domain;
    bool key = false, audited = false, retention = false;
    std::vector<std::string> unlabelled;
    std::vector<std::pair<QualityRule, std::optional<QualityResult>>> rules;
};

Status gather(const MvccStore &store, const MvccTransaction &tx, const Catalog &catalog, std::vector<Facts> &out) {
    std::vector<std::pair<std::string, std::string>> tables;
    auto status = tables_of(store, tx, tables);
    std::vector<framework::MvccRow> audits;
    if (status.ok()) status = store.scan_prefix(tx, sql_meta::audit_policy_key({}), &audits);
    for (const auto &[table, domain] : tables) {
        if (!status.ok()) return status;
        auto &facts = out.emplace_back();
        facts.table = table;
        facts.domain = domain;
        framework::TableSchema schema;
        status = catalog.get_table(tx, table, &schema);
        sql_meta::TableExtendedMeta meta;
        if (status.ok()) status = sql_meta::load_table_meta(store, tx, table, meta);
        facts.key = !meta.composite_pk.empty() || std::any_of(schema.columns.begin(), schema.columns.end(), [](const auto &column) { return column.primary_key; });
        for (const auto &column : schema.columns) {
            bool found = false;
            Bytes label;
            if (status.ok()) status = store.get(tx, sql_meta::label_key(table, column.name), &found, &label);
            if (!found || !sql_meta::decode_label(label)) facts.unlabelled.push_back(column.name);
        }
        facts.audited = std::any_of(audits.begin(), audits.end(), [&](const auto &row) { return row.value.empty() || std::string(row.value.begin(), row.value.end()) == table; });
        bool found = false;
        Bytes data;
        sql_meta::PartitionMeta partitions;
        if (status.ok()) status = store.get(tx, sql_meta::partition_key(table), &found, &data);
        if (status.ok() && found) status = sql_meta::decode_partition_meta(data, partitions);
        facts.retention = !partitions.retention.empty();
        std::vector<QualityRule> rules;
        if (status.ok()) status = load_rules(store, tx, table, rules);
        for (auto &rule : rules) {
            std::optional<QualityResult> last;
            if (status.ok()) status = last_result(store, tx, rule, last);
            facts.rules.emplace_back(std::move(rule), std::move(last));
        }
    }
    return status;
}

Status users_with(const MvccStore &store, const MvccTransaction &tx, const std::string &role, bool &out) {
    std::vector<framework::MvccRow> members;
    const auto status = store.scan_prefix(tx, std::string(members_root), &members);
    out = std::any_of(members.begin(), members.end(), [&](const auto &row) { return row.key.ends_with("/" + role); });
    return status;
}

void lines_of(const Facts &facts, const Domain &domain, std::vector<Line> &out) {
    const auto add = [&](const char *principle, bool good, std::string detail, bool absent = true) {
        out.push_back({domain.name, facts.table, principle, good, !good && absent, good ? std::string() : std::move(detail)});
    };
    if (domain.key) add("Integrity", facts.key, "No primary key");
    if (domain.quality) {
        std::vector<std::string> low;
        for (const auto &[rule, last] : facts.rules) {
            if (!last) low.push_back(rule.name + " has not been checked yet");
            else if (!last->problem.empty()) low.push_back(rule.name + " could not be checked: " + last->problem);
            else if (last->score() < *domain.quality) low.push_back(rule.name + " has " + rounded(last->score()) + " percent");
        }
        if (facts.rules.empty()) add("Quality", false, "No quality rule");
        else add("Quality", low.empty(), joined(low) + ". " + text_of(*domain.quality) + " percent are needed", false);
    }
    if (domain.labels) add("Protection", facts.unlabelled.empty(), "No label on " + joined(facts.unlabelled));
    if (domain.audit) add("Traceability", facts.audited, "No audit policy");
    if (domain.retention) add("Retention", facts.retention, "No retention");
}

} // namespace

Status report(const MvccStore &store, const MvccTransaction &tx, const Catalog &catalog, std::vector<Line> &out) {
    std::vector<Domain> domains;
    auto status = load_domains(store, tx, domains);
    if (!status.ok() || domains.empty()) return status;
    std::vector<Facts> tables;
    status = gather(store, tx, catalog, tables);
    for (const auto &domain : domains) {
        bool used = false;
        if (status.ok()) status = users_with(store, tx, domain.owner, used);
        if (!status.ok()) return status;
        out.push_back({domain.name, {}, "Ownership", used, false, used ? std::string() : "The role " + domain.owner + " has no user"});
        for (const auto &facts : tables) if (facts.domain == domain.name) lines_of(facts, domain, out);
    }
    return status;
}

Status maturity(const MvccStore &store, const MvccTransaction &tx, const Catalog &catalog, std::vector<Maturity> &out) {
    std::vector<Domain> domains;
    auto status = load_domains(store, tx, domains);
    if (!status.ok() || domains.empty()) return status;
    std::vector<Facts> tables;
    status = gather(store, tx, catalog, tables);
    const auto now = times::now().micros;
    for (const auto &domain : domains) {
        bool used = false;
        if (status.ok()) status = users_with(store, tx, domain.owner, used);
        if (!status.ok()) return status;
        std::array<std::vector<std::string>, 6> missing; // By level
        if (!used) missing[1].push_back("a user with the role " + domain.owner);
        if (domain.purpose.empty()) missing[1].emplace_back("a purpose");
        bool any = false;
        for (const auto &facts : tables) {
            if (facts.domain != domain.name) continue;
            any = true;
            if (!facts.key) missing[2].push_back("a primary key of " + facts.table);
            if (facts.rules.empty()) missing[2].push_back("a quality rule of " + facts.table);
            std::vector<Line> lines;
            lines_of(facts, domain, lines);
            for (const auto &line : lines) if (!line.good) missing[3].push_back(line.principle + " of " + facts.table);
            for (const auto &[rule, last] : facts.rules) {
                const auto of = rule.name + " on " + facts.table;
                times::Interval every;
                if (rule.every.empty() || !times::parse_interval(rule.every, every).ok()) {
                    missing[4].push_back("EVERY for " + of);
                    continue;
                }
                // One time can be missed, for example while the server is stopped for a moment.
                auto until = last ? times::add(last->micros, every) : std::nullopt;
                if (until) until = times::add(*until, every);
                if (!last || !until || *until + 60'000'000 < now) missing[4].push_back("a new result of " + of);
                else if (!is_good(rule, *last)) missing[4].push_back("a good result of " + of);
            }
            if (std::none_of(facts.rules.begin(), facts.rules.end(), [](const auto &rule) { return rule.first.refuse; })) missing[5].push_back("a REFUSE rule of " + facts.table);
        }
        if (!any) missing[2].emplace_back("a table");
        if (!domain.requirements) missing[5].emplace_back("GUARD REQUIREMENTS");
        if (!domain.drops) missing[5].emplace_back("GUARD DROP");
        if (!domain.where) missing[5].emplace_back("GUARD WHERE");
        auto &one = out.emplace_back();
        one.domain = domain.name;
        while (one.level < 5 && missing[static_cast<std::size_t>(one.level) + 1U].empty()) ++one.level;
        if (one.level == 5) continue;
        auto &next = missing[static_cast<std::size_t>(one.level) + 1U];
        constexpr std::size_t most = 10U;
        const auto more = next.size() > most ? next.size() - most : 0U;
        next.resize(next.size() - more);
        one.missing = joined(next) + (more != 0U ? " and " + std::to_string(more) + " more" : "");
    }
    return status;
}

// ---- What the views show ----

namespace {

using framework::ColumnType;

struct ViewColumns {
    std::string_view name;
    std::vector<framework::ColumnDef> columns;
};

const std::vector<ViewColumns> &all_views() {
    constexpr auto text = ColumnType::TEXT, whole = ColumnType::INT64, real = ColumnType::DOUBLE;
    static const std::vector<ViewColumns> views{
        {"quality_rules", {{"table_name", text, false, false}, {"rule_name", text, false, false}, {"rule", text, false, false}, {"on_failure", text, false, false},
                           {"at_least", real, false, false}, {"every", text, true, false}, {"status", text, false, false}, {"checked_at", text, true, false},
                           {"checked_rows", whole, true, false}, {"failed_rows", whole, true, false}, {"score", real, true, false}, {"problem", text, true, false},
                           {"definition", text, false, false}}},
        {"quality_results", {{"table_name", text, false, false}, {"rule_name", text, false, false}, {"checked_at", text, false, false}, {"checked_rows", whole, false, false},
                             {"failed_rows", whole, false, false}, {"score", real, true, false}, {"status", text, false, false}, {"problem", text, true, false}}},
        {"data_domains", {{"domain_name", text, false, false}, {"owner_role", text, false, false}, {"purpose", text, false, false}, {"requirements", text, false, false},
                          {"guardrails", text, false, false}, {"definition", text, false, false}}},
        {"data_domain_tables", {{"domain_name", text, false, false}, {"table_name", text, false, false}}},
        {"governance", {{"domain_name", text, false, false}, {"table_name", text, true, false}, {"principle", text, false, false}, {"status", text, false, false}, {"detail", text, true, false}}},
        {"governance_changes", {{"changed_at", text, false, false}, {"username", text, false, false}, {"statement", text, false, false}}},
        {"data_maturity", {{"domain_name", text, false, false}, {"level", whole, false, false}, {"level_name", text, false, false}, {"next_level", text, true, false}, {"missing", text, true, false}}},
    };
    return views;
}

sql::Value optional_text(const std::string &text) { return text.empty() ? sql::Value{} : sql::Value{text}; }

} // namespace

std::string moment_text(std::int64_t micros) { return times::to_text(times::Moment{micros, false}); }

const std::vector<framework::ColumnDef> *view_columns(std::string_view view) {
    for (const auto &one : all_views()) if (one.name == view) return &one.columns;
    return nullptr;
}

std::string status_text(const QualityRule &rule, const std::optional<QualityResult> &result) {
    return !result ? "NOT CHECKED" : !result->problem.empty() ? "ERROR" : is_good(rule, *result) ? "OK" : "BAD";
}

Status owned_domains(const MvccStore &store, const MvccTransaction &tx, std::string_view user, std::set<std::string> &out) {
    std::vector<Domain> domains;
    auto status = load_domains(store, tx, domains);
    for (const auto &domain : domains) {
        bool member = false;
        std::vector<std::uint8_t> ignored;
        if (status.ok()) status = store.get(tx, std::string(members_root) + std::string(user) + "/" + domain.owner, &member, &ignored);
        if (member) out.insert(domain.name);
    }
    return status;
}

Status view_rows(const MvccStore &store, const MvccTransaction &tx, const Catalog &catalog, std::string_view view, std::string_view user, bool admin, std::vector<std::vector<sql::Value>> &out) {
    std::set<std::string> owned, tables;
    std::vector<std::pair<std::string, std::string>> assigned;
    auto status = admin ? Status::Ok() : owned_domains(store, tx, user, owned);
    if (status.ok()) status = tables_of(store, tx, assigned);
    for (const auto &[table, domain] : assigned) if (owned.contains(domain)) tables.insert(table);
    if (!status.ok()) return status;
    const auto sees = [&](const std::string &domain) { return admin || owned.contains(domain); };

    if (view == "quality_rules" || view == "quality_results") {
        std::vector<QualityRule> rules;
        status = load_rules(store, tx, {}, rules);
        for (const auto &rule : rules) {
            if (!status.ok()) return status;
            if (!admin && !tables.contains(rule.table)) continue;
            if (view == "quality_results") {
                std::vector<QualityResult> results;
                status = load_results(store, tx, rule, results);
                for (const auto &one : results) {
                    out.push_back({rule.table, rule.name, moment_text(one.micros), static_cast<std::int64_t>(one.rows), static_cast<std::int64_t>(one.failed),
                                   one.problem.empty() ? sql::Value{one.score()} : sql::Value{}, status_text(rule, one), optional_text(one.problem)});
                }
                continue;
            }
            std::optional<QualityResult> last;
            status = last_result(store, tx, rule, last);
            const bool counted = last && last->problem.empty();
            const auto count = [&](std::uint64_t rows) { return counted ? sql::Value{static_cast<std::int64_t>(rows)} : sql::Value{}; };
            out.push_back({rule.table, rule.name, rule.condition.empty() ? "UNIQUE (" + joined(rule.columns) + ")" : rule.condition, std::string(rule.refuse ? "REFUSE" : "WARN"),
                           rule.at_least.value_or(100.0), optional_text(rule.every), status_text(rule, last), last ? sql::Value{moment_text(last->micros)} : sql::Value{},
                           count(counted ? last->rows : 0U), count(counted ? last->failed : 0U), counted ? sql::Value{last->score()} : sql::Value{},
                           last ? optional_text(last->problem) : sql::Value{}, to_sql(rule)});
        }
        return status;
    }
    if (view == "data_domains") {
        std::vector<Domain> domains;
        status = load_domains(store, tx, domains);
        for (const auto &domain : domains) if (sees(domain.name)) out.push_back({domain.name, domain.owner, domain.purpose, requirements_sql(domain), guard_sql(domain), to_sql(domain)});
        return status;
    }
    if (view == "data_domain_tables") {
        for (const auto &[table, domain] : assigned) if (sees(domain)) out.push_back({domain, table});
        return status;
    }
    if (view == "governance") {
        std::vector<Line> lines;
        status = report(store, tx, catalog, lines);
        for (const auto &line : lines) if (sees(line.domain)) out.push_back({line.domain, optional_text(line.table), line.principle, std::string(line.good ? "OK" : "MISSING"), optional_text(line.detail)});
        return status;
    }
    if (view == "data_maturity") {
        std::vector<Maturity> levels;
        status = maturity(store, tx, catalog, levels);
        for (const auto &one : levels) {
            if (!sees(one.domain)) continue;
            const auto place = static_cast<std::size_t>(one.level);
            out.push_back({one.domain, static_cast<std::int64_t>(one.level), std::string(level_names[place]), one.level < 5 ? sql::Value{std::string(level_names[place + 1U])} : sql::Value{}, optional_text(one.missing)});
        }
        return status;
    }
    std::vector<Change> changes;
    status = load_changes(store, tx, changes);
    for (auto &change : changes) out.push_back({moment_text(change.micros), std::move(change.user), std::move(change.statement)});
    return status;
}

// ---- Changes ----

Status record(MvccStore &store, MvccTransaction &tx, std::string_view user, std::string_view statement) {
    const auto now = times::now().micros;
    Bytes data{1U};
    write_u64(data, std::bit_cast<std::uint64_t>(now));
    write_str(data, std::string(user));
    write_str(data, std::string(statement));
    return store.put(tx, std::string(changes_root) + moment_key(now), data);
}

Status load_changes(const MvccStore &store, const MvccTransaction &tx, std::vector<Change> &out) {
    std::vector<framework::MvccRow> rows;
    const auto status = store.scan_prefix(tx, std::string(changes_root), &rows);
    for (const auto &row : rows) {
        auto &change = out.emplace_back();
        std::size_t at = 1U;
        std::uint64_t micros = 0;
        if (row.value.empty() || row.value[0] != 1U || !read_u64(row.value, at, micros) || !read_str(row.value, at, change.user) || !read_str(row.value, at, change.statement)) return corrupt("governance change");
        change.micros = std::bit_cast<std::int64_t>(micros);
    }
    return status;
}

// ---- Tables and columns that change ----

Status table_dropped(MvccStore &store, MvccTransaction &tx, const std::string &table) {
    auto status = erase(store, tx, of_rule(rules_root, table));
    if (status.ok()) status = erase(store, tx, of_rule(results_root, table));
    return status.ok() ? set_domain_of(store, tx, table, {}) : status;
}

Status table_renamed(MvccStore &store, MvccTransaction &tx, const std::string &from, const std::string &to) {
    std::optional<Domain> domain;
    auto status = domain_of(store, tx, from, domain);
    if (status.ok() && domain) status = set_domain_of(store, tx, from, {});
    if (status.ok() && domain) status = set_domain_of(store, tx, to, domain->name);
    if (status.ok()) status = move(store, tx, of_rule(rules_root, from), of_rule(rules_root, to));
    return status.ok() ? move(store, tx, of_rule(results_root, from), of_rule(results_root, to)) : status;
}

Status column_renamed(MvccStore &store, MvccTransaction &tx, const std::string &table, const std::string &from, const std::string &to) {
    std::vector<QualityRule> rules;
    auto status = load_rules(store, tx, table, rules);
    for (auto &rule : rules) {
        if (!rule.condition.empty()) rule.condition = sql::rename_column(rule.condition, from, to);
        std::replace(rule.columns.begin(), rule.columns.end(), from, to);
        if (status.ok()) status = save_rule(store, tx, rule);
    }
    return status;
}

Status refuse_dropped_column(const MvccStore &store, const MvccTransaction &tx, const std::string &table, const std::string &column) {
    std::vector<QualityRule> rules;
    const auto status = load_rules(store, tx, table, rules);
    for (const auto &rule : rules) {
        if (std::find(rule.columns.begin(), rule.columns.end(), column) == rule.columns.end() && !sql::mentions(rule.condition, column)) continue;
        return error(UGARIT_ERR_INVALID_ARG, "Cannot drop the column that the quality rule " + rule.name + " uses. Drop the rule first");
    }
    return status;
}

Status refuse_dropped_role(const MvccStore &store, const MvccTransaction &tx, const std::string &role) {
    std::vector<Domain> domains;
    const auto status = load_domains(store, tx, domains);
    for (const auto &domain : domains) {
        if (domain.owner == role) return error(UGARIT_ERR_INVALID_ARG, "The role " + role + " owns the data domain " + domain.name + ". Give it another owner first");
    }
    return status;
}

// ---- Guardrails ----

Status guard_drop(const MvccStore &store, const MvccTransaction &tx, std::string_view table) {
    std::optional<Domain> domain;
    const auto status = domain_of(store, tx, table, domain);
    return status.ok() && domain && domain->drops ? refused(*domain, "DROP", "to drop rows of " + std::string(table) + " with a table or a partition") : status;
}

Status guard_where(const MvccStore &store, const MvccTransaction &tx, std::string_view table, std::string_view statement) {
    std::optional<Domain> domain;
    const auto status = domain_of(store, tx, table, domain);
    return status.ok() && domain && domain->where ? refused(*domain, "WHERE", std::string(statement) + " without WHERE on " + std::string(table)) : status;
}

thread_local RowCount *RowCount::current_ = nullptr;

Status RowCount::check(const MvccStore &store, const MvccTransaction &tx) const {
    for (const auto &[table, rows] : tables_) {
        std::optional<Domain> domain;
        const auto status = domain_of(store, tx, table, domain);
        if (!status.ok()) return status;
        if (domain && domain->rows && rows > *domain->rows) {
            return refused(*domain, "ROWS", "to change or delete " + std::to_string(rows) + " rows of " + table + " with one statement. The limit is " + std::to_string(*domain->rows));
        }
    }
    return Status::Ok();
}

Status Requirements::absent(const MvccStore &store, const MvccTransaction &tx, const Catalog &catalog, std::vector<Line> &out) {
    std::vector<Domain> domains;
    auto status = load_domains(store, tx, domains);
    std::erase_if(domains, [](const auto &domain) { return !domain.requirements; });
    if (!status.ok() || domains.empty()) return status;
    status = report(store, tx, catalog, out);
    std::erase_if(out, [&](const auto &line) { return !line.absent || std::none_of(domains.begin(), domains.end(), [&](const auto &domain) { return domain.name == line.domain; }); });
    return status;
}

Status Requirements::before(const MvccStore &store, const MvccTransaction &tx, const Catalog &catalog) {
    std::vector<Domain> domains;
    const auto status = load_domains(store, tx, domains);
    used_ = std::any_of(domains.begin(), domains.end(), [](const auto &domain) { return domain.requirements; });
    return status.ok() && used_ ? absent(store, tx, catalog, before_) : status;
}

Status Requirements::after(const MvccStore &store, const MvccTransaction &tx, const Catalog &catalog) const {
    if (!used_) return Status::Ok();
    std::vector<Line> now;
    const auto status = absent(store, tx, catalog, now);
    if (!status.ok()) return status;
    for (const auto &line : now) {
        // What was not there before is no loss. Of labels, the detail names the columns without one.
        const bool known = std::any_of(before_.begin(), before_.end(), [&](const auto &old) { return old.table == line.table && old.principle == line.principle && (old.detail == line.detail || line.principle != "Protection" || line.detail.size() < old.detail.size()); });
        if (!known) return error(UGARIT_ERR_PERMISSION_DENIED, "The guardrail REQUIREMENTS of the data domain " + line.domain + " refuses this change. " + line.table + ": " + line.detail);
    }
    return status;
}

} // namespace ugarit::dbms::governance
