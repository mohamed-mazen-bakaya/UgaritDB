#include "ddl_triggers.hpp"

namespace ugarit::dbms::ddl_triggers {
namespace {

using Bytes = std::vector<std::uint8_t>;
constexpr std::uint8_t format = 1U;

Status error(ugarit_status_t code, std::string message) { return Status::Error(code, framework::StatusDetail::NONE, std::move(message)); }
std::string key_of(std::string_view name) { return std::string(root) + std::string(name); }

} // namespace

std::string names_of(std::uint8_t events) {
    std::string out;
    for (const auto &[event, name] : {std::pair{sql::DdlEvent::Create, "CREATE"}, {sql::DdlEvent::Alter, "ALTER"}, {sql::DdlEvent::Drop, "DROP"}}) {
        if ((events & static_cast<std::uint8_t>(event)) != 0U) out += (out.empty() ? "" : " OR ") + std::string(name);
    }
    return out;
}

Status load(const MvccStore &store, const MvccTransaction &tx, std::vector<Trigger> &out) {
    std::vector<framework::MvccRow> rows;
    const auto status = store.scan_prefix(tx, std::string(root), &rows);
    if (!status.ok()) return status;
    for (const auto &row : rows) { // In the order of their names
        auto &trigger = out.emplace_back();
        std::size_t at = 5;
        std::uint64_t line = 0;
        const auto &bytes = row.value;
        const bool good = bytes.size() > at && bytes[0] == format && sql_meta::read_u64(bytes, at, line) && sql_meta::read_str(bytes, at, trigger.script.definer) &&
                          sql_meta::read_str(bytes, at, trigger.script.body) && at == bytes.size();
        if (!good) return error(UGARIT_ERR_CORRUPTION, "Invalid definition of a trigger ON DATABASE");
        trigger.script.name = row.key.substr(root.size());
        trigger.script.revision = bytes[1];
        trigger.script.timing = bytes[2] != 0U ? sql::TriggerTiming::Before : sql::TriggerTiming::After;
        trigger.events = bytes[3];
        trigger.script.first_line = static_cast<std::size_t>(line);
    }
    return status;
}

Status store_trigger(MvccStore &store, MvccTransaction &tx, const sql::CreateDdlTrigger &trigger) {
    if (trigger.name.text.empty() || trigger.name.text.find('/') != std::string::npos || trigger.name.text.find('\0') != std::string::npos) return error(UGARIT_ERR_INVALID_ARG, "Invalid trigger name");
    bool found = false;
    Bytes bytes;
    const auto status = store.get(tx, key_of(trigger.name.text), &found, &bytes);
    if (!status.ok()) return status;
    if (found && !trigger.replace) return error(UGARIT_ERR_ALREADY_EXISTS, "Trigger already exists: " + trigger.name.text);
    bytes = {format, static_cast<std::uint8_t>(script::current_revision), static_cast<std::uint8_t>(trigger.timing == sql::TriggerTiming::Before ? 1U : 0U), trigger.events, 0U};
    sql_meta::write_u64(bytes, trigger.first_line);
    sql_meta::write_str(bytes, trigger.definer);
    sql_meta::write_str(bytes, trigger.body);
    return store.put(tx, key_of(trigger.name.text), bytes);
}

Status drop(MvccStore &store, MvccTransaction &tx, std::string_view name, bool &found) {
    Bytes bytes;
    const auto status = store.get(tx, key_of(name), &found, &bytes);
    return status.ok() && found ? store.del(tx, key_of(name)) : status;
}

const std::vector<script::Column> &event_columns() {
    static const std::vector<script::Column> columns = [] {
        std::vector<script::Column> out;
        for (const auto *name : {"action", "object_type", "object_name", "table_name", "user_name", "statement"}) out.push_back({name, {framework::ColumnType::TEXT}, true});
        return out;
    }();
    return columns;
}

} // namespace ugarit::dbms::ddl_triggers
