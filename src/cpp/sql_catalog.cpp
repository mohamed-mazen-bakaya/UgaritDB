#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql.hpp"
#include "ugarit/dbms/column_store.hpp"
#include "ugarit/dbms/ugaritscript.hpp"

#include <algorithm>
#include <array>
#include <unordered_set>
#include <utility>
#include <mutex>

namespace ugarit::dbms {
namespace {

using framework::ColumnType;
using framework::Status;
using framework::StatusDetail;
using sql::RoutineKind;
using sql::RoutineSignature;
using sql::RoutineType;

// UGRS, version byte, return type (0 for a procedure), then repeated name,
// mode, and type fields. Names have a one-byte length. v2 adds a table type
// marker followed by name, type, and nullable fields, ending with a zero length.
constexpr std::array<std::uint8_t, 4> routine_magic{'U', 'G', 'R', 'S'};
constexpr std::array<std::uint8_t, 4> table_storage_magic{'U', 'G', 'T', 'S'};
constexpr std::uint8_t scalar_version = 1;
constexpr std::uint8_t table_version = 2;
constexpr std::uint8_t script_version = 3;
constexpr std::uint8_t table_storage_version = 1;
constexpr std::uint8_t table_type = 0x80;
constexpr std::size_t max_catalog_name = 128;

bool valid_catalog_name(std::string_view name) {
    return !name.empty() && name.size() <= max_catalog_name &&
           name.find('/') == std::string_view::npos && name.find('\0') == std::string_view::npos;
}

bool valid_type(std::uint8_t code) {
    switch (static_cast<ColumnType>(code)) {
    case ColumnType::INT64:
    case ColumnType::DOUBLE:
    case ColumnType::TEXT:
    case ColumnType::BLOB:
    case ColumnType::BOOL:
        return true;
    }
    return false;
}

std::string routine_key(RoutineKind kind, std::string_view name) {
    std::string key = kind == RoutineKind::Procedure ?
        "__sys/routines/procedures/" : "__sys/routines/functions/";
    key.append(name);
    return key;
}

std::string table_storage_key(std::string_view name) {
    std::string key = "__sys/table_storage/";
    key.append(name);
    return key;
}

std::vector<std::uint8_t> encode_table_storage_kind(TableStorageKind kind) {
    return {table_storage_magic[0], table_storage_magic[1], table_storage_magic[2],
            table_storage_magic[3], table_storage_version, static_cast<std::uint8_t>(kind)};
}

Status decode_table_storage_kind(const std::vector<std::uint8_t> &data, TableStorageKind &out_kind) {
    if (data.size() != 6U ||
        !std::equal(table_storage_magic.begin(), table_storage_magic.end(), data.begin()) ||
        data[4] != table_storage_version || data[5] > static_cast<std::uint8_t>(TableStorageKind::Column)) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                             "Invalid table storage-kind metadata");
    }
    out_kind = static_cast<TableStorageKind>(data[5]);
    return Status::Ok();
}

Status corrupt_routine() {
    return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid UgaritScript catalog signature");
}

bool read_name(const std::vector<std::uint8_t> &data, std::size_t &pos, std::string &name) {
    if (pos == data.size()) return false;
    const auto size = data[pos++];
    if (size == 0 || data.size() - pos < size) return false;
    name.assign(reinterpret_cast<const char *>(data.data() + pos), size);
    pos += size;
    return valid_catalog_name(name);
}

bool read_type(const std::vector<std::uint8_t> &data, std::size_t &pos, std::uint8_t code,
               std::uint8_t version, RoutineType &out) {
    if (valid_type(code)) {
        out = static_cast<ColumnType>(code);
        return true;
    }
    if (version != table_version && version != script_version) return false;
    if (code != table_type) return false;

    sql::TableType table;
    std::unordered_set<std::string> seen;
    while (pos < data.size() && data[pos] != 0) {
        std::string column;
        if (!read_name(data, pos, column) || data.size() - pos < 2U || !seen.insert(column).second) {
            return false;
        }
        const auto type = data[pos++];
        const auto nullable = data[pos++];
        if (!valid_type(type) || nullable > 1) return false;
        table.columns.push_back({std::move(column), static_cast<ColumnType>(type), nullable == 1, false});
    }
    if (table.columns.empty() || pos == data.size()) return false;
    ++pos;
    out = std::move(table);
    return true;
}

Status decode_routine(const std::vector<std::uint8_t> &data, RoutineKind kind,
                      std::string_view name, RoutineSignature &out) {
    if (data.size() < routine_magic.size() + 2U ||
        !std::equal(routine_magic.begin(), routine_magic.end(), data.begin())) {
        return corrupt_routine();
    }
    RoutineSignature result{kind, {std::string(name)}, {}, {}, sql::RoutineSecurity::Invoker, {}, {}};
    std::size_t pos = routine_magic.size();
    const auto version = data[pos++];
    if (version != scalar_version && version != table_version && version != script_version) return corrupt_routine();
    const auto return_code = data[pos++];
    if (kind == RoutineKind::Function) {
        RoutineType type{};
        if (!read_type(data, pos, return_code, version, type)) return corrupt_routine();
        result.returns = std::move(type);
    } else if (return_code != 0) {
        return corrupt_routine();
    }

    auto read_u16 = [&](std::uint16_t &v) -> bool {
        if (data.size() - pos < 2U) return false;
        v = static_cast<std::uint16_t>(data[pos]) | static_cast<std::uint16_t>(data[pos + 1] << 8U);
        pos += 2U;
        return true;
    };
    auto read_u32 = [&](std::uint32_t &v) -> bool {
        if (data.size() - pos < 4U) return false;
        v = static_cast<std::uint32_t>(data[pos]) |
            (static_cast<std::uint32_t>(data[pos + 1]) << 8U) |
            (static_cast<std::uint32_t>(data[pos + 2]) << 16U) |
            (static_cast<std::uint32_t>(data[pos + 3]) << 24U);
        pos += 4U;
        return true;
    };

    std::unordered_set<std::string> seen;
    if (version == script_version) {
        std::uint16_t param_count = 0;
        if (!read_u16(param_count)) return corrupt_routine();
        for (std::uint16_t pi = 0; pi < param_count; ++pi) {
            std::string parameter;
            if (!read_name(data, pos, parameter) || data.size() - pos < 2U || !seen.insert(parameter).second) {
                return corrupt_routine();
            }
            const auto mode = data[pos++];
            const auto type_code = data[pos++];
            RoutineType type{};
            if (mode > static_cast<std::uint8_t>(sql::ParameterMode::InOut) ||
                !read_type(data, pos, type_code, version, type)) {
                return corrupt_routine();
            }
            result.parameters.push_back({{std::move(parameter)}, static_cast<sql::ParameterMode>(mode), std::move(type)});
        }
        if (pos == data.size() || data[pos] > 1U) return corrupt_routine();
        result.security = static_cast<sql::RoutineSecurity>(data[pos++]);
        if (pos == data.size()) return corrupt_routine();
        const auto dlen = data[pos++];
        if (data.size() - pos < dlen) return corrupt_routine();
        result.definer.assign(reinterpret_cast<const char *>(data.data() + pos), dlen);
        pos += dlen;
        std::uint32_t blen = 0;
        if (!read_u32(blen) || data.size() - pos != blen) return corrupt_routine();
        result.body.assign(reinterpret_cast<const char *>(data.data() + pos), blen);
        pos += blen;
        out = std::move(result);
        return Status::Ok();
    }

    while (pos < data.size()) {
        std::string parameter;
        if (!read_name(data, pos, parameter) || data.size() - pos < 2U || !seen.insert(parameter).second) {
            return corrupt_routine();
        }
        const auto mode = data[pos++];
        const auto type_code = data[pos++];
        RoutineType type{};
        if (mode > static_cast<std::uint8_t>(sql::ParameterMode::InOut) ||
            !read_type(data, pos, type_code, version, type)) {
            return corrupt_routine();
        }
        result.parameters.push_back({{std::move(parameter)}, static_cast<sql::ParameterMode>(mode), std::move(type)});
    }
    out = std::move(result);
    return Status::Ok();
}

void append_name(std::vector<std::uint8_t> &data, std::string_view name) {
    data.push_back(static_cast<std::uint8_t>(name.size()));
    data.insert(data.end(), name.begin(), name.end());
}

bool append_type(std::vector<std::uint8_t> &data, const RoutineType &type) {
    if (const auto *scalar = std::get_if<ColumnType>(&type)) {
        data.push_back(static_cast<std::uint8_t>(*scalar));
        return true;
    }
    data[routine_magic.size()] = table_version;
    data.push_back(table_type);
    for (const auto &column : std::get<sql::TableType>(type).columns) {
        if (!valid_catalog_name(column.name)) return false;
        append_name(data, column.name);
        data.push_back(static_cast<std::uint8_t>(column.type));
        data.push_back(column.nullable ? 1U : 0U);
    }
    data.push_back(0);
    return true;
}

Status create_routine(framework::MvccStore &store, framework::MvccTransaction &tx,
                      const RoutineSignature &routine) {
    if (!valid_catalog_name(routine.name.text)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid routine name");
    }
    std::vector<std::uint8_t> data(routine_magic.begin(), routine_magic.end());
    const bool use_v3 = !routine.body.empty() ||
                        routine.security != sql::RoutineSecurity::Invoker ||
                        !routine.definer.empty();
    data.push_back(use_v3 ? script_version : scalar_version);
    if (!routine.returns) {
        data.push_back(0);
    } else if (!append_type(data, *routine.returns)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid return table column name");
    }
    if (use_v3) {
        data[routine_magic.size()] = script_version;
        const auto pcount = static_cast<std::uint16_t>(routine.parameters.size());
        data.push_back(static_cast<std::uint8_t>(pcount & 0xFFU));
        data.push_back(static_cast<std::uint8_t>((pcount >> 8U) & 0xFFU));
    }
    for (const auto &parameter : routine.parameters) {
        const auto &name = parameter.name.text;
        if (!valid_catalog_name(name)) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid parameter name");
        }
        append_name(data, name);
        data.push_back(static_cast<std::uint8_t>(parameter.mode));
        if (!append_type(data, parameter.type)) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid parameter table column name");
        }
        if (use_v3) data[routine_magic.size()] = script_version;
    }
    if (use_v3) {
        data.push_back(static_cast<std::uint8_t>(routine.security));
        if (routine.definer.size() > 255U) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Definer name too long");
        }
        data.push_back(static_cast<std::uint8_t>(routine.definer.size()));
        data.insert(data.end(), routine.definer.begin(), routine.definer.end());
        const auto blen = static_cast<std::uint32_t>(routine.body.size());
        data.push_back(static_cast<std::uint8_t>(blen & 0xFFU));
        data.push_back(static_cast<std::uint8_t>((blen >> 8U) & 0xFFU));
        data.push_back(static_cast<std::uint8_t>((blen >> 16U) & 0xFFU));
        data.push_back(static_cast<std::uint8_t>((blen >> 24U) & 0xFFU));
        data.insert(data.end(), routine.body.begin(), routine.body.end());
    }

    const auto key = routine_key(routine.kind, routine.name.text);
    bool found = false;
    std::vector<std::uint8_t> existing;
    auto status = store.get(tx, key, &found, &existing);
    if (!status.ok()) return status;
    if (found && !routine.replace) {
        return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE,
                             "Routine already exists: " + routine.name.text);
    }
    return store.put(tx, key, data);
}

Status drop_routine(framework::MvccStore &store, framework::MvccTransaction &tx,
                    const sql::DropRoutine &routine) {
    if (!valid_catalog_name(routine.name.text)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid routine name");
    }
    const auto key = routine_key(routine.kind, routine.name.text);
    bool found = false;
    std::vector<std::uint8_t> existing;
    auto status = store.get(tx, key, &found, &existing);
    if (!status.ok()) return status;
    if (!found) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE,
                             "Routine does not exist: " + routine.name.text);
    }
    const std::string exec_prefix = std::string("__sys/auth/exec/") +
        (routine.kind == RoutineKind::Procedure ? "procedures/" : "functions/") +
        routine.name.text + "/";
    std::vector<framework::MvccRow> grants;
    status = store.scan_prefix(tx, exec_prefix, &grants);
    if (!status.ok()) return status;
    for (const auto &g : grants) {
        status = store.del(tx, g.key);
        if (!status.ok()) return status;
    }
    return store.del(tx, key);
}

Status stage_ddl(framework::Catalog &catalog, framework::MvccStore &store,
                 framework::MvccTransaction &tx, const sql::Statement &statement) {
    if (const auto *create = std::get_if<sql::CreateTable>(&statement)) {
        auto status = catalog.create_table(tx, create->table.text, create->columns);
        if (!status.ok()) return status;
        return store.put(tx, table_storage_key(create->table.text),
                         encode_table_storage_kind(create->storage_kind));
    }
    if (const auto *create = std::get_if<RoutineSignature>(&statement)) {
        return create_routine(store, tx, *create);
    }
    return drop_routine(store, tx, std::get<sql::DropRoutine>(statement));
}

} // namespace

Status Database::execute_ddl(framework::MvccTransaction &tx, std::string_view input) {
    sql::Statement statement;
    auto status = sql::parse(input, statement);
    if (!status.ok()) return status;
    std::lock_guard lock(lifecycle_mu_);
    if (!open_) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Database is not open");
    return execute_ddl_locked(tx, statement);
}

Status Database::execute_ddl_locked(framework::MvccTransaction &tx, const sql::Statement &statement) {
    if (!std::holds_alternative<sql::CreateTable>(statement) &&
        !std::holds_alternative<sql::DropTable>(statement) &&
        !std::holds_alternative<sql::AlterTableStorage>(statement) &&
        !std::holds_alternative<sql::CreateIndex>(statement) &&
        !std::holds_alternative<sql::DropIndex>(statement) &&
        !std::holds_alternative<RoutineSignature>(statement) &&
        !std::holds_alternative<sql::DropRoutine>(statement)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Expected a table, index, or routine DDL statement");
    }

    Status status;
    if (const auto *drop_table = std::get_if<sql::DropTable>(&statement)) {
        status = stage_drop_table(tx, *drop_table);
    } else if (const auto *alter = std::get_if<sql::AlterTableStorage>(&statement)) {
        status = stage_convert_table_storage(tx, alter->table.text, alter->storage_kind);
    } else if (const auto *create = std::get_if<sql::CreateIndex>(&statement)) {
        status = stage_create_index(tx, *create);
    } else if (const auto *drop = std::get_if<sql::DropIndex>(&statement)) {
        status = stage_drop_index(tx, *drop);
    } else {
        status = stage_ddl(*catalog_, *store_, tx, statement);
    }
    // DDL can fail after staging a write. Discard the transaction rather
    // than allowing a caller to commit a partially applied catalog change.
    if (!status.ok()) store_->abort(tx);
    return status;
}

Status Database::get_routine(const framework::MvccTransaction &tx, RoutineKind kind,
                             std::string_view name, RoutineSignature &out) const {
    std::shared_lock lock(lifecycle_mu_);
    if (!open_) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Database is not open");
    return get_routine_locked(tx, kind, name, out);
}

Status Database::get_routine_locked(const framework::MvccTransaction &tx, RoutineKind kind,
                                    std::string_view name, RoutineSignature &out) const {
    if (!valid_catalog_name(name)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid routine name");
    }
    bool found = false;
    std::vector<std::uint8_t> data;
    auto status = store_->get(tx, routine_key(kind, name), &found, &data);
    if (!status.ok()) return status;
    if (!found) return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Routine does not exist");
    return decode_routine(data, kind, name, out);
}

Status Database::call_routine(framework::MvccTransaction &tx, RoutineKind kind,
                              std::string_view name, const std::vector<sql::Value> &args,
                              sql::QueryResult &out) {
    std::shared_lock lock(lifecycle_mu_);
    if (!open_ || !store_ || !catalog_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Database is not open");
    }
    return call_routine_as(tx, kind, name, args, {}, true, 0U, out, std::numeric_limits<std::size_t>::max());
}

Status Database::get_table_storage_kind(const framework::MvccTransaction &tx,
                                        std::string_view table_name,
                                        TableStorageKind &out_kind) const {
    std::shared_lock lock(lifecycle_mu_);
    if (!open_) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Database is not open");
    return get_table_storage_kind_locked(tx, table_name, out_kind);
}

Status Database::get_table_storage_kind_locked(const framework::MvccTransaction &tx,
                                               std::string_view table_name,
                                               TableStorageKind &out_kind) const {
    if (!valid_catalog_name(table_name)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid table name");
    }

    framework::TableSchema schema;
    auto status = catalog_->get_table(tx, std::string(table_name), &schema);
    if (!status.ok()) return status;

    bool found = false;
    std::vector<std::uint8_t> data;
    status = store_->get(tx, table_storage_key(table_name), &found, &data);
    if (!status.ok()) return status;
    if (!found) {
        out_kind = TableStorageKind::Row;
        return Status::Ok();
    }
    return decode_table_storage_kind(data, out_kind);
}

Status Database::write_table_storage_kind_locked(framework::MvccTransaction &tx,
                                                 std::string_view table_name,
                                                 TableStorageKind kind) {
    if (!valid_catalog_name(table_name)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid table name");
    }
    return store_->put(tx, table_storage_key(table_name), encode_table_storage_kind(kind));
}

Status Database::convert_table_storage(std::string_view table_name, TableStorageKind target_kind) {
    std::unique_lock lock(lifecycle_mu_);
    if (!open_ || !store_ || !catalog_)
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Database is not open");
    framework::MvccTransaction tx;
    auto status = store_->begin(&tx);
    if (!status.ok()) return status;
    status = stage_convert_table_storage(tx, table_name, target_kind);
    if (status.ok()) status = store_->commit(tx);
    else store_->abort(tx);
    return status;
}

Status Database::merge_column_table(std::string_view table_name) {
    std::unique_lock lock(lifecycle_mu_);
    if (!open_ || !store_ || !catalog_)
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Database is not open");
    framework::MvccTransaction tx;
    auto status = store_->begin(&tx);
    if (!status.ok()) return status;
    TableStorageKind kind;
    status = get_table_storage_kind_locked(tx, table_name, kind);
    framework::TableSchema table;
    if (status.ok() && kind != TableStorageKind::Column)
        status = Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Table is not column stored");
    if (status.ok()) status = catalog_->get_table(tx, std::string(table_name), &table);
    if (status.ok()) {
        ColumnStore column_store(*store_, *catalog_);
        status = column_store.merge_table(tx, table);
    }
    if (status.ok()) status = store_->commit(tx);
    else store_->abort(tx);
    return status;
}

} // namespace ugarit::dbms
