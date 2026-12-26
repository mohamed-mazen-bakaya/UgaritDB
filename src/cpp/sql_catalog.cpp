#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql.hpp"
#include "ugarit/dbms/column_store.hpp"
#include "ugarit/dbms/ugaritscript.hpp"
#include "sql_table_meta.hpp"
#include "sql_storage_helpers.hpp"
#include "storage_reclamation.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <map>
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
        // Validate foreign keys
        std::vector<sql::ForeignKeyDef> resolved_fks = create->foreign_keys;
        for (auto &fk : resolved_fks) {
            framework::TableSchema ref_schema;
            auto st = Status::Ok();
            const bool to_itself = fk.ref_table == create->table.text; // It does not exist yet.
            if (to_itself) ref_schema.columns = create->columns;
            else st = catalog.get_table(tx, fk.ref_table, &ref_schema);
            if (!st.ok()) return st;
            if (fk.ref_columns.empty() && to_itself) fk.ref_columns = create->composite_pk;
            if (fk.ref_columns.empty()) {
                for (const auto &rc : ref_schema.columns) {
                    if (rc.primary_key) fk.ref_columns.push_back(rc.name);
                }
                if (fk.ref_columns.empty()) {
                    sql_meta::TableExtendedMeta ref_meta;
                    st = sql_meta::load_table_meta(store, tx, fk.ref_table, ref_meta);
                    if (!st.ok()) return st;
                    fk.ref_columns = ref_meta.composite_pk;
                }
            }
            if (fk.columns.size() != fk.ref_columns.size() || fk.columns.empty()) {
                return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                                     "FOREIGN KEY column count mismatch referencing " + fk.ref_table);
            }
            for (const auto &lc : fk.columns) {
                const bool has_lc = std::any_of(create->columns.begin(), create->columns.end(),
                                                [&](const auto &c) { return c.name == lc; });
                if (!has_lc) {
                    return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE,
                                         "Unknown FOREIGN KEY column " + lc);
                }
            }
            for (const auto &rc : fk.ref_columns) {
                const bool has_rc = std::any_of(ref_schema.columns.begin(), ref_schema.columns.end(),
                                                [&](const auto &c) { return c.name == rc; });
                if (!has_rc) {
                    return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE,
                                         "Unknown referenced column " + rc + " on " + fk.ref_table);
                }
            }
        }

        framework::TableSchema created;
        auto status = catalog.create_table(tx, create->table.text, create->columns, &created);
        if (!status.ok()) return status;
        if (!create->composite_pk.empty()) {
            status = store.put(tx, sql_meta::composite_pk_marker(created.table_id), {1});
            if (!status.ok()) return status;
        }
        status = store.put(tx, table_storage_key(create->table.text),
                           encode_table_storage_kind(create->storage_kind));
        if (!status.ok()) return status;

        sql_meta::TableExtendedMeta meta;
        meta.columns = create->column_ext;
        meta.composite_pk = create->composite_pk;
        meta.foreign_keys = std::move(resolved_fks);
        meta.table_checks = create->table_checks;
        status = sql_meta::save_table_meta(store, tx, create->table.text, meta);
        if (!status.ok()) return status;

        if (create->partition_by) {
            const bool has_pcol = std::any_of(create->columns.begin(), create->columns.end(),
                                              [&](const auto &c) { return c.name == create->partition_by->column; });
            if (!has_pcol) {
                return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE,
                                     "Unknown PARTITION BY column " + create->partition_by->column);
            }
            sql_meta::PartitionMeta pm;
            pm.kind = create->partition_by->kind;
            pm.column = create->partition_by->column;
            pm.hash_buckets = create->partition_by->hash_buckets;
            return store.put(tx, sql_meta::partition_key(create->table.text),
                             sql_meta::encode_partition_meta(pm));
        }
        return Status::Ok();
    }
    if (const auto *create = std::get_if<RoutineSignature>(&statement)) {
        return create_routine(store, tx, *create);
    }
    return drop_routine(store, tx, std::get<sql::DropRoutine>(statement));
}

constexpr std::array<std::uint8_t, 4> alter_row_format{'U', 'G', 'R', 1};

bool decode_alter_row(const std::vector<std::uint8_t> &bytes,
                      const framework::TableSchema &table,
                      std::vector<sql::Value> &cells) {
    if (bytes.size() < alter_row_format.size() ||
        !std::equal(alter_row_format.begin(), alter_row_format.end(), bytes.begin())) {
        return false;
    }
    std::size_t pos = alter_row_format.size();
    cells.assign(table.columns.size(), std::monostate{});
    for (std::size_t i = 0; i < table.columns.size(); ++i) {
        if (pos == bytes.size()) return false;
        const auto present = bytes[pos++];
        if (present == 0) {
            if (!table.columns[i].nullable || table.columns[i].primary_key) return false;
            cells[i] = std::monostate{};
            continue;
        }
        if (present != 1) return false;
        switch (table.columns[i].type) {
        case ColumnType::BOOL:
            if (pos == bytes.size() || bytes[pos] > 1) return false;
            cells[i] = bytes[pos++] != 0;
            break;
        case ColumnType::INT64: {
            if (bytes.size() - pos < 8U) return false;
            std::uint64_t raw = 0;
            for (unsigned s = 0; s < 64; s += 8) raw |= static_cast<std::uint64_t>(bytes[pos++]) << s;
            cells[i] = std::bit_cast<std::int64_t>(raw);
            break;
        }
        case ColumnType::DOUBLE: {
            if (bytes.size() - pos < 8U) return false;
            std::uint64_t raw = 0;
            for (unsigned s = 0; s < 64; s += 8) raw |= static_cast<std::uint64_t>(bytes[pos++]) << s;
            cells[i] = std::bit_cast<double>(raw);
            break;
        }
        case ColumnType::TEXT:
        case ColumnType::BLOB: {
            if (bytes.size() - pos < 8U) return false;
            std::uint64_t len = 0;
            for (unsigned s = 0; s < 64; s += 8) len |= static_cast<std::uint64_t>(bytes[pos++]) << s;
            if (len > bytes.size() - pos) return false;
            cells[i] = std::string(reinterpret_cast<const char *>(bytes.data() + pos), static_cast<std::size_t>(len));
            pos += static_cast<std::size_t>(len);
            break;
        }
        }
    }
    return pos == bytes.size();
}

std::vector<std::uint8_t> encode_alter_row(const std::vector<sql::Value> &cells) {
    std::vector<std::uint8_t> bytes(alter_row_format.begin(), alter_row_format.end());
    for (const auto &cell : cells) {
        const bool present = !std::holds_alternative<std::monostate>(cell);
        bytes.push_back(present ? 1U : 0U);
        if (const auto *b = std::get_if<bool>(&cell)) {
            bytes.push_back(*b ? 1U : 0U);
        } else if (const auto *i = std::get_if<std::int64_t>(&cell)) {
            const auto raw = std::bit_cast<std::uint64_t>(*i);
            for (unsigned s = 0; s < 64; s += 8) bytes.push_back(static_cast<std::uint8_t>(raw >> s));
        } else if (const auto *d = std::get_if<double>(&cell)) {
            const auto raw = std::bit_cast<std::uint64_t>(*d);
            for (unsigned s = 0; s < 64; s += 8) bytes.push_back(static_cast<std::uint8_t>(raw >> s));
        } else if (const auto *s = std::get_if<std::string>(&cell)) {
            const std::uint64_t len = s->size();
            for (unsigned sh = 0; sh < 64; sh += 8) bytes.push_back(static_cast<std::uint8_t>(len >> sh));
            bytes.insert(bytes.end(), s->begin(), s->end());
        }
    }
    return bytes;
}

// ALTER TABLE gives the table a new ID. Grants on a dropped column end.
Status copy_column_grants(framework::MvccStore &store, framework::MvccTransaction &tx, std::uint64_t old_id,
                          const framework::TableSchema &table) {
    const auto prefix = sql_meta::col_grant_prefix(old_id);
    std::vector<framework::MvccRow> grants;
    auto st = store.scan_prefix(tx, prefix, &grants);
    if (!st.ok()) return st;
    for (const auto &grant : grants) {
        std::vector<std::string> columns;
        st = sql_meta::decode_col_grants(grant.value, columns);
        if (!st.ok()) return st;
        std::erase_if(columns, [&](const std::string &name) {
            return std::none_of(table.columns.begin(), table.columns.end(),
                                [&](const auto &column) { return column.name == name; });
        });
        if (!columns.empty()) {
            st = store.put(tx, sql_meta::col_grant_key(table.table_id, grant.key.substr(prefix.size())),
                           sql_meta::encode_col_grants(columns));
            if (!st.ok()) return st;
        }
        st = store.del(tx, grant.key);
        if (!st.ok()) return st;
    }
    return Status::Ok();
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
        !std::holds_alternative<sql::AlterTableAddColumn>(statement) &&
        !std::holds_alternative<sql::AlterTableDropColumn>(statement) &&
        !std::holds_alternative<sql::CreateIndex>(statement) &&
        !std::holds_alternative<sql::DropIndex>(statement) &&
        !std::holds_alternative<sql::CreateView>(statement) &&
        !std::holds_alternative<sql::DropView>(statement) &&
        !std::holds_alternative<sql::CreateTrigger>(statement) &&
        !std::holds_alternative<sql::DropTrigger>(statement) &&
        !std::holds_alternative<sql::CreatePolicy>(statement) &&
        !std::holds_alternative<sql::DropPolicy>(statement) &&
        !std::holds_alternative<sql::CreateMaskingPolicy>(statement) &&
        !std::holds_alternative<sql::DropMaskingPolicy>(statement) &&
        !std::holds_alternative<sql::LabelColumn>(statement) &&
        !std::holds_alternative<sql::CreateAuditPolicy>(statement) &&
        !std::holds_alternative<sql::DropAuditPolicy>(statement) &&
        !std::holds_alternative<sql::CreatePartition>(statement) &&
        !std::holds_alternative<sql::AnalyzeTable>(statement) &&
        !std::holds_alternative<sql::CreateSchema>(statement) &&
        !std::holds_alternative<sql::DropSchema>(statement) &&
        !std::holds_alternative<sql::CreateSequence>(statement) &&
        !std::holds_alternative<sql::DropSequence>(statement) &&
        !std::holds_alternative<sql::DropMaterializedView>(statement) &&
        !std::holds_alternative<RoutineSignature>(statement) &&
        !std::holds_alternative<sql::DropRoutine>(statement)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Expected a table, index, view, trigger, governance, or routine DDL statement");
    }

    Status status;
    const sql::Name *created = nullptr;
    if (const auto *table = std::get_if<sql::CreateTable>(&statement)) created = &table->table;
    else if (const auto *view = std::get_if<sql::CreateView>(&statement)) created = &view->name;
    if (created) status = require_schema(*store_, tx, created->text);
    if (!status.ok()) {
        discard_locked(tx);
        return status;
    }
    if (const auto *drop_table = std::get_if<sql::DropTable>(&statement)) {
        status = stage_drop_table(tx, *drop_table);
    } else if (const auto *alter = std::get_if<sql::AlterTableStorage>(&statement)) {
        status = stage_convert_table_storage(tx, alter->table.text, alter->storage_kind);
    } else if (const auto *add_col = std::get_if<sql::AlterTableAddColumn>(&statement)) {
        status = stage_alter_add_column(tx, *add_col);
    } else if (const auto *drop_col = std::get_if<sql::AlterTableDropColumn>(&statement)) {
        status = stage_alter_drop_column(tx, *drop_col);
    } else if (const auto *create = std::get_if<sql::CreateIndex>(&statement)) {
        status = stage_create_index(tx, *create);
    } else if (const auto *drop = std::get_if<sql::DropIndex>(&statement)) {
        status = stage_drop_index(tx, *drop);
    } else if (const auto *cview = std::get_if<sql::CreateView>(&statement)) {
        status = stage_create_view(tx, *cview);
    } else if (const auto *dview = std::get_if<sql::DropView>(&statement)) {
        status = stage_drop_view(tx, *dview);
    } else if (const auto *ctrig = std::get_if<sql::CreateTrigger>(&statement)) {
        status = stage_create_trigger(tx, *ctrig);
    } else if (const auto *dtrig = std::get_if<sql::DropTrigger>(&statement)) {
        status = stage_drop_trigger(tx, *dtrig);
    } else if (const auto *cpol = std::get_if<sql::CreatePolicy>(&statement)) {
        status = stage_create_policy(tx, *cpol);
    } else if (const auto *dpol = std::get_if<sql::DropPolicy>(&statement)) {
        status = stage_drop_policy(tx, *dpol);
    } else if (const auto *cmpol = std::get_if<sql::CreateMaskingPolicy>(&statement)) {
        status = stage_create_masking_policy(tx, *cmpol);
    } else if (const auto *dmpol = std::get_if<sql::DropMaskingPolicy>(&statement)) {
        status = stage_drop_masking_policy(tx, *dmpol);
    } else if (const auto *lbl = std::get_if<sql::LabelColumn>(&statement)) {
        status = stage_label_column(tx, *lbl);
    } else if (const auto *capol = std::get_if<sql::CreateAuditPolicy>(&statement)) {
        status = stage_create_audit_policy(tx, *capol);
    } else if (const auto *dapol = std::get_if<sql::DropAuditPolicy>(&statement)) {
        status = stage_drop_audit_policy(tx, *dapol);
    } else if (const auto *cpart = std::get_if<sql::CreatePartition>(&statement)) {
        status = stage_create_partition(tx, *cpart);
    } else if (const auto *an = std::get_if<sql::AnalyzeTable>(&statement)) {
        status = stage_analyze_table(tx, *an);
    } else if (const auto *csch = std::get_if<sql::CreateSchema>(&statement)) {
        status = stage_create_schema(tx, *csch, "operator");
    } else if (const auto *dsch = std::get_if<sql::DropSchema>(&statement)) {
        status = stage_drop_schema(tx, *dsch);
    } else if (const auto *cseq = std::get_if<sql::CreateSequence>(&statement)) {
        status = stage_create_sequence(tx, *cseq);
    } else if (const auto *dseq = std::get_if<sql::DropSequence>(&statement)) {
        status = stage_drop_sequence(tx, *dseq);
    } else if (const auto *dmv = std::get_if<sql::DropMaterializedView>(&statement)) {
        status = stage_drop_materialized_view(tx, *dmv);
    } else {
        status = stage_ddl(*catalog_, *store_, tx, statement);
    }
    if (status.ok()) {
        schema_epoch_.fetch_add(1U, std::memory_order_release);
    }
    // DDL can fail after staging a write. Discard the transaction rather
    // than allowing a caller to commit a partially applied catalog change.
    if (!status.ok()) discard_locked(tx);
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

Status Database::stage_create_view(framework::MvccTransaction &tx, const sql::CreateView &view) {
    if (!valid_catalog_name(view.name.text)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid view name");
    }
    framework::TableSchema existing_tbl;
    if (catalog_->get_table(tx, view.name.text, &existing_tbl).ok()) {
        return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE,
                             "A table with that name already exists: " + view.name.text);
    }
    const auto key = sql_meta::view_key(view.name.text);
    bool found = false;
    std::vector<std::uint8_t> dummy;
    auto st = store_->get(tx, key, &found, &dummy);
    if (!st.ok()) return st;
    if (found && !view.replace) {
        return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE,
                             "View already exists: " + view.name.text);
    }
    sql_meta::StoredView sv{view.name.text, view.select_sql};
    return store_->put(tx, key, sql_meta::encode_view(sv));
}

Status Database::stage_drop_view(framework::MvccTransaction &tx, const sql::DropView &view) {
    if (!valid_catalog_name(view.name.text)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid view name");
    }
    const auto key = sql_meta::view_key(view.name.text);
    bool found = false;
    std::vector<std::uint8_t> dummy;
    auto st = store_->get(tx, key, &found, &dummy);
    if (!st.ok()) return st;
    if (!found) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE,
                             "View does not exist: " + view.name.text);
    }
    return store_->del(tx, key);
}

Status Database::stage_create_trigger(framework::MvccTransaction &tx, const sql::CreateTrigger &trig) {
    if (!valid_catalog_name(trig.name.text) || !valid_catalog_name(trig.table.text)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid trigger or table name");
    }
    framework::TableSchema tbl;
    auto st = catalog_->get_table(tx, trig.table.text, &tbl);
    if (!st.ok()) return st;
    const auto key = sql_meta::trigger_key(trig.table.text, trig.name.text);
    bool found = false;
    std::vector<std::uint8_t> dummy;
    st = store_->get(tx, key, &found, &dummy);
    if (!st.ok()) return st;
    if (found && !trig.replace) {
        return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE,
                             "Trigger already exists: " + trig.name.text);
    }
    sql_meta::StoredTrigger tr{trig.name.text, trig.table.text, trig.timing, trig.event, trig.definer, trig.body};
    return store_->put(tx, key, sql_meta::encode_trigger(tr));
}

Status Database::stage_drop_trigger(framework::MvccTransaction &tx, const sql::DropTrigger &trig) {
    if (!valid_catalog_name(trig.name.text)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid trigger name");
    }
    if (trig.table) {
        const auto key = sql_meta::trigger_key(trig.table->text, trig.name.text);
        bool found = false;
        std::vector<std::uint8_t> dummy;
        auto st = store_->get(tx, key, &found, &dummy);
        if (!st.ok()) return st;
        if (!found) {
            return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE,
                                 "Trigger does not exist: " + trig.name.text);
        }
        return store_->del(tx, key);
    }
    std::vector<framework::MvccRow> trigs;
    auto st = store_->scan_prefix(tx, "__sys/triggers/", &trigs);
    if (!st.ok()) return st;
    std::string found_key;
    for (const auto &r : trigs) {
        const auto slash = r.key.rfind('/');
        if (slash != std::string::npos && r.key.substr(slash + 1U) == trig.name.text) {
            found_key = r.key;
            break;
        }
    }
    if (found_key.empty()) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE,
                             "Trigger does not exist: " + trig.name.text);
    }
    return store_->del(tx, found_key);
}

Status Database::stage_alter_add_column(framework::MvccTransaction &tx, const sql::AlterTableAddColumn &alter) {
    framework::TableSchema old_schema;
    auto st = catalog_->get_table(tx, alter.table.text, &old_schema);
    if (!st.ok()) return st;
    for (const auto &c : old_schema.columns) {
        if (c.name == alter.column.name) {
            return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE,
                                 "Column already exists: " + alter.column.name);
        }
    }
    if (alter.column.primary_key) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "Cannot ADD PRIMARY KEY column via ALTER TABLE");
    }

    TableStorageKind kind = TableStorageKind::Row;
    st = get_table_storage_kind_locked(tx, old_schema.name, kind);
    if (!st.ok()) return st;

    sql_meta::TableExtendedMeta meta;
    st = sql_meta::load_table_meta(*store_, tx, old_schema.name, meta);
    if (!st.ok()) return st;

    // Export existing rows
    std::map<std::string, std::vector<sql::Value>> rows;
    if (kind == TableStorageKind::Column) {
        ColumnStore col_store(*store_, *catalog_);
        st = col_store.export_rows(tx, old_schema, rows);
        if (!st.ok()) return st;
    } else {
        const std::string pfx = "__row/" + std::to_string(old_schema.table_id) + "/r/";
        std::vector<framework::MvccRow> raw_rows;
        st = store_->scan_prefix(tx, pfx, &raw_rows);
        if (!st.ok()) return st;
        for (const auto &r : raw_rows) {
            std::vector<sql::Value> cells;
            if (!decode_alter_row(r.value, old_schema, cells)) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid row in " + old_schema.name);
            }
            rows.emplace(r.key.substr(pfx.size()), std::move(cells));
        }
    }

    sql::Value def_val = std::monostate{};
    if (alter.column_ext.default_value) {
        st = sql_meta::normalize_logical_value(alter.column_ext, alter.column_ext.default_value->value, def_val);
        if (!st.ok()) return st;
    } else if (!alter.column.nullable && !rows.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "Cannot ADD NOT NULL column without DEFAULT to non-empty table");
    }

    std::vector<framework::ColumnDef> new_cols = old_schema.columns;
    new_cols.push_back(alter.column);

    if (meta.columns.empty()) {
        for (const auto &c : old_schema.columns) {
            meta.columns.push_back({c.name, sql::LogicalType::Native, 0, 0, std::nullopt, {}});
        }
    }
    meta.columns.push_back(alter.column_ext);

    if (alter.fk) {
        sql::ForeignKeyDef fk = *alter.fk;
        framework::TableSchema ref_schema;
        st = catalog_->get_table(tx, fk.ref_table, &ref_schema);
        if (!st.ok()) return st;
        if (fk.ref_columns.empty()) {
            for (const auto &rc : ref_schema.columns) {
                if (rc.primary_key) fk.ref_columns.push_back(rc.name);
            }
        }
        if (fk.ref_columns.size() != 1U) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "FOREIGN KEY reference mismatch");
        }
        meta.foreign_keys.push_back(std::move(fk));
    }

    // Preserve grants
    std::vector<framework::MvccRow> old_grants;
    const std::string old_grant_pfx = "__sys/auth/grants/" + std::to_string(old_schema.table_id) + "/";
    st = store_->scan_prefix(tx, old_grant_pfx, &old_grants);
    if (!st.ok()) return st;

    framework::TableSchema detached;
    st = catalog_->detach_table(tx, old_schema.name, detached);
    if (!st.ok()) return st;
    st = store_->put(tx, std::string(storage::retired_tables) + std::to_string(old_schema.table_id), {1});
    if (!st.ok()) return st;

    framework::TableSchema new_schema;
    st = catalog_->create_table(tx, old_schema.name, new_cols, &new_schema);
    if (!st.ok()) return st;
    st = write_table_storage_kind_locked(tx, old_schema.name, kind);
    if (!st.ok()) return st;

    for (const auto &g : old_grants) {
        const auto role = g.key.substr(old_grant_pfx.size());
        st = store_->put(tx, "__sys/auth/grants/" + std::to_string(new_schema.table_id) + "/" + role, g.value);
        if (!st.ok()) return st;
    }
    st = copy_column_grants(*store_, tx, old_schema.table_id, new_schema);
    if (!st.ok()) return st;

    for (auto &[rid, cells] : rows) {
        cells.push_back(def_val);
    }

    if (kind == TableStorageKind::Column) {
        ColumnStore col_store(*store_, *catalog_);
        st = col_store.import_rows(tx, new_schema, rows, {});
        if (!st.ok()) return st;
    } else {
        const std::string new_pfx = "__row/" + std::to_string(new_schema.table_id) + "/r/";
        for (const auto &[rid, cells] : rows) {
            st = store_->put(tx, new_pfx + rid, encode_alter_row(cells));
            if (!st.ok()) return st;
        }
    }

    for (const auto &idx : old_schema.indexes) {
        if (idx.column_names.size() == 1U) {
            sql::CreateIndex ci{{idx.name}, {old_schema.name}, {idx.column_names.front()}, idx.unique, {{idx.column_names.front()}}};
            st = stage_create_index(tx, ci);
            if (!st.ok()) return st;
        }
    }

    auto comp_indexes = std::move(meta.composite_indexes);
    meta.composite_indexes.clear();
    st = sql_meta::save_table_meta(*store_, tx, old_schema.name, meta);
    if (!st.ok()) return st;
    st = ensure_composite_pk_index_locked(tx, new_schema);
    if (!st.ok()) return st;
    for (const auto &cidx : comp_indexes) {
        sql::CreateIndex ci{{cidx.name}, {old_schema.name}, {cidx.columns.front()}, cidx.unique, {}};
        for (const auto &cn : cidx.columns) ci.columns.push_back({cn});
        st = stage_create_index(tx, ci);
        if (!st.ok()) return st;
    }
    return Status::Ok();
}

Status Database::stage_alter_drop_column(framework::MvccTransaction &tx, const sql::AlterTableDropColumn &alter) {
    framework::TableSchema old_schema;
    auto st = catalog_->get_table(tx, alter.table.text, &old_schema);
    if (!st.ok()) return st;
    if (old_schema.columns.size() <= 1U) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Cannot drop the only column of a table");
    }
    std::optional<std::size_t> drop_idx;
    for (std::size_t i = 0; i < old_schema.columns.size(); ++i) {
        if (old_schema.columns[i].name == alter.column.text) {
            drop_idx = i;
            break;
        }
    }
    if (!drop_idx) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Unknown column " + alter.column.text);
    }
    if (old_schema.columns[*drop_idx].primary_key) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Cannot drop PRIMARY KEY column");
    }

    sql_meta::TableExtendedMeta meta;
    st = sql_meta::load_table_meta(*store_, tx, old_schema.name, meta);
    if (!st.ok()) return st;
    if (std::find(meta.composite_pk.begin(), meta.composite_pk.end(), alter.column.text) != meta.composite_pk.end()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Cannot drop PRIMARY KEY column");
    }

    // Check if another table's FK references this column
    std::vector<framework::MvccRow> metas;
    st = store_->scan_prefix(tx, "__sys/table_meta/", &metas);
    if (!st.ok()) return st;
    for (const auto &m : metas) {
        sql_meta::TableExtendedMeta other_meta;
        st = sql_meta::decode_table_meta(m.value, other_meta);
        if (!st.ok()) return st;
        for (const auto &fk : other_meta.foreign_keys) {
            if (fk.ref_table == old_schema.name &&
                std::find(fk.ref_columns.begin(), fk.ref_columns.end(), alter.column.text) != fk.ref_columns.end()) {
                return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                                     "Cannot drop column referenced by FOREIGN KEY");
            }
        }
    }

    TableStorageKind kind = TableStorageKind::Row;
    st = get_table_storage_kind_locked(tx, old_schema.name, kind);
    if (!st.ok()) return st;

    std::map<std::string, std::vector<sql::Value>> rows;
    if (kind == TableStorageKind::Column) {
        ColumnStore col_store(*store_, *catalog_);
        st = col_store.export_rows(tx, old_schema, rows);
        if (!st.ok()) return st;
    } else {
        const std::string pfx = "__row/" + std::to_string(old_schema.table_id) + "/r/";
        std::vector<framework::MvccRow> raw_rows;
        st = store_->scan_prefix(tx, pfx, &raw_rows);
        if (!st.ok()) return st;
        for (const auto &r : raw_rows) {
            std::vector<sql::Value> cells;
            if (!decode_alter_row(r.value, old_schema, cells)) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid row in " + old_schema.name);
            }
            rows.emplace(r.key.substr(pfx.size()), std::move(cells));
        }
    }

    std::vector<framework::ColumnDef> new_cols = old_schema.columns;
    new_cols.erase(new_cols.begin() + static_cast<std::ptrdiff_t>(*drop_idx));
    if (*drop_idx < meta.columns.size()) {
        meta.columns.erase(meta.columns.begin() + static_cast<std::ptrdiff_t>(*drop_idx));
    }
    std::erase_if(meta.foreign_keys, [&](const sql::ForeignKeyDef &fk) {
        return std::find(fk.columns.begin(), fk.columns.end(), alter.column.text) != fk.columns.end();
    });

    std::vector<framework::MvccRow> old_grants;
    const std::string old_grant_pfx = "__sys/auth/grants/" + std::to_string(old_schema.table_id) + "/";
    st = store_->scan_prefix(tx, old_grant_pfx, &old_grants);
    if (!st.ok()) return st;

    framework::TableSchema detached;
    st = catalog_->detach_table(tx, old_schema.name, detached);
    if (!st.ok()) return st;
    st = store_->put(tx, std::string(storage::retired_tables) + std::to_string(old_schema.table_id), {1});
    if (!st.ok()) return st;

    framework::TableSchema new_schema;
    st = catalog_->create_table(tx, old_schema.name, new_cols, &new_schema);
    if (!st.ok()) return st;
    st = write_table_storage_kind_locked(tx, old_schema.name, kind);
    if (!st.ok()) return st;

    for (const auto &g : old_grants) {
        const auto role = g.key.substr(old_grant_pfx.size());
        st = store_->put(tx, "__sys/auth/grants/" + std::to_string(new_schema.table_id) + "/" + role, g.value);
        if (!st.ok()) return st;
    }
    st = copy_column_grants(*store_, tx, old_schema.table_id, new_schema);
    if (!st.ok()) return st;

    for (auto &[rid, cells] : rows) {
        cells.erase(cells.begin() + static_cast<std::ptrdiff_t>(*drop_idx));
    }

    if (kind == TableStorageKind::Column) {
        ColumnStore col_store(*store_, *catalog_);
        st = col_store.import_rows(tx, new_schema, rows, {});
        if (!st.ok()) return st;
    } else {
        const std::string new_pfx = "__row/" + std::to_string(new_schema.table_id) + "/r/";
        for (const auto &[rid, cells] : rows) {
            st = store_->put(tx, new_pfx + rid, encode_alter_row(cells));
            if (!st.ok()) return st;
        }
    }

    for (const auto &idx : old_schema.indexes) {
        if (idx.column_names.size() == 1U && idx.column_names.front() != alter.column.text) {
            sql::CreateIndex ci{{idx.name}, {old_schema.name}, {idx.column_names.front()}, idx.unique, {{idx.column_names.front()}}};
            st = stage_create_index(tx, ci);
            if (!st.ok()) return st;
        }
    }

    auto comp_indexes = std::move(meta.composite_indexes);
    meta.composite_indexes.clear();
    st = sql_meta::save_table_meta(*store_, tx, old_schema.name, meta);
    if (!st.ok()) return st;
    st = ensure_composite_pk_index_locked(tx, new_schema);
    if (!st.ok()) return st;
    for (const auto &cidx : comp_indexes) {
        if (std::find(cidx.columns.begin(), cidx.columns.end(), alter.column.text) != cidx.columns.end()) continue;
        sql::CreateIndex ci{{cidx.name}, {old_schema.name}, {cidx.columns.front()}, cidx.unique, {}};
        for (const auto &cn : cidx.columns) ci.columns.push_back({cn});
        st = stage_create_index(tx, ci);
        if (!st.ok()) return st;
    }
    return Status::Ok();
}

Status Database::stage_create_policy(framework::MvccTransaction &tx, const sql::CreatePolicy &pol) {
    framework::TableSchema tbl;
    auto st = catalog_->get_table(tx, pol.table.text, &tbl);
    if (!st.ok()) return st;
    const auto key = sql_meta::rls_key(pol.table.text, pol.name.text);
    bool found = false;
    std::vector<std::uint8_t> dummy;
    st = store_->get(tx, key, &found, &dummy);
    if (!st.ok()) return st;
    if (found && !pol.replace) {
        return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE, "Policy already exists: " + pol.name.text);
    }
    sql_meta::StoredPolicy sp{pol.name.text, pol.table.text, pol.role ? pol.role->text : std::string{}, pol.using_sql};
    return store_->put(tx, key, sql_meta::encode_rls_policy(sp));
}

Status Database::stage_drop_policy(framework::MvccTransaction &tx, const sql::DropPolicy &pol) {
    const auto key = sql_meta::rls_key(pol.table.text, pol.name.text);
    bool found = false;
    std::vector<std::uint8_t> dummy;
    auto st = store_->get(tx, key, &found, &dummy);
    if (!st.ok()) return st;
    if (!found) return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Policy not found: " + pol.name.text);
    return store_->del(tx, key);
}

Status Database::stage_create_masking_policy(framework::MvccTransaction &tx, const sql::CreateMaskingPolicy &pol) {
    framework::TableSchema tbl;
    auto st = catalog_->get_table(tx, pol.table.text, &tbl);
    if (!st.ok()) return st;
    const bool has_col = std::any_of(tbl.columns.begin(), tbl.columns.end(),
                                     [&](const auto &c) { return c.name == pol.column.text; });
    if (!has_col) return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Unknown column " + pol.column.text);
    const auto key = sql_meta::mask_key(pol.table.text, pol.name.text);
    bool found = false;
    std::vector<std::uint8_t> dummy;
    st = store_->get(tx, key, &found, &dummy);
    if (!st.ok()) return st;
    if (found && !pol.replace) {
        return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE, "Masking policy already exists: " + pol.name.text);
    }
    sql_meta::StoredMaskingPolicy sp{pol.name.text, pol.table.text, pol.column.text,
                                     pol.mask_value, pol.exempt_role ? pol.exempt_role->text : std::string{}};
    return store_->put(tx, key, sql_meta::encode_mask_policy(sp));
}

Status Database::stage_drop_masking_policy(framework::MvccTransaction &tx, const sql::DropMaskingPolicy &pol) {
    const auto key = sql_meta::mask_key(pol.table.text, pol.name.text);
    bool found = false;
    std::vector<std::uint8_t> dummy;
    auto st = store_->get(tx, key, &found, &dummy);
    if (!st.ok()) return st;
    if (!found) return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Masking policy not found: " + pol.name.text);
    return store_->del(tx, key);
}

Status Database::stage_label_column(framework::MvccTransaction &tx, const sql::LabelColumn &lbl) {
    framework::TableSchema tbl;
    auto st = catalog_->get_table(tx, lbl.table.text, &tbl);
    if (!st.ok()) return st;
    const bool has_col = std::any_of(tbl.columns.begin(), tbl.columns.end(),
                                     [&](const auto &c) { return c.name == lbl.column.text; });
    if (!has_col) return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Unknown column " + lbl.column.text);
    std::vector<std::uint8_t> bytes(lbl.label.begin(), lbl.label.end());
    return store_->put(tx, sql_meta::label_key(lbl.table.text, lbl.column.text), bytes);
}

Status Database::stage_create_audit_policy(framework::MvccTransaction &tx, const sql::CreateAuditPolicy &pol) {
    if (pol.table) {
        framework::TableSchema tbl;
        auto st = catalog_->get_table(tx, pol.table->text, &tbl);
        if (!st.ok()) return st;
    }
    const auto key = sql_meta::audit_policy_key(pol.name.text);
    const std::string target = pol.table ? pol.table->text : std::string{};
    return store_->put(tx, key, std::vector<std::uint8_t>(target.begin(), target.end()));
}

Status Database::stage_drop_audit_policy(framework::MvccTransaction &tx, const sql::DropAuditPolicy &pol) {
    const auto key = sql_meta::audit_policy_key(pol.name.text);
    bool found = false;
    std::vector<std::uint8_t> dummy;
    auto st = store_->get(tx, key, &found, &dummy);
    if (!st.ok()) return st;
    if (!found) return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Audit policy not found: " + pol.name.text);
    return store_->del(tx, key);
}

Status Database::stage_create_partition(framework::MvccTransaction &tx, const sql::CreatePartition &part) {
    const auto key = sql_meta::partition_key(part.parent_table.text);
    bool found = false;
    std::vector<std::uint8_t> raw;
    auto st = store_->get(tx, key, &found, &raw);
    if (!st.ok()) return st;
    if (!found) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE,
                             "Table is not partitioned: " + part.parent_table.text);
    }
    sql_meta::PartitionMeta pm;
    st = sql_meta::decode_partition_meta(raw, pm);
    if (!st.ok()) return st;
    if (pm.kind != sql::PartitionKind::Range) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Explicit partitions require PARTITION BY RANGE");
    }
    for (const auto &r : pm.ranges) {
        if (r.name == part.name.text) {
            return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE, "Partition already exists: " + part.name.text);
        }
    }
    pm.ranges.push_back({part.name.text, part.from_value, part.to_value});
    return store_->put(tx, key, sql_meta::encode_partition_meta(pm));
}

Status Database::stage_analyze_table(framework::MvccTransaction &tx, const sql::AnalyzeTable &analyze) {
    framework::TableSchema tbl;
    auto st = catalog_->get_table(tx, analyze.table.text, &tbl);
    if (!st.ok()) return st;

    sql::Select sel;
    sel.has_from = true;
    sel.table = analyze.table;
    sel.all_columns = true;
    sql::QueryResult res;
    st = execute_analytics_select_locked(tx, sel, res, std::numeric_limits<std::size_t>::max(), {}, true);
    if (!st.ok()) return st;

    sql_meta::StoredTableStats sts;
    sts.row_count = res.rows.size();
    for (std::size_t ci = 0; ci < tbl.columns.size(); ++ci) {
        std::unordered_set<std::string> distinct_vals;
        std::size_t nulls = 0;
        for (const auto &r : res.rows) {
            if (ci >= r.size() || std::holds_alternative<std::monostate>(r[ci])) {
                ++nulls;
            } else if (const auto *iv = std::get_if<std::int64_t>(&r[ci])) {
                distinct_vals.insert("i:" + std::to_string(*iv));
            } else if (const auto *dv = std::get_if<double>(&r[ci])) {
                distinct_vals.insert("d:" + std::to_string(*dv));
            } else if (const auto *bv = std::get_if<bool>(&r[ci])) {
                distinct_vals.insert(*bv ? "b:1" : "b:0");
            } else if (const auto *sv = std::get_if<std::string>(&r[ci])) {
                distinct_vals.insert("s:" + *sv);
            }
        }
        const double nf = res.rows.empty() ? 0.0 : static_cast<double>(nulls) / static_cast<double>(res.rows.size());
        sts.columns.push_back({tbl.columns[ci].name, distinct_vals.size(), nf});
    }
    monitor_.record_analyze();
    return store_->put(tx, sql_meta::stats_key(tbl.name), sql_meta::encode_table_stats(sts));
}

// A name with a dot belongs to the schema before it. DROP SCHEMA and this conflict.
Status Database::require_schema(framework::MvccStore &store, framework::MvccTransaction &tx, std::string_view name) {
    const auto dot = name.find('.');
    if (dot == std::string_view::npos) return Status::Ok();
    const auto key = sql_meta::schema_key(name.substr(0, dot));
    bool found = false;
    std::vector<std::uint8_t> owner;
    const auto status = store.get(tx, key, &found, &owner);
    if (!status.ok()) return status;
    if (!found) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Schema not found: " + std::string(name.substr(0, dot)));
    }
    return store.guard_key(tx, key);
}

Status Database::stage_create_schema(framework::MvccTransaction &tx, const sql::CreateSchema &schema, std::string_view owner) {
    if (!valid_catalog_name(schema.name.text) || schema.name.text.find('.') != std::string::npos ||
        schema.name.text == "public" || schema.name.text == "information_schema") {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid or reserved schema name");
    }
    const auto key = sql_meta::schema_key(schema.name.text);
    bool found = false;
    std::vector<std::uint8_t> dummy;
    auto st = store_->get(tx, key, &found, &dummy);
    if (!st.ok()) return st;
    if (found) return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE, "Schema already exists: " + schema.name.text);
    return store_->put(tx, key, std::vector<std::uint8_t>(owner.begin(), owner.end()));
}

Status Database::stage_drop_schema(framework::MvccTransaction &tx, const sql::DropSchema &schema) {
    const auto key = sql_meta::schema_key(schema.name.text);
    bool found = false;
    std::vector<std::uint8_t> dummy;
    auto st = store_->get(tx, key, &found, &dummy);
    if (!st.ok()) return st;
    if (!found) return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Schema not found: " + schema.name.text);
    const std::string prefix = schema.name.text + ".";
    std::vector<framework::TableSchema> tables;
    st = catalog_->list_tables(tx, &tables);
    if (!st.ok()) return st;
    std::vector<framework::MvccRow> views;
    st = store_->scan_prefix_page(tx, sql_meta::view_key(prefix), {}, 1U, &views);
    if (!st.ok()) return st;
    if (!views.empty() || std::any_of(tables.begin(), tables.end(), [&](const auto &table) { return table.name.starts_with(prefix); })) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "Schema " + schema.name.text + " still has tables or views");
    }
    return store_->del(tx, key);
}

Status Database::stage_create_sequence(framework::MvccTransaction &tx, const sql::CreateSequence &seq) {
    if (!valid_catalog_name(seq.name.text) || seq.increment_by == 0) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid sequence definition");
    }
    const auto key = sql_meta::sequence_key(seq.name.text);
    bool found = false;
    std::vector<std::uint8_t> dummy;
    auto st = store_->get(tx, key, &found, &dummy);
    if (!st.ok()) return st;
    if (found) return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE, "Sequence already exists: " + seq.name.text);
    sql_meta::StoredSequence sq{seq.name.text, seq.start_with, seq.increment_by, false};
    return store_->put(tx, key, sql_meta::encode_sequence(sq));
}

Status Database::stage_drop_sequence(framework::MvccTransaction &tx, const sql::DropSequence &seq) {
    const auto key = sql_meta::sequence_key(seq.name.text);
    bool found = false;
    std::vector<std::uint8_t> dummy;
    auto st = store_->get(tx, key, &found, &dummy);
    if (!st.ok()) return st;
    if (!found) return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Sequence not found: " + seq.name.text);
    std::vector<framework::MvccRow> grants;
    st = store_->scan_prefix(tx, "__sys/auth/sequences/" + seq.name.text + "/", &grants);
    if (!st.ok()) return st;
    for (const auto &grant : grants) {
        st = store_->del(tx, grant.key);
        if (!st.ok()) return st;
    }
    return store_->del(tx, key);
}

Status Database::stage_create_materialized_view(framework::MvccTransaction &tx,
                                                 const sql::CreateMaterializedView &mv,
                                                 std::string_view caller_user,
                                                 bool caller_is_admin,
                                                 std::size_t result_budget) {
    auto st = require_schema(*store_, tx, mv.name.text);
    if (!st.ok()) return st;
    const auto key = sql_meta::matview_key(mv.name.text);
    bool found = false;
    std::vector<std::uint8_t> dummy;
    st = store_->get(tx, key, &found, &dummy);
    if (!st.ok()) return st;
    if (found) {
        if (!mv.replace) {
            return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE, "Materialized view already exists: " + mv.name.text);
        }
        // The replacement keeps the name, so views that read it stay valid.
        st = stage_drop_table(tx, sql::DropTable{mv.name, false}, true);
        if (!st.ok()) return st;
    }

    sql::QueryResult res;
    sql::CreateTable ct;
    st = execute_analytics_select_locked(tx, *mv.query, res, result_budget, caller_user, caller_is_admin, &ct.column_ext);
    if (!st.ok()) return st;

    ct.table = mv.name;
    ct.storage_kind = TableStorageKind::Column;
    ct.columns = res.columns;
    for (auto &c : ct.columns) {
        c.nullable = true;
        c.primary_key = false;
    }
    for (std::size_t i = 0; i < ct.column_ext.size() && i < ct.columns.size(); ++i) ct.column_ext[i].name = ct.columns[i].name;
    st = stage_ddl(*catalog_, *store_, tx, sql::Statement{ct});
    if (!st.ok()) return st;

    if (!res.rows.empty()) {
        sql::Insert ins;
        ins.table = mv.name;
        for (const auto &r : res.rows) {
            std::vector<sql::Literal> lrow;
            lrow.reserve(r.size());
            for (const auto &v : r) lrow.push_back(sql::Literal{v, mv.name.offset});
            ins.rows.push_back(std::move(lrow));
        }
        sql::QueryResult ins_out;
        st = execute_dml_locked(tx, sql::Statement{std::move(ins)}, ins_out, result_budget, caller_user, caller_is_admin);
        if (!st.ok()) return st;
    }
    sql_meta::StoredMatView smv{mv.name.text, mv.query_sql};
    return store_->put(tx, key, sql_meta::encode_matview(smv));
}

Status Database::stage_refresh_materialized_view(framework::MvccTransaction &tx,
                                                  const sql::RefreshMaterializedView &mv,
                                                  std::string_view caller_user,
                                                  bool caller_is_admin,
                                                  std::size_t result_budget) {
    const auto key = sql_meta::matview_key(mv.name.text);
    bool found = false;
    std::vector<std::uint8_t> raw;
    auto st = store_->get(tx, key, &found, &raw);
    if (!st.ok()) return st;
    if (!found) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Materialized view not found: " + mv.name.text);
    }
    sql_meta::StoredMatView smv;
    st = sql_meta::decode_matview(raw, smv);
    if (!st.ok()) return st;

    sql::Statement qstmt;
    st = sql::parse(smv.query_sql, qstmt);
    if (!st.ok()) return st;
    const auto *qsel = std::get_if<sql::Select>(&qstmt);
    if (!qsel) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Materialized view query is not SELECT");

    sql::Delete del;
    del.table = mv.name;
    sql::QueryResult del_out;
    st = execute_dml_locked(tx, sql::Statement{del}, del_out, result_budget, caller_user, caller_is_admin);
    if (!st.ok()) return st;

    sql::QueryResult res;
    st = execute_analytics_select_locked(tx, *qsel, res, result_budget, caller_user, caller_is_admin);
    if (!st.ok()) return st;

    if (!res.rows.empty()) {
        sql::Insert ins;
        ins.table = mv.name;
        for (const auto &r : res.rows) {
            std::vector<sql::Literal> lrow;
            lrow.reserve(r.size());
            for (const auto &v : r) lrow.push_back(sql::Literal{v, mv.name.offset});
            ins.rows.push_back(std::move(lrow));
        }
        sql::QueryResult ins_out;
        st = execute_dml_locked(tx, sql::Statement{std::move(ins)}, ins_out, result_budget, caller_user, caller_is_admin);
        if (!st.ok()) return st;
    }
    return Status::Ok();
}

Status Database::stage_drop_materialized_view(framework::MvccTransaction &tx, const sql::DropMaterializedView &mv) {
    const auto key = sql_meta::matview_key(mv.name.text);
    bool found = false;
    std::vector<std::uint8_t> dummy;
    auto st = store_->get(tx, key, &found, &dummy);
    if (!st.ok()) return st;
    if (!found) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Materialized view not found: " + mv.name.text);
    }
    st = stage_drop_table(tx, sql::DropTable{mv.name, mv.cascade});
    if (!st.ok()) return st;
    return store_->del(tx, key);
}

} // namespace ugarit::dbms
