#include "governance/governance.hpp"
#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql.hpp"
#include "ugarit/dbms/column_store.hpp"
#include "ddl_triggers.hpp"
#include "scripts.hpp"
#include "change_streams.hpp"
#include "foreign.hpp"
#include "graphs.hpp"
#include "models.hpp"
#include "pipes.hpp"
#include "sql_access.hpp"
#include "sql_dependencies.hpp"
#include "sql_partitions.hpp"
#include "ugarit/framework/cluster.hpp"
#include "sql_statistics.hpp"
#include "sql_table_meta.hpp"
#include "time_series.hpp"
#include "training.hpp"
#include "sql_storage_helpers.hpp"
#include "storage_reclamation.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <filesystem>
#include <fstream>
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
// v4 has everything of a routine with a body, in the order of encode_routine.
constexpr std::uint8_t typed_version = 4;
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
        data[4] != table_storage_version || data[5] > static_cast<std::uint8_t>(TableStorageKind::Foreign)) {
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

using Bytes = std::vector<std::uint8_t>;

void write_type(Bytes &out, const sql::RoutineType &type) {
    const auto of = scripts::type_of(type);
    const auto scalar = [&](const script::ScalarType &one) {
        out.insert(out.end(), {static_cast<std::uint8_t>(one.storage), static_cast<std::uint8_t>(one.logical), one.precision, one.scale});
    };
    out.push_back(static_cast<std::uint8_t>(of.shape));
    scalar(of.scalar);
    sql_meta::write_u32(out, static_cast<std::uint32_t>(of.columns.size()));
    for (const auto &column : of.columns) {
        sql_meta::write_str(out, column.name);
        scalar(column.type);
        out.push_back(column.nullable ? 1U : 0U);
    }
    sql_meta::write_str(out, of.like_table);
    sql_meta::write_str(out, of.like_column);
}

bool read_type(const Bytes &data, std::size_t &pos, sql::RoutineType &out) {
    script::Type type;
    const auto byte = [&](std::uint8_t most, std::uint8_t &value) {
        if (pos >= data.size() || data[pos] > most) return false;
        value = data[pos++];
        return true;
    };
    const auto scalar = [&](script::ScalarType &one) {
        std::uint8_t storage = 0, logical = 0;
        if (pos >= data.size() || !valid_type(data[pos]) || !byte(255U, storage) || !byte(static_cast<std::uint8_t>(framework::LogicalType::Json), logical)) return false;
        one.storage = static_cast<ColumnType>(storage);
        one.logical = static_cast<framework::LogicalType>(logical);
        return byte(18U, one.precision) && byte(18U, one.scale);
    };
    std::uint8_t shape = 0;
    std::uint32_t columns = 0;
    if (!byte(static_cast<std::uint8_t>(script::Type::Shape::Record), shape) || !scalar(type.scalar) || !sql_meta::read_u32(data, pos, columns)) return false;
    type.shape = static_cast<script::Type::Shape>(shape);
    for (std::uint32_t c = 0; c < columns; ++c) {
        script::Column column;
        std::uint8_t nullable = 0;
        if (!sql_meta::read_str(data, pos, column.name) || !scalar(column.type) || !byte(1U, nullable)) return false;
        column.nullable = nullable == 1U;
        type.columns.push_back(std::move(column));
    }
    if (!sql_meta::read_str(data, pos, type.like_table) || !sql_meta::read_str(data, pos, type.like_column)) return false;
    // The simple ones have a form of their own.
    const auto native = [](const script::ScalarType &one) { return one.logical == framework::LogicalType::Native; };
    if (type.shape == script::Type::Shape::Scalar && type.like_table.empty() && native(type.scalar)) {
        out = type.scalar.storage;
    } else if (type.shape == script::Type::Shape::Table && std::all_of(type.columns.begin(), type.columns.end(), [&](const auto &column) { return native(column.type); })) {
        sql::TableType table;
        for (auto &column : type.columns) table.columns.push_back({std::move(column.name), column.type.storage, column.nullable, false});
        out = std::move(table);
    } else {
        out = std::move(type);
    }
    return true;
}

void encode_routine(Bytes &data, const RoutineSignature &routine) {
    data.push_back(typed_version);
    data.push_back(static_cast<std::uint8_t>(routine.revision));
    data.push_back(static_cast<std::uint8_t>(routine.language));
    data.push_back(static_cast<std::uint8_t>(routine.security));
    sql_meta::write_u32(data, static_cast<std::uint32_t>(routine.first_line));
    sql_meta::write_str(data, routine.definer);
    data.push_back(routine.returns ? 1U : 0U);
    if (routine.returns) write_type(data, *routine.returns);
    sql_meta::write_u32(data, static_cast<std::uint32_t>(routine.parameters.size()));
    for (const auto &parameter : routine.parameters) {
        sql_meta::write_str(data, parameter.name.text);
        data.push_back(static_cast<std::uint8_t>(parameter.mode));
        write_type(data, parameter.type);
        sql_meta::write_str(data, parameter.default_value);
    }
    sql_meta::write_str(data, routine.body);
}

// pos is behind the version.
bool decode_typed(const Bytes &data, std::size_t pos, RoutineSignature &out) {
    std::uint32_t line = 0, count = 0;
    if (data.size() < pos + 3U || data[pos + 1U] > 1U || data[pos + 2U] > 1U) return false;
    out.revision = data[pos];
    out.language = static_cast<script::Language>(data[pos + 1U]);
    out.security = static_cast<sql::RoutineSecurity>(data[pos + 2U]);
    pos += 3U;
    if (!sql_meta::read_u32(data, pos, line) || !sql_meta::read_str(data, pos, out.definer) || pos >= data.size() || data[pos] > 1U) return false;
    out.first_line = line;
    const bool returns = data[pos++] == 1U;
    if (returns != (out.kind == RoutineKind::Function) || (returns && !read_type(data, pos, out.returns.emplace())) || !sql_meta::read_u32(data, pos, count)) return false;
    for (std::uint32_t p = 0; p < count; ++p) {
        sql::RoutineParameter parameter{{}, sql::ParameterMode::In, ColumnType::INT64};
        if (!sql_meta::read_str(data, pos, parameter.name.text) || pos >= data.size() || data[pos] > static_cast<std::uint8_t>(sql::ParameterMode::InOut)) return false;
        parameter.mode = static_cast<sql::ParameterMode>(data[pos++]);
        if (!read_type(data, pos, parameter.type) || !sql_meta::read_str(data, pos, parameter.default_value)) return false;
        out.parameters.push_back(std::move(parameter));
    }
    return sql_meta::read_str(data, pos, out.body) && pos == data.size();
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
    if (version == typed_version) {
        if (!decode_typed(data, pos, result)) return corrupt_routine();
        out = std::move(result);
        return Status::Ok();
    }
    result.revision = 0;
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

Status create_routine(framework::MvccStore &store, framework::MvccTransaction &tx,
                      const RoutineSignature &routine) {
    if (!valid_catalog_name(routine.name.text)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid routine name");
    }
    std::vector<std::uint8_t> data(routine_magic.begin(), routine_magic.end());
    const auto good_columns = [](const RoutineType &type) {
        const auto of = scripts::type_of(type);
        return std::all_of(of.columns.begin(), of.columns.end(), [](const auto &column) { return valid_catalog_name(column.name); });
    };
    if (routine.returns && !good_columns(*routine.returns)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid return table column name");
    }
    for (const auto &parameter : routine.parameters) {
        if (!valid_catalog_name(parameter.name.text)) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid parameter name");
        if (!good_columns(parameter.type)) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid parameter table column name");
    }
    encode_routine(data, routine);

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
        if (std::any_of(create->check_names.begin(), create->check_names.end(), [](const auto &name) { return name.starts_with(governance::refusing_prefix); })) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "A name that begins with \"quality rule \" is for a quality rule. Use CREATE QUALITY RULE");
        }
        meta.check_names = create->check_names;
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
            pm.split = store.pages() != nullptr; // An older version can still open a database without pages.
            status = store.put(tx, sql_meta::partition_key(create->table.text),
                             sql_meta::encode_partition_meta(pm));
            if (!status.ok() || !create->partition_by->copies) return status;
            if (!pm.split) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "COPIES needs storage format 2. Run ugarit-admin convert first");
            const auto &copies = *create->partition_by->copies;
            return store.put(tx, cluster::rule_key(created.table_id), cluster::encode_rule({copies.count, copies.servers, {}}));
        }
        return Status::Ok();
    }
    if (const auto *create = std::get_if<RoutineSignature>(&statement)) {
        return create_routine(store, tx, *create);
    }
    return drop_routine(store, tx, std::get<sql::DropRoutine>(statement));
}

// The changes of a table that need its rows here, and foreign keys to it. A continuous view takes them neither.
Status refuse_foreign(const framework::MvccStore &store, const framework::MvccTransaction &tx, const sql::Statement &statement) {
    std::vector<std::string> tables;
    std::visit([&](const auto &change) {
        using S = std::decay_t<decltype(change)>;
        if constexpr (std::is_same_v<S, sql::CreateTable>) {
            for (const auto &key : change.foreign_keys) tables.push_back(key.ref_table);
        } else if constexpr (std::is_same_v<S, sql::AlterTableAddColumn>) {
            tables.push_back(change.table.text);
            if (change.fk) tables.push_back(change.fk->ref_table);
        } else if constexpr (std::is_same_v<S, sql::AlterTableChange>) {
            tables.push_back(change.table.text);
            if (change.kind == sql::AlterTableChange::Kind::AddForeignKey) tables.push_back(change.key.ref_table);
        } else if constexpr (std::is_same_v<S, sql::CreatePartition>) {
            tables.push_back(change.parent_table.text);
        } else if constexpr (std::is_same_v<S, sql::AlterTableStorage> || std::is_same_v<S, sql::AlterTableDropColumn> || std::is_same_v<S, sql::CreateIndex> ||
                             std::is_same_v<S, sql::AlterPartition> || std::is_same_v<S, sql::AlterRetention> || std::is_same_v<S, sql::AlterCopies> || std::is_same_v<S, sql::CreateTrigger> ||
                             std::is_same_v<S, sql::AnalyzeTable>) {
            tables.push_back(change.table.text);
        }
    }, statement);
    for (const auto &table : tables) {
        std::string server;
        const auto status = foreign::server_of(store, tx, table, server);
        if (!status.ok()) return status;
        if (!server.empty()) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, table + " is a foreign table, and its rows are elsewhere. This needs a table of this database");
        std::optional<streams::ContinuousView> view;
        const auto kept = streams::find_view(store, tx, table, view);
        if (!kept.ok()) return kept;
        if (view && !std::holds_alternative<sql::CreateIndex>(statement) && !std::holds_alternative<sql::AnalyzeTable>(statement)) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, table + " is a continuous materialized view, which allows only indexes and streams");
        }
    }
    return Status::Ok();
}

// Writers of the table and this change then exclude each other.
Status lock_table_definition(framework::MvccStore &store, framework::MvccTransaction &tx, const std::string &name) {
    const auto key = "__sys/tables/" + name;
    bool found = false;
    std::vector<std::uint8_t> data;
    const auto status = store.get(tx, key, &found, &data);
    if (!status.ok()) return status;
    return found ? store.put(tx, key, data)
                 : Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Missing catalog entry for " + name);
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
    std::unique_lock lock(lifecycle_mu_, std::defer_lock);
    lock_alone(lock);
    if (!open_) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Database is not open");
    return execute_ddl_locked(tx, statement);
}

Status Database::execute_ddl_locked(framework::MvccTransaction &tx, const sql::Statement &statement) {
    if (!std::holds_alternative<sql::CreateTable>(statement) &&
        !std::holds_alternative<sql::DropTable>(statement) &&
        !std::holds_alternative<sql::AlterTableStorage>(statement) &&
        !std::holds_alternative<sql::AlterTableAddColumn>(statement) &&
        !std::holds_alternative<sql::AlterTableDropColumn>(statement) &&
        !std::holds_alternative<sql::AlterTableChange>(statement) &&
        !std::holds_alternative<sql::CreateIndex>(statement) &&
        !std::holds_alternative<sql::DropIndex>(statement) &&
        !std::holds_alternative<sql::CreateView>(statement) &&
        !std::holds_alternative<sql::DropView>(statement) &&
        !std::holds_alternative<sql::CreateGraph>(statement) &&
        !std::holds_alternative<sql::DropGraph>(statement) &&
        !std::holds_alternative<sql::CreateServer>(statement) &&
        !std::holds_alternative<sql::DropServer>(statement) &&
        !std::holds_alternative<sql::CreateForeignTable>(statement) &&
        !std::holds_alternative<sql::CreateStream>(statement) &&
        !std::holds_alternative<sql::DropStream>(statement) &&
        !std::holds_alternative<sql::AlterPipe>(statement) &&
        !std::holds_alternative<sql::DropPipe>(statement) &&
        !std::holds_alternative<sql::DropModel>(statement) &&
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
        !std::holds_alternative<sql::AlterPartition>(statement) &&
        !std::holds_alternative<sql::AlterRetention>(statement) &&
        !std::holds_alternative<sql::AlterCopies>(statement) &&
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
    else if (const auto *graph = std::get_if<sql::CreateGraph>(&statement)) created = &graph->name;
    else if (const auto *elsewhere = std::get_if<sql::CreateForeignTable>(&statement)) created = &elsewhere->table.table;
    if (created) status = require_schema(*store_, tx, created->text);
    if (status.ok()) status = refuse_foreign(*store_, tx, statement);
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
    } else if (const auto *change = std::get_if<sql::AlterTableChange>(&statement)) {
        status = stage_alter_change(tx, *change);
    } else if (const auto *create = std::get_if<sql::CreateIndex>(&statement)) {
        status = stage_create_index(tx, *create);
    } else if (const auto *drop = std::get_if<sql::DropIndex>(&statement)) {
        status = stage_drop_index(tx, *drop);
    } else if (const auto *cview = std::get_if<sql::CreateView>(&statement)) {
        status = stage_create_view(tx, *cview);
    } else if (const auto *dview = std::get_if<sql::DropView>(&statement)) {
        status = stage_drop_view(tx, *dview);
    } else if (const auto *cgraph = std::get_if<sql::CreateGraph>(&statement)) {
        status = stage_create_graph(tx, *cgraph);
    } else if (const auto *dgraph = std::get_if<sql::DropGraph>(&statement)) {
        status = stage_drop_graph(tx, *dgraph);
    } else if (const auto *cserver = std::get_if<sql::CreateServer>(&statement)) {
        status = stage_create_server(tx, *cserver);
    } else if (const auto *dserver = std::get_if<sql::DropServer>(&statement)) {
        status = stage_drop_server(tx, *dserver);
    } else if (const auto *cforeign = std::get_if<sql::CreateForeignTable>(&statement)) {
        status = stage_create_foreign_table(tx, *cforeign);
    } else if (const auto *cstream = std::get_if<sql::CreateStream>(&statement)) {
        status = stage_create_stream(tx, *cstream);
    } else if (const auto *dstream = std::get_if<sql::DropStream>(&statement)) {
        std::vector<std::string> senders;
        status = pipes::senders_of(*store_, tx, dstream->name.text, senders);
        if (status.ok() && !senders.empty()) status = Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The pipe " + senders.front() + " sends this stream. Drop the pipe first");
        if (status.ok()) status = streams::drop(*store_, tx, dstream->name.text);
    } else if (const auto *apipe = std::get_if<sql::AlterPipe>(&statement)) {
        status = pipes::alter(*store_, tx, *apipe);
    } else if (const auto *dpipe = std::get_if<sql::DropPipe>(&statement)) {
        status = pipes::drop(*store_, tx, dpipe->name.text);
    } else if (const auto *dmodel = std::get_if<sql::DropModel>(&statement)) {
        status = models::drop(*store_, tx, dmodel->name.text);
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
    } else if (const auto *apart = std::get_if<sql::AlterPartition>(&statement)) {
        status = stage_alter_partition(tx, *apart);
    } else if (const auto *retention = std::get_if<sql::AlterRetention>(&statement)) {
        status = stage_alter_retention(tx, *retention);
    } else if (const auto *copies = std::get_if<sql::AlterCopies>(&statement)) {
        status = stage_alter_copies(tx, *copies);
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
    return scripts::load(*store_, tx, kind, name, out);
}

Status scripts::load(const framework::MvccStore &store, const framework::MvccTransaction &tx, RoutineKind kind, std::string_view name, RoutineSignature &out) {
    if (!valid_catalog_name(name)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid routine name");
    }
    bool found = false;
    std::vector<std::uint8_t> data;
    auto status = store.get(tx, routine_key(kind, name), &found, &data);
    if (!status.ok()) return status;
    if (found) return decode_routine(data, kind, name, out);
    if (name.find('.') != std::string_view::npos) return load_from_package(store, tx, kind, name, out);
    return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Routine does not exist: " + std::string(name));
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
    std::unique_lock lock(lifecycle_mu_, std::defer_lock);
    lock_alone(lock);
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
    std::unique_lock lock(lifecycle_mu_, std::defer_lock);
    lock_alone(lock);
    if (!open_ || !store_ || !catalog_)
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Database is not open");
    return merge_column_table_locked(table_name);
}

Status Database::merge_column_table_locked(std::string_view table_name) {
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
    auto st = store_->get(tx, graphs::key_of(view.name.text), &found, &dummy);
    if (st.ok() && found) return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE, "Property graph already exists: " + view.name.text);
    if (st.ok()) st = store_->get(tx, key, &found, &dummy);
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

Status Database::stage_create_graph(framework::MvccTransaction &tx, const sql::CreateGraph &graph) {
    if (!valid_catalog_name(graph.name.text)) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid name of a property graph");
    const auto exists = [&](std::string_view what) {
        return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE, std::string(what) + " already exists: " + graph.name.text);
    };
    framework::TableSchema table;
    if (catalog_->get_table(tx, graph.name.text, &table).ok()) return exists("Table");
    bool found = false;
    std::vector<std::uint8_t> ignored;
    auto status = store_->get(tx, sql_meta::view_key(graph.name.text), &found, &ignored);
    if (status.ok() && found) return exists("View");
    const auto key = graphs::key_of(graph.name.text);
    if (status.ok()) status = store_->get(tx, key, &found, &ignored);
    if (!status.ok()) return status;
    if (found && !graph.replace) return exists("Property graph");
    auto stored = graph;
    status = graphs::complete(*store_, tx, *catalog_, stored);
    if (!status.ok()) return status;
    const auto text = graphs::to_text(stored);
    sql::Statement again; // Each query reads this text.
    status = sql::parse(text, again);
    if (!status.ok()) return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE, "The property graph is too large: " + status.message);
    return store_->put(tx, key, std::vector<std::uint8_t>(text.begin(), text.end()));
}

Status Database::stage_drop_graph(framework::MvccTransaction &tx, const sql::DropGraph &graph) {
    const auto key = graphs::key_of(graph.name.text);
    bool found = false;
    std::vector<std::uint8_t> ignored;
    const auto status = store_->get(tx, key, &found, &ignored);
    if (!status.ok()) return status;
    if (!found) return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Property graph not found: " + graph.name.text);
    return store_->del(tx, key);
}

Status Database::stage_create_server(framework::MvccTransaction &tx, const sql::CreateServer &server) {
    if (!valid_catalog_name(server.name.text)) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid name of a foreign server");
    const foreign::Server entry{server.source, server.options};
    auto status = foreign::check(entry);
    if (status.ok()) status = foreign::Settings{foreign_sources_, foreign_dir_}.allow(server.source);
    if (!status.ok()) return status;
    bool found = false;
    std::vector<std::uint8_t> ignored;
    const auto key = foreign::server_key(server.name.text);
    status = store_->get(tx, key, &found, &ignored);
    if (!status.ok()) return status;
    if (found) return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE, "Foreign server already exists: " + server.name.text);
    return store_->put(tx, key, foreign::encode(entry));
}

Status Database::stage_drop_server(framework::MvccTransaction &tx, const sql::DropServer &server) {
    foreign::Server entry;
    auto status = foreign::load(*store_, tx, server.name.text, entry);
    if (!status.ok()) return status;
    std::vector<framework::MvccRow> rows;
    status = store_->scan_prefix(tx, std::string(foreign::tables_root), &rows);
    if (!status.ok()) return status;
    for (const auto &row : rows) {
        foreign::Table table;
        status = foreign::decode(row.value, table);
        if (!status.ok()) return status;
        if (table.server != server.name.text) continue;
        const auto name = row.key.substr(foreign::tables_root.size());
        if (!server.cascade) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The foreign table " + name + " uses this server. CASCADE drops it too");
        status = stage_drop_table(tx, sql::DropTable{{name}, true, true});
        if (!status.ok()) return status;
    }
    rows.clear();
    status = store_->scan_prefix(tx, std::string(pipes::root), &rows);
    for (const auto &row : rows) {
        pipes::Pipe pipe;
        if (status.ok()) status = pipes::decode(row.value, pipe);
        if (!status.ok()) return status;
        if (pipe.server != server.name.text) continue;
        const auto name = row.key.substr(pipes::root.size());
        if (!server.cascade) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The pipe " + name + " uses this server. CASCADE drops it too");
        status = pipes::drop(*store_, tx, name);
    }
    if (!status.ok()) return status;
    rows.clear();
    status = store_->scan_prefix(tx, std::string(foreign::grants_root) + server.name.text + "/", &rows);
    for (const auto &row : rows) {
        if (status.ok()) status = store_->del(tx, row.key);
    }
    return status.ok() ? store_->del(tx, foreign::server_key(server.name.text)) : status;
}

Status Database::stage_create_model(framework::MvccTransaction &tx, const sql::CreateModel &create,
                                    std::string_view caller_user, bool caller_is_admin, std::size_t result_budget) {
    const auto refuse = [](std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, std::move(message)); };
    if (!valid_catalog_name(create.name.text)) return refuse("Invalid name of a model");
    auto status = SqlAccess::models_allowed(*this);
    if (!status.ok()) return status;
    std::string bytes;
    if (create.query) {
        sql::QueryResult result;
        status = execute_analytics_select_locked(tx, *create.query, result, result_budget, caller_user, caller_is_admin);
        if (!status.ok()) return status;
        if (create.training) {
            std::vector<std::uint8_t> file;
            status = training::train(*create.training, result, file);
            return status.ok() ? models::create(*store_, tx, create.name.text, file, create.replace) : status;
        }
        if (result.rows.size() != 1U || result.rows[0].size() != 1U || !std::holds_alternative<std::string>(result.rows[0][0])) return refuse("CREATE MODEL needs a query with one row and one BLOB");
        bytes = std::move(std::get<std::string>(result.rows[0][0]));
    } else {
        std::filesystem::path path;
        status = foreign::file_below("model_dir", model_dir_, create.file, path);
        if (!status.ok()) return status;
        std::error_code problem;
        const auto size = std::filesystem::file_size(path, problem);
        if (problem || size > models::max_file_bytes) return refuse("The file of a model can have at most " + std::to_string(models::max_file_bytes / 1024U / 1024U) + " MiB");
        std::ifstream in(path, std::ios::binary);
        bytes.resize(static_cast<std::size_t>(size));
        if (!in.read(bytes.data(), static_cast<std::streamsize>(bytes.size()))) return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "The file " + create.file + " cannot be read");
    }
    return models::create(*store_, tx, create.name.text, {reinterpret_cast<const std::uint8_t *>(bytes.data()), bytes.size()}, create.replace);
}

Status Database::stage_create_stream(framework::MvccTransaction &tx, const sql::CreateStream &create) {
    const auto refuse = [](std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, std::move(message)); };
    if (!valid_catalog_name(create.name.text)) return refuse("Invalid name of a stream");
    if (!create.keep.empty()) {
        times::Interval interval;
        const auto status = times::parse_interval(create.keep, interval);
        if (!status.ok()) return status;
        if (interval.months < 0 || interval.micros < 0 || (interval.months == 0 && interval.micros == 0)) return refuse("KEEP must be longer than 0");
    }
    const auto key = std::string(streams::root) + create.name.text;
    bool found = false;
    std::vector<std::uint8_t> ignored;
    auto status = store_->get(tx, key, &found, &ignored);
    if (!status.ok()) return status;
    if (found) return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE, "Stream already exists: " + create.name.text);
    streams::Stream stream;
    stream.keep = create.keep;
    status = streams::new_number(*store_, tx, stream.number);
    for (const auto &name : create.tables) {
        framework::TableSchema table;
        if (status.ok()) status = catalog_->get_table(tx, name.text, &table);
        std::string server;
        if (status.ok()) status = foreign::server_of(*store_, tx, name.text, server);
        if (!status.ok()) return status;
        if (!server.empty()) return refuse(name.text + " is a foreign table, whose changes are not seen here");
        if (std::any_of(stream.tables.begin(), stream.tables.end(), [&](const auto &other) { return other.name == name.text; })) return refuse("The stream names " + name.text + " twice");
        // What an open transaction has already changed would be missing.
        status = lock_table_definition(*store_, tx, name.text);
        const auto number = static_cast<std::uint32_t>(stream.tables.size());
        if (status.ok()) status = streams::follow(*store_, tx, name.text, {create.name.text}, stream.number, number);
        stream.tables.push_back({number, name.text});
    }
    // Its first record gives a position to begin at.
    if (status.ok()) status = streams::Recorder(*store_, tx).start(stream.number);
    return status.ok() ? store_->put(tx, key, streams::encode(stream)) : status;
}

Status Database::stage_create_foreign_table(framework::MvccTransaction &tx, const sql::CreateForeignTable &create) {
    const foreign::Settings settings{foreign_sources_, foreign_dir_};
    foreign::Server server;
    auto status = foreign::load(*store_, tx, create.server, server);
    if (status.ok()) status = store_->guard_key(tx, foreign::server_key(create.server));
    if (status.ok()) status = settings.allow(server.source);
    if (!status.ok()) return status;
    auto made = create;
    if ((server.source == "postgresql" || server.source == "odbc") && foreign::find(made.options, "table_name") == nullptr) {
        const auto &name = made.table.table.text;
        made.options.emplace_back("table_name", name.substr(name.find('.') + 1U));
    }
    status = foreign::check(server, foreign::Table{create.server, made.options, made.source_columns});
    if (status.ok() && made.source_columns.empty()) status = foreign::columns_of(settings, server, made);
    if (status.ok()) status = stage_ddl(*catalog_, *store_, tx, sql::Statement{made.table});
    if (!status.ok()) return status;
    return store_->put(tx, foreign::table_key(made.table.table.text), foreign::encode(foreign::Table{create.server, made.options, made.source_columns}));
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
    st = check_trigger_locked(tx, trig, tbl);
    if (!st.ok()) return st;
    sql_meta::StoredTrigger tr{trig.name.text, trig.table.text, trig.timing, trig.event, trig.definer, trig.body, script::current_revision, trig.first_line, trig.for_statement};
    return store_->put(tx, key, sql_meta::encode_trigger(tr));
}

Status Database::stage_drop_trigger(framework::MvccTransaction &tx, const sql::DropTrigger &trig) {
    if (!valid_catalog_name(trig.name.text)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid trigger name");
    }
    if (trig.of_database || !trig.table) {
        bool found = false;
        const auto status = ddl_triggers::drop(*store_, tx, trig.name.text, found);
        if (!status.ok() || found) return status;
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

Status Database::read_rows_locked(const framework::MvccTransaction &tx, const framework::TableSchema &table,
                                  std::map<std::string, std::vector<sql::Value>> &rows) const {
    rows.clear();
    TableStorageKind kind = TableStorageKind::Row;
    auto st = get_table_storage_kind_locked(tx, table.name, kind);
    if (!st.ok()) return st;
    if (kind == TableStorageKind::Column) return ColumnStore(*store_, *catalog_).export_rows(tx, table, rows);
    const std::string prefix = "__row/" + std::to_string(table.table_id) + "/r/";
    bool done = false;
    return sql_storage::visit_prefix(*store_, tx, prefix, done, [&](framework::MvccRow &&row, bool &) -> Status {
        std::vector<sql::Value> cells;
        if (!decode_alter_row(row.value, table, cells)) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid row in " + table.name);
        }
        const auto bytes = row_bytes(cells);
        rows.emplace_hint(rows.end(), row.key.substr(prefix.size()), std::move(cells));
        return statement_limits.charge(bytes);
    });
}

Status Database::store_rows_locked(framework::MvccTransaction &tx, const framework::TableSchema &table,
                                   const std::map<std::string, std::vector<sql::Value>> &rows) {
    TableStorageKind kind = TableStorageKind::Row;
    auto st = get_table_storage_kind_locked(tx, table.name, kind);
    if (!st.ok()) return st;
    if (kind == TableStorageKind::Column) return ColumnStore(*store_, *catalog_).import_rows(tx, table, rows, {});
    sql_partitions::Partitioning partitions;
    st = sql_partitions::load(*store_, tx, table, partitions);
    const std::string prefix = "__row/" + std::to_string(table.table_id) + "/r/";
    for (auto row = rows.begin(); row != rows.end() && st.ok(); ++row) {
        if (partitions.keyed()) st = partitions.add_key(*store_, tx, row->first);
        if (st.ok()) st = store_->put(tx, prefix + row->first, encode_alter_row(row->second));
    }
    return st;
}

Status Database::rebuild_table_locked(framework::MvccTransaction &tx, const framework::TableSchema &old_table,
                                      std::vector<framework::ColumnDef> columns, sql_meta::TableExtendedMeta meta,
                                      std::map<std::string, std::vector<sql::Value>> rows, bool split_before,
                                      const std::string &new_name) {
    TableStorageKind kind = TableStorageKind::Row;
    auto st = get_table_storage_kind_locked(tx, old_table.name, kind);
    if (!st.ok()) return st;
    std::vector<framework::MvccRow> grants;
    const std::string grants_prefix = "__sys/auth/grants/" + std::to_string(old_table.table_id) + "/";
    st = store_->scan_prefix(tx, grants_prefix, &grants);
    if (!st.ok()) return st;

    framework::TableSchema table;
    st = catalog_->detach_table(tx, old_table.name, table);
    if (!st.ok()) return st;
    st = store_->put(tx, std::string(storage::retired_tables) + std::to_string(old_table.table_id), {1});
    if (!st.ok()) return st;
    st = catalog_->create_table(tx, new_name.empty() ? old_table.name : new_name, columns, &table);
    if (st.ok()) st = cluster::move_table(*store_, tx, old_table.table_id, table.table_id);
    if (!st.ok()) return st;
    st = write_table_storage_kind_locked(tx, table.name, kind);
    if (!st.ok()) return st;
    for (const auto &grant : grants) {
        st = store_->put(tx, "__sys/auth/grants/" + std::to_string(table.table_id) + "/" + grant.key.substr(grants_prefix.size()), grant.value);
        if (!st.ok()) return st;
    }
    st = copy_column_grants(*store_, tx, old_table.table_id, table);
    if (!st.ok()) return st;

    st = sql_meta::ready_for_new_index(meta, old_table.name);
    if (!st.ok()) return st;
    const auto composite_indexes = std::move(meta.composite_indexes);
    meta.composite_indexes.clear();
    meta.row_numbers.clear();
    st = sql_meta::save_table_meta(*store_, tx, table.name, meta);
    if (!st.ok()) return st;

    sql_partitions::Partitioning partitions;
    st = sql_partitions::load(*store_, tx, table, partitions);
    if (!st.ok()) return st;
    if (partitions.split() || split_before) {
        std::map<std::string, std::vector<sql::Value>> placed;
        while (!rows.empty()) {
            auto row = rows.extract(rows.begin());
            const auto id = split_before ? row.key().substr(sql_partitions::number_bytes) : row.key();
            st = partitions.place(row.mapped(), row.key());
            // It was stored before the first partition.
            if (st.code == UGARIT_ERR_INVALID_ARG && partitions.split()) row.key() = sql_partitions::prefix_of(sql_partitions::no_partition);
            else if (!st.ok()) return st;
            row.key() += id;
            placed.insert(std::move(row));
        }
        rows = std::move(placed);
    }
    st = store_rows_locked(tx, table, rows);
    if (!st.ok()) return st;
    st = ensure_composite_pk_index_locked(tx, table);
    if (!st.ok()) return st;

    const auto create_index = [&](const std::string &name, const std::vector<std::string> &names, bool unique,
                                  sql::IndexKind index_kind = sql::IndexKind::BTree, const std::string &language = {}) {
        sql::CreateIndex index{{name}, {table.name}, {names.front()}, unique, {}, index_kind, language};
        for (const auto &column : names) index.columns.push_back({column});
        return stage_create_index(tx, index);
    };
    for (const auto &index : old_table.indexes) {
        const auto exists = [&](const std::string &name) {
            return std::any_of(columns.begin(), columns.end(), [&](const auto &column) { return column.name == name; });
        };
        if (index.column_names.size() != 1U || !exists(index.column_names.front())) continue;
        st = create_index(index.name, index.column_names, index.unique);
        if (!st.ok()) return st;
    }
    for (const auto &index : composite_indexes) {
        st = create_index(index.name, index.columns, index.unique, index.kind, index.language);
        if (!st.ok()) return st;
    }
    return Status::Ok();
}

Status Database::stage_alter_add_column(framework::MvccTransaction &tx, const sql::AlterTableAddColumn &alter) {
    framework::TableSchema old_schema;
    auto st = catalog_->get_table(tx, alter.table.text, &old_schema);
    if (!st.ok()) return st;
    std::vector<streams::Follower> followers;
    st = streams::followers_of(*store_, tx, alter.table.text, followers);
    for (const auto &follower : followers) {
        framework::TableSchema view;
        if (!st.ok() || !follower.view) continue;
        st = catalog_->get_table(tx, follower.name, &view);
        if (std::none_of(view.columns.begin(), view.columns.end(), [&](const auto &column) { return column.name == alter.column.name; })) continue;
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The continuous materialized view " + follower.name + " has a column " + alter.column.name + " too, so its query would mean something else");
    }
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

    sql_meta::TableExtendedMeta meta;
    st = sql_meta::load_table_meta(*store_, tx, old_schema.name, meta);
    if (!st.ok()) return st;

    std::map<std::string, std::vector<sql::Value>> rows;
    st = read_rows_locked(tx, old_schema, rows);
    if (!st.ok()) return st;
    sql_partitions::Partitioning partitions;
    st = sql_partitions::load(*store_, tx, old_schema, partitions);
    if (!st.ok()) return st;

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

    for (auto &[rid, cells] : rows) cells.push_back(def_val);
    return rebuild_table_locked(tx, old_schema, std::move(new_cols), std::move(meta), std::move(rows), partitions.split());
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
    sql_partitions::Partitioning partitions;
    st = sql_partitions::load(*store_, tx, old_schema, partitions);
    if (!st.ok()) return st;
    if (partitions.meta && partitions.column == *drop_idx) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Cannot drop the column that the table is partitioned by");
    }

    sql_meta::TableExtendedMeta meta;
    st = sql_meta::load_table_meta(*store_, tx, old_schema.name, meta);
    if (!st.ok()) return st;
    if (std::find(meta.composite_pk.begin(), meta.composite_pk.end(), alter.column.text) != meta.composite_pk.end()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Cannot drop PRIMARY KEY column");
    }

    std::vector<streams::Follower> followers;
    st = streams::followers_of(*store_, tx, old_schema.name, followers);
    std::map<std::string, std::uint8_t, std::less<>> labels;
    if (st.ok()) st = sql_meta::load_labels(*store_, tx, old_schema.name, labels);
    if (!st.ok()) return st;
    for (const auto &follower : followers) {
        // Without the label, everybody who may read the stream would see the old values.
        if (!follower.view && !labels.contains(alter.column.text)) continue;
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             follower.view ? "Cannot drop a column of the table that the continuous materialized view " + follower.name + " follows"
                                           : "Cannot drop a column with a label while the stream " + follower.name + " keeps its values");
    }

    std::string graph;
    st = governance::refuse_dropped_column(*store_, tx, old_schema.name, alter.column.text);
    if (st.ok()) st = graphs::find_reader(*store_, tx, old_schema.name, alter.column.text, graph);
    if (!st.ok()) return st;
    if (!graph.empty()) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Cannot drop the column that property graph " + graph + " uses");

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

    std::map<std::string, std::vector<sql::Value>> rows;
    st = read_rows_locked(tx, old_schema, rows);
    if (!st.ok()) return st;

    std::vector<framework::ColumnDef> new_cols = old_schema.columns;
    new_cols.erase(new_cols.begin() + static_cast<std::ptrdiff_t>(*drop_idx));
    if (*drop_idx < meta.columns.size()) {
        meta.columns.erase(meta.columns.begin() + static_cast<std::ptrdiff_t>(*drop_idx));
    }
    std::erase_if(meta.foreign_keys, [&](const sql::ForeignKeyDef &fk) {
        return std::find(fk.columns.begin(), fk.columns.end(), alter.column.text) != fk.columns.end();
    });

    // Indexes of the column go with it.
    std::erase_if(meta.composite_indexes, [&](const auto &index) {
        return std::find(index.columns.begin(), index.columns.end(), alter.column.text) != index.columns.end();
    });
    for (auto &[rid, cells] : rows) cells.erase(cells.begin() + static_cast<std::ptrdiff_t>(*drop_idx));
    st = store_->del(tx, sql_meta::label_key(old_schema.name, alter.column.text));
    if (!st.ok()) return st;
    return rebuild_table_locked(tx, old_schema, std::move(new_cols), std::move(meta), std::move(rows), partitions.split());
}

// Everything that is stored under the name of the table moves. What reads the table by its name has to go first.
Status Database::rename_table_locked(framework::MvccTransaction &tx, const framework::TableSchema &table, const std::string &new_name) {
    const auto invalid = [](std::string text) { return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, std::move(text)); };
    std::vector<streams::Follower> followers;
    auto st = streams::followers_of(*store_, tx, table.name, followers);
    if (!st.ok()) return st;
    if (!followers.empty()) {
        return invalid("Cannot rename a table that the " + std::string(followers.front().view ? "continuous materialized view " : "stream ") + followers.front().name + " follows");
    }
    bool found = false;
    std::vector<std::uint8_t> data;
    st = store_->get(tx, sql_meta::matview_key(table.name), &found, &data);
    if (!st.ok()) return st;
    if (found) return invalid(table.name + " is a materialized view");
    for (const auto &key : {sql_meta::view_key(new_name), graphs::key_of(new_name)}) {
        st = store_->get(tx, key, &found, &data);
        if (!st.ok()) return st;
        if (found) return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE, "A view or a property graph has this name already: " + new_name);
    }
    for (const std::string_view root : {std::string_view("__sys/views/"), std::string_view(graphs::root)}) {
        std::vector<framework::MvccRow> readers;
        st = store_->scan_prefix(tx, root, &readers);
        if (!st.ok()) return st;
        for (const auto &row : readers) {
            const auto name = row.key.substr(root.size());
            sql_meta::StoredView view;
            if (root == graphs::root) view.select_sql = std::string(row.value.begin(), row.value.end());
            else st = sql_meta::decode_view(row.value, name, view);
            if (!st.ok()) return st;
            if (sql_deps::query_sources(view.select_sql).contains(table.name)) {
                return invalid("Cannot rename a table that the " + std::string(root == graphs::root ? "property graph " : "view ") + name + " reads. Drop it first, and create it again afterwards");
            }
        }
    }

    // Foreign keys, also those of other tables
    std::vector<framework::MvccRow> metas;
    st = store_->scan_prefix(tx, "__sys/table_meta/", &metas);
    for (const auto &row : metas) {
        sql_meta::TableExtendedMeta other;
        if (st.ok()) st = sql_meta::decode_table_meta(row.value, other);
        bool changes = false;
        for (auto &key : other.foreign_keys) {
            if (key.ref_table != table.name) continue;
            key.ref_table = new_name;
            changes = true;
        }
        if (st.ok() && changes) st = sql_meta::save_table_meta(*store_, tx, row.key.substr(std::string_view("__sys/table_meta/").size()), other);
        if (!st.ok()) return st;
    }
    const auto move = [&](const std::string &from, const std::string &to) {
        std::vector<framework::MvccRow> rows;
        auto status = store_->scan_prefix(tx, from, &rows);
        for (const auto &row : rows) {
            if (status.ok()) status = store_->put(tx, to + row.key.substr(from.size()), row.value);
            if (status.ok()) status = store_->del(tx, row.key);
        }
        return status;
    };
    for (const auto prefix : {sql_meta::trigger_prefix, sql_meta::rls_prefix, sql_meta::mask_prefix, sql_meta::label_prefix}) {
        if (st.ok()) st = move(prefix(table.name), prefix(new_name));
    }
    if (st.ok()) st = store_->get(tx, sql_meta::partition_key(table.name), &found, &data);
    if (st.ok() && found) st = store_->put(tx, sql_meta::partition_key(new_name), data);
    if (st.ok() && found) st = store_->del(tx, sql_meta::partition_key(table.name));
    if (st.ok()) st = governance::table_renamed(*store_, tx, table.name, new_name);
    std::vector<framework::MvccRow> audits;
    if (st.ok()) st = store_->scan_prefix(tx, sql_meta::audit_policy_key({}), &audits);
    for (const auto &row : audits) {
        if (!st.ok() || std::string(row.value.begin(), row.value.end()) != table.name) continue;
        st = store_->put(tx, row.key, std::vector<std::uint8_t>(new_name.begin(), new_name.end()));
    }

    sql_meta::TableExtendedMeta meta;
    if (st.ok()) st = sql_meta::load_table_meta(*store_, tx, table.name, meta);
    std::map<std::string, std::vector<sql::Value>> rows;
    if (st.ok()) st = read_rows_locked(tx, table, rows);
    sql_partitions::Partitioning partitions;
    framework::TableSchema renamed = table;
    renamed.name = new_name;
    if (st.ok()) st = sql_partitions::load(*store_, tx, renamed, partitions);
    if (st.ok()) st = rebuild_table_locked(tx, table, table.columns, std::move(meta), std::move(rows), partitions.split(), new_name);
    for (const auto &key : {sql_meta::table_meta_key(table.name), sql_meta::stats_key(table.name), table_storage_key(table.name)}) {
        if (st.ok()) st = store_->del(tx, key);
    }
    return st;
}

Status Database::rename_column_locked(framework::MvccTransaction &tx, framework::TableSchema table, const std::string &column, const std::string &new_name) {
    const auto invalid = [](std::string text) { return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, std::move(text)); };
    std::vector<streams::Follower> followers;
    auto st = streams::followers_of(*store_, tx, table.name, followers);
    std::map<std::string, std::uint8_t, std::less<>> labels;
    if (st.ok()) st = sql_meta::load_labels(*store_, tx, table.name, labels);
    if (!st.ok()) return st;
    for (const auto &follower : followers) {
        // The stream keeps old changes, with the old name.
        if (follower.view) return invalid("Cannot rename a column of the table that the continuous materialized view " + follower.name + " follows");
        if (labels.contains(column)) return invalid("Cannot rename a column with a label while the stream " + follower.name + " keeps its values");
    }
    std::string graph;
    st = graphs::find_reader(*store_, tx, table.name, column, graph);
    if (!st.ok()) return st;
    if (!graph.empty()) return invalid("Cannot rename the column that property graph " + graph + " uses");
    std::vector<framework::MvccRow> found;
    st = store_->scan_prefix(tx, "__sys/views/", &found);
    for (const auto &row : found) {
        const auto name = row.key.substr(std::string_view("__sys/views/").size());
        sql_meta::StoredView view;
        if (st.ok()) st = sql_meta::decode_view(row.value, name, view);
        if (!st.ok()) return st;
        if (sql::mentions(view.select_sql, column) && sql_deps::query_sources(view.select_sql).contains(table.name)) {
            return invalid("Cannot rename a column that the view " + name + " uses. Drop it first, and create it again afterwards");
        }
    }
    const auto triggers = sql_meta::trigger_prefix(table.name);
    st = store_->scan_prefix(tx, triggers, &found);
    for (const auto &row : found) {
        const auto name = row.key.substr(triggers.size());
        sql_meta::StoredTrigger trigger;
        if (st.ok()) st = sql_meta::decode_trigger(row.value, table.name, name, trigger);
        if (!st.ok()) return st;
        if (sql::mentions(trigger.body, column)) return invalid("Cannot rename a column that the trigger " + name + " uses. Drop it first, and create it again afterwards");
    }
    const auto policies = sql_meta::rls_prefix(table.name);
    st = store_->scan_prefix(tx, policies, &found);
    for (const auto &row : found) {
        const auto name = row.key.substr(policies.size());
        sql_meta::StoredPolicy policy;
        if (st.ok()) st = sql_meta::decode_rls_policy(row.value, table.name, name, policy);
        if (!st.ok()) return st;
        if (!sql::mentions(policy.using_sql, column)) continue;
        // In a subquery the same name can be a column of another table.
        if (sql::mentions(policy.using_sql, "select")) return invalid("Cannot rename a column that the row policy " + name + " uses with a subquery. Drop it first, and create it again afterwards");
        policy.using_sql = sql::rename_column(policy.using_sql, column, new_name);
        st = store_->put(tx, row.key, sql_meta::encode_rls_policy(policy));
        if (!st.ok()) return st;
    }
    const auto masks = sql_meta::mask_prefix(table.name);
    st = store_->scan_prefix(tx, masks, &found);
    for (const auto &row : found) {
        sql_meta::StoredMaskingPolicy mask;
        if (st.ok()) st = sql_meta::decode_mask_policy(row.value, table.name, row.key.substr(masks.size()), mask);
        if (!st.ok()) return st;
        if (mask.column != column) continue;
        mask.column = new_name;
        st = store_->put(tx, row.key, sql_meta::encode_mask_policy(mask));
        if (!st.ok()) return st;
    }
    if (const auto label = labels.find(column); label != labels.end()) {
        st = store_->put(tx, sql_meta::label_key(table.name, new_name), sql_meta::encode_label(label->second));
        if (st.ok()) st = store_->del(tx, sql_meta::label_key(table.name, column));
        if (!st.ok()) return st;
    }

    const auto rename = [&](auto &names) { std::replace(names.begin(), names.end(), column, new_name); };
    st = governance::column_renamed(*store_, tx, table.name, column, new_name);
    if (st.ok()) st = store_->scan_prefix(tx, "__sys/table_meta/", &found);
    for (const auto &row : found) {
        sql_meta::TableExtendedMeta other;
        if (st.ok()) st = sql_meta::decode_table_meta(row.value, other);
        bool changes = false;
        for (auto &key : other.foreign_keys) {
            if (key.ref_table != table.name || std::find(key.ref_columns.begin(), key.ref_columns.end(), column) == key.ref_columns.end()) continue;
            rename(key.ref_columns);
            changes = true;
        }
        if (st.ok() && changes) st = sql_meta::save_table_meta(*store_, tx, row.key.substr(std::string_view("__sys/table_meta/").size()), other);
        if (!st.ok()) return st;
    }
    // Rights on single columns
    const auto grants = sql_meta::col_grant_prefix(table.table_id);
    st = store_->scan_prefix(tx, grants, &found);
    for (const auto &row : found) {
        std::vector<std::string> columns;
        if (st.ok()) st = sql_meta::decode_col_grants(row.value, columns);
        rename(columns);
        if (st.ok()) st = store_->put(tx, row.key, sql_meta::encode_col_grants(columns));
        if (!st.ok()) return st;
    }

    sql_meta::TableExtendedMeta meta;
    st = sql_meta::load_table_meta(*store_, tx, table.name, meta);
    if (!st.ok()) return st;
    rename(meta.composite_pk);
    for (auto &key : meta.foreign_keys) rename(key.columns);
    for (auto &index : meta.composite_indexes) rename(index.columns);
    for (auto &check : meta.table_checks) check = sql::rename_column(check, column, new_name);
    for (auto &ext : meta.columns) {
        ext.check_sql = sql::rename_column(ext.check_sql, column, new_name);
        if (ext.name == column) ext.name = new_name;
    }
    std::map<std::string, std::vector<sql::Value>> rows;
    st = read_rows_locked(tx, table, rows);
    sql_partitions::Partitioning partitions;
    if (st.ok()) st = sql_partitions::load(*store_, tx, table, partitions);
    if (!st.ok()) return st;
    if (partitions.meta && partitions.meta->column == column) {
        auto changed = *partitions.meta;
        changed.column = new_name;
        st = store_->put(tx, sql_meta::partition_key(table.name), sql_meta::encode_partition_meta(changed));
        if (!st.ok()) return st;
    }
    for (auto &index : table.indexes) rename(index.column_names);
    for (auto &one : table.columns) {
        if (one.name == column) one.name = new_name;
    }
    st = store_->del(tx, sql_meta::stats_key(table.name));
    return st.ok() ? rebuild_table_locked(tx, table, table.columns, std::move(meta), std::move(rows), partitions.split()) : st;
}

Status Database::stage_alter_change(framework::MvccTransaction &tx, const sql::AlterTableChange &alter) {
    using Kind = sql::AlterTableChange::Kind;
    const auto invalid = [](std::string text) { return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, std::move(text)); };
    framework::TableSchema table;
    auto st = catalog_->get_table(tx, alter.table.text, &table);
    if (!st.ok()) return st;
    if (alter.kind == Kind::RenameTable) {
        if (alter.new_name.text.find('.') != std::string::npos) return invalid("RENAME TO takes a name without a schema");
        const auto dot = table.name.find('.');
        const auto name = dot == std::string::npos ? alter.new_name.text : table.name.substr(0U, dot + 1U) + alter.new_name.text;
        return rename_table_locked(tx, table, name);
    }
    sql_meta::TableExtendedMeta meta;
    st = sql_meta::load_table_meta(*store_, tx, table.name, meta);
    if (!st.ok()) return st;
    if (meta.columns.empty()) {
        for (const auto &c : table.columns) meta.columns.push_back({c.name, sql::LogicalType::Native, 0, 0, std::nullopt, {}});
    }
    const auto place_of = [&](const std::string &name) {
        return static_cast<std::size_t>(std::find_if(table.columns.begin(), table.columns.end(), [&](const auto &c) { return c.name == name; }) - table.columns.begin());
    };
    const auto unknown = [&](const std::string &name) { return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Unknown column " + name); };
    const auto at = place_of(alter.name.text);
    const bool of_column = alter.kind == Kind::RenameColumn || alter.kind == Kind::SetType || alter.kind == Kind::SetDefault || alter.kind == Kind::DropDefault ||
                           alter.kind == Kind::SetNotNull || alter.kind == Kind::DropNotNull;
    if (of_column && at == table.columns.size()) return unknown(alter.name.text);

    // The names of constraints are different from each other. An index is one when it is unique.
    const auto named = [&](const std::string &name) {
        for (std::size_t i = 0; i < meta.foreign_keys.size(); ++i) if (meta.key_name(i) == name) return true;
        for (std::size_t i = 0; i < meta.table_checks.size(); ++i) if (meta.check_name(i) == name) return true;
        for (const auto &column : meta.columns) if (!column.check_sql.empty() && "check_" + column.name == name) return true;
        return std::any_of(table.indexes.begin(), table.indexes.end(), [&](const auto &index) { return index.name == name; }) ||
               std::any_of(meta.composite_indexes.begin(), meta.composite_indexes.end(), [&](const auto &index) { return index.name == name; });
    };
    const auto taken = [&](const std::string &name) { return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE, "Constraint already exists: " + name); };
    // Writers of the table and a change without new rows exclude each other.
    const auto save = [&] {
        const auto status = lock_table_definition(*store_, tx, table.name);
        return status.ok() ? sql_meta::save_table_meta(*store_, tx, table.name, meta) : status;
    };
    std::map<std::string, std::vector<sql::Value>> rows;
    const auto rebuild = [&](std::vector<framework::ColumnDef> columns) {
        sql_partitions::Partitioning partitions;
        auto status = sql_partitions::load(*store_, tx, table, partitions);
        if (status.ok()) status = store_->del(tx, sql_meta::stats_key(table.name));
        return status.ok() ? rebuild_table_locked(tx, table, std::move(columns), meta, std::move(rows), partitions.split()) : status;
    };
    const auto check_rows = [&](const framework::TableSchema &of, const std::string &check, const std::string &name) {
        return eval_for_rows_locked(tx, of, check, rows, [&](const std::string &, sql::Value &&value) {
            const auto *no = std::get_if<bool>(&value);
            const bool fails = no != nullptr ? !*no : value == sql::Value{std::int64_t{0}};
            return fails ? invalid("A row of " + table.name + " does not fulfil the constraint " + name) : Status::Ok();
        });
    };
    std::vector<streams::Follower> followers;
    st = streams::followers_of(*store_, tx, table.name, followers);
    if (!st.ok()) return st;
    const auto view = std::find_if(followers.begin(), followers.end(), [](const auto &follower) { return follower.view; });

    switch (alter.kind) {
    case Kind::RenameTable: break;
    case Kind::RenameColumn:
        if (alter.name.text == alter.new_name.text) return Status::Ok();
        if (place_of(alter.new_name.text) != table.columns.size()) return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE, "Column already exists: " + alter.new_name.text);
        return rename_column_locked(tx, table, alter.name.text, alter.new_name.text);
    case Kind::SetDefault: {
        sql::Value value;
        const auto &wanted = alter.type_ext.default_value->value;
        if (std::holds_alternative<std::monostate>(wanted)) {
            meta.columns[at].default_value.reset();
            return save();
        }
        st = sql_meta::normalize_logical_value(meta.columns[at], wanted, value);
        if (!st.ok()) return st;
        const auto type = table.columns[at].type;
        const bool fits = type == ColumnType::INT64 ? std::holds_alternative<std::int64_t>(value)
                          : type == ColumnType::DOUBLE ? std::holds_alternative<double>(value) || std::holds_alternative<std::int64_t>(value)
                          : type == ColumnType::BOOL ? std::holds_alternative<bool>(value) : std::holds_alternative<std::string>(value);
        if (!fits) return invalid("The DEFAULT has another type than column " + alter.name.text);
        meta.columns[at].default_value = alter.type_ext.default_value;
        return save();
    }
    case Kind::DropDefault:
        meta.columns[at].default_value.reset();
        return save();
    case Kind::SetNotNull:
    case Kind::DropNotNull: {
        const bool nullable = alter.kind == Kind::DropNotNull;
        auto columns = table.columns;
        if (columns[at].nullable == nullable) return Status::Ok();
        if (columns[at].primary_key || std::find(meta.composite_pk.begin(), meta.composite_pk.end(), alter.name.text) != meta.composite_pk.end()) {
            return invalid("A column of the PRIMARY KEY is always NOT NULL");
        }
        st = read_rows_locked(tx, table, rows);
        if (!st.ok()) return st;
        if (!nullable && std::any_of(rows.begin(), rows.end(), [&](const auto &row) { return std::holds_alternative<std::monostate>(row.second[at]); })) {
            return invalid("Column " + alter.name.text + " has a NULL");
        }
        columns[at].nullable = nullable;
        return rebuild(std::move(columns));
    }
    case Kind::SetType: {
        if (view != followers.end()) return invalid("Cannot change a column of the table that the continuous materialized view " + view->name + " follows");
        if (table.columns[at].primary_key) return invalid("Cannot change the type of the PRIMARY KEY");
        sql_partitions::Partitioning partitions;
        st = sql_partitions::load(*store_, tx, table, partitions);
        if (!st.ok()) return st;
        if (partitions.meta && partitions.column == at) return invalid("Cannot change the type of the column that the table is partitioned by");
        std::vector<framework::MvccRow> metas;
        st = store_->scan_prefix(tx, "__sys/table_meta/", &metas);
        for (const auto &row : metas) {
            sql_meta::TableExtendedMeta other;
            if (st.ok()) st = sql_meta::decode_table_meta(row.value, other);
            if (!st.ok()) return st;
            const bool own = row.key == sql_meta::table_meta_key(table.name);
            for (const auto &key : other.foreign_keys) {
                const auto uses = [&](const auto &names) { return std::find(names.begin(), names.end(), alter.name.text) != names.end(); };
                if ((own && uses(key.columns)) || (key.ref_table == table.name && uses(key.ref_columns))) return invalid("Cannot change the type of a column of a FOREIGN KEY. Drop the constraint first");
            }
        }
        st = read_rows_locked(tx, table, rows);
        if (!st.ok()) return st;
        auto &ext = meta.columns[at];
        const auto convert = [&](sql::Value &&value, sql::Value &out) {
            if (std::holds_alternative<std::monostate>(value) || alter.type_ext.logical_type == sql::LogicalType::Native) {
                out = std::move(value);
                return Status::Ok();
            }
            auto status = sql_meta::normalize_logical_value(alter.type_ext, value, out);
            // A timestamp has a date too.
            if (const auto *text = std::get_if<std::string>(&value); !status.ok() && text != nullptr && ext.logical_type != alter.type_ext.logical_type) {
                if (alter.type_ext.logical_type == sql::LogicalType::Date && ext.logical_type == sql::LogicalType::Timestamp) status = sql_meta::normalize_logical_value(alter.type_ext, text->substr(0U, 10U), out);
                if (alter.type_ext.logical_type == sql::LogicalType::Timestamp && ext.logical_type == sql::LogicalType::Date) status = sql_meta::normalize_logical_value(alter.type_ext, *text + " 00:00:00", out);
            }
            return status;
        };
        std::map<std::string, sql::Value> values;
        st = eval_for_rows_locked(tx, table, alter.using_sql, rows, [&](const std::string &id, sql::Value &&value) {
            return convert(std::move(value), values[id]);
        });
        if (!st.ok()) return Status::Error(st.code, StatusDetail::NONE, "Column " + alter.name.text + ": " + st.message);
        for (auto &[id, row] : rows) {
            row[at] = std::move(values[id]);
            if (std::holds_alternative<std::monostate>(row[at]) && !table.columns[at].nullable) return invalid("Column " + alter.name.text + " is NOT NULL, and a row has no value of the new type");
        }
        if (ext.default_value) {
            sql::Value value;
            std::vector<sql::Value> one(table.columns.size());
            one[at] = ext.default_value->value;
            st = eval_for_rows_locked(tx, table, alter.using_sql, {{std::string(), one}}, [&](const std::string &, sql::Value &&got) { return convert(std::move(got), value); });
            if (!st.ok()) return invalid("The DEFAULT of column " + alter.name.text + " has no value of the new type. Drop it first");
            ext.default_value->value = std::move(value);
        }
        ext.logical_type = alter.type_ext.logical_type;
        ext.precision = alter.type_ext.precision;
        ext.scale = alter.type_ext.scale;
        auto columns = table.columns;
        columns[at].type = alter.type.type;
        st = rebuild(columns);
        if (!st.ok()) return st;
        framework::TableSchema changed;
        st = catalog_->get_table(tx, table.name, &changed);
        if (st.ok()) st = read_rows_locked(tx, changed, rows);
        for (std::size_t i = 0; i < meta.table_checks.size() && st.ok(); ++i) if (!meta.check_name(i).starts_with(governance::refusing_prefix)) st = check_rows(changed, meta.table_checks[i], meta.check_name(i));
        for (const auto &column : meta.columns) {
            if (st.ok() && !column.check_sql.empty()) st = check_rows(changed, column.check_sql, "check_" + column.name);
        }
        return st;
    }
    case Kind::AddCheck: {
        if (!alter.quality && alter.name.text.starts_with(governance::refusing_prefix)) return invalid("This name is for a quality rule. Use CREATE QUALITY RULE");
        if (!alter.name.text.empty() && named(alter.name.text)) return taken(alter.name.text);
        meta.check_names.resize(meta.table_checks.size());
        meta.table_checks.push_back(alter.check);
        meta.check_names.push_back(alter.name.text);
        if (!alter.quality) st = read_rows_locked(tx, table, rows);
        if (st.ok() && rows.empty()) { // Shows a name that does not exist
            const std::map<std::string, std::vector<sql::Value>> none{{std::string(), std::vector<sql::Value>(table.columns.size())}};
            st = eval_for_rows_locked(tx, table, alter.check, none, [](const std::string &, sql::Value &&) { return Status::Ok(); });
        }
        if (st.ok()) st = check_rows(table, alter.check, meta.check_name(meta.table_checks.size() - 1U));
        return st.ok() ? save() : st;
    }
    case Kind::AddForeignKey: {
        if (!alter.name.text.empty() && named(alter.name.text)) return taken(alter.name.text);
        auto key = alter.key;
        framework::TableSchema parent;
        sql_meta::TableExtendedMeta parent_meta;
        st = catalog_->get_table(tx, key.ref_table, &parent);
        if (st.ok()) st = sql_meta::load_table_meta(*store_, tx, key.ref_table, parent_meta);
        if (!st.ok()) return st;
        if (key.ref_columns.empty()) key.ref_columns = parent_meta.composite_pk;
        if (key.ref_columns.empty()) {
            for (const auto &column : parent.columns) if (column.primary_key) key.ref_columns.push_back(column.name);
        }
        if (key.columns.size() != key.ref_columns.size()) return invalid("FOREIGN KEY column count mismatch referencing " + key.ref_table);
        for (std::size_t i = 0; i < key.columns.size(); ++i) {
            const auto own = place_of(key.columns[i]);
            if (own == table.columns.size()) return unknown(key.columns[i]);
            const auto other = std::find_if(parent.columns.begin(), parent.columns.end(), [&](const auto &c) { return c.name == key.ref_columns[i]; });
            if (other == parent.columns.end()) return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Unknown referenced column " + key.ref_columns[i] + " on " + key.ref_table);
            if (other->type != table.columns[own].type) return invalid("Column " + key.columns[i] + " has another type than " + key.ref_table + "." + key.ref_columns[i]);
        }
        meta.foreign_keys.push_back(std::move(key));
        st = save();
        if (st.ok()) st = read_rows_locked(tx, table, rows);
        for (auto row = rows.begin(); row != rows.end() && st.ok(); ++row) {
            st = check_foreign_keys_locked(tx, table, row->second);
            if (st.ok()) st = statement_limits.check();
        }
        return st;
    }
    case Kind::AddUnique: {
        auto name = alter.name.text;
        if (name.empty()) {
            name = table.name.substr(table.name.find('.') + 1U);
            for (const auto &column : alter.columns) name += "_" + column;
            name += "_key";
        }
        if (named(name)) return taken(name);
        for (const auto &column : alter.columns) if (place_of(column) == table.columns.size()) return unknown(column);
        sql::CreateIndex index{{name}, {table.name}, {alter.columns.front()}, true};
        for (const auto &column : alter.columns) index.columns.push_back({column});
        return stage_create_index(tx, index);
    }
    case Kind::AddPrimaryKey: {
        auto columns = table.columns;
        if (!meta.composite_pk.empty() || std::any_of(columns.begin(), columns.end(), [](const auto &column) { return column.primary_key; })) return invalid("Table " + table.name + " has a PRIMARY KEY already");
        st = read_rows_locked(tx, table, rows);
        if (!st.ok()) return st;
        for (const auto &name : alter.columns) {
            const auto place = place_of(name);
            if (place == columns.size()) return unknown(name);
            columns[place].nullable = false;
            if (std::any_of(rows.begin(), rows.end(), [&](const auto &row) { return std::holds_alternative<std::monostate>(row.second[place]); })) return invalid("Column " + name + " has a NULL");
        }
        meta.composite_pk = alter.columns;
        st = rebuild(std::move(columns));
        framework::TableSchema changed;
        if (st.ok()) st = catalog_->get_table(tx, table.name, &changed);
        bool found = false;
        std::vector<std::uint8_t> complete;
        if (st.ok()) st = store_->get(tx, sql_meta::composite_pk_marker(changed.table_id), &found, &complete);
        if (st.ok() && (!found || complete != std::vector<std::uint8_t>{sql_meta::composite_pk_complete})) st = invalid("Two rows of " + table.name + " have the same values, so they cannot be the PRIMARY KEY");
        return st;
    }
    case Kind::RenameConstraint:
    case Kind::DropConstraint: {
        const auto &name = alter.name.text;
        const bool drop = alter.kind == Kind::DropConstraint;
        if (!alter.quality && (name.starts_with(governance::refusing_prefix) || alter.new_name.text.starts_with(governance::refusing_prefix))) return invalid("This is a quality rule. Use DROP QUALITY RULE and CREATE QUALITY RULE");
        if (!drop && named(alter.new_name.text)) return taken(alter.new_name.text);
        for (std::size_t i = 0; i < meta.foreign_keys.size(); ++i) {
            if (meta.key_name(i) != name) continue;
            if (drop) meta.foreign_keys.erase(meta.foreign_keys.begin() + static_cast<std::ptrdiff_t>(i));
            else meta.foreign_keys[i].name = alter.new_name.text;
            return save();
        }
        meta.check_names.resize(meta.table_checks.size());
        for (std::size_t i = 0; i < meta.table_checks.size(); ++i) {
            if (meta.check_name(i) != name) continue;
            if (drop) meta.table_checks.erase(meta.table_checks.begin() + static_cast<std::ptrdiff_t>(i));
            if (drop) meta.check_names.erase(meta.check_names.begin() + static_cast<std::ptrdiff_t>(i));
            else meta.check_names[i] = alter.new_name.text;
            return save();
        }
        for (auto &column : meta.columns) {
            if (column.check_sql.empty() || "check_" + column.name != name) continue;
            if (!drop) { // From now on it is one of the table.
                meta.table_checks.push_back(column.check_sql);
                meta.check_names.push_back(alter.new_name.text);
            }
            column.check_sql.clear();
            return save();
        }
        const auto is_it = [&](const auto &index) { return index.name == name && index.unique; };
        if (std::any_of(table.indexes.begin(), table.indexes.end(), is_it) || std::any_of(meta.composite_indexes.begin(), meta.composite_indexes.end(), is_it)) {
            if (!drop) return invalid(name + " is a unique index, which keeps its name");
            return stage_drop_index(tx, sql::DropIndex{{name}, {table.name}});
        }
        if (name == "primary") return invalid("The PRIMARY KEY of a table stays");
        if (drop && alter.if_exists) return Status::Ok();
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Table " + table.name + " has no constraint " + name);
    }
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
    std::optional<std::uint8_t> level;
    if (lbl.label) {
        level = sql_meta::label_level(*lbl.label);
        if (!level) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The levels of labels are public, internal, confidential and secret");
    }
    if (lbl.on_role) {
        bool found = false;
        std::vector<std::uint8_t> role;
        const auto st = store_->get(tx, "__sys/auth/roles/" + lbl.table.text, &found, &role);
        if (!st.ok()) return st;
        if (!found) return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Database role does not exist");
        const auto key = std::string(sql_meta::role_levels_root) + lbl.table.text;
        return level ? store_->put(tx, key, sql_meta::encode_label(*level)) : store_->del(tx, key);
    }
    framework::TableSchema tbl;
    auto st = catalog_->get_table(tx, lbl.table.text, &tbl);
    if (!st.ok()) return st;
    const bool has_col = std::any_of(tbl.columns.begin(), tbl.columns.end(),
                                     [&](const auto &c) { return c.name == lbl.column.text; });
    if (!has_col) return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Unknown column " + lbl.column.text);
    const auto key = sql_meta::label_key(lbl.table.text, lbl.column.text);
    return level ? store_->put(tx, key, sql_meta::encode_label(*level)) : store_->del(tx, key);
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
    framework::TableSchema table;
    st = catalog_->get_table(tx, part.parent_table.text, &table);
    if (!st.ok()) return st;
    sql_partitions::Partitioning partitions;
    st = sql_partitions::load(*store_, tx, table, partitions);
    if (!st.ok()) return st;
    auto &pm = *partitions.meta;
    const auto refuse = [](std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, std::move(message)); };
    if (pm.kind != sql::PartitionKind::Range) return refuse("Explicit partitions require PARTITION BY RANGE");

    sql_meta::TableExtendedMeta meta;
    st = sql_meta::load_table_meta(*store_, tx, table.name, meta);
    if (!st.ok()) return st;
    sql_meta::RangePartitionDef added{part.name.text, {part.from_value.value}, {part.to_value.value}, pm.next_id++};
    for (auto *bound : {&added.from_val, &added.to_val}) {
        if (partitions.open(bound->value)) continue;
        if (partitions.column < meta.columns.size()) {
            sql::Value value;
            st = sql_meta::normalize_logical_value(meta.columns[partitions.column], bound->value, value);
            if (!st.ok()) return st;
            bound->value = std::move(value);
        }
        const auto type = table.columns[partitions.column].type;
        if (type == ColumnType::DOUBLE && std::holds_alternative<std::int64_t>(bound->value)) {
            bound->value = static_cast<double>(std::get<std::int64_t>(bound->value));
        }
        const bool fits = type == ColumnType::INT64    ? std::holds_alternative<std::int64_t>(bound->value)
                          : type == ColumnType::DOUBLE ? std::holds_alternative<double>(bound->value)
                          : type == ColumnType::BOOL   ? std::holds_alternative<bool>(bound->value)
                                                       : std::holds_alternative<std::string>(bound->value);
        if (!fits) return refuse("The bounds of a partition need the type of column " + pm.column);
    }
    const auto &from = added.from_val.value, &to = added.to_val.value;
    const auto below = [&](const sql::Value &low, const sql::Value &high) { // Whether something is between them
        return partitions.open(low) || partitions.open(high) || partitions.compare(low, high) < 0;
    };
    if (!below(from, to)) return refuse("A partition must start below its end");
    for (const auto &range : pm.ranges) {
        if (range.name == added.name) {
            return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE, "Partition already exists: " + added.name);
        }
        if (below(from, range.to_val.value) && below(range.from_val.value, to)) return refuse("The partition overlaps with " + range.name);
    }

    // Rows can be older than the first partition. Those that belong to this one move into it.
    std::map<std::string, std::vector<sql::Value>> rows;
    bool moves = false;
    if (pm.split) {
        TableStorageKind kind = TableStorageKind::Row;
        st = get_table_storage_kind_locked(tx, table.name, kind);
        if (!st.ok()) return st;
        const auto unplaced = sql_partitions::prefix_of(sql_partitions::no_partition);
        const auto check = [&](const std::vector<sql::Value> &cells) {
            moves = moves || (!partitions.open(cells[partitions.column]) && partitions.inside(added, cells[partitions.column]));
        };
        if (kind == TableStorageKind::Column) {
            ColumnScan scan;
            scan.partition = &unplaced;
            st = ColumnStore(*store_, *catalog_).scan(tx, table, scan, [&](const std::string &, std::vector<sql::Value> &&cells, bool &done) {
                check(cells);
                done = moves;
                return Status::Ok();
            });
        } else {
            st = sql_storage::visit_prefix(*store_, tx, "__row/" + std::to_string(table.table_id) + "/r/" + unplaced, moves,
                                           [&](framework::MvccRow &&row, bool &) -> Status {
                std::vector<sql::Value> cells;
                if (!decode_alter_row(row.value, table, cells)) {
                    return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid row in " + table.name);
                }
                check(cells);
                return Status::Ok();
            });
        }
        if (st.ok() && moves) st = read_rows_locked(tx, table, rows);
        if (!st.ok()) return st;
    }
    pm.ranges.push_back(std::move(added));
    st = store_->put(tx, key, sql_meta::encode_partition_meta(pm));
    if (st.ok()) st = lock_table_definition(*store_, tx, table.name);
    if (!st.ok() || !moves) return st;
    return rebuild_table_locked(tx, table, table.columns, std::move(meta), std::move(rows), true);
}

Status Database::stage_alter_retention(framework::MvccTransaction &tx, const sql::AlterRetention &change) {
    framework::TableSchema table;
    auto st = catalog_->get_table(tx, change.table.text, &table);
    if (!st.ok()) return st;
    sql_partitions::Partitioning partitions;
    st = sql_partitions::load(*store_, tx, table, partitions);
    if (!st.ok()) return st;
    const auto refuse = [](std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, std::move(message)); };
    if (!partitions.meta) return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Table is not partitioned: " + table.name);
    sql_meta::TableExtendedMeta meta;
    st = sql_meta::load_table_meta(*store_, tx, table.name, meta);
    if (!st.ok()) return st;
    auto &pm = *partitions.meta;
    const auto type = partitions.column < meta.columns.size() ? meta.columns[partitions.column].logical_type : sql::LogicalType::Native;
    if (pm.kind != sql::PartitionKind::Range || (type != sql::LogicalType::Date && type != sql::LogicalType::Timestamp)) {
        return refuse("RETENTION needs PARTITION BY RANGE with a column of type DATE or TIMESTAMP");
    }
    if (!pm.split) return refuse("The partitions of " + table.name + " have no storage of their own yet. Run VACUUM " + table.name + " first");
    if (!change.interval.empty()) {
        times::Interval interval;
        st = times::parse_interval(change.interval, interval);
        if (!st.ok()) return st;
        if (interval.months < 0 || interval.micros < 0 || (interval.months == 0 && interval.micros == 0)) return refuse("RETENTION must be longer than 0");
    }
    pm.retention = change.interval;
    st = lock_table_definition(*store_, tx, table.name);
    return st.ok() ? store_->put(tx, sql_meta::partition_key(table.name), sql_meta::encode_partition_meta(pm)) : st;
}

Status Database::stage_alter_copies(framework::MvccTransaction &tx, const sql::AlterCopies &change) {
    framework::TableSchema table;
    auto st = catalog_->get_table(tx, change.table.text, &table);
    if (!st.ok()) return st;
    sql_partitions::Partitioning partitions;
    st = sql_partitions::load(*store_, tx, table, partitions);
    if (!st.ok()) return st;
    if (!partitions.meta) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Only a table with partitions can be divided over servers, and " + table.name + " has none");
    if (!partitions.split()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The partitions of " + table.name + " have no storage of their own yet. Run VACUUM " + table.name + " first");
    }
    if (cluster_) {
        const auto known = cluster_->servers();
        for (const auto &name : change.copies.servers) {
            if (std::any_of(known.begin(), known.end(), [&](const auto &server) { return server.name == name; })) continue;
            return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "The cluster has no server " + name);
        }
    }
    cluster::Rule rule;
    const auto key = cluster::rule_key(table.table_id);
    bool found = false;
    std::vector<std::uint8_t> bytes;
    st = store_->get(tx, key, &found, &bytes);
    if (!st.ok()) return st;
    if (found && !cluster::decode_rule(bytes, rule)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "The rule for the copies of " + table.name + " is damaged");
    if (!change.partition) {
        rule.copies = change.copies.count;
        rule.servers = change.copies.servers;
    } else {
        std::optional<std::uint32_t> number;
        for (std::uint32_t i = 0; i < partitions.meta->hash_buckets && partitions.meta->kind == sql::PartitionKind::Hash; ++i) {
            if (sql_partitions::name_of(table.name, *partitions.meta, i) == change.partition->text) number = i;
        }
        for (const auto &range : partitions.meta->ranges) {
            if (range.name == change.partition->text) number = range.id;
        }
        if (!number) return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Partition does not exist: " + change.partition->text);
        if (change.copies.servers.empty()) rule.fixed.erase(*number);
        else rule.fixed[*number] = change.copies.servers;
    }
    TableStorageKind kind = TableStorageKind::Row;
    st = get_table_storage_kind_locked(tx, table.name, kind);
    if (st.ok() && kind == TableStorageKind::Column) st = ColumnStore(*store_, *catalog_).place_blocks(tx, table);
    if (st.ok()) st = lock_table_definition(*store_, tx, table.name);
    return st.ok() ? store_->put(tx, key, cluster::encode_rule(rule)) : st;
}

Status Database::stage_alter_partition(framework::MvccTransaction &tx, const sql::AlterPartition &change) {
    framework::TableSchema table;
    auto st = catalog_->get_table(tx, change.table.text, &table);
    if (!st.ok()) return st;
    sql_partitions::Partitioning partitions;
    st = sql_partitions::load(*store_, tx, table, partitions);
    if (!st.ok()) return st;
    const auto refuse = [](std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, std::move(message)); };
    if (!partitions.meta) return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Table is not partitioned: " + table.name);
    auto &pm = *partitions.meta;
    if (pm.kind != sql::PartitionKind::Range) return refuse("Only partitions of PARTITION BY RANGE can be removed");
    const auto found = std::find_if(pm.ranges.begin(), pm.ranges.end(), [&](const auto &range) { return range.name == change.partition.text; });
    if (found == pm.ranges.end()) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Partition does not exist: " + change.partition.text);
    }
    if (!pm.split) return refuse("The partitions of " + table.name + " have no storage of their own yet. Run VACUUM " + table.name + " first");
    st = lock_table_definition(*store_, tx, table.name);
    if (!st.ok()) return st;
    const auto part = sql_partitions::prefix_of(found->id);

    TableStorageKind kind = TableStorageKind::Row;
    st = get_table_storage_kind_locked(tx, table.name, kind);
    if (!st.ok()) return st;
    sql_meta::TableExtendedMeta meta;
    st = sql_meta::load_table_meta(*store_, tx, table.name, meta);
    if (!st.ok()) return st;
    std::unordered_set<std::string> referenced;
    st = fk_referenced_columns_locked(tx, table.name, referenced);
    if (!st.ok()) return st;
    streams::Recorder recorder(*store_, tx);
    st = recorder.open(table.name);
    if (!st.ok()) return st;
    std::map<std::string, std::vector<sql::Value>> rows; // Of the new table
    const std::vector<sql::Value> none(table.columns.size());
    const auto leaves = [&](const std::string &id, std::vector<sql::Value> &&cells) -> Status {
        if (!referenced.empty()) { // Fails when a row of another table needs it
            const auto status = enforce_parent_fk_locked(tx, table, id, cells, &none, {}, true, 0U);
            if (!status.ok()) return status;
        }
        if (!meta.composite_pk.empty() || !meta.composite_indexes.empty() || !meta.rebuild.empty()) {
            const auto status = update_composite_indexes_locked(tx, table, id, &cells, nullptr);
            if (!status.ok()) return status;
        }
        const auto recorded = recorder.add(table, &cells, nullptr);
        if (!recorded.ok() || !change.detach) return recorded;
        const auto bytes = row_bytes(cells);
        rows.emplace_hint(rows.end(), id.substr(part.size()), std::move(cells));
        return statement_limits.charge(bytes);
    };
    if (kind == TableStorageKind::Column) {
        st = ColumnStore(*store_, *catalog_).drop_partition(tx, table, part, [&](const std::string &id, std::vector<sql::Value> &&cells, bool &) {
            return leaves(id, std::move(cells));
        });
    } else {
        std::vector<sql_storage::IndexedColumn> indexes;
        st = sql_storage::load_write_indexes(*store_, tx, table, indexes);
        if (!st.ok()) return st;
        const std::string prefix = "__row/" + std::to_string(table.table_id) + "/r/";
        bool done = false;
        st = sql_storage::visit_prefix(*store_, tx, prefix + part, done, [&](framework::MvccRow &&row, bool &) -> Status {
            std::vector<sql::Value> cells;
            if (!decode_alter_row(row.value, table, cells)) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid row in " + table.name);
            }
            const auto id = row.key.substr(prefix.size());
            for (const auto &index : indexes) {
                const auto &value = cells[index.column];
                if (std::holds_alternative<std::monostate>(value)) continue;
                const auto status = store_->del(tx, framework::Catalog::encode_index_key(
                    table.table_id, index.physical_name, sql_storage::key_suffix(value), index.index.unique ? std::string_view{} : std::string_view(row.key)));
                if (!status.ok()) return status;
            }
            auto status = partitions.keyed() ? partitions.erase_key(*store_, tx, id) : Status::Ok();
            if (status.ok()) status = store_->del(tx, row.key);
            return status.ok() ? leaves(id, std::move(cells)) : status;
        });
    }
    if (!st.ok()) return st;
    st = cluster::remove_partition(*store_, tx, table.table_id, found->id);
    pm.ranges.erase(found);
    if (st.ok()) st = store_->put(tx, sql_meta::partition_key(table.name), sql_meta::encode_partition_meta(pm));
    if (!st.ok() || !change.detach) return st;

    // The new table has the same columns, rules and indexes, but nobody has rights on it yet.
    sql::CreateTable create;
    create.table = change.partition;
    create.columns = table.columns;
    create.storage_kind = kind;
    create.column_ext = meta.columns;
    create.composite_pk = meta.composite_pk;
    create.foreign_keys = meta.foreign_keys;
    create.table_checks = meta.table_checks;
    create.check_names = meta.check_names;
    create.check_names.resize(create.table_checks.size());
    for (std::size_t i = create.check_names.size(); i-- > 0U;) { // Its quality rules stay with the first table.
        if (!create.check_names[i].starts_with(governance::refusing_prefix)) continue;
        create.table_checks.erase(create.table_checks.begin() + static_cast<std::ptrdiff_t>(i));
        create.check_names.erase(create.check_names.begin() + static_cast<std::ptrdiff_t>(i));
    }
    st = require_schema(*store_, tx, create.table.text);
    if (st.ok()) st = stage_ddl(*catalog_, *store_, tx, create);
    framework::TableSchema created;
    if (st.ok()) st = catalog_->get_table(tx, create.table.text, &created);
    if (st.ok() && !create.composite_pk.empty()) st = store_->del(tx, sql_meta::composite_pk_marker(created.table_id));
    if (st.ok()) st = store_rows_locked(tx, created, rows);
    // What is secret stays so, also for those who get rights on the new table.
    std::map<std::string, std::uint8_t, std::less<>> labels;
    if (st.ok()) st = sql_meta::load_labels(*store_, tx, table.name, labels);
    for (const auto &[column, level] : labels) {
        if (st.ok()) st = store_->put(tx, sql_meta::label_key(created.name, column), sql_meta::encode_label(level));
    }
    if (st.ok()) st = ensure_composite_pk_index_locked(tx, created);
    const auto create_index = [&](const std::string &name, const std::vector<std::string> &names, bool unique,
                                  sql::IndexKind index_kind = sql::IndexKind::BTree, const std::string &language = {}) {
        sql::CreateIndex index{{name}, {created.name}, {names.front()}, unique, {}, index_kind, language};
        for (const auto &column : names) index.columns.push_back({column});
        return stage_create_index(tx, index);
    };
    for (std::size_t i = 0; i < table.indexes.size() && st.ok(); ++i) {
        st = create_index(table.indexes[i].name, table.indexes[i].column_names, table.indexes[i].unique);
    }
    for (std::size_t i = 0; i < meta.composite_indexes.size() && st.ok(); ++i) {
        const auto &index = meta.composite_indexes[i];
        st = create_index(index.name, index.columns, index.unique, index.kind, index.language);
    }
    return st;
}

Status Database::split_partitions(std::string_view table_name) {
    std::unique_lock lock(lifecycle_mu_, std::defer_lock);
    lock_alone(lock);
    if (!open_ || !store_ || !catalog_) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Database is not open");
    framework::MvccTransaction tx;
    auto status = store_->begin(&tx);
    if (!status.ok()) return status;
    framework::TableSchema table;
    status = catalog_->get_table(tx, std::string(table_name), &table);
    sql_partitions::Partitioning partitions;
    if (status.ok()) status = sql_partitions::load(*store_, tx, table, partitions);
    sql_meta::TableExtendedMeta meta;
    if (status.ok()) status = sql_meta::load_table_meta(*store_, tx, table.name, meta);
    std::map<std::string, std::vector<sql::Value>> rows;
    if (status.ok() && partitions.meta && !partitions.split() && store_->pages()) {
        auto &pm = *partitions.meta;
        pm.split = true;
        for (auto &range : pm.ranges) range.id = pm.next_id++;
        status = read_rows_locked(tx, table, rows);
        if (status.ok()) status = store_->put(tx, sql_meta::partition_key(table.name), sql_meta::encode_partition_meta(pm));
        if (status.ok()) status = rebuild_table_locked(tx, table, table.columns, std::move(meta), std::move(rows), false);
        if (status.ok()) return store_->commit(tx);
    }
    if (tx.is_active()) store_->abort(tx);
    return status;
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
    const Unnoticed unnoticed;
    st = execute_analytics_select_locked(tx, sel, res, std::numeric_limits<std::size_t>::max(), {}, true);
    if (!st.ok()) return st;

    sql_meta::StoredTableStats sts;
    sts.row_count = res.rows.size();
    sql_meta::TableExtendedMeta meta;
    st = sql_meta::load_table_meta(*store_, tx, tbl.name, meta);
    if (!st.ok()) return st;
    for (std::size_t ci = 0; ci < tbl.columns.size(); ++ci) {
        sql_statistics::Collector values(ci < meta.columns.size() ? sql::ColumnKind{meta.columns[ci].logical_type, meta.columns[ci].scale} : sql::ColumnKind{});
        for (const auto &row : res.rows) {
            values.add(row[ci]);
            st = statement_limits.check();
            if (!st.ok()) return st;
        }
        sts.columns.push_back(values.finish(tbl.columns[ci].name));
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
    if (st.ok() && views.empty()) st = store_->scan_prefix_page(tx, graphs::key_of(prefix), {}, 1U, &views);
    if (!st.ok()) return st;
    if (!views.empty() || std::any_of(tables.begin(), tables.end(), [&](const auto &table) { return table.name.starts_with(prefix); })) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "Schema " + schema.name.text + " still has tables, views or graphs");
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
    auto query = *mv.query;
    if (mv.continuous) {
        st = check_continuous_locked(tx, query);
        if (!st.ok()) return st;
        query.limit = 0; // Only its columns are needed here.
    }
    st = execute_analytics_select_locked(tx, query, res, result_budget, caller_user, caller_is_admin, &ct.column_ext);
    if (!st.ok()) return st;

    ct.table = mv.name;
    ct.storage_kind = mv.continuous ? TableStorageKind::Row : TableStorageKind::Column;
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
    st = label_copy_locked(tx, *mv.query, mv.name.text, ct.columns);
    if (!st.ok()) return st;
    sql_meta::StoredMatView smv{mv.name.text, mv.query_sql};
    st = store_->put(tx, key, sql_meta::encode_matview(smv));
    if (!st.ok() || !mv.continuous) return st;
    streams::ContinuousView view{0U, query.table.text};
    st = lock_table_definition(*store_, tx, view.table);
    if (st.ok()) st = streams::new_number(*store_, tx, view.number);
    if (st.ok()) st = store_->put(tx, std::string(streams::views_root) + mv.name.text, streams::encode(view));
    if (st.ok()) st = streams::follow(*store_, tx, view.table, {mv.name.text, true}, view.number);
    return st.ok() ? keep_view_locked(tx, mv.name.text, true) : st;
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
    std::optional<streams::ContinuousView> view;
    st = streams::find_view(*store_, tx, mv.name.text, view);
    if (!st.ok()) return st;
    if (view) return keep_view_locked(tx, mv.name.text, false);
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
