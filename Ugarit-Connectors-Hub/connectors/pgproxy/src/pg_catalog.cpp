#include "pg_catalog.hpp"

#include "pg_commands.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <regex>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace ugarit::connectors::pgproxy {

std::vector<std::string> pg_array_items(std::string_view s) {
    std::vector<std::string> out;
    if (s.empty()) return out;
    const bool braces = s.front() == '{';
    if (braces) s = s.substr(1, s.size() < 2 ? 0 : s.size() - 2);
    if (s.empty()) return out;
    std::string item;
    bool quoted = false;
    for (std::size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (c == '\\' && i + 1 < s.size()) item += s[++i];
        else if (c == '"' && braces) quoted = !quoted;
        else if (!quoted && c == (braces ? ',' : ' ')) out.push_back(std::exchange(item, {}));
        else item += c;
    }
    out.push_back(item);
    return out;
}

namespace {

constexpr std::int64_t kSystemSchema = 11;
constexpr std::int64_t kPublicSchema = 2200;
constexpr std::int64_t kInformationSchema = 13000;
constexpr std::int64_t kDatabaseOid = 16000;
constexpr std::int64_t kOwnerOid = 10;
constexpr auto kReloadAfter = std::chrono::seconds(1);

std::string lower(std::string_view s) {
    std::string out(s);
    for (char &c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

// ---------------------------------------------------------------------------
// Tables. One line for each table: name, then column:type. The type names end in
// INT, REAL or TEXT so that SQLite compares and stores the values the right way.
// ---------------------------------------------------------------------------

struct TypeInfo {
    const char *name;
    const char *sqlite;
    std::uint32_t oid;
    std::int16_t size;
};

constexpr TypeInfo kTypes[] = {
    {"bool", "BOOLINT", 16, 1},      {"char", "CHARTEXT", 18, 1},     {"name", "NAMETEXT", 19, 64},
    {"int8", "INT8", 20, 8},         {"int2", "INT2", 21, 2},         {"vec", "VECTEXT", 22, -1},
    {"int4", "INT4", 23, 4},         {"text", "TEXT", 25, -1},        {"oid", "OIDINT", 26, 4},
    {"float4", "FLOAT4REAL", 700, 4}, {"float8", "FLOAT8REAL", 701, 8}, {"int2s", "INT2STEXT", 1005, -1},
    {"texts", "TEXTSTEXT", 1009, -1}, {"oids", "OIDSTEXT", 1028, -1},  {"time", "TIMETEXT", 1184, 8},
};

constexpr const char *kCatalogTables = R"(
pg_namespace oid:oid nspname:name nspowner:oid nspacl:texts
pg_class oid:oid relname:name relnamespace:oid reltype:oid reloftype:oid relowner:oid relam:oid relfilenode:oid reltablespace:oid relpages:int4 reltuples:float4 relallvisible:int4 reltoastrelid:oid relhasindex:bool relisshared:bool relpersistence:char relkind:char relnatts:int2 relchecks:int2 relhasrules:bool relhastriggers:bool relhassubclass:bool relrowsecurity:bool relforcerowsecurity:bool relispopulated:bool relreplident:char relispartition:bool relrewrite:oid relfrozenxid:int8 relminmxid:int8 relacl:texts reloptions:texts relpartbound:text
pg_attribute attrelid:oid attname:name atttypid:oid attlen:int2 attnum:int2 attcacheoff:int4 atttypmod:int4 attndims:int2 attbyval:bool attalign:char attstorage:char attcompression:char attnotnull:bool atthasdef:bool atthasmissing:bool attidentity:char attgenerated:char attisdropped:bool attislocal:bool attinhcount:int2 attstattarget:int2 attcollation:oid attacl:texts attoptions:texts attfdwoptions:texts attmissingval:text
pg_attrdef oid:oid adrelid:oid adnum:int2 adbin:text
pg_type oid:oid typname:name typnamespace:oid typowner:oid typlen:int2 typbyval:bool typtype:char typcategory:char typispreferred:bool typisdefined:bool typdelim:char typrelid:oid typsubscript:text typelem:oid typarray:oid typinput:text typoutput:text typreceive:text typsend:text typmodin:text typmodout:text typanalyze:text typalign:char typstorage:char typnotnull:bool typbasetype:oid typtypmod:int4 typndims:int4 typcollation:oid typdefaultbin:text typdefault:text typacl:texts
pg_index indexrelid:oid indrelid:oid indnatts:int2 indnkeyatts:int2 indisunique:bool indnullsnotdistinct:bool indisprimary:bool indisexclusion:bool indimmediate:bool indisclustered:bool indisvalid:bool indcheckxmin:bool indisready:bool indislive:bool indisreplident:bool indkey:vec indcollation:vec indclass:vec indoption:vec indexprs:text indpred:text
pg_constraint oid:oid conname:name connamespace:oid contype:char condeferrable:bool condeferred:bool convalidated:bool conrelid:oid contypid:oid conindid:oid conparentid:oid confrelid:oid confupdtype:char confdeltype:char confmatchtype:char conislocal:bool coninhcount:int2 connoinherit:bool conkey:int2s confkey:int2s conpfeqop:oids conppeqop:oids conffeqop:oids confdelsetcols:int2s conexclop:oids conbin:text ugarit_definition:text
pg_proc oid:oid proname:name pronamespace:oid proowner:oid prolang:oid procost:float4 prorows:float4 provariadic:oid prosupport:text prokind:char prosecdef:bool proleakproof:bool proisstrict:bool proretset:bool provolatile:char proparallel:char pronargs:int2 pronargdefaults:int2 prorettype:oid proargtypes:vec proallargtypes:oids proargmodes:texts proargnames:texts proargdefaults:text protrftypes:oids prosrc:text probin:text prosqlbody:text proconfig:texts proacl:texts
pg_database oid:oid datname:name datdba:oid encoding:int4 datlocprovider:char datistemplate:bool datallowconn:bool dathasloginevt:bool datconnlimit:int4 datfrozenxid:int8 datminmxid:int8 dattablespace:oid datcollate:text datctype:text daticulocale:text datlocale:text daticurules:text datcollversion:text datacl:texts
pg_authid oid:oid rolname:name rolsuper:bool rolinherit:bool rolcreaterole:bool rolcreatedb:bool rolcanlogin:bool rolreplication:bool rolbypassrls:bool rolconnlimit:int4 rolpassword:text rolvaliduntil:time
pg_roles rolname:name rolsuper:bool rolinherit:bool rolcreaterole:bool rolcreatedb:bool rolcanlogin:bool rolreplication:bool rolconnlimit:int4 rolpassword:text rolvaliduntil:time rolbypassrls:bool rolconfig:texts oid:oid
pg_user usename:name usesysid:oid usecreatedb:bool usesuper:bool userepl:bool usebypassrls:bool passwd:text valuntil:time useconfig:texts
pg_shadow usename:name usesysid:oid usecreatedb:bool usesuper:bool userepl:bool usebypassrls:bool passwd:text valuntil:time useconfig:texts
pg_group groname:name grosysid:oid grolist:oids
pg_auth_members oid:oid roleid:oid member:oid grantor:oid admin_option:bool inherit_option:bool set_option:bool
pg_settings name:text setting:text unit:text category:text short_desc:text extra_desc:text context:text vartype:text source:text min_val:text max_val:text enumvals:texts boot_val:text reset_val:text sourcefile:text sourceline:int4 pending_restart:bool
pg_tablespace oid:oid spcname:name spcowner:oid spcacl:texts spcoptions:texts
pg_am oid:oid amname:name amhandler:text amtype:char
pg_language oid:oid lanname:name lanowner:oid lanispl:bool lanpltrusted:bool lanplcallfoid:oid laninline:oid lanvalidator:oid lanacl:texts
pg_collation oid:oid collname:name collnamespace:oid collowner:oid collprovider:char collisdeterministic:bool collencoding:int4 collcollate:text collctype:text colliculocale:text collicurules:text collversion:text
pg_extension oid:oid extname:name extowner:oid extnamespace:oid extrelocatable:bool extversion:text extconfig:oids extcondition:texts
pg_available_extensions name:name default_version:text installed_version:text comment:text
pg_available_extension_versions name:name version:text installed:bool superuser:bool trusted:bool relocatable:bool schema:name requires:texts comment:text
pg_views schemaname:name viewname:name viewowner:name definition:text
pg_tables schemaname:name tablename:name tableowner:name tablespace:name hasindexes:bool hasrules:bool hastriggers:bool rowsecurity:bool
pg_indexes schemaname:name tablename:name indexname:name tablespace:name indexdef:text
pg_sequences schemaname:name sequencename:name sequenceowner:name data_type:text start_value:int8 min_value:int8 max_value:int8 increment_by:int8 cycle:bool cache_size:int8 last_value:int8
pg_sequence seqrelid:oid seqtypid:oid seqstart:int8 seqincrement:int8 seqmax:int8 seqmin:int8 seqcache:int8 seqcycle:bool
pg_matviews schemaname:name matviewname:name matviewowner:name tablespace:name hasindexes:bool ispopulated:bool definition:text
pg_description objoid:oid classoid:oid objsubid:int4 description:text
pg_shdescription objoid:oid classoid:oid description:text
pg_depend classid:oid objid:oid objsubid:int4 refclassid:oid refobjid:oid refobjsubid:int4 deptype:char
pg_shdepend dbid:oid classid:oid objid:oid objsubid:int4 refclassid:oid refobjid:oid deptype:char
pg_inherits inhrelid:oid inhparent:oid inhseqno:int4 inhdetachpending:bool
pg_trigger oid:oid tgrelid:oid tgparentid:oid tgname:name tgfoid:oid tgtype:int2 tgenabled:char tgisinternal:bool tgconstrrelid:oid tgconstrindid:oid tgconstraint:oid tgdeferrable:bool tginitdeferred:bool tgnargs:int2 tgattr:vec tgargs:text tgqual:text tgoldtable:name tgnewtable:name
pg_event_trigger oid:oid evtname:name evtevent:name evtowner:oid evtfoid:oid evtenabled:char evttags:texts
pg_rewrite oid:oid rulename:name ev_class:oid ev_type:char ev_enabled:char is_instead:bool ev_qual:text ev_action:text
pg_rules schemaname:name tablename:name rulename:name definition:text
pg_policy oid:oid polname:name polrelid:oid polcmd:char polpermissive:bool polroles:oids polqual:text polwithcheck:text
pg_policies schemaname:name tablename:name policyname:name permissive:text roles:texts cmd:text qual:text with_check:text
pg_enum oid:oid enumtypid:oid enumsortorder:float4 enumlabel:name
pg_range rngtypid:oid rngsubtype:oid rngmultitypid:oid rngcollation:oid rngsubopc:oid rngcanonical:text rngsubdiff:text
pg_aggregate aggfnoid:oid aggkind:char aggnumdirectargs:int2 aggtransfn:text aggfinalfn:text aggtranstype:oid agginitval:text aggsortop:oid
pg_operator oid:oid oprname:name oprnamespace:oid oprowner:oid oprkind:char oprcanmerge:bool oprcanhash:bool oprleft:oid oprright:oid oprresult:oid oprcom:oid oprnegate:oid oprcode:text oprrest:text oprjoin:text
pg_opclass oid:oid opcmethod:oid opcname:name opcnamespace:oid opcowner:oid opcfamily:oid opcintype:oid opcdefault:bool opckeytype:oid
pg_opfamily oid:oid opfmethod:oid opfname:name opfnamespace:oid opfowner:oid
pg_cast oid:oid castsource:oid casttarget:oid castfunc:oid castcontext:char castmethod:char
pg_conversion oid:oid conname:name connamespace:oid conowner:oid conforencoding:int4 contoencoding:int4 conproc:text condefault:bool
pg_foreign_table ftrelid:oid ftserver:oid ftoptions:texts
pg_foreign_server oid:oid srvname:name srvowner:oid srvfdw:oid srvtype:text srvversion:text srvacl:texts srvoptions:texts
pg_foreign_data_wrapper oid:oid fdwname:name fdwowner:oid fdwhandler:oid fdwvalidator:oid fdwacl:texts fdwoptions:texts
pg_user_mapping oid:oid umuser:oid umserver:oid umoptions:texts
pg_user_mappings umid:oid srvid:oid srvname:name umuser:oid usename:name umoptions:texts
pg_partitioned_table partrelid:oid partstrat:char partnatts:int2 partdefid:oid partattrs:vec partclass:vec partcollation:vec partexprs:text
pg_publication oid:oid pubname:name pubowner:oid puballtables:bool pubinsert:bool pubupdate:bool pubdelete:bool pubtruncate:bool pubviaroot:bool
pg_publication_rel oid:oid prpubid:oid prrelid:oid prqual:text prattrs:vec
pg_publication_namespace oid:oid pnpubid:oid pnnspid:oid
pg_publication_tables pubname:name schemaname:name tablename:name attnames:texts rowfilter:text
pg_subscription oid:oid subdbid:oid subname:name subowner:oid subenabled:bool
pg_statistic_ext oid:oid stxrelid:oid stxname:name stxnamespace:oid stxowner:oid stxstattarget:int2 stxkeys:vec stxkind:texts stxexprs:text
pg_stats schemaname:name tablename:name attname:name inherited:bool null_frac:float4 avg_width:int4 n_distinct:float4
pg_default_acl oid:oid defaclrole:oid defaclnamespace:oid defaclobjtype:char defaclacl:texts
pg_init_privs objoid:oid classoid:oid objsubid:int4 privtype:char initprivs:texts
pg_seclabel objoid:oid classoid:oid objsubid:int4 provider:text label:text
pg_seclabels objoid:oid classoid:oid objsubid:int4 objtype:text objnamespace:oid objname:text provider:text label:text
pg_db_role_setting setdatabase:oid setrole:oid setconfig:texts
pg_ts_config oid:oid cfgname:name cfgnamespace:oid cfgowner:oid cfgparser:oid
pg_ts_dict oid:oid dictname:name dictnamespace:oid dictowner:oid dicttemplate:oid dictinitoption:text
pg_timezone_names name:text abbrev:text utc_offset:text is_dst:bool
pg_locks locktype:text database:oid relation:oid page:int4 tuple:int2 virtualxid:text transactionid:int8 classid:oid objid:oid objsubid:int2 virtualtransaction:text pid:int4 mode:text granted:bool fastpath:bool waitstart:time
pg_prepared_xacts transaction:int8 gid:text prepared:time owner:name database:name
pg_stat_activity datid:oid datname:name pid:int4 leader_pid:int4 usesysid:oid usename:name application_name:text client_addr:text client_hostname:text client_port:int4 backend_start:time xact_start:time query_start:time state_change:time wait_event_type:text wait_event:text state:text backend_xid:int8 backend_xmin:int8 query_id:int8 query:text backend_type:text
pg_stat_database datid:oid datname:name numbackends:int4 xact_commit:int8 xact_rollback:int8 blks_read:int8 blks_hit:int8 tup_returned:int8 tup_fetched:int8 tup_inserted:int8 tup_updated:int8 tup_deleted:int8 stats_reset:time
pg_stat_user_tables relid:oid schemaname:name relname:name seq_scan:int8 seq_tup_read:int8 idx_scan:int8 idx_tup_fetch:int8 n_tup_ins:int8 n_tup_upd:int8 n_tup_del:int8 n_tup_hot_upd:int8 n_live_tup:int8 n_dead_tup:int8 last_vacuum:time last_autovacuum:time last_analyze:time last_autoanalyze:time
pg_stat_all_tables relid:oid schemaname:name relname:name seq_scan:int8 seq_tup_read:int8 idx_scan:int8 idx_tup_fetch:int8 n_tup_ins:int8 n_tup_upd:int8 n_tup_del:int8 n_tup_hot_upd:int8 n_live_tup:int8 n_dead_tup:int8 last_vacuum:time last_autovacuum:time last_analyze:time last_autoanalyze:time
pg_stat_user_indexes relid:oid indexrelid:oid schemaname:name relname:name indexrelname:name idx_scan:int8 idx_tup_read:int8 idx_tup_fetch:int8
pg_stat_all_indexes relid:oid indexrelid:oid schemaname:name relname:name indexrelname:name idx_scan:int8 idx_tup_read:int8 idx_tup_fetch:int8
pg_statio_user_tables relid:oid schemaname:name relname:name heap_blks_read:int8 heap_blks_hit:int8
pg_get_keywords word:text catcode:char barelabel:bool catdesc:text baredesc:text
information_schema.schemata catalog_name:name schema_name:name schema_owner:name default_character_set_catalog:name default_character_set_schema:name default_character_set_name:name sql_path:text
information_schema.tables table_catalog:name table_schema:name table_name:name table_type:text self_referencing_column_name:name reference_generation:text user_defined_type_catalog:name user_defined_type_schema:name user_defined_type_name:name is_insertable_into:text is_typed:text commit_action:text storage_kind:text
information_schema.columns table_catalog:name table_schema:name table_name:name column_name:name ordinal_position:int4 column_default:text is_nullable:text data_type:text character_maximum_length:int4 character_octet_length:int4 numeric_precision:int4 numeric_precision_radix:int4 numeric_scale:int4 datetime_precision:int4 interval_type:text interval_precision:int4 character_set_catalog:name character_set_schema:name character_set_name:name collation_catalog:name collation_schema:name collation_name:name domain_catalog:name domain_schema:name domain_name:name udt_catalog:name udt_schema:name udt_name:name scope_catalog:name scope_schema:name scope_name:name maximum_cardinality:int4 dtd_identifier:name is_self_referencing:text is_identity:text identity_generation:text identity_start:text identity_increment:text identity_maximum:text identity_minimum:text identity_cycle:text is_generated:text generation_expression:text is_updatable:text sensitivity_label:text
information_schema.views table_catalog:name table_schema:name table_name:name view_definition:text check_option:text is_updatable:text is_insertable_into:text is_trigger_updatable:text is_trigger_deletable:text is_trigger_insertable_into:text
information_schema.table_constraints constraint_catalog:name constraint_schema:name constraint_name:name table_catalog:name table_schema:name table_name:name constraint_type:text is_deferrable:text initially_deferred:text enforced:text nulls_distinct:text
information_schema.key_column_usage constraint_catalog:name constraint_schema:name constraint_name:name table_catalog:name table_schema:name table_name:name column_name:name ordinal_position:int4 position_in_unique_constraint:int4 constraint_type:text referenced_table_name:name referenced_column_name:name delete_rule:text
information_schema.constraint_column_usage table_catalog:name table_schema:name table_name:name column_name:name constraint_catalog:name constraint_schema:name constraint_name:name
information_schema.referential_constraints constraint_catalog:name constraint_schema:name constraint_name:name unique_constraint_catalog:name unique_constraint_schema:name unique_constraint_name:name match_option:text update_rule:text delete_rule:text
information_schema.check_constraints constraint_catalog:name constraint_schema:name constraint_name:name check_clause:text
information_schema.routines specific_catalog:name specific_schema:name specific_name:name routine_catalog:name routine_schema:name routine_name:name routine_type:text data_type:text type_udt_catalog:name type_udt_schema:name type_udt_name:name routine_body:text routine_definition:text external_name:text external_language:text is_deterministic:text sql_data_access:text security_type:text
information_schema.parameters specific_catalog:name specific_schema:name specific_name:name ordinal_position:int4 parameter_mode:text parameter_name:name data_type:text udt_name:name parameter_default:text
information_schema.triggers trigger_catalog:name trigger_schema:name trigger_name:name event_manipulation:text event_object_catalog:name event_object_schema:name event_object_table:name action_order:int4 action_condition:text action_statement:text action_orientation:text action_timing:text action_reference_old_table:name action_reference_new_table:name action_reference_old_row:name action_reference_new_row:name created:time
information_schema.sequences sequence_catalog:name sequence_schema:name sequence_name:name data_type:text numeric_precision:int4 numeric_precision_radix:int4 numeric_scale:int4 start_value:text minimum_value:text maximum_value:text increment:text cycle_option:text current_value:int8 increment_by:int8
)";

struct Column {
    std::string name;
    const TypeInfo *type;
};

const TypeInfo &type_by_name(std::string_view name) {
    for (const TypeInfo &t : kTypes)
        if (name == t.name) return t;
    return kTypes[7];
}

// "pg_catalog.pg_class" or "information_schema.tables" with the columns.
const std::map<std::string, std::vector<Column>> &catalog_tables() {
    static const auto tables = [] {
        std::map<std::string, std::vector<Column>> out;
        std::string_view all = kCatalogTables;
        while (!all.empty()) {
            const std::size_t end = all.find('\n');
            std::string_view line = all.substr(0, end);
            all.remove_prefix(end == std::string_view::npos ? all.size() : end + 1);
            std::vector<Column> *columns = nullptr;
            while (!line.empty()) {
                const std::size_t space = line.find(' ');
                const std::string word(line.substr(0, space));
                line.remove_prefix(space == std::string_view::npos ? line.size() : space + 1);
                if (columns == nullptr) {
                    columns = &out[word.find('.') == std::string::npos ? "pg_catalog." + word : word];
                } else {
                    const std::size_t colon = word.find(':');
                    columns->push_back({word.substr(0, colon), &type_by_name(word.substr(colon + 1))});
                }
            }
        }
        return out;
    }();
    return tables;
}

constexpr std::array<std::pair<const char *, const char *>, 32> kSettings{{
    {"application_name", ""},
    {"bytea_output", "hex"},
    {"client_encoding", "UTF8"},
    {"client_min_messages", "notice"},
    {"datestyle", "ISO, MDY"},
    {"default_table_access_method", "heap"},
    {"default_tablespace", ""},
    {"default_transaction_isolation", "repeatable read"},
    {"default_transaction_read_only", "off"},
    {"extra_float_digits", "3"},
    {"idle_in_transaction_session_timeout", "0"},
    {"in_hot_standby", "off"},
    {"integer_datetimes", "on"},
    {"intervalstyle", "postgres"},
    {"is_superuser", "off"},
    {"lc_collate", "C.UTF-8"},
    {"lc_ctype", "C.UTF-8"},
    {"lc_messages", "C.UTF-8"},
    {"lock_timeout", "0"},
    {"max_connections", "32"},
    {"max_identifier_length", "63"},
    {"max_index_keys", "32"},
    {"row_security", "on"},
    {"search_path", "public"},
    {"server_encoding", "UTF8"},
    {"server_version", "16.0 (Ugarit-DBMS v1.0.0)"},
    {"server_version_num", "160000"},
    {"standard_conforming_strings", "on"},
    {"statement_timeout", "0"},
    {"timezone", "UTC"},
    {"transaction_isolation", "repeatable read"},
    {"transaction_read_only", "off"},
}};

// ---------------------------------------------------------------------------
// Data types of the server as PostgreSQL types.
// ---------------------------------------------------------------------------

struct PgType {
    std::int64_t oid;
    const char *name;
    const char *sql_name;
    int size;
    char category;
    std::int64_t array;
};

constexpr PgType kPgTypes[] = {
    {16, "bool", "boolean", 1, 'B', 1000},
    {17, "bytea", "bytea", -1, 'U', 1001},
    {18, "char", "\"char\"", 1, 'Z', 1002},
    {19, "name", "name", 64, 'S', 1003},
    {20, "int8", "bigint", 8, 'N', 1016},
    {21, "int2", "smallint", 2, 'N', 1005},
    {23, "int4", "integer", 4, 'N', 1007},
    {24, "regproc", "regproc", 4, 'N', 1008},
    {25, "text", "text", -1, 'S', 1009},
    {26, "oid", "oid", 4, 'N', 1028},
    {114, "json", "json", -1, 'U', 199},
    {700, "float4", "real", 4, 'N', 1021},
    {701, "float8", "double precision", 8, 'N', 1022},
    {705, "unknown", "unknown", -2, 'X', 0},
    {1042, "bpchar", "character", -1, 'S', 1014},
    {1043, "varchar", "character varying", -1, 'S', 1015},
    {1082, "date", "date", 4, 'D', 1182},
    {1083, "time", "time without time zone", 8, 'D', 1183},
    {1114, "timestamp", "timestamp without time zone", 8, 'D', 1115},
    {1184, "timestamptz", "timestamp with time zone", 8, 'D', 1185},
    {1186, "interval", "interval", 16, 'T', 1187},
    {1700, "numeric", "numeric", -1, 'N', 1231},
    {2205, "regclass", "regclass", 4, 'N', 2210},
    {2249, "record", "record", -1, 'P', 2287},
    {2278, "void", "void", 4, 'P', 0},
    {2950, "uuid", "uuid", 16, 'U', 2951},
    {3802, "jsonb", "jsonb", -1, 'U', 3807},
};

const PgType *pg_type(std::int64_t oid) {
    for (const PgType &t : kPgTypes)
        if (t.oid == oid) return &t;
    return nullptr;
}

struct ColumnType {
    const PgType *type;
    std::int64_t mod = -1;
    int precision = 0;
    int scale = 0;
    int length = 0;
};

// DECIMAL(10,2) becomes numeric with its size, and so on.
ColumnType column_type(std::string_view server_type) {
    const std::string t = lower(server_type);
    int a = 0;
    int b = 0;
    if (const std::size_t p = t.find('('); p != std::string::npos) std::sscanf(t.c_str() + p, "(%d,%d", &a, &b);
    ColumnType out{pg_type(25)};
    const auto starts = [&](const char *s) { return t.rfind(s, 0) == 0; };
    if (starts("bigint") || starts("int8") || starts("int64")) out.type = pg_type(20);
    else if (starts("smallint") || starts("tinyint")) out.type = pg_type(21);
    else if (starts("interval")) out.type = pg_type(1186);
    else if (starts("int")) out.type = pg_type(23);
    else if (starts("double") || starts("float")) out.type = pg_type(701);
    else if (starts("real")) out.type = pg_type(700);
    else if (starts("bool")) out.type = pg_type(16);
    else if (starts("blob") || starts("varbinary") || starts("bytea")) out.type = pg_type(17);
    else if (starts("timestamp")) out.type = pg_type(1114);
    else if (starts("date")) out.type = pg_type(1082);
    else if (starts("time")) out.type = pg_type(1083);
    else if (starts("json")) out.type = pg_type(114);
    else if (starts("uuid")) out.type = pg_type(2950);
    else if (starts("decimal") || starts("numeric")) {
        out.type = pg_type(1700);
        if (a > 0) {
            out.precision = a;
            out.scale = b;
            out.mod = ((static_cast<std::int64_t>(a) << 16) | b) + 4;
        }
    } else if (starts("varchar") || starts("nvarchar") || starts("char")) {
        out.type = pg_type(starts("char") ? 1042 : 1043);
        if (a > 0) {
            out.length = a;
            out.mod = a + 4;
        }
    }
    return out;
}

std::string format_type(std::int64_t oid, std::int64_t mod) {
    const PgType *t = pg_type(oid);
    if (t == nullptr) {
        for (const PgType &e : kPgTypes)
            if (e.array == oid && oid != 0) return std::string(e.sql_name) + "[]";
        return "???";
    }
    std::string name = t->sql_name;
    if (mod < 4) return name;
    if (oid == 1700) return name + "(" + std::to_string(((mod - 4) >> 16) & 0xFFFF) + "," + std::to_string((mod - 4) & 0xFFFF) + ")";
    if (oid == 1042 || oid == 1043) return name + "(" + std::to_string(mod - 4) + ")";
    return name;
}

// The number of an object stays the same as long as its name does.
// The server gives the tables of a schema as "sales.orders", and those of public without a schema.
std::string schema_of(const std::string &name) {
    const std::size_t dot = name.find('.');
    return dot == std::string::npos ? "public" : name.substr(0, dot);
}
std::string base_of(const std::string &name) {
    const std::size_t dot = name.find('.');
    return dot == std::string::npos ? name : name.substr(dot + 1);
}

class Oids {
public:
    std::int64_t get(const std::string &kind, const std::string &name) {
        const std::string key = kind + ":" + name;
        if (const auto it = known_.find(key); it != known_.end()) return it->second;
        std::uint32_t h = 2166136261U;
        for (const char c : key) h = (h ^ static_cast<unsigned char>(c)) * 16777619U;
        std::int64_t oid = 16384 + static_cast<std::int64_t>(h & 0x3FFFFFFFU);
        while (!used_.insert(oid).second) ++oid;
        return known_[key] = oid;
    }

private:
    std::unordered_map<std::string, std::int64_t> known_;
    std::unordered_set<std::int64_t> used_;
};

std::string ident(const std::string &name) {
    const bool plain = !name.empty() && !std::isdigit(static_cast<unsigned char>(name[0])) &&
                       std::all_of(name.begin(), name.end(), [](unsigned char c) { return std::islower(c) || std::isdigit(c) || c == '_'; });
    if (plain) return name;
    std::string out = "\"";
    for (const char c : name) out += c == '"' ? "\"\"" : std::string(1, c);
    return out + "\"";
}
std::string full_ident(const std::string &name) { return (schema_of(name) == "public" ? "" : ident(schema_of(name)) + ".") + ident(base_of(name)); }

std::string quote(std::string_view text) {
    std::string out = "'";
    for (const char c : text) {
        if (c == '\'') out += '\'';
        out += c;
    }
    return out + "'";
}

std::string array_text(const std::vector<std::string> &items) {
    std::string out = "{";
    for (const std::string &item : items) {
        if (out.size() > 1) out += ',';
        const bool plain = !item.empty() && lower(item) != "null" && item.find_first_of("{},\"\\ \t\n") == std::string::npos;
        if (plain) {
            out += item;
            continue;
        }
        out += '"';
        for (const char c : item) {
            if (c == '"' || c == '\\') out += '\\';
            out += c;
        }
        out += '"';
    }
    return out + "}";
}

// ---------------------------------------------------------------------------
// Translation of the SQL of PostgreSQL to that of SQLite.
// ---------------------------------------------------------------------------

enum class Kind { word, quoted, text, number, symbol };

struct Token {
    Kind kind;
    std::string s;   // as written; a text has its value here
    std::string low; // in lower case, for words and symbols
};

using Tokens = std::vector<Token>;

Token symbol(std::string s) { return {Kind::symbol, s, s}; }
Token word(std::string s) { return {Kind::word, s, lower(s)}; }

Tokens tokenize(std::string_view q) {
    Tokens out;
    std::size_t i = 0;
    const auto at = [&](std::size_t k) { return k < q.size() ? q[k] : '\0'; };
    while (i < q.size()) {
        const auto c = static_cast<unsigned char>(q[i]);
        if (std::isspace(c)) {
            ++i;
        } else if (c == '-' && at(i + 1) == '-') {
            while (i < q.size() && q[i] != '\n') ++i;
        } else if (c == '/' && at(i + 1) == '*') {
            const std::size_t end = q.find("*/", i + 2);
            i = end == std::string_view::npos ? q.size() : end + 2;
        } else if (c == '\'' || ((c == 'e' || c == 'E') && at(i + 1) == '\'')) {
            const bool escapes = c != '\'';
            i += escapes ? 2 : 1;
            std::string s;
            while (i < q.size()) {
                if (q[i] == '\'' && at(i + 1) == '\'') {
                    s += '\'';
                    i += 2;
                } else if (q[i] == '\'') {
                    ++i;
                    break;
                } else if (escapes && q[i] == '\\' && i + 1 < q.size()) {
                    const char e = q[i + 1];
                    s += e == 'n' ? '\n' : e == 't' ? '\t' : e == 'r' ? '\r' : e;
                    i += 2;
                } else {
                    s += q[i++];
                }
            }
            out.push_back({Kind::text, s, {}});
        } else if (c == '"') {
            std::size_t j = i + 1;
            while (j < q.size() && (q[j] != '"' || at(j + 1) == '"')) j += q[j] == '"' ? 2 : 1;
            j = std::min(j + 1, q.size());
            const std::string inner(q.substr(i + 1, j - i - 2));
            const bool system = inner.rfind("pg_", 0) == 0 || inner == "information_schema" ||
                                (out.size() > 1 && out.back().low == "." && out[out.size() - 2].low == "information_schema");
            // The system names mean the same with and without quotes.
            if (system && std::all_of(inner.begin(), inner.end(), [](unsigned char x) { return std::islower(x) || std::isdigit(x) || x == '_'; }))
                out.push_back(word(inner));
            else
                out.push_back({Kind::quoted, std::string(q.substr(i, j - i)), {}});
            i = j;
        } else if (std::isalpha(c) || c == '_' || c >= 0x80) {
            std::size_t j = i;
            while (j < q.size() && (std::isalnum(static_cast<unsigned char>(q[j])) || q[j] == '_' || q[j] == '$' || static_cast<unsigned char>(q[j]) >= 0x80)) ++j;
            out.push_back(word(std::string(q.substr(i, j - i))));
            i = j;
        } else if (std::isdigit(c)) {
            std::size_t j = i;
            while (j < q.size() && (std::isalnum(static_cast<unsigned char>(q[j])) || q[j] == '.')) ++j;
            out.push_back({Kind::number, std::string(q.substr(i, j - i)), {}});
            i = j;
        } else {
            std::size_t n = 1;
            for (const char *op : {"!~~*", "!~~", "!~*", "~~*", "->>", "!~", "~~", "~*", "::", "||", "<=", ">=", "<>", "!=", "->", ">>", "<<"}) {
                if (q.substr(i).rfind(op, 0) == 0) {
                    n = std::string_view(op).size();
                    break;
                }
            }
            out.push_back(symbol(std::string(q.substr(i, n))));
            i += n;
        }
    }
    while (!out.empty() && out.back().low == ";") out.pop_back();
    return out;
}

bool is(const Tokens &t, std::size_t i, std::string_view s) { return i < t.size() && t[i].low == s; }

bool is_name(const Token &t) { return t.kind == Kind::word || t.kind == Kind::quoted; }

bool reserved(const Token &t) {
    static const std::unordered_set<std::string> words{"select", "from", "where", "and", "or", "not", "in", "is", "like", "as", "on", "case", "when",
                                                       "then", "else", "end", "by", "having", "union", "all", "distinct", "between", "exists", "values",
                                                       "join", "left", "inner", "limit", "offset", "any", "regexp", "with"};
    return t.kind == Kind::word && words.count(t.low) != 0;
}

// The translation needs brackets that match, and not too many inside each other.
bool balanced(const Tokens &t) {
    std::string open;
    for (const Token &tok : t) {
        if (tok.low == "(" || tok.low == "[") open += tok.low;
        else if (tok.low == ")" || tok.low == "]") {
            if (open.empty() || (open.back() == '(') != (tok.low == ")")) return false;
            open.pop_back();
        }
        if (open.size() > 100) return false;
    }
    return open.empty();
}

// The position of the bracket that closes the one at i.
std::size_t closing(const Tokens &t, std::size_t i) {
    int depth = 0;
    for (; i < t.size(); ++i) {
        if (t[i].low == "(" || t[i].low == "[") ++depth;
        else if ((t[i].low == ")" || t[i].low == "]") && --depth == 0) return i;
    }
    return t.size();
}

// Where the operand that ends at the end of t starts.
std::size_t operand(const Tokens &t) {
    std::size_t i = t.size();
    if (i == 0) return 0;
    --i;
    if (t[i].low == ")") {
        int depth = 0;
        for (;; --i) {
            if (t[i].low == ")") ++depth;
            else if (t[i].low == "(" && --depth == 0) break;
            if (i == 0) return 0;
        }
        if (i == 0 || !is_name(t[i - 1]) || reserved(t[i - 1])) return i;
        --i;
    }
    while (i >= 2 && t[i - 1].low == "." && is_name(t[i - 2])) i -= 2;
    return i;
}

void wrap(Tokens &out, std::size_t from, const std::string &function, const Tokens &rest) {
    out.insert(out.begin() + static_cast<std::ptrdiff_t>(from), {word(function), symbol("(")});
    out.insert(out.end(), rest.begin(), rest.end());
    out.push_back(symbol(")"));
}

Tokens part(const Tokens &t, std::size_t from, std::size_t to) {
    return {t.begin() + static_cast<std::ptrdiff_t>(from), t.begin() + static_cast<std::ptrdiff_t>(std::max(from, to))};
}

void append(Tokens &out, const Tokens &more) { out.insert(out.end(), more.begin(), more.end()); }

struct Names {
    std::string user;
    std::string db;
};

Tokens rewrite(Tokens t, const Names &names);

// Reads a type after :: or AS and moves i behind it.
std::string read_type(const Tokens &t, std::size_t &i) {
    while (i + 1 < t.size() && is_name(t[i]) && t[i + 1].low == ".") i += 2;
    std::string type;
    if (i < t.size() && is_name(t[i])) {
        type = t[i].low;
        ++i;
        if (type == "double" && is(t, i, "precision")) ++i;
        else if (type == "character" && is(t, i, "varying")) ++i;
        else if ((type == "timestamp" || type == "time") && (is(t, i, "with") || is(t, i, "without"))) i += 3;
    }
    if (is(t, i, "(")) i = closing(t, i) + 1;
    while (is(t, i, "[")) {
        i = closing(t, i) + 1;
        type += "[]";
    }
    return type;
}

void cast(Tokens &out, const std::string &type) {
    const std::size_t from = operand(out);
    const bool literal = !out.empty() && out.back().kind == Kind::text;
    if (type == "regclass" || type == "regtype" || type == "regnamespace" || type == "regproc" || type == "regrole") {
        wrap(out, from, literal ? "ug_oid" : "ug_name", {symbol(","), {Kind::text, type, {}}});
        return;
    }
    static const std::unordered_set<std::string> integers{"int", "int2", "int4", "int8", "integer", "bigint", "smallint", "oid"};
    static const std::unordered_set<std::string> reals{"numeric", "float", "float4", "float8", "real", "double", "decimal"};
    static const std::unordered_set<std::string> texts{"text", "varchar", "character", "name"};
    if (texts.count(type) && from < out.size() && out[from].low == "ug_oid") wrap(out, from, "ug_name", {symbol(","), {Kind::text, "regclass", {}}});
    const char *target = integers.count(type) ? "INTEGER" : reals.count(type) ? "REAL" : texts.count(type) ? "TEXT" : nullptr;
    if (target != nullptr) wrap(out, from, "CAST", {word("AS"), word(target)});
}

// x = ANY (list) and x <> ALL (list)
void in_list(Tokens &out, const Tokens &list, bool negated, const Names &names) {
    out.pop_back(); // the operator
    if (is(list, 0, "array") && is(list, 1, "[")) {
        if (negated) out.push_back(word("NOT"));
        append(out, {word("IN"), symbol("(")});
        append(out, rewrite(part(list, 2, closing(list, 1)), names));
        out.push_back(symbol(")"));
    } else if (is(list, 0, "select")) {
        if (negated) out.push_back(word("NOT"));
        append(out, {word("IN"), symbol("(")});
        append(out, rewrite(list, names));
        out.push_back(symbol(")"));
    } else {
        Tokens rest{symbol(",")};
        append(rest, rewrite(list, names));
        wrap(out, operand(out), negated ? "ug_not_in" : "ug_in", rest);
    }
}

// ARRAY(SELECT a FROM … ORDER BY b) becomes (SELECT array_agg(a ORDER BY b) FROM …).
Tokens array_query(const Tokens &t) {
    std::size_t from = t.size();
    std::size_t order = t.size();
    int depth = 0;
    for (std::size_t i = 0; i < t.size(); ++i) {
        if (t[i].low == "(" || t[i].low == "[") ++depth;
        else if (t[i].low == ")" || t[i].low == "]") --depth;
        else if (depth == 0 && from == t.size() && t[i].low == "from") from = i;
        else if (depth == 0 && t[i].low == "order" && is(t, i + 1, "by")) order = i;
    }
    Tokens out{symbol("("), word("SELECT"), word("array_agg"), symbol("(")};
    append(out, part(t, 1, std::min(from, order)));
    append(out, part(t, order, t.size()));
    out.push_back(symbol(")"));
    append(out, part(t, from, std::max(from, order)));
    out.push_back(symbol(")"));
    return out;
}

// The end of the FROM clause that starts at i, where another table can be added.
std::size_t end_of_from(const Tokens &t, std::size_t i) {
    int depth = 0;
    for (++i; i < t.size(); ++i) {
        const std::string &s = t[i].low;
        if (s == "(" || s == "[") ++depth;
        else if ((s == ")" || s == "]") && --depth < 0) return i;
        else if (depth == 0 && (s == "where" || s == "group" || s == "having" || s == "order" || s == "union" || s == "limit")) return i;
    }
    return i;
}

// True when a column of a SELECT starts at i.
bool selected(const Tokens &t, std::size_t i) {
    if (i == 0 || (t[i - 1].low != "select" && t[i - 1].low != ",")) return false;
    int depth = 0;
    while (i-- > 0) {
        const std::string &s = t[i].low;
        if (s == ")" || s == "]") ++depth;
        else if ((s == "(" || s == "[") && --depth < 0) return false;
        else if (depth == 0 && s == "select") return true;
        else if (depth == 0 && (s == "from" || s == "by")) return false;
    }
    return false;
}

// unnest(list) in the columns of a SELECT gives a row for each item, and
// _pg_expandarray(list) a row (x, n) with the item and its number. Here
// the items come from json_each in the FROM clause.
void expand_arrays(Tokens &t) {
    for (std::size_t i = 0; i < t.size(); ++i) {
        const std::size_t begin = i >= 2 && t[i - 1].low == "." ? i - 2 : i;
        const bool items = t[i].low == "unnest" && selected(t, begin);
        if ((t[i].low != "_pg_expandarray" && !items) || !is(t, i + 1, "(")) continue;
        const std::size_t end = closing(t, i + 1);
        const Tokens list = part(t, i + 2, end);
        const auto same = [&](std::size_t k) {
            return k + list.size() <= t.size() && std::equal(list.begin(), list.end(), t.begin() + static_cast<std::ptrdiff_t>(k), [](const Token &a, const Token &b) { return a.s == b.s; });
        };
        // The same list again is the same set of rows.
        bool known = false;
        for (std::size_t k = 0; k < t.size(); ++k) known = known || (t[k].low == "ug_json" && same(k + 2));
        int depth = 0;
        std::size_t from = end + 1;
        for (; from < t.size() && (depth > 0 || t[from].low != "from"); ++from) {
            if (t[from].low == "(") ++depth;
            else if (t[from].low == ")" && --depth < 0 && items) break; // a SELECT without FROM
        }
        const bool has_from = is(t, from, "from");
        if (!known) {
            Tokens more{has_from ? symbol(",") : word("FROM"), word("json_each"), symbol("("), word("ug_json"), symbol("(")};
            append(more, list);
            append(more, {symbol(")"), symbol(")"), word("AS"), word("ug_items")});
            t.insert(t.begin() + static_cast<std::ptrdiff_t>(has_from ? end_of_from(t, from) : std::min(from, t.size())), more.begin(), more.end());
        }
        const Tokens row = tokenize(items ? "ug_items.value" : "ug_row(ug_items.value, ug_items.key + 1)");
        t.erase(t.begin() + static_cast<std::ptrdiff_t>(begin), t.begin() + static_cast<std::ptrdiff_t>(end + 1));
        t.insert(t.begin() + static_cast<std::ptrdiff_t>(begin), row.begin(), row.end());
        i = begin;
    }
    // (row).x and (row).n
    for (std::size_t i = 0; i < t.size(); ++i) {
        if (t[i].low != "(" || (i > 0 && is_name(t[i - 1]) && !reserved(t[i - 1]))) continue;
        const std::size_t end = closing(t, i);
        if (!is(t, end + 1, ".") || (!is(t, end + 2, "x") && !is(t, end + 2, "n"))) continue;
        t[end + 1] = t[end + 2].low == "x" ? Token{Kind::number, "1", {}} : Token{Kind::number, "2", {}};
        t[end] = symbol(",");
        t[end + 2] = symbol(")");
        t.insert(t.begin() + static_cast<std::ptrdiff_t>(i), word("ug_field"));
    }
}

// True inside the names of AS s(a, b), which are the columns of another function.
bool in_column_list(const Tokens &t, std::size_t i) {
    while (i > 0 && (is_name(t[i]) || t[i].low == ",")) --i;
    return i >= 2 && t[i].low == "(" && is_name(t[i - 1]) && (t[i - 2].low == "as" || t[i - 2].low == ")" || t[i - 2].low == "ordinality");
}

// FROM generate_series(1, 3) AS s(n) and FROM unnest(list) AS u(v) become json_each, whose
// columns are key and value.
void table_functions(Tokens &t) {
    for (std::size_t i = 1; i < t.size(); ++i) {
        const bool series = t[i].low == "generate_series";
        if ((!series && t[i].low != "unnest") || !is(t, i + 1, "(")) continue;
        std::size_t begin = i;
        if (begin >= 2 && t[begin - 1].low == ".") begin -= 2;
        if (begin == 0 || (t[begin - 1].low != "from" && t[begin - 1].low != "join" && t[begin - 1].low != "," && t[begin - 1].low != "lateral") || selected(t, begin)) continue;
        const std::size_t end = closing(t, i + 1);
        std::size_t k = end + 1;
        if (is(t, k, "with") && is(t, k + 1, "ordinality")) k += 2;
        if (is(t, k, "as")) ++k;
        std::string alias = series ? "generate_series" : "unnest";
        if (k < t.size() && t[k].kind == Kind::word && !reserved(t[k])) alias = t[k++].low;
        std::vector<std::string> cols{alias};
        if (is(t, k, "(")) {
            const std::size_t last = closing(t, k);
            cols.clear();
            for (++k; k < last; ++k)
                if (is_name(t[k])) cols.push_back(t[k].low);
            ++k;
        }
        Tokens source{word("json_each"), symbol("("), word(series ? "ug_series" : "ug_json"), symbol("(")};
        append(source, part(t, i + 2, end));
        append(source, {symbol(")"), symbol(")"), word("AS"), word(alias)});
        const auto replace = [&](Tokens part_of) {
            Tokens out;
            for (std::size_t p = 0; p < part_of.size(); ++p) {
                const Token &tok = part_of[p];
                const bool qualified = p >= 2 && part_of[p - 1].low == "." && part_of[p - 2].low == alias;
                const bool free = (p == 0 || (part_of[p - 1].low != "." && part_of[p - 1].low != "as")) && !is(part_of, p + 1, ".") && !is(part_of, p + 1, "(");
                const auto col = std::find(cols.begin(), cols.end(), tok.low);
                if (tok.kind != Kind::word || col == cols.end() || (!qualified && !free) || in_column_list(part_of, p)) {
                    out.push_back(tok);
                    continue;
                }
                if (qualified) out.resize(out.size() - 2);
                if (col == cols.begin()) append(out, {word(alias), symbol("."), word("value")});
                else append(out, {symbol("("), word(alias), symbol("."), word("key"), symbol("+"), {Kind::number, "1", {}}, symbol(")")});
                // A column of the SELECT keeps its name.
                const std::size_t first = qualified ? p - 2 : p;
                if (selected(part_of, first) && (p + 1 == part_of.size() || is(part_of, p + 1, ",") || is(part_of, p + 1, "from")))
                    append(out, {word("AS"), word(tok.s)});
            }
            return out;
        };
        Tokens out = replace(part(t, 0, begin));
        append(out, source);
        i = out.size();
        append(out, replace(part(t, k, t.size())));
        t = std::move(out);
    }
}

Tokens rewrite(Tokens t, const Names &names) {
    Tokens out;
    std::vector<bool> limited{false};
    for (std::size_t i = 0; i < t.size(); ++i) {
        const Token tok = t[i];
        const std::string &s = tok.low;
        const std::string before = out.empty() ? std::string() : out.back().low;
        if (tok.kind == Kind::word) {
            if (s == "pg_catalog" && is(t, i + 1, ".") && is(t, i + 3, "(")) {
                // A function. After FROM without arguments it is one of the tables.
                if ((before == "from" || before == "join") && is(t, i + 4, ")")) {
                    append(out, part(t, i, i + 3));
                    i += 4;
                } else {
                    ++i;
                }
                continue;
            }
            if (s == "collate") { // the only collation is the one of UTF-8
                ++i;
                while (is(t, i + 1, ".")) i += 2;
                continue;
            }
            if (s == "operator" && is(t, i + 1, "(") && !is(t, i + 2, ")")) {
                const std::size_t end = closing(t, i + 1);
                t[end] = t[end - 1];
                i = end - 1;
                continue;
            }
            if (s == "lateral") continue;
            if (s == "trim" && is(t, i + 1, "(") && (is(t, i + 2, "both") || is(t, i + 2, "leading") || is(t, i + 2, "trailing"))) {
                const std::size_t end = closing(t, i + 1);
                std::size_t from = i + 3;
                while (from < end && t[from].low != "from") ++from;
                append(out, {word(is(t, i + 2, "both") ? "trim" : is(t, i + 2, "leading") ? "ltrim" : "rtrim"), symbol("(")});
                append(out, rewrite(part(t, from + 1, end), names));
                if (from > i + 3) {
                    out.push_back(symbol(","));
                    append(out, rewrite(part(t, i + 3, from), names));
                }
                out.push_back(symbol(")"));
                i = end;
                continue;
            }
            if (s == "ilike") {
                out.push_back(word("LIKE"));
                continue;
            }
            if (s == "limit") limited.back() = true;
            if (s == "offset" && !limited.back()) append(out, {word("LIMIT"), symbol("-"), {Kind::number, "1", {}}});
            if (s == "cast" && is(t, i + 1, "(")) {
                const std::size_t end = closing(t, i + 1);
                std::size_t as = end;
                int depth = 0;
                for (std::size_t k = i + 2; k < end; ++k) {
                    if (t[k].low == "(") ++depth;
                    else if (t[k].low == ")") --depth;
                    else if (depth == 0 && t[k].low == "as") as = k;
                }
                Tokens value = rewrite(part(t, i + 2, as), names);
                if (value.size() == 1) {
                    append(out, value);
                } else {
                    out.push_back(symbol("("));
                    append(out, value);
                    out.push_back(symbol(")"));
                }
                std::size_t k = as + 1;
                cast(out, read_type(t, k));
                i = end;
                continue;
            }
            if ((s == "any" || s == "some" || s == "all") && is(t, i + 1, "(") && (before == "=" || before == "<>" || before == "!=")) {
                const std::size_t end = closing(t, i + 1);
                in_list(out, part(t, i + 2, end), s == "all", names);
                i = end;
                continue;
            }
            if (s == "array" && is(t, i + 1, "[")) {
                const std::size_t end = closing(t, i + 1);
                append(out, {word("ug_array"), symbol("(")});
                append(out, rewrite(part(t, i + 2, end), names));
                out.push_back(symbol(")"));
                i = end;
                continue;
            }
            if (s == "array" && is(t, i + 1, "(")) {
                const std::size_t end = closing(t, i + 1);
                append(out, rewrite(array_query(part(t, i + 2, end)), names));
                i = end;
                continue;
            }
            if (before != "." && before != "as" && !is(t, i + 1, "(") && !is(t, i + 1, ".")) {
                if (s == "current_schema") {
                    append(out, {word(s), symbol("("), symbol(")")});
                    if (before == "select" || before == ",") append(out, {word("AS"), word(s)});
                    continue;
                }
                const char *value = s == "current_user" || s == "session_user" || s == "current_role" ? names.user.c_str()
                                    : s == "current_catalog"                                         ? names.db.c_str()
                                                                                                     : nullptr;
                if (value != nullptr) {
                    out.push_back({Kind::text, value, {}});
                    if (before == "select" || before == ",") append(out, {word("AS"), word(s)});
                    continue;
                }
            }
        } else if (tok.kind == Kind::symbol) {
            if (s == "::") {
                ++i;
                const std::string type = read_type(t, i);
                --i;
                cast(out, type);
                continue;
            }
            if (s == "[") {
                const std::size_t end = closing(t, i);
                Tokens rest{symbol(",")};
                append(rest, rewrite(part(t, i + 1, end), names));
                wrap(out, operand(out), "ug_item", rest);
                i = end;
                continue;
            }
            static const std::map<std::string, std::array<const char *, 2>> operators{
                {"~", {"REGEXP", ""}},     {"!~", {"NOT REGEXP", ""}},   {"~*", {"REGEXP", "(?i)"}}, {"!~*", {"NOT REGEXP", "(?i)"}},
                {"~~", {"LIKE", ""}},      {"!~~", {"NOT LIKE", ""}},    {"~~*", {"LIKE", ""}},      {"!~~*", {"NOT LIKE", ""}},
            };
            if (const auto it = operators.find(s); it != operators.end()) {
                out.push_back(word(it->second[0]));
                if (*it->second[1] != '\0') append(out, {{Kind::text, it->second[1], {}}, symbol("||")});
                continue;
            }
            if (s == "(") limited.push_back(false);
            if (s == ")" && limited.size() > 1) limited.pop_back();
        }
        out.push_back(tok);
    }
    return out;
}

std::string to_sql(const Tokens &t) {
    std::string out;
    for (const Token &tok : t) {
        // A column of pg_prepared_xacts, and a reserved word in SQLite
        const bool column = tok.kind == Kind::word && tok.low == "transaction";
        out += tok.kind == Kind::text ? quote(tok.s) : column ? "\"transaction\"" : tok.s;
        out += ' ';
    }
    return out;
}

const std::unordered_set<std::string> &catalog_functions() {
    static const std::unordered_set<std::string> names{"version", "current_database", "current_schema", "current_schemas", "current_setting", "set_config",
                                                       "format_type", "obj_description", "col_description", "shobj_description", "to_regclass",
                                                       "has_schema_privilege", "has_table_privilege", "has_database_privilege", "inet_server_addr",
                                                       "inet_server_port", "inet_client_addr", "inet_client_port"};
    return names;
}

// ---------------------------------------------------------------------------
// Functions
// ---------------------------------------------------------------------------

struct Context {
    std::string user;
    std::string db;
    SearchPath *path;
    ugarit_client_t *client;
};

Context &context(sqlite3_context *c) { return *static_cast<Context *>(sqlite3_user_data(c)); }

std::string arg(sqlite3_value *v) {
    const auto *p = reinterpret_cast<const char *>(sqlite3_value_text(v));
    return p ? std::string(p, static_cast<std::size_t>(sqlite3_value_bytes(v))) : std::string();
}

bool null(sqlite3_value *v) { return sqlite3_value_type(v) == SQLITE_NULL; }

void give(sqlite3_context *c, const std::string &s) { sqlite3_result_text(c, s.data(), static_cast<int>(s.size()), SQLITE_TRANSIENT); }

// One value of a query on the tables, with the arguments of the function.
void lookup(sqlite3_context *c, const char *sql, std::initializer_list<sqlite3_value *> args) {
    sqlite3_stmt *st = nullptr;
    if (sqlite3_prepare_v2(sqlite3_context_db_handle(c), sql, -1, &st, nullptr) != SQLITE_OK) {
        sqlite3_result_error(c, sqlite3_errmsg(sqlite3_context_db_handle(c)), -1);
        return;
    }
    int i = 0;
    for (sqlite3_value *v : args) sqlite3_bind_value(st, ++i, v);
    if (sqlite3_step(st) == SQLITE_ROW) sqlite3_result_value(c, sqlite3_column_value(st, 0));
    sqlite3_finalize(st);
}

using Function = void (*)(sqlite3_context *, int, sqlite3_value **);

void fn_null(sqlite3_context *c, int, sqlite3_value **) { sqlite3_result_null(c); }
void fn_true(sqlite3_context *c, int, sqlite3_value **) { sqlite3_result_int(c, 1); }
void fn_zero(sqlite3_context *c, int, sqlite3_value **) { sqlite3_result_int(c, 0); }
void fn_empty(sqlite3_context *c, int, sqlite3_value **) { give(c, ""); }
void fn_standby(sqlite3_context *c, int, sqlite3_value **) { sqlite3_result_int(c, is_standby(context(c).client) ? 1 : 0); }
void fn_first(sqlite3_context *c, int n, sqlite3_value **v) {
    if (n > 0) sqlite3_result_value(c, v[0]);
}
void fn_version(sqlite3_context *c, int, sqlite3_value **) { give(c, "PostgreSQL 16.0 (Ugarit-DBMS v1.0.0)"); }
void fn_database(sqlite3_context *c, int, sqlite3_value **) { give(c, context(c).db); }

// The first column of the first row, as text.
std::optional<std::string> find(sqlite3_context *c, const char *sql, std::initializer_list<std::string> args) {
    sqlite3_stmt *st = nullptr;
    std::optional<std::string> out;
    if (sqlite3_prepare_v2(sqlite3_context_db_handle(c), sql, -1, &st, nullptr) != SQLITE_OK) return out;
    int i = 0;
    for (const std::string &a : args) sqlite3_bind_text(st, ++i, a.data(), static_cast<int>(a.size()), SQLITE_TRANSIENT);
    if (sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) != SQLITE_NULL)
        out = std::string(reinterpret_cast<const char *>(sqlite3_column_text(st, 0)), static_cast<std::size_t>(sqlite3_column_bytes(st, 0)));
    sqlite3_finalize(st);
    return out;
}
constexpr const char *kTableOid = "SELECT k.oid FROM pg_catalog.pg_class k JOIN pg_catalog.pg_namespace s ON s.oid = k.relnamespace "
                                  "WHERE k.relname = ?1 AND s.nspname = ?2 ORDER BY k.relkind = 'i'";

// The schemas of search_path that exist.
std::vector<std::string> schemas_of_path(sqlite3_context *c) {
    std::vector<std::string> out;
    for (const std::string &s : context(c).path->schemas)
        if (find(c, "SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = ?1", {s})) out.push_back(s);
    return out;
}
void fn_schema(sqlite3_context *c, int, sqlite3_value **) {
    const auto schemas = schemas_of_path(c);
    if (!schemas.empty()) give(c, schemas[0]);
}
void fn_schemas(sqlite3_context *c, int n, sqlite3_value **v) {
    auto schemas = schemas_of_path(c);
    if (n > 0 && sqlite3_value_int(v[0]) && std::find(schemas.begin(), schemas.end(), "pg_catalog") == schemas.end()) schemas.insert(schemas.begin(), "pg_catalog");
    give(c, array_text(schemas));
}

// A table can be named without its schema when no earlier schema of search_path has the name.
bool visible(sqlite3_context *c, const std::string &schema, const std::string &table) {
    if (schema == "pg_catalog") return true;
    for (const std::string &s : context(c).path->schemas) {
        if (s == schema) return true;
        if (find(c, kTableOid, {table, s})) return false;
    }
    return false;
}
void fn_visible(sqlite3_context *c, int n, sqlite3_value **v) {
    if (n < 1 || null(v[0])) return;
    const std::string oid = arg(v[0]);
    const auto table = find(c, "SELECT relname FROM pg_catalog.pg_class WHERE oid = CAST(?1 AS INTEGER)", {oid});
    const auto schema = find(c, "SELECT s.nspname FROM pg_catalog.pg_class k JOIN pg_catalog.pg_namespace s ON s.oid = k.relnamespace WHERE k.oid = CAST(?1 AS INTEGER)", {oid});
    sqlite3_result_int(c, !table || !schema || visible(c, *schema, *table));
}
void fn_encoding(sqlite3_context *c, int, sqlite3_value **) { give(c, "UTF8"); }
void fn_now(sqlite3_context *c, int, sqlite3_value **) { lookup(c, "SELECT strftime('%Y-%m-%d %H:%M:%f+00', 'now')", {}); }

void fn_setting(sqlite3_context *c, int n, sqlite3_value **v) {
    if (n == 0) return;
    if (lower(arg(v[0])) == "search_path") give(c, path_text(context(c).path->schemas));
    else if (is_role_setting(arg(v[0]))) give(c, is_standby(context(c).client) ? "on" : "off");
    else if (const auto s = pg_setting(arg(v[0]))) give(c, *s);
    else if (n < 2 || !sqlite3_value_int(v[1])) sqlite3_result_error(c, ("unrecognized configuration parameter \"" + arg(v[0]) + "\"").c_str(), -1);
}
void fn_set_config(sqlite3_context *c, int n, sqlite3_value **v) {
    if (n < 2) return;
    if (lower(arg(v[0])) == "search_path") {
        context(c).path->wanted = arg(v[1]);
        context(c).path->wanted_local = n > 2 && sqlite3_value_int(v[2]) != 0;
    }
    sqlite3_result_value(c, v[1]);
}
void fn_format_type(sqlite3_context *c, int n, sqlite3_value **v) {
    if (n > 0 && !null(v[0])) give(c, format_type(sqlite3_value_int64(v[0]), n > 1 && !null(v[1]) ? sqlite3_value_int64(v[1]) : -1));
}
void fn_quote_ident(sqlite3_context *c, int n, sqlite3_value **v) {
    if (n > 0 && !null(v[0])) give(c, ident(arg(v[0])));
}
void fn_quote_literal(sqlite3_context *c, int n, sqlite3_value **v) {
    if (n > 0 && !null(v[0])) give(c, quote(arg(v[0])));
}
void fn_viewdef(sqlite3_context *c, int n, sqlite3_value **v) {
    if (n > 0) lookup(c, "SELECT w.definition FROM pg_catalog.pg_views w JOIN pg_catalog.pg_class k ON k.relname = w.viewname JOIN pg_catalog.pg_namespace s ON s.oid = k.relnamespace AND s.nspname = w.schemaname WHERE k.relkind = 'v' AND k.oid = ?1", {v[0]});
}
void fn_constraintdef(sqlite3_context *c, int n, sqlite3_value **v) {
    if (n > 0) lookup(c, "SELECT ugarit_definition FROM pg_catalog.pg_constraint WHERE oid = ?1", {v[0]});
}
void fn_indexdef(sqlite3_context *c, int n, sqlite3_value **v) {
    if (n == 0) return;
    if (n > 1 && sqlite3_value_int(v[1]) > 0)
        lookup(c, "SELECT attname FROM pg_catalog.pg_attribute WHERE attrelid = ?1 AND attnum = ?2", {v[0], v[1]});
    else
        lookup(c, "SELECT x.indexdef FROM pg_catalog.pg_indexes x JOIN pg_catalog.pg_class k ON k.relname = x.indexname JOIN pg_catalog.pg_index i "
                  "ON i.indexrelid = k.oid JOIN pg_catalog.pg_class r ON r.oid = i.indrelid AND r.relname = x.tablename JOIN pg_catalog.pg_namespace s ON s.oid = r.relnamespace AND s.nspname = x.schemaname WHERE k.oid = ?1", {v[0]});
}
void fn_userbyid(sqlite3_context *c, int n, sqlite3_value **v) {
    if (n > 0) lookup(c, "SELECT rolname FROM pg_catalog.pg_roles WHERE oid = ?1", {v[0]});
}

// 'public.orders'::regclass
void fn_oid(sqlite3_context *c, int n, sqlite3_value **v) {
    if (n < 1 || null(v[0])) return;
    std::string name = arg(v[0]);
    const std::string type = n > 1 ? arg(v[1]) : "regclass";
    if (!name.empty() && std::all_of(name.begin(), name.end(), [](unsigned char x) { return std::isdigit(x); })) {
        sqlite3_result_int64(c, std::stoll(name));
        return;
    }
    const Tokens t = tokenize(name);
    std::string schema;
    name.clear();
    for (const Token &tok : t) {
        if (tok.low == ".") {
            schema = std::exchange(name, {});
            continue;
        }
        if (tok.kind == Kind::quoted) {
            std::string plain;
            for (std::size_t i = 1; i + 1 < tok.s.size(); ++i) {
                plain += tok.s[i];
                if (tok.s[i] == '"') ++i;
            }
            name += plain;
        } else {
            name += (name.empty() ? "" : " ") + tok.low;
        }
    }
    if (type == "regtype") {
        for (const PgType &p : kPgTypes)
            if (name == p.name || name == p.sql_name) return sqlite3_result_int64(c, p.oid);
        return;
    }
    // The numbers that PostgreSQL itself gives to its system tables.
    static const std::unordered_map<std::string, std::int64_t> system{
        {"pg_class", 1259},   {"pg_attribute", 1249}, {"pg_type", 1247},       {"pg_proc", 1255},   {"pg_namespace", 2615}, {"pg_constraint", 2606},
        {"pg_attrdef", 2604}, {"pg_trigger", 2620},   {"pg_rewrite", 2618},    {"pg_index", 2610},  {"pg_database", 1262},  {"pg_authid", 1260},
        {"pg_extension", 3079}, {"pg_language", 2612}, {"pg_event_trigger", 3466}, {"pg_tablespace", 1213}, {"pg_foreign_server", 1417},
        {"pg_foreign_data_wrapper", 2328}, {"pg_policy", 3256}, {"pg_description", 2609}, {"pg_enum", 3501}, {"pg_cast", 2605},
        {"pg_collation", 3456}, {"pg_operator", 2617}, {"pg_opclass", 2616}, {"pg_statistic_ext", 3381}, {"pg_publication", 6104}, {"pg_subscription", 6100}};
    if (type == "regclass" && schema != "public") {
        if (const auto it = system.find(name); it != system.end()) return sqlite3_result_int64(c, it->second);
    }
    if (type == "regclass") {
        const std::vector<std::string> schemas = schema.empty() ? context(c).path->schemas : std::vector<std::string>{schema};
        for (const std::string &s : schemas)
            if (const auto oid = find(c, kTableOid, {name, s})) return sqlite3_result_int64(c, std::stoll(*oid));
        return;
    }
    sqlite3_stmt *st = nullptr;
    const char *sql = type == "regnamespace" ? "SELECT oid FROM pg_catalog.pg_namespace WHERE nspname = ?1"
                      : type == "regrole"    ? "SELECT oid FROM pg_catalog.pg_roles WHERE rolname = ?1"
                                             : "SELECT oid FROM pg_catalog.pg_proc WHERE proname = ?1";
    if (sqlite3_prepare_v2(sqlite3_context_db_handle(c), sql, -1, &st, nullptr) != SQLITE_OK) return;
    sqlite3_bind_text(st, 1, name.data(), static_cast<int>(name.size()), SQLITE_TRANSIENT);
    if (sqlite3_step(st) == SQLITE_ROW) sqlite3_result_int64(c, sqlite3_column_int64(st, 0));
    else if (type == "regproc") give(c, name); // typinput and the like hold the names of the functions
    sqlite3_finalize(st);
}

// c.oid::regclass
void fn_name(sqlite3_context *c, int n, sqlite3_value **v) {
    if (n < 2 || null(v[0])) return;
    const std::string type = arg(v[1]);
    if (sqlite3_value_type(v[0]) == SQLITE_TEXT) return sqlite3_result_value(c, v[0]);
    if (type == "regtype") return give(c, format_type(sqlite3_value_int64(v[0]), -1));
    if (type == "regnamespace" || type == "regrole" || type == "regproc") {
        lookup(c, type == "regnamespace" ? "SELECT nspname FROM pg_catalog.pg_namespace WHERE oid = ?1"
                  : type == "regrole"    ? "SELECT rolname FROM pg_catalog.pg_roles WHERE oid = ?1"
                                         : "SELECT proname FROM pg_catalog.pg_proc WHERE oid = ?1", {v[0]});
        return;
    }
    const std::string oid = arg(v[0]);
    const auto table = find(c, "SELECT relname FROM pg_catalog.pg_class WHERE oid = CAST(?1 AS INTEGER)", {oid});
    const auto schema = find(c, "SELECT s.nspname FROM pg_catalog.pg_class k JOIN pg_catalog.pg_namespace s ON s.oid = k.relnamespace WHERE k.oid = CAST(?1 AS INTEGER)", {oid});
    if (table && schema) give(c, (visible(c, *schema, *table) ? "" : *schema + ".") + *table);
}

void fn_array(sqlite3_context *c, int n, sqlite3_value **v) {
    std::vector<std::string> items;
    for (int i = 0; i < n; ++i) items.push_back(null(v[i]) ? "NULL" : arg(v[i]));
    give(c, array_text(items));
}
void fn_item(sqlite3_context *c, int n, sqlite3_value **v) {
    if (n < 2 || null(v[0])) return;
    const std::string s = arg(v[0]);
    const auto items = pg_array_items(s);
    // A vector such as indkey starts at 0, an array at 1.
    const std::int64_t i = sqlite3_value_int64(v[1]) - (s.empty() || s.front() == '{' ? 1 : 0);
    if (i < 0 || i >= static_cast<std::int64_t>(items.size())) return;
    const std::string &item = items[static_cast<std::size_t>(i)];
    if (!item.empty() && item.size() < 19 && std::all_of(item.begin(), item.end(), [](unsigned char x) { return std::isdigit(x); }))
        sqlite3_result_int64(c, std::stoll(item));
    else
        give(c, item);
}
void in_array(sqlite3_context *c, int n, sqlite3_value **v, bool negated) {
    if (n < 2 || null(v[0]) || null(v[1])) return;
    const auto items = pg_array_items(arg(v[1]));
    sqlite3_result_int(c, (std::find(items.begin(), items.end(), arg(v[0])) != items.end()) != negated);
}
std::string json_list(const std::vector<std::string> &items) {
    std::string out = "[";
    for (const std::string &item : items) {
        if (out.size() > 1) out += ',';
        if (!item.empty() && item.size() < 19 && (item == "0" || item.front() != '0') &&
            std::all_of(item.begin(), item.end(), [](unsigned char x) { return std::isdigit(x); })) {
            out += item;
            continue;
        }
        out += '"';
        for (const char ch : item) {
            if (ch == '"' || ch == '\\') out += '\\';
            if (static_cast<unsigned char>(ch) >= 0x20) out += ch;
            else out += ' ';
        }
        out += '"';
    }
    return out + "]";
}
void fn_json(sqlite3_context *c, int n, sqlite3_value **v) { give(c, n < 1 || null(v[0]) ? "[]" : json_list(pg_array_items(arg(v[0])))); }
void fn_series(sqlite3_context *c, int n, sqlite3_value **v) {
    std::vector<std::string> items;
    if (n > 1 && !null(v[0]) && !null(v[1])) {
        const std::int64_t last = sqlite3_value_int64(v[1]);
        for (std::int64_t i = sqlite3_value_int64(v[0]); i <= last && items.size() < 100000; ++i) items.push_back(std::to_string(i));
    }
    give(c, json_list(items));
}
void fn_row(sqlite3_context *c, int n, sqlite3_value **v) {
    if (n > 1) give(c, "{" + arg(v[0]) + "," + arg(v[1]) + "}");
}
void fn_in(sqlite3_context *c, int n, sqlite3_value **v) { in_array(c, n, v, false); }
void fn_not_in(sqlite3_context *c, int n, sqlite3_value **v) { in_array(c, n, v, true); }
void fn_array_length(sqlite3_context *c, int n, sqlite3_value **v) {
    if (n < 1 || null(v[0])) return;
    if (const auto items = pg_array_items(arg(v[0])); !items.empty()) sqlite3_result_int(c, static_cast<int>(items.size()));
}
void fn_array_to_string(sqlite3_context *c, int n, sqlite3_value **v) {
    if (n < 2 || null(v[0])) return;
    std::string out;
    bool first = true;
    for (const std::string &item : pg_array_items(arg(v[0]))) {
        if (!first) out += arg(v[1]);
        first = false;
        out += item;
    }
    give(c, out);
}

void fn_regexp(sqlite3_context *c, int n, sqlite3_value **v) {
    if (n < 2 || null(v[0]) || null(v[1])) return;
    std::string pattern = arg(v[0]);
    auto flags = std::regex::ECMAScript;
    if (pattern.rfind("(?i)", 0) == 0) {
        flags |= std::regex::icase;
        pattern.erase(0, 4);
    }
    try {
        const std::string text = arg(v[1]);
        // std::regex goes one call deeper for each character.
        if (pattern.size() > 2000 || text.size() > 4000) return sqlite3_result_error(c, "the text is too long for a regular expression", -1);
        sqlite3_result_int(c, std::regex_search(text, std::regex(pattern, flags)));
    } catch (const std::regex_error &e) {
        sqlite3_result_error(c, e.what(), -1);
    }
}

void agg_step(sqlite3_context *c, int, sqlite3_value **v) {
    auto **items = static_cast<std::vector<std::string> **>(sqlite3_aggregate_context(c, sizeof(std::vector<std::string> *)));
    if (items == nullptr) return;
    if (*items == nullptr) *items = new std::vector<std::string>();
    (*items)->push_back(null(v[0]) ? "NULL" : arg(v[0]));
}
void agg_final(sqlite3_context *c) {
    auto **items = static_cast<std::vector<std::string> **>(sqlite3_aggregate_context(c, 0));
    if (items == nullptr || *items == nullptr) return;
    give(c, array_text(**items));
    delete *items;
}

constexpr std::pair<const char *, Function> kFunctions[] = {
    {"version", fn_version}, {"current_database", fn_database}, {"current_schema", fn_schema}, {"current_schemas", fn_schemas},
    {"current_setting", fn_setting}, {"set_config", fn_set_config}, {"format_type", fn_format_type}, {"quote_ident", fn_quote_ident},
    {"quote_literal", fn_quote_literal}, {"now", fn_now}, {"clock_timestamp", fn_now}, {"pg_postmaster_start_time", fn_now},
    {"pg_conf_load_time", fn_now}, {"pg_get_viewdef", fn_viewdef}, {"pg_get_constraintdef", fn_constraintdef}, {"pg_get_indexdef", fn_indexdef},
    {"pg_get_expr", fn_first}, {"pg_get_userbyid", fn_userbyid}, {"pg_encoding_to_char", fn_encoding}, {"getdatabaseencoding", fn_encoding},
    {"pg_client_encoding", fn_encoding}, {"to_regclass", fn_oid}, {"ug_oid", fn_oid}, {"ug_name", fn_name}, {"ug_array", fn_array},
    {"ug_item", fn_item}, {"ug_field", fn_item}, {"ug_json", fn_json}, {"ug_series", fn_series}, {"ug_row", fn_row}, {"ug_in", fn_in}, {"ug_not_in", fn_not_in}, {"array_length", fn_array_length}, {"array_upper", fn_array_length},
    {"cardinality", fn_array_length}, {"array_to_string", fn_array_to_string}, {"regexp", fn_regexp}, {"pg_size_pretty", fn_first},
    // No comments, triggers, rules, partitions or labels of PostgreSQL here.
    {"obj_description", fn_null}, {"col_description", fn_null}, {"shobj_description", fn_null}, {"pg_get_triggerdef", fn_null},
    {"pg_get_ruledef", fn_null}, {"pg_get_partkeydef", fn_null}, {"pg_get_serial_sequence", fn_null}, {"pg_get_functiondef", fn_null},
    {"pg_get_statisticsobjdef_columns", fn_null}, {"pg_get_statisticsobjdef", fn_null}, {"pg_get_function_sqlbody", fn_null},
    {"pg_tablespace_location", fn_empty}, {"pg_get_function_result", fn_empty}, {"pg_get_function_arguments", fn_empty},
    {"pg_get_function_identity_arguments", fn_empty}, {"txid_current", fn_true}, {"pg_backend_pid", fn_true}, {"age", fn_zero},
    {"inet_server_addr", fn_null}, {"inet_server_port", fn_null}, {"inet_client_addr", fn_null}, {"inet_client_port", fn_null},
    {"array_ndims", fn_true}, {"pg_is_in_recovery", fn_standby}, {"pg_is_wal_replay_paused", fn_zero}, {"pg_is_other_temp_schema", fn_zero},
    {"pg_my_temp_schema", fn_zero}, {"pg_relation_is_publishable", fn_zero}, {"pg_stat_get_numscans", fn_zero},
    {"pg_table_size", fn_zero}, {"pg_relation_size", fn_zero}, {"pg_total_relation_size", fn_zero}, {"pg_indexes_size", fn_zero},
    {"pg_database_size", fn_zero}, {"pg_tablespace_size", fn_zero},
    {"pg_table_is_visible", fn_visible}, {"pg_type_is_visible", fn_true}, {"pg_function_is_visible", fn_true}, {"pg_statistics_obj_is_visible", fn_true},
    {"has_schema_privilege", fn_true}, {"has_table_privilege", fn_true}, {"has_database_privilege", fn_true}, {"has_column_privilege", fn_true},
    {"has_any_column_privilege", fn_true}, {"has_function_privilege", fn_true}, {"has_sequence_privilege", fn_true}, {"pg_has_role", fn_true},
};

using Values = std::vector<std::optional<std::string>>;

std::string num(std::int64_t v) { return std::to_string(v); }
std::string yes_no(bool v) { return v ? "YES" : "NO"; }

// Fills one table. The columns that are not named stay empty.
class Writer {
public:
    Writer(sqlite3 *db, std::string &error) : db_(db), error_(error) {}
    ~Writer() { sqlite3_finalize(st_); }
    Writer(const Writer &) = delete;
    Writer &operator=(const Writer &) = delete;

    Writer &into(const std::string &table, const std::string &columns) {
        sqlite3_finalize(st_);
        st_ = nullptr;
        const auto n = std::count(columns.begin(), columns.end(), ',') + 1;
        std::string sql = "INSERT INTO " + table + " (" + columns + ") VALUES (?";
        for (std::ptrdiff_t i = 1; i < n; ++i) sql += ",?";
        if (sqlite3_prepare_v2(db_, (sql + ")").c_str(), -1, &st_, nullptr) != SQLITE_OK) fail();
        return *this;
    }
    Writer &row(const Values &values) {
        if (st_ == nullptr) return *this;
        sqlite3_reset(st_);
        sqlite3_clear_bindings(st_);
        for (std::size_t i = 0; i < values.size(); ++i)
            if (values[i]) sqlite3_bind_text(st_, static_cast<int>(i + 1), values[i]->data(), static_cast<int>(values[i]->size()), SQLITE_TRANSIENT);
        if (sqlite3_step(st_) != SQLITE_DONE) fail();
        return *this;
    }

private:
    void fail() {
        if (error_.empty()) error_ = sqlite3_errmsg(db_);
    }
    sqlite3 *db_;
    std::string &error_;
    sqlite3_stmt *st_ = nullptr;
};

std::string joined(const std::vector<std::string> &items, const char *between) {
    std::string out;
    for (const std::string &item : items) out += (out.empty() ? "" : between) + item;
    return out;
}

} // namespace

bool is_role_setting(std::string_view name) {
    const std::string low = lower(name);
    return low == "in_hot_standby" || low == "transaction_read_only";
}

bool is_standby(ugarit_client_t *client) {
    const PgResult role = run_upstream(client, "SHOW server_role");
    return role.error.empty() && !role.rows.empty() && role.rows[0][0] == "standby";
}

std::optional<std::string> pg_setting(std::string_view name) {
    const std::string low = lower(name);
    for (const auto &[key, value] : kSettings)
        if (low == key) return std::string(value);
    return std::nullopt;
}

PgCatalog::PgCatalog(ugarit_client_t *client, std::string user, std::string db)
    : client_(client), user_(std::move(user)), db_name_(std::move(db)) {}

PgCatalog::~PgCatalog() { sqlite3_close(db_); }

bool PgCatalog::handles(std::string_view sql) {
    const Tokens t = tokenize(sql);
    if (t.empty() || (t[0].low != "select" && t[0].low != "with")) return false;
    const auto &tables = catalog_tables();
    bool function = false;
    bool from = false;
    for (std::size_t i = 0; i < t.size(); ++i) {
        if (t[i].kind != Kind::word) continue;
        const std::string &s = t[i].low;
        if (s == "pg_catalog" && is(t, i + 1, ".")) {
            if ((!is(t, i + 3, "(") || is(t, i + 4, ")")) && tables.count("pg_catalog." + (i + 2 < t.size() ? t[i + 2].low : ""))) return true;
            function = true;
        } else if (s == "information_schema" && is(t, i + 1, ".")) {
            // The server has more tables here than PostgreSQL, such as audit_log.
            if (i + 2 < t.size() && tables.count("information_schema." + t[i + 2].low)) return true;
        } else if (i > 0 && (t[i - 1].low == "from" || t[i - 1].low == "join" || t[i - 1].low == ",") && tables.count("pg_catalog." + s)) {
            if (from || t[i - 1].low != ",") return true;
        } else if (is(t, i + 1, "(") && (catalog_functions().count(s) || s.rfind("pg_", 0) == 0) && (i == 0 || t[i - 1].low != ".")) {
            function = true;
        } else if (s == "regclass" && i > 0 && t[i - 1].low == "::") {
            function = true;
        } else if (s == "current_schema" || s == "session_user" || s == "current_catalog") {
            function = true;
        } else if (s == "from") {
            from = true;
        }
    }
    return function && !from;
}

bool PgCatalog::open(std::string &error) {
    if (db_ != nullptr) return true;
    const auto run = [&](const std::string &sql) {
        if (sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK) return true;
        error = sqlite3_errmsg(db_);
        return false;
    };
    if (sqlite3_open(":memory:", &db_) != SQLITE_OK) {
        error = "no memory for the system tables";
        sqlite3_close(db_);
        db_ = nullptr;
        return false;
    }
    sqlite3_db_config(db_, SQLITE_DBCONFIG_DQS_DML, 0, nullptr);
    std::string sql = "ATTACH ':memory:' AS pg_catalog; ATTACH ':memory:' AS information_schema;";
    for (const auto &[name, columns] : catalog_tables()) {
        sql += "CREATE TABLE " + name + " (";
        for (std::size_t i = 0; i < columns.size(); ++i) sql += (i ? ", \"" : "\"") + columns[i].name + "\" " + columns[i].type->sqlite;
        sql += ");";
    }
    bool ok = run(sql);
    for (const auto &[name, function] : kFunctions) {
        ok = ok && sqlite3_create_function_v2(db_, name, -1, SQLITE_UTF8, new Context{user_, db_name_, &path_, client_}, function, nullptr, nullptr,
                                              [](void *p) { delete static_cast<Context *>(p); }) == SQLITE_OK;
    }
    ok = ok && sqlite3_create_function_v2(db_, "array_agg", 1, SQLITE_UTF8, nullptr, nullptr, agg_step, agg_final, nullptr) == SQLITE_OK;
    if (!ok) {
        if (error.empty()) error = sqlite3_errmsg(db_);
        sqlite3_close(db_);
        db_ = nullptr;
    }
    return ok;
}

bool PgCatalog::load(std::string &error) {
    const auto now = std::chrono::steady_clock::now();
    if (loaded_ && now - *loaded_ < kReloadAfter) return true;

    const auto read = [&](const char *sql, bool needed) {
        PgResult r = run_upstream(client_, sql);
        if (!r.error.empty() && needed && error.empty()) error = r.error;
        return r.rows;
    };
    const auto text = [](const PgRow &row, std::size_t i) { return i < row.size() && row[i] ? *row[i] : std::string(); };
    const auto tables = read("SELECT table_name, table_type, storage_kind FROM information_schema.tables ORDER BY table_name", true);
    const auto columns = read("SELECT table_name, column_name, ordinal_position, data_type, is_nullable, column_default, sensitivity_label "
                              "FROM information_schema.columns ORDER BY table_name, ordinal_position", true);
    if (!error.empty()) return false;
    const auto keys = read("SELECT table_name, constraint_name, constraint_type, column_name, ordinal_position, referenced_table_name, "
                           "referenced_column_name, delete_rule FROM information_schema.key_column_usage ORDER BY table_name, constraint_name, ordinal_position", false);
    const auto indexes = read("SELECT table_name, index_name, column_name, ordinal_position, is_unique FROM information_schema.indexes "
                              "ORDER BY table_name, index_name, ordinal_position", false);
    const auto views = read("SELECT table_name, view_definition FROM information_schema.views", false);
    const auto routines = read("SELECT routine_name, routine_type FROM information_schema.routines ORDER BY routine_name", false);
    const auto schemata = read("SELECT schema_name FROM information_schema.schemata ORDER BY schema_name", false);
    const auto triggers = read("SELECT trigger_name, event_object_table, action_timing, event_manipulation FROM information_schema.triggers "
                               "ORDER BY event_object_table, trigger_name", false);
    const auto prepared = read("SELECT transaction_name, username, prepared_at FROM information_schema.prepared_transactions", false);
    const auto sequences = read("SELECT sequence_name, current_value, increment_by FROM information_schema.sequences", false);

    struct Col {
        std::string name;
        ColumnType type;
        bool nullable;
        std::optional<std::string> def;
        std::optional<std::string> label;
    };
    struct Table {
        std::string kind;
        std::string storage;
        std::string view;
        std::vector<Col> cols;
        bool indexed = false;
    };
    std::map<std::string, Table> all;
    for (const PgRow &r : tables) {
        Table &t = all[text(r, 0)];
        t.kind = lower(text(r, 1)).find("view") == std::string::npos ? "r" : "v";
        t.storage = text(r, 2);
    }
    for (const PgRow &r : columns) {
        const auto it = all.find(text(r, 0));
        if (it != all.end()) it->second.cols.push_back({text(r, 1), column_type(text(r, 3)), lower(text(r, 4)) != "no", r[5], r[6]});
    }
    for (const PgRow &r : views) {
        const auto it = all.find(text(r, 0));
        if (it != all.end()) it->second.view = text(r, 1);
    }
    for (auto &[name, t] : all) {
        if (t.kind != "v" || !t.cols.empty()) continue;
        // The server does not list the columns of views.
        std::string quoted = "\"";
        for (const char c : name) quoted += c == '"' ? "\"\"" : std::string(1, c);
        for (const PgColumnDesc &c : run_upstream(client_, "SELECT * FROM " + quoted + "\" LIMIT 0").cols)
            t.cols.push_back({c.name, {pg_type(c.type_oid) ? pg_type(c.type_oid) : pg_type(25)}, true, std::nullopt, std::nullopt});
    }
    const auto position = [&](const std::string &table, const std::string &column) -> std::string {
        const auto it = all.find(table);
        if (it != all.end())
            for (std::size_t i = 0; i < it->second.cols.size(); ++i)
                if (it->second.cols[i].name == column) return num(static_cast<std::int64_t>(i + 1));
        return "0";
    };

    struct Key {
        std::string table, name, type, other, rule;
        std::vector<std::string> cols, others;
    };
    std::vector<Key> constraints;
    for (const PgRow &r : keys) {
        if (constraints.empty() || constraints.back().table != text(r, 0) || constraints.back().name != text(r, 1))
            constraints.push_back({text(r, 0), text(r, 1), text(r, 2), text(r, 5), text(r, 7), {}, {}});
        constraints.back().cols.push_back(text(r, 3));
        if (!text(r, 6).empty()) constraints.back().others.push_back(text(r, 6));
    }
    struct Index {
        std::string table, name;
        bool unique, primary;
        std::vector<std::string> cols;
    };
    std::vector<Index> index_list;
    for (const PgRow &r : indexes) {
        if (index_list.empty() || index_list.back().table != text(r, 0) || index_list.back().name != text(r, 1))
            index_list.push_back({text(r, 0), text(r, 1), text(r, 4) == "t" || lower(text(r, 4)) == "true", false, {}});
        index_list.back().cols.push_back(text(r, 2));
    }

    sqlite3_exec(db_, "BEGIN", nullptr, nullptr, nullptr);
    for (const auto &entry : catalog_tables()) sqlite3_exec(db_, ("DELETE FROM " + entry.first).c_str(), nullptr, nullptr, nullptr);
    Writer w(db_, error);
    Oids oids;
    const std::string owner = num(kOwnerOid);
    const std::string pub = num(kPublicSchema);
    const std::string schema = "public"; // of procedures, functions and sequences
    const auto schema_oid = [&](const std::string &name) { return name == "public" ? pub : num(oids.get("schema", name)); };
    std::set<std::string> schemas{"public"};
    for (const PgRow &r : schemata)
        if (text(r, 0) != "information_schema") schemas.insert(text(r, 0));
    for (const auto &entry : all) schemas.insert(schema_of(entry.first));

    w.into("pg_catalog.pg_namespace", "oid,nspname,nspowner")
        .row({num(kSystemSchema), "pg_catalog", owner})
        .row({num(kInformationSchema), "information_schema", owner});
    for (const std::string &name : schemas) w.row({schema_oid(name), name, owner});
    w.into("information_schema.schemata", "catalog_name,schema_name,schema_owner");
    for (const std::string &name : schemas) w.row({db_name_, name, user_});
    w.row({db_name_, "information_schema", user_});
    w.into("pg_catalog.pg_database", "oid,datname,datdba,encoding,datlocprovider,datistemplate,datallowconn,dathasloginevt,datconnlimit,datfrozenxid,"
                                     "datminmxid,dattablespace,datcollate,datctype")
        .row({num(kDatabaseOid), db_name_, owner, "6", "c", "0", "1", "0", "-1", "1", "1", "1663", "C.UTF-8", "C.UTF-8"});
    w.into("pg_catalog.pg_roles", "oid,rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolconnlimit,rolpassword,rolbypassrls")
        .row({owner, user_, "0", "1", "0", "0", "1", "0", "-1", "********", "0"});
    w.into("pg_catalog.pg_authid", "oid,rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolconnlimit,rolbypassrls")
        .row({owner, user_, "0", "1", "0", "0", "1", "0", "-1", "0"});
    for (const char *name : {"pg_catalog.pg_user", "pg_catalog.pg_shadow"})
        w.into(name, "usename,usesysid,usecreatedb,usesuper,userepl,usebypassrls,passwd").row({user_, owner, "0", "0", "0", "0", "********"});
    w.into("pg_catalog.pg_tablespace", "oid,spcname,spcowner").row({"1663", "pg_default", owner});
    w.into("pg_catalog.pg_am", "oid,amname,amhandler,amtype").row({"2", "heap", "heap_tableam_handler", "t"}).row({"403", "btree", "bthandler", "i"});
    w.into("pg_catalog.pg_language", "oid,lanname,lanowner,lanispl,lanpltrusted").row({"14", "sql", owner, "0", "1"}).row({"13500", "ugaritscript", owner, "1", "1"});
    w.into("pg_catalog.pg_collation", "oid,collname,collnamespace,collowner,collprovider,collisdeterministic,collencoding")
        .row({"100", "default", num(kSystemSchema), owner, "d", "1", "-1"});
    w.into("pg_catalog.pg_settings", "name,setting,category,context,vartype,source,boot_val,reset_val,pending_restart");
    const bool standby = is_standby(client_);
    for (const auto &[name, value] : kSettings) {
        const std::string current = std::string_view(name) == "search_path" ? path_text(path_.schemas) : is_role_setting(name) && standby ? "on" : value;
        w.row({name, current, "UgaritDB", "internal", "string", "default", value, value, "0"});
    }
    w.into("pg_catalog.pg_stat_activity", "datid,datname,pid,usesysid,usename,state,query,backend_type")
        .row({num(kDatabaseOid), db_name_, "1", owner, user_, "active", "", "client backend"});
    w.into("pg_catalog.pg_get_keywords", "word,catcode,barelabel,catdesc,baredesc");
    for (const char *k : {"column", "convert", "delete", "explain", "from", "insert", "refresh", "row", "savepoint", "select", "table", "update", "where"})
        w.row({k, "R", "1", "reserved", "can be bare label"});

    w.into("pg_catalog.pg_type", "oid,typname,typnamespace,typowner,typlen,typbyval,typtype,typcategory,typispreferred,typisdefined,typdelim,typrelid,"
                                 "typelem,typarray,typinput,typoutput,typalign,typstorage,typnotnull,typbasetype,typtypmod,typndims,typcollation");
    for (const PgType &t : kPgTypes) {
        w.row({num(t.oid), t.name, num(kSystemSchema), owner, num(t.size), t.size > 0 && t.size <= 8 ? "1" : "0", t.category == 'P' ? "p" : "b",
               std::string(1, t.category), "0", "1", ",", "0", "0", num(t.array), std::string(t.name) + "in", std::string(t.name) + "out", "i",
               t.size > 0 ? "p" : "x", "0", "0", "-1", "0", t.category == 'S' ? "100" : "0"});
        if (t.array != 0)
            w.row({num(t.array), "_" + std::string(t.name), num(kSystemSchema), owner, "-1", "0", "b", "A", "0", "1", ",", "0", num(t.oid), "0",
                   "array_in", "array_out", "i", "x", "0", "0", "-1", "0", "0"});
    }

    // Tables, views and their columns
    const auto table_oid = [&](const std::string &name) { return num(oids.get("table", name)); };
    const auto index_oid = [&](const std::string &table, const std::string &name) { return num(oids.get("index", table + "." + name)); };
    // Every primary key and unique constraint has an index with a name of its own.
    for (const Key &k : constraints) {
        if (k.type == "FOREIGN KEY") continue;
        if (const auto it = all.find(k.table); it != all.end()) it->second.indexed = true;
        index_list.push_back({k.table, k.type == "PRIMARY KEY" ? base_of(k.table) + "_pkey" : k.name, true, k.type == "PRIMARY KEY", k.cols});
    }
    for (const Index &x : index_list)
        if (const auto it = all.find(x.table); it != all.end()) it->second.indexed = true;

    const char *class_columns = "oid,relname,relnamespace,reltype,reloftype,relowner,relam,relfilenode,reltablespace,relpages,reltuples,relallvisible,"
                                "reltoastrelid,relhasindex,relisshared,relpersistence,relkind,relnatts,relchecks,relhasrules,relhastriggers,relhassubclass,"
                                "relrowsecurity,relforcerowsecurity,relispopulated,relreplident,relispartition,relrewrite,relfrozenxid,relminmxid";
    const auto class_row = [&](const std::string &oid, const std::string &space, const std::string &name, const char *kind, std::size_t cols, bool indexed) {
        const char *am = *kind == 'r' ? "2" : *kind == 'i' ? "403" : "0";
        w.row({oid, name, schema_oid(space), "0", "0", owner, am, oid, "0", "0", "-1", "0", "0", indexed ? "1" : "0", "0", "p", kind, num(static_cast<std::int64_t>(cols)), "0",
               *kind == 'v' ? "1" : "0", "0", "0", "0", "0", "1", "d", "0", "0", "0", "0"});
    };
    w.into("pg_catalog.pg_class", class_columns);
    for (const auto &[name, t] : all) class_row(table_oid(name), schema_of(name), base_of(name), t.kind.c_str(), t.cols.size(), t.indexed);
    for (const Index &x : index_list) class_row(index_oid(x.table, x.name), schema_of(x.table), x.name, "i", x.cols.size(), false);
    for (const PgRow &r : sequences) class_row(num(oids.get("sequence", text(r, 0))), schema, text(r, 0), "S", 3, false);

    w.into("pg_catalog.pg_attribute", "attrelid,attname,atttypid,attlen,attnum,attcacheoff,atttypmod,attndims,attbyval,attalign,attstorage,attcompression,"
                                      "attnotnull,atthasdef,atthasmissing,attidentity,attgenerated,attisdropped,attislocal,attinhcount,attstattarget,attcollation");
    const auto attribute = [&](const std::string &oid, const Col &c, std::size_t number) {
        w.row({oid, c.name, num(c.type.type->oid), num(c.type.type->size), num(static_cast<std::int64_t>(number)), "-1", num(c.type.mod), "0",
               c.type.type->size > 0 && c.type.type->size <= 8 ? "1" : "0", "i", c.type.type->size > 0 ? "p" : "x", "", c.nullable ? "0" : "1", c.def ? "1" : "0",
               "0", "", "", "0", "1", "0", "-1", c.type.type->category == 'S' ? "100" : "0"});
    };
    for (const auto &[name, t] : all)
        for (std::size_t i = 0; i < t.cols.size(); ++i) attribute(table_oid(name), t.cols[i], i + 1);
    for (const Index &x : index_list) {
        const auto it = all.find(x.table);
        if (it == all.end()) continue;
        for (std::size_t i = 0; i < x.cols.size(); ++i)
            for (const Col &c : it->second.cols)
                if (c.name == x.cols[i]) attribute(index_oid(x.table, x.name), {c.name, c.type, true, std::nullopt, std::nullopt}, i + 1);
    }

    w.into("pg_catalog.pg_attrdef", "oid,adrelid,adnum,adbin");
    for (const auto &[name, t] : all)
        for (std::size_t i = 0; i < t.cols.size(); ++i)
            if (t.cols[i].def) w.row({num(oids.get("default", name + "." + t.cols[i].name)), table_oid(name), num(static_cast<std::int64_t>(i + 1)), t.cols[i].def});

    w.into("information_schema.tables", "table_catalog,table_schema,table_name,table_type,is_insertable_into,is_typed,storage_kind");
    for (const auto &[name, t] : all) w.row({db_name_, schema_of(name), base_of(name), t.kind == "v" ? "VIEW" : "BASE TABLE", yes_no(t.kind != "v"), "NO", t.storage});
    w.into("information_schema.columns", "table_catalog,table_schema,table_name,column_name,ordinal_position,column_default,is_nullable,data_type,"
                                         "character_maximum_length,numeric_precision,numeric_precision_radix,numeric_scale,udt_catalog,udt_schema,udt_name,"
                                         "dtd_identifier,is_self_referencing,is_identity,is_generated,is_updatable,sensitivity_label");
    for (const auto &[name, t] : all) {
        for (std::size_t i = 0; i < t.cols.size(); ++i) {
            const Col &c = t.cols[i];
            const std::int64_t oid = c.type.type->oid;
            const int bits = oid == 20 ? 64 : oid == 23 ? 32 : oid == 21 ? 16 : oid == 701 ? 53 : 0;
            const std::string number = num(static_cast<std::int64_t>(i + 1));
            std::optional<std::string> none;
            w.row({db_name_, schema_of(name), base_of(name), c.name, number, c.def, yes_no(c.nullable), c.type.type->sql_name, c.type.length ? num(c.type.length) : none,
                   bits ? num(bits) : c.type.precision ? num(c.type.precision) : none, bits ? "2" : c.type.precision ? "10" : none,
                   oid == 1700 && c.type.precision ? num(c.type.scale) : bits && oid != 701 ? "0" : none, db_name_, "pg_catalog", c.type.type->name, number, "NO",
                   "NO", "NEVER", yes_no(t.kind != "v"), c.label});
        }
    }
    w.into("pg_catalog.pg_tables", "schemaname,tablename,tableowner,hasindexes,hasrules,hastriggers,rowsecurity");
    for (const auto &[name, t] : all)
        if (t.kind != "v") w.row({schema_of(name), base_of(name), user_, t.indexed ? "1" : "0", "0", "0", "0"});
    for (const char *table : {"pg_catalog.pg_stat_user_tables", "pg_catalog.pg_stat_all_tables"}) {
        w.into(table, "relid,schemaname,relname");
        for (const auto &[name, t] : all)
            if (t.kind != "v") w.row({table_oid(name), schema_of(name), base_of(name)});
    }
    w.into("pg_catalog.pg_views", "schemaname,viewname,viewowner,definition");
    for (const auto &[name, t] : all)
        if (t.kind == "v") w.row({schema_of(name), base_of(name), user_, t.view});
    w.into("information_schema.views", "table_catalog,table_schema,table_name,view_definition,check_option,is_updatable,is_insertable_into");
    for (const auto &[name, t] : all)
        if (t.kind == "v") w.row({db_name_, schema_of(name), base_of(name), t.view, "NONE", "NO", "NO"});

    // Keys and indexes
    const auto numbers = [&](const std::string &table, const std::vector<std::string> &cols) {
        std::vector<std::string> out;
        for (const std::string &c : cols) out.push_back(position(table, c));
        return out;
    };
    const auto names = [](const std::vector<std::string> &cols) {
        std::vector<std::string> out;
        for (const std::string &c : cols) out.push_back(ident(c));
        return joined(out, ", ");
    };
    w.into("pg_catalog.pg_index", "indexrelid,indrelid,indnatts,indnkeyatts,indisunique,indnullsnotdistinct,indisprimary,indisexclusion,indimmediate,"
                                  "indisclustered,indisvalid,indcheckxmin,indisready,indislive,indisreplident,indkey,indcollation,indclass,indoption");
    for (const Index &x : index_list) {
        const std::string n = num(static_cast<std::int64_t>(x.cols.size()));
        const std::string zeros = joined(std::vector<std::string>(x.cols.size(), "0"), " ");
        w.row({index_oid(x.table, x.name), table_oid(x.table), n, n, x.unique ? "1" : "0", "0", x.primary ? "1" : "0", "0", "1", "0", "1", "0", "1", "1", "0",
               joined(numbers(x.table, x.cols), " "), zeros, zeros, zeros});
    }
    w.into("pg_catalog.pg_indexes", "schemaname,tablename,indexname,indexdef");
    for (const Index &x : index_list)
        w.row({schema_of(x.table), base_of(x.table), x.name, std::string("CREATE ") + (x.unique ? "UNIQUE " : "") + "INDEX " + ident(x.name) + " ON " + ident(schema_of(x.table)) + "." + ident(base_of(x.table)) +
                                            " USING btree (" + names(x.cols) + ")"});

    const auto key_name = [](const Key &k) { return k.type == "PRIMARY KEY" ? base_of(k.table) + "_pkey" : k.type == "FOREIGN KEY" ? base_of(k.table) + "_" + k.name : k.name; };
    w.into("pg_catalog.pg_constraint", "oid,conname,connamespace,contype,condeferrable,condeferred,convalidated,conrelid,contypid,conindid,conparentid,confrelid,"
                                       "confupdtype,confdeltype,confmatchtype,conislocal,coninhcount,connoinherit,conkey,confkey,ugarit_definition");
    for (const Key &k : constraints) {
        const bool foreign = k.type == "FOREIGN KEY";
        std::string definition = k.type + " (" + names(k.cols) + ")";
        if (foreign) definition += " REFERENCES " + full_ident(k.other) + "(" + names(k.others) + ")" + (k.rule.empty() ? "" : " ON DELETE " + k.rule);
        std::optional<std::string> others;
        if (foreign) others = array_text(numbers(k.other, k.others));
        const char *rule = k.rule == "CASCADE" ? "c" : k.rule == "SET NULL" ? "n" : k.rule == "RESTRICT" ? "r" : k.rule == "SET DEFAULT" ? "d" : "a";
        w.row({num(oids.get("constraint", k.table + "." + k.name)), key_name(k), schema_oid(schema_of(k.table)), foreign ? "f" : k.type == "PRIMARY KEY" ? "p" : "u", "0", "0", "1",
               table_oid(k.table), "0", index_oid(foreign ? k.other : k.table, foreign ? base_of(k.other) + "_pkey" : key_name(k)), "0", foreign ? table_oid(k.other) : "0",
               foreign ? "a" : " ", foreign ? rule : " ", foreign ? "s" : " ", "1", "0", "1", array_text(numbers(k.table, k.cols)), others, definition});
    }
    w.into("information_schema.table_constraints", "constraint_catalog,constraint_schema,constraint_name,table_catalog,table_schema,table_name,"
                                                   "constraint_type,is_deferrable,initially_deferred,enforced");
    for (const Key &k : constraints) w.row({db_name_, schema_of(k.table), key_name(k), db_name_, schema_of(k.table), base_of(k.table), k.type, "NO", "NO", "YES"});
    w.into("information_schema.key_column_usage", "constraint_catalog,constraint_schema,constraint_name,table_catalog,table_schema,table_name,column_name,"
                                                  "ordinal_position,position_in_unique_constraint,constraint_type,referenced_table_name,referenced_column_name,delete_rule");
    for (const Key &k : constraints) {
        for (std::size_t i = 0; i < k.cols.size(); ++i) {
            const std::string n = num(static_cast<std::int64_t>(i + 1));
            const bool foreign = i < k.others.size();
            std::optional<std::string> none;
            w.row({db_name_, schema_of(k.table), key_name(k), db_name_, schema_of(k.table), base_of(k.table), k.cols[i], n, foreign ? n : none, k.type, foreign ? k.other : none,
                   foreign ? k.others[i] : none, foreign ? k.rule : none});
        }
    }
    w.into("information_schema.constraint_column_usage", "table_catalog,table_schema,table_name,column_name,constraint_catalog,constraint_schema,constraint_name");
    for (const Key &k : constraints)
        for (const std::string &c : k.type == "FOREIGN KEY" ? k.others : k.cols)
            w.row({db_name_, schema_of(k.type == "FOREIGN KEY" ? k.other : k.table), base_of(k.type == "FOREIGN KEY" ? k.other : k.table), c, db_name_,
                   schema_of(k.table), key_name(k)});
    w.into("information_schema.referential_constraints", "constraint_catalog,constraint_schema,constraint_name,unique_constraint_catalog,"
                                                         "unique_constraint_schema,unique_constraint_name,match_option,update_rule,delete_rule");
    for (const Key &k : constraints)
        if (k.type == "FOREIGN KEY") w.row({db_name_, schema_of(k.table), key_name(k), db_name_, schema_of(k.other), base_of(k.other) + "_pkey", "NONE", "NO ACTION", k.rule});

    // Procedures, functions and sequences
    w.into("pg_catalog.pg_proc", "oid,proname,pronamespace,proowner,prolang,procost,prorows,provariadic,prokind,prosecdef,proleakproof,proisstrict,proretset,"
                                 "provolatile,proparallel,pronargs,pronargdefaults,prorettype,proargtypes,prosrc");
    for (const PgRow &r : routines)
        w.row({num(oids.get("routine", text(r, 0))), text(r, 0), pub, owner, "13500", "1", "0", "0", lower(text(r, 1)) == "procedure" ? "p" : "f", "0", "0", "0", "0",
               "v", "u", "0", "0", lower(text(r, 1)) == "procedure" ? "2278" : "25", "", ""});
    w.into("information_schema.routines", "specific_catalog,specific_schema,specific_name,routine_catalog,routine_schema,routine_name,routine_type,"
                                          "routine_body,external_language");
    for (const PgRow &r : routines) w.row({db_name_, schema, text(r, 0), db_name_, schema, text(r, 0), text(r, 1), "EXTERNAL", "UGARITSCRIPT"});
    w.into("information_schema.triggers", "trigger_catalog,trigger_schema,trigger_name,event_manipulation,event_object_catalog,event_object_schema,"
                                          "event_object_table,action_order,action_orientation,action_timing");
    for (const PgRow &r : triggers)
        w.row({db_name_, schema_of(text(r, 1)), text(r, 0), text(r, 3), db_name_, schema_of(text(r, 1)), base_of(text(r, 1)), "1", "ROW", text(r, 2)});
    w.into("pg_catalog.pg_prepared_xacts", "\"transaction\",gid,prepared,owner,database");
    for (std::size_t i = 0; i < prepared.size(); ++i) w.row({num(static_cast<std::int64_t>(i) + 1), prepared[i][0], prepared[i][2], prepared[i][1], db_name_});
    const std::string highest = "9223372036854775807";
    w.into("pg_catalog.pg_sequence", "seqrelid,seqtypid,seqstart,seqincrement,seqmax,seqmin,seqcache,seqcycle");
    for (const PgRow &r : sequences) w.row({num(oids.get("sequence", text(r, 0))), "20", "1", text(r, 2), highest, "1", "1", "0"});
    w.into("pg_catalog.pg_sequences", "schemaname,sequencename,sequenceowner,data_type,start_value,min_value,max_value,increment_by,cycle,cache_size,last_value");
    for (const PgRow &r : sequences) w.row({schema, text(r, 0), user_, "bigint", "1", "1", highest, text(r, 2), "0", "1", r[1]});
    w.into("information_schema.sequences", "sequence_catalog,sequence_schema,sequence_name,data_type,numeric_precision,numeric_precision_radix,numeric_scale,"
                                           "start_value,minimum_value,maximum_value,increment,cycle_option,current_value,increment_by");
    for (const PgRow &r : sequences)
        w.row({db_name_, schema, text(r, 0), "bigint", "64", "2", "0", "1", "1", highest, text(r, 2), "NO", r[1], r[2]});

    sqlite3_exec(db_, error.empty() ? "COMMIT" : "ROLLBACK", nullptr, nullptr, nullptr);
    if (error.empty()) loaded_ = now;
    return error.empty();
}

PgResult PgCatalog::query(std::string_view sql) {
    PgResult out;
    std::string error;
    if (!open(error) || !load(error)) {
        out.sqlstate = "XX000";
        out.error = "The system tables could not be read: " + error;
        return out;
    }
    Tokens tokens = tokenize(sql);
    if (!balanced(tokens)) {
        out.sqlstate = "42601";
        out.error = "syntax error: the brackets do not match";
        return out;
    }
    expand_arrays(tokens);
    table_functions(tokens);
    const std::string translated = to_sql(rewrite(std::move(tokens), {user_, db_name_}));
    sqlite3_stmt *st = nullptr;
    const auto fail = [&] {
        out = {};
        out.sqlstate = "0A000";
        out.error = std::string("This query on the system tables is not supported: ") + sqlite3_errmsg(db_);
        sqlite3_finalize(st);
        return out;
    };
    if (sqlite3_prepare_v2(db_, translated.c_str(), -1, &st, nullptr) != SQLITE_OK || st == nullptr) return fail();
    const int n = sqlite3_column_count(st);
    out.has_rows = true;
    std::vector<bool> open_type(static_cast<std::size_t>(n), false);
    for (int i = 0; i < n; ++i) {
        const char *declared = sqlite3_column_decltype(st, i);
        PgColumnDesc c;
        c.name = sqlite3_column_name(st, i);
        // Without AS, SQLite names a column after its expression and PostgreSQL after its function.
        const Tokens parts = tokenize(c.name);
        if (parts.size() > 1 && parts[0].kind == Kind::word && parts.back().low == ")" && is(parts, 1, "(")) c.name = parts[0].low;
        open_type[static_cast<std::size_t>(i)] = declared == nullptr;
        for (const TypeInfo &t : kTypes) {
            if (declared != nullptr && std::string_view(declared) == t.sqlite) {
                c.type_oid = t.oid;
                c.type_size = t.size;
            }
        }
        out.cols.push_back(c);
    }
    int step = 0;
    while ((step = sqlite3_step(st)) == SQLITE_ROW) {
        PgRow row;
        for (int i = 0; i < n; ++i) {
            const auto k = static_cast<std::size_t>(i);
            const int type = sqlite3_column_type(st, i);
            if (type == SQLITE_NULL) {
                row.push_back(std::nullopt);
                continue;
            }
            const auto *p = reinterpret_cast<const char *>(sqlite3_column_text(st, i));
            std::string value(p, static_cast<std::size_t>(sqlite3_column_bytes(st, i)));
            if (out.cols[k].type_oid == 16) value = value == "0" ? "f" : "t";
            else if (open_type[k] && type == SQLITE_INTEGER) out.cols[k] = {out.cols[k].name, 20, 8};
            open_type[k] = false;
            row.push_back(std::move(value));
        }
        out.rows.push_back(std::move(row));
    }
    if (step != SQLITE_DONE) return fail();
    sqlite3_finalize(st);
    // A column of numbers whose expression also gives a text is a text.
    for (std::size_t k = 0; k < out.cols.size(); ++k) {
        if (out.cols[k].type_oid != 20) continue;
        for (const PgRow &row : out.rows)
            if (row[k] && row[k]->find_first_not_of("-0123456789") != std::string::npos) out.cols[k] = {out.cols[k].name, 25, -1};
    }
    out.tag = "SELECT " + std::to_string(out.rows.size());
    return out;
}

} // namespace ugarit::connectors::pgproxy
