package ugarit.jdbc;

import java.lang.reflect.Method;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.ResultSet;
import java.sql.RowIdLifetime;
import java.sql.SQLException;
import java.sql.Types;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Set;

/** The methods of java.sql.DatabaseMetaData, read from information_schema. */
final class UgaritMetaData implements Proxies.Fallback {
    private final UgaritConnection connection;
    private final Connection owner;

    UgaritMetaData(UgaritConnection connection, Connection owner) {
        this.connection = connection;
        this.owner = owner;
    }

    // ---- Facts ----

    private static final Set<String> TRUE = Set.of(
        "allTablesAreSelectable", "nullsAreSortedLow", "nullPlusNonNullIsNull",
        "storesLowerCaseIdentifiers", "supportsMixedCaseQuotedIdentifiers", "supportsAlterTableWithAddColumn",
        "supportsAlterTableWithDropColumn", "supportsANSI92EntryLevelSQL", "supportsBatchUpdates", "supportsColumnAliasing",
        "supportsCoreSQLGrammar", "supportsCorrelatedSubqueries", "supportsDataDefinitionAndDataManipulationTransactions",
        "supportsExpressionsInOrderBy", "supportsGroupBy", "supportsGroupByBeyondSelect", "supportsIntegrityEnhancementFacility",
        "supportsLimitedOuterJoins", "supportsMinimumSQLGrammar", "supportsMultipleTransactions", "supportsNonNullableColumns",
        "supportsOpenCursorsAcrossCommit", "supportsOpenCursorsAcrossRollback", "supportsOpenStatementsAcrossCommit",
        "supportsOpenStatementsAcrossRollback", "supportsOrderByUnrelated", "supportsOuterJoins", "supportsSavepoints",
        "supportsSchemasInDataManipulation", "supportsSchemasInIndexDefinitions", "supportsSchemasInPrivilegeDefinitions",
        "supportsSchemasInTableDefinitions", "supportsSubqueriesInComparisons", "supportsSubqueriesInExists", "supportsSubqueriesInIns",
        "supportsTableCorrelationNames", "supportsTransactions", "supportsUnion", "supportsUnionAll");

    /** Yes or no questions are no, limits are 0 (none or not known), and lists are empty, unless said otherwise. */
    @Override
    public Object call(Method method, Object[] arguments) throws SQLException {
        String name = method.getName();
        Class<?> type = method.getReturnType();
        if (type == boolean.class) return TRUE.contains(name);
        if (type == int.class) return name.endsWith("NameLength") ? 128 : 0;
        if (type == long.class) return 0L;
        if (type == String.class) return "";
        if (type == ResultSet.class) return empty(name);
        throw Proxies.unsupported(name);
    }

    String getURL() {
        return connection.url;
    }

    String getUserName() {
        return connection.user;
    }

    Connection getConnection() {
        return owner;
    }

    String getDatabaseProductName() {
        return "UgaritDB";
    }

    String getDatabaseProductVersion() throws SQLException {
        return connection.run("SELECT version()").rows()[0][0].toString();
    }

    int getDatabaseMajorVersion() {
        return 1;
    }

    String getDriverName() {
        return "UgaritDB JDBC driver";
    }

    String getDriverVersion() {
        return Driver.MAJOR + "." + Driver.MINOR;
    }

    int getDriverMajorVersion() {
        return Driver.MAJOR;
    }

    int getDriverMinorVersion() {
        return Driver.MINOR;
    }

    int getJDBCMajorVersion() {
        return 4;
    }

    int getJDBCMinorVersion() {
        return 2;
    }

    String getIdentifierQuoteString() {
        return "\"";
    }

    String getSearchStringEscape() {
        return "\\";
    }

    String getSchemaTerm() {
        return "schema";
    }

    String getProcedureTerm() {
        return "procedure";
    }

    String getSQLKeywords() {
        return "ANALYZE,BLOB,IFNULL,INDEX,LIMIT,OFFSET,REFRESH,TEXT,UGARITSCRIPT,VACUUM";
    }

    String getNumericFunctions() {
        return "ABS,CEILING,EXP,FLOOR,LOG,LOG10,MOD,PI,POWER,ROUND,SIGN,SQRT,TRUNCATE";
    }

    String getStringFunctions() {
        return "ASCII,CONCAT,LCASE,LEFT,LENGTH,LTRIM,REPEAT,REPLACE,RIGHT,RTRIM,SUBSTRING,UCASE";
    }

    String getSystemFunctions() {
        return "IFNULL";
    }

    String getTimeDateFunctions() {
        return "NOW";
    }

    int getMaxStatementLength() {
        return 1024 * 1024;
    }

    int getDefaultTransactionIsolation() {
        return Connection.TRANSACTION_REPEATABLE_READ;
    }

    boolean supportsTransactionIsolationLevel(int level) {
        return level == Connection.TRANSACTION_READ_UNCOMMITTED || level == Connection.TRANSACTION_READ_COMMITTED
            || level == Connection.TRANSACTION_REPEATABLE_READ;
    }

    int getResultSetHoldability() {
        return ResultSet.HOLD_CURSORS_OVER_COMMIT;
    }

    boolean supportsResultSetHoldability(int value) {
        return value == ResultSet.HOLD_CURSORS_OVER_COMMIT;
    }

    boolean supportsResultSetType(int type) {
        return type != ResultSet.TYPE_SCROLL_SENSITIVE;
    }

    boolean supportsResultSetConcurrency(int type, int concurrency) {
        return supportsResultSetType(type) && concurrency == ResultSet.CONCUR_READ_ONLY;
    }

    int getSQLStateType() {
        return DatabaseMetaData.sqlStateSQL;
    }

    RowIdLifetime getRowIdLifetime() {
        return RowIdLifetime.ROWID_UNSUPPORTED;
    }

    // ---- Lists ----

    /** Rows in the making. A column whose name starts with # is a number. */
    private static final class Rows {
        final String[] names;
        final int[] types;
        final List<Object[]> rows = new ArrayList<>();

        Rows(String... columns) {
            names = new String[columns.length];
            types = new int[columns.length];
            for (int i = 0; i < columns.length; i++) {
                boolean number = columns[i].startsWith("#");
                names[i] = number ? columns[i].substring(1) : columns[i];
                types[i] = number ? Wire.INT64 : Wire.TEXT;
            }
        }

        void add(Object... cells) {
            if (cells.length != names.length) throw new IllegalStateException("A row of a catalog list has the wrong size");
            for (int i = 0; i < cells.length; i++) {
                if (cells[i] instanceof Integer number) cells[i] = number.longValue();
            }
            rows.add(cells);
        }

        ResultSet done(int... order) {
            Comparator<Object[]> sort = null;
            for (int column : order) {
                Comparator<Object[]> next = (left, right) -> left[column] instanceof Long number
                    ? number.compareTo((Long) right[column]) : String.valueOf(left[column]).compareTo(String.valueOf(right[column]));
                sort = sort == null ? next : sort.thenComparing(next);
            }
            if (sort != null) rows.sort(sort);
            return Proxies.wrap(ResultSet.class, new UgaritResultSet(new Wire.Result(0, names, types, rows.toArray(new Object[0][])), null));
        }
    }

    private static ResultSet empty(String list) throws SQLException {
        return new Rows(switch (list) {
            case "getCatalogs" -> new String[] {"TABLE_CAT"};
            case "getClientInfoProperties" -> new String[] {"NAME", "#MAX_LEN", "DEFAULT_VALUE", "DESCRIPTION"};
            case "getTablePrivileges" ->
                new String[] {"TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME", "GRANTOR", "GRANTEE", "PRIVILEGE", "IS_GRANTABLE"};
            case "getColumnPrivileges" ->
                new String[] {"TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME", "COLUMN_NAME", "GRANTOR", "GRANTEE", "PRIVILEGE", "IS_GRANTABLE"};
            case "getVersionColumns" ->
                new String[] {"#SCOPE", "COLUMN_NAME", "#DATA_TYPE", "TYPE_NAME", "#COLUMN_SIZE", "#BUFFER_LENGTH", "#DECIMAL_DIGITS", "#PSEUDO_COLUMN"};
            case "getUDTs" -> new String[] {"TYPE_CAT", "TYPE_SCHEM", "TYPE_NAME", "CLASS_NAME", "#DATA_TYPE", "REMARKS", "#BASE_TYPE"};
            case "getSuperTypes" ->
                new String[] {"TYPE_CAT", "TYPE_SCHEM", "TYPE_NAME", "SUPERTYPE_CAT", "SUPERTYPE_SCHEM", "SUPERTYPE_NAME"};
            case "getSuperTables" -> new String[] {"TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME", "SUPERTABLE_NAME"};
            case "getProcedureColumns" -> new String[] {
                "PROCEDURE_CAT", "PROCEDURE_SCHEM", "PROCEDURE_NAME", "COLUMN_NAME", "#COLUMN_TYPE", "#DATA_TYPE", "TYPE_NAME", "#PRECISION",
                "#LENGTH", "#SCALE", "#RADIX", "#NULLABLE", "REMARKS", "COLUMN_DEF", "#SQL_DATA_TYPE", "#SQL_DATETIME_SUB",
                "#CHAR_OCTET_LENGTH", "#ORDINAL_POSITION", "IS_NULLABLE", "SPECIFIC_NAME"};
            case "getFunctionColumns" -> new String[] {
                "FUNCTION_CAT", "FUNCTION_SCHEM", "FUNCTION_NAME", "COLUMN_NAME", "#COLUMN_TYPE", "#DATA_TYPE", "TYPE_NAME", "#PRECISION",
                "#LENGTH", "#SCALE", "#RADIX", "#NULLABLE", "REMARKS", "#CHAR_OCTET_LENGTH", "#ORDINAL_POSITION", "IS_NULLABLE", "SPECIFIC_NAME"};
            default -> throw Proxies.unsupported(list);
        }).done();
    }

    /** An object of the schema public has a name without a schema. */
    private record Name(String schema, String name) {
        static Name of(Object full) {
            String text = (String) full;
            int dot = text.indexOf('.');
            return dot < 0 ? new Name("public", text) : new Name(text.substring(0, dot), text.substring(dot + 1));
        }

        boolean like(String schemaPattern, String pattern) {
            return UgaritMetaData.like(schema, schemaPattern) && UgaritMetaData.like(name, pattern);
        }

        boolean is(String wantedSchema, String wanted) {
            return (wantedSchema == null || wantedSchema.equals(schema)) && (wanted == null || wanted.equals(name));
        }
    }

    /** SQL LIKE with a backslash as escape. No pattern fits everything. */
    static boolean like(String text, String pattern) {
        if (pattern == null) return true;
        boolean[] at = new boolean[text.length() + 1]; // at[i]: the pattern so far fits the first i characters.
        at[0] = true;
        for (int p = 0; p < pattern.length(); p++) {
            char c = pattern.charAt(p);
            if (c == '%') {
                for (int i = 1; i < at.length; i++) at[i] |= at[i - 1];
                continue;
            }
            boolean any = c == '_';
            if (c == '\\' && p + 1 < pattern.length()) c = pattern.charAt(++p);
            for (int i = at.length - 1; i > 0; i--) at[i] = at[i - 1] && (any || text.charAt(i - 1) == c);
            at[0] = false;
        }
        return at[text.length()];
    }

    private Object[][] read(String sql) throws SQLException {
        return connection.run(sql).rows();
    }

    ResultSet getSchemas() throws SQLException {
        return getSchemas(null, null);
    }

    ResultSet getSchemas(String catalog, String pattern) throws SQLException {
        Rows out = new Rows("TABLE_SCHEM", "TABLE_CATALOG");
        for (Object[] row : read("SELECT schema_name FROM information_schema.schemata")) {
            if (like((String) row[0], pattern)) out.add(row[0], null);
        }
        return out.done(0);
    }

    ResultSet getTableTypes() {
        Rows out = new Rows("TABLE_TYPE");
        out.add("TABLE");
        out.add("VIEW");
        return out.done();
    }

    ResultSet getTables(String catalog, String schema, String table, String[] types) throws SQLException {
        Rows out = new Rows("TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME", "TABLE_TYPE", "REMARKS", "TYPE_CAT", "TYPE_SCHEM", "TYPE_NAME",
            "SELF_REFERENCING_COL_NAME", "REF_GENERATION");
        for (Object[] row : read("SELECT table_name, table_type, storage_kind FROM information_schema.tables")) {
            Name name = Name.of(row[0]);
            String type = "VIEW".equals(row[1]) ? "VIEW" : "TABLE";
            if (!name.like(schema, table) || (types != null && !Arrays.asList(types).contains(type))) continue;
            out.add(null, name.schema, name.name, type, type.equals("TABLE") ? row[2] : null, null, null, null, null, null);
        }
        return out.done(3, 1, 2);
    }

    private record Type(String name, int type, int size, String quote, String parameters, int scale, int radix) {}

    private static final Type[] TYPES = {
        new Type("BIGINT", Types.BIGINT, 19, null, null, 0, 10),
        new Type("DECIMAL", Types.DECIMAL, 18, "'", "precision,scale", 18, 10),
        new Type("INTEGER", Types.INTEGER, 10, null, null, 0, 10),
        new Type("DOUBLE", Types.DOUBLE, 15, null, null, 0, 10),
        new Type("TEXT", Types.VARCHAR, 16777216, "'", null, 0, 0),
        new Type("VARCHAR", Types.VARCHAR, 16777216, "'", null, 0, 0),
        new Type("BOOLEAN", Types.BOOLEAN, 1, null, null, 0, 0),
        new Type("DATE", Types.DATE, 10, "'", null, 0, 0),
        new Type("TIMESTAMP", Types.TIMESTAMP, 19, "'", null, 0, 0),
        new Type("BLOB", Types.BLOB, 16777216, null, null, 0, 0),
    };

    /** The entry for a type of information_schema.columns, with the size of DECIMAL(p,s). */
    private static Type type(String name) {
        int bracket = name.indexOf('(');
        String base = bracket < 0 ? name : name.substring(0, bracket);
        for (Type entry : TYPES) {
            if (!entry.name.equals(base)) continue;
            if (entry.type != Types.DECIMAL) return entry;
            if (bracket < 0) return new Type(base, entry.type, 18, "'", null, 0, 10);
            String[] size = name.substring(bracket + 1, name.length() - 1).split(",");
            return new Type(base, entry.type, Integer.parseInt(size[0].trim()), "'", null, size.length > 1 ? Integer.parseInt(size[1].trim()) : 0, 10);
        }
        return new Type("TEXT", Types.VARCHAR, 16777216, "'", null, 0, 0);
    }

    ResultSet getTypeInfo() {
        Rows out = new Rows("TYPE_NAME", "#DATA_TYPE", "#PRECISION", "LITERAL_PREFIX", "LITERAL_SUFFIX", "CREATE_PARAMS", "#NULLABLE",
            "CASE_SENSITIVE", "#SEARCHABLE", "UNSIGNED_ATTRIBUTE", "FIXED_PREC_SCALE", "AUTO_INCREMENT", "LOCAL_TYPE_NAME", "#MINIMUM_SCALE",
            "#MAXIMUM_SCALE", "#SQL_DATA_TYPE", "#SQL_DATETIME_SUB", "#NUM_PREC_RADIX");
        for (Type type : TYPES) {
            out.add(type.name, type.type, type.size, type.quote, type.quote, type.parameters, DatabaseMetaData.typeNullable,
                type.type == Types.VARCHAR ? "true" : "false", type.type == Types.BLOB ? DatabaseMetaData.typePredNone : DatabaseMetaData.typeSearchable,
                "false", "false", "false", null, 0, type.scale, null, null, type.radix);
        }
        return out.done(1);
    }

    ResultSet getColumns(String catalog, String schema, String table, String column) throws SQLException {
        Rows out = new Rows("TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME", "COLUMN_NAME", "#DATA_TYPE", "TYPE_NAME", "#COLUMN_SIZE", "#BUFFER_LENGTH",
            "#DECIMAL_DIGITS", "#NUM_PREC_RADIX", "#NULLABLE", "REMARKS", "COLUMN_DEF", "#SQL_DATA_TYPE", "#SQL_DATETIME_SUB",
            "#CHAR_OCTET_LENGTH", "#ORDINAL_POSITION", "IS_NULLABLE", "SCOPE_CATALOG", "SCOPE_SCHEMA", "SCOPE_TABLE", "#SOURCE_DATA_TYPE",
            "IS_AUTOINCREMENT", "IS_GENERATEDCOLUMN");
        for (Object[] row : read("SELECT table_name, column_name, ordinal_position, data_type, is_nullable, column_default FROM information_schema.columns")) {
            Name name = Name.of(row[0]);
            if (!name.like(schema, table) || !like((String) row[1], column)) continue;
            Type type = type((String) row[3]);
            boolean nullable = "YES".equals(row[4]);
            out.add(null, name.schema, name.name, row[1], type.type, type.name, type.size, null, type.radix == 0 ? null : type.scale,
                type.radix == 0 ? null : type.radix, nullable ? DatabaseMetaData.columnNullable : DatabaseMetaData.columnNoNulls, null, row[5],
                null, null, type.type == Types.VARCHAR ? type.size : null, row[2], nullable ? "YES" : "NO", null, null, null, null, "NO", "NO");
        }
        return out.done(1, 2, 16);
    }

    private Object[][] keys(String type) throws SQLException {
        return read("SELECT table_name, constraint_name, column_name, ordinal_position, referenced_table_name, referenced_column_name, delete_rule "
            + "FROM information_schema.key_column_usage WHERE constraint_type = '" + type + "'");
    }

    ResultSet getPrimaryKeys(String catalog, String schema, String table) throws SQLException {
        Rows out = new Rows("TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME", "COLUMN_NAME", "#KEY_SEQ", "PK_NAME");
        for (Object[] row : keys("PRIMARY KEY")) {
            Name name = Name.of(row[0]);
            if (name.is(schema, table)) out.add(null, name.schema, name.name, row[2], row[3], row[1]);
        }
        return out.done(3);
    }

    private Rows foreignKeys(String parentSchema, String parent, String schema, String table) throws SQLException {
        Rows out = new Rows("PKTABLE_CAT", "PKTABLE_SCHEM", "PKTABLE_NAME", "PKCOLUMN_NAME", "FKTABLE_CAT", "FKTABLE_SCHEM", "FKTABLE_NAME",
            "FKCOLUMN_NAME", "#KEY_SEQ", "#UPDATE_RULE", "#DELETE_RULE", "FK_NAME", "PK_NAME", "#DEFERRABILITY");
        for (Object[] row : keys("FOREIGN KEY")) {
            Name from = Name.of(row[0]);
            Name to = Name.of(row[4]);
            if (!from.is(schema, table) || !to.is(parentSchema, parent)) continue;
            out.add(null, to.schema, to.name, row[5], null, from.schema, from.name, row[2], row[3], DatabaseMetaData.importedKeyRestrict,
                "CASCADE".equals(row[6]) ? DatabaseMetaData.importedKeyCascade : DatabaseMetaData.importedKeyRestrict, row[1], null,
                DatabaseMetaData.importedKeyNotDeferrable);
        }
        return out;
    }

    ResultSet getImportedKeys(String catalog, String schema, String table) throws SQLException {
        return foreignKeys(null, null, schema, table).done(1, 2, 11, 8);
    }

    ResultSet getExportedKeys(String catalog, String schema, String table) throws SQLException {
        return foreignKeys(schema, table, null, null).done(5, 6, 11, 8);
    }

    ResultSet getCrossReference(String parentCatalog, String parentSchema, String parent, String catalog, String schema, String table)
        throws SQLException {
        return foreignKeys(parentSchema, parent, schema, table).done(5, 6, 11, 8);
    }

    ResultSet getIndexInfo(String catalog, String schema, String table, boolean unique, boolean approximate) throws SQLException {
        Rows out = new Rows("TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME", "NON_UNIQUE", "INDEX_QUALIFIER", "INDEX_NAME", "#TYPE", "#ORDINAL_POSITION",
            "COLUMN_NAME", "ASC_OR_DESC", "#CARDINALITY", "#PAGES", "FILTER_CONDITION");
        for (Object[] row : keys("PRIMARY KEY")) {
            Name name = Name.of(row[0]);
            if (!name.is(schema, table)) continue;
            out.add(null, name.schema, name.name, "false", null, "PRIMARY", (int) DatabaseMetaData.tableIndexOther, row[3], row[2], "A", 0, 0, null);
        }
        for (Object[] row : read("SELECT table_name, index_name, column_name, ordinal_position, is_unique FROM information_schema.indexes")) {
            Name name = Name.of(row[0]);
            boolean single = Boolean.TRUE.equals(row[4]);
            if (!name.is(schema, table) || (unique && !single)) continue;
            out.add(null, name.schema, name.name, single ? "false" : "true", null, row[1], (int) DatabaseMetaData.tableIndexOther, row[3], row[2],
                "A", 0, 0, null);
        }
        return out.done(3, 5, 7);
    }

    ResultSet getBestRowIdentifier(String catalog, String schema, String table, int scope, boolean nullable) throws SQLException {
        Rows out = new Rows("#SCOPE", "COLUMN_NAME", "#DATA_TYPE", "TYPE_NAME", "#COLUMN_SIZE", "#BUFFER_LENGTH", "#DECIMAL_DIGITS", "#PSEUDO_COLUMN");
        Object[][] columns = read("SELECT table_name, column_name, data_type FROM information_schema.columns");
        for (Object[] key : keys("PRIMARY KEY")) {
            if (!Name.of(key[0]).is(schema, table)) continue;
            for (Object[] row : columns) {
                if (!row[0].equals(key[0]) || !row[1].equals(key[2])) continue;
                Type type = type((String) row[2]);
                out.add(DatabaseMetaData.bestRowSession, row[1], type.type, type.name, type.size, null, type.scale, DatabaseMetaData.bestRowNotPseudo);
            }
        }
        return out.done();
    }

    ResultSet getProcedures(String catalog, String schema, String pattern) throws SQLException {
        Rows out = new Rows("PROCEDURE_CAT", "PROCEDURE_SCHEM", "PROCEDURE_NAME", "RESERVED1", "RESERVED2", "RESERVED3", "REMARKS",
            "#PROCEDURE_TYPE", "SPECIFIC_NAME");
        for (Name name : routines("PROCEDURE", schema, pattern)) {
            out.add(null, name.schema, name.name, null, null, null, null, DatabaseMetaData.procedureResultUnknown, name.name);
        }
        return out.done(1, 2);
    }

    ResultSet getFunctions(String catalog, String schema, String pattern) throws SQLException {
        Rows out = new Rows("FUNCTION_CAT", "FUNCTION_SCHEM", "FUNCTION_NAME", "REMARKS", "#FUNCTION_TYPE", "SPECIFIC_NAME");
        for (Name name : routines("FUNCTION", schema, pattern)) {
            out.add(null, name.schema, name.name, null, DatabaseMetaData.functionResultUnknown, name.name);
        }
        return out.done(1, 2);
    }

    private List<Name> routines(String type, String schema, String pattern) throws SQLException {
        List<Name> out = new ArrayList<>();
        for (Object[] row : read("SELECT routine_name FROM information_schema.routines WHERE routine_type = '" + type + "'")) {
            Name name = Name.of(row[0]);
            if (name.like(schema, pattern)) out.add(name);
        }
        return out;
    }
}
