package ugarit.jdbc;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.Reader;
import java.io.StringReader;
import java.lang.reflect.Method;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.sql.Blob;
import java.sql.Date;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLDataException;
import java.sql.SQLException;
import java.sql.SQLWarning;
import java.sql.Statement;
import java.sql.Time;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Calendar;
import java.util.HexFormat;
import java.util.Map;
import javax.sql.rowset.serial.SerialBlob;

/** The methods of java.sql.ResultSet. All rows are in memory, so it can move freely. */
final class UgaritResultSet implements Proxies.Fallback {
    private final Wire.Result result;
    private final UgaritStatement statement;
    private int row = -1;
    private boolean wasNull;
    private boolean closed;

    UgaritResultSet(Wire.Result result, UgaritStatement statement) {
        this.result = result;
        this.statement = statement;
    }

    /** Methods with the name of a column call the one with its number. */
    @Override
    public Object call(Method method, Object[] arguments) throws SQLException {
        Class<?>[] types = method.getParameterTypes();
        if (types.length > 0 && types[0] == String.class && method.getName().startsWith("get")) {
            types[0] = int.class;
            try {
                Method byNumber = Proxies.find(UgaritResultSet.class, ResultSet.class.getMethod(method.getName(), types));
                if (byNumber != null) {
                    Object[] changed = arguments.clone();
                    changed[0] = findColumn((String) arguments[0]);
                    return Proxies.invoke(byNumber, this, changed);
                }
            } catch (NoSuchMethodException none) {
                // Not supported either way.
            }
        }
        throw Proxies.unsupported(method.getName() + " of a result");
    }

    private void check() throws SQLException {
        if (closed) throw new SQLException("The result is closed", "24000");
    }

    int findColumn(String name) throws SQLException {
        check();
        for (int i = 0; i < result.names().length; i++) {
            if (result.names()[i].equalsIgnoreCase(name)) return i + 1;
        }
        throw new SQLException("There is no column " + name, "42S22");
    }

    // ---- Moving ----

    private boolean move(long target) throws SQLException {
        check();
        row = (int) Math.max(-1, Math.min(target, result.rows().length));
        return row >= 0 && row < result.rows().length;
    }

    boolean next() throws SQLException {
        return move(row + 1L);
    }

    boolean previous() throws SQLException {
        return move(row - 1L);
    }

    boolean first() throws SQLException {
        return move(0);
    }

    boolean last() throws SQLException {
        return move(result.rows().length - 1L);
    }

    boolean absolute(int number) throws SQLException {
        return move(number >= 0 ? number - 1L : (long) result.rows().length + number);
    }

    boolean relative(int count) throws SQLException {
        return move((long) row + count);
    }

    void beforeFirst() throws SQLException {
        move(-1);
    }

    void afterLast() throws SQLException {
        move(result.rows().length);
    }

    boolean isBeforeFirst() throws SQLException {
        check();
        return row < 0 && result.rows().length > 0;
    }

    boolean isAfterLast() throws SQLException {
        check();
        return row == result.rows().length && result.rows().length > 0;
    }

    boolean isFirst() throws SQLException {
        check();
        return row == 0 && result.rows().length > 0;
    }

    boolean isLast() throws SQLException {
        check();
        return row >= 0 && row == result.rows().length - 1;
    }

    int getRow() throws SQLException {
        check();
        return row >= 0 && row < result.rows().length ? row + 1 : 0;
    }

    // ---- Values ----

    private Object cell(int column) throws SQLException {
        check();
        if (row < 0 || row >= result.rows().length) throw new SQLException("There is no current row", "24000");
        if (column < 1 || column > result.names().length) throw new SQLException("There is no column " + column, "07009");
        Object value = result.rows()[row][column - 1];
        wasNull = value == null;
        return value;
    }

    /** Bytes are shown as \\x00ff. */
    private static String text(Object value) {
        return value instanceof byte[] bytes ? "\\x" + HexFormat.of().formatHex(bytes) : value.toString();
    }

    byte[] getBytes(int column) throws SQLException {
        Object value = cell(column);
        if (value == null) return null;
        return value instanceof byte[] bytes ? bytes.clone() : value.toString().getBytes(StandardCharsets.UTF_8);
    }

    InputStream getBinaryStream(int column) throws SQLException {
        byte[] value = getBytes(column);
        return value == null ? null : new ByteArrayInputStream(value);
    }

    Blob getBlob(int column) throws SQLException {
        byte[] value = getBytes(column);
        return value == null ? null : new SerialBlob(value);
    }

    boolean wasNull() {
        return wasNull;
    }

    Object getObject(int column) throws SQLException {
        Object value = cell(column);
        return value == null ? null : switch (result.types()[column - 1]) {
            case Wire.DECIMAL -> getBigDecimal(column);
            case Wire.DATE -> getDate(column);
            case Wire.TIMESTAMP -> getTimestamp(column);
            default -> value;
        };
    }

    Object getObject(int column, Map<String, Class<?>> types) throws SQLException {
        return getObject(column);
    }

    String getString(int column) throws SQLException {
        Object value = cell(column);
        return value == null ? null : text(value);
    }

    String getNString(int column) throws SQLException {
        return getString(column);
    }

    Reader getCharacterStream(int column) throws SQLException {
        String value = getString(column);
        return value == null ? null : new StringReader(value);
    }

    boolean getBoolean(int column) throws SQLException {
        Object value = cell(column);
        if (value == null) return false;
        if (value instanceof Boolean flag) return flag;
        String text = value.toString().trim();
        if (text.equals("1") || text.equals("1.0") || text.equalsIgnoreCase("true")) return true;
        if (text.equals("0") || text.equals("0.0") || text.equalsIgnoreCase("false")) return false;
        throw new SQLDataException("The value is not a BOOLEAN: " + text, "22018");
    }

    BigDecimal getBigDecimal(int column) throws SQLException {
        Object value = cell(column);
        if (value == null) return null;
        if (value instanceof Boolean flag) return flag ? BigDecimal.ONE : BigDecimal.ZERO;
        try {
            return new BigDecimal(value.toString().trim());
        } catch (NumberFormatException error) {
            throw new SQLDataException("The value is not a number: " + value, "22018", error);
        }
    }

    BigDecimal getBigDecimal(int column, int scale) throws SQLException {
        BigDecimal value = getBigDecimal(column);
        return value == null ? null : value.setScale(scale, RoundingMode.HALF_UP);
    }

    private long whole(int column, long low, long high) throws SQLException {
        Object value = cell(column);
        long out;
        if (value == null) return 0;
        if (value instanceof Long number) {
            out = number;
        } else {
            BigDecimal number = getBigDecimal(column).setScale(0, RoundingMode.DOWN);
            if (number.precision() > 19 || number.toBigInteger().bitLength() > 63) throw range(number);
            out = number.longValue();
        }
        if (out < low || out > high) throw range(out);
        return out;
    }

    private static SQLException range(Object value) {
        return new SQLDataException("The value is out of range: " + value, "22003");
    }

    long getLong(int column) throws SQLException {
        return whole(column, Long.MIN_VALUE, Long.MAX_VALUE);
    }

    int getInt(int column) throws SQLException {
        return (int) whole(column, Integer.MIN_VALUE, Integer.MAX_VALUE);
    }

    short getShort(int column) throws SQLException {
        return (short) whole(column, Short.MIN_VALUE, Short.MAX_VALUE);
    }

    byte getByte(int column) throws SQLException {
        return (byte) whole(column, Byte.MIN_VALUE, Byte.MAX_VALUE);
    }

    double getDouble(int column) throws SQLException {
        Object value = cell(column);
        if (value instanceof Double number) return number;
        return value == null ? 0 : getBigDecimal(column).doubleValue();
    }

    float getFloat(int column) throws SQLException {
        return (float) getDouble(column);
    }

    private LocalDateTime time(int column) throws SQLException {
        Object value = cell(column);
        if (value == null) return null;
        String text = value.toString().trim();
        try {
            return text.length() == 10 ? LocalDate.parse(text).atStartOfDay() : LocalDateTime.parse(text.replace(' ', 'T'));
        } catch (DateTimeException error) {
            throw new SQLDataException("The value is not a date: " + text, "22007", error);
        }
    }

    Date getDate(int column) throws SQLException {
        LocalDateTime value = time(column);
        return value == null ? null : Date.valueOf(value.toLocalDate());
    }

    Date getDate(int column, Calendar zone) throws SQLException {
        Timestamp value = getTimestamp(column, zone);
        return value == null ? null : new Date(value.getTime());
    }

    Time getTime(int column) throws SQLException {
        LocalTime value = localTime(column);
        return value == null ? null : Time.valueOf(value);
    }

    private LocalTime localTime(int column) throws SQLException {
        Object value = cell(column);
        if (value instanceof String text && text.length() == 8 && text.charAt(2) == ':') return LocalTime.parse(text);
        LocalDateTime moment = time(column);
        return moment == null ? null : moment.toLocalTime();
    }

    Timestamp getTimestamp(int column) throws SQLException {
        LocalDateTime value = time(column);
        return value == null ? null : Timestamp.valueOf(value);
    }

    Timestamp getTimestamp(int column, Calendar zone) throws SQLException {
        LocalDateTime value = time(column);
        if (value == null || zone == null) return value == null ? null : Timestamp.valueOf(value);
        return Timestamp.from(value.atZone(zone.getTimeZone().toZoneId()).toInstant());
    }

    <T> T getObject(int column, Class<T> type) throws SQLException {
        Object value = cell(column);
        if (value == null) return null;
        Object out;
        if (type.isInstance(value)) out = value;
        else if (type == String.class) out = text(value);
        else if (type == byte[].class) out = getBytes(column);
        else if (type == Blob.class) out = getBlob(column);
        else if (type == Long.class) out = getLong(column);
        else if (type == Integer.class) out = getInt(column);
        else if (type == Short.class) out = getShort(column);
        else if (type == Byte.class) out = getByte(column);
        else if (type == Double.class) out = getDouble(column);
        else if (type == Float.class) out = getFloat(column);
        else if (type == Boolean.class) out = getBoolean(column);
        else if (type == BigDecimal.class) out = getBigDecimal(column);
        else if (type == Date.class) out = getDate(column);
        else if (type == Time.class) out = getTime(column);
        else if (type == Timestamp.class) out = getTimestamp(column);
        else if (type == LocalDate.class) out = time(column).toLocalDate();
        else if (type == LocalDateTime.class) out = time(column);
        else if (type == LocalTime.class) out = localTime(column);
        else if (type == Instant.class) out = time(column).toInstant(ZoneOffset.UTC);
        else if (type == OffsetDateTime.class) out = time(column).atOffset(ZoneOffset.UTC);
        else throw Proxies.unsupported("values of the type " + type.getName());
        return type.cast(out);
    }

    // ---- The result itself ----

    void close() {
        if (closed) return;
        closed = true;
        if (statement != null) statement.resultClosed();
    }

    boolean isClosed() {
        return closed;
    }

    Statement getStatement() {
        return statement == null ? null : statement.statement();
    }

    int getType() {
        return ResultSet.TYPE_SCROLL_INSENSITIVE;
    }

    int getConcurrency() {
        return ResultSet.CONCUR_READ_ONLY;
    }

    int getHoldability() {
        return ResultSet.HOLD_CURSORS_OVER_COMMIT;
    }

    int getFetchSize() {
        return 0;
    }

    void setFetchSize(int count) {
        // Only a hint
    }

    int getFetchDirection() {
        return ResultSet.FETCH_FORWARD;
    }

    void setFetchDirection(int direction) {
        // Only a hint
    }

    SQLWarning getWarnings() {
        return null;
    }

    void clearWarnings() {
        // There are none.
    }

    boolean rowUpdated() {
        return false;
    }

    boolean rowInserted() {
        return false;
    }

    boolean rowDeleted() {
        return false;
    }

    ResultSetMetaData getMetaData() {
        return Proxies.wrap(ResultSetMetaData.class, new Columns(result));
    }

    /** An older server does not say which texts are DECIMAL, DATE and TIMESTAMP values. */
    private record Columns(Wire.Result result) {
        private int type(int column) throws SQLException {
            if (column < 1 || column > result.types().length) throw new SQLException("There is no column " + column, "07009");
            return result.types()[column - 1];
        }

        int getColumnCount() {
            return result.names().length;
        }

        String getColumnName(int column) throws SQLException {
            type(column);
            return result.names()[column - 1];
        }

        String getColumnLabel(int column) throws SQLException {
            return getColumnName(column);
        }

        int getColumnType(int column) throws SQLException {
            return switch (type(column)) {
                case Wire.INT64 -> Types.BIGINT;
                case Wire.DOUBLE -> Types.DOUBLE;
                case Wire.BOOL -> Types.BOOLEAN;
                case Wire.BLOB -> Types.BLOB;
                case Wire.DECIMAL -> Types.DECIMAL;
                case Wire.DATE -> Types.DATE;
                case Wire.TIMESTAMP -> Types.TIMESTAMP;
                default -> Types.VARCHAR;
            };
        }

        String getColumnTypeName(int column) throws SQLException {
            return switch (type(column)) {
                case Wire.INT64 -> "BIGINT";
                case Wire.DOUBLE -> "DOUBLE";
                case Wire.BOOL -> "BOOLEAN";
                case Wire.BLOB -> "BLOB";
                case Wire.DECIMAL -> "DECIMAL";
                case Wire.DATE -> "DATE";
                case Wire.TIMESTAMP -> "TIMESTAMP";
                default -> "TEXT";
            };
        }

        String getColumnClassName(int column) throws SQLException {
            return switch (type(column)) {
                case Wire.INT64 -> "java.lang.Long";
                case Wire.DOUBLE -> "java.lang.Double";
                case Wire.BOOL -> "java.lang.Boolean";
                case Wire.BLOB -> "[B";
                case Wire.DECIMAL -> "java.math.BigDecimal";
                case Wire.DATE -> "java.sql.Date";
                case Wire.TIMESTAMP -> "java.sql.Timestamp";
                default -> "java.lang.String";
            };
        }

        int getColumnDisplaySize(int column) throws SQLException {
            return switch (type(column)) {
                case Wire.INT64 -> 20;
                case Wire.DOUBLE -> 24;
                case Wire.BOOL -> 5;
                case Wire.DECIMAL -> 40;
                case Wire.DATE -> 10;
                case Wire.TIMESTAMP -> 26;
                default -> Integer.MAX_VALUE;
            };
        }

        int getPrecision(int column) throws SQLException {
            return switch (type(column)) {
                case Wire.INT64 -> 19;
                case Wire.DOUBLE -> 17;
                case Wire.BOOL -> 1;
                case Wire.DECIMAL -> 38;
                case Wire.DATE -> 10;
                case Wire.TIMESTAMP -> 26;
                default -> 0;
            };
        }

        int getScale(int column) throws SQLException {
            return type(column) == Wire.TIMESTAMP ? 6 : result.scales()[column - 1];
        }

        boolean isSigned(int column) throws SQLException {
            return type(column) == Wire.INT64 || type(column) == Wire.DOUBLE || type(column) == Wire.DECIMAL;
        }

        boolean isCaseSensitive(int column) throws SQLException {
            return type(column) == Wire.TEXT;
        }

        int isNullable(int column) {
            return ResultSetMetaData.columnNullableUnknown;
        }

        boolean isAutoIncrement(int column) {
            return false;
        }

        boolean isSearchable(int column) {
            return true;
        }

        boolean isCurrency(int column) {
            return false;
        }

        boolean isReadOnly(int column) {
            return true;
        }

        boolean isWritable(int column) {
            return false;
        }

        boolean isDefinitelyWritable(int column) {
            return false;
        }

        String getTableName(int column) {
            return "";
        }

        String getSchemaName(int column) {
            return "";
        }

        String getCatalogName(int column) {
            return "";
        }
    }
}
