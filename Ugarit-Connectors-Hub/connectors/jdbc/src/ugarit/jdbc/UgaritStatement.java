package ugarit.jdbc;

import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.io.StringWriter;
import java.lang.reflect.Method;
import java.math.BigDecimal;
import java.sql.BatchUpdateException;
import java.sql.Blob;
import java.sql.Connection;
import java.sql.Date;
import java.sql.ParameterMetaData;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.SQLTimeoutException;
import java.sql.SQLWarning;
import java.sql.Statement;
import java.sql.Time;
import java.sql.Timestamp;
import java.sql.Types;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Calendar;
import java.util.List;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/** The methods of java.sql.Statement, and of PreparedStatement if there are pieces of a statement. */
final class UgaritStatement {
    private final UgaritConnection connection;
    private final Connection owner;
    private final String[] pieces;
    private final String[] literals;
    private final List<String> batch = new ArrayList<>();
    private Statement self;
    private UgaritResultSet rows;
    private ResultSet rowsProxy;
    private long updated = -1;
    private long maxRows;
    private int fetchSize;
    private boolean closed;
    private boolean closeOnCompletion;
    private int queryTimeout; // Seconds, 0 for none

    /** Cancels statements that reach their time limit. */
    private static final class Clock {
        static final ScheduledThreadPoolExecutor RUN = new ScheduledThreadPoolExecutor(1, work -> {
            Thread thread = new Thread(work, "ugarit-query-timeout");
            thread.setDaemon(true);
            return thread;
        });

        static {
            RUN.setRemoveOnCancelPolicy(true);
        }
    }

    UgaritStatement(UgaritConnection connection, Connection owner, String[] pieces) {
        this.connection = connection;
        this.owner = owner;
        this.pieces = pieces;
        literals = pieces == null ? null : new String[pieces.length - 1];
    }

    <T extends Statement> T proxy(Class<T> type) {
        T out = Proxies.wrap(type, this);
        self = out;
        return out;
    }

    private void check() throws SQLException {
        if (closed) throw new SQLException("The statement is closed", "HY010");
        connection.check();
    }

    private boolean run(String sql) throws SQLException {
        check();
        if (rows != null) rows.close();
        rows = null;
        rowsProxy = null;
        updated = -1;
        Wire.Result result = limited(sql);
        if (result.names().length == 0) {
            updated = result.affected();
            return false;
        }
        if (maxRows > 0 && result.rows().length > maxRows) {
            result = new Wire.Result(result.affected(), result.names(), result.types(), result.scales(), Arrays.copyOf(result.rows(), (int) maxRows));
        }
        rows = new UgaritResultSet(result, this);
        rowsProxy = Proxies.wrap(ResultSet.class, rows);
        return true;
    }

    private Wire.Result limited(String sql) throws SQLException {
        if (queryTimeout == 0) return connection.run(sql, this);
        AtomicBoolean late = new AtomicBoolean();
        ScheduledFuture<?> limit = Clock.RUN.schedule(() -> {
            late.set(true);
            try {
                cancel();
            } catch (SQLException broken) {
                // The waiting thread notices it too.
            }
        }, queryTimeout, TimeUnit.SECONDS);
        try {
            return connection.run(sql, this);
        } catch (SQLException error) {
            if (late.get() && "57014".equals(error.getSQLState())) {
                throw new SQLTimeoutException("The statement was stopped after " + queryTimeout + " seconds", "57014", error.getErrorCode(), error);
            }
            throw error;
        } finally {
            limit.cancel(false);
        }
    }

    /** Another thread may call this while the statement runs. */
    void cancel() throws SQLException {
        connection.wire.cancel(this);
    }

    private String plain(String sql) throws SQLException {
        if (pieces != null) throw new SQLException("The statement is prepared already", "HY010");
        return Sql.escapes(sql);
    }

    private String filled() throws SQLException {
        if (pieces == null) throw new SQLException("The statement is not prepared", "HY010");
        StringBuilder out = new StringBuilder(pieces[0]);
        for (int i = 0; i < literals.length; i++) {
            if (literals[i] == null) throw new SQLException("Parameter " + (i + 1) + " has no value", "07002");
            out.append(literals[i]).append(pieces[i + 1]);
        }
        return out.toString();
    }

    private ResultSet query(String sql) throws SQLException {
        if (!run(sql)) throw new SQLException("The statement returns no rows", "02000");
        return rowsProxy;
    }

    private long update(String sql) throws SQLException {
        if (run(sql)) throw new SQLException("The statement returns rows", "0100E");
        return updated;
    }

    private static int narrow(long count) {
        return (int) Math.min(count, Integer.MAX_VALUE);
    }

    boolean execute(String sql) throws SQLException {
        return run(plain(sql));
    }

    boolean execute(String sql, int keys) throws SQLException {
        return run(plain(sql));
    }

    ResultSet executeQuery(String sql) throws SQLException {
        return query(plain(sql));
    }

    int executeUpdate(String sql) throws SQLException {
        return narrow(update(plain(sql)));
    }

    int executeUpdate(String sql, int keys) throws SQLException {
        return narrow(update(plain(sql)));
    }

    long executeLargeUpdate(String sql) throws SQLException {
        return update(plain(sql));
    }

    boolean execute() throws SQLException {
        return run(filled());
    }

    ResultSet executeQuery() throws SQLException {
        return query(filled());
    }

    int executeUpdate() throws SQLException {
        return narrow(update(filled()));
    }

    long executeLargeUpdate() throws SQLException {
        return update(filled());
    }

    void addBatch(String sql) throws SQLException {
        check();
        batch.add(plain(sql));
    }

    void addBatch() throws SQLException {
        check();
        batch.add(filled());
    }

    void clearBatch() throws SQLException {
        check();
        batch.clear();
    }

    int[] executeBatch() throws SQLException {
        List<String> work = new ArrayList<>(batch);
        batch.clear();
        int[] out = new int[work.size()];
        for (int i = 0; i < out.length; i++) {
            try {
                out[i] = narrow(update(work.get(i)));
            } catch (SQLException error) {
                throw new BatchUpdateException(error.getMessage(), error.getSQLState(), error.getErrorCode(), Arrays.copyOf(out, i), error);
            }
        }
        return out;
    }

    ResultSet getResultSet() throws SQLException {
        check();
        return rowsProxy;
    }

    int getUpdateCount() throws SQLException {
        check();
        return narrow(updated);
    }

    long getLargeUpdateCount() throws SQLException {
        check();
        return updated;
    }

    boolean getMoreResults() throws SQLException {
        return getMoreResults(Statement.CLOSE_CURRENT_RESULT);
    }

    boolean getMoreResults(int current) throws SQLException {
        check();
        if (rows != null && current != Statement.KEEP_CURRENT_RESULT) rows.close();
        rows = null;
        rowsProxy = null;
        updated = -1;
        return false;
    }

    // UgaritDB makes no keys by itself.
    ResultSet getGeneratedKeys() throws SQLException {
        check();
        return Proxies.wrap(ResultSet.class, new UgaritResultSet(new Wire.Result(0, new String[0], new int[0], new Object[0][]), null));
    }

    void close() {
        if (closed) return;
        closed = true;
        if (rows != null) rows.close();
    }

    void resultClosed() {
        if (closeOnCompletion) close();
    }

    Statement statement() {
        return self;
    }

    boolean isClosed() {
        return closed || connection.isClosed();
    }

    void closeOnCompletion() {
        closeOnCompletion = true;
    }

    boolean isCloseOnCompletion() {
        return closeOnCompletion;
    }

    Connection getConnection() throws SQLException {
        check();
        return owner;
    }

    void setMaxRows(int count) throws SQLException {
        setLargeMaxRows(count);
    }

    void setLargeMaxRows(long count) throws SQLException {
        check();
        if (count < 0) throw new SQLException("The number of rows cannot be negative", "HY024");
        maxRows = count;
    }

    int getMaxRows() {
        return narrow(maxRows);
    }

    long getLargeMaxRows() {
        return maxRows;
    }

    void setFetchSize(int count) throws SQLException {
        if (count < 0) throw new SQLException("The number of rows cannot be negative", "HY024");
        fetchSize = count; // Only a hint: the server sends all rows at once.
    }

    int getFetchSize() {
        return fetchSize;
    }

    void setFetchDirection(int direction) {
        // Only a hint
    }

    int getFetchDirection() {
        return ResultSet.FETCH_FORWARD;
    }

    void setQueryTimeout(int seconds) throws SQLException {
        check();
        if (seconds < 0) throw new SQLException("The time limit cannot be negative", "HY024");
        queryTimeout = seconds;
    }

    int getQueryTimeout() {
        return queryTimeout;
    }

    void setMaxFieldSize(int size) {
        // Values are never cut.
    }

    int getMaxFieldSize() {
        return 0;
    }

    void setEscapeProcessing(boolean value) {
        // Escapes cannot be mistaken for UgaritDB's SQL.
    }

    void setPoolable(boolean value) {
        // Only a hint
    }

    boolean isPoolable() {
        return pieces != null;
    }

    int getResultSetType() {
        return ResultSet.TYPE_SCROLL_INSENSITIVE;
    }

    int getResultSetConcurrency() {
        return ResultSet.CONCUR_READ_ONLY;
    }

    int getResultSetHoldability() {
        return ResultSet.HOLD_CURSORS_OVER_COMMIT;
    }

    SQLWarning getWarnings() throws SQLException {
        check();
        return null;
    }

    void clearWarnings() throws SQLException {
        check();
    }

    String enquoteLiteral(String text) {
        return Sql.quote(text);
    }

    // ---- Parameters ----

    private void set(int index, Object value, int type) throws SQLException {
        check();
        if (literals == null || index < 1 || index > literals.length) throw new SQLException("There is no parameter " + index, "07009");
        literals[index - 1] = Sql.literal(value, type);
    }

    void clearParameters() throws SQLException {
        check();
        Arrays.fill(literals, null);
    }

    void setNull(int index, int type) throws SQLException {
        set(index, null, type);
    }

    void setNull(int index, int type, String name) throws SQLException {
        set(index, null, type);
    }

    void setObject(int index, Object value) throws SQLException {
        set(index, value, Types.OTHER);
    }

    void setObject(int index, Object value, int type) throws SQLException {
        set(index, value, type);
    }

    void setObject(int index, Object value, int type, int scale) throws SQLException {
        set(index, value, type);
    }

    void setBoolean(int index, boolean value) throws SQLException {
        set(index, value, Types.OTHER);
    }

    void setByte(int index, byte value) throws SQLException {
        set(index, value, Types.OTHER);
    }

    void setShort(int index, short value) throws SQLException {
        set(index, value, Types.OTHER);
    }

    void setInt(int index, int value) throws SQLException {
        set(index, value, Types.OTHER);
    }

    void setLong(int index, long value) throws SQLException {
        set(index, value, Types.OTHER);
    }

    void setFloat(int index, float value) throws SQLException {
        set(index, value, Types.OTHER);
    }

    void setDouble(int index, double value) throws SQLException {
        set(index, value, Types.OTHER);
    }

    void setBigDecimal(int index, BigDecimal value) throws SQLException {
        set(index, value, Types.OTHER);
    }

    void setString(int index, String value) throws SQLException {
        set(index, value, Types.OTHER);
    }

    void setNString(int index, String value) throws SQLException {
        set(index, value, Types.OTHER);
    }

    void setDate(int index, Date value) throws SQLException {
        set(index, value, Types.OTHER);
    }

    void setTime(int index, Time value) throws SQLException {
        set(index, value, Types.OTHER);
    }

    void setTimestamp(int index, Timestamp value) throws SQLException {
        set(index, value, Types.OTHER);
    }

    void setTimestamp(int index, Timestamp value, Calendar zone) throws SQLException {
        set(index, value == null || zone == null ? value : value.toInstant().atZone(zone.getTimeZone().toZoneId()).toLocalDateTime(), Types.OTHER);
    }

    private static String read(Reader reader, long limit) throws SQLException {
        if (reader == null) return null;
        try {
            StringWriter out = new StringWriter();
            char[] buffer = new char[8192];
            int size;
            while (limit > 0 && (size = reader.read(buffer, 0, (int) Math.min(buffer.length, limit))) >= 0) {
                out.write(buffer, 0, size);
                limit -= size;
            }
            return out.toString();
        } catch (IOException error) {
            throw new SQLException("The parameter could not be read", "HY000", error);
        }
    }

    void setCharacterStream(int index, Reader value) throws SQLException {
        set(index, read(value, Long.MAX_VALUE), Types.OTHER);
    }

    void setCharacterStream(int index, Reader value, int length) throws SQLException {
        set(index, read(value, length), Types.OTHER);
    }

    void setCharacterStream(int index, Reader value, long length) throws SQLException {
        set(index, read(value, length), Types.OTHER);
    }

    private static byte[] read(InputStream stream, long limit) throws SQLException {
        if (stream == null) return null;
        try {
            return stream.readNBytes((int) Math.min(limit, Integer.MAX_VALUE));
        } catch (IOException error) {
            throw new SQLException("The parameter could not be read", "HY000", error);
        }
    }

    void setBytes(int index, byte[] value) throws SQLException {
        set(index, value, Types.OTHER);
    }

    void setBlob(int index, Blob value) throws SQLException {
        set(index, value, Types.OTHER);
    }

    void setBlob(int index, InputStream value) throws SQLException {
        set(index, read(value, Long.MAX_VALUE), Types.OTHER);
    }

    void setBlob(int index, InputStream value, long length) throws SQLException {
        set(index, read(value, length), Types.OTHER);
    }

    void setBinaryStream(int index, InputStream value) throws SQLException {
        set(index, read(value, Long.MAX_VALUE), Types.OTHER);
    }

    void setBinaryStream(int index, InputStream value, int length) throws SQLException {
        set(index, read(value, length), Types.OTHER);
    }

    void setBinaryStream(int index, InputStream value, long length) throws SQLException {
        set(index, read(value, length), Types.OTHER);
    }

    ResultSetMetaData getMetaData() {
        return rows == null ? null : rows.getMetaData(); // Known after the statement has run.
    }

    ParameterMetaData getParameterMetaData() throws SQLException {
        check();
        return Proxies.wrap(ParameterMetaData.class, new Parameters(literals.length));
    }

    /** The server does not tell the types of parameters. */
    private record Parameters(int count) implements Proxies.Fallback {
        int getParameterCount() {
            return count;
        }

        int isNullable(int index) {
            return ParameterMetaData.parameterNullableUnknown;
        }

        int getParameterMode(int index) {
            return ParameterMetaData.parameterModeIn;
        }

        @Override
        public Object call(Method method, Object[] arguments) throws SQLException {
            throw Proxies.unsupported("the types of parameters");
        }
    }
}
