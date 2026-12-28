package ugarit.jdbc;

import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLNonTransientConnectionException;
import java.sql.SQLWarning;
import java.sql.Savepoint;
import java.sql.Statement;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.Executor;

/** The methods of java.sql.Connection. */
final class UgaritConnection {
    private record Point(int number, String name) implements Savepoint {
        @Override
        public int getSavepointId() throws SQLException {
            if (name != null) throw new SQLException("The savepoint has a name", "3B000");
            return number;
        }

        @Override
        public String getSavepointName() throws SQLException {
            if (name == null) throw new SQLException("The savepoint has no name", "3B000");
            return name;
        }

        String sql() {
            return "jdbc_" + number;
        }
    }

    final Wire wire;
    final String url;
    final String user;
    private boolean autocommit = true;
    private boolean inTransaction;
    private int savepoints;
    private boolean inBranch; // Of a transaction manager, which alone ends it
    private boolean branchPaused;
    private Connection self;

    UgaritConnection(Wire wire, String url, String user) {
        this.wire = wire;
        this.url = url;
        this.user = user;
    }

    Connection self() {
        if (self == null) self = Proxies.wrap(Connection.class, this);
        return self;
    }

    void check() throws SQLException {
        if (wire.isClosed()) throw new SQLNonTransientConnectionException("The connection is closed", "08003");
    }

    /** Runs a statement, in a transaction of its own only with autocommit. */
    Wire.Result run(String sql) throws SQLException {
        return run(sql, null);
    }

    synchronized Wire.Result run(String sql, Object owner) throws SQLException {
        check();
        String command = Sql.command(sql);
        boolean begins = command.equals("begin") || command.equals("start");
        boolean ends = command.equals("commit") || command.equals("rollback") || command.equals("prepare transaction");
        boolean outside = command.equals("commit prepared") || command.equals("rollback prepared");
        if (inBranch && (begins || ends)) throw branch();
        if (branchPaused) throw new SQLException("The branch of the transaction has ended", "25000");
        if (!autocommit && !inTransaction && !begins && !ends && !outside) {
            wire.query("BEGIN");
            inTransaction = true;
        }
        if (begins && !autocommit && inTransaction) return new Wire.Result(0, new String[0], new int[0], new Object[0][]);
        Wire.Result result = wire.query(sql, owner);
        if (begins || ends) inTransaction = begins;
        return result;
    }

    private static SQLException branch() {
        return new SQLException("The transaction manager ends this transaction", "2D000");
    }

    /** False when the program has a transaction of its own open. */
    synchronized boolean beginBranch() throws SQLException {
        check();
        if (inTransaction) return false;
        wire.query("BEGIN");
        inBranch = inTransaction = true;
        return true;
    }

    synchronized void pauseBranch(boolean value) {
        branchPaused = value;
    }

    synchronized void endBranch(String command) throws SQLException {
        inBranch = inTransaction = branchPaused = false; // The server ends the transaction even if this fails.
        wire.query(command);
    }

    private synchronized void end(String command) throws SQLException {
        check();
        if (inBranch) throw branch();
        if (autocommit) throw new SQLException("The connection commits by itself", "25000");
        if (!inTransaction) return;
        inTransaction = false; // The server ends the transaction even if COMMIT fails.
        wire.query(command);
    }

    void commit() throws SQLException {
        end("COMMIT");
    }

    void rollback() throws SQLException {
        end("ROLLBACK");
    }

    synchronized void setAutoCommit(boolean value) throws SQLException {
        check();
        if (value && inBranch) throw branch();
        if (value && !autocommit) commit();
        autocommit = value;
    }

    boolean getAutoCommit() throws SQLException {
        check();
        return autocommit && !inBranch;
    }

    private synchronized Savepoint savepoint(String name) throws SQLException {
        if (autocommit && !inBranch) throw new SQLException("Savepoints need setAutoCommit(false)", "25000");
        Point point = new Point(++savepoints, name);
        run("SAVEPOINT " + point.sql());
        return point;
    }

    Savepoint setSavepoint() throws SQLException {
        return savepoint(null);
    }

    Savepoint setSavepoint(String name) throws SQLException {
        return savepoint(name);
    }

    private static Point point(Savepoint savepoint) throws SQLException {
        if (savepoint instanceof Point point) return point;
        throw new SQLException("The savepoint is not from this connection", "3B000");
    }

    void rollback(Savepoint savepoint) throws SQLException {
        run("ROLLBACK TO SAVEPOINT " + point(savepoint).sql());
    }

    void releaseSavepoint(Savepoint savepoint) throws SQLException {
        run("RELEASE SAVEPOINT " + point(savepoint).sql());
    }

    void close() {
        wire.close(); // The server rolls back an open transaction.
    }

    void abort(Executor executor) {
        wire.close();
    }

    boolean isClosed() {
        return wire.isClosed();
    }

    boolean isValid(int seconds) {
        if (wire.isClosed()) return false;
        try {
            int before = wire.timeout();
            wire.timeout(Math.multiplyExact(seconds, 1000));
            wire.query("SELECT 1");
            wire.timeout(before);
            return true;
        } catch (SQLException error) {
            return false;
        }
    }

    Statement createStatement() throws SQLException {
        check();
        return new UgaritStatement(this, self(), null).proxy(Statement.class);
    }

    Statement createStatement(int type, int concurrency) throws SQLException {
        if (concurrency != ResultSet.CONCUR_READ_ONLY) throw Proxies.unsupported("results that can be changed");
        return createStatement();
    }

    Statement createStatement(int type, int concurrency, int holdability) throws SQLException {
        return createStatement(type, concurrency);
    }

    PreparedStatement prepareStatement(String sql) throws SQLException {
        check();
        return new UgaritStatement(this, self(), Sql.split(Sql.escapes(sql))).proxy(PreparedStatement.class);
    }

    PreparedStatement prepareStatement(String sql, int keys) throws SQLException {
        return prepareStatement(sql);
    }

    PreparedStatement prepareStatement(String sql, int type, int concurrency) throws SQLException {
        if (concurrency != ResultSet.CONCUR_READ_ONLY) throw Proxies.unsupported("results that can be changed");
        return prepareStatement(sql);
    }

    PreparedStatement prepareStatement(String sql, int type, int concurrency, int holdability) throws SQLException {
        return prepareStatement(sql, type, concurrency);
    }

    String nativeSQL(String sql) throws SQLException {
        return Sql.escapes(sql);
    }

    DatabaseMetaData getMetaData() throws SQLException {
        check();
        return Proxies.wrap(DatabaseMetaData.class, new UgaritMetaData(this, self()));
    }

    void setReadOnly(boolean value) throws SQLException {
        check(); // Only a hint in JDBC.
    }

    boolean isReadOnly() throws SQLException {
        check();
        return false;
    }

    void setCatalog(String name) throws SQLException {
        check();
    }

    String getCatalog() throws SQLException {
        check();
        return null;
    }

    void setSchema(String name) throws SQLException {
        if (name == null) wire.query("RESET search_path");
        else wire.query("SET search_path TO " + Sql.name(name) + (name.equals("public") ? "" : ", public"));
    }

    String getSchema() throws SQLException {
        check();
        String path = (String) wire.query("SHOW search_path").rows()[0][0];
        if (!path.startsWith("\"")) return path.split(",", 2)[0];
        int end = 1;
        while (end < path.length() && (path.charAt(end) != '"' || path.startsWith("\"\"", end))) end += path.charAt(end) == '"' ? 2 : 1;
        return path.substring(1, end).replace("\"\"", "\"");
    }

    void setTransactionIsolation(int level) throws SQLException {
        check();
        // Snapshot isolation is stricter than these levels.
        if (level == Connection.TRANSACTION_SERIALIZABLE || level == Connection.TRANSACTION_NONE) throw Proxies.unsupported("this isolation level");
    }

    int getTransactionIsolation() throws SQLException {
        check();
        return Connection.TRANSACTION_REPEATABLE_READ;
    }

    void setHoldability(int value) throws SQLException {
        check();
    }

    int getHoldability() throws SQLException {
        check();
        return ResultSet.HOLD_CURSORS_OVER_COMMIT;
    }

    SQLWarning getWarnings() throws SQLException {
        check();
        return null;
    }

    void clearWarnings() throws SQLException {
        check();
    }

    int getNetworkTimeout() throws SQLException {
        return wire.timeout();
    }

    void setNetworkTimeout(Executor executor, int milliseconds) throws SQLException {
        wire.timeout(milliseconds);
    }

    Properties getClientInfo() {
        return new Properties();
    }

    String getClientInfo(String name) {
        return null;
    }

    void setClientInfo(String name, String value) {
        // Nothing is stored.
    }

    void setClientInfo(Properties values) {
        // Nothing is stored.
    }

    Map<String, Class<?>> getTypeMap() {
        return new HashMap<>();
    }
}
