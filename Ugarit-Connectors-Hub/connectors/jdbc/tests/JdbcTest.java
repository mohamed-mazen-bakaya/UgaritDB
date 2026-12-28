import java.io.IOException;
import java.math.BigDecimal;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.sql.BatchUpdateException;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.sql.SQLInvalidAuthorizationSpecException;
import java.sql.SQLNonTransientConnectionException;
import java.sql.SQLSyntaxErrorException;
import java.sql.Savepoint;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.Objects;
import java.util.Properties;
import javax.sql.XAConnection;
import javax.transaction.xa.XAException;
import javax.transaction.xa.XAResource;
import javax.transaction.xa.Xid;
import ugarit.jdbc.UgaritXADataSource;

/** The JDBC driver against a running server. Start it with tests/with_server.py. */
public final class JdbcTest {
    interface Code {
        void run() throws Exception;
    }

    static final String URL = "jdbc:ugarit://" + env("HOST") + ":" + env("PORT");

    static String env(String name) {
        return System.getenv("UGARIT_TEST_" + name);
    }

    static Connection open(String password) throws SQLException {
        return open(password, URL);
    }

    static Connection open(String password, String url) throws SQLException {
        Properties settings = settings();
        settings.setProperty("user", env("USER"));
        settings.setProperty("password", password);
        return DriverManager.getConnection(url, settings);
    }

    static Properties settings() {
        Properties settings = new Properties();
        settings.setProperty("ca", env("CA"));
        if (env("KEY") != null) {
            settings.setProperty("cert", env("CERT"));
            settings.setProperty("key", env("KEY"));
        }
        return settings;
    }

    static void same(Object got, Object want) {
        if (!Objects.equals(got, want)) throw new AssertionError("got " + got + ", want " + want);
    }

    static <T extends Throwable> T fails(Class<T> type, Code code) {
        try {
            code.run();
        } catch (Throwable error) {
            if (type.isInstance(error)) return type.cast(error);
            throw new AssertionError("wanted " + type.getSimpleName() + ", got " + error, error);
        }
        throw new AssertionError("wanted " + type.getSimpleName() + ", got no error");
    }

    static String list(ResultSet rows, String... columns) throws SQLException {
        StringBuilder out = new StringBuilder();
        while (rows.next()) {
            for (String column : columns) out.append(rows.getString(column)).append(' ');
            out.append("| ");
        }
        return out.toString().trim();
    }

    static void values(Connection db) throws Exception {
        String odd = "it's \"? -- /* */ \\ \u00e9\ud83d\ude00\n";
        for (String kind : new String[] {"ROW", "COLUMN"}) {
            String table = "j_values_" + kind;
            try (Statement run = db.createStatement()) {
                run.execute("CREATE " + kind + " TABLE " + table
                    + " (id BIGINT PRIMARY KEY, d DOUBLE, t TEXT, b BOOLEAN, m DECIMAL(10,2), dt DATE, ts TIMESTAMP)");
            }
            try (PreparedStatement insert = db.prepareStatement("INSERT INTO " + table + " VALUES (?, ?, ?, ?, ?, ?, ?)")) {
                same(insert.getParameterMetaData().getParameterCount(), 7);
                insert.setLong(1, Long.MIN_VALUE);
                insert.setDouble(2, -Double.MAX_VALUE);
                insert.setString(3, odd);
                insert.setBoolean(4, true);
                insert.setBigDecimal(5, new BigDecimal("-12.30"));
                insert.setObject(6, LocalDate.of(2026, 1, 2));
                insert.setTimestamp(7, Timestamp.valueOf("2026-01-02 03:04:05"));
                same(insert.executeUpdate(), 1);
                insert.setLong(1, 2);
                insert.setDouble(2, 1e-7);
                insert.setString(3, "");
                for (int i = 4; i <= 7; i++) insert.setNull(i, Types.VARCHAR);
                same(insert.executeUpdate(), 1);
                insert.clearParameters();
                fails(SQLException.class, insert::executeUpdate);
            }
            try (PreparedStatement select = db.prepareStatement("SELECT * FROM " + table + " WHERE id < ? ORDER BY id")) {
                select.setInt(1, 10);
                ResultSet rows = select.executeQuery();
                same(rows.next(), true);
                same(rows.getLong("ID"), Long.MIN_VALUE);
                same(rows.getDouble(2), -Double.MAX_VALUE);
                same(rows.getString(3), odd);
                same(rows.getBoolean(4), true);
                same(rows.getBigDecimal("m"), new BigDecimal("-12.30"));
                same(rows.getObject(5), new BigDecimal("-12.30"));
                same(rows.getObject(6), java.sql.Date.valueOf("2026-01-02"));
                same(rows.getObject(7), Timestamp.valueOf("2026-01-02 03:04:05"));
                same(rows.getObject(6, LocalDate.class), LocalDate.of(2026, 1, 2));
                same(rows.getDate(6).toString(), "2026-01-02");
                same(rows.getObject("ts", LocalDateTime.class), LocalDateTime.of(2026, 1, 2, 3, 4, 5));
                same(rows.getTimestamp(7), Timestamp.valueOf("2026-01-02 03:04:05"));
                fails(SQLException.class, () -> rows.getInt(1));
                fails(SQLException.class, () -> rows.getInt(3));
                fails(SQLException.class, () -> rows.getString("nothing"));
                same(rows.next(), true);
                same(rows.getDouble(2), 1e-7);
                same(rows.getString(3), "");
                same(rows.getBoolean(4), false);
                same(rows.wasNull(), true);
                same(rows.getObject(5), null);
                same(rows.next(), false);
                same(rows.previous() && rows.isLast() && rows.first() && rows.isFirst() && rows.absolute(-1), true);
                ResultSetMetaData about = rows.getMetaData();
                same(about.getColumnCount(), 7);
                same(about.getColumnType(1) + " " + about.getColumnType(2) + " " + about.getColumnType(4),
                    Types.BIGINT + " " + Types.DOUBLE + " " + Types.BOOLEAN);
                same(about.getColumnType(5) + " " + about.getScale(5) + " " + about.getColumnTypeName(6) + " " + about.getColumnClassName(7),
                    Types.DECIMAL + " 2 DATE java.sql.Timestamp");
            }
        }
        fails(SQLException.class, () -> {
            try (PreparedStatement select = db.prepareStatement("SELECT ?")) {
                select.setDouble(1, Double.NaN);
            }
        });
    }

    static void parameters(Connection db) throws Exception {
        String evil = "'); DROP TABLE x; --";
        db.createStatement().execute("CREATE TABLE j_odd (id BIGINT PRIMARY KEY, \"what?\" TEXT)");
        PreparedStatement insert = db.prepareStatement("INSERT INTO j_odd (id, \"what?\") VALUES (?, ?) -- really?\n");
        insert.setInt(1, 1);
        insert.setString(2, evil);
        insert.executeUpdate();
        PreparedStatement select = db.prepareStatement("SELECT \"what?\", '?' /* ? */ FROM j_odd WHERE \"what?\" = ?");
        select.setString(1, evil);
        ResultSet rows = select.executeQuery();
        same(rows.next(), true);
        same(rows.getString(1) + rows.getString(2), evil + "?");
        PreparedStatement minus = db.prepareStatement("SELECT 5 -?");
        minus.setInt(1, -3);
        rows = minus.executeQuery();
        rows.next();
        same(rows.getInt(1), 8);
        fails(SQLException.class, () -> minus.setInt(2, 1));
        same(db.nativeSQL("SELECT {fn abs(-1)}, '{d}', {d '2026-01-02'}, {ts '2026-01-02 03:04:05'}").replaceAll(" +,", ","),
            "SELECT  abs(-1), '{d}',  '2026-01-02',  '2026-01-02 03:04:05' ");
        try (Statement statement = db.createStatement()) {
            statement.setMaxRows(1);
            same(list(statement.executeQuery("SELECT 1 AS a UNION ALL SELECT 2 AS a"), "a"), "1 |");
        }
    }

    static void transactions(Connection db) throws Exception {
        Statement run = db.createStatement();
        run.execute("CREATE TABLE j_tx (id BIGINT PRIMARY KEY)");
        db.setAutoCommit(false);
        run.executeUpdate("INSERT INTO j_tx VALUES (1)");
        try (Connection other = open(env("PASSWORD"))) {
            same(list(other.createStatement().executeQuery("SELECT COUNT(*) AS n FROM j_tx"), "n"), "0 |");
        }
        db.rollback();
        same(list(run.executeQuery("SELECT COUNT(*) AS n FROM j_tx"), "n"), "0 |");
        run.executeUpdate("INSERT INTO j_tx VALUES (2)");
        Savepoint point = db.setSavepoint();
        run.executeUpdate("INSERT INTO j_tx VALUES (3)");
        db.rollback(point);
        db.releaseSavepoint(point);
        db.commit();
        db.setAutoCommit(true);
        fails(SQLException.class, db::commit);
        PreparedStatement batch = db.prepareStatement("INSERT INTO j_tx VALUES (?)");
        for (int id : new int[] {4, 5, 5, 6}) {
            batch.setInt(1, id);
            batch.addBatch();
        }
        same(fails(BatchUpdateException.class, batch::executeBatch).getUpdateCounts().length, 2);
        same(list(run.executeQuery("SELECT id FROM j_tx ORDER BY id"), "id"), "2 | 4 | 5 |");
    }

    record Id(int getFormatId, byte[] getGlobalTransactionId, byte[] getBranchQualifier) implements Xid {}

    static XAException refused(int code, Code work) {
        XAException error = fails(XAException.class, work);
        same(error.errorCode, code);
        return error;
    }

    /** As a transaction manager does it, also after it has lost its connection. */
    static void branches(Connection db) throws Exception {
        UgaritXADataSource source = new UgaritXADataSource();
        fails(SQLException.class, source::getXAConnection);
        source.setUrl(URL);
        source.setUser(env("USER"));
        source.setPassword(env("PASSWORD"));
        source.setProperties(settings());
        try (Statement run = db.createStatement()) {
            run.execute("CREATE TABLE j_branches (id BIGINT PRIMARY KEY)");
        }
        Id one = new Id(7, new byte[] {1, 2, -3}, new byte[] {0}), two = new Id(7, new byte[] {1, 2, -3}, new byte[] {9}), three = new Id(0, new byte[64], new byte[64]);
        XAConnection first = source.getXAConnection();
        XAResource work = first.getXAResource();
        Connection handle = first.getConnection();
        same(handle.getAutoCommit(), true);
        work.start(one, XAResource.TMNOFLAGS);
        same(handle.getAutoCommit(), false);
        handle.createStatement().execute("INSERT INTO j_branches VALUES (1)");
        for (Code code : new Code[] {handle::commit, handle::rollback, () -> handle.setAutoCommit(true), () -> handle.createStatement().execute("COMMIT")}) {
            same(fails(SQLException.class, code).getSQLState(), "2D000");
        }
        refused(XAException.XAER_PROTO, () -> work.start(two, XAResource.TMNOFLAGS));
        refused(XAException.XAER_PROTO, () -> work.prepare(one));
        work.end(one, XAResource.TMSUSPEND);
        same(fails(SQLException.class, () -> handle.createStatement().execute("SELECT 1")).getSQLState(), "25000");
        work.start(one, XAResource.TMRESUME);
        handle.createStatement().execute("INSERT INTO j_branches VALUES (2)");
        work.end(one, XAResource.TMSUCCESS);
        refused(XAException.XAER_PROTO, () -> work.commit(one, false));
        same(work.prepare(one), XAResource.XA_OK);
        same(value(db, "SELECT COUNT(*) FROM j_branches"), 0L);
        work.start(three, XAResource.TMNOFLAGS);
        handle.createStatement().execute("INSERT INTO j_branches VALUES (3)");
        work.end(three, XAResource.TMSUCCESS);
        work.prepare(three);
        // One phase, and a branch that is rolled back before it is prepared
        work.start(two, XAResource.TMNOFLAGS);
        handle.createStatement().execute("INSERT INTO j_branches VALUES (4)");
        work.end(two, XAResource.TMSUCCESS);
        work.commit(two, true);
        work.start(two, XAResource.TMNOFLAGS);
        handle.createStatement().execute("INSERT INTO j_branches VALUES (5)");
        work.end(two, XAResource.TMFAIL);
        work.rollback(two);
        first.close();
        refused(XAException.XAER_RMFAIL, () -> work.commit(one, false));

        XAConnection second = source.getXAConnection();
        XAResource again = second.getXAResource();
        Xid[] open = again.recover(XAResource.TMSTARTRSCAN);
        same(open.length, 2);
        same(again.recover(XAResource.TMENDRSCAN).length, 0);
        for (Xid id : open) {
            if (id.getFormatId() == 7) again.commit(id, false);
            else again.rollback(id);
        }
        refused(XAException.XAER_NOTA, () -> again.commit(one, false));
        same(again.recover(XAResource.TMSTARTRSCAN | XAResource.TMENDRSCAN).length, 0);
        same(value(db, "SELECT CAST(SUM(id) AS BIGINT) FROM j_branches"), 7L);
        // A transaction of the program itself goes on as usual.
        try (Connection own = second.getConnection()) {
            own.setAutoCommit(false);
            own.createStatement().execute("INSERT INTO j_branches VALUES (8)");
            refused(XAException.XAER_OUTSIDE, () -> again.start(two, XAResource.TMNOFLAGS));
            own.rollback();
        }
        second.close();
        db.setAutoCommit(false);
        db.createStatement().execute("INSERT INTO j_branches VALUES (9)");
        db.createStatement().execute("PREPARE TRANSACTION 'by hand'");
        db.createStatement().execute("COMMIT PREPARED 'by hand'");
        same(value(db, "SELECT COUNT(*) FROM j_branches"), 4L);
        db.commit();
        db.setAutoCommit(true);
    }

    static void binary(Connection db) throws Exception {
        byte[] bytes = {0, -1, 39, 92, 10, -128};
        for (String kind : new String[] {"ROW", "COLUMN"}) {
            String table = "j_blob_" + kind;
            db.createStatement().execute("CREATE " + kind + " TABLE " + table + " (id BIGINT PRIMARY KEY, b BLOB)");
            try (PreparedStatement insert = db.prepareStatement("INSERT INTO " + table + " VALUES (?, ?)")) {
                insert.setInt(1, 1);
                insert.setBytes(2, bytes);
                insert.executeUpdate();
                insert.setInt(1, 2);
                insert.setBinaryStream(2, new java.io.ByteArrayInputStream(bytes), 2);
                insert.executeUpdate();
                insert.setInt(1, 3);
                insert.setNull(2, Types.BLOB);
                insert.executeUpdate();
            }
            ResultSet rows = db.createStatement().executeQuery("SELECT b FROM " + table + " ORDER BY id");
            same(rows.getMetaData().getColumnType(1), Types.BLOB);
            rows.next();
            same(java.util.Arrays.equals(rows.getBytes("b"), bytes) && java.util.Arrays.equals((byte[]) rows.getObject(1), bytes), true);
            same(rows.getBlob(1).length(), (long) bytes.length);
            same(rows.getString(1), "\\x00ff275c0a80");
            rows.next();
            same(rows.getBinaryStream(1).readAllBytes().length, 2);
            rows.next();
            same(rows.getBytes(1) == null && rows.wasNull(), true);
        }
    }

    static void cancel(Connection db) throws Exception {
        Statement run = db.createStatement();
        run.execute("CREATE TABLE j_many (id BIGINT PRIMARY KEY)");
        StringBuilder values = new StringBuilder("INSERT INTO j_many VALUES (0)");
        for (int i = 1; i < 300; i++) values.append(", (").append(i).append(')');
        run.execute(values.toString());
        String endless = "SELECT count(*) FROM j_many a WHERE (SELECT count(*) FROM j_many b JOIN j_many c ON b.id < c.id WHERE b.id > a.id) > 5";
        run.cancel(); // Nothing runs.
        start(() -> {
            try {
                Thread.sleep(300);
                run.cancel();
            } catch (InterruptedException | SQLException error) {
                throw new AssertionError(error);
            }
        });
        long start = System.nanoTime();
        same(fails(SQLException.class, () -> run.executeQuery(endless)).getSQLState(), "57014");
        run.setQueryTimeout(1);
        fails(java.sql.SQLTimeoutException.class, () -> run.executeQuery(endless));
        if (System.nanoTime() - start > 10_000_000_000L) throw new AssertionError("The statements were not stopped in time");
        same(list(run.executeQuery("SELECT count(*) AS n FROM j_many"), "n"), "300 |");
    }

    static void schemas(Connection db) throws Exception {
        Statement run = db.createStatement();
        run.execute("CREATE SCHEMA \"j \"\"x\"");
        run.execute("CREATE TABLE \"j \"\"x\".here (id BIGINT)");
        same(db.getSchema(), "public");
        fails(SQLException.class, () -> run.executeQuery("SELECT * FROM here"));
        db.setSchema("j \"x");
        same(db.getSchema(), "j \"x");
        same(list(run.executeQuery("SELECT count(*) AS n FROM here"), "n"), "0 |");
        db.setSchema("public");
        fails(SQLException.class, () -> run.executeQuery("SELECT * FROM here"));
    }

    static void errors(Connection db) throws Exception {
        Statement run = db.createStatement();
        SQLException missing = fails(SQLSyntaxErrorException.class, () -> run.executeQuery("SELECT * FROM no_such_table_j"));
        same(missing.getErrorCode(), 2);
        run.execute("CREATE TABLE j_err (id BIGINT PRIMARY KEY)");
        run.execute("INSERT INTO j_err VALUES (1)");
        same(run.getUpdateCount(), 1);
        same(run.getMoreResults(), false);
        same(run.getUpdateCount(), -1);
        fails(SQLIntegrityConstraintViolationException.class, () -> run.execute("INSERT INTO j_err VALUES (1)"));
        fails(SQLException.class, () -> run.executeQuery("DELETE FROM j_err"));
        fails(SQLFeatureNotSupportedException.class, db::createBlob);
        fails(SQLException.class, () -> DriverManager.getConnection(URL + "?user=x&password=y"));
        same(db.isValid(5), true);
        same(db.isWrapperFor(Connection.class) && db.unwrap(Connection.class) == db && run.getConnection() == db, true);
        run.close();
        fails(SQLException.class, () -> run.execute("SELECT 1"));
    }

    static void catalog(Connection db) throws Exception {
        Statement run = db.createStatement();
        run.execute("CREATE SCHEMA js");
        run.execute("CREATE TABLE js.parent (a BIGINT, b TEXT, PRIMARY KEY (a, b))");
        run.execute("CREATE TABLE j_single (id BIGINT PRIMARY KEY)");
        run.execute("CREATE TABLE js.child (id BIGINT PRIMARY KEY, p BIGINT REFERENCES j_single(id), m DECIMAL(12,3) NOT NULL)");
        run.execute("CREATE INDEX j_child_m ON js.child (m)");
        run.execute("CREATE VIEW j_view AS SELECT id FROM j_single");
        DatabaseMetaData about = db.getMetaData();
        same(about.getDatabaseProductName() + about.supportsTransactions() + about.supportsFullOuterJoins(), "UgaritDBtruefalse");
        same(list(about.getTables(null, "js", "%", new String[] {"TABLE"}), "TABLE_NAME"), "child | parent |");
        same(list(about.getTables(null, null, "j\\_view", null), "TABLE_SCHEM", "TABLE_TYPE"), "public VIEW |");
        same(list(about.getColumns(null, "js", "child", null), "COLUMN_NAME", "TYPE_NAME", "COLUMN_SIZE", "DECIMAL_DIGITS", "IS_NULLABLE"),
            "id BIGINT 19 0 NO | p BIGINT 19 0 YES | m DECIMAL 12 3 NO |");
        same(list(about.getPrimaryKeys(null, "js", "parent"), "COLUMN_NAME", "KEY_SEQ"), "a 1 | b 2 |");
        same(list(about.getImportedKeys(null, "js", "child"), "PKTABLE_SCHEM", "PKTABLE_NAME", "PKCOLUMN_NAME", "FKCOLUMN_NAME"), "public j_single id p |");
        same(list(about.getExportedKeys(null, "public", "j_single"), "FKTABLE_NAME"), "child |");
        same(list(about.getIndexInfo(null, "js", "child", false, true), "INDEX_NAME", "NON_UNIQUE", "COLUMN_NAME"), "PRIMARY false id | j_child_m true m |");
        same(list(about.getSchemas(), "TABLE_SCHEM").contains("js |"), true);
        // Every other method must answer or say that it cannot.
        for (var method : DatabaseMetaData.class.getMethods()) {
            Class<?>[] types = method.getParameterTypes();
            Object[] arguments = new Object[types.length];
            for (int i = 0; i < types.length; i++) arguments[i] = types[i] == int.class ? (Object) 1 : types[i] == boolean.class ? (Object) false : null;
            if (method.getName().equals("unwrap") || method.getName().equals("isWrapperFor") || java.lang.reflect.Modifier.isStatic(method.getModifiers())) continue;
            try {
                method.invoke(about, arguments);
            } catch (java.lang.reflect.InvocationTargetException error) {
                if (!(error.getCause() instanceof SQLFeatureNotSupportedException)) throw new AssertionError(method.toString(), error.getCause());
            }
        }
    }

    /** Another address of the same server, which its certificate does not name. */
    static ServerSocket relay() throws IOException {
        ServerSocket out = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.2"));
        start(() -> {
            try (Socket left = out.accept(); Socket right = new Socket(env("HOST"), Integer.parseInt(env("PORT")))) {
                start(() -> copy(right, left));
                copy(left, right);
            } catch (IOException ended) {
                // The driver has closed the connection.
            }
        });
        return out;
    }

    static void start(Runnable work) {
        Thread thread = new Thread(work);
        thread.setDaemon(true);
        thread.start();
    }

    static void copy(Socket from, Socket to) {
        try {
            from.getInputStream().transferTo(to.getOutputStream());
            to.shutdownOutput();
        } catch (IOException ended) {
            // The driver has closed the connection.
        }
    }

    static void certificates() throws IOException {
        Properties settings = new Properties();
        settings.setProperty("user", env("USER"));
        settings.setProperty("password", env("PASSWORD"));
        settings.setProperty("ca", env("CA"));
        if (env("KEY") != null) fails(SQLNonTransientConnectionException.class, () -> DriverManager.getConnection(URL, settings));
        // The certificate is for 127.0.0.1 and localhost, but not for 127.0.0.2.
        try (ServerSocket relay = relay()) {
            String text = fails(SQLNonTransientConnectionException.class,
                () -> DriverManager.getConnection("jdbc:ugarit://127.0.0.2:" + relay.getLocalPort(), settings)).getMessage();
            if (!text.contains("is not for 127.0.0.2") && !text.contains("No subject alternative names")) throw new AssertionError(text);
        }
        settings.setProperty("ca", env("OTHER_CA"));
        String text = fails(SQLNonTransientConnectionException.class, () -> DriverManager.getConnection(URL, settings)).getMessage();
        if (!text.contains("PKIX") && !text.contains("not trusted")) throw new AssertionError(text);
    }

    static Object value(Connection db, String sql) throws SQLException {
        try (Statement statement = db.createStatement(); ResultSet rows = statement.executeQuery(sql)) {
            rows.next();
            return rows.getObject(1);
        }
    }

    /** With tests/with_cluster.py: three servers, and the main one stops. */
    static void cluster(String servers) throws Exception {
        String url = "jdbc:ugarit://" + servers, password = env("PASSWORD");
        for (String bad : new String[] {",a", "a:0", "a:70000", "a:x", "[::1", "a?target=all"}) {
            fails(SQLException.class, () -> open(password, "jdbc:ugarit://" + bad));
        }
        try (Connection first = open(password, url); Connection standby = open(password, url + "?target=standby")) {
            same(value(first, "SHOW server_role"), "main");
            same(value(standby, "SHOW server_role"), "standby");
            first.createStatement().execute("CREATE TABLE jdbc_cluster (id BIGINT PRIMARY KEY)");
            first.createStatement().execute("INSERT INTO jdbc_cluster VALUES (1)");
            same(value(standby, "SELECT COUNT(*) FROM sales.orders"), 1000L);
            same(fails(SQLException.class, () -> standby.createStatement().execute("INSERT INTO jdbc_cluster VALUES (2)")).getSQLState(), "25006");
            same(standby.isValid(5), true);
            try (Connection reader = open(password, url + "?target=prefer-standby")) {
                same(value(reader, "SHOW server_role"), "standby");
            }
            fails(SQLNonTransientConnectionException.class, () -> open(password, URL + "?target=main"));

            System.out.println("KILL");
            byte[] answer = new byte[6];
            same(System.in.readNBytes(answer, 0, 6), 6);
            fails(SQLNonTransientConnectionException.class, () -> first.createStatement().execute("INSERT INTO jdbc_cluster VALUES (3)"));
            same(first.isValid(5), false);
        }
        try (Connection second = open(password, url)) {
            second.createStatement().execute("INSERT INTO jdbc_cluster VALUES (4)");
            same(value(second, "SELECT CAST(SUM(id) AS BIGINT) FROM jdbc_cluster"), 5L);
        }
        System.out.println("JDBC cluster test passed");
    }

    public static void main(String[] arguments) throws Exception {
        if (env("CLUSTER") != null) {
            cluster(env("CLUSTER"));
            return;
        }
        certificates();
        try (Connection db = open(env("PASSWORD"))) {
            values(db);
            parameters(db);
            transactions(db);
            branches(db);
            binary(db);
            cancel(db);
            schemas(db);
            errors(db);
            catalog(db);
            db.close();
            fails(SQLNonTransientConnectionException.class, db::createStatement);
        }
        // Last, because the server then delays logins from this address.
        fails(SQLInvalidAuthorizationSpecException.class, () -> open("wrong-password-1"));
        System.out.println("JDBC driver test passed on Java " + Runtime.version().feature());
    }
}
