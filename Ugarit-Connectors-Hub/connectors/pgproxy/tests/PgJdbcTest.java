import java.math.BigDecimal;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.Objects;
import java.util.Properties;

/**
 * Edits rows of the sample database DBTEST with the PostgreSQL driver of Java, the way that the data grid of DBeaver does it.
 * Start it with tests/with_server.py, UGARIT_TEST_DATABASE=dbtest and the path of ugarit-pgproxy.
 */
public final class PgJdbcTest {
    static void same(Object got, Object want) {
        if (!Objects.equals(got, want)) throw new AssertionError("got " + got + ", want " + want);
    }

    static Object value(Connection db, String sql) throws SQLException {
        try (Statement s = db.createStatement(); ResultSet rows = s.executeQuery(sql)) {
            same(rows.next(), true);
            return rows.getObject(1);
        }
    }

    static int change(Connection db, String sql, Object... values) throws SQLException {
        try (PreparedStatement s = db.prepareStatement(sql)) {
            for (int i = 0; i < values.length; i++) {
                if (values[i] == null) s.setNull(i + 1, Types.VARCHAR);
                else s.setObject(i + 1, values[i]);
            }
            return s.executeUpdate();
        }
    }

    static void edit(String url, String prepareThreshold) throws SQLException {
        Properties settings = new Properties();
        settings.setProperty("user", System.getenv("UGARIT_TEST_USER"));
        settings.setProperty("password", System.getenv("UGARIT_TEST_PASSWORD"));
        settings.setProperty("prepareThreshold", prepareThreshold); // -1: values in binary form from the first time on
        try (Connection db = DriverManager.getConnection(url, settings)) {
            try (Statement s = db.createStatement(); ResultSet rows = s.executeQuery("SELECT * FROM hr.employees ORDER BY id LIMIT 5")) {
                ResultSetMetaData about = rows.getMetaData();
                same(about.getColumnTypeName(6) + " " + about.getColumnTypeName(7) + " " + about.getColumnTypeName(8), "date numeric bool");
                same(rows.next(), true);
                same(rows.getObject(6).getClass(), java.sql.Date.class);
                same(rows.getObject(7).getClass(), BigDecimal.class);
            }
            // Numbers, dates, times, texts, NULL and BOOLEAN
            BigDecimal salary = new BigDecimal("4321.5");
            java.sql.Date day = java.sql.Date.valueOf("2021-07-08");
            same(change(db, "UPDATE hr.employees SET salary=?, hired=?, active=?, name=?, manager_id=? WHERE id=?", salary, day, false, "2021-07-08 +02", null, 3L), 1);
            same(value(db, "SELECT salary FROM hr.employees WHERE id = 3"), new BigDecimal("4321.50"));
            same(value(db, "SELECT hired FROM hr.employees WHERE id = 3"), day);
            same(value(db, "SELECT active FROM hr.employees WHERE id = 3"), false);
            same(value(db, "SELECT name FROM hr.employees WHERE id = 3"), "2021-07-08 +02"); // A text stays as it is.
            same(value(db, "SELECT manager_id FROM hr.employees WHERE id = 3"), null);
            Timestamp time = Timestamp.valueOf("2025-01-02 03:04:05.678901");
            same(change(db, "UPDATE sales.customers SET created_at=? WHERE id=?", time, 4), 1);
            same(value(db, "SELECT created_at FROM sales.customers WHERE id = 4"), time);
            same(change(db, "UPDATE sales.customers SET created_at=? WHERE id=?", LocalDateTime.of(2025, 1, 2, 3, 4, 5), 4), 1);
            same(value(db, "SELECT created_at FROM sales.customers WHERE id = 4"), Timestamp.valueOf("2025-01-02 03:04:05"));
            same(change(db, "UPDATE hr.employees SET hired=? WHERE id=?", LocalDate.of(2022, 3, 4), 3), 1);
            // A table without a key: all values of the row are compared.
            same(change(db, "INSERT INTO sales.stock_changes (product_id, changed_at, old_stock, new_stock) VALUES (?, ?, ?, ?)", 7L, time, 1L, 2L), 1);
            same(change(db, "UPDATE sales.stock_changes SET new_stock=? WHERE product_id=? AND changed_at=? AND old_stock=? AND new_stock=?", 3L, 7L, time, 1L, 2L), 1);
            same(change(db, "DELETE FROM sales.stock_changes WHERE product_id=? AND changed_at=? AND old_stock=? AND new_stock=?", 7L, time, 1L, 3L), 1);
            // Several changes in one transaction
            db.setAutoCommit(false);
            same(change(db, "INSERT INTO sales.products (id, name, category, price, weight_kg, details, stock) VALUES (?, ?, ?, ?, ?, ?, ?)",
                9001L, "Müller سوق €", "test", new BigDecimal("0.10"), 1.5, null, 5), 1);
            same(change(db, "UPDATE sales.products SET price=? WHERE id=?", new BigDecimal("1234567.89"), 9001L), 1);
            db.rollback();
            same(value(db, "SELECT COUNT(*) FROM sales.products WHERE id = 9001"), 0L);
            same(change(db, "INSERT INTO sales.products (id, name, category, price, stock) VALUES (?, ?, ?, ?, ?)", 9001L, "Müller سوق €", "test", new BigDecimal("3"), 5), 1);
            db.commit();
            same(value(db, "SELECT name FROM sales.products WHERE price = 3.00 AND id = 9001"), "Müller سوق €");
            same(change(db, "DELETE FROM sales.products WHERE id=?", 9001L), 1);
            db.commit();
        }
    }

    public static void main(String[] args) throws Exception {
        Process proxy = new ProcessBuilder(args[0], "--port", "0", "--upstream-host", System.getenv("UGARIT_TEST_HOST"), "--upstream-port",
            System.getenv("UGARIT_TEST_PORT"), "--ca", System.getenv("UGARIT_TEST_CA"), "--exit-on-stdin-eof")
            .redirectError(ProcessBuilder.Redirect.INHERIT).start();
        try {
            String port = proxy.inputReader().readLine().split(" ")[1];
            for (String threshold : new String[] {"5", "-1"}) edit("jdbc:postgresql://127.0.0.1:" + port + "/ugarit", threshold);
            System.out.println("All edits with the PostgreSQL driver passed");
        } finally {
            proxy.destroy();
        }
    }
}
