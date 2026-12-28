package ugarit.jdbc;

import java.io.PrintWriter;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.util.Properties;
import java.util.logging.Logger;
import javax.sql.XAConnection;
import javax.sql.XADataSource;

/** For programs that change UgaritDB and other systems in one transaction, with a transaction manager. */
public final class UgaritXADataSource implements XADataSource {
    private final Properties settings = new Properties();
    private String url;
    private PrintWriter log;

    /** As for DriverManager: jdbc:ugarit://host:port?ca=server.crt */
    public void setUrl(String value) {
        url = value;
    }

    public String getUrl() {
        return url;
    }

    public void setUser(String value) {
        settings.setProperty("user", value);
    }

    public String getUser() {
        return settings.getProperty("user");
    }

    public void setPassword(String value) {
        settings.setProperty("password", value);
    }

    /** The other settings of the driver, such as ca. */
    public void setProperties(Properties values) {
        for (String name : values.stringPropertyNames()) settings.setProperty(name, values.getProperty(name));
    }

    @Override
    public XAConnection getXAConnection() throws SQLException {
        return open(settings);
    }

    @Override
    public XAConnection getXAConnection(String user, String password) throws SQLException {
        Properties own = new Properties();
        own.putAll(settings);
        own.setProperty("user", user);
        own.setProperty("password", password);
        return open(own);
    }

    private XAConnection open(Properties values) throws SQLException {
        UgaritConnection connection = Driver.open(url, values);
        if (connection == null) throw new SQLException("Set the address first, such as jdbc:ugarit://host:port?ca=server.crt", "08001");
        return new XaBranches(connection);
    }

    @Override
    public PrintWriter getLogWriter() {
        return log;
    }

    @Override
    public void setLogWriter(PrintWriter value) {
        log = value;
    }

    @Override
    public void setLoginTimeout(int seconds) {
        settings.setProperty("timeout", Integer.toString(seconds == 0 ? 30 : seconds));
    }

    @Override
    public int getLoginTimeout() {
        return Integer.parseInt(settings.getProperty("timeout", "30"));
    }

    @Override
    public Logger getParentLogger() throws SQLFeatureNotSupportedException {
        throw Proxies.unsupported("logging");
    }
}
