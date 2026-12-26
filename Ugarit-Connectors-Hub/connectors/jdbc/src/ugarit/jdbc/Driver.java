package ugarit.jdbc;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.DriverPropertyInfo;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.util.Properties;
import java.util.logging.Logger;

/** jdbc:ugarit://host:port?ca=server.crt, with the properties user and password. */
public final class Driver implements java.sql.Driver {
    static final int MAJOR = 1;
    static final int MINOR = 0;
    static final int DEFAULT_PORT = 5433;
    private static final String PREFIX = "jdbc:ugarit:";
    private static final String[][] PROPERTIES = {
        {"user", "User name"},
        {"password", "Password"},
        {"ca", "File with the certificate (PEM) that the server is checked against"},
        {"cert", "File with the client certificate (PEM), if the server asks for one"},
        {"key", "File with the key (PKCS#8 PEM) of the client certificate"},
        {"timeout", "Seconds to wait for a connection. Default 30"},
    };

    static {
        try {
            DriverManager.registerDriver(new Driver());
        } catch (SQLException error) {
            throw new ExceptionInInitializerError(error);
        }
    }

    @Override
    public boolean acceptsURL(String url) {
        return url != null && url.startsWith(PREFIX);
    }

    @Override
    public Connection connect(String url, Properties given) throws SQLException {
        if (!acceptsURL(url)) return null;
        URI address;
        Properties settings = new Properties();
        try {
            address = URI.create(url.substring("jdbc:".length()));
            if (address.getRawQuery() != null) {
                for (String part : address.getRawQuery().split("&")) {
                    int equals = part.indexOf('=');
                    if (equals < 0) throw new IllegalArgumentException(part + " has no value");
                    settings.setProperty(decode(part.substring(0, equals)), decode(part.substring(equals + 1)));
                }
            }
        } catch (IllegalArgumentException error) {
            throw new SQLException("The address is not valid. Use jdbc:ugarit://host:port?ca=server.crt", "08001", error);
        }
        if (given != null) {
            for (String name : given.stringPropertyNames()) settings.setProperty(name, given.getProperty(name));
        }
        String host = address.getHost() == null ? "127.0.0.1" : address.getHost().replaceAll("^\\[|]$", "");
        int port = address.getPort() < 0 ? DEFAULT_PORT : address.getPort();
        return new UgaritConnection(Wire.connect(host, port, settings), url, settings.getProperty("user")).self();
    }

    // A plus sign can be part of a file name.
    private static String decode(String text) {
        return URLDecoder.decode(text.replace("+", "%2B"), StandardCharsets.UTF_8);
    }

    @Override
    public DriverPropertyInfo[] getPropertyInfo(String url, Properties given) {
        DriverPropertyInfo[] out = new DriverPropertyInfo[PROPERTIES.length];
        for (int i = 0; i < out.length; i++) {
            out[i] = new DriverPropertyInfo(PROPERTIES[i][0], given == null ? null : given.getProperty(PROPERTIES[i][0]));
            out[i].description = PROPERTIES[i][1];
            out[i].required = i < 3;
        }
        return out;
    }

    @Override
    public int getMajorVersion() {
        return MAJOR;
    }

    @Override
    public int getMinorVersion() {
        return MINOR;
    }

    @Override
    public boolean jdbcCompliant() {
        return false;
    }

    @Override
    public Logger getParentLogger() throws SQLFeatureNotSupportedException {
        throw Proxies.unsupported("logging");
    }
}
