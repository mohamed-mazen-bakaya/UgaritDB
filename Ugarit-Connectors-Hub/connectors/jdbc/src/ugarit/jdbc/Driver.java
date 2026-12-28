package ugarit.jdbc;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.DriverPropertyInfo;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * jdbc:ugarit://host:port?ca=server.crt, with the properties user and password. The address can name the servers of a
 * cluster: jdbc:ugarit://db1,db2:5434?ca=server.crt
 */
public final class Driver implements java.sql.Driver {
    static final int MAJOR = 1;
    static final int MINOR = 0;
    static final int DEFAULT_PORT = 5433;
    private static final String PREFIX = "jdbc:ugarit:";
    private static final Pattern SERVER = Pattern.compile("(?:\\[([^\\[\\]]+)]|([^:@\\[\\]]+))(?::(\\d{1,5}))?");
    private static final String[][] PROPERTIES = {
        {"user", "User name"},
        {"password", "Password"},
        {"ca", "File with the certificate (PEM) that the server is checked against"},
        {"cert", "File with the client certificate (PEM), if the server asks for one"},
        {"key", "File with the key (PKCS#8 PEM) of the client certificate"},
        {"timeout", "Seconds to wait for a connection. Default 30"},
        {"target", "Which server of a cluster: main takes changes and is the default for several servers, standby and prefer-standby"
            + " are for queries, any spreads the connections over all"},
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
        UgaritConnection made = open(url, given);
        return made == null ? null : made.self();
    }

    /** Null for the address of another driver. */
    static UgaritConnection open(String url, Properties given) throws SQLException {
        if (url == null || !url.startsWith(PREFIX)) return null;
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
        return new UgaritConnection(Wire.connect(servers(address), settings), url, settings.getProperty("user"));
    }

    private static List<Wire.Address> servers(URI address) throws SQLException {
        String all = address.getRawAuthority();
        if (all == null) return List.of(new Wire.Address("127.0.0.1", DEFAULT_PORT));
        List<Wire.Address> out = new ArrayList<>();
        for (String one : all.split(",", -1)) {
            Matcher parts = SERVER.matcher(one);
            int port = -1;
            if (parts.matches()) port = parts.group(3) == null ? DEFAULT_PORT : Integer.parseInt(parts.group(3));
            if (port < 1 || port > 65535) throw new SQLException("The address of the server is not valid: " + one, "08001");
            out.add(new Wire.Address(parts.group(1) == null ? parts.group(2) : parts.group(1), port));
        }
        return out;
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
