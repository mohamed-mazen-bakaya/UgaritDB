package ugarit.jdbc;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.sql.SQLInvalidAuthorizationSpecException;
import java.sql.SQLNonTransientConnectionException;
import java.sql.SQLNonTransientException;
import java.sql.SQLSyntaxErrorException;
import java.sql.SQLTransactionRollbackException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** The UgaritDB protocol: frames with a 12 byte header, and SCRAM-SHA-256-PLUS. */
final class Wire {
    static final int INT64 = 1;
    static final int DOUBLE = 2;
    static final int TEXT = 3;
    static final int BLOB = 4;
    static final int BOOL = 5;

    /** Texts that the server names as numbers and dates */
    static final int DECIMAL = 6;
    static final int DATE = 7;
    static final int TIMESTAMP = 8;

    /** Cells are Long, Double, Boolean, String, byte[] or null. */
    record Result(long affected, String[] names, int[] types, int[] scales, Object[][] rows) {
        Result(long affected, String[] names, int[] types, Object[][] rows) {
            this(affected, names, types, new int[types.length], rows);
        }
    }

    record Address(String host, int port) {}

    private record Frame(int type, byte[] payload) {}

    private static final int MAGIC = 0x55475746; // UGWF
    private static final int VERSION = 0x0100;
    private static final int MAX_PAYLOAD = 16 * 1024 * 1024;
    private static final int CLIENT_FIRST = 1;
    private static final int SERVER_FIRST = 2;
    private static final int CLIENT_FINAL = 3;
    private static final int SERVER_FINAL = 4;
    private static final int QUERY = 16;
    private static final int RESULT = 17;
    private static final int CANCEL = 18;
    private static final int CANCELLED = 100; // Detail of the error
    private static final int ERROR = 255;
    private static final int READ_ONLY = 14; // Status: the server is a standby

    private final Socket socket;
    private final DataInputStream in;
    private final DataOutputStream out;
    private volatile boolean closed;
    private boolean wantsMain;
    private Object running; // The owner of the statement that the server works on. Guarded by out.

    private Wire(Tls.Channel channel) {
        socket = channel.socket();
        in = new DataInputStream(new BufferedInputStream(channel.in(), 65536));
        out = new DataOutputStream(new BufferedOutputStream(channel.out(), 65536));
    }

    /** Connects to the server that the setting target asks for. */
    static Wire connect(List<Address> given, Properties settings) throws SQLException {
        String target = settings.getProperty("target", "");
        if (target.isEmpty()) target = given.size() > 1 ? "main" : "any";
        if (!Set.of("any", "main", "standby", "prefer-standby").contains(target)) {
            throw new SQLNonTransientConnectionException("target is main, standby, prefer-standby or any", "08001");
        }
        int timeout;
        try {
            timeout = Math.multiplyExact(Integer.parseUnsignedInt(settings.getProperty("timeout", "30")), 1000);
        } catch (ArithmeticException | NumberFormatException error) {
            throw new SQLNonTransientConnectionException("timeout is not valid", "08001", error);
        }
        List<Address> servers = new ArrayList<>(given);
        Collections.shuffle(servers); // Spreads the connections
        long end = System.nanoTime() + timeout * 1_000_000L;
        boolean wantsMain = target.equals("main");
        SQLException problem = null;
        while (true) {
            boolean answered = false;
            Wire main = null;
            for (int i = 0; i < servers.size(); i++) {
                // A server that does not answer leaves time for the others. 0 is without an end.
                long left = (end - System.nanoTime()) / 1_000_000L / (servers.size() - i);
                if (timeout > 0 && left <= 0) break;
                Wire wire;
                boolean isMain = true;
                try {
                    wire = connect(servers.get(i).host(), servers.get(i).port(), settings, timeout == 0 ? 0 : (int) left);
                    if (!target.equals("any")) isMain = wire.isMain();
                } catch (SQLException error) {
                    problem = error;
                    if ("28000".equals(error.getSQLState())) throw error; // All servers have the same users
                    continue;
                }
                answered = true;
                wire.wantsMain = wantsMain;
                if (target.equals("any") || isMain == wantsMain) {
                    if (main != null) main.close();
                    return wire;
                }
                if (isMain && main == null) main = wire;
                else wire.close();
            }
            if (main != null) {
                if (target.equals("prefer-standby")) return main;
                main.close();
            }
            if (!answered) throw problem != null ? problem : new SQLNonTransientConnectionException("No server answered in time", "08001");
            // The cluster may choose its next main server at this moment.
            if (servers.size() == 1 || (timeout > 0 && end - System.nanoTime() < 200_000_000L)) {
                throw new SQLNonTransientConnectionException(wantsMain ? "None of the servers takes changes at this moment"
                    : "None of the servers is a standby at this moment", "08001", wantsMain ? READ_ONLY : 0);
            }
            try {
                Thread.sleep(200);
            } catch (InterruptedException stop) {
                Thread.currentThread().interrupt();
                throw new SQLNonTransientConnectionException("The connecting was interrupted", "08001", stop);
            }
        }
    }

    // A server that does not know the question has no cluster.
    private boolean isMain() throws SQLException {
        try {
            return !"standby".equals(query("SHOW server_role").rows()[0][0]);
        } catch (SQLSyntaxErrorException unknown) {
            return true;
        }
    }

    private static Wire connect(String host, int port, Properties settings, int timeout) throws SQLException {
        String user = settings.getProperty("user", "");
        String password = settings.getProperty("password", "");
        String ca = settings.getProperty("ca", "");
        if (user.isEmpty() || password.isEmpty()) throw new SQLInvalidAuthorizationSpecException("user and password are required", "28000");
        if (ca.isEmpty()) throw new SQLNonTransientConnectionException("ca is required: the file with the certificate of the server", "08001");
        Socket plain = new Socket();
        try {
            plain.connect(new InetSocketAddress(host, port), timeout);
            plain.setTcpNoDelay(true);
            plain.setSoTimeout(timeout);
            Tls.Channel channel = Tls.open(plain, host, port, ca, settings.getProperty("cert"), settings.getProperty("key"));
            Wire wire = new Wire(channel);
            wire.login(user, password, channel.binding());
            channel.socket().setSoTimeout(0);
            return wire;
        } catch (SQLException error) {
            close(plain);
            throw error.getErrorCode() == 6
                ? new SQLInvalidAuthorizationSpecException("The server refused the user name or the password", "28000", 6, error) : error;
        } catch (IOException | GeneralSecurityException | RuntimeException error) {
            close(plain);
            throw new SQLNonTransientConnectionException("Could not connect to " + host + ":" + port + ": " + error.getMessage(), "08001", error);
        }
    }

    private static void close(Socket socket) {
        try {
            socket.close();
        } catch (IOException ignored) {
            // It is unusable either way.
        }
    }

    private void login(String user, String password, byte[] binding) throws IOException, GeneralSecurityException, SQLException {
        Base64.Encoder encoder = Base64.getEncoder();
        byte[] random = new byte[18];
        new SecureRandom().nextBytes(random);
        String nonce = encoder.encodeToString(random);
        String header = "p=tls-exporter,,";
        String clientFirst = "n=" + user.replace("=", "=3D").replace(",", "=2C") + ",r=" + nonce;
        String serverFirst = ask(CLIENT_FIRST, header + clientFirst, SERVER_FIRST);
        Map<String, String> fields = new HashMap<>();
        for (String part : serverFirst.split(",")) {
            if (part.length() < 2 || part.charAt(1) != '=') throw damaged();
            fields.put(part.substring(0, 1), part.substring(2));
        }
        String joined = fields.getOrDefault("r", "");
        int iterations;
        byte[] salt;
        try {
            iterations = Integer.parseInt(fields.getOrDefault("i", ""));
            salt = Base64.getDecoder().decode(fields.getOrDefault("s", ""));
        } catch (IllegalArgumentException error) {
            throw damaged();
        }
        if (fields.containsKey("m") || joined.length() <= nonce.length() || !joined.startsWith(nonce) || salt.length == 0) throw damaged();
        if (iterations < 100_000 || iterations > 1_200_000) throw new IOException("The server asks for an unsafe or too slow password hash");

        byte[] salted = pbkdf2(password.getBytes(StandardCharsets.UTF_8), salt, iterations);
        byte[] clientKey = hmac(salted, "Client Key");
        byte[] channel = Arrays.copyOf(header.getBytes(StandardCharsets.US_ASCII), header.length() + binding.length);
        System.arraycopy(binding, 0, channel, header.length(), binding.length);
        String clientFinal = "c=" + encoder.encodeToString(channel) + ",r=" + joined;
        String transcript = clientFirst + "," + serverFirst + "," + clientFinal;
        byte[] proof = hmac(MessageDigest.getInstance("SHA-256").digest(clientKey), transcript);
        for (int i = 0; i < proof.length; i++) proof[i] ^= clientKey[i];
        String serverFinal = ask(CLIENT_FINAL, clientFinal + ",p=" + encoder.encodeToString(proof), SERVER_FINAL);
        String expected = "v=" + encoder.encodeToString(hmac(hmac(salted, "Server Key"), transcript));
        if (!MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8), serverFinal.getBytes(StandardCharsets.UTF_8))) {
            throw new IOException("The server could not prove that it knows the password");
        }
    }

    private static byte[] hmac(byte[] key, String text) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(text.getBytes(StandardCharsets.UTF_8));
    }

    // Java's own PBKDF2 does not define how it encodes passwords that are not ASCII.
    private static byte[] pbkdf2(byte[] password, byte[] salt, int iterations) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(password, "HmacSHA256"));
        mac.update(salt);
        byte[] block = mac.doFinal(new byte[] {0, 0, 0, 1});
        byte[] out = block.clone();
        for (int i = 1; i < iterations; i++) {
            mac.update(block);
            mac.doFinal(block, 0);
            for (int k = 0; k < out.length; k++) out[k] ^= block[k];
        }
        return out;
    }

    Result query(String sql) throws SQLException {
        return query(sql, null);
    }

    synchronized Result query(String sql, Object owner) throws SQLException {
        try {
            Frame answer = exchange(QUERY, sql.getBytes(StandardCharsets.UTF_8), owner);
            if (answer.type != RESULT) throw damaged();
            return decode(answer.payload);
        } catch (SQLException error) {
            if (wantsMain && error.getErrorCode() == READ_ONLY) close(); // Another server is the main one now, and a pool finds it.
            throw error;
        } catch (IOException | BufferUnderflowException | NegativeArraySizeException error) {
            close();
            throw new SQLNonTransientConnectionException("The connection is broken: " + error.getMessage(), "08006", error);
        }
    }

    private String ask(int type, String text, int expected) throws IOException, SQLException {
        Frame answer = exchange(type, text.getBytes(StandardCharsets.UTF_8), null);
        if (answer.type != expected) throw damaged();
        return new String(answer.payload, StandardCharsets.UTF_8);
    }

    /** Stops the statement of this owner. Its thread gets an error, or the result if that was ready. */
    void cancel(Object owner) throws SQLException {
        synchronized (out) {
            if (running != owner) return;
            try {
                send(CANCEL, new byte[0]);
            } catch (IOException error) {
                throw new SQLNonTransientConnectionException("The connection is broken: " + error.getMessage(), "08006", error);
            }
        }
    }

    private void send(int type, byte[] payload) throws IOException {
        out.writeInt(MAGIC);
        out.writeShort(VERSION);
        out.writeShort(type);
        out.writeInt(payload.length);
        out.write(payload);
        out.flush();
    }

    private Frame exchange(int type, byte[] payload, Object owner) throws IOException, SQLException {
        if (closed) throw new SQLNonTransientConnectionException("The connection is closed", "08003");
        if (payload.length > MAX_PAYLOAD) throw new SQLException("The statement is larger than 16 MiB", "54000", 10);
        synchronized (out) {
            send(type, payload);
            running = owner;
        }
        try {
            return receive();
        } finally {
            synchronized (out) {
                running = null;
            }
        }
    }

    private Frame receive() throws IOException, SQLException {
        int magic = in.readInt();
        int version = in.readUnsignedShort();
        int answer = in.readUnsignedShort();
        int length = in.readInt();
        if (magic != MAGIC || version != VERSION || length < 0 || length > MAX_PAYLOAD) throw damaged();
        byte[] data = new byte[length];
        in.readFully(data);
        if (answer == ERROR) throw error(ByteBuffer.wrap(data));
        return new Frame(answer, data);
    }

    private static IOException damaged() {
        return new IOException("The server sent data that is not valid");
    }

    private static SQLException error(ByteBuffer data) throws IOException {
        if (data.remaining() < 8) throw damaged();
        int code = data.getInt();
        int detail = data.getInt();
        if (code < 1 || code > READ_ONLY) throw damaged();
        String text = "The server refused the statement";
        if (data.hasRemaining()) {
            if (data.remaining() < 4 || data.getInt() != data.remaining()) throw damaged();
            if (data.hasRemaining()) text = StandardCharsets.UTF_8.decode(data).toString();
        }
        if (detail == CANCELLED) return new SQLException(text, "57014", code);
        String lower = text.toLowerCase(Locale.ROOT);
        boolean key = lower.contains("constraint") || lower.contains("duplicate") || lower.contains("not null");
        return switch (code) {
            case 1, 3 -> key ? new SQLIntegrityConstraintViolationException(text, "23000", code)
                : new SQLSyntaxErrorException(text, code == 3 ? "42S01" : "42000", code);
            case 2 -> new SQLSyntaxErrorException(text, lower.contains("table not found") ? "42S02" : "42000", code);
            case 6 -> new SQLSyntaxErrorException(text, "42501", code);
            case 7, 8 -> new SQLTransactionRollbackException(text, "40001", code);
            case 4, 9, 11 -> new SQLNonTransientConnectionException(text, "08006", code);
            case READ_ONLY -> new SQLNonTransientException(text, "25006", code);
            default -> new SQLException(text, "HY000", code);
        };
    }

    private static Result decode(byte[] payload) throws IOException {
        ByteBuffer data = ByteBuffer.wrap(payload);
        long affected = data.getLong();
        int columns = data.getInt();
        int rows = data.getInt();
        if (columns < 0 || rows < 0 || columns > data.remaining() / 6 || (columns == 0 && rows != 0)) throw damaged();
        String[] names = new String[columns];
        int[] types = new int[columns];
        int[] scales = new int[columns];
        for (int c = 0; c < columns; c++) {
            names[c] = text(data);
            types[c] = data.get();
            if (types[c] < INT64 || types[c] > BOOL) throw damaged();
            int kind = (data.get() & 0xFF) >> 2;
            if (kind >= 32) {
                types[c] = DECIMAL;
                scales[c] = kind - 32;
            } else if (kind == 1 || kind == 2) {
                types[c] = kind == 1 ? DATE : TIMESTAMP;
            }
        }
        if (columns != 0 && rows > data.remaining() / columns) throw damaged();
        Object[][] cells = new Object[rows][columns];
        for (Object[] row : cells) {
            for (int c = 0; c < columns; c++) {
                row[c] = switch (data.get()) {
                    case 0 -> null;
                    case 1 -> data.get() != 0;
                    case 2 -> data.getLong();
                    case 3 -> data.getDouble();
                    case 4 -> types[c] == BLOB ? bytes(data) : text(data);
                    default -> throw damaged();
                };
            }
        }
        if (data.hasRemaining()) throw damaged();
        return new Result(affected, names, types, scales, cells);
    }

    private static byte[] bytes(ByteBuffer data) throws IOException {
        int length = data.getInt();
        if (length < 0 || length > data.remaining()) throw damaged();
        byte[] out = new byte[length];
        data.get(out);
        return out;
    }

    private static String text(ByteBuffer data) throws IOException {
        return new String(bytes(data), StandardCharsets.UTF_8);
    }

    int timeout() throws SQLException {
        try {
            return socket.getSoTimeout();
        } catch (IOException error) {
            throw new SQLNonTransientConnectionException(error.getMessage(), "08006", error);
        }
    }

    void timeout(int milliseconds) throws SQLException {
        try {
            socket.setSoTimeout(milliseconds);
        } catch (IOException error) {
            throw new SQLNonTransientConnectionException(error.getMessage(), "08006", error);
        }
    }

    boolean isClosed() {
        return closed || socket.isClosed();
    }

    // Not synchronized: abort() closes a connection that another thread is using.
    void close() {
        closed = true;
        close(socket);
    }
}
