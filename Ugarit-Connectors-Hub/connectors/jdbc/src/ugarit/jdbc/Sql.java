package ugarit.jdbc;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.sql.SQLDataException;
import java.sql.SQLException;
import java.sql.SQLSyntaxErrorException;
import java.sql.Types;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** SQL text: parameters, literals and JDBC escapes. */
final class Sql {
    private static final DateTimeFormatter TIMESTAMP = DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm:ss");

    static String quote(String text) {
        return "'" + text.replace("'", "''") + "'";
    }

    static String name(String text) {
        return "\"" + text.replace("\"", "\"\"") + "\"";
    }

    static String literal(Object value, int type) throws SQLException {
        if (value == null) return "NULL";
        if (value instanceof Character) value = value.toString();
        if (value instanceof java.sql.Blob blob) value = blob.getBytes(1, Math.toIntExact(Math.min(blob.length(), Integer.MAX_VALUE)));
        if (value instanceof byte[] bytes) return "X'" + java.util.HexFormat.of().formatHex(bytes) + "'";
        switch (type) {
            case Types.BIGINT, Types.INTEGER, Types.SMALLINT, Types.TINYINT, Types.DOUBLE, Types.FLOAT, Types.REAL -> {
                if (value instanceof String text) {
                    try {
                        value = new BigDecimal(text.trim());
                    } catch (NumberFormatException error) {
                        throw new SQLDataException("The parameter is not a number: " + text, "22018", error);
                    }
                }
                if (value instanceof BigDecimal number) {
                    boolean whole = type != Types.DOUBLE && type != Types.FLOAT && type != Types.REAL;
                    try {
                        value = whole ? (Object) number.longValueExact() : (Object) number.doubleValue();
                    } catch (ArithmeticException error) {
                        throw new SQLDataException("The parameter is out of range: " + number, "22003", error);
                    }
                }
            }
            case Types.BIT, Types.BOOLEAN -> {
                String text = value.toString();
                if (text.equals("1") || text.equalsIgnoreCase("true")) return "TRUE";
                if (text.equals("0") || text.equalsIgnoreCase("false")) return "FALSE";
                throw new SQLDataException("The parameter is not a BOOLEAN: " + text, "22018");
            }
            case Types.CHAR, Types.VARCHAR, Types.LONGVARCHAR, Types.NCHAR, Types.NVARCHAR, Types.LONGNVARCHAR, Types.DECIMAL, Types.NUMERIC -> {
                if (value instanceof Double || value instanceof Float) value = new BigDecimal(value.toString()).toPlainString();
                else if (value instanceof Number) value = value.toString();
            }
            default -> { }
        }
        if (value instanceof Boolean flag) return flag ? "TRUE" : "FALSE";
        if (value instanceof Long || value instanceof Integer || value instanceof Short || value instanceof Byte) return number(value.toString());
        if (value instanceof Double || value instanceof Float) {
            double number = ((Number) value).doubleValue();
            if (Double.isNaN(number) || Double.isInfinite(number)) throw new SQLDataException("NaN and infinity cannot be stored", "22003");
            return number(value.toString());
        }
        // The server takes DECIMAL, DATE and TIMESTAMP values as text.
        if (value instanceof BigDecimal number) return quote(number.toPlainString());
        if (value instanceof BigInteger number) return number.bitLength() < 64 ? number(number.toString()) : quote(number.toString());
        if (value instanceof java.sql.Date date) return quote(date.toLocalDate().toString());
        if (value instanceof java.sql.Time time) return quote(time.toString());
        if (value instanceof java.sql.Timestamp time) return quote(TIMESTAMP.format(time.toLocalDateTime()));
        if (value instanceof java.util.Date time) return quote(TIMESTAMP.format(LocalDateTime.ofInstant(time.toInstant(), java.time.ZoneId.systemDefault())));
        if (value instanceof LocalDate) return quote(value.toString());
        if (value instanceof LocalTime time) return quote(time.truncatedTo(ChronoUnit.SECONDS).format(DateTimeFormatter.ISO_LOCAL_TIME));
        if (value instanceof LocalDateTime time) return quote(TIMESTAMP.format(time));
        if (value instanceof Instant time) return quote(TIMESTAMP.format(time.atOffset(ZoneOffset.UTC)));
        if (value instanceof OffsetDateTime time) return quote(TIMESTAMP.format(time.withOffsetSameInstant(ZoneOffset.UTC)));
        if (value instanceof ZonedDateTime time) return quote(TIMESTAMP.format(time.withZoneSameInstant(ZoneOffset.UTC)));
        if (value instanceof String || value instanceof java.util.UUID || value instanceof Enum<?>) return quote(value.toString());
        throw Proxies.unsupported("parameters of the type " + value.getClass().getName());
    }

    // Without the space, "-?" with a negative number would start a comment.
    private static String number(String text) {
        return text.startsWith("-") ? " " + text : text;
    }

    /** The end of the quoted text or comment that starts at a position, or the position itself. */
    private static int skip(String sql, int at) {
        char c = sql.charAt(at);
        if (c == '\'' || c == '"') {
            for (int i = at + 1; i < sql.length(); i++) {
                if (sql.charAt(i) != c) continue;
                if (i + 1 < sql.length() && sql.charAt(i + 1) == c) i++;
                else return i + 1;
            }
            return sql.length();
        }
        if (sql.startsWith("--", at)) {
            int i = at;
            while (i < sql.length() && sql.charAt(i) != '\n' && sql.charAt(i) != '\r') i++;
            return i;
        }
        if (sql.startsWith("/*", at)) {
            int end = sql.indexOf("*/", at + 2);
            return end < 0 ? sql.length() : end + 2;
        }
        return at;
    }

    /** The pieces of a statement between its ? parameters. */
    static String[] split(String sql) {
        List<String> out = new ArrayList<>();
        int from = 0;
        for (int i = 0; i < sql.length();) {
            int end = skip(sql, i);
            if (end == i) {
                if (sql.charAt(i) == '?') {
                    out.add(sql.substring(from, i));
                    from = i + 1;
                }
                end = i + 1;
            }
            i = end;
        }
        out.add(sql.substring(from));
        return out.toArray(new String[0]);
    }

    /** The first word of a statement, and "to" after ROLLBACK if it is there. */
    static String command(String sql) {
        StringBuilder out = new StringBuilder();
        int words = 0;
        for (int i = 0; i < sql.length() && words < 2;) {
            char c = sql.charAt(i);
            int end = c == '-' || c == '/' ? skip(sql, i) : i;
            if (end != i) {
                i = end;
            } else if (Character.isWhitespace(c)) {
                i++;
            } else if (Character.isLetter(c)) {
                int start = i;
                while (i < sql.length() && Character.isLetterOrDigit(sql.charAt(i))) i++;
                String word = sql.substring(start, i).toLowerCase(Locale.ROOT);
                if (words++ == 0) out.append(word);
                else if (word.equals("to") || word.equals("prepared")) out.append(' ').append(word);
                else if (word.equals("transaction") && out.toString().equals("prepare")) out.append(" transaction");
            } else {
                break;
            }
        }
        return out.toString();
    }

    /** Replaces {d '...'}, {ts '...'}, {fn ...}, {oj ...}, {escape ...} and {call ...}. */
    static String escapes(String sql) throws SQLException {
        if (sql.indexOf('{') < 0) return sql;
        StringBuilder out = new StringBuilder();
        List<Integer> calls = new ArrayList<>();
        for (int i = 0; i < sql.length();) {
            int end = skip(sql, i);
            char c = sql.charAt(i);
            if (end != i) {
                out.append(sql, i, end);
                i = end;
            } else if (c == '{') {
                int start = i + 1;
                while (start < sql.length() && Character.isWhitespace(sql.charAt(start))) start++;
                i = start;
                while (i < sql.length() && Character.isLetter(sql.charAt(i))) i++;
                String word = sql.substring(start, i).toLowerCase(Locale.ROOT);
                calls.add(word.equals("call") ? out.length() : -1);
                switch (word) {
                    case "call" -> out.append("CALL ");
                    case "escape" -> out.append("ESCAPE ");
                    case "d", "t", "ts", "fn", "oj" -> { }
                    default -> throw new SQLSyntaxErrorException("Unknown escape {" + word, "42000");
                }
            } else if (c == '}' && !calls.isEmpty()) {
                int call = calls.remove(calls.size() - 1);
                if (call >= 0 && out.indexOf("(", call) < 0) out.append("()");
                out.append(' ');
                i++;
            } else {
                out.append(c);
                i++;
            }
        }
        return out.toString();
    }

    private Sql() {}
}
