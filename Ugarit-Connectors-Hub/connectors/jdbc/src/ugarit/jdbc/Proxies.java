package ugarit.jdbc;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Makes JDBC objects out of classes that have only the methods UgaritDB can do.
 * Every other method of the interface throws SQLFeatureNotSupportedException.
 */
final class Proxies {
    private record Key(Class<?> type, Method method) {}

    private static final Map<Key, Optional<Method>> FOUND = new ConcurrentHashMap<>();

    /** Implemented by classes that answer methods they do not have. */
    interface Fallback {
        Object call(Method method, Object[] arguments) throws SQLException;
    }

    static Method find(Class<?> type, Method method) {
        return FOUND.computeIfAbsent(new Key(type, method), key -> {
            try {
                Method found = type.getDeclaredMethod(method.getName(), method.getParameterTypes());
                found.setAccessible(true);
                return Optional.of(found);
            } catch (NoSuchMethodException missing) {
                return Optional.empty();
            }
        }).orElse(null);
    }

    static Object invoke(Method method, Object target, Object[] arguments) throws SQLException {
        try {
            return method.invoke(target, arguments);
        } catch (InvocationTargetException wrapped) {
            if (wrapped.getCause() instanceof SQLException error) throw error;
            if (wrapped.getCause() instanceof RuntimeException error) throw error;
            if (wrapped.getCause() instanceof Error error) throw error;
            throw new SQLException(wrapped.getCause());
        } catch (IllegalAccessException error) {
            throw new SQLException(error);
        }
    }

    static <T> T wrap(Class<T> type, Object target) {
        InvocationHandler handler = (proxy, method, arguments) -> {
            if (method.getDeclaringClass() == Object.class) {
                return switch (method.getName()) {
                    case "equals" -> proxy == arguments[0];
                    case "hashCode" -> System.identityHashCode(proxy);
                    default -> "UgaritDB " + type.getSimpleName() + "@" + Integer.toHexString(System.identityHashCode(proxy));
                };
            }
            if (method.getName().equals("isWrapperFor")) return ((Class<?>) arguments[0]).isInstance(proxy);
            if (method.getName().equals("unwrap")) {
                if (((Class<?>) arguments[0]).isInstance(proxy)) return proxy;
                throw new SQLException("This object does not wrap " + arguments[0], "HY000");
            }
            Method found = find(target.getClass(), method);
            if (found != null) return invoke(found, target, arguments);
            if (target instanceof Fallback fallback) return fallback.call(method, arguments);
            if (method.isDefault()) return InvocationHandler.invokeDefault(proxy, method, arguments);
            throw unsupported(method.getName());
        };
        return type.cast(Proxy.newProxyInstance(Proxies.class.getClassLoader(), new Class<?>[] {type}, handler));
    }

    static SQLFeatureNotSupportedException unsupported(String what) {
        return new SQLFeatureNotSupportedException("UgaritDB does not support " + what, "0A000");
    }

    private Proxies() {}
}
