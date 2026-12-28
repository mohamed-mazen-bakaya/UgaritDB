package ugarit.jdbc;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLNonTransientConnectionException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.sql.ConnectionEvent;
import javax.sql.ConnectionEventListener;
import javax.sql.StatementEventListener;
import javax.sql.XAConnection;
import javax.transaction.xa.XAException;
import javax.transaction.xa.XAResource;
import javax.transaction.xa.Xid;

/** A connection whose transactions a transaction manager ends, with PREPARE TRANSACTION on the server. */
final class XaBranches implements XAConnection, XAResource {
    private enum State { NONE, STARTED, ENDED }

    private record Id(int format, byte[] global, byte[] branch) implements Xid {
        static Id of(Xid other) {
            return new Id(other.getFormatId(), other.getGlobalTransactionId(), other.getBranchQualifier());
        }

        /** From the name of a prepared transaction, or null when another program has made it. */
        static Id parse(String name) {
            String[] parts = name.split("\\.", -1);
            if (parts.length != 4 || !parts[0].equals("xa")) return null;
            try {
                return new Id(Integer.parseInt(parts[1]), Base64.getUrlDecoder().decode(parts[2]), Base64.getUrlDecoder().decode(parts[3]));
            } catch (IllegalArgumentException other) {
                return null;
            }
        }

        String name() {
            Base64.Encoder text = Base64.getUrlEncoder().withoutPadding();
            return "xa." + format + "." + text.encodeToString(global) + "." + text.encodeToString(branch);
        }

        @Override
        public int getFormatId() {
            return format;
        }

        @Override
        public byte[] getGlobalTransactionId() {
            return global.clone();
        }

        @Override
        public byte[] getBranchQualifier() {
            return branch.clone();
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Id id && id.format == format && Arrays.equals(id.global, global) && Arrays.equals(id.branch, branch);
        }

        @Override
        public int hashCode() {
            return 31 * Arrays.hashCode(global) + Arrays.hashCode(branch) + format;
        }
    }

    /** What the program gets. Closing it leaves the connection to the server open. */
    private final class Handle implements Proxies.Fallback {
        private boolean closed;

        void close() {
            if (closed) return;
            closed = true;
            ConnectionEvent event = new ConnectionEvent(XaBranches.this);
            for (ConnectionEventListener listener : listeners) listener.connectionClosed(event);
        }

        boolean isClosed() {
            return closed || connection.isClosed();
        }

        @Override
        public Object call(Method method, Object[] arguments) throws SQLException {
            if (closed) throw new SQLNonTransientConnectionException("The connection is closed", "08003");
            Method found = Proxies.find(UgaritConnection.class, method);
            if (found != null) return Proxies.invoke(found, connection, arguments);
            if (!method.isDefault()) throw Proxies.unsupported(method.getName());
            try {
                return InvocationHandler.invokeDefault(connection.self(), method, arguments);
            } catch (SQLException | RuntimeException | Error error) {
                throw error;
            } catch (Throwable error) {
                throw new SQLException(error);
            }
        }
    }

    private final UgaritConnection connection;
    private final List<ConnectionEventListener> listeners = new CopyOnWriteArrayList<>();
    private Handle handle;
    private State state = State.NONE;
    private Id current;

    XaBranches(UgaritConnection connection) {
        this.connection = connection;
    }

    @Override
    public synchronized Connection getConnection() throws SQLException {
        connection.check();
        if (handle != null) handle.closed = true;
        handle = new Handle();
        return Proxies.wrap(Connection.class, handle);
    }

    @Override
    public void close() {
        connection.close();
    }

    @Override
    public XAResource getXAResource() {
        return this;
    }

    @Override
    public void addConnectionEventListener(ConnectionEventListener listener) {
        listeners.add(listener);
    }

    @Override
    public void removeConnectionEventListener(ConnectionEventListener listener) {
        listeners.remove(listener);
    }

    @Override
    public void addStatementEventListener(StatementEventListener listener) {
        // Statements do not outlive their connection.
    }

    @Override
    public void removeStatementEventListener(StatementEventListener listener) {
        // Statements do not outlive their connection.
    }

    private static XAException failed(int code, String text, Throwable cause) {
        XAException error = new XAException(text);
        error.errorCode = code;
        error.initCause(cause);
        return error;
    }

    private static XAException failed(int code, String text) {
        return failed(code, text, null);
    }

    // A lost connection: the transaction manager asks again with a new one.
    private XAException failed(int code, SQLException cause) {
        return failed(connection.isClosed() ? XAException.XAER_RMFAIL : code, cause.getMessage(), cause);
    }

    @Override
    public synchronized void start(Xid xid, int flags) throws XAException {
        Id id = Id.of(xid);
        if (flags == TMJOIN || flags == TMRESUME) {
            if (state != State.ENDED || !id.equals(current)) throw failed(XAException.XAER_NOTA, "This connection has no such branch to go on with");
        } else if (flags != TMNOFLAGS) {
            throw failed(XAException.XAER_INVAL, "Unknown flags");
        } else {
            if (state != State.NONE) throw failed(XAException.XAER_PROTO, "This connection works on another branch");
            try {
                if (!connection.beginBranch()) throw failed(XAException.XAER_OUTSIDE, "The connection has an open transaction of its own");
            } catch (SQLException error) {
                throw failed(XAException.XAER_RMERR, error);
            }
            current = id;
        }
        state = State.STARTED;
        connection.pauseBranch(false);
    }

    @Override
    public synchronized void end(Xid xid, int flags) throws XAException {
        if (state != State.STARTED || !Id.of(xid).equals(current)) throw failed(XAException.XAER_PROTO, "This branch has not been started here");
        state = State.ENDED;
        connection.pauseBranch(true);
    }

    private void finish(String command, int code) throws XAException {
        state = State.NONE;
        current = null;
        try {
            connection.endBranch(command);
        } catch (SQLException error) {
            throw failed(code, error);
        }
    }

    private boolean isHere(Xid xid) {
        return state != State.NONE && Id.of(xid).equals(current);
    }

    @Override
    public synchronized int prepare(Xid xid) throws XAException {
        if (state != State.ENDED || !isHere(xid)) throw failed(XAException.XAER_PROTO, "This branch has not ended here");
        // The server rolls the transaction back when it cannot prepare it.
        finish("PREPARE TRANSACTION '" + current.name() + "'", XAException.XA_RBROLLBACK);
        return XA_OK;
    }

    @Override
    public synchronized void commit(Xid xid, boolean onePhase) throws XAException {
        if (onePhase) {
            if (state != State.ENDED || !isHere(xid)) throw failed(XAException.XAER_PROTO, "This branch has not ended here");
            finish("COMMIT", XAException.XA_RBROLLBACK);
        } else {
            if (isHere(xid)) throw failed(XAException.XAER_PROTO, "This branch is not prepared");
            finishPrepared("COMMIT PREPARED", xid);
        }
    }

    @Override
    public synchronized void rollback(Xid xid) throws XAException {
        if (isHere(xid)) finish("ROLLBACK", XAException.XAER_RMERR);
        else finishPrepared("ROLLBACK PREPARED", xid);
    }

    private void finishPrepared(String command, Xid xid) throws XAException {
        if (state != State.NONE) throw failed(XAException.XAER_PROTO, "This connection works on another branch");
        try {
            connection.wire.query(command + " '" + Id.of(xid).name() + "'");
        } catch (SQLException error) {
            throw failed(error.getErrorCode() == 2 ? XAException.XAER_NOTA : XAException.XAER_RMFAIL, error); // The manager tries again.
        }
    }

    @Override
    public synchronized Xid[] recover(int flag) throws XAException {
        if ((flag & ~(TMSTARTRSCAN | TMENDRSCAN)) != 0) throw failed(XAException.XAER_INVAL, "Unknown flags");
        if ((flag & TMSTARTRSCAN) == 0) return new Xid[0]; // The first call has given all.
        List<Xid> out = new ArrayList<>();
        try {
            for (Object[] row : connection.wire.query("SELECT transaction_name FROM information_schema.prepared_transactions").rows()) {
                Id id = Id.parse((String) row[0]);
                if (id != null) out.add(id);
            }
        } catch (SQLException error) {
            throw failed(XAException.XAER_RMERR, error);
        }
        return out.toArray(new Xid[0]);
    }

    @Override
    public void forget(Xid xid) throws XAException {
        throw failed(XAException.XAER_NOTA, "The server never ends a prepared transaction by itself");
    }

    @Override
    public boolean isSameRM(XAResource other) {
        return other == this;
    }

    @Override
    public int getTransactionTimeout() {
        return 0;
    }

    @Override
    public boolean setTransactionTimeout(int seconds) {
        return false;
    }
}
