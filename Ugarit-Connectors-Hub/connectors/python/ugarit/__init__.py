"""Python DB-API 2.0 (PEP 249) driver for UgaritDB."""
import datetime as _dt
import decimal as _decimal
import math as _math
import re as _re
import threading as _threading
import time as _time

from ._native import ffi as _ffi, lib as _lib

__version__ = "1.0.0"
apilevel = "2.0"
threadsafety = 1
paramstyle = "qmark"
CANCELLED = 100  # Error.detail after Connection.cancel()


class Warning(Exception):
    pass


class Error(Exception):
    """status is the libugarit.h status code, or None for errors of the driver."""

    def __init__(self, message="", status=None, detail=0):
        super().__init__(message)
        self.status = status
        self.detail = detail


class InterfaceError(Error):
    pass


class DatabaseError(Error):
    pass


class DataError(DatabaseError):
    pass


class OperationalError(DatabaseError):
    pass


class IntegrityError(DatabaseError):
    pass


class InternalError(DatabaseError):
    pass


class ProgrammingError(DatabaseError):
    pass


class NotSupportedError(DatabaseError):
    pass


_STATUS = {
    1: ("Invalid argument", ProgrammingError),
    2: ("Not found", ProgrammingError),
    3: ("Already exists", IntegrityError),
    4: ("Could not reach the server", OperationalError),
    5: ("Invalid data received", InternalError),
    6: ("Permission denied", OperationalError),
    7: ("Transaction conflict; retry the transaction", OperationalError),
    8: ("The snapshot is too old", OperationalError),
    9: ("The connection is broken", OperationalError),
    10: ("A limit was exceeded", OperationalError),
    11: ("TLS connection failed", OperationalError),
    12: ("The database was replaced", OperationalError),
    13: ("Key mismatch", OperationalError),
    14: ("The server only reads, because it is a standby", OperationalError),
}


class _Type:
    """Equal to every type code it stands for, as PEP 249 asks."""

    def __init__(self, name, *codes):
        self.name = name
        self.codes = codes

    def __eq__(self, other):
        return other in self.codes if isinstance(other, int) else self is other

    def __hash__(self):
        return hash(self.name)

    def __repr__(self):
        return f"ugarit.{self.name}"


# DECIMAL, DATE and TIMESTAMP values reach the client as text.
STRING = _Type("STRING", 3)
BINARY = _Type("BINARY", 4)
NUMBER = _Type("NUMBER", 1, 2, 5)
DATETIME = _Type("DATETIME")
ROWID = _Type("ROWID")

Date = _dt.date
Time = _dt.time
Timestamp = _dt.datetime
Binary = bytes


def DateFromTicks(ticks):
    return Date(*_time.localtime(ticks)[:3])


def TimeFromTicks(ticks):
    return Time(*_time.localtime(ticks)[3:6])


def TimestampFromTicks(ticks):
    return Timestamp(*_time.localtime(ticks)[:6])


def _literal(value):
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, int):
        if not -(2**63) <= value < 2**63:
            raise DataError("Integer is outside the BIGINT range")
        return str(int(value))
    if isinstance(value, float):
        if not _math.isfinite(value):
            raise DataError("NaN and infinity cannot be stored")
        text = float.__repr__(value)
        return text
    if isinstance(value, _decimal.Decimal):
        if not value.is_finite():
            raise DataError("NaN and infinity cannot be stored")
        value = format(value, "f")
    elif isinstance(value, _dt.datetime):
        if value.tzinfo is not None:
            value = value.astimezone(_dt.timezone.utc).replace(tzinfo=None)
        value = value.isoformat(sep=" ")
    elif isinstance(value, (_dt.date, _dt.time)):
        value = value.isoformat()
    elif isinstance(value, (bytes, bytearray, memoryview)):
        return "X'" + bytes(value).hex() + "'"
    elif not isinstance(value, str):
        raise ProgrammingError(f"Cannot send a parameter of type {type(value).__name__}")
    return "'" + value.replace("'", "''") + "'"


# Text in which a question mark is not a parameter.
_TOKENS = _re.compile(r"""'(?:[^']|'')*'|"(?:[^"]|"")*"|--[^\r\n]*|/\*.*?\*/|\?""", _re.DOTALL)


def _bind(sql, parameters):
    if isinstance(parameters, (str, bytes)) or not hasattr(parameters, "__getitem__") or hasattr(parameters, "keys"):
        raise ProgrammingError("Parameters must be a sequence such as a tuple or a list")
    used = 0

    def replace(match):
        nonlocal used
        if match[0] != "?":
            return match[0]
        used += 1
        if used > len(parameters):
            raise ProgrammingError(f"The statement needs more than the {len(parameters)} given parameters")
        literal = _literal(parameters[used - 1])
        # Without the space, "-?" with a negative number would start a comment.
        return " " + literal if literal.startswith("-") else literal

    result = _TOKENS.sub(replace, sql)
    if used != len(parameters):
        raise ProgrammingError(f"The statement has {used} parameters, but {len(parameters)} were given")
    return result


_CONTROL = _re.compile(r"(?:\s|--[^\r\n]*|/\*.*?\*/)*(begin|start|commit|rollback|prepare(?=\s+transaction\b))\b(?:\s+(to|prepared)\b)?", _re.DOTALL | _re.IGNORECASE)


def _raise(status, message="", detail=0):
    text, kind = _STATUS.get(status, ("Unknown error", InternalError))
    if status == 1 and _re.search("constraint|duplicate|not null", message, _re.IGNORECASE):
        kind = IntegrityError
    raise kind(message or text, status, detail)


def _optional(value):
    return _ffi.NULL if value is None else _ffi.new("char[]", str(value).encode())


class Connection:
    """Statements run in a transaction that ends with commit() or rollback(), unless autocommit is set."""

    Warning = Warning
    Error = Error
    InterfaceError = InterfaceError
    DatabaseError = DatabaseError
    DataError = DataError
    OperationalError = OperationalError
    IntegrityError = IntegrityError
    InternalError = InternalError
    ProgrammingError = ProgrammingError
    NotSupportedError = NotSupportedError

    def __init__(self, options, autocommit, target=None):
        self._client = None
        self._lock = _threading.Lock()
        self._open_lock = _threading.Lock()  # Held to cancel and to close, but not while a statement runs.
        self._in_transaction = False
        self._autocommit = bool(autocommit)
        out = _ffi.new("ugarit_client_t **")
        status = _lib.ugarit_client_connect(options, out) if target is None else _lib.ugarit_client_connect_target(options, target, out)
        if status != 0:
            _raise(status)
        self._client = _ffi.gc(out[0], _lib.ugarit_client_close)

    @property
    def autocommit(self):
        return self._autocommit

    @autocommit.setter
    def autocommit(self, value):
        if self._in_transaction:
            raise ProgrammingError("Commit or roll back before changing autocommit")
        self._autocommit = bool(value)

    @property
    def closed(self):
        """True after close(), and after the server stopped or gave its role to another one. Then connect again."""
        return self._client is None or not _lib.ugarit_client_is_open(self._client)

    @property
    def server(self):
        """The host and the port of the server."""
        if self._client is None:
            raise InterfaceError("The connection is closed")
        host, port = _ffi.new("const char **"), _ffi.new("uint16_t *")
        _lib.ugarit_client_server(self._client, host, port)
        return _ffi.string(host[0]).decode(), port[0]

    @property
    def in_transaction(self):
        return self._in_transaction

    def _run(self, sql):
        if self._client is None:
            raise InterfaceError("The connection is closed")
        data = sql.encode("utf-8")
        if not data:
            raise ProgrammingError("The statement is empty")
        out = _ffi.new("ugarit_result_t **")
        with self._lock:
            status = _lib.ugarit_client_execute(self._client, data, len(data), out)
            if status != 0:
                detail = _ffi.new("uint32_t *")
                text = _ffi.new("char[]", 4200)
                _lib.ugarit_client_last_error(self._client, detail, text, len(text))
                _raise(status, _ffi.string(text).decode("utf-8", "replace"), detail[0])
        return _ffi.gc(out[0], _lib.ugarit_result_free)

    def cancel(self):
        """Stops the statement that another thread runs on this connection.

        That thread gets an OperationalError with the detail CANCELLED, or its result if that was ready.
        """
        with self._open_lock:
            if self._client is None:
                raise InterfaceError("The connection is closed")
            status = _lib.ugarit_client_cancel(self._client)
        if status != 0:
            _raise(status)

    def _execute(self, sql):
        control = _CONTROL.match(sql)
        if control is None:
            if not self._autocommit and not self._in_transaction:
                self._run("BEGIN")
                self._in_transaction = True
            return self._run(sql)
        word = control[1].lower()
        if word in ("begin", "start") and self._in_transaction and not self._autocommit:
            return None  # The driver has already opened it.
        if word == "prepare":
            self._in_transaction = False  # The server ends it even if this fails.
        result = self._run(sql)
        if control[2] is None:
            self._in_transaction = word in ("begin", "start")
        return result

    def _finish(self, word):
        if self._client is None:
            raise InterfaceError("The connection is closed")
        if self._in_transaction:
            # The server ends the transaction even if COMMIT fails.
            self._in_transaction = False
            self._run(word)

    def commit(self):
        self._finish("COMMIT")

    def rollback(self):
        self._finish("ROLLBACK")

    def close(self):
        """Uncommitted changes are rolled back by the server."""
        if self._client is not None:
            with self._lock, self._open_lock:
                _ffi.release(self._client)
                self._client = None
                self._in_transaction = False

    def cursor(self):
        if self._client is None:
            raise InterfaceError("The connection is closed")
        return Cursor(self)

    def create_user(self, name, password, admin=False):
        """The password stays in this process: the server receives a verifier."""
        self._account(_lib.ugarit_client_create_user, name, password, int(admin))

    def change_password(self, name, password):
        self._account(_lib.ugarit_client_change_password, name, password)

    def _account(self, function, name, password, *more):
        if self._client is None:
            raise InterfaceError("The connection is closed")
        with self._lock:
            status = function(self._client, name.encode(), password.encode(), *more)
            if status != 0:
                text = _ffi.new("char[]", 4200)
                _lib.ugarit_client_last_error(self._client, _ffi.NULL, text, len(text))
                _raise(status, _ffi.string(text).decode("utf-8", "replace"))

    def __enter__(self):
        return self

    def __exit__(self, kind, value, trace):
        if self._client is not None:
            self.commit() if kind is None else self.rollback()


class Cursor:
    def __init__(self, connection):
        self.connection = connection
        self.arraysize = 1
        self._closed = False
        self._clear()

    def _clear(self):
        self.description = None
        self.rowcount = -1
        self._result = None
        self._types = ()
        self._row = 0

    def _check(self):
        if self._closed:
            raise InterfaceError("The cursor is closed")

    def execute(self, operation, parameters=()):
        self._check()
        self._clear()
        result = self.connection._execute(_bind(operation, parameters))
        if result is None:
            return self
        columns = _lib.ugarit_result_column_count(result)
        if columns:
            self._types = [_lib.ugarit_result_column_type(result, i) for i in range(columns)]
            self.description = [
                (_ffi.string(_lib.ugarit_result_column_name(result, i)).decode("utf-8", "replace"), self._types[i],
                 None, None, None, None, None) for i in range(columns)]
            self.rowcount = _lib.ugarit_result_row_count(result)
            self._result = result
        else:
            self.rowcount = _lib.ugarit_result_affected_rows(result)
        return self

    def executemany(self, operation, seq_of_parameters):
        self._check()
        total = 0
        for parameters in seq_of_parameters:
            self.execute(operation, parameters)
            if self.description is not None:
                raise ProgrammingError("executemany() cannot run statements that return rows")
            total += self.rowcount
        self.rowcount = total
        return self

    def callproc(self, name, parameters=()):
        """Runs CALL. The rows it returns can be fetched."""
        self.execute(f"CALL {name}({', '.join('?' * len(parameters))})", parameters)
        return parameters

    def _value(self, column):
        result, row = self._result, self._row
        kind = _lib.ugarit_result_value_type(result, row, column)
        if kind == 0:
            return None
        if kind == 1:
            out = _ffi.new("int *")
            status = _lib.ugarit_result_get_bool(result, row, column, out)
            value = bool(out[0])
        elif kind == 2:
            out = _ffi.new("int64_t *")
            status = _lib.ugarit_result_get_int64(result, row, column, out)
            value = out[0]
        elif kind == 3:
            out = _ffi.new("double *")
            status = _lib.ugarit_result_get_double(result, row, column, out)
            value = out[0]
        else:
            data, size = _ffi.new("const char **"), _ffi.new("size_t *")
            status = _lib.ugarit_result_get_text(result, row, column, data, size)
            value = _ffi.unpack(data[0], size[0]) if status == 0 and size[0] else b""
            if self._types[column] != 4:
                value = value.decode("utf-8")
        if status != 0:
            _raise(status)
        return value

    def fetchone(self):
        self._check()
        if self._result is None:
            raise ProgrammingError("The last statement returned no rows")
        if self._row >= self.rowcount:
            return None
        row = tuple(self._value(i) for i in range(len(self._types)))
        self._row += 1
        return row

    def fetchmany(self, size=None):
        rows = []
        for _ in range(self.arraysize if size is None else size):
            row = self.fetchone()
            if row is None:
                break
            rows.append(row)
        return rows

    def fetchall(self):
        return list(self)

    def __iter__(self):
        return self

    def __next__(self):
        row = self.fetchone()
        if row is None:
            raise StopIteration
        return row

    def setinputsizes(self, sizes):
        pass

    def setoutputsize(self, size, column=None):
        pass

    def close(self):
        self._clear()
        self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


_TARGETS = {None: None, "any": 0, "main": 1, "standby": 2, "prefer-standby": 3}


def connect(host="127.0.0.1", port=5433, user=None, password=None, *, ca_file=None, cert_file=None, key_file=None,
            timeout=30.0, autocommit=False, target=None):
    """Opens a TLS 1.3 connection. ca_file holds the certificate that the server is checked against.

    host can name the servers of a cluster: "db1,db2:5434" or a list of them. target says which of them:
    "main" takes changes and is the default for several servers, "standby" and "prefer-standby" are for
    queries, and "any" spreads the connections over all.
    """
    if target not in _TARGETS:
        raise InterfaceError("target is main, standby, prefer-standby or any")
    if isinstance(host, (list, tuple)):
        host = ",".join(host)
    if not user or not password or not ca_file:
        raise InterfaceError("user, password and ca_file are required")
    keep = {
        "host": _optional(host), "ca_file": _optional(ca_file), "client_cert_file": _optional(cert_file),
        "client_key_file": _optional(key_file), "username": _optional(user), "password": _optional(password),
    }
    options = _ffi.new("ugarit_connect_options_t *", {**keep, "port": int(port), "io_timeout_ms": max(1, int(timeout * 1000))})
    return Connection(options, autocommit, _TARGETS[target])