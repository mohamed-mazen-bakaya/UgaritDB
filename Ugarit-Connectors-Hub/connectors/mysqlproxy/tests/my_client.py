"""A small MySQL client for the tests, so that they need no other package."""
import contextlib
import hashlib
import os
import socket
import ssl
import struct
import subprocess

USER, PASSWORD = os.environ["UGARIT_TEST_USER"], os.environ["UGARIT_TEST_PASSWORD"]
LONG_PASSWORD, CONNECT_WITH_DB, PROTOCOL_41, SSL, SECURE, MULTI, MULTI_RESULTS, PLUGIN, DEPRECATE_EOF = (
    1, 1 << 3, 1 << 9, 1 << 11, 1 << 15, 1 << 16, 1 << 17, 1 << 19, 1 << 24)
NUMBERS = {1: "<b", 8: "<q", 5: "<d"}


class MySqlError(Exception):
    def __init__(self, packet):
        self.code = struct.unpack("<H", packet[1:3])[0]
        rest = packet[3:].decode()
        self.state, self.text = (rest[1:6], rest[6:]) if rest.startswith("#") else ("", rest)
        super().__init__(self.code, self.state, self.text)


def length(p, i):
    first = p[i]
    if first < 251:
        return first, i + 1
    size = {0xFC: 2, 0xFD: 3, 0xFE: 8}[first]
    return int.from_bytes(p[i + 1:i + 1 + size], "little"), i + 1 + size


def text(p, i):
    n, i = length(p, i)
    return p[i:i + n], i + n


def with_length(b):
    n = len(b)
    return (bytes([n]) if n < 251 else b"\xfc" + n.to_bytes(2, "little") if n < 65536 else b"\xfd" + n.to_bytes(3, "little")) + b


class Client:
    def __init__(self, port, user=USER, password=PASSWORD, database="", tls=True, multi=True, new_end=True, plugin="caching_sha2_password"):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=30)
        self.sequence = 0
        greeting = self.read()
        if greeting[0] == 0xFF:
            raise MySqlError(greeting)
        assert greeting[0] == 10, greeting
        end = greeting.index(0, 1)
        self.version = greeting[1:end].decode()
        self.id = struct.unpack("<I", greeting[end + 1:end + 5])[0]
        nonce = greeting[end + 5:end + 13] + greeting[end + 32:end + 44]
        self.new_end = new_end
        flags = LONG_PASSWORD | PROTOCOL_41 | SECURE | MULTI_RESULTS | PLUGIN | (MULTI if multi else 0) | (DEPRECATE_EOF if new_end else 0) | (CONNECT_WITH_DB if database else 0) | (SSL if tls else 0)
        head = struct.pack("<IIB23x", flags, 1 << 24, 255)
        if tls:
            self.write(head)
            context = ssl.create_default_context()
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
            self.sock = context.wrap_socket(self.sock)
        answer = hashlib.sha256(password.encode()).digest() if password else b""  # The adapter asks for the password itself.
        self.write(head + user.encode() + b"\0" + bytes([len(answer)]) + answer + (database.encode() + b"\0" if database else b"") + plugin.encode() + b"\0")
        while True:
            p = self.read()
            if p[0] == 0xFF:
                raise MySqlError(p)
            if p[0] == 0:
                break
            if p[0] == 0xFE:  # another plugin
                assert p[1:].startswith(b"caching_sha2_password\0")
                self.write(answer)
            else:
                assert p == b"\x01\x04" and tls, p
                self.write(password.encode() + b"\0")
        self.last_id = self.status = 0

    def read(self):
        out = b""
        while True:
            head = self.exact(4)
            n = int.from_bytes(head[:3], "little")
            self.sequence = (head[3] + 1) & 255
            out += self.exact(n)
            if n < 0xFFFFFF:
                return out

    def exact(self, n):
        out = bytearray()
        while len(out) < n:
            part = self.sock.recv(n - len(out))
            if not part:
                raise ConnectionError("the adapter closed the connection")
            out += part
        return bytes(out)

    def write(self, p):
        while True:
            part, p = p[:0xFFFFFF], p[0xFFFFFF:]
            self.sock.sendall(len(part).to_bytes(3, "little") + bytes([self.sequence]) + part)
            self.sequence = (self.sequence + 1) & 255
            if len(part) < 0xFFFFFF:
                return

    def command(self, code, body=b""):
        self.sequence = 0
        self.write(bytes([code]) + body)

    def ok(self, p):
        affected, i = length(p, 1)
        self.last_id, i = length(p, i)
        self.status = struct.unpack("<H", p[i:i + 2])[0]
        return affected

    def columns(self, n):
        out = []
        for _ in range(n):
            p, i, names = self.read(), 0, []
            for _ in range(6):
                v, i = text(p, i)
                names.append(v.decode())
            _, i = length(p, i)
            charset, size, kind, flags, decimals = struct.unpack("<HIBHB", p[i:i + 10])
            out.append(dict(schema=names[1], table=names[2], org_table=names[3], name=names[4], org_name=names[5], charset=charset, length=size, type=kind, flags=flags, decimals=decimals))
        if not self.new_end:
            assert self.read()[0] == 0xFE
        return out

    def result(self, binary=False):
        """The rows, or the number of changed rows"""
        p = self.read()
        if p[0] == 0xFF:
            raise MySqlError(p)
        if p[0] == 0:
            self.cols = []
            return self.ok(p)
        self.cols = self.columns(length(p, 0)[0])
        rows = []
        while True:
            p = self.read()
            if p[0] == 0xFF:
                raise MySqlError(p)
            if p[0] == 0xFE and len(p) < 0xFFFFFF and (self.new_end or len(p) < 9):
                if self.new_end:
                    self.ok(p)
                else:
                    self.status = struct.unpack("<H", p[3:5])[0]
                return rows
            rows.append(self.binary_row(p) if binary else self.text_row(p))

    def text_row(self, p):
        i, row = 0, []
        for c in self.cols:
            if p[i] == 0xFB:
                row.append(None)
                i += 1
            else:
                v, i = text(p, i)
                row.append(v if c["type"] == 252 else v.decode())
        return tuple(row)

    def binary_row(self, p):
        n = len(self.cols)
        nulls, i, row = p[1:1 + (n + 9) // 8], 1 + (n + 9) // 8, []
        for k, c in enumerate(self.cols):
            if nulls[(k + 2) // 8] >> ((k + 2) % 8) & 1:
                row.append(None)
            elif c["type"] in NUMBERS:
                form = NUMBERS[c["type"]]
                row.append(struct.unpack_from(form, p, i)[0])
                i += struct.calcsize(form)
            else:
                v, i = text(p, i)
                row.append(v if c["type"] in (10, 12, 252) else v.decode())
        return tuple(row)

    def all(self, sql):
        """The results of one request"""
        self.command(3, sql.encode() if isinstance(sql, str) else sql)
        out = [self.result()]
        while self.status & 8:
            out.append(self.result())
        return out

    def q(self, sql):
        return self.all(sql)[0]

    def fails(self, sql, code):
        try:
            found = self.q(sql)
        except MySqlError as e:
            assert e.code == code, (sql, code, e)
            return e
        raise AssertionError((sql, "should fail with", code, found))

    def names(self):
        return [c["name"] for c in self.cols]

    def prepare(self, sql):
        self.command(0x16, sql.encode())
        p = self.read()
        if p[0] == 0xFF:
            raise MySqlError(p)
        id_, cols, params = struct.unpack("<IHH", p[1:9])
        if params:
            self.columns(params)
        return id_, params, self.columns(cols) if cols else []

    def execute(self, id_, values=()):
        body = struct.pack("<IBI", id_, 0, 1)
        if values:
            nulls = bytearray((len(values) + 7) // 8)
            types = data = b""
            for i, v in enumerate(values):
                if v is None:
                    nulls[i // 8] |= 1 << (i % 8)
                    types += b"\x06\0"
                elif isinstance(v, int):
                    types, data = types + b"\x08\0", data + struct.pack("<q", v)
                elif isinstance(v, float):
                    types, data = types + b"\x05\0", data + struct.pack("<d", v)
                elif isinstance(v, bytes):
                    types, data = types + b"\xfc\0", data + with_length(v)
                else:
                    types, data = types + b"\xfd\0", data + with_length(v.encode())
            body += bytes(nulls) + b"\x01" + types + data
        self.command(0x17, body)
        return self.result(binary=True)

    def close(self):
        self.command(1)
        self.sock.close()


@contextlib.contextmanager
def proxy(program, *options, port=None, host=None):
    process = subprocess.Popen([program, "--port", "0", "--upstream-port", port or os.environ["UGARIT_TEST_PORT"], "--upstream-host", host or os.environ["UGARIT_TEST_HOST"],
                                "--ca", os.environ["UGARIT_TEST_CA"], "--exit-on-stdin-eof", *options], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        yield int(process.stdout.readline().split()[1])
        assert process.poll() is None, "the adapter has stopped"
        process.stdin.close()  # It ends also while clients are connected.
        assert process.wait(15) == 0
    finally:
        process.kill()
        process.wait()
