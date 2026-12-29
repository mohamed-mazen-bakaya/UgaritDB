#!/usr/bin/env python3
"""End-to-end PGWire v3 qualification for K1 ugarit-pgproxy against live ugarit-server."""

import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


def restrict_owner_only(path: Path) -> None:
    if os.name == "nt":
        identity = subprocess.check_output(["whoami", "/user", "/fo", "csv", "/nh"], text=True)
        sid = re.search(r"S-1-[0-9-]+", identity)[0]
        subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"*{sid}:F"], check=True, capture_output=True)
    else:
        os.chmod(path, 0o600)


def find_openssl() -> str:
    for cand in (
        shutil.which("openssl"),
        r"C:\msys64\clang64\bin\openssl.exe",
        "/usr/bin/openssl",
    ):
        if cand and Path(cand).is_file():
            return cand
    raise RuntimeError("openssl executable not found")


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise RuntimeError("Unexpected EOF from pgproxy")
        buf.extend(chunk)
    return bytes(buf)


def read_msg(sock: socket.socket) -> tuple[str, bytes]:
    hdr = recv_exact(sock, 5)
    tag = chr(hdr[0])
    length = struct.unpack("!I", hdr[1:5])[0]
    payload = recv_exact(sock, length - 4) if length > 4 else b""
    return tag, payload


def send_msg(sock: socket.socket, tag: str, payload: bytes = b"") -> None:
    sock.sendall(tag.encode("ascii") + struct.pack("!I", 4 + len(payload)) + payload)


keys: dict[socket.socket, bytes] = {}  # what a client sends to cancel
settings: dict[socket.socket, dict[str, str]] = {}  # what the server tells at the start


def pg_connect(port: int, user: str, password: str, db: str = "ugarit", options: str = "") -> socket.socket:
    s = socket.create_connection(("127.0.0.1", port), timeout=15)
    # SSLRequest -> expect 'N'
    s.sendall(struct.pack("!II", 8, 80877103))
    assert recv_exact(s, 1) == b"N"

    kv = b"".join([b"user\x00", user.encode(), b"\x00database\x00", db.encode(), b"\x00"]
                  + ([b"options\x00", options.encode(), b"\x00"] if options else []) + [b"\x00"])
    s.sendall(struct.pack("!II", 8 + len(kv), 196608) + kv)

    tag, body = read_msg(s)
    assert tag == "R" and struct.unpack("!I", body[:4])[0] == 3
    send_msg(s, "p", password.encode() + b"\x00")

    tag, body = read_msg(s)
    if tag == "E":
        s.close()
        raise PermissionError(body.decode("utf-8", "replace"))
    assert tag == "R" and struct.unpack("!I", body[:4])[0] == 0

    while True:
        tag, body = read_msg(s)
        if tag == "K":
            keys[s] = body
        if tag == "S":
            name, value = body.decode().split("\x00")[:2]
            settings.setdefault(s, {})[name] = value
        if tag == "Z":
            break
    return s


def pg_simple_query(s: socket.socket, sql: str) -> tuple[list[str], list[list[str | None]], str | None]:
    send_msg(s, "Q", sql.encode("utf-8") + b"\x00")
    cols: list[str] = []
    rows: list[list[str | None]] = []
    err: str | None = None
    while True:
        tag, body = read_msg(s)
        if tag == "T":
            ncols = struct.unpack("!H", body[:2])[0]
            pos = 2
            cols = []
            for _ in range(ncols):
                end = body.index(0, pos)
                cols.append(body[pos:end].decode("utf-8"))
                pos = end + 1 + 18
        elif tag == "D":
            ncols = struct.unpack("!H", body[:2])[0]
            pos = 2
            row: list[str | None] = []
            for _ in range(ncols):
                flen = struct.unpack("!i", body[pos:pos + 4])[0]
                pos += 4
                if flen < 0:
                    row.append(None)
                else:
                    row.append(body[pos:pos + flen].decode("utf-8"))
                    pos += flen
            rows.append(row)
        elif tag == "E":
            err = body.decode("utf-8", "replace")
        elif tag == "Z":
            break
    return cols, rows, err


def extended(s, sql, params=(), oids=(), formats=(), result_formats=(), limit=0):
    """Parse, Bind, Describe, Execute and Sync in one go, the way the PostgreSQL drivers do it."""
    count = lambda values, code: struct.pack("!H", len(values)) + b"".join(struct.pack(code, v) for v in values)
    send_msg(s, "P", b"\x00" + sql.encode() + b"\x00" + count(oids, "!I"))
    values = b"".join(struct.pack("!i", -1) if v is None else struct.pack("!i", len(v)) + v for v in params)
    send_msg(s, "B", b"\x00\x00" + count(formats, "!H") + struct.pack("!H", len(params)) + values + count(result_formats, "!H"))
    send_msg(s, "D", b"P\x00")
    send_msg(s, "E", b"\x00" + struct.pack("!I", limit))
    send_msg(s, "S", b"")
    tags, rows = "", []
    while not tags.endswith("Z"):
        tag, body = read_msg(s)
        tags += tag
        if tag == "D":
            row, pos = [], 2
            for _ in range(struct.unpack_from("!H", body)[0]):
                size = struct.unpack_from("!i", body, pos)[0]
                pos += 4
                row.append(None if size < 0 else body[pos:pos + size])
                pos += max(size, 0)
            rows.append(row)
    return tags, rows


def check_drivers(s):
    """What the drivers of Java, Python and others send: binary values and row limits."""
    for sql in ("CREATE TABLE typed (id BIGINT PRIMARY KEY, name TEXT, price DECIMAL(10,2), rate DOUBLE, ok BOOLEAN, day DATE)",):
        assert pg_simple_query(s, sql)[2] is None
    numeric = lambda *parts: struct.pack(f"!{len(parts)}h", *parts)
    for i in range(1, 4):
        tags, _ = extended(s, "INSERT INTO typed VALUES ($1, $2, $3, $4, $5, $6)",
                           (struct.pack("!q", i), b"5", numeric(2, 0, 0, 2, 19, 9000), struct.pack("!d", 0.1), b"\x01", struct.pack("!i", 9501)),
                           (20, 1043, 1700, 701, 16, 1082), (1, 0, 1, 1, 1, 1))
        assert tags == "12nCZ", tags
    text = [b"2", b"5", b"19.90", b"0.1", b"t", b"2026-01-05"]
    assert extended(s, "SELECT * FROM typed WHERE id = $1", (b"2",)) == ("12TDCZ", [text])
    # A value without a type can be a number or a text.
    assert extended(s, "SELECT * FROM typed WHERE id = $1 AND name = $2", (b"2", b"5")) == ("12TDCZ", [text])
    # In a transaction too, where an error of a first try would end it.
    assert pg_simple_query(s, "BEGIN")[2] is None
    for _ in range(2):
        assert extended(s, "UPDATE typed SET name = $1, price = $2 WHERE id = $3", (b"77", b"1.5", b"3"))[0] == "12nCZ"
    assert extended(s, "SELECT name, price FROM typed WHERE name = $1", (b"77",)) == ("12TDCZ", [[b"77", b"1.50"]])
    assert pg_simple_query(s, "ROLLBACK")[2] is None
    assert extended(s, "SELECT name FROM typed WHERE id = $1", (b"3",)) == ("12TDCZ", [[b"5"]])
    # A numeric with more digits than a double
    assert pg_simple_query(s, "CREATE TABLE exact (id BIGINT PRIMARY KEY, n DECIMAL(18,2))")[2] is None
    assert extended(s, "INSERT INTO exact VALUES ($1, $2)", (b"1", b"1234567890123456.78"), (20, 1700))[0] == "12nCZ"
    assert pg_simple_query(s, "SELECT n FROM exact")[1] == [["1234567890123456.78"]]
    tags, rows = extended(s, "SELECT id, rate, ok, name FROM typed WHERE id = $1", (struct.pack("!i", 2),), (23,), (1,), (1,))
    assert rows == [[struct.pack("!q", 2), struct.pack("!d", 0.1), b"\x01", b"5"]], rows
    # Calculated numbers and dates in binary form
    assert pg_simple_query(s, "CREATE TABLE moments (id BIGINT PRIMARY KEY, n DECIMAL(18,6), d DATE, t TIMESTAMP)")[2] is None
    cases = [("0", (0, 0, 0, 6), "2000-01-01", 0, "2000-01-01 00:00:00", 0),
             ("-0.000100", (1, -1, 0x4000, 6, 1), "1999-12-31", -1, "1999-12-31 23:59:59.5", -500000),
             ("120000.5", (3, 1, 0, 6, 12, 0, 5000), "2024-02-29", 8825, "2024-03-01 01:02:03.000004", 8826 * 86400000000 + 3723000004)]
    for i, (n, _, d, _, t, _) in enumerate(cases):
        assert pg_simple_query(s, f"INSERT INTO moments VALUES ({i}, '{n}', '{d}', '{t}')")[2] is None
    _, rows = extended(s, "SELECT n, d, t FROM moments ORDER BY id", result_formats=(1,))
    assert rows == [[numeric(*n), struct.pack("!i", d), struct.pack("!q", t)] for _, n, _, d, _, t in cases], rows
    tags, rows = extended(s, "SELECT id FROM typed ORDER BY id", limit=2)
    assert tags == "12TDDsZ" and len(rows) == 2, tags
    assert extended(s, "SELECT id FROM typed WHERE id = $1", (b"xx",), (600,), (1,))[0] == "1EZ"
    assert extended(s, "SELECT id FROM typed WHERE id = $1")[0] == "1EZ"
    assert extended(s, "SELECT nothing FROM typed")[0] == "12EZ"
    assert extended(s, "SELECT id FROM typed WHERE name = $1", (b"5'; DROP TABLE typed; --",), (20,)) == ("12TCZ", [])


def check_catalog(s):
    """The system tables, asked the way that psql, DBeaver, HeidiSQL and the Java driver ask."""
    def query(sql):
        _, rows, err = pg_simple_query(s, sql)
        assert err is None, (sql, err)
        return rows

    for sql in ("CREATE TABLE child (id BIGINT PRIMARY KEY, typed_id BIGINT REFERENCES typed(id), note TEXT NOT NULL)",
                "CREATE INDEX child_typed ON child (typed_id)", "CREATE VIEW cheap AS SELECT id, name FROM typed WHERE rate < 1"):
        err = pg_simple_query(s, sql)[2]
        assert err is None, (sql, err)
    assert query("SELECT relname, relkind FROM pg_catalog.pg_class WHERE relname IN ('child', 'cheap', 'child_typed') ORDER BY 1") == [
        ["cheap", "v"], ["child", "r"], ["child_typed", "i"]]
    columns = "SELECT a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), a.attnotnull FROM pg_catalog.pg_attribute a WHERE a.attrelid = '{}'::regclass AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum"
    assert query(columns.format("public.child")) == [["id", "bigint", "t"], ["typed_id", "bigint", "f"], ["note", "text", "t"]]
    assert query(columns.format("cheap"))[0][:2] == ["id", "bigint"]
    assert query("SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind = ANY (ARRAY['r', 'p']) "
                 "AND c.relname OPERATOR(pg_catalog.~) '^(child)$' COLLATE pg_catalog.default AND n.nspname !~ '^pg_toast'") == [["child"]]
    assert query("SELECT conname, conkey, confkey, pg_get_constraintdef(oid, true) FROM pg_constraint WHERE contype = 'f'") == [
        ["child_foreign_key_1", "{2}", "{1}", "FOREIGN KEY (typed_id) REFERENCES typed(id) ON DELETE RESTRICT"]]
    # HeidiSQL reads foreign keys with unnest, the Java driver reads primary keys with _pg_expandarray.
    assert query("SELECT string_agg(a.attname, ',' ORDER BY o.pos), string_agg(o.pos::text, ',') FROM pg_constraint k JOIN LATERAL unnest(k.conkey) "
                 "WITH ORDINALITY AS o(num, pos) ON TRUE JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = o.num WHERE k.contype = 'f'") == [["typed_id", "1"]]
    assert query("SELECT r.name, r.seq FROM (SELECT a.attname AS name, a.attnum AS num, (information_schema._pg_expandarray(i.indkey)).n AS seq, "
                 "information_schema._pg_expandarray(i.indkey) AS keys FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_index i ON a.attrelid = i.indrelid "
                 "WHERE i.indisprimary AND a.attrelid = 'child'::regclass) r WHERE r.num = (r.keys).x") == [["id", "1"]]
    assert query("SELECT s.r FROM generate_series(1, 3) AS s(r), pg_namespace n WHERE n.nspname = 'public' ORDER BY s.r") == [["1"], ["2"], ["3"]]
    assert query('SELECT "table_name", "data_type" FROM "information_schema"."columns" WHERE column_name = \'price\'') == [["typed", "numeric"]]
    assert query("SELECT current_setting('server_version_num')::int >= 160000, current_schema(), current_user") == [["1", "public", "operator"]]
    # The tables of the server that PostgreSQL does not have, and its own SHOW.
    assert pg_simple_query(s, "SELECT * FROM information_schema.audit_log")[2] is None
    assert "child" in {row[0] for row in query("SHOW TABLES")}
    assert query("SHOW server_encoding") == [["UTF8"]]
    # A query that cannot be translated is an error, not a wrong answer.
    for sql in ("SELECT no_such_column FROM pg_class", "SELECT (oid FROM pg_class", "SELECT oid] FROM pg_class WHERE a OPERATOR(", "SELECT unnest( FROM pg_class"):
        assert pg_simple_query(s, sql)[2] is not None, sql
    # Tables in a schema, and the type of a calculation with DECIMAL values
    for sql in ("CREATE SCHEMA sales", "CREATE SCHEMA empty", "CREATE TABLE sales.child (id BIGINT PRIMARY KEY, typed_id BIGINT REFERENCES typed(id), price DECIMAL(8,2))",
                "CREATE TABLE sales.item (id BIGINT PRIMARY KEY, child BIGINT REFERENCES sales.child(id))", "INSERT INTO sales.child VALUES (3, 1, '4.50')",
                "CREATE VIEW sales.costs AS SELECT id * price AS cost FROM sales.child"):
        query(sql)
    assert query("SELECT n.nspname, c.relname FROM pg_class c RIGHT JOIN pg_namespace n ON n.oid = c.relnamespace AND c.relkind IN ('r', 'v') "
                 "WHERE n.nspname IN ('sales', 'empty') ORDER BY 1, 2") == [["empty", None], ["sales", "child"], ["sales", "costs"], ["sales", "item"]]
    assert query(columns.format("sales.child"))[2][:2] == ["price", "numeric(8,2)"] and query(columns.format("child"))[2][0] == "note"
    assert query("SELECT table_schema FROM information_schema.tables WHERE table_name = 'child' ORDER BY 1") == [["public"], ["sales"]]
    assert query("SELECT conrelid::regclass, conname, pg_get_constraintdef(oid) FROM pg_constraint WHERE contype = 'f' AND conrelid = 'sales.item'::regclass") == [
        ["sales.item", "item_foreign_key_1", "FOREIGN KEY (child) REFERENCES sales.child(id) ON DELETE RESTRICT"]]
    assert query("SELECT pg_get_viewdef('sales.costs'::regclass)")[0][0]
    assert query('SELECT "child"."id" FROM "sales"."child"') == [["3"]]
    numeric = lambda *parts: struct.pack(f"!{len(parts)}h", *parts)
    for sql, value in (("SELECT id * price FROM sales.child", numeric(2, 0, 0, 2, 13, 5000)), ("SELECT SUM(cost) FROM sales.costs", numeric(2, 0, 0, 2, 13, 5000)),
                       ("SELECT CASE WHEN id = 1 THEN 0 ELSE price END FROM sales.child", b"4.50")):
        answer = extended(s, sql, result_formats=(1,))
        assert answer[1] == [[value]], (sql, answer)
    # Clients list triggers and end transactions that are not open.
    for sql in ("CREATE TABLE sales.dated (id BIGINT PRIMARY KEY, day DATE)",
                "CREATE TRIGGER dated_new AFTER INSERT ON sales.dated FOR EACH ROW LANGUAGE UGARITSCRIPT AS BEGIN DECLARE v BIGINT := 1; END;",
                "INSERT INTO sales.dated VALUES (1, DATE '2026-12-27')", "COMMIT", "ROLLBACK", "END"):
        query(sql)
    assert query("select distinct trigger_name \"TNAME\" from information_schema.triggers where trigger_schema = 'sales'") == [["dated_new"]]
    assert query("SELECT event_object_table, event_manipulation, action_timing FROM information_schema.triggers") == [["dated", "INSERT", "AFTER"]]
    assert query("SELECT id \"Id\" FROM sales.dated WHERE day = DATE '2026-12-27'") == [["1"]]
    query("DROP TABLE sales.dated")
    # Several statements with a transaction in one message
    assert pg_simple_query(s, "BEGIN; INSERT INTO child VALUES (1, 1, 'x'); ROLLBACK; SELECT COUNT(*) FROM child")[1] == [["0"]]


def check_path(s, port, password):
    def query(sql):
        _, rows, err = pg_simple_query(s, sql)
        assert err is None, (sql, err)
        return rows

    query('CREATE SCHEMA "My schema"')
    query('CREATE TABLE "My schema".thing (id BIGINT PRIMARY KEY)')
    assert query("SELECT pg_table_is_visible('sales.item'::regclass), pg_table_is_visible('child'::regclass)") == [["0", "1"]] or \
        query("SELECT pg_table_is_visible('sales.item'::regclass), pg_table_is_visible('child'::regclass)") == [["f", "t"]]
    query("SET search_path TO sales, public")
    assert query("SHOW search_path") == [["sales, public"]] and query("SELECT current_setting('search_path')") == [["sales, public"]]
    assert query("SELECT current_schema(), current_schemas(true)") == [["sales", "{pg_catalog,sales,public}"]]
    assert query("SELECT current_schema") == [["sales"]]
    assert query("SELECT price FROM child") == [["4.50"]]
    assert query("SELECT 'child'::regclass = 'sales.child'::regclass, 'public.child'::regclass::text")[0][1] == "public.child"
    assert query("SELECT relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'sales' AND relkind = 'r' AND pg_table_is_visible(c.oid) ORDER BY 1") == [["child"], ["item"]]
    query("BEGIN")
    query("SET LOCAL search_path = 'My schema'")
    assert query("SELECT COUNT(*) FROM thing") == [["0"]] and query("SHOW search_path") == [['"My schema"']]
    query("COMMIT")
    assert query("SHOW search_path") == [["sales, public"]] and query("SELECT price FROM child") == [["4.50"]]
    query("SELECT pg_catalog.set_config('search_path', '\"My schema\"', false)")
    assert query("SELECT COUNT(*) FROM thing") == [["0"]]
    query("SELECT set_config('search_path', '', false)")
    assert pg_simple_query(s, "SELECT * FROM child")[2] is not None and query("SELECT current_schema()") == [[None]]
    query("RESET ALL")
    query("SET lock_timeout = '250ms'")
    assert query("SHOW lock_timeout") == [["250ms"]]
    query("RESET ALL")
    assert query("SHOW lock_timeout") == [["0"]]
    query("SET SESSION lock_timeout TO 100")
    query("DISCARD ALL")
    assert query("SHOW lock_timeout") == [["0"]]
    assert query("SHOW search_path") == [["public"]] and pg_simple_query(s, "SELECT price FROM child")[2] is not None
    other = pg_connect(port, "operator", password, options="-c search_path=sales")
    assert pg_simple_query(other, "SELECT price FROM child")[1] == [["4.50"]]
    other.close()


def check_copy(s):
    def copy(sql, message="Q"):
        if message == "Q":
            send_msg(s, "Q", sql.encode() + b"\x00")
        else:
            for tag, body in (("P", b"\x00" + sql.encode() + b"\x00\x00\x00"), ("B", bytes(8)), ("D", b"P\x00"), ("E", bytes(5)), ("S", b"")):
                send_msg(s, tag, body)
        tags, text = "", b""
        while not tags.endswith("Z"):
            tag, body = read_msg(s)
            if tag != "d" or not tags.endswith("d"):
                tags += tag
            text += body if tag == "d" else b""
        return tags, text

    odd = 'a\tb\\c\nd "e", \u00e9'
    for sql in ("CREATE TABLE copied (id BIGINT PRIMARY KEY, t TEXT, b BLOB, ok BOOLEAN)", "INSERT INTO copied VALUES (2, NULL, NULL, FALSE), (3, '', X'', NULL)"):
        assert pg_simple_query(s, sql)[2] is None
    blob = bytes([0, 255, 39, 92, 10])
    insert = "INSERT INTO copied VALUES ($1, $2, $3, $4)"
    assert extended(s, insert, (b"1", odd.encode(), blob, b"t"), (20, 25, 17, 16), (0, 0, 1, 0))[0] == "12nCZ"
    assert extended(s, insert, (b"4", b"x", b"\\x00FF", b"t"), (20, 25, 17, 16))[0] == "12nCZ"
    assert extended(s, insert, (b"5", b"x", b"a\\\\\\000", b"t"), (20, 25, 17, 16))[0] == "12nCZ"
    assert extended(s, "SELECT b FROM copied WHERE id <> 2 AND id <> 3 ORDER BY id", result_formats=(1,))[1] == [[blob], [b"\x00\xff"], [b"a\\\x00"]]
    assert extended(s, "SELECT id FROM copied WHERE b = $1", (blob,), (17,), (1,))[1] == [[b"1"]]
    text = 'a\\tb\\\\c\\nd "e", \u00e9'
    assert copy("COPY (SELECT * FROM copied WHERE id < 4 ORDER BY id) TO STDOUT") == (
        "HdcCZ", f"1\t{text}\t\\\\x00ff275c0a\tt\n2\t\\N\t\\N\tf\n3\t\t\\\\x\t\\N\n".encode())
    csv = '1,"a\tb\\c\nd ""e"", \u00e9"\n2,\n3,""\n'.encode()
    for message in "QE":
        assert copy("COPY (SELECT id, t FROM copied WHERE id < 4 ORDER BY id) TO STDOUT (FORMAT csv)", message)[1] == csv
    tags, lines = copy("copy public.copied (id, ok) to stdout with csv header delimiter as ';' null 'nothing'")
    assert tags == "HdcCZ" and lines.splitlines()[0] == b"id;ok" and b"3;nothing" in lines.splitlines(), lines
    for sql in ("COPY copied TO STDOUT (FORMAT binary)", "COPY no_such_table TO STDOUT", "COPY copied FROM STDIN"):
        assert copy(sql)[0] == "EZ", sql


def check_cancel(s, port, password):
    assert pg_simple_query(s, "CREATE TABLE many (id BIGINT PRIMARY KEY)")[2] is None
    assert pg_simple_query(s, "INSERT INTO many VALUES " + ", ".join(f"({i})" for i in range(300)))[2] is None
    endless = ("SELECT count(*) FROM many a WHERE (SELECT count(*) FROM many b JOIN many c ON b.id < c.id WHERE b.id > a.id) > 5")

    def cancel(key):
        with socket.create_connection(("127.0.0.1", port), timeout=15) as c:
            c.sendall(struct.pack("!II", 16, 80877102) + key)
            assert c.recv(1) == b""

    other = pg_connect(port, "operator", password)
    wrong = keys[s][:4] + bytes(b ^ 1 for b in keys[s][4:])
    start = time.monotonic()
    timers = [threading.Timer(0.2, cancel, (wrong,)), threading.Timer(0.3, cancel, (keys[other],)), threading.Timer(1.0, cancel, (keys[s],))]
    for timer in timers:
        timer.start()
    err = pg_simple_query(s, endless)[2]
    took = time.monotonic() - start
    for timer in timers:
        timer.join()
    assert err and "C57014" in err and 0.9 < took < 10, (err, took)
    assert pg_simple_query(s, "SELECT COUNT(*) FROM many")[1] == [["300"]]
    other.close()


def main(admin_bin: str, server_bin: str, pgproxy_bin: str) -> int:
    pw = "PgProxySecret-K1-2026!"
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        data_dir = root / "data"
        tls_dir = root / "tls"
        tls_dir.mkdir()
        cert = tls_dir / "server.crt"
        key = tls_dir / "server.key"
        cnf = tls_dir / "openssl.cnf"
        cnf.write_text(
            "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n"
            "[dn]\nCN=127.0.0.1\n[ext]\nsubjectAltName=IP:127.0.0.1\n",
            encoding="utf-8",
        )
        subprocess.run(
            [find_openssl(), "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(key), "-out", str(cert), "-days", "7", "-config", str(cnf)],
            check=True, capture_output=True,
        )
        restrict_owner_only(key)

        ks_mode = "dpapi" if os.name == "nt" else "file0600"
        subprocess.run(
            [admin_bin, "init", "--data-dir", str(data_dir), "--admin-user", "operator",
             "--admin-password-stdin", "--keystore-mode", ks_mode],
            input=pw + "\n", text=True, check=True, capture_output=True,
        )

        srv = subprocess.Popen(
            [server_bin, "--data-dir", str(data_dir), "--listen", "127.0.0.1", "--port", "0",
             "--cert", str(cert), "--key", str(key), "--admin-user", "operator",
             "--admin-password-stdin", "--keystore-mode", ks_mode, "--exit-on-stdin-eof"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        assert srv.stdin and srv.stdout
        srv.stdin.write(pw + "\n")
        srv.stdin.flush()
        ready_srv = srv.stdout.readline().strip()
        assert ready_srv.startswith("READY "), f"Server failed: {ready_srv}"
        srv_port = ready_srv.split()[1]

        proxy = subprocess.Popen(
            [pgproxy_bin, "--listen", "127.0.0.1", "--port", "0",
             "--upstream-host", "127.0.0.1", "--upstream-port", srv_port,
             "--ca", str(cert), "--exit-on-stdin-eof"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            assert proxy.stdin and proxy.stdout
            ready_px = proxy.stdout.readline().strip()
            assert ready_px.startswith("READY "), f"pgproxy failed: {ready_px}"
            px_port = int(ready_px.split()[1])

            # 1. Valid connection + DBeaver/DbGate/HeidiSQL startup probes
            s = pg_connect(px_port, "operator", pw)
            try:
                for q in (
                    "SET extra_float_digits = 3",
                    "SHOW server_version",
                    "SELECT version()",
                    "SELECT current_database()",
                    "SELECT current_schema()",
                    "SELECT * FROM pg_namespace",
                    "SELECT * FROM information_schema.schemata",
                ):
                    _, _, err = pg_simple_query(s, q)
                    assert err is None, f"Probe {q!r} failed: {err}"

                # 3. Real v1/v2 SQL over PGWire
                for stmt in (
                    "CREATE TABLE sales (id BIGINT PRIMARY KEY, dept BIGINT, amount BIGINT)",
                    "CREATE ROW TABLE depts (dept BIGINT PRIMARY KEY, name TEXT)",
                    "INSERT INTO depts VALUES (10, 'Engineering')",
                    "INSERT INTO sales VALUES (1, 10, 250), (2, 10, 150)",
                ):
                    _, _, err = pg_simple_query(s, stmt)
                    assert err is None, f"Stmt {stmt!r} failed: {err}"

                # Real remote multi-statement PGWire transactions + savepoints + disconnect auto-rollback
                for stmt in (
                    "BEGIN",
                    "INSERT INTO depts VALUES (20, 'Temp')",
                    "ROLLBACK",
                ):
                    _, _, err = pg_simple_query(s, stmt)
                    assert err is None, (stmt, err)
                _, rows, err = pg_simple_query(s, "SELECT dept FROM depts")
                assert err is None and rows == [["10"]], (err, rows)

                for stmt in (
                    "BEGIN",
                    "INSERT INTO depts VALUES (20, 'Finance')",
                    "SAVEPOINT sp1",
                    "INSERT INTO depts VALUES (30, 'Discard')",
                    "ROLLBACK TO SAVEPOINT sp1",
                    "COMMIT",
                ):
                    _, _, err = pg_simple_query(s, stmt)
                    assert err is None, (stmt, err)
                _, rows, err = pg_simple_query(s, "SELECT dept FROM depts ORDER BY dept ASC")
                assert err is None and rows == [["10"], ["20"]], (err, rows)

                # Change or add, and what belongs to Governance & Maturity
                for stmt in (
                    "INSERT INTO depts VALUES (20, 'Money'), (40, 'Law') ON CONFLICT (dept) DO UPDATE SET name = excluded.name",
                    "INSERT INTO depts VALUES (40, 'Other') ON CONFLICT DO NOTHING",
                    "MERGE INTO depts USING (SELECT 40 AS dept, 'Right' AS name) AS n ON depts.dept = n.dept WHEN MATCHED THEN UPDATE SET name = n.name",
                    "CREATE QUALITY RULE named ON depts CHECK (name <> '') ON FAILURE REFUSE",
                ):
                    _, _, err = pg_simple_query(s, stmt)
                    assert err is None, (stmt, err)
                _, rows, err = pg_simple_query(s, "SELECT name FROM depts WHERE dept >= 20 ORDER BY dept")
                assert err is None and rows == [["Money"], ["Right"]], (err, rows)
                _, rows, err = pg_simple_query(s, "CHECK QUALITY depts")
                assert err is None and rows[0][1] == "named" and rows[0][6] == "OK", (err, rows)
                _, _, err = pg_simple_query(s, "INSERT INTO depts VALUES (50, '')")
                assert err is not None and "quality rule named" in err, err
                for stmt in ("DROP QUALITY RULE named ON depts", "DELETE FROM depts WHERE dept = 40"):
                    _, _, err = pg_simple_query(s, stmt)
                    assert err is None, (stmt, err)

                # Another session ends a transaction that this one has prepared.
                for stmt in ("BEGIN", "INSERT INTO depts VALUES (40, 'Prepared')", "PREPARE TRANSACTION 'pg one'"):
                    _, _, err = pg_simple_query(s, stmt)
                    assert err is None, (stmt, err)
                s2 = pg_connect(px_port, "operator", pw)
                try:
                    _, rows, err = pg_simple_query(s2, "SELECT gid, owner, transaction FROM pg_prepared_xacts WHERE database = current_database()")
                    assert err is None and rows == [["pg one", "operator", "1"]], (err, rows)
                    _, _, err = pg_simple_query(s2, "ROLLBACK PREPARED 'pg one'")
                    assert err is None, err
                    _, rows, err = pg_simple_query(s2, "SELECT gid FROM pg_prepared_xacts")
                    assert err is None and rows == [], (err, rows)
                finally:
                    s2.close()

                s2 = pg_connect(px_port, "operator", pw)
                try:
                    _, _, err = pg_simple_query(s2, "BEGIN")
                    assert err is None, err
                    _, _, err = pg_simple_query(s2, "INSERT INTO depts VALUES (99, 'Uncommitted')")
                    assert err is None, err
                finally:
                    s2.close()
                _, rows, err = pg_simple_query(s, "SELECT dept FROM depts ORDER BY dept ASC")
                assert err is None and rows == [["10"], ["20"]], (err, rows)

                # In a pipeline, skip later Execute messages after an error until Sync.
                for name, sql in (("bad_q", "SELECT * FROM no_such_table_k1"), ("after_q", "INSERT INTO depts VALUES (99, 'wrong')")):
                    token = name.encode() + b"\x00"
                    send_msg(s, "P", token + sql.encode() + b"\x00\x00\x00")
                    send_msg(s, "B", token + token + bytes(6))
                    send_msg(s, "E", token + bytes(4))
                send_msg(s, "S", b"")
                tags = []
                while True:
                    tag, body = read_msg(s)
                    tags.append(tag)
                    if tag == "Z":
                        assert body == b"I"
                        break
                assert tags == ["1", "2", "E", "Z"], tags
                _, rows, err = pg_simple_query(s, "SELECT dept FROM depts ORDER BY dept ASC")
                assert err is None and rows == [["10"], ["20"]], (err, rows)

                cols, rows, err = pg_simple_query(
                    s,
                    "SELECT d.name, COUNT(*), SUM(s.amount) FROM sales s INNER JOIN depts d ON s.dept = d.dept GROUP BY d.name",
                )
                assert err is None and rows == [["Engineering", "2", "400"]], f"Unexpected join: {cols} {rows} {err}"

                _, _, err = pg_simple_query(s, "ALTER TABLE sales CONVERT TO ROW")
                assert err is None, err
                _, _, err = pg_simple_query(
                    s,
                    "CREATE PROCEDURE p_check(OUT o_res TABLE (id BIGINT, amount BIGINT)) LANGUAGE UGARITSCRIPT AS BEGIN o_res = SELECT id, amount FROM sales WHERE id = 1; END",
                )
                assert err is None, err
                _, rows, err = pg_simple_query(s, "CALL p_check()")
                assert err is None and rows == [["1", "250"]], f"Unexpected CALL: {rows} {err}"

                _, tbl_rows, err = pg_simple_query(s, "SELECT table_name FROM information_schema.tables")
                names = {r[0] for r in tbl_rows}
                assert err is None and "sales" in names and "depts" in names, f"Missing metadata tables: {tbl_rows}"

                # 4. Extended Query (Parse / Bind / Describe / Execute / Sync)
                send_msg(s, "P", b"st1\x00SELECT name FROM depts WHERE dept = $1\x00\x00\x00")
                assert read_msg(s)[0] == "1"
                send_msg(s, "B", b"p1\x00st1\x00\x00\x00\x00\x01" + struct.pack("!i", 2) + b"10\x00\x00")
                assert read_msg(s)[0] == "2"
                send_msg(s, "D", b"Sst1\x00")
                assert read_msg(s)[0] == "t"
                assert read_msg(s)[0] == "T"
                send_msg(s, "E", b"p1\x00\x00\x00\x00\x00")
                t_d, p_d = read_msg(s)
                assert t_d == "D" and b"Engineering" in p_d
                assert read_msg(s)[0] == "C"
                send_msg(s, "S", b"")
                assert read_msg(s)[0] == "Z"

                check_drivers(s)
                check_catalog(s)
                check_path(s, px_port, pw)
                check_copy(s)
                check_cancel(s, px_port, pw)

                # 5. Error recovery on same connection
                _, _, err = pg_simple_query(s, "SELECT * FROM missing_tbl")
                assert err is not None
                _, rows, err = pg_simple_query(s, "SELECT 1")
                assert err is None and rows == [["1"]]

                send_msg(s, "X", b"")
            finally:
                s.close()

            # 6. Wrong password rejected
            try:
                pg_connect(px_port, "operator", "WrongPassword-123!")
                raise AssertionError("Expected wrong password failure")
            except PermissionError:
                pass
        finally:
            if proxy.stdin and not proxy.stdin.closed:
                proxy.stdin.close()
            assert proxy.wait(timeout=30) == 0
            if srv.stdin and not srv.stdin.closed:
                srv.stdin.close()
            assert srv.wait(timeout=30) == 0

    print("K1 PGPROXY E2E OK: SSLRequest, auth, metadata, v2 SQL, Extended Query & error recovery passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1], sys.argv[2], sys.argv[3]))
