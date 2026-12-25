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


def pg_connect(port: int, user: str, password: str, db: str = "ugarit") -> socket.socket:
    s = socket.create_connection(("127.0.0.1", port), timeout=15)
    # SSLRequest -> expect 'N'
    s.sendall(struct.pack("!II", 8, 80877103))
    assert recv_exact(s, 1) == b"N"

    kv = b"".join([b"user\x00", user.encode(), b"\x00database\x00", db.encode(), b"\x00\x00"])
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
                names = {r[2] for r in tbl_rows}
                assert err is None and "sales" in names and "depts" in names, f"Missing metadata tables: {tbl_rows}"

                # 4. Extended Query (Parse / Bind / Describe / Execute / Sync)
                send_msg(s, "P", b"st1\x00SELECT name FROM depts WHERE dept = $1\x00\x00\x00")
                assert read_msg(s)[0] == "1"
                send_msg(s, "B", b"p1\x00st1\x00\x00\x00\x00\x01" + struct.pack("!i", 2) + b"10\x00\x00")
                assert read_msg(s)[0] == "2"
                send_msg(s, "D", b"Sst1\x00")
                assert read_msg(s)[0] == "t"
                assert read_msg(s)[0] == "n"
                send_msg(s, "E", b"p1\x00\x00\x00\x00\x00")
                assert read_msg(s)[0] == "T"
                t_d, p_d = read_msg(s)
                assert t_d == "D" and b"Engineering" in p_d
                assert read_msg(s)[0] == "C"
                send_msg(s, "S", b"")
                assert read_msg(s)[0] == "Z"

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
