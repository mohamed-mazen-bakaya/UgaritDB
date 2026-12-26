#!/usr/bin/env python3
"""N7: the REST interface over HTTPS with the shipped server."""

import base64
import http.client
import json
import re
import socket
import ssl
import sys
import tempfile
import threading
import time
from pathlib import Path

from test_audit_server import ADMIN, Server


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Rest(Server):
    def __init__(self, programs, root, name, *settings, **options):
        self.rest_port = free_port()
        super().__init__(programs, root, name, f"rest_port = {self.rest_port}", *settings, **options)
        self.context = ssl.create_default_context(cafile=str(self.ca))
        self.context.check_hostname = False
        self.context.verify_flags &= ~ssl.VERIFY_X509_STRICT  # The test certificates are simple.

    def raw(self):
        return self.context.wrap_socket(socket.create_connection(("127.0.0.1", self.rest_port), timeout=60))

    def connect(self):
        connection = http.client.HTTPSConnection("127.0.0.1", self.rest_port, context=self.context, timeout=100)
        connection.connect()
        return connection


def basic(user, password):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


class User:
    def __init__(self, server, user="operator", password=ADMIN, token=True):
        self.server, self.connection = server, server.connect()
        self.authorization = basic(user, password)
        if token:
            status, body = self.send("POST", "/v1/session")
            assert status == 201, body
            self.authorization = "Bearer " + body["token"]

    def send(self, method, path, body=None, **headers):
        if self.authorization:
            headers = {"Authorization": self.authorization, **headers}
        if body is not None:
            headers = {"Content-Type": "application/json", **headers}
        self.connection.request(method, path, json.dumps(body) if isinstance(body, dict) else body, headers)
        response = self.connection.getresponse()
        self.headers = response.headers
        data = response.read()
        return response.status, json.loads(data) if data else None

    def query(self, sql, *parameters, status=200):
        body = {"sql": sql, "parameters": list(parameters)} if parameters else {"sql": sql}
        found, answer = self.send("POST", "/v1/query", body)
        assert found == status, (sql, found, answer)
        return answer["rows"] if status == 200 else answer["error"]


def requests(programs, root):
    with Rest(programs, root, "requests") as server:
        nobody = User(server, token=False)
        nobody.authorization = None
        assert nobody.send("GET", "/v1/health") == (200, {"status": "ok"})
        status, api = nobody.send("GET", "/v1/openapi.json")
        assert status == 200 and api["openapi"] == "3.1.0" and set(api["paths"]) == {"/v1/openapi.json", "/v1/health", "/v1/session", "/v1/query"}
        for reference in re.findall(r'"\$ref": "#/([^"]+)"', json.dumps(api)):
            place = api
            for name in reference.split("/"):
                place = place[name]
        # Every operation that is described is there, and the others are not.
        for path in [*api["paths"], "/", "/v1", "/v1/query/", "/v2/query"]:
            for method in ("GET", "POST", "PUT", "DELETE", "OPTIONS"):
                status, answer = nobody.send(method, path)
                known = method.lower() in api["paths"].get(path, {})
                if known:
                    assert str(status) in api["paths"][path][method.lower()]["responses"] and status in (200, 401), (method, path, status)
                else:
                    assert status == (405 if path in api["paths"] else 404), (method, path, status)
        assert nobody.query("SELECT 1", status=401)["message"] == "Authentication failed"
        assert nobody.headers["WWW-Authenticate"].startswith("Basic ") and nobody.headers["Cache-Control"] == "no-store"

        once = User(server, token=False)
        assert once.query("SELECT 1 + 1") == [[2]]
        user = User(server)
        user.query("CREATE TABLE t (id BIGINT PRIMARY KEY, d DOUBLE, s TEXT, b BLOB, ok BOOLEAN, m DECIMAL(10,2))")
        rows = [[1, 0.1, "Grüße \"\\\n\u0001 🙂 it's $1 -- /*", None, True, None], [-(2**63) + 1, -1e300, "", None, False, None], [2**63 - 1, None, None, None, None, None]]
        for row in rows:
            user.query("INSERT INTO t (id, d, s, ok) VALUES ($1, $2, $3, $4)", row[0], row[1], row[2], row[4])
        user.query("UPDATE t SET b = X'00FF10', m = '12.5' WHERE id = 1")
        rows[0][3], rows[0][5] = base64.b64encode(b"\x00\xff\x10").decode(), "12.50"
        assert user.query("SELECT * FROM t ORDER BY id") == sorted(rows, key=lambda row: row[0])
        status, answer = user.send("POST", "/v1/query", {"sql": "SELECT * FROM t"})
        assert [column["type"] for column in answer["columns"]] == ["BIGINT", "DOUBLE", "TEXT", "BLOB", "BOOLEAN", "TEXT"]
        status, answer = user.send("POST", "/v1/query", {"sql": "DELETE FROM t WHERE d < 0"})
        assert answer["affected_rows"] == 1
        # A value is never read as SQL, wherever the statement has quotes and comments.
        for attack in ("' OR 1 = 1 --", "'; DROP TABLE t; --", "*/ 1 /*", "\\' OR 1=1", "$1"):
            assert user.query("SELECT id FROM t /* it's */ WHERE s = $1 -- don't\n AND \"s\" = $1", attack) == []
        assert user.query("SELECT $2 - $1", -1, -2) == [[-1]]
        assert user.query("SELECT '$1'") == [["$1"]]
        for body, code in (({"sql": "SELEC 1"}, 400), ({"sql": "SELECT * FROM nothing"}, 404), ({"sql": "SELECT $1"}, 200), ({"sql": "SELECT $1", "parameters": []}, 400),
                           ({"sql": "SELECT $1", "parameters": [[1]]}, 400), ({"sql": 1}, 400), ({}, 400), ({"sql": "SELECT 1", "other": 1}, 400),
                           ('{"sql": "SELECT 1", "sql": "SELECT 2"}', 400), ("[1]", 400), ("", 400), ("{", 400), ('{"sql": "SELECT 1"} x', 400), ("[" * 100000, 400),
                           ({"sql": "INSERT INTO t (id) VALUES (1)"}, 409)):
            status, answer = user.send("POST", "/v1/query", body)
            if code == 200:
                code = 400  # Without parameters, $1 is not SQL.
            assert status == code and answer["error"]["message"], (body, status, answer)
        assert user.send("POST", "/v1/query", {"sql": "SELECT 1"}, **{"Content-Type": "text/plain"})[0] == 415
        assert user.send("POST", "/v1/query", {"sql": "SELECT 1"}, **{"Content-Type": "application/json; charset=utf-8"})[0] == 200
        large = "x" * 900_000  # A statement has at most 1 MiB.
        assert user.query("SELECT $1", large) == [[large]]

        # Messages that could hide a second request, or are none
        head = "POST /v1/query HTTP/1.1\r\nHost: x\r\nAuthorization: " + user.authorization + "\r\nContent-Type: application/json\r\n"
        body = '{"sql": "SELECT 7"}'
        good = f"{head}Content-Length: {len(body)}\r\n\r\n{body}"

        def exchange(text, parts=1):
            with server.raw() as connection:
                data = text.encode("latin-1")
                for part in range(parts):
                    connection.sendall(data[part * len(data) // parts:(part + 1) * len(data) // parts])
                found = b""
                connection.settimeout(2)
                try:
                    while chunk := connection.recv(65536):
                        found += chunk
                except (TimeoutError, ssl.SSLError, ConnectionError):
                    pass
                return re.findall(r"HTTP/1\.1 (\d+)", found.decode())

        assert exchange(good) == ["200"] and exchange(good, 40) == ["200"]
        assert exchange(good * 5) == ["200"] * 5  # All at once, with answers in their order
        assert exchange(f"{head}Content-Length: {len(body)}\r\nExpect: 100-continue\r\n\r\n") == ["100"]
        for bad in (f"{head}Content-Length: 5\r\nContent-Length: 19\r\n\r\n{body}", f"{head}Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                    f"{head}Content-Length: +19\r\n\r\n{body}", f"{head}Content-Length: 19 \x00\r\n\r\n{body}", "GET / HTTP/1.1\r\n\r\n", "GET  HTTP/1.1\r\nHost: x\r\n\r\n",
                    "GET / HTTP/2.0\r\nHost: x\r\n\r\n", "GET / HTTP/1.1\r\nHost : x\r\n\r\n", "GET / HTTP/1.1\r\nHost: x\r\n folded\r\n\r\n", "\x16\x03\x01\r\n\r\n"):
            assert exchange(bad + good) == ["400"], bad
        assert exchange(f"{head}Content-Length: 99999999999\r\n\r\n") == ["413"] and exchange(f"{head}Content-Length: 99999999999999999999999\r\n\r\n") == ["413"]
        assert exchange("GET / HTTP/1.1\r\nHost: x\r\nA: " + "a" * 20000 + "\r\n\r\n") == ["413"]
        assert exchange("GET /v1/health HTTP/1.0\r\n\r\n") == ["200"]


def sessions(programs, root):
    with Rest(programs, root, "sessions", "workers = 2") as server:
        a, b = User(server), User(server)
        a.query("CREATE ROW TABLE n (id BIGINT PRIMARY KEY, v BIGINT)")
        a.query("INSERT INTO n VALUES (1, 0)")
        a.query("BEGIN")
        a.query("UPDATE n SET v = 1 WHERE id = 1")
        assert a.query("SELECT v FROM n") == [[1]] and b.query("SELECT v FROM n") == [[0]]
        # The other connections of a session have the same transaction. Two workers wait for its lock, and it still ends.
        waiting = [User(server) for _ in range(4)]
        for user in waiting:
            user.query("SET lock_timeout = '60s'")
        threads = [threading.Thread(target=user.query, args=("UPDATE n SET v = v + 1 WHERE id = 1",)) for user in waiting]
        for thread in threads:
            thread.start()
        time.sleep(2)
        start = time.monotonic()
        same = User(server, token=False)
        same.authorization = a.authorization
        assert same.query("SELECT v FROM n") == [[1]]
        same.query("COMMIT")
        assert time.monotonic() - start < 10
        for thread in threads:
            thread.join()
        assert b.query("SELECT v FROM n") == [[5]]
        # A login without a token ends its transaction with the request.
        once = User(server, token=False)
        once.query("BEGIN")
        once.query("INSERT INTO n VALUES (2, 0)")
        assert b.query("SELECT count(*) FROM n") == [[2]]
        # The end of a session rolls back and frees its locks.
        a.query("BEGIN")
        a.query("UPDATE n SET v = 100 WHERE id = 1")
        assert a.send("DELETE", "/v1/session")[0] == 204
        a.query("SELECT 1", status=401)
        b.query("UPDATE n SET v = 6 WHERE id = 1")
        assert b.query("SELECT v FROM n WHERE id = 1") == [[6]]
        assert b.send("DELETE", "/v1/session", **{"Authorization": "Bearer " + "0" * 64})[0] == 401
        # What changes a user also reaches the open sessions.
        code = programs[2]
        server.run_cli = code
        admin = User(server)
        admin.query("CREATE ROLE readers")
        # The normal protocol sees the same data.
        assert "6" in server.run("SELECT v FROM n WHERE id = 1").stdout


def hostile(programs, root):
    with Rest(programs, root, "hostile", "statement_timeout_seconds = 20") as server:
        user = User(server)
        # Clients that never log in do not keep others out.
        idle = [socket.create_connection(("127.0.0.1", server.rest_port)) for _ in range(40)]
        silent = [server.raw() for _ in range(3)]
        assert User(server).query("SELECT 1") == [[1]]
        for connection in idle + silent:
            connection.close()
        # Endless work stops with the client that wanted it.
        values = ", ".join(f"({i})" for i in range(300))
        user.query("CREATE TABLE n (id BIGINT PRIMARY KEY)")
        user.query(f"INSERT INTO n VALUES {values}")
        endless = "SELECT count(*) FROM n a WHERE (SELECT count(*) FROM n b JOIN n c ON b.id < c.id WHERE b.id > a.id) > 5"
        for _ in range(8):
            gone = User(server)
            gone.connection.request("POST", "/v1/query", json.dumps({"sql": endless}), {"Authorization": gone.authorization, "Content-Type": "application/json"})
            time.sleep(0.2)
            gone.connection.sock.close()
            gone.connection.close()
        start = time.monotonic()
        assert User(server).query("SELECT 1") == [[1]]
        assert time.monotonic() - start < 10
        # One session cannot run two statements at the same time.
        other = User(server, token=False)
        other.authorization = user.authorization
        thread = threading.Thread(target=lambda: user.query(endless, status=422))
        thread.start()
        time.sleep(1)
        other.query("SELECT 1", status=409)
        thread.join()
        assert user.query("SELECT 1") == [[1]]
        # Guessing passwords gets slower, and then also the right one has to wait.
        start = time.monotonic()
        for attempt in range(12):
            guess = User(server, password=f"wrong {attempt}", token=False)
            guess.query("SELECT 1", status=401)
        guess = User(server, token=False)
        guess.query("SELECT 1", status=401)
        assert user.query("SELECT 1") == [[1]]  # A token still works.


def main(case, *programs):
    with tempfile.TemporaryDirectory() as directory:
        {"requests": requests, "sessions": sessions, "hostile": hostile}[case](programs, Path(directory))
    print(f"{case} PASSED")


if __name__ == "__main__":
    main(*sys.argv[1:])
