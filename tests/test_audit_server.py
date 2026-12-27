#!/usr/bin/env python3
"""Regression tests for the server findings of the 1.0.0 audit (H8, H10, H17, H18), over TLS with the shipped programs."""

import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from test_d6_sdk_cli_e2e import generate_self_signed_tls, restrict_owner_only, run_cmd, stop_server

ADMIN = "OperatorSecret-Audit-2026!"
LIMIT_EXCEEDED = 8


class Server:
    def __init__(self, programs, root, name, *settings, fresh=True):
        self.admin, self.server, self.cli = programs
        self.ca, self.cert, self.key = root / "ca.crt", root / "server.crt", root / "server.key"
        if not self.ca.exists():
            generate_self_signed_tls(root)
        self.data = root / name
        if fresh:
            run_cmd([self.admin, "init", "--data-dir", str(self.data), "--admin-user", "operator",
                     "--admin-password-stdin", "--keystore-mode", "file0600"], stdin_text=ADMIN + "\n")
        self.config = root / f"{name}.conf"
        self.config.write_text("\n".join([
            f"data_dir = {self.data}", "listen = 127.0.0.1", "port = 0", f"cert = {self.cert}", f"key = {self.key}",
            "admin_user = operator", "keystore_mode = file0600", *settings]) + "\n", encoding="utf-8")

    def __enter__(self):
        self.process = subprocess.Popen(
            [self.server, "--config", str(self.config), "--admin-password-stdin", "--exit-on-stdin-eof"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.process.stdin.write(ADMIN + "\n")
        self.process.stdin.flush()
        ready = self.process.stdout.readline().split()
        assert ready and ready[0] == "READY", self.process.stderr.read()
        self.port = int(ready[1])
        return self

    def __exit__(self, *_):
        stop_server(self.process)

    def command(self, user="operator", *options):
        return [self.cli, "--port", str(self.port), "--ca", str(self.ca), "--user", user, "--password-stdin", *options]

    def run(self, *statements, user="operator", password=ADMIN, check=True, options=()):
        return run_cmd(self.command(user, *options), stdin_text="\n".join([password, *statements]) + "\n", check=check)


def quick_replies(programs, root):
    """H18: 300 statements took 28 seconds on an idle server."""
    with Server(programs, root, "quick") as server:
        start = time.monotonic()
        result = server.run(*["SELECT 1"] * 300)
        took = time.monotonic() - start
        assert result.stdout.split().count("1") == 300, result.stdout
        print(f"300 statements took {took:.2f} s")
        assert took < 6, took
        # Replies and statements that need more than one TLS record.
        text = "x" * 100000
        assert text in server.run(f"SELECT '{text}'").stdout


def idle_connections(programs, root):
    """H17: clients that never log in kept everyone else out."""
    with Server(programs, root, "idle") as server:
        idle = [socket.create_connection(("127.0.0.1", server.port)) for _ in range(40)]
        try:
            for _ in range(3):
                assert "1" in server.run("SELECT 1").stdout
                idle += [socket.create_connection(("127.0.0.1", server.port)) for _ in range(20)]
        finally:
            for connection in idle:
                connection.close()

    with Server(programs, root, "sessions", "max_clients = 2", "queue = 2") as server:
        sessions = []
        try:
            for _ in range(2):
                session = subprocess.Popen(server.command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
                sessions.append(session)
                session.stdin.write(ADMIN + "\nSELECT 5\n")
                session.stdin.flush()
            time.sleep(3)  # Both hold a session now
            idle = [socket.create_connection(("127.0.0.1", server.port)) for _ in range(10)]
            waiting = subprocess.Popen(server.command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            waiting.stdin.write(ADMIN + "\nSELECT 7\n")
            waiting.stdin.flush()
            time.sleep(2)
            assert waiting.poll() is None
            assert "5" in sessions[0].communicate()[0]
            assert "7" in waiting.communicate(timeout=20)[0]
            for connection in idle:
                connection.close()
        finally:
            for session in sessions:
                if session.poll() is None:
                    session.communicate()


def statement_limits(programs, root):
    """H10: the server limits the time and memory of a statement."""
    rows = ", ".join(f"({i})" for i in range(300))
    # One limit each, because a slow test build reaches the time limit first.
    for name, seconds, cases in (
            ("time", 3, (("SELECT count(*) FROM n a WHERE (SELECT count(*) FROM n b JOIN n c ON b.id < c.id WHERE b.id > a.id) > 5",
                          "time limit"),)),
            ("memory", 120, (("SELECT count(DISTINCT concat(repeat('x', 8000), a.id, '-', b.id)) FROM n a CROSS JOIN n b", "more memory"),
                             ("SELECT lpad('x', 1000000000000)", "16 MiB")))):
        with Server(programs, root, name, f"statement_timeout_seconds = {seconds}", "statement_memory_mb = 16") as server:
            server.run("CREATE TABLE n (id BIGINT PRIMARY KEY)", f"INSERT INTO n VALUES {rows}")
            for query, reason in cases:
                result = server.run(query, check=False)
                assert result.returncode == 1 and reason in result.stderr, result.stderr
            assert "300" in server.run("SELECT count(*) FROM n").stdout


def memory(programs, root):
    """N4: one amount of memory for the server. Statements that need more use temporary files."""
    temp = root / "elsewhere"
    with Server(programs, root, "memory", "memory_mb = 64", "query_threads = 3", "temp_mb = 500", f"temp_dir = {temp}") as server:
        rows = ", ".join(f"({i}, repeat('{i} ', 400))" for i in range(1000))
        server.run("CREATE TABLE n (id BIGINT PRIMARY KEY, t TEXT)", f"INSERT INTO n VALUES {rows}")
        query = "SELECT count(*), max(q.id) FROM (SELECT a.id, a.t FROM n a CROSS JOIN n b WHERE b.id < 30 ORDER BY a.t, b.id LIMIT 100000 OFFSET 1) q"
        assert "29999" in server.run(query).stdout
        assert "3" in server.run("SHOW parallel_workers").stdout.split()
        health = server.run("SHOW HEALTH").stdout
        found = dict(part.split("=") for part in re.search(r"statement_bytes=.*?temp_bytes_written=\d+", health).group().split())
        assert int(found["statement_limit"]) == 32 << 20 and int(found["temp_limit"]) == 500 << 20, health
        assert int(found["temp_bytes_written"]) > 1 << 20 and int(found["temp_bytes"]) == 0, health
        assert temp.is_dir() and not list(temp.iterdir())


def create_users(programs, root):
    """H8: users could only be created by a program that embeds the database."""
    app, chief = "application password 1", "chief's \\ password \u00fc"
    with Server(programs, root, "users") as server:
        assert "OK" in server.run(app, options=("--create-user", 'App "one"')).stdout
        assert "OK" in server.run(chief, options=("--create-user", "chief", "--admin")).stdout
        assert "1" in server.run("SELECT 1", user='App "one"', password=app).stdout
        for user, password, target, new in (("operator", ADMIN, "short", "short"), ("operator", ADMIN, "chief", app),
                                            ('App "one"', app, "other", app)):
            result = server.run(new, user=user, password=password, options=("--create-user", target), check=False)
            assert result.returncode == 1 and "SQL ERROR" in result.stderr, result.stderr
        newer = app + " newer"
        assert "OK" in server.run(newer, user="chief", password=chief, options=("--change-password", 'App "one"')).stdout
        assert server.run("SELECT 1", user='App "one"', password=app, check=False).returncode == 1
        time.sleep(1)  # A failed login delays the next one
        assert "1" in server.run("SELECT 1", user='App "one"', password=newer).stdout
        assert "SCRAM" not in server.run("SELECT * FROM information_schema.slow_queries").stdout

    offline = [programs[0], "create-user", "--data-dir", str(root / "users"), "--keystore-mode", "file0600",
               "--admin-user", "operator", "--admin-password-stdin", "--user", "offline"]
    run_cmd(offline, stdin_text=f"{ADMIN}\n{app}\n")
    assert run_cmd(offline, stdin_text=f"{ADMIN}\n{app}\n", check=False).returncode == 1
    assert run_cmd(offline[:-1] + ["more"], stdin_text=f"{app}\n{app}\n", check=False).returncode == 1
    with Server(programs, root, "users", fresh=False) as server:
        assert "1" in server.run("SELECT 1", user="offline", password=app).stdout


def cancel(programs, root):
    """Another thread, and a client that has gone, stop the running statement."""
    rows = ", ".join(f"({i})" for i in range(300))
    with Server(programs[:3], root, "cancel", "workers = 1", "statement_timeout_seconds = 100") as server:
        server.run("CREATE TABLE n (id BIGINT PRIMARY KEY)", f"INSERT INTO n VALUES {rows}")
        command = [programs[3], "cancel", str(server.port), str(server.ca)]
        settings = {**os.environ, "UGARIT_PASSWORD": ADMIN}
        result = subprocess.run(command, env=settings, capture_output=True, text=True, timeout=150)
        assert result.returncode == 0, result.stdout + result.stderr
        print(result.stdout)
        command[1] = "endless"
        gone = subprocess.Popen(command, env=settings, stdout=subprocess.PIPE, text=True)
        assert gone.stdout.readline().strip() == "running"
        time.sleep(1)
        gone.kill()
        gone.communicate()
        start = time.monotonic()
        assert "5" in server.run("SELECT 5").stdout  # It needs the only session
        assert time.monotonic() - start < 10


def pool(programs, root):
    """N7: a client that waits needs no worker, and clients can share sessions for each transaction."""
    many = "15" if "UGARIT_LITE" in os.environ else os.environ.get("UGARIT_POOL_CLIENTS", "1000")  # One more connects later.
    for case, clients, settings in (
            ("many", many, ("workers = 8",)), ("shared", many, ("workers = 8", "shared_sessions = 8")),
            ("locks", "0", ("workers = 2",)), ("turns", "0", ("workers = 2", "shared_sessions = 2"))):
        with Server(programs[:3], root, case, "queue = 100", *settings) as server:
            result = subprocess.run([programs[3], case, clients, str(server.port), str(server.ca)], capture_output=True, text=True,
                                    env={**os.environ, "UGARIT_PASSWORD": ADMIN}, timeout=280)
            print(result.stdout, flush=True)
            assert result.returncode == 0, result.stdout + result.stderr


CASES = {case.__name__: case for case in (cancel, pool, quick_replies, idle_connections, statement_limits, memory, create_users)}


def edition_limit(limit):
    """The edition decided nothing. Lite serves 16 sessions, Enterprise 1024."""
    def case(programs, root):
        with Server(programs, root, "most", f"max_clients = {limit}", "queue = 100") as server:
            sessions, replies = [], [""] * min(limit, 80)
            try:
                for number in range(len(replies)):
                    session = subprocess.Popen(server.command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
                    sessions.append(session)
                    session.stdin.write(f"{ADMIN}\nSELECT {number + 1000}\n")
                    session.stdin.flush()
                    if number % 8 == 7:  # The next ones start when these are logged in.
                        for i in range(number - 7, number + 1):
                            while str(i + 1000) not in replies[i]:
                                line = sessions[i].stdout.readline()
                                assert line, replies[i]
                                replies[i] += line
                if limit > len(sessions):
                    assert "7" in server.run("SELECT 7").stdout
            finally:
                for session in sessions:
                    session.communicate(timeout=60)
            assert all(str(number + 1000) in reply for number, reply in enumerate(replies)), replies
        try:
            with Server(programs, root, "more", f"max_clients = {limit + 1}"):
                raise SystemExit("The server accepted more sessions than its edition allows")
        except AssertionError:
            pass
    return case


def main(case, *programs):
    with tempfile.TemporaryDirectory() as directory:
        {**CASES, "edition_limit_Lite": edition_limit(16), "edition_limit_Enterprise": edition_limit(1024)}[case](programs, Path(directory))
    print(f"{case} PASSED")


if __name__ == "__main__":
    main(*sys.argv[1:])
