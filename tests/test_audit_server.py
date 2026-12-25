#!/usr/bin/env python3
"""Regression tests for the server findings of the 1.0.0 audit (H8, H10, H17, H18), over TLS with the shipped programs."""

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
    def __init__(self, programs, root, name, *settings):
        self.admin, self.server, self.cli = programs
        self.ca, self.cert, self.key = root / "ca.crt", root / "server.crt", root / "server.key"
        if not self.ca.exists():
            generate_self_signed_tls(root)
        self.data = root / name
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

    with Server(programs, root, "sessions", "workers = 2", "queue = 2") as server:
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
    with Server(programs, root, "limits", "statement_timeout_seconds = 3", "statement_memory_mb = 16") as server:
        rows = ", ".join(f"({i})" for i in range(300))
        server.run("CREATE TABLE n (id BIGINT PRIMARY KEY)", f"INSERT INTO n VALUES {rows}")
        for query, reason in (
                ("SELECT count(*) FROM n a WHERE (SELECT count(*) FROM n b JOIN n c ON b.id < c.id WHERE b.id > a.id) > 5",
                 "time limit"),
                ("SELECT count(DISTINCT concat(repeat('x', 1000), a.id, '-', b.id)) FROM n a CROSS JOIN n b", "more memory"),
                ("SELECT lpad('x', 1000000000000)", "16 MiB")):
            result = server.run(query, check=False)
            assert result.returncode == 1 and reason in result.stderr, result.stderr
        assert "300" in server.run("SELECT count(*) FROM n").stdout


CASES = {case.__name__: case for case in (quick_replies, idle_connections, statement_limits)}


def main(case, *programs):
    with tempfile.TemporaryDirectory() as directory:
        CASES[case](programs, Path(directory))
    print(f"{case} PASSED")


if __name__ == "__main__":
    main(*sys.argv[1:])
