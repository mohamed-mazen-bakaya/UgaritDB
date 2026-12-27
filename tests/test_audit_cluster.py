#!/usr/bin/env python3
"""N10: three server programs with the same data. One is stopped by force, comes back, and hands its role over, while clients work."""

import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from test_audit_server import ADMIN, Server
from test_d6_sdk_cli_e2e import run_cmd, stop_server
from test_dbtest import check


def free_ports(count):
    sockets = [socket.create_server(("127.0.0.1", 0)) for _ in range(count)]
    ports = [s.getsockname()[1] for s in sockets]
    for s in sockets:
        s.close()
    return ports


class Node(Server):
    """A server of the cluster. wait() is needed before clients come, because a new server first gets the data."""

    def __init__(self, programs, root, name, port, cluster_port, key):
        self.name, self.address, self.client_address = name, f"127.0.0.1:{cluster_port}", f"127.0.0.1:{port}"
        super().__init__(programs, root, name, f"cluster_name = {name}", f"cluster_listen = {self.address}",
                         f"cluster_client_address = {self.client_address}", f"cluster_key_file = {key}", fresh=False)
        self.config.write_text(self.config.read_text(encoding="utf-8").replace("port = 0\n", f"port = {port}\n"), encoding="utf-8")

    def start(self):
        self.log = open(self.config.with_suffix(".log"), "a", encoding="utf-8")
        self.process = subprocess.Popen(
            [self.server, "--config", str(self.config), "--admin-password-stdin", "--exit-on-stdin-eof"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log, text=True)
        self.process.stdin.write(ADMIN + "\n")
        self.process.stdin.flush()
        return self.process.stdout.readline().split()

    def wait(self, line):
        if line[:1] == ["WAITING"]:
            line = self.process.stdout.readline().split()
        assert line[:1] == ["READY"], (self.name, line, self.config.with_suffix(".log").read_text(encoding="utf-8"))
        self.port = int(line[1])

    def kill(self):
        self.process.kill()
        self.process.wait()


def failover(programs, root):
    admin, _, cli, client_program = programs
    key = root / "cluster.key"
    ports = free_ports(6)
    nodes = {name: Node(programs[:3], root, name, ports[2 * i], ports[2 * i + 1], key) for i, name in enumerate("abc")}
    by_port = {str(ports[2 * i]): name for i, name in enumerate("abc")}
    addresses = ",".join(node.client_address for node in nodes.values())

    def cluster(command, *words, through=None, check=True):
        node = nodes[through] if through else next(n for n in nodes.values() if n.process.poll() is None)
        return run_cmd([admin, "cluster", command, "--server", node.address, "--cluster-key-file", str(key), *words], check=check)

    def status(through=None):
        lines = cluster("status", through=through).stdout.splitlines()
        rows = []
        for line in lines:
            fields, state = line.split(" state=")
            rows.append({**dict(part.split("=", 1) for part in fields.split()), "state": state})
        return {row["name"]: row for row in rows}

    def wait_for(what, done, seconds=60):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            try:
                now = status()
            except RuntimeError:  # No server answers at this moment
                now = {}
            if done(now):
                return now
            time.sleep(0.2)
        raise AssertionError(f"{what}: {status()}")

    def main_server(now):
        return next((name for name, row in now.items() if row["role"] == "main"), None)

    def query(sql, *options):
        result = run_cmd([cli, "--host", addresses, "--port", "1", "--ca", str(nodes["a"].ca), "--user", "operator", "--password-stdin",
                          "--sql", sql, *options], stdin_text=ADMIN + "\n")
        return result.stdout.splitlines()[1:]

    run_cmd([admin, "cluster", "create-key", "--out", str(key)])
    account = ["--admin-user", "operator", "--admin-password-stdin", "--keystore-mode", "file0600"]
    run_cmd([admin, "create-dbtest", "--data-dir", str(nodes["a"].data), *account], stdin_text=ADMIN + "\n")
    made = run_cmd([admin, "cluster", "create", "--data-dir", str(nodes["a"].data), "--keystore-mode", "file0600", "--cluster-key-file", str(key),
                    "--name", "a", "--address", nodes["a"].address, "--client-address", nodes["a"].client_address])
    assert "CLUSTER_CREATE OK" in made.stdout
    for name in "bc":
        run_cmd([admin, "init", "--data-dir", str(nodes[name].data), "--keystore-mode", "file0600"])
    try:
        nodes["a"].wait(nodes["a"].start())
        lines = {name: nodes[name].start() for name in "bc"}
        assert all(line[:1] == ["WAITING"] for line in lines.values()), lines
        for name in "bc":
            assert "CLUSTER_ADD OK" in cluster("add", "--name", name, "--address", nodes[name].address).stdout
        for name in "bc":
            nodes[name].wait(lines[name])
        now = wait_for("three ready servers", lambda now: len(now) == 3 and all(row["state"] == "ready" for row in now.values()))
        assert main_server(now) == "a" and now["b"]["client_address"] == nodes["b"].client_address, now

        # The sample database, its users and its rights are on all servers.
        check(nodes["a"])
        assert query("SHOW server_role") == ["main"] and query("SHOW server_role", "--target", "standby") == ["standby"]
        refused = nodes["b"].run("DELETE FROM sales.orders", check=False)
        assert refused.returncode == 1 and "which is a at " + nodes["a"].client_address in refused.stderr, refused.stderr

        client = subprocess.Popen([client_program, addresses, str(nodes["a"].ca)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True, env={**os.environ, "UGARIT_PASSWORD": ADMIN})
        try:
            assert client.stdout.readline().strip() == "RUNNING", client.stderr.read()
            time.sleep(3)
            # The main server is gone from one moment to the next.
            nodes["a"].kill()
            start = time.monotonic()
            second = main_server(wait_for("a new main server", lambda now: main_server(now) in ("b", "c")))
            print(f"{second} is the main server after {time.monotonic() - start:.1f} s")
            time.sleep(3)
            # It comes back and becomes equal by itself.
            nodes["a"].wait(nodes["a"].start())
            wait_for("a is equal again", lambda now: all(row["state"] == "ready" for row in now.values()) and now["a"]["role"] == "standby")
            # And takes its role again, on command.
            assert "CLUSTER_PROMOTE OK" in cluster("promote", "--name", "a", through="c").stdout
            wait_for("a is the main server", lambda now: main_server(now) == "a")
            time.sleep(3)
            output, problems = client.communicate("", timeout=120)
        finally:
            client.kill()
        assert client.returncode == 0, problems
        print(output, problems)
        rows = int(next(line.split()[1] for line in output.splitlines() if line.startswith("ROWS ")))
        reads = {by_port[line.split()[1]]: int(line.split()[2]) for line in output.splitlines() if line.startswith("READS ")}
        assert rows > 50 and set(reads) == set("abc"), (rows, reads)

        assert "CLUSTER" not in cluster("check").stdout
        for name, node in nodes.items():
            there = node.run("SELECT COUNT(*) FROM load_rows", "SELECT COUNT(*) FROM sales.order_items").stdout.splitlines()
            assert int(there[1]) >= rows and there[3] == "2000", (name, there)

        # One server leaves, and one of the other two may still be missing for a while.
        cluster("remove", "--name", "c")
        assert set(status()) == {"a", "b"}
        query("INSERT INTO load_rows VALUES (-1, 'after')")
        stop_server(nodes["c"].process)
        nodes["b"].kill()
        # Without the majority there is no main server and nothing is written, but reading works.
        wait_for("no main server", lambda now: main_server(now) is None)
        assert nodes["a"].run("SELECT COUNT(*) FROM load_rows WHERE id = -1").stdout.splitlines()[1] == "1"
        assert nodes["a"].run("DELETE FROM load_rows", check=False).returncode == 1
        nodes["b"].wait(nodes["b"].start())
        wait_for("a main server again", lambda now: main_server(now) is not None)
        query("INSERT INTO load_rows VALUES (-2, 'again')")
    finally:
        for node in nodes.values():
            if getattr(node, "process", None) and node.process.poll() is None:
                node.kill()
            if getattr(node, "log", None):
                node.log.close()
                text = node.config.with_suffix(".log").read_text(encoding="utf-8")
                print(f"--- {node.name}\n{text[-3000:]}")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as directory:
        {"failover": failover}[sys.argv[1]](sys.argv[2:], Path(directory))
