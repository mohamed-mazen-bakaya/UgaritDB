#!/usr/bin/env python3
"""Runs a command against a throwaway cluster of three servers with the sample database DBTEST.

Usage: with_cluster.py <ugarit-admin> <ugarit-server> <command> [arguments]
The command reads UGARIT_TEST_CLUSTER, the three servers as host:port with commas, and the
UGARIT_TEST_CA, _USER and _PASSWORD of with_server.py. _HOST and _PORT are one server that is
not the main one. When the command writes the line KILL, the main server is stopped by force,
and the command reads KILLED. The other output passes through.
"""
import contextlib
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from with_server import owner_only


def free_ports(count):
    sockets = [socket.create_server(("127.0.0.1", 0)) for _ in range(count)]
    ports = [s.getsockname()[1] for s in sockets]
    for s in sockets:
        s.close()
    return ports


class Cluster:
    def __init__(self, admin, server_program, root):
        self.admin, self.root = admin, root
        self.password = secrets.token_urlsafe(18)
        self.processes, self.logs = {}, []
        self.server_program = server_program
        self.key = root / "cluster.key"

    def start(self):
        root = self.root
        cert, key = root / "server.crt", root / "server.key"
        openssl = shutil.which("openssl") or r"C:\msys64\clang64\bin\openssl.exe"
        subprocess.run([openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-noenc", "-keyout", str(key),
                        "-out", str(cert), "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"],
                       check=True, capture_output=True)
        owner_only(key)
        self.run("cluster", "create-key", "--out", str(self.key))
        ports = free_ports(6)
        self.clients = {name: f"127.0.0.1:{ports[i]}" for i, name in enumerate("abc")}
        self.members = {name: f"127.0.0.1:{ports[i + 3]}" for i, name in enumerate("abc")}
        keystore = ["--keystore-mode", "file0600"]
        self.run("create-dbtest", "--data-dir", str(root / "a"), "--admin-user", "operator", "--admin-password-stdin", *keystore,
                 text=self.password + "\n")
        self.run("cluster", "create", "--data-dir", str(root / "a"), "--cluster-key-file", str(self.key), "--name", "a",
                 "--address", self.members["a"], "--client-address", self.clients["a"], *keystore)
        for name in "bc":
            self.run("init", "--data-dir", str(root / name), *keystore)
        for name in "abc":
            config = root / f"{name}.conf"
            config.write_text("\n".join([
                f"data_dir = {root / name}", "listen = 127.0.0.1", f"port = {self.clients[name].split(':')[1]}", f"cert = {cert}", f"key = {key}",
                "admin_user = operator", "keystore_mode = file0600", f"cluster_name = {name}", f"cluster_listen = {self.members[name]}",
                f"cluster_client_address = {self.clients[name]}", f"cluster_key_file = {self.key}"]) + "\n", encoding="utf-8")
            log = open(root / f"{name}.log", "w", encoding="utf-8")
            self.logs.append(log)
            process = subprocess.Popen([self.server_program, "--config", str(config), "--admin-password-stdin", "--exit-on-stdin-eof"],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, text=True)
            self.processes[name] = process
            process.stdin.write(self.password + "\n")
            process.stdin.flush()
            line = process.stdout.readline()
            if name != "a":
                self.run("cluster", "add", "--server", self.members["a"], "--cluster-key-file", str(self.key), "--name", name,
                         "--address", self.members[name])
                if line.startswith("WAITING"):
                    line = process.stdout.readline()
            if not line.startswith("READY"):
                raise RuntimeError(f"server {name} did not start: {line} {(root / f'{name}.log').read_text(encoding='utf-8')}")
        until = time.monotonic() + 60
        while not all(row["state"] == "ready" for row in self.status()):
            if time.monotonic() > until:
                raise RuntimeError(f"the servers are not ready: {self.status()}")
            time.sleep(0.2)

    def run(self, *words, text=None):
        done = subprocess.run([self.admin, *words], input=text, text=True, capture_output=True, timeout=120)
        if done.returncode != 0:
            raise RuntimeError(f"ugarit-admin {words[:2]} ended with {done.returncode}: {done.stderr}")
        return done.stdout

    def status(self):
        lines = self.run("cluster", "status", "--server", self.members["a"], "--cluster-key-file", str(self.key)).splitlines()
        rows = []
        for line in lines:
            fields, state = line.split(" state=")
            rows.append({**dict(part.split("=", 1) for part in fields.split()), "state": state})
        return rows

    def main(self):
        return next(row["name"] for row in self.status() if row["role"] == "main")

    def kill_main(self):
        process = self.processes[self.main()]
        process.kill()
        process.wait()

    def settings(self):
        host, port = self.clients[next(name for name in "abc" if name != self.main())].split(":")
        return {"UGARIT_TEST_CLUSTER": ",".join(self.clients.values()), "UGARIT_TEST_HOST": host, "UGARIT_TEST_PORT": port,
                "UGARIT_TEST_CA": str(self.root / "server.crt"), "UGARIT_TEST_USER": "operator", "UGARIT_TEST_PASSWORD": self.password}

    def close(self):
        for process in self.processes.values():
            process.kill()
            process.wait()
        for log in self.logs:
            log.close()


@contextlib.contextmanager
def cluster(admin, server_program):
    with tempfile.TemporaryDirectory(prefix="ugarit-hub-", ignore_cleanup_errors=True) as directory:
        servers = Cluster(admin, server_program, Path(directory))
        try:
            servers.start()
            yield servers
        finally:
            servers.close()


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    with cluster(sys.argv[1], sys.argv[2]) as servers:
        command = subprocess.Popen(sys.argv[3:], env={**os.environ, **servers.settings()}, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   text=True, encoding="utf-8")
        for line in command.stdout:
            if line.strip() == "KILL":
                servers.kill_main()
                command.stdin.write("KILLED\n")
                command.stdin.flush()
            else:
                print(line, end="", flush=True)
        return command.wait()


if __name__ == "__main__":
    sys.exit(main())
