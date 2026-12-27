#!/usr/bin/env python3
"""Runs a command against a throwaway ugarit-server.

Usage: with_server.py <ugarit-admin> <ugarit-server> <command> [arguments]
The command reads UGARIT_TEST_HOST, _PORT, _CA, _USER, _PASSWORD and
_OTHER_CA, a certificate that is not the one of the server. With
UGARIT_TEST_CLIENT_CERT=1 the server wants a client certificate: _CERT, with the key
_KEY. With UGARIT_TEST_DATABASE=dbtest it has the sample database DBTEST.
"""
import contextlib
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def owner_only(path):
    if os.name == "nt":
        sid = re.search(r"S-1-[0-9-]+", subprocess.check_output(["whoami", "/user", "/fo", "csv", "/nh"], text=True))[0]
        subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"*{sid}:F"], check=True, capture_output=True)
    else:
        path.chmod(0o600)


@contextlib.contextmanager
def server(admin, server_program):
    openssl = shutil.which("openssl") or r"C:\msys64\clang64\bin\openssl.exe"
    password = secrets.token_urlsafe(18)
    with tempfile.TemporaryDirectory(prefix="ugarit-hub-") as directory:
        root = Path(directory)
        cert, key, data = root / "server.crt", root / "server.key", root / "data"
        for name, usage in (("other", "serverAuth"), ("client", "clientAuth"), ("server", "serverAuth")):
            subprocess.run([openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-noenc",
                            "-keyout", str(root / f"{name}.key"), "-out", str(root / f"{name}.crt"), "-days", "2", "-subj", "/CN=localhost",
                            "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost", "-addext", f"extendedKeyUsage={usage}"], check=True, capture_output=True)
        owner_only(key)
        keystore = ["--keystore-mode", "dpapi" if os.name == "nt" else "file0600"]
        account = ["--data-dir", str(data), "--admin-user", "operator", "--admin-password-stdin", *keystore]
        subprocess.run([admin, "create-dbtest" if os.environ.get("UGARIT_TEST_DATABASE") == "dbtest" else "init", *account], input=password + "\n", text=True, check=True, capture_output=True)
        wants_certificate = os.environ.get("UGARIT_TEST_CLIENT_CERT") == "1"
        client = ["--client-ca", str(root / "client.crt"), "--client-cert-mode", "required"] if wants_certificate else []
        with open(root / "server.log", "w+", encoding="utf-8") as log:
            process = subprocess.Popen([server_program, *account, "--listen", "127.0.0.1", "--port", "0", "--cert", str(cert),
                                        "--key", str(key), "--exit-on-stdin-eof", *client],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, text=True)
            try:
                process.stdin.write(password + "\n")
                process.stdin.flush()
                ready = process.stdout.readline().split()
                if ready[:1] != ["READY"]:
                    log.seek(0)
                    raise RuntimeError(f"ugarit-server did not start: {ready} {log.read()}")
                yield {"UGARIT_TEST_HOST": "127.0.0.1", "UGARIT_TEST_PORT": ready[1], "UGARIT_TEST_CA": str(cert),
                       "UGARIT_TEST_OTHER_CA": str(root / "other.crt"),
                       "UGARIT_TEST_USER": "operator", "UGARIT_TEST_PASSWORD": password,
                       **({"UGARIT_TEST_CERT": str(root / "client.crt"), "UGARIT_TEST_KEY": str(root / "client.key")} if wants_certificate else {})}
            finally:
                process.stdin.close()
                try:
                    code = process.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise
        if code != 0:
            raise RuntimeError(f"ugarit-server ended with {code}")


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    with server(sys.argv[1], sys.argv[2]) as settings:
        return subprocess.run(sys.argv[3:], env={**os.environ, **settings}).returncode


if __name__ == "__main__":
    sys.exit(main())