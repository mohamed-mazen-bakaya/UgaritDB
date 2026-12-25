import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path


QUERY, ERROR = 16, 255
PERMISSION_DENIED = 6
ALPN = "ugarit-d5-local"
TIMEOUT = 30
HEADER = struct.Struct("!4sHHI")


def send(connection, kind, payload):
    connection.sendall(HEADER.pack(b"UGWF", 0x0100, kind, len(payload)) + payload)


def receive_exact(connection, length):
    data = bytearray()
    while len(data) < length:
        chunk = connection.recv(length - len(data))
        if not chunk:
            raise EOFError("Connection closed mid-frame")
        data.extend(chunk)
    return bytes(data)


def receive(connection):
    magic, version, kind, length = HEADER.unpack(receive_exact(connection, HEADER.size))
    assert (magic, version) == (b"UGWF", 0x0100)
    assert length <= 1024 * 1024
    return kind, receive_exact(connection, length)


def connect(context, port):
    raw = socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT)
    try:
        return context.wrap_socket(raw, server_hostname="127.0.0.1")
    except BaseException:
        raw.close()
        raise


def context_for(cert, *, protocol=ALPN):
    context = ssl.create_default_context(cafile=str(cert) if cert else None)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    if protocol:
        context.set_alpn_protocols([protocol])
    return context


def check_tls(port, cert):
    try:
        with connect(context_for(None), port):
            raise AssertionError("Client unexpectedly trusted the test certificate")
    except ssl.SSLCertVerificationError:
        pass

    legacy = ssl.create_default_context(cafile=str(cert))
    legacy.maximum_version = ssl.TLSVersion.TLSv1_2
    legacy.set_alpn_protocols([ALPN])
    try:
        with connect(legacy, port):
            raise AssertionError("Server unexpectedly negotiated TLS 1.2")
    except (ssl.SSLError, ConnectionError):
        pass

    with connect(context_for(cert, protocol=None), port) as no_alpn:
        assert no_alpn.selected_alpn_protocol() is None
        assert no_alpn.recv(1) == b""

    try:
        with connect(context_for(cert, protocol="ugarit-d4-local"), port):
            raise AssertionError("Server negotiated the retired D4 protocol")
    except (ssl.SSLError, ConnectionError):
        pass

    try:
        with socket.create_connection(("127.0.0.2", port), timeout=1):
            raise AssertionError("Listener accepted a connection on a different IP address")
    except OSError:
        pass


def expect_denied(connection):
    kind, body = receive(connection)
    assert kind == ERROR and len(body) >= 8
    assert struct.unpack("!II", body[:8]) == (PERMISSION_DENIED, 0)
    if len(body) > 8:
        assert len(body) >= 12
        (mlen,) = struct.unpack("!I", body[8:12])
        assert 12 + mlen == len(body)


def check_admission(client, port, cert, password):
    """Clients that do not log in lose their place, sessions keep theirs."""
    context = context_for(cert)
    with client_connection(client, port, cert, password):
        with connect(context, port) as first, socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT):
            try:
                assert first.recv(1) == b"", "Listener exceeded one connection without a login"
            except (ssl.SSLError, ConnectionError):
                pass
            with client_connection(client, port, cert, password):
                pass


def command(process, text, expected):
    process.stdin.write(text + "\n")
    process.stdin.flush()
    actual = process.stdout.readline().strip()
    assert actual == expected, (text, actual, expected)


@contextmanager
def client_connection(client_binary, port, cert, password, mode="reader", address=None, credential=()):
    target = [address] if address else []
    with subprocess.Popen([client_binary, str(cert), str(port), mode, *target, *map(str, credential)], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as client:
        try:
            client.stdin.write(password + "\n")
            client.stdin.flush()
            expected = "proof ready" if mode == "stale" else "authenticated"
            assert client.stdout.readline().strip() == expected
            yield client
        finally:
            client.stdin.close()
            try:
                assert client.wait(timeout=TIMEOUT) == 0
            except subprocess.TimeoutExpired:
                client.kill()
                client.wait(timeout=TIMEOUT)
                raise


def check_queries(port, cert, server, client):
    password = "fixture-only server reader"
    with connect(context_for(cert), port) as anonymous:
        assert anonymous.version() == "TLSv1.3"
        send(anonymous, QUERY, b"SELECT id FROM accounts")
        expect_denied(anonymous)

    for mode in ("unknown", "non-plus"):
        subprocess.run([client, str(cert), str(port), mode], input=password + "\n", text=True,
                       check=True, timeout=TIMEOUT)

    with client_connection(client, port, cert, password) as first:
        with client_connection(client, port, cert, password) as second:
            command(first, "SELECT note FROM statements", "result limit")
            command(first, "SELECT id FROM accounts", "42")
            command(second, "SELECT id FROM accounts", "42")
            command(first, "INSERT INTO accounts VALUES (7)", "denied")
            command(second, "GRANT readers TO employee", "denied")
        with client_connection(client, port, cert, password, "stale") as stale:
            command(server, "reset", "ok")
            stale.stdin.write("continue\n")
            stale.stdin.flush()
            assert stale.wait(timeout=TIMEOUT) == 0
        command(first, "SELECT id FROM accounts", "denied")

    with client_connection(client, port, cert, password + " reset") as reader:
        command(reader, "SELECT id FROM accounts", "42")
        command(server, "revoke", "ok")
        command(reader, "SELECT id FROM accounts", "denied")
        subprocess.run([client, str(cert), str(port), "wrong-binding"],
                       input=password + " reset\n", text=True, check=True, timeout=TIMEOUT)
        server.stdin.write("stop\n")
        server.stdin.flush()
        assert server.wait(timeout=TIMEOUT) == 0
        reader.stdin.write("close\n")
        reader.stdin.flush()
        assert reader.wait(timeout=TIMEOUT) == 0


def check_deployment(address, port, cert, server, client, credential, wrong_eku):
    context = context_for(cert, protocol="ugarit-dbms-v1")
    with socket.create_connection((address, port), timeout=TIMEOUT) as raw:
        try:
            with context.wrap_socket(raw, server_hostname="wrong-name.invalid"):
                raise AssertionError("Certificate accepted for the wrong endpoint")
        except ssl.SSLCertVerificationError:
            pass

    with socket.create_connection((address, port), timeout=TIMEOUT) as raw:
        try:
            with context_for(cert).wrap_socket(raw, server_hostname=address):
                raise AssertionError("Deployment accepted the local preview protocol")
        except (ssl.SSLError, ConnectionError):
            pass

    password = "fixture-only server reader"
    with client_connection(client, port, cert, password, address=address) as before:
        command(before, "SELECT id FROM accounts", "42")
        # Stop with a live session. Restart on a fresh port using the same database.
        server.stdin.write("restart\n")
        server.stdin.flush()
        next_port = int(server.stdout.readline())
        before.stdin.write("close\n")
        before.stdin.flush()
        assert before.wait(timeout=TIMEOUT) == 0
    with client_connection(client, next_port, cert, password, address=address) as after:
        command(after, "SELECT id FROM accounts", "42")
        command(after, "SELECT note FROM statements", "large result")
    for mode in ("optional", "required"):
        server.stdin.write(mode + "\n")
        server.stdin.flush()
        next_port = int(server.stdout.readline())
        if mode == "optional":
            with client_connection(client, next_port, cert, password, address=address) as plain:
                command(plain, "SELECT id FROM accounts", "42")
        else:
            missing = subprocess.run([client, str(cert), str(next_port), "reader", address],
                                     input=password + "\n", capture_output=True, text=True, timeout=TIMEOUT)
            assert missing.returncode and "authenticated" not in missing.stdout
        if mode == "required":
            wrong = subprocess.run([client, str(cert), str(next_port), "reader", address, *map(str, wrong_eku)],
                               input=password + "\n", capture_output=True, text=True, timeout=TIMEOUT)
            assert wrong.returncode and "authenticated" not in wrong.stdout
        with client_connection(client, next_port, cert, password, address=address, credential=credential) as peer:
            command(peer, "SELECT id FROM accounts", "42")
    server.stdin.write("timers\n")
    server.stdin.flush()
    port = int(server.stdout.readline())
    with client_connection(client, port, cert, password, address=address, credential=credential) as peer:
        time.sleep(1.5)
        command(peer, "SELECT id FROM accounts", "42")
        time.sleep(4.5)
        peer.stdin.write("close\n")
        peer.stdin.flush()
        assert peer.wait(timeout=TIMEOUT) == 0
    server.stdin.write("stop\n")
    server.stdin.flush()
    assert server.wait(timeout=TIMEOUT) == 0


def main(executable, client, mode="loopback"):
    address = os.environ.get("UGARIT_TEST_LISTEN_IPV4", "127.0.0.2") if mode == "deployment" else ("::1" if mode == "ipv6" else "127.0.0.1")
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("The OpenSSL command-line tool is required for the TLS fixture")
    with tempfile.TemporaryDirectory(prefix="ugarit-d5-tls-") as directory:
        cert, key = Path(directory) / "server.pem", Path(directory) / "server.key"
        subprocess.run(
            [openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-noenc", "-keyout", str(key), "-out", str(cert), "-days", "1",
             "-subj", "/CN=localhost", "-addext", f"subjectAltName=IP:{address}"],
            check=True, capture_output=True, timeout=TIMEOUT,
        )
        if os.name == "nt":
            identity = subprocess.check_output(["whoami", "/user", "/fo", "csv", "/nh"], text=True)
            sid = re.search(r"S-1-[0-9-]+", identity)[0]
            subprocess.run(["icacls", str(key), "/inheritance:r", "/grant:r", f"*{sid}:F",
                            "*S-1-1-0:R"], check=True, capture_output=True)
        else:
            key.chmod(0o644)
        denied = subprocess.run([executable, str(cert), str(key)], input="stop\n",
                                capture_output=True, text=True, timeout=TIMEOUT)
        assert denied.returncode != 0 and not denied.stdout.strip()
        if os.name == "nt":
            subprocess.run(["icacls", str(key), "/remove:g", "*S-1-1-0"], check=True, capture_output=True)
        else:
            key.chmod(0o600)
        target = []
        credential = ()
        if mode != "loopback":
            client_key, csr, signed, extensions = [Path(directory) / n for n in
                                                   ("client.key", "client.csr", "client.pem", "extensions.cnf")]
            extensions.write_text("extendedKeyUsage=clientAuth\nbasicConstraints=CA:FALSE\n", encoding="ascii")
            subprocess.run([openssl, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                            "-noenc", "-subj", "/CN=fixture-client", "-keyout", str(client_key), "-out", str(csr)],
                           check=True, capture_output=True, timeout=TIMEOUT)
            subprocess.run([openssl, "x509", "-req", "-in", str(csr), "-CA", str(cert), "-CAkey", str(key),
                            "-set_serial", "2", "-days", "1", "-extfile", str(extensions), "-out", str(signed)],
                           check=True, capture_output=True, timeout=TIMEOUT)
            target = [address, str(cert)]
            credential = (signed, client_key)
            extensions.write_text("extendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n", encoding="ascii")
            wrong = Path(directory) / "wrong-role.pem"
            subprocess.run([openssl, "x509", "-req", "-in", str(csr), "-CA", str(cert), "-CAkey", str(key),
                            "-set_serial", "3", "-days", "1", "-extfile", str(extensions), "-out", str(wrong)],
                           check=True, capture_output=True, timeout=TIMEOUT)
            wrong_eku = (wrong, client_key)
        with subprocess.Popen([executable, str(cert), str(key), *target], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True) as server:
            try:
                port = int(server.stdout.readline())
                if mode != "loopback":
                    check_deployment(address, port, cert, server, client, credential, wrong_eku)
                else:
                    check_tls(port, cert)
                    check_admission(client, port, cert, "fixture-only server reader")
                    server.stdin.write("restart\n")
                    server.stdin.flush()
                    check_queries(int(server.stdout.readline()), cert, server, client)
            finally:
                if server.poll() is None:
                    server.kill()
                    server.wait(timeout=TIMEOUT)
    print(f"D5 {mode} qualification passed on {address}")


if __name__ == "__main__":
    main(*sys.argv[1:])
