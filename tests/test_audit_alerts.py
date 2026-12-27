#!/usr/bin/env python3
"""N7: the server sends alerts to a web address and by e-mail, once each, and once when they are over."""

import base64
import email
import email.policy
import json
import os
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from test_audit_server import Server
from test_d6_sdk_cli_e2e import generate_self_signed_tls, restrict_owner_only, run_cmd


class Listener(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, handler, root, implicit_tls):
        super().__init__(("127.0.0.1", 0), handler)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(root / "server.crt", root / "server.key")
        self.implicit_tls, self.got, self.broken = implicit_tls, [], False
        self.port = self.server_address[1]
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def handle_error(self, *_):
        pass  # Clients that do not trust the certificate


class Web(socketserver.BaseRequestHandler):
    def handle(self):
        with self.server.context.wrap_socket(self.request, server_side=True) as connection:
            stream = connection.makefile("rwb")
            line = stream.readline().decode()
            headers = email.message_from_string("".join(iter(lambda: stream.readline().decode().replace("\r\n", "\n"), "\n")))
            body = stream.read(int(headers["Content-Length"]))
            if self.server.broken:
                stream.write(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
            else:
                self.server.got.append((line.split()[:2], json.loads(body)))
                stream.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            stream.flush()


class Mail(socketserver.BaseRequestHandler):
    def handle(self):
        tls = self.server.implicit_tls
        connection = self.server.context.wrap_socket(self.request, server_side=True) if tls else self.request
        stream = connection.makefile("rwb")

        def say(text):
            stream.write(text.encode() + b"\r\n")
            stream.flush()

        say("220 mail")
        sender, receivers, login = None, [], None
        while line := stream.readline().decode().rstrip("\r\n"):
            command = line.upper()
            if command.startswith("EHLO"):
                say("250-mail\r\n250-8BITMIME\r\n" + ("250 AUTH PLAIN" if tls else "250 STARTTLS"))
            elif command == "STARTTLS":
                say("220 go")
                connection, tls = self.server.context.wrap_socket(self.request, server_side=True), True
                stream = connection.makefile("rwb")
            elif command.startswith("AUTH PLAIN "):
                login = base64.b64decode(line[11:]).split(b"\0")
                say("235 ok" if login == [b"", b"ann", b"Mail-Secret-1!"] else "535 no")
            elif command.startswith("MAIL FROM:"):
                sender = line[10:]
                say("250 ok" if tls and login else "530 log in first")
            elif command.startswith("RCPT TO:"):
                receivers.append(line[8:])
                say("250 ok")
            elif command == "DATA":
                say("354 go")
                lines = []
                while (text := stream.readline()) != b".\r\n":
                    assert text.endswith(b"\r\n") and len(text) < 1000
                    lines.append(text)
                self.server.got.append((sender, receivers, email.message_from_bytes(b"".join(lines), policy=email.policy.default)))
                say("250 ok")
            elif command == "QUIT":
                return


def wait_for(condition, seconds=40):
    end = time.monotonic() + seconds
    while not condition() and time.monotonic() < end:
        time.sleep(0.1)
    assert condition()


def secret_file(admin, path, text):
    if os.name == "nt":
        run_cmd([admin, "protect-secret", "--out", str(path)], stdin_text=text + "\n")
    else:
        path.write_text(text + "\n")
        restrict_owner_only(path)


def main(*programs):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        generate_self_signed_tls(root)
        web, mail, secure_mail = Listener(Web, root, True), Listener(Mail, root, False), Listener(Mail, root, True)
        password = root / "mail.secret"
        secret_file(programs[0], password, "Mail-Secret-1!")
        key = root / "backup.key"
        run_cmd([programs[0], "backup", "create-key", "--out", str(key)])
        common = [f"alert_url = https://127.0.0.1:{web.port}/hook?token=x", "alert_from = db@example.com", "alert_to = a@example.com, b@example.com",
                  "alert_user = ann", f"alert_password_file = {password}"]
        settings = [*common, f"alert_ca = {root / 'ca.crt'}", f"alert_smtp = smtp://127.0.0.1:{mail.port}", "alert_calm_seconds = 1", f"backup_key_file = {key}",
                    "alert_rule = errors_total > 1000000", "alert_rule = disk_free_mb < 1 for 60"]

        with Server(programs, root, "alerts", *settings) as server:
            time.sleep(6)
            assert not web.got and not mail.got
            web.broken = True  # One receiver that does not work does not keep the message from the other.
            inside = server.data / "backup"
            for _ in range(2):
                assert server.run(f"BACKUP DATABASE TO '{inside}'", check=False).returncode != 0
            wait_for(lambda: mail.got)
            web.broken = False
            wait_for(lambda: web.got)
            (line, message), = web.got
            assert line == ["POST", "/hook?token=x"], line
            assert message["alert"] == "backup" and message["state"] == "active" and "backup is FAILED" in message["text"] and message["time"].endswith("Z"), message
            (sender, receivers, letter), = mail.got
            assert sender == "<db@example.com>" and receivers == ["<a@example.com>", "<b@example.com>"]
            assert letter["Subject"].startswith("[alert] UgaritDB on ") and letter["Subject"].endswith(": backup"), letter["Subject"]
            assert "backup is FAILED" in letter.get_content() and letter["Date"].datetime.year >= 2026 and letter["Message-ID"].endswith("@example.com>")
            assert "FAILED" in server.run("SHOW HEALTH").stdout
        # A new start sends nothing again, and the end comes once.
        with Server(programs, root, "alerts", *settings, fresh=False) as server:
            time.sleep(7)
            assert len(web.got) == len(mail.got) == 1
            server.run(f"BACKUP DATABASE TO '{root / 'backup'}'")
            wait_for(lambda: len(web.got) == 2 and len(mail.got) == 2)
            assert web.got[1][1]["state"] == "over" and mail.got[1][2]["Subject"].startswith("[over] ")
            time.sleep(6)
            assert len(web.got) == len(mail.got) == 2

        def try_out(*lines):
            config = root / "try.conf"
            config.write_text("\n".join(lines) + "\n", encoding="utf-8")
            result = subprocess.run([programs[1], "--config", str(config), "--test-alerts"], capture_output=True, text=True, timeout=60)
            return result.returncode, result.stderr

        assert try_out(*common, f"alert_ca = {root / 'ca.crt'}", f"alert_smtp = smtps://127.0.0.1:{secure_mail.port}") == (0, "")
        assert web.got[2][1]["alert"] == "test" and secure_mail.got[0][2]["Subject"].endswith(": test")
        # A certificate that is not trusted, or is for another name, gets nothing.
        code, message = try_out(*common)
        assert code == 1 and "not trusted" in message, message
        code, message = try_out(f"alert_ca = {root / 'ca.crt'}", f"alert_url = https://127.0.0.2:{web.port}/")
        assert code == 1 and len(web.got) == 3, message
        # A receiver that never answers
        with socket.create_server(("127.0.0.1", 0)) as silent:
            start = time.monotonic()
            code, message = try_out(f"alert_ca = {root / 'ca.crt'}", f"alert_url = https://127.0.0.1:{silent.getsockname()[1]}/")
            assert code == 1 and time.monotonic() - start < 20, message
        code, message = try_out("alert_system_log = no")
        assert code == 1 and "alert_url" in message
    print("PASSED")


if __name__ == "__main__":
    main(*sys.argv[1:])
