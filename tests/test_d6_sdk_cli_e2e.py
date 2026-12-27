#!/usr/bin/env python3
"""End-to-end Phase D6 qualification for ugarit-admin, ugarit-server, ugarit-cli, and C17 libugarit.h."""

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def restrict_owner_only(path: Path) -> None:
    if os.name == "nt":
        identity = subprocess.check_output(["whoami", "/user", "/fo", "csv", "/nh"], text=True)
        sid = re.search(r"S-1-[0-9-]+", identity)[0]
        subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"*{sid}:F"],
            check=True,
            capture_output=True,
        )
    else:
        os.chmod(path, 0o600)


def find_openssl() -> str:
    for cand in (
        shutil.which("openssl"),
        r"C:\msys64\clang64\bin\openssl.exe",
        r"C:\msys64\ucrt64\bin\openssl.exe",
        "/usr/bin/openssl",
    ):
        if cand and Path(cand).is_file():
            return cand
    raise RuntimeError("openssl executable not found")


def generate_self_signed_tls(cert_dir: Path) -> tuple[Path, Path, Path, Path, Path]:
    openssl = find_openssl()
    ca_cert = cert_dir / "ca.crt"
    ca_key = cert_dir / "ca.key"
    ca_cnf = cert_dir / "ca.cnf"
    ca_cnf.write_text(
        "[req]\n"
        "distinguished_name = dn\n"
        "x509_extensions = v3_ca\n"
        "prompt = no\n"
        "[dn]\n"
        "CN = Ugarit Test CA\n"
        "[v3_ca]\n"
        "basicConstraints = critical, CA:TRUE\n"
        "keyUsage = critical, keyCertSign, cRLSign\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", ca_key.name, "-out", ca_cert.name,
            "-days", "7", "-config", ca_cnf.name,
        ],
        check=True,
        cwd=cert_dir, # OpenSSL on Windows opens no names with other letters.
        capture_output=True,
        text=True,
    )

    cert_path = cert_dir / "server.crt"
    key_path = cert_dir / "server.key"
    srv_csr = cert_dir / "server.csr"
    srv_ext = cert_dir / "server_ext.cnf"
    srv_ext.write_text(
        "basicConstraints = CA:FALSE\n"
        "keyUsage = critical, digitalSignature, keyEncipherment\n"
        "extendedKeyUsage = serverAuth\n"
        "subjectAltName = IP:127.0.0.1\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            openssl, "req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key_path.name, "-out", srv_csr.name,
            "-subj", "/CN=127.0.0.1",
        ],
        check=True,
        cwd=cert_dir, # OpenSSL on Windows opens no names with other letters.
        capture_output=True,
        text=True,
    )
    subprocess.run(
        [
            openssl, "x509", "-req", "-in", srv_csr.name,
            "-CA", ca_cert.name, "-CAkey", ca_key.name, "-CAcreateserial",
            "-out", cert_path.name, "-days", "7", "-extfile", srv_ext.name,
        ],
        check=True,
        cwd=cert_dir, # OpenSSL on Windows opens no names with other letters.
        capture_output=True,
        text=True,
    )
    restrict_owner_only(key_path)

    client_cert = cert_dir / "client.crt"
    client_key = cert_dir / "client.key"
    cli_csr = cert_dir / "client.csr"
    cli_ext = cert_dir / "client_ext.cnf"
    cli_ext.write_text(
        "basicConstraints = CA:FALSE\n"
        "keyUsage = critical, digitalSignature\n"
        "extendedKeyUsage = clientAuth\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            openssl, "req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-keyout", client_key.name, "-out", cli_csr.name,
            "-subj", "/CN=ugarit-client",
        ],
        check=True,
        cwd=cert_dir, # OpenSSL on Windows opens no names with other letters.
        capture_output=True,
        text=True,
    )
    subprocess.run(
        [
            openssl, "x509", "-req", "-in", cli_csr.name,
            "-CA", ca_cert.name, "-CAkey", ca_key.name, "-CAcreateserial",
            "-out", client_cert.name, "-days", "7", "-extfile", cli_ext.name,
        ],
        check=True,
        cwd=cert_dir, # OpenSSL on Windows opens no names with other letters.
        capture_output=True,
        text=True,
    )
    restrict_owner_only(client_key)
    return ca_cert, cert_path, key_path, client_cert, client_key


def run_cmd(cmd: list[str], stdin_text: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, input=stdin_text, text=True, encoding="utf-8", capture_output=True, timeout=60)
    if check and proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd)}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
    return proc


def start_server(
    server_bin: str,
    data_dir: Path,
    cert: Path,
    key: Path,
    admin_pw: str,
    client_ca: Path | None = None,
    client_cert_mode: str = "none",
) -> tuple[subprocess.Popen, int]:
    cmd = [
        server_bin,
        "--data-dir", str(data_dir),
        "--listen", "127.0.0.1",
        "--port", "0",
        "--cert", str(cert),
        "--key", str(key),
        "--admin-user", "operator",
        "--admin-password-stdin",
        "--keystore-mode", "file0600",
        "--exit-on-stdin-eof",
    ]
    if client_ca is not None:
        cmd.extend(["--client-ca", str(client_ca), "--client-cert-mode", client_cert_mode])
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(admin_pw + "\n")
    proc.stdin.flush()
    ready = proc.stdout.readline().strip()
    if not ready.startswith("READY "):
        err = proc.stderr.read() if proc.stderr else ""
        proc.kill()
        raise RuntimeError(f"Server failed to become ready: {ready!r}\n{err}")
    return proc, int(ready.split()[1])


def stop_server(proc: subprocess.Popen) -> None:
    if proc.stdin and not proc.stdin.closed:
        proc.stdin.close()
    rc = proc.wait(timeout=30)
    if rc != 0:
        err = proc.stderr.read() if proc.stderr else ""
        raise RuntimeError(f"Server exited with {rc}: {err}")


def main(admin_bin: str, server_bin: str, cli_bin: str, c17_e2e_bin: str) -> int:
    admin_pw = "OperatorSecret-D6-2026!"
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        data_dir = root / "data"
        backup_dir = root / "backup"
        tls_dir = root / "tls"
        tls_dir.mkdir()
        ca_cert, cert, key, client_cert, client_key = generate_self_signed_tls(tls_dir)

        kek1 = root / "kek1.bin"
        kek2 = root / "kek2.bin"
        kek1.write_bytes(b"\x11" * 32)
        kek2.write_bytes(b"\x22" * 32)
        restrict_owner_only(kek1)
        restrict_owner_only(kek2)

        # 0. ugarit-admin init must fail BEFORE creating manifest.json when --admin-password-stdin is missing
        bad_init_dir = root / "bad_init"
        r_bad_init = run_cmd([
            admin_bin, "init", "--data-dir", str(bad_init_dir),
            "--admin-user", "operator",
        ], check=False)
        assert r_bad_init.returncode != 0
        assert not (bad_init_dir / "manifest.json").exists()

        # 1. ugarit-admin init
        r = run_cmd([
            admin_bin, "init", "--data-dir", str(data_dir),
            "--admin-user", "operator", "--admin-password-stdin",
            "--keystore-mode", "file0600",
        ], stdin_text=admin_pw + "\n")
        assert "INIT OK db_uuid=" in r.stdout

        # 2. Start ugarit-server, run pure C17 client E2E + ugarit-cli + live lock refusal
        srv, port = start_server(server_bin, data_dir, cert, key, admin_pw)
        try:
            r_c17 = run_cmd([c17_e2e_bin, str(port), str(ca_cert), "operator", admin_pw])
            assert "D6 C17 E2E OK" in r_c17.stdout

            r_cli = run_cmd([
                cli_bin, "--port", str(port), "--ca", str(ca_cert),
                "--user", "operator", "--password-stdin",
                "--sql", "SELECT id, label FROM items WHERE id = 7",
            ], stdin_text=admin_pw + "\n")
            assert "id\tlabel" in r_cli.stdout and "7\twidget" in r_cli.stdout

            r_cli_multi = run_cmd([
                cli_bin, "--port", str(port), "--ca", str(ca_cert),
                "--user", "operator", "--password-stdin",
            ], stdin_text=admin_pw + "\nSELECT id FROM items WHERE id = 7\nSELECT label FROM items WHERE id = 7\n")
            assert "7" in r_cli_multi.stdout and "widget" in r_cli_multi.stdout

            # Qualified ORDER BY after GROUP BY via ugarit-cli
            run_cmd([
                cli_bin, "--port", str(port), "--ca", str(ca_cert),
                "--user", "operator", "--password-stdin",
            ], stdin_text=(
                admin_pw + "\n"
                "CREATE ROW TABLE depts_e2e (dept BIGINT PRIMARY KEY, name TEXT)\n"
                "CREATE TABLE sales_e2e (id BIGINT PRIMARY KEY, dept BIGINT, amount BIGINT)\n"
                "INSERT INTO depts_e2e VALUES (10, 'Engineering'), (20, 'Sales')\n"
                "INSERT INTO sales_e2e VALUES (1, 10, 250), (2, 10, 150), (3, 20, 100)\n"
            ))
            r_group_ord = run_cmd([
                cli_bin, "--port", str(port), "--ca", str(ca_cert),
                "--user", "operator", "--password-stdin",
                "--sql", "SELECT d.name, COUNT(*), SUM(s.amount) FROM sales_e2e s INNER JOIN depts_e2e d ON s.dept = d.dept GROUP BY d.name ORDER BY d.name ASC",
            ], stdin_text=admin_pw + "\n")
            assert "Engineering\t2\t400" in r_group_ord.stdout and "Sales\t1\t100" in r_group_ord.stdout, r_group_ord.stdout

            # 74-table join must propagate exact server limit error to ugarit-cli
            q74 = "SELECT t0.id FROM items t0" + "".join(
                f" INNER JOIN items t{i} ON t{i-1}.id = t{i}.id" for i in range(1, 74)
            )
            r_74 = run_cmd([
                cli_bin, "--port", str(port), "--ca", str(ca_cert),
                "--user", "operator", "--password-stdin",
                "--sql", q74,
            ], stdin_text=admin_pw + "\n", check=False)
            assert r_74.returncode != 0
            assert "Query exceeds maximum of 73 joined tables" in r_74.stderr, r_74.stderr
            assert "Server returned error" not in r_74.stderr, r_74.stderr

            # Unknown user login must not leak account existence
            r_bad_user = run_cmd([
                cli_bin, "--port", str(port), "--ca", str(ca_cert),
                "--user", "nonexistent_user_999", "--password-stdin",
                "--sql", "SELECT 1",
            ], stdin_text="WrongPass-D6-2026!\n", check=False)
            assert r_bad_user.returncode != 0 and "CONNECT ERROR code=6" in r_bad_user.stderr, r_bad_user.stderr

            r_lock_purge = run_cmd([
                admin_bin, "quarantine", "purge", "--data-dir", str(data_dir),
            ], check=False)
            assert r_lock_purge.returncode != 0 and "code=7 detail=1" in r_lock_purge.stderr

            r_lock_rec = run_cmd([
                admin_bin, "recover", "--without-mac-key", "--i-understand-mac-bypass", "--data-dir", str(data_dir), "--keystore-mode", "file0600",
            ], check=False)
            assert r_lock_rec.returncode != 0 and "code=7 detail=1" in r_lock_rec.stderr
        finally:
            stop_server(srv)

        # 3. Offline admin: checkpoint, rotate-wal-key, backup create, list-keks, rewrap-kek
        assert "CHECKPOINT OK" in run_cmd([admin_bin, "checkpoint", "--data-dir", str(data_dir), "--keystore-mode", "file0600"]).stdout
        assert "ROTATE_WAL_KEY OK" in run_cmd([admin_bin, "rotate-wal-key", "--data-dir", str(data_dir), "--keystore-mode", "file0600"]).stdout
        assert "BACKUP OK" in run_cmd([
            admin_bin, "backup", "create", "--data-dir", str(data_dir),
            "--backup-dir", str(backup_dir), "--kek-file", str(kek1),
            "--kek-id", "kek-1", "--keystore-mode", "file0600",
        ]).stdout
        assert "kek_id=kek-1" in run_cmd([admin_bin, "backup", "list-keks", "--backup-dir", str(backup_dir)]).stdout
        assert "REWRAP_KEK OK" in run_cmd([
            admin_bin, "backup", "rewrap-kek", "--backup-dir", str(backup_dir),
            "--old-kek-file", str(kek1), "--new-kek-file", str(kek2), "--new-kek-id", "kek-2",
        ]).stdout
        assert "kek_id=kek-2" in run_cmd([admin_bin, "backup", "list-keks", "--backup-dir", str(backup_dir)]).stdout

        # 4. Restore with quarantine, list & purge quarantine, then query restored server with required mTLS
        assert "RESTORE OK" in run_cmd([
            admin_bin, "backup", "restore", "--backup-dir", str(backup_dir),
            "--data-dir", str(data_dir), "--kek-file", str(kek2),
            "--grace-seconds", "10", "--keystore-mode", "file0600",
        ]).stdout
        assert "quarantine_entries=1" in run_cmd([admin_bin, "quarantine", "list", "--data-dir", str(data_dir)]).stdout
        assert "PURGE_QUARANTINE OK purged=1" in run_cmd([
            admin_bin, "quarantine", "purge", "--data-dir", str(data_dir), "--now-epoch", "4102444800",
        ]).stdout

        srv2, port2 = start_server(
            server_bin, data_dir, cert, key, admin_pw,
            client_ca=ca_cert, client_cert_mode="required",
        )
        try:
            r_no_mtls = run_cmd([
                cli_bin, "--port", str(port2), "--ca", str(ca_cert),
                "--user", "operator", "--password-stdin",
                "--sql", "SELECT id FROM items WHERE id = 7",
            ], stdin_text=admin_pw + "\n", check=False)
            assert r_no_mtls.returncode != 0

            r_c17_mtls = run_cmd([
                c17_e2e_bin, str(port2), str(ca_cert), "operator", admin_pw,
                str(client_cert), str(client_key),
            ])
            assert "D6 C17 E2E OK" in r_c17_mtls.stdout

            r_cli2 = run_cmd([
                cli_bin, "--port", str(port2), "--ca", str(ca_cert),
                "--cert", str(client_cert), "--key", str(client_key),
                "--user", "operator", "--password-stdin",
                "--sql", "SELECT id, price, label FROM items WHERE id = 7",
            ], stdin_text=admin_pw + "\n")
            assert "7\t19.5\twidget" in r_cli2.stdout

            # Live TLS remote multi-statement transaction + savepoint + disconnect auto-rollback
            run_cmd([
                cli_bin, "--port", str(port2), "--ca", str(ca_cert),
                "--cert", str(client_cert), "--key", str(client_key),
                "--user", "operator", "--password-stdin",
            ], stdin_text=(
                admin_pw + "\n"
                "BEGIN\n"
                "INSERT INTO items VALUES (8, 1.5, 'keep_tx', true, NULL)\n"
                "SAVEPOINT sp1\n"
                "INSERT INTO items VALUES (9, 2.5, 'drop_tx', false, NULL)\n"
                "ROLLBACK TO SAVEPOINT sp1\n"
                "COMMIT\n"
            ))
            run_cmd([
                cli_bin, "--port", str(port2), "--ca", str(ca_cert),
                "--cert", str(client_cert), "--key", str(client_key),
                "--user", "operator", "--password-stdin",
            ], stdin_text=(
                admin_pw + "\n"
                "BEGIN\n"
                "INSERT INTO items VALUES (10, 3.5, 'uncommitted_disconnect', true, NULL)\n"
            ))
            r_tx_check = run_cmd([
                cli_bin, "--port", str(port2), "--ca", str(ca_cert),
                "--cert", str(client_cert), "--key", str(client_key),
                "--user", "operator", "--password-stdin",
                "--sql", "SELECT id, label FROM items WHERE id >= 8 ORDER BY id ASC",
            ], stdin_text=admin_pw + "\n")
            assert "8\tkeep_tx" in r_tx_check.stdout, r_tx_check.stdout
            assert "drop_tx" not in r_tx_check.stdout and "uncommitted_disconnect" not in r_tx_check.stdout, r_tx_check.stdout
        finally:
            stop_server(srv2)

        # 5. Server config file (+ DPAPI secret & ACL enforcement on Windows)
        conf_path = root / "ugarit-server.conf"
        conf_lines = [
            f"data_dir = {data_dir}",
            "listen = 127.0.0.1",
            "port = 0",
            f"cert = {cert}",
            f"key = {key}",
            "admin_user = operator",
            "keystore_mode = file0600",
        ]
        if os.name == "nt":
            dpapi_path = root / "admin.dpapi"
            assert "PROTECT_SECRET OK" in run_cmd(
                [admin_bin, "protect-secret", "--out", str(dpapi_path)],
                stdin_text=admin_pw + "\n",
            ).stdout
            conf_lines.append(f"admin_password_dpapi_file = {dpapi_path}")
            conf_path.write_text("\n".join(conf_lines) + "\n", encoding="utf-8-sig")
            assert conf_path.read_bytes().startswith(b"\xef\xbb\xbf")

            srv_cfg = subprocess.Popen(
                [server_bin, "--config", str(conf_path), "--exit-on-stdin-eof"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                ready = srv_cfg.stdout.readline().strip()
                assert ready.startswith("READY "), f"Config server failed: {ready!r}"
                cfg_port = int(ready.split()[1])
                r_cfg_cli = run_cmd([
                    cli_bin, "--port", str(cfg_port), "--ca", str(ca_cert),
                    "--user", "operator", "--password-stdin",
                    "--sql", "SELECT id, label FROM items WHERE id = 7",
                ], stdin_text=admin_pw + "\n")
                assert "7\twidget" in r_cfg_cli.stdout
            finally:
                stop_server(srv_cfg)

            subprocess.run(["icacls", str(dpapi_path), "/grant", "*S-1-1-0:R"], check=True, capture_output=True)
            bad_acl = run_cmd([server_bin, "--config", str(conf_path), "--exit-on-stdin-eof"], check=False)
            assert bad_acl.returncode != 0
        else:
            conf_path.write_text("\n".join(conf_lines) + "\n", encoding="utf-8-sig")
            assert conf_path.read_bytes().startswith(b"\xef\xbb\xbf")
            srv_cfg = subprocess.Popen(
                [server_bin, "--config", str(conf_path), "--admin-password-stdin", "--exit-on-stdin-eof"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                srv_cfg.stdin.write(admin_pw + "\n")
                srv_cfg.stdin.flush()
                ready = srv_cfg.stdout.readline().strip()
                assert ready.startswith("READY "), f"Config server failed: {ready!r}"
                cfg_port = int(ready.split()[1])
                r_cfg_cli = run_cmd([
                    cli_bin, "--port", str(cfg_port), "--ca", str(ca_cert),
                    "--user", "operator", "--password-stdin",
                    "--sql", "SELECT id, label FROM items WHERE id = 7",
                ], stdin_text=admin_pw + "\n")
                assert "7\twidget" in r_cfg_cli.stdout
            finally:
                stop_server(srv_cfg)

            # Also verify POSIX mode-0600 admin_password_file (used by systemd) & permission enforcement
            pw_file = root / "admin.secret"
            pw_file.write_text(admin_pw + "\n", encoding="utf-8")
            os.chmod(pw_file, 0o600)
            pw_conf_path = root / "ugarit-server-pwfile.conf"
            pw_conf_path.write_text(
                "\n".join(conf_lines + [f"admin_password_file = {pw_file}"]) + "\n",
                encoding="utf-8",
            )
            srv_pwf = subprocess.Popen(
                [server_bin, "--config", str(pw_conf_path), "--exit-on-stdin-eof"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                ready = srv_pwf.stdout.readline().strip()
                assert ready.startswith("READY "), f"Password-file server failed: {ready!r}"
                pwf_port = int(ready.split()[1])
                r_pwf_cli = run_cmd([
                    cli_bin, "--port", str(pwf_port), "--ca", str(ca_cert),
                    "--user", "operator", "--password-stdin",
                    "--sql", "SELECT id, label FROM items WHERE id = 7",
                ], stdin_text=admin_pw + "\n")
                assert "7\twidget" in r_pwf_cli.stdout
            finally:
                stop_server(srv_pwf)

            os.chmod(pw_file, 0o644)
            bad_pwf = run_cmd([server_bin, "--config", str(pw_conf_path), "--exit-on-stdin-eof"], check=False)
            assert bad_pwf.returncode != 0

        # 6. Emergency recovery when keystore.dat is missing
        emerg_dir = root / "emerg_data"
        shutil.copytree(data_dir, emerg_dir)
        (emerg_dir / "keystore.dat").unlink()
        r_emerg_refused = run_cmd([
            admin_bin, "recover", "--without-mac-key",
            "--data-dir", str(emerg_dir), "--keystore-mode", "file0600",
        ], check=False)
        assert r_emerg_refused.returncode != 0
        assert "--i-understand-mac-bypass" in r_emerg_refused.stderr
        r_emerg = run_cmd([
            admin_bin, "recover", "--without-mac-key", "--i-understand-mac-bypass",
            "--data-dir", str(emerg_dir), "--keystore-mode", "file0600",
        ])
        assert "RECOVER OK" in r_emerg.stdout and "new_key_id=" in r_emerg.stdout

    print("d6_sdk_cli_e2e_test: OK")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 5:
        print("Usage: test_d6_sdk_cli_e2e.py <admin> <server> <cli> <c17_e2e>", file=sys.stderr)
        raise SystemExit(2)
    raise SystemExit(main(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]))
