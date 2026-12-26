#!/usr/bin/env python3
"""Build, package, and optionally verify a macOS .pkg installer using pkgbuild + productbuild."""
import argparse
import os
import pathlib
import platform
import shutil
import subprocess
import tempfile

import release_sums
import write_sbom


def run(cmd: list[str], cwd: str | None = None, input_text: str | None = None) -> subprocess.CompletedProcess:
    p = subprocess.run(cmd, cwd=cwd, input=input_text, text=True, capture_output=True)
    if p.returncode != 0:
        raise RuntimeError(f"Command failed ({p.returncode}): {' '.join(cmd)}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p


def verify_pkg(pkg_path: pathlib.Path) -> None:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        expanded = tmp / "expanded"
        run(["pkgutil", "--expand-full", str(pkg_path), str(expanded)])

        root_candidates = list(expanded.glob("*.pkg/Payload"))
        assert root_candidates, f"No Payload found inside expanded package: {expanded}"
        payload = root_candidates[0]
        bin_dir = payload / "usr" / "local" / "bin"
        admin_exe = bin_dir / "ugarit-admin"
        server_exe = bin_dir / "ugarit-server"
        cli_exe = bin_dir / "ugarit-cli"
        for exe in (admin_exe, server_exe, cli_exe):
            assert exe.is_file(), f"Missing binary in pkg payload: {exe}"
        assert (payload / "usr" / "local" / "include" / "ugarit" / "libugarit.h").is_file()
        assert list((payload / "usr" / "local" / "share").rglob("dbtest.sql"))
        assert (payload / "Library" / "LaunchDaemons" / "com.ugarit.dbms.plist").is_file()

        tls_dir = tmp / "tls"
        tls_dir.mkdir()
        cert = tls_dir / "server.crt"
        key = tls_dir / "server.key"
        cnf = tls_dir / "openssl.cnf"
        cnf.write_text(
            "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n"
            "[dn]\nCN=127.0.0.1\n[ext]\nsubjectAltName=IP:127.0.0.1\n",
            encoding="utf-8",
        )
        run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "7", "-config", str(cnf),
        ])
        os.chmod(key, 0o600)

        data_dir = tmp / "data"
        conf_file = tmp / "ugarit-server.conf"
        pw = "MacPkgVerifySecret-2026!"

        init_res = run(
            [str(admin_exe), "init", "--data-dir", str(data_dir), "--admin-user", "operator", "--admin-password-stdin", "--keystore-mode", "file0600"],
            input_text=pw + "\n",
        )
        assert "INIT OK" in init_res.stdout
        sample = run(
            [str(admin_exe), "create-dbtest", "--data-dir", str(tmp / "dbtest"), "--admin-user", "operator",
             "--admin-password-stdin", "--keystore-mode", "file0600"],
            input_text=pw + "\n",
        )
        assert "CREATE_DBTEST OK" in sample.stdout

        conf_file.write_text(
            f"data_dir = {data_dir}\nlisten = 127.0.0.1\nport = 0\n"
            f"cert = {cert}\nkey = {key}\nadmin_user = operator\n"
            f"keystore_mode = file0600\n",
            encoding="utf-8",
        )

        srv = subprocess.Popen(
            [str(server_exe), "--config", str(conf_file), "--admin-password-stdin", "--exit-on-stdin-eof"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            assert srv.stdin is not None and srv.stdout is not None
            srv.stdin.write(pw + "\n")
            srv.stdin.flush()
            ready = srv.stdout.readline().strip()
            if not ready.startswith("READY "):
                raise RuntimeError(f"macOS pkg server failed: {ready!r}\n{srv.stderr.read()}")
            port = ready.split()[1]
            for stmt in (
                "CREATE TABLE col_t (id BIGINT PRIMARY KEY, dept BIGINT, amount BIGINT)",
                "CREATE ROW TABLE row_t (dept BIGINT PRIMARY KEY, label TEXT)",
                "INSERT INTO row_t VALUES (10, 'core')",
                "INSERT INTO col_t VALUES (1, 10, 42)",
            ):
                run([str(cli_exe), "--port", port, "--ca", str(cert), "--user", "operator", "--password-stdin", "--sql", stmt], input_text=pw + "\n")
            sel = run(
                [str(cli_exe), "--port", port, "--ca", str(cert), "--user", "operator", "--password-stdin",
                 "--sql", "SELECT r.label, COUNT(*), SUM(c.amount) FROM col_t c INNER JOIN row_t r ON c.dept = r.dept GROUP BY r.label"],
                input_text=pw + "\n",
            )
            assert "core\t1\t42" in sel.stdout
        finally:
            if srv.stdin and not srv.stdin.closed:
                srv.stdin.close()
            rc = srv.wait(timeout=30)
            if rc != 0:
                raise RuntimeError(f"Server exited with {rc}: {srv.stderr.read()}")
    print("MACOS PKG VERIFY OK: pkgutil --expand-full + TLS + v2 SQL passed")


def main() -> int:
    if platform.system() != "Darwin":
        raise SystemExit("scripts/build_macos_pkg.py must be run on a macOS (Darwin) host.")

    root = pathlib.Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", required=True, help="Artifact label, e.g. v2")
    ap.add_argument("--version", default="1.0.0", help="macOS package version (x.y.z)")
    ap.add_argument("--verify", action="store_true", help="Expand and run TLS + SQL E2E check")
    ap.add_argument("--force", action="store_true", help="Overwrite existing sidecar")
    ap.add_argument("--out-dir", default=None, help="Output directory (defaults to releases-zips/)")
    args = ap.parse_args()

    build_dir = root / "build" / "macos-clang-release"
    run(["cmake", "-S", str(root), "-B", str(build_dir), "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release", "-DUGARIT_WERROR=ON", "-DUGARIT_BUILD_TESTS=ON"])
    run(["cmake", "--build", str(build_dir)])

    stage_dir = root / "build" / "macos-pkg-stage"
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    run(["cmake", "--install", str(build_dir), "--prefix", str(stage_dir / "usr" / "local")])
    write_sbom.write(stage_dir / "usr" / "local")

    launch_dir = stage_dir / "Library" / "LaunchDaemons"
    launch_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(root / "packaging" / "macos" / "com.ugarit.dbms.plist", launch_dir / "com.ugarit.dbms.plist")

    etc_dir = stage_dir / "usr" / "local" / "etc" / "ugarit-dbms"
    etc_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(root / "packaging" / "macos" / "ugarit-server.conf.example", etc_dir / "ugarit-server.conf.example")

    arch = platform.machine()
    out_dir = pathlib.Path(args.out_dir) if args.out_dir else (root / "releases-zips")
    out_dir.mkdir(parents=True, exist_ok=True)
    pkg_name = f"Ugarit-DBMS-{args.label}-macos-{arch}.pkg"
    pkg_path = out_dir / pkg_name
    sidecar = out_dir / f"{pkg_name}.sha256"
    if sidecar.exists() and not args.force:
        raise FileExistsError(f"Refusing to overwrite existing sidecar: {sidecar}")

    comp_pkg = root / "build" / f"Ugarit-DBMS-{args.label}-component.pkg"
    run(["pkgbuild", "--root", str(stage_dir), "--identifier", "com.ugarit.dbms", "--version", args.version, "--install-location", "/", str(comp_pkg)])

    res_dir = root / "build" / "macos-pkg-resources"
    if res_dir.exists():
        shutil.rmtree(res_dir)
    res_dir.mkdir(parents=True)
    (res_dir / "welcome.html").write_text(
        f"<html><body><h2>Welcome to UgaritDB {args.version}</h2>"
        "<p>This wizard installs UgaritDB server, admin CLI, client CLI, and C17 SDK.</p></body></html>\n",
        encoding="utf-8",
    )
    (res_dir / "license.txt").write_text((root / "LICENSE").read_text(encoding="utf-8"), encoding="utf-8")
    (res_dir / "conclusion.html").write_text(
        "<html><body><h2>Installation Complete</h2>"
        "<p>UgaritDB has been installed to /usr/local/bin.</p></body></html>\n",
        encoding="utf-8",
    )
    dist_xml = root / "build" / "distribution.xml"
    dist_xml.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<installer-gui-script minSpecVersion="2">\n'
        f'  <title>UgaritDB {args.version}</title>\n'
        '  <welcome file="welcome.html" />\n'
        '  <license file="license.txt" />\n'
        '  <conclusion file="conclusion.html" />\n'
        '  <options customize="never" require-scripts="false" />\n'
        '  <choices-outline><line choice="default"><line choice="com.ugarit.dbms"/></line></choices-outline>\n'
        '  <choice id="default"/>\n'
        '  <choice id="com.ugarit.dbms" visible="false"><pkg-ref id="com.ugarit.dbms"/></choice>\n'
        f'  <pkg-ref id="com.ugarit.dbms" version="{args.version}" onConclusion="none">{comp_pkg.name}</pkg-ref>\n'
        '</installer-gui-script>\n',
        encoding="utf-8",
    )
    run(["productbuild", "--distribution", str(dist_xml), "--resources", str(res_dir), "--package-path", str(comp_pkg.parent), str(pkg_path)])

    release_sums.record(pkg_path, args.force)
    if args.verify:
        verify_pkg(pkg_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
