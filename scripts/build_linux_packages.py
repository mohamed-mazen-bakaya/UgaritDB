#!/usr/bin/env python3
"""Build, package, and optionally verify Linux x86_64 installers (.deb, .rpm, .tar.gz)."""
import argparse
import os
import pathlib
import re
import shutil
import subprocess
import tarfile
import tempfile

import release_sums
import write_sbom


def run(cmd: list[str], cwd: str | None = None, input_text: str | None = None) -> subprocess.CompletedProcess:
    p = subprocess.run(cmd, cwd=cwd, input=input_text, text=True, capture_output=True)
    if p.returncode != 0:
        raise RuntimeError(f"Command failed ({p.returncode}): {' '.join(cmd)}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p


# Scripts of the .deb and the .rpm.
RELOAD = "if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi\n"
STOP = "if [ -d /run/systemd/system ]; then systemctl disable --now ugarit-dbms.service || true; fi\n"
RESTART = "if [ -d /run/systemd/system ]; then systemctl try-restart ugarit-dbms.service || true; fi\n"
SETUP = "/usr/lib/ugarit-dbms/ugarit-dbms-setup"


def shared_library_packages(programs: list[pathlib.Path]) -> str:
    """The Debian packages, with the oldest version that has every symbol version the programs use."""
    needed: dict[str, set[str]] = {}
    for program in programs:
        headers = run(["objdump", "-p", str(program)]).stdout
        for library in re.findall(r"^\s+NEEDED\s+(\S+)$", headers, re.MULTILINE):
            needed.setdefault(library, set())
        for library, versions in re.findall(r"required from (\S+):\n((?:\s+0x.*\n)+)", headers):
            needed.setdefault(library, set()).update(line.split()[-1] for line in versions.splitlines())

    newest: dict[str, str] = {}
    for symbols in pathlib.Path("/var/lib/dpkg/info").glob("*:amd64.symbols"):
        library = package = ""
        for line in symbols.read_text(encoding="utf-8").splitlines():
            if line and line[0] not in " |*#":
                library, package = line.split()[:2]
                if library in needed:
                    newest.setdefault(package, "0")
            elif library in needed and (match := re.match(r" (\S+)@\1 (\S+)", line)) and match[1] in needed[library]:
                if subprocess.run(["dpkg", "--compare-versions", match[2], "gt", newest[package]]).returncode == 0:
                    newest[package] = match[2]
    assert re.fullmatch(r"2\.\d+", newest.get("libc6", "")) and "libstdc++6" in newest and len(newest) > 2, newest
    return ", ".join(package if version == "0" else f"{package} (>= {version})" for package, version in sorted(newest.items()))


INSTALL_CHECK = r"""
set -eu
[ "$(stat -c '%U %a' /var/lib/ugarit-dbms/data)" = "ugarit 700" ]
[ "$(stat -c '%U %a' /etc/ugarit-dbms/admin.secret)" = "ugarit 600" ]
command=$(sed -n 's/^ExecStart=//p' "$1")
[ -x "${command%% *}" ]
runuser -u ugarit -- $command >/tmp/server.log 2>&1 &
for i in $(seq 100); do grep -q READY /tmp/server.log && break; sleep 0.1; done
cat /tmp/server.log
cli=$(dirname "${command%% *}")/ugarit-cli
$cli --port 5433 --ca /etc/ugarit-dbms/ca.crt --user operator --password-stdin --sql "SELECT 40 + 2" \
    < /etc/ugarit-dbms/admin.secret | grep -qx 42
kill $!
wait $! || true
# Installing again keeps everything.
before=$(sha256sum /etc/ugarit-dbms/admin.secret /etc/ugarit-dbms/ugarit-server.conf /etc/ugarit-dbms/tls/*)
eval "$2" >/dev/null
[ "$before" = "$(sha256sum /etc/ugarit-dbms/admin.secret /etc/ugarit-dbms/ugarit-server.conf /etc/ugarit-dbms/tls/*)" ]
eval "$3" >/dev/null
[ ! -e "${command%% *}" ]
[ -e /var/lib/ugarit-dbms/data/manifest.json ]
echo SERVICE CHECK OK
"""


def check_installed_service(name: str, package: pathlib.Path, install: str, unit: str, remove: str) -> None:
    """Installs in a copy of this system that is thrown away, and starts the server the way the service does."""
    with tempfile.TemporaryDirectory(dir="/var/tmp") as td:
        base = pathlib.Path(td)
        script = (
            f"mount -t tmpfs tmpfs {base} && cd {base} && mkdir upper work root && "
            f"mount -t overlay overlay -o lowerdir=/,upperdir=upper,workdir=work root && "
            f"mount -t proc proc root/proc && mount --rbind /dev root/dev && "
            f"rm -rf root/tmp root/etc/ugarit-dbms root/var/lib/ugarit-dbms && mkdir -m 1777 root/tmp && "
            f"cp {package.resolve()} root/tmp/ && "
        )
        check = base.parent / f"{base.name}-check.sh"
        check.write_text(INSTALL_CHECK, encoding="utf-8")
        try:
            script += (
                f"cp {check} root/tmp/check.sh && ip link set lo up && "
                f"chroot root sh -ec 'cd /tmp; {install}; sh check.sh {unit} \"{install}\" \"{remove}\"'"
            )
            out = run(["unshare", "--mount", "--pid", "--net", "--fork", "--kill-child", "sh", "-c", script]).stdout
        finally:
            check.unlink()
        assert "SERVICE CHECK OK" in out, out
    print(f"SERVICE VERIFY OK [{name}]: clean install, server start as user ugarit, login, second install, removal")


def run_e2e_sql_check(bin_dir: pathlib.Path, label: str) -> None:
    admin_exe = bin_dir / "ugarit-admin"
    server_exe = bin_dir / "ugarit-server"
    cli_exe = bin_dir / "ugarit-cli"
    for exe in (admin_exe, server_exe, cli_exe):
        assert exe.is_file(), f"Missing installed binary: {exe}"

    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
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
        pw = "LinuxPkgVerifySecret-2026!"

        init_res = run(
            [str(admin_exe), "init", "--data-dir", str(data_dir), "--admin-user", "operator", "--admin-password-stdin", "--keystore-mode", "file0600"],
            input_text=pw + "\n",
        )
        assert "INIT OK" in init_res.stdout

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
                raise RuntimeError(f"[{label}] Server failed: {ready!r}\n{srv.stderr.read()}")
            port = ready.split()[1]

            def cli(sql: str) -> str:
                r = run(
                    [str(cli_exe), "--port", port, "--ca", str(cert), "--user", "operator", "--password-stdin", "--sql", sql],
                    input_text=pw + "\n",
                )
                return r.stdout

            cli("CREATE TABLE col_t (id BIGINT PRIMARY KEY, dept BIGINT, amount BIGINT)")
            cli("CREATE ROW TABLE row_t (dept BIGINT PRIMARY KEY, label TEXT)")
            cli("INSERT INTO row_t VALUES (10, 'eng')")
            cli("INSERT INTO col_t VALUES (1, 10, 25)")
            cli("INSERT INTO col_t VALUES (2, 10, 17)")

            join_out = cli("SELECT r.label, COUNT(*), SUM(c.amount) FROM col_t c INNER JOIN row_t r ON c.dept = r.dept GROUP BY r.label")
            assert "eng\t2\t42" in join_out, f"Unexpected join output: {join_out!r}"

            cli("ALTER TABLE col_t CONVERT TO ROW")
            conv_out = cli("SELECT id, amount FROM col_t WHERE id = 2")
            assert "2\t17" in conv_out, f"Unexpected post-convert output: {conv_out!r}"

            cli("CREATE PROCEDURE p_ping(OUT o_res TABLE (id BIGINT, amount BIGINT)) LANGUAGE UGARITSCRIPT AS BEGIN o_res = SELECT id, amount FROM col_t WHERE id = 1; END")
            call_out = cli("CALL p_ping()")
            assert "1\t25" in call_out, f"Unexpected CALL output: {call_out!r}"
        finally:
            if srv.stdin and not srv.stdin.closed:
                srv.stdin.close()
            rc = srv.wait(timeout=30)
            if rc != 0:
                raise RuntimeError(f"[{label}] Server exited with {rc}: {srv.stderr.read()}")
    print(f"E2E VERIFY OK [{label}]: TLS + v1/v2 SQL (Column/Row Join, Aggregate, Convert, UgaritScript) passed")


def build_deb(root: pathlib.Path, stage_dir: pathlib.Path, out_dir: pathlib.Path, label: str, version: str, verify: bool, force: bool) -> pathlib.Path:
    deb_root = root / "build" / "linux-deb-root"
    if deb_root.exists():
        shutil.rmtree(deb_root)
    (deb_root / "DEBIAN").mkdir(parents=True)
    (deb_root / "usr" / "bin").mkdir(parents=True)
    (deb_root / "usr" / "lib" / "ugarit-dbms").mkdir(parents=True)
    (deb_root / "usr" / "include").mkdir(parents=True)
    (deb_root / "usr" / "share" / "doc" / "ugarit-dbms").mkdir(parents=True)
    (deb_root / "lib" / "systemd" / "system").mkdir(parents=True)
    (deb_root / "etc" / "ugarit-dbms").mkdir(parents=True)

    for exe in ("ugarit-admin", "ugarit-server", "ugarit-cli"):
        dst = deb_root / "usr" / "bin" / exe
        shutil.copy2(stage_dir / "bin" / exe, dst)
        os.chmod(dst, 0o755)
    for lib in (stage_dir / "lib").iterdir():
        shutil.copy2(lib, deb_root / "usr" / "lib" / "ugarit-dbms" / lib.name)
    shutil.copytree(stage_dir / "include" / "ugarit", deb_root / "usr" / "include" / "ugarit")
    for doc in (stage_dir / "share" / "doc" / "UgaritDBMS").iterdir():
        shutil.copy2(doc, deb_root / "usr" / "share" / "doc" / "ugarit-dbms" / doc.name)
    shutil.copy2(root / "packaging" / "linux" / "ugarit-dbms.service", deb_root / "lib" / "systemd" / "system" / "ugarit-dbms.service")
    shutil.copy2(root / "packaging" / "linux" / "ugarit-server.conf.example", deb_root / "etc" / "ugarit-dbms" / "ugarit-server.conf.example")

    shutil.copy2(root / "packaging" / "linux" / "ugarit-dbms-setup", deb_root / SETUP[1:])
    os.chmod(deb_root / SETUP[1:], 0o755)

    depends = shared_library_packages([deb_root / "usr" / "bin" / exe for exe in ("ugarit-admin", "ugarit-server", "ugarit-cli")])
    (deb_root / "DEBIAN" / "control").write_text(
        "Package: ugarit-dbms\n"
        f"Version: {version}-1\n"
        "Section: database\n"
        "Priority: optional\n"
        "Architecture: amd64\n"
        "Maintainer: Ugarit Project <admin@intelligent-business-solutions.com>\n"
        f"Depends: {depends}, openssl, passwd, util-linux\n"
        "Description: UgaritDB Relational and Columnar Database Server\n"
        " High-assurance relational/columnar DBMS with TLS 1.3, MVCC, UgaritScript U1, and C17 SDK.\n",
        encoding="utf-8",
    )
    (deb_root / "DEBIAN" / "conffiles").write_text("/etc/ugarit-dbms/ugarit-server.conf.example\n", encoding="utf-8")

    for script, text in (
        ("postinst", f'if [ "$1" = configure ]; then\n{SETUP}\n{RELOAD}{RESTART}fi\n'),
        ("prerm", f'if [ "$1" = remove ]; then\n{STOP}fi\n'),
        ("postrm", RELOAD),
    ):
        path = deb_root / "DEBIAN" / script
        path.write_text(f"#!/bin/sh\nset -e\n{text}", encoding="utf-8")
        os.chmod(path, 0o755)

    deb_name = f"Ugarit-DBMS-{label}-linux-amd64.deb"
    deb_path = out_dir / deb_name
    run(["dpkg-deb", "--root-owner-group", "--build", str(deb_root), str(deb_path)])
    release_sums.record(deb_path, force)

    if verify:
        run(["dpkg-deb", "--info", str(deb_path)])
        contents = run(["dpkg-deb", "--contents", str(deb_path)]).stdout
        assert "/usr/bin/ugarit-server" in contents
        assert "/lib/systemd/system/ugarit-dbms.service" in contents
        with tempfile.TemporaryDirectory() as td:
            run(["dpkg-deb", "--extract", str(deb_path), td])
            assert (pathlib.Path(td) / "usr" / "include" / "ugarit" / "libugarit.h").is_file()
            run_e2e_sql_check(pathlib.Path(td) / "usr" / "bin", ".deb")
        check_installed_service(".deb", deb_path, f"dpkg -i {deb_path.name}", "/lib/systemd/system/ugarit-dbms.service",
                                "dpkg -P ugarit-dbms")
    return deb_path


def build_rpm(root: pathlib.Path, stage_dir: pathlib.Path, out_dir: pathlib.Path, label: str, version: str, verify: bool, force: bool) -> pathlib.Path:
    rpm_top = root / "build" / "linux-rpm-top"
    if rpm_top.exists():
        shutil.rmtree(rpm_top)
    for d in ("BUILD", "BUILDROOT", "RPMS", "SOURCES", "SPECS", "SRPMS"):
        (rpm_top / d).mkdir(parents=True)

    spec_path = rpm_top / "SPECS" / "ugarit-dbms.spec"
    spec_path.write_text(
        "Name:           ugarit-dbms\n"
        f"Version:        {version}\n"
        "Release:        1\n"
        "Summary:        UgaritDB Relational and Columnar Database Server\n"
        "License:        Proprietary\n"
        "BuildArch:      x86_64\n"
        "Requires(post): shadow-utils, util-linux, openssl\n"
        "%define _binaries_in_noarch_packages_terminate_build 0\n"
        "%global debug_package %{nil}\n\n"
        "%description\n"
        "UgaritDB relational/columnar database server, admin CLI, and C17 SDK.\n\n"
        "%install\n"
        "mkdir -p %{buildroot}/usr/bin %{buildroot}/usr/lib64/ugarit-dbms %{buildroot}/usr/include/ugarit/framework\n"
        "mkdir -p %{buildroot}/usr/lib/ugarit-dbms %{buildroot}/usr/share/doc/ugarit-dbms %{buildroot}/usr/lib/systemd/system %{buildroot}/etc/ugarit-dbms\n"
        f"install -m 0755 {stage_dir}/bin/ugarit-admin %{{buildroot}}/usr/bin/ugarit-admin\n"
        f"install -m 0755 {stage_dir}/bin/ugarit-server %{{buildroot}}/usr/bin/ugarit-server\n"
        f"install -m 0755 {stage_dir}/bin/ugarit-cli %{{buildroot}}/usr/bin/ugarit-cli\n"
        f"cp -a {stage_dir}/lib/* %{{buildroot}}/usr/lib64/ugarit-dbms/\n"
        f"cp -a {stage_dir}/include/ugarit/* %{{buildroot}}/usr/include/ugarit/\n"
        f"cp -a {stage_dir}/share/doc/UgaritDBMS/* %{{buildroot}}/usr/share/doc/ugarit-dbms/\n"
        f"install -m 0644 {root}/packaging/linux/ugarit-dbms.service %{{buildroot}}/usr/lib/systemd/system/ugarit-dbms.service\n"
        f"install -m 0644 {root}/packaging/linux/ugarit-server.conf.example %{{buildroot}}/etc/ugarit-dbms/ugarit-server.conf.example\n"
        f"install -m 0755 {root}/packaging/linux/ugarit-dbms-setup %{{buildroot}}{SETUP}\n\n"
        f"%post\n{SETUP}\n{RELOAD}\n"
        f'%preun\nif [ "$1" = 0 ]; then\n{STOP}fi\n\n'
        f'%postun\n{RELOAD}if [ "$1" -ge 1 ]; then\n{RESTART}fi\n\n'
        "%files\n"
        f"{SETUP}\n"
        "/usr/bin/ugarit-admin\n"
        "/usr/bin/ugarit-server\n"
        "/usr/bin/ugarit-cli\n"
        "/usr/lib64/ugarit-dbms\n"
        "/usr/include/ugarit\n"
        "/usr/share/doc/ugarit-dbms\n"
        "/usr/lib/systemd/system/ugarit-dbms.service\n"
        "%config(noreplace) /etc/ugarit-dbms/ugarit-server.conf.example\n",
        encoding="utf-8",
    )

    run(["rpmbuild", "--define", f"_topdir {rpm_top}", "-bb", str(spec_path)])
    built_rpms = list((rpm_top / "RPMS" / "x86_64").glob("*.rpm"))
    assert len(built_rpms) == 1, f"Expected 1 RPM, found {built_rpms}"
    rpm_name = f"Ugarit-DBMS-{label}-linux-x86_64.rpm"
    rpm_path = out_dir / rpm_name
    shutil.copy2(built_rpms[0], rpm_path)
    release_sums.record(rpm_path, force)

    if verify:
        run(["rpm", "-qpi", str(rpm_path)])
        qpl = run(["rpm", "-qpl", str(rpm_path)]).stdout
        assert "/usr/bin/ugarit-server" in qpl
        assert "/usr/lib/systemd/system/ugarit-dbms.service" in qpl
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td)
            p1 = subprocess.Popen(["rpm2cpio", str(rpm_path)], stdout=subprocess.PIPE)
            p2 = subprocess.Popen(["cpio", "-idm", "--quiet"], stdin=p1.stdout, cwd=str(ex))
            assert p1.stdout is not None
            p1.stdout.close()
            rc1 = p1.wait()
            rc2 = p2.wait()
            if rc1 != 0 or rc2 != 0:
                raise RuntimeError(f"rpm2cpio/cpio failed: rc1={rc1}, rc2={rc2}")
            assert (ex / "usr" / "include" / "ugarit" / "libugarit.h").is_file()
            run_e2e_sql_check(ex / "usr" / "bin", ".rpm")
        # --nodeps, because a Debian build machine has no rpm database.
        check_installed_service(".rpm", rpm_path, f"rpm -U --force --nodeps {rpm_path.name}",
                                "/usr/lib/systemd/system/ugarit-dbms.service", "rpm -e ugarit-dbms")
        print("RPM VERIFY OK: rpm -qpi/-qpl + rpm2cpio + E2E SQL passed")
    return rpm_path


def build_tarball(root: pathlib.Path, stage_dir: pathlib.Path, out_dir: pathlib.Path, label: str, verify: bool, force: bool) -> pathlib.Path:
    bundle_name = f"Ugarit-DBMS-{label}-linux-x86_64"
    tar_stage = root / "build" / "linux-tar-stage" / bundle_name
    if tar_stage.parent.exists():
        shutil.rmtree(tar_stage.parent)
    shutil.copytree(stage_dir, tar_stage)
    for script_name in ("install.sh", "uninstall.sh"):
        dst = tar_stage / script_name
        shutil.copy2(root / "packaging" / "linux" / script_name, dst)
        os.chmod(dst, 0o755)

    tar_name = f"{bundle_name}.tar.gz"
    tar_path = out_dir / tar_name
    with tarfile.open(tar_path, "w:gz") as tf:
        tf.add(tar_stage, arcname=bundle_name)
    release_sums.record(tar_path, force)

    if verify:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            extract_dir = tmp / "extracted"
            prefix_dir = tmp / "prefix"
            extract_dir.mkdir()
            with tarfile.open(tar_path, "r:gz") as tf:
                tf.extractall(extract_dir)
            bundle_root = extract_dir / bundle_name
            run(["bash", str(bundle_root / "install.sh"), "--prefix", str(prefix_dir)])
            assert (prefix_dir / "include" / "ugarit" / "libugarit.h").is_file()
            run_e2e_sql_check(prefix_dir / "bin", ".tar.gz")
            run(["bash", str(bundle_root / "uninstall.sh"), "--prefix", str(prefix_dir)])
            assert not (prefix_dir / "bin" / "ugarit-server").exists(), "uninstall.sh left binary behind"
        check_installed_service(".tar.gz", tar_path,
                                f"tar -xzf {tar_name}; bash {bundle_name}/install.sh --prefix /usr/local --service",
                                "/etc/systemd/system/ugarit-dbms.service", f"bash {bundle_name}/uninstall.sh")
        print("TAR.GZ VERIFY OK: install.sh + E2E SQL + uninstall.sh clean")
    return tar_path


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", required=True, help="Artifact label, e.g. v2")
    ap.add_argument("--version", default="1.0.0", help="Package version (x.y.z)")
    ap.add_argument("--verify", action="store_true", help="Verify .deb, .rpm, and .tar.gz end-to-end")
    ap.add_argument("--force", action="store_true", help="Overwrite existing sidecars")
    ap.add_argument("--out-dir", default=None, help="Output directory (defaults to releases-zips/)")
    args = ap.parse_args()

    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]*", args.label):
        ap.error("Invalid label")
    if not re.fullmatch(r"\d+\.\d+\.\d+", args.version):
        ap.error("Invalid version")

    run(["cmake", "--preset", "linux-clang-release"], cwd=str(root))
    run(["cmake", "--build", "--preset", "linux-clang-release"], cwd=str(root))

    stage_dir = root / "build" / "linux-pkg-stage"
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    run(["cmake", "--install", str(root / "build" / "linux-clang-release"), "--prefix", str(stage_dir)])
    write_sbom.write(stage_dir)

    out_dir = pathlib.Path(args.out_dir) if args.out_dir else (root / "releases-zips")
    out_dir.mkdir(parents=True, exist_ok=True)

    build_deb(root, stage_dir, out_dir, args.label, args.version, args.verify, args.force)
    build_rpm(root, stage_dir, out_dir, args.label, args.version, args.verify, args.force)
    build_tarball(root, stage_dir, out_dir, args.label, args.verify, args.force)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
