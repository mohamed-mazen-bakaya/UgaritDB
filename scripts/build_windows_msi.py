#!/usr/bin/env python3
"""Build, package, and optionally verify the Windows x64 .msi installer using WiX/wixl."""
import argparse
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
import xml.sax.saxutils as xmlutil

GUID_NS = uuid.UUID("9c0c8e90-7a12-4a45-8c8f-3a0d12a34b56")
MSYS_BIN = pathlib.Path(os.environ.get("UGARIT_MSYS2_BIN") or r"C:\msys64\clang64\bin")


def run(cmd: list[str], env: dict[str, str] | None = None, input_text: str | None = None, cwd: str | None = None) -> subprocess.CompletedProcess:
    p = subprocess.run(cmd, env=env, input=input_text, text=True, capture_output=True, cwd=cwd)
    if p.returncode != 0:
        raise RuntimeError(f"Command failed ({p.returncode}): {' '.join(cmd)}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p


def collect_msys_runtime_dlls(bin_dir: pathlib.Path, env: dict[str, str]) -> list[str]:
    queue = [bin_dir / exe for exe in ("ugarit-server.exe", "ugarit-admin.exe", "ugarit-cli.exe")]
    seen: set[str] = set()
    bundled: list[str] = []
    objdump = str(MSYS_BIN / "llvm-objdump.exe")

    while queue:
        target = queue.pop(0)
        p = run([objdump, "-p", str(target)], env=env)
        for dll in re.findall(r"DLL Name:\s+(\S+)", p.stdout):
            key = dll.lower()
            if key in seen:
                continue
            seen.add(key)
            candidate = MSYS_BIN / dll
            if candidate.is_file():
                dst = bin_dir / candidate.name
                shutil.copy2(candidate, dst)
                bundled.append(candidate.name)
                queue.append(dst)
    return sorted(bundled)


def make_component(comp_id: str, file_id: str, src: pathlib.Path) -> str:
    guid = str(uuid.uuid5(GUID_NS, f"{comp_id}:{src.name}")).upper()
    src_attr = xmlutil.quoteattr(str(src))
    return (
        f'      <Component Id="{comp_id}" Guid="{guid}" Win64="yes">\n'
        f'        <File Id="{file_id}" Source={src_attr} KeyPath="yes" />\n'
        f"      </Component>"
    )


def build_components(prefix: str, files: list[pathlib.Path], refs: list[str]) -> str:
    blocks = []
    for idx, f in enumerate(sorted(files), start=1):
        cid = f"Cmp{prefix}{idx}"
        fid = f"File{prefix}{idx}"
        blocks.append(make_component(cid, fid, f))
        refs.append(f'      <ComponentRef Id="{cid}" />')
    return "\n".join(blocks)


def verify_msi(msi_path: pathlib.Path, msys_env: dict[str, str]) -> None:
    msiinfo = str(MSYS_BIN / "msiinfo.exe")
    suminfo = run([msiinfo, "suminfo", str(msi_path)], env=msys_env)
    tables = run([msiinfo, "tables", str(msi_path)], env=msys_env)
    print(f"msiinfo tables: {' '.join(tables.stdout.split())}")
    assert "Ugarit-DBMS" in suminfo.stdout

    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        extract_dir = tmp / "extracted"
        extract_dir.mkdir()
        run(["msiexec", "/a", str(msi_path.resolve()), "/qn", f"TARGETDIR={extract_dir.resolve()}"])

        installed_root = extract_dir / "PFiles64" / "Ugarit-DBMS"
        if not installed_root.is_dir():
            installed_root = extract_dir / "Ugarit-DBMS"
        bin_dir = installed_root / "bin"
        admin_exe = bin_dir / "ugarit-admin.exe"
        server_exe = bin_dir / "ugarit-server.exe"
        cli_exe = bin_dir / "ugarit-cli.exe"
        assert admin_exe.is_file(), f"Missing extracted binary: {admin_exe}"
        assert server_exe.is_file(), f"Missing extracted binary: {server_exe}"
        assert cli_exe.is_file(), f"Missing extracted binary: {cli_exe}"
        assert (installed_root / "include" / "ugarit" / "libugarit.h").is_file()
        assert (installed_root / "scripts" / "Install-UgaritService.ps1").is_file()

        # Verify extracted binaries run with ZERO MSYS2 directories on PATH.
        clean_env = {
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", r"C:\Windows"),
            "WINDIR": os.environ.get("WINDIR", r"C:\Windows"),
            "TEMP": os.environ.get("TEMP", str(tmp)),
            "TMP": os.environ.get("TMP", str(tmp)),
            "PATH": r"C:\Windows\System32;C:\Windows",
        }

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
        run(
            [
                str(MSYS_BIN / "openssl.exe"),
                "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(cert), "-days", "7", "-config", str(cnf),
            ],
            env=msys_env,
        )
        identity = run(["whoami", "/user", "/fo", "csv", "/nh"]).stdout
        sid = re.search(r"S-1-[0-9-]+", identity)[0]
        run(["icacls", str(key), "/inheritance:r", "/grant:r", f"*{sid}:F"])

        data_dir = tmp / "data"
        dpapi_file = tmp / "admin.dpapi"
        conf_file = tmp / "ugarit-server.conf"
        pw = "InstallerVerifySecret-2026!"

        init_res = run(
            [
                str(admin_exe), "init",
                "--data-dir", str(data_dir),
                "--admin-user", "operator",
                "--admin-password-stdin",
                "--keystore-mode", "dpapi",
            ],
            env=clean_env,
            input_text=pw + "\n",
        )
        assert "INIT OK" in init_res.stdout

        prot_res = run(
            [str(admin_exe), "protect-secret", "--out", str(dpapi_file)],
            env=clean_env,
            input_text=pw + "\n",
        )
        assert "PROTECT_SECRET OK" in prot_res.stdout

        conf_file.write_text(
            f"data_dir = {data_dir}\n"
            "listen = 127.0.0.1\n"
            "port = 0\n"
            f"cert = {cert}\n"
            f"key = {key}\n"
            "admin_user = operator\n"
            f"admin_password_dpapi_file = {dpapi_file}\n"
            "keystore_mode = dpapi\n",
            encoding="utf-8",
        )

        srv = subprocess.Popen(
            [str(server_exe), "--config", str(conf_file), "--exit-on-stdin-eof"],
            env=clean_env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            ready = srv.stdout.readline().strip()
            if not ready.startswith("READY "):
                raise RuntimeError(f"Extracted server failed: {ready!r}\n{srv.stderr.read()}")
            port = ready.split()[1]
            run(
                [
                    str(cli_exe), "--port", port, "--ca", str(cert),
                    "--user", "operator", "--password-stdin",
                    "--sql", "CREATE TABLE t (id BIGINT PRIMARY KEY, name TEXT)",
                ],
                env=clean_env,
                input_text=pw + "\n",
            )
            run(
                [
                    str(cli_exe), "--port", port, "--ca", str(cert),
                    "--user", "operator", "--password-stdin",
                    "--sql", "INSERT INTO t VALUES (1, 'msi-ok')",
                ],
                env=clean_env,
                input_text=pw + "\n",
            )
            sel = run(
                [
                    str(cli_exe), "--port", port, "--ca", str(cert),
                    "--user", "operator", "--password-stdin",
                    "--sql", "SELECT id, name FROM t WHERE id = 1",
                ],
                env=clean_env,
                input_text=pw + "\n",
            )
            assert "1\tmsi-ok" in sel.stdout
        finally:
            if srv.stdin and not srv.stdin.closed:
                srv.stdin.close()
            rc = srv.wait(timeout=30)
            if rc != 0:
                raise RuntimeError(f"Extracted server exited with {rc}: {srv.stderr.read()}")
    print("MSI VERIFY OK: msiexec /a extraction + clean-PATH DPAPI/TLS/SQL passed")


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", required=True, help="Artifact label, e.g. v1-D6-r3 or v1")
    ap.add_argument("--version", default="2.0.0", help="MSI product version (x.y.z)")
    ap.add_argument("--verify", action="store_true", help="Verify MSI via msiinfo and msiexec /a")
    ap.add_argument("--force", action="store_true", help="Overwrite existing MSI sidecar")
    args = ap.parse_args()

    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]*", args.label):
        ap.error("Invalid label")
    if not re.fullmatch(r"\d+\.\d+\.\d+", args.version):
        ap.error("Invalid version (expected x.y.z)")

    env = os.environ.copy()
    env["PATH"] = str(MSYS_BIN) + os.pathsep + env.get("PATH", "")

    run(["cmake", "--preset", "windows-clang-release"], env=env, cwd=str(root))
    run(["cmake", "--build", "--preset", "windows-clang-release"], env=env, cwd=str(root))

    stage_dir = root / "build" / "windows-msi-stage"
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    run(["cmake", "--install", str(root / "build" / "windows-clang-release"), "--prefix", str(stage_dir)], env=env)

    dlls = collect_msys_runtime_dlls(stage_dir / "bin", env)
    print(f"Bundled runtime DLLs ({len(dlls)}): {', '.join(dlls)}")

    refs: list[str] = []
    bin_xml = build_components("Bin", list((stage_dir / "bin").iterdir()), refs)
    inc_u_xml = build_components("IncUgarit", list((stage_dir / "include" / "ugarit").glob("*.h")), refs)
    inc_fw_xml = build_components("IncFw", list((stage_dir / "include" / "ugarit" / "framework").glob("*.h")), refs)
    lib_xml = build_components("Lib", list((stage_dir / "lib").iterdir()), refs)
    script_xml = build_components("Script", list((stage_dir / "share" / "ugarit-dbms" / "windows").glob("*.ps1")), refs)
    cfg_xml = build_components("Cfg", list((stage_dir / "share" / "ugarit-dbms" / "windows").glob("*.example")), refs)
    doc_xml = build_components("Doc", list((stage_dir / "share" / "doc" / "UgaritDBMS").iterdir()), refs)

    tpl = (root / "packaging" / "windows" / "UgaritDBMS.wxs.in").read_text(encoding="utf-8")
    wxs_text = (
        tpl.replace("@VERSION@", args.version)
        .replace("@BIN_COMPONENTS@", bin_xml)
        .replace("@INC_UGARIT_COMPONENTS@", inc_u_xml)
        .replace("@INC_FW_COMPONENTS@", inc_fw_xml)
        .replace("@LIB_COMPONENTS@", lib_xml)
        .replace("@SCRIPT_COMPONENTS@", script_xml)
        .replace("@CONFIG_COMPONENTS@", cfg_xml)
        .replace("@DOC_COMPONENTS@", doc_xml)
        .replace("@COMPONENT_REFS@", "\n".join(refs))
    )

    wxs_path = root / "build" / "UgaritDBMS.wxs"
    wxs_path.write_text(wxs_text, encoding="utf-8")

    out_dir = root / "releases-zips"
    out_dir.mkdir(parents=True, exist_ok=True)
    msi_name = f"Ugarit-DBMS-{args.label}-win64.msi"
    msi_path = out_dir / msi_name
    sidecar = out_dir / f"{msi_name}.sha256"
    if sidecar.exists() and not args.force:
        raise FileExistsError(f"Refusing to overwrite existing sidecar: {sidecar}")

    run([str(MSYS_BIN / "wixl.exe"), "-a", "x64", "-o", str(msi_path), str(wxs_path)], env=env)

    sha256 = hashlib.sha256(msi_path.read_bytes()).hexdigest()
    size_bytes = msi_path.stat().st_size
    sidecar.write_text(f"{sha256}  {msi_name}\n", encoding="utf-8")

    sums_path = out_dir / "SHA256SUMS.txt"
    lines = []
    if sums_path.is_file():
        for line in sums_path.read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.strip().endswith(msi_name):
                lines.append(line.strip())
    lines.append(f"{sha256}  {msi_name}")
    lines.sort(key=lambda l: l.split(maxsplit=1)[1])
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"MSI PACKAGED: {msi_path} | bytes={size_bytes} | sha256={sha256}")
    if args.verify:
        verify_msi(msi_path, env)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
