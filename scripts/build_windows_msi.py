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
import zipfile

GUID_NS = uuid.UUID("9c0c8e90-7a12-4a45-8c8f-3a0d12a34b56")
MSYS_BIN = pathlib.Path(os.environ.get("UGARIT_MSYS2_BIN") or r"C:\msys64\clang64\bin")

import connectors
import release_sums
import write_sbom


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


ODBC_KEY = r"SOFTWARE\ODBC\ODBCINST.INI"
ODBC_VALUES = {"Driver": "[#{0}]", "Setup": "[#{0}]", "APILevel": "1", "ConnectFunctions": "YYN",
               "DriverODBCVer": "03.80", "FileUsage": "0", "SQLLevel": "1"}


def connector_xml(package: pathlib.Path) -> dict[str, str]:
    """The parts of the template for the connectors: their files, features and the page with the checkboxes."""
    tree: dict = {}
    components: dict[str, list[str]] = {}
    for name in ("client", *connectors.CONNECTORS):
        for place, source in connectors.files(package, name, "connectors").items():
            key = hashlib.sha256(place.encode()).hexdigest()[:16]
            registry = ""
            if place.endswith("/ugaritodbc.dll"):
                values = [(rf"{ODBC_KEY}\UgaritDB", item, value.format(f"File{key}")) for item, value in ODBC_VALUES.items()]
                registry = "".join(
                    f'<RegistryValue Root="HKLM" Key="{path}" Name="{item}" Type="string" Value="{value}" />\n'
                    for path, item, value in (*values, (rf"{ODBC_KEY}\ODBC Drivers", "UgaritDB", "Installed")))
            component = (
                f'<Component Id="Cmp{key}" Guid="{str(uuid.uuid5(GUID_NS, place)).upper()}" Win64="yes">\n'
                f'<File Id="File{key}" Source={xmlutil.quoteattr(str(source))} KeyPath="yes" />\n{registry}</Component>\n')
            *folders, _ = place.split("/")
            node = tree
            for folder in folders:
                node = node.setdefault(folder, {})
            node.setdefault("", []).append(component)
            components.setdefault(name, []).append(f'<ComponentRef Id="Cmp{key}" />')

    def directories(node: dict, path: str) -> str:
        text = "".join(node.get("", []))
        for folder, child in node.items():
            if folder:
                place = f"{path}/{folder}"
                key = hashlib.sha256(place.encode()).hexdigest()[:16]
                text += f'<Directory Id="Dir{key}" Name="{folder}">\n{directories(child, place)}</Directory>\n'
        return text

    parts = {"DIRECTORIES": directories({"connectors": tree["connectors"]}, ""),
             "BIN": "".join(tree["bin"][""]), "LIB": "".join(tree["lib"][""]),
             "FEATURES": "", "CHECKBOXES": "", "CHOICE": "", "STATES": ""}
    for index, (name, (title, purpose)) in enumerate(connectors.CONNECTORS.items()):
        feature, chosen = f"Connector_{name}", f"CONNECTOR_{name.upper()}"
        refs = components[name] + (components["client"] if name in connectors.NEED_CLIENT else [])
        parts["FEATURES"] += f'<Feature Id="{feature}" Title="{title}" Level="100">\n{"".join(refs)}\n</Feature>\n'
        parts["CHECKBOXES"] += (
            f'<Control Id="{feature}" Type="CheckBox" X="25" Y="{58 + 23 * index}" Width="320" Height="18" '
            f'CheckBoxValue="1" Property="{chosen}" Text="{title}, {purpose}" />\n')
        parts["CHOICE"] += (
            f'<Publish Event="AddLocal" Value="{feature}" Order="{2 * index + 1}" Condition="{chosen}" />\n'
            f'<Publish Event="Remove" Value="{feature}" Order="{2 * index + 2}" Condition="NOT {chosen}" />\n')
        # Tick what an older version, the command line or this installation has.
        parts["STATES"] += "".join(
            f'<Publish Dialog="{dialog}" Control="{control}" Property="{chosen}" Value="1" Order="{index + 1}" '
            f'Condition="{state}{feature} = 3" />\n'
            for dialog, control, state in (("WelcomeDlg", "Next", "&amp;"), ("MaintenanceTypeDlg", "ChangeButton", "!")))
    return parts


def verify_installed_tree(installed_root: pathlib.Path, msys_env: dict[str, str], label: str) -> None:
    bin_dir = installed_root / "bin"
    admin_exe = bin_dir / "ugarit-admin.exe"
    server_exe = bin_dir / "ugarit-server.exe"
    cli_exe = bin_dir / "ugarit-cli.exe"
    assert admin_exe.is_file(), f"[{label}] Missing binary: {admin_exe}"
    assert server_exe.is_file(), f"[{label}] Missing binary: {server_exe}"
    assert cli_exe.is_file(), f"[{label}] Missing binary: {cli_exe}"
    assert (installed_root / "include" / "ugarit" / "libugarit.h").is_file()
    assert list(installed_root.rglob("dbtest.sql")), f"[{label}] Missing dbtest.sql"
    ps_script = installed_root / "scripts" / "Install-UgaritService.ps1"
    if not ps_script.is_file():
        ps_script = installed_root / "share" / "ugarit-dbms" / "windows" / "Install-UgaritService.ps1"
    assert ps_script.is_file(), f"[{label}] Missing Install-UgaritService.ps1"

    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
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
        sample = run(
            [str(admin_exe), "create-dbtest", "--data-dir", str(tmp / "dbtest"), "--admin-user", "operator",
             "--admin-password-stdin", "--keystore-mode", "dpapi"],
            env=clean_env,
            input_text=pw + "\n",
        )
        assert "CREATE_DBTEST OK" in sample.stdout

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
                raise RuntimeError(f"[{label}] Extracted server failed: {ready!r}\n{srv.stderr.read()}")
            port = ready.split()[1]

            def cli(sql: str) -> str:
                r = run(
                    [
                        str(cli_exe), "--port", port, "--ca", str(cert),
                        "--user", "operator", "--password-stdin",
                        "--sql", sql,
                    ],
                    env=clean_env,
                    input_text=pw + "\n",
                )
                return r.stdout

            cli("CREATE TABLE col_t (id BIGINT PRIMARY KEY, dept BIGINT, amount BIGINT)")
            cli("CREATE ROW TABLE row_t (dept BIGINT PRIMARY KEY, label TEXT)")
            cli("INSERT INTO row_t VALUES (10, 'msi-ok')")
            cli("INSERT INTO col_t VALUES (1, 10, 25)")
            cli("INSERT INTO col_t VALUES (2, 10, 17)")

            join_out = cli("SELECT r.label, COUNT(*), SUM(c.amount) FROM col_t c INNER JOIN row_t r ON c.dept = r.dept GROUP BY r.label")
            assert "msi-ok\t2\t42" in join_out, f"[{label}] Unexpected join output: {join_out!r}"

            cli("ALTER TABLE col_t CONVERT TO ROW")
            conv_out = cli("SELECT id, amount FROM col_t WHERE id = 2")
            assert "2\t17" in conv_out, f"[{label}] Unexpected post-convert output: {conv_out!r}"

            cli("CREATE PROCEDURE p_ping(OUT o_res TABLE (id BIGINT, amount BIGINT)) LANGUAGE UGARITSCRIPT AS BEGIN o_res = SELECT id, amount FROM col_t WHERE id = 1; END")
            call_out = cli("CALL p_ping()")
            assert "1\t25" in call_out, f"[{label}] Unexpected CALL output: {call_out!r}"
        finally:
            if srv.stdin and not srv.stdin.closed:
                srv.stdin.close()
            rc = srv.wait(timeout=30)
            if rc != 0:
                raise RuntimeError(f"[{label}] Extracted server exited with {rc}: {srv.stderr.read()}")
    print(f"WIN VERIFY OK [{label}]: clean-PATH DPAPI + TLS + v1/v2 SQL passed")


def generate_license_rtf(license_txt_path: pathlib.Path, out_rtf_path: pathlib.Path) -> None:
    raw = license_txt_path.read_text(encoding="utf-8", errors="replace")
    escaped = raw.replace("\\", "\\\\").replace("{", "\\{").replace("}", "\\}")
    rtf_body = "\\par\n".join(escaped.splitlines())
    out_rtf_path.write_text(
        "{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Segoe UI;}}\\fs18\n" + rtf_body + "\n}\n",
        encoding="ascii",
        errors="replace",
    )


def verify_msi(msi_path: pathlib.Path, msys_env: dict[str, str]) -> None:
    msiinfo = str(MSYS_BIN / "msiinfo.exe")
    suminfo = run([msiinfo, "suminfo", str(msi_path)], env=msys_env)
    tables = run([msiinfo, "tables", str(msi_path)], env=msys_env)
    table_list = tables.stdout.split()
    print(f"msiinfo tables: {' '.join(table_list)}")
    assert "UgaritDB" in suminfo.stdout
    for req_table in ("Dialog", "Control", "ControlEvent", "InstallUISequence"):
        assert req_table in table_list, f"Missing MSI wizard UI table: {req_table}"

    dialogs = run([msiinfo, "export", str(msi_path), "Dialog"], env=msys_env).stdout
    for dlg in (
        "WelcomeDlg",
        "UgaritLicenseDlg",
        "ConnectorsDlg",
        "VerifyReadyDlg",
        "ProgressDlg",
        "ExitDialog",
        "MaintenanceWelcomeDlg",
        "MaintenanceTypeDlg",
    ):
        assert dlg in dialogs, f"Missing MSI wizard dialog: {dlg}"

    upgrade_tbl = run([msiinfo, "export", str(msi_path), "Upgrade"], env=msys_env).stdout
    assert "SAME_VERSION_INSTALLED" in upgrade_tbl and "\t770\t" in upgrade_tbl, f"Missing SAME_VERSION_INSTALLED in Upgrade table:\n{upgrade_tbl}"
    assert "WIX_UPGRADE_DETECTED" in upgrade_tbl and "WIX_DOWNGRADE_DETECTED" in upgrade_tbl, f"Missing MajorUpgrade rows in Upgrade table:\n{upgrade_tbl}"

    lc_tbl = run([msiinfo, "export", str(msi_path), "LaunchCondition"], env=msys_env).stdout
    assert "Installed OR NOT SAME_VERSION_INSTALLED" in lc_tbl, f"Missing same-version LaunchCondition:\n{lc_tbl}"
    assert "[ProductName] [ProductVersion] is already installed. Uninstall it first." in lc_tbl, f"Missing same-version message:\n{lc_tbl}"
    assert "NOT WIX_DOWNGRADE_DETECTED" in lc_tbl, f"Missing downgrade LaunchCondition:\n{lc_tbl}"

    prop_tbl = run([msiinfo, "export", str(msi_path), "Property"], env=msys_env).stdout
    assert "SAME_VERSION_INSTALLED" in prop_tbl, f"Missing SAME_VERSION_INSTALLED in Property/SecureCustomProperties:\n{prop_tbl}"

    environment = run([msiinfo, "export", str(msi_path), "Environment"], env=msys_env).stdout
    assert "\t=-*PATH\t" in environment, f"Removing the program would leave its folder in the PATH:\n{environment}"

    features = run([msiinfo, "export", str(msi_path), "Feature"], env=msys_env).stdout
    for name in connectors.CONNECTORS:
        assert re.search(rf"^Connector_{name}\tProductFeature\t.*\t100\t", features, re.MULTILINE), f"Wrong feature for {name}:\n{features}"
    registry = run([msiinfo, "export", str(msi_path), "Registry"], env=msys_env).stdout
    assert f"{ODBC_KEY}\\UgaritDB\tDriver\t[#File" in registry, f"The ODBC driver is not registered:\n{registry}"

    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        extract_dir = tmp / "extracted"
        extract_dir.mkdir()
        # msiexec takes no forward slashes, which the Python of MSYS2 can write.
        source, target = (str(path.resolve()).replace("/", "\\") for path in (msi_path, extract_dir))
        run(["msiexec", "/a", source, "/qn", f"TARGETDIR={target}"])

        installed_root = extract_dir / "PFiles64" / "Ugarit-DBMS"
        if not installed_root.is_dir():
            installed_root = extract_dir / "Ugarit-DBMS"
        verify_installed_tree(installed_root, msys_env, "win64.msi")
        for place in ("bin/ugarit_client.dll", "lib/libugarit_client.dll.a", "connectors/odbc/ugaritodbc.dll",
                      "connectors/jdbc/ugarit-jdbc.jar", "connectors/dbgate-plugin-ugarit/dist/backend.js",
                      "connectors/go/ugarit.go", "connectors/rust/src/lib.rs"):
            assert (installed_root / place).is_file(), f"Missing file of a connector: {place}"
        assert list((installed_root / "connectors" / "python").glob("*.whl")), "Missing Python wheel"
        for name in ("ugarit-pgproxy", "ugarit-mysqlproxy"):
            proxy = subprocess.run([str(installed_root / "bin" / f"{name}.exe"), "--help"], capture_output=True, text=True,
                                   env={"SYSTEMROOT": os.environ["SYSTEMROOT"], "PATH": r"C:\Windows\System32"})
            assert "--upstream-port" in proxy.stdout + proxy.stderr, f"{name} does not start: {proxy}"


def build_portable_zip(stage_dir: pathlib.Path, out_dir: pathlib.Path, label: str, force: bool) -> pathlib.Path:
    bundle_name = f"Ugarit-DBMS-{label}-win64"
    zip_path = out_dir / f"{bundle_name}.zip"
    if zip_path.exists() and force:
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for p in sorted(stage_dir.rglob("*")):
            if p.is_file():
                rel = p.relative_to(stage_dir).as_posix()
                zf.write(p, f"{bundle_name}/{rel}")
    release_sums.record(zip_path, force)
    return zip_path


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", required=True, help="Artifact label, e.g. v1-D6-r3 or v1")
    ap.add_argument("--connectors", type=pathlib.Path, required=True, help="Connectors package for win64 (.zip) of the same version")
    ap.add_argument("--version", default="1.0.0", help="MSI product version (x.y.z)")
    ap.add_argument("--verify", action="store_true", help="Verify MSI via msiinfo and msiexec /a")
    ap.add_argument("--portable-zip", action="store_true", help="Also emit portable win64 .zip bundle")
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
    write_sbom.write(stage_dir, str(MSYS_BIN / "openssl.exe"))

    package = connectors.unpack(args.connectors, root / "build" / "windows-msi-connectors")
    for dll in (package / "bin").glob("lib*.dll"):
        assert (stage_dir / "bin" / dll.name).is_file(), f"The connectors need {dll.name}, which UgaritDB does not install"
    parts = connector_xml(package)

    refs: list[str] = []
    bin_xml = build_components("Bin", list((stage_dir / "bin").iterdir()), refs)
    inc_u_xml = build_components("IncUgarit", list((stage_dir / "include" / "ugarit").glob("*.h")), refs)
    inc_fw_xml = build_components("IncFw", list((stage_dir / "include" / "ugarit" / "framework").glob("*.h")), refs)
    lib_xml = build_components("Lib", list((stage_dir / "lib").iterdir()), refs)
    script_xml = build_components("Script", list((stage_dir / "share" / "ugarit-dbms" / "windows").glob("*.ps1")), refs)
    cfg_xml = build_components("Cfg", list((stage_dir / "share" / "ugarit-dbms" / "windows").glob("*.example")), refs)
    doc_xml = build_components("Doc", list((stage_dir / "share" / "doc" / "UgaritDBMS").iterdir()), refs)

    license_rtf = root / "build" / "License.rtf"
    generate_license_rtf(root / "LICENSE", license_rtf)

    tpl = (root / "packaging" / "windows" / "UgaritDBMS.wxs.in").read_text(encoding="utf-8")
    wxs_text = (
        tpl.replace("@VERSION@", args.version)
        .replace("@LICENSE_RTF@", str(license_rtf))
        .replace("@BIN_COMPONENTS@", f"{bin_xml}\n{parts['BIN']}")
        .replace("@INC_UGARIT_COMPONENTS@", inc_u_xml)
        .replace("@INC_FW_COMPONENTS@", inc_fw_xml)
        .replace("@LIB_COMPONENTS@", f"{lib_xml}\n{parts['LIB']}")
        .replace("@SCRIPT_COMPONENTS@", script_xml)
        .replace("@CONFIG_COMPONENTS@", cfg_xml)
        .replace("@DOC_COMPONENTS@", doc_xml)
        .replace("@COMPONENT_REFS@", "\n".join(refs))
    )
    for part in ("DIRECTORIES", "FEATURES", "CHECKBOXES", "CHOICE", "STATES"):
        wxs_text = wxs_text.replace(f"@CONNECTOR_{part}@", parts[part])

    wxs_path = root / "build" / "UgaritDBMS.wxs"
    wxs_path.write_text(wxs_text, encoding="utf-8")

    out_dir = root / "releases-zips"
    out_dir.mkdir(parents=True, exist_ok=True)
    msi_name = f"Ugarit-DBMS-{args.label}-win64.msi"
    msi_path = out_dir / msi_name
    sidecar = out_dir / f"{msi_name}.sha256"
    if sidecar.exists() and not args.force:
        raise FileExistsError(f"Refusing to overwrite existing sidecar: {sidecar}")

    run([str(MSYS_BIN / "wixl.exe"), "-a", "x64", "--ext", "ui", "-o", str(msi_path), str(wxs_path)], env=env)

    release_sums.record(msi_path, args.force)
    if args.verify:
        verify_msi(msi_path, env)
    if args.portable_zip:
        pzip = build_portable_zip(stage_dir, out_dir, args.label, args.force)
        if args.verify:
            with tempfile.TemporaryDirectory() as td:
                ex = pathlib.Path(td)
                with zipfile.ZipFile(pzip, "r") as zf:
                    zf.extractall(ex)
                verify_installed_tree(ex / f"Ugarit-DBMS-{args.label}-win64", env, "win64.zip")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
