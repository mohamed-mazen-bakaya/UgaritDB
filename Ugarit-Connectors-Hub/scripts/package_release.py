#!/usr/bin/env python3
"""Build the connectors package on its own: a .zip on Windows, a .tar.gz on Linux."""
import argparse
import hashlib
import os
import pathlib
import platform
import re
import shutil
import subprocess
import tarfile
import zipfile

from build_wheel import build as build_wheel

MSYS_BIN = pathlib.Path(os.environ.get("UGARIT_MSYS2_BIN") or r"C:\msys64\clang64\bin")


def bundle_msys_dlls(bin_dir: pathlib.Path) -> None:
    queue = [*bin_dir.glob("*.exe"), *bin_dir.glob("*.dll")]
    seen: set[str] = set()
    while queue:
        dump = subprocess.run([str(MSYS_BIN / "llvm-objdump.exe"), "-p", str(queue.pop())],
                              check=True, capture_output=True, text=True).stdout
        for dll in re.findall(r"DLL Name:\s+(\S+)", dump):
            source = MSYS_BIN / dll
            if dll.lower() not in seen and source.is_file():
                queue.append(pathlib.Path(shutil.copy2(source, bin_dir / source.name)))
            seen.add(dll.lower())


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--label", required=True, help="Release label, e.g. v1")
    ap.add_argument("--build-dir", type=pathlib.Path, help="Existing release build (default: configure and build)")
    ap.add_argument("--out-dir", type=pathlib.Path, default=root / "releases-zips")
    ap.add_argument("--jdbc", type=pathlib.Path, required=True, help="Output folder of connectors/jdbc/build.py")
    ap.add_argument("--jobs", type=int, default=2, help="Parallel compile jobs")
    args = ap.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]*", args.label):
        ap.error("Invalid label")

    windows = os.name == "nt"
    build_dir = args.build_dir
    if build_dir is None:
        preset = "windows-clang-release" if windows else "linux-clang-release"
        subprocess.run(["cmake", "--preset", preset], cwd=root, check=True)
        subprocess.run(["cmake", "--build", "--preset", preset, "-j", str(args.jobs)], cwd=root, check=True)
        build_dir = root / "build" / preset

    target = "win64" if windows else f"linux-{platform.machine()}"
    name = f"Ugarit-Connectors-{args.label}-{target}"
    args.out_dir.mkdir(parents=True, exist_ok=True)
    archive = args.out_dir / f"{name}{'.zip' if windows else '.tar.gz'}"
    sidecar = args.out_dir / f"{archive.name}.sha256"
    if archive.exists() or sidecar.exists():
        raise FileExistsError(f"Refusing to overwrite {archive}")

    stage = root / "build" / "package" / name
    if stage.exists():
        shutil.rmtree(stage)
    subprocess.run(["cmake", "--install", str(build_dir), "--prefix", str(stage)], check=True)
    if windows:
        bundle_msys_dlls(stage / "bin")
        client = stage / "python-libraries"
        client.mkdir()
        shutil.copy2(stage / "bin" / "ugarit_client.dll", client)
        bundle_msys_dlls(client)
        build_wheel(stage / "python", sorted(client.iterdir()))
        shutil.rmtree(client)
    else:
        build_wheel(stage / "python", [stage / "lib" / "libugarit_client.so"])
    shutil.copy2(root / "connectors" / "python" / "README.md", stage / "python")
    plugin = root / "connectors" / "dbgate-plugin"
    subprocess.run(["node", "build.js"], cwd=plugin, check=True)
    shutil.copytree(plugin / "dist", stage / "dbgate-plugin-ugarit" / "dist")
    for file in ("package.json", "README.md", "LICENSE"):
        shutil.copy2(plugin / file, stage / "dbgate-plugin-ugarit")
    jars = sorted(args.jdbc.glob("*.jar"))
    if len(jars) != 4:
        raise SystemExit(f"{args.jdbc} must hold ugarit-jdbc.jar and the three jars of Bouncy Castle")
    (stage / "jdbc").mkdir()
    jdbc = root / "connectors" / "jdbc"
    for file in (*jars, jdbc / "README.md", jdbc / "BOUNCYCASTLE-LICENSE.txt"):
        shutil.copy2(file, stage / "jdbc")
    for language in ("go", "rust"):
        shutil.copytree(root / "connectors" / language, stage / language, ignore=shutil.ignore_patterns("target"))
    if windows:
        with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as zf:
            for path in sorted(p for p in stage.rglob("*") if p.is_file()):
                zf.write(path, path.relative_to(stage.parent))
    else:
        with tarfile.open(archive, "x:gz") as tf:
            tf.add(stage, arcname=name)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    sidecar.write_text(f"{digest}  {archive.name}\n", encoding="utf-8", newline="\n")
    print(f"PACKAGED: {archive} | sha256={digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
