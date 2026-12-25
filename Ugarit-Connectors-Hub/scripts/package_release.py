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

MSYS_BIN = pathlib.Path(os.environ.get("UGARIT_MSYS2_BIN") or r"C:\msys64\clang64\bin")


def bundle_msys_dlls(bin_dir: pathlib.Path) -> None:
    queue = list(bin_dir.glob("*.exe"))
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
