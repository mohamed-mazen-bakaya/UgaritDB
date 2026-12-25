#!/usr/bin/env python3
"""Checksums of the release files. Run it on a folder to check that SHA256SUMS.txt and the .sha256 files fit every package."""
import hashlib
import pathlib
import sys

PACKAGE_SUFFIXES = (".zip", ".msi", ".deb", ".rpm", ".tar.gz", ".pkg")


def _packages(folder: pathlib.Path) -> list[pathlib.Path]:
    return sorted(path for path in folder.iterdir() if path.name.endswith(PACKAGE_SUFFIXES))


def _line(path: pathlib.Path) -> str:
    return f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"


def record(path: pathlib.Path, force: bool) -> tuple[int, str]:
    """Writes the .sha256 file of a new package, and SHA256SUMS.txt for all packages in its folder."""
    sidecar = path.with_name(f"{path.name}.sha256")
    if sidecar.exists() and not force:
        raise FileExistsError(f"Refusing to overwrite existing sidecar: {sidecar}")
    line = _line(path)
    # Bytes, because sha256sum -c rejects Windows line endings.
    sidecar.write_bytes(line.encode())
    (path.parent / "SHA256SUMS.txt").write_bytes("".join(map(_line, _packages(path.parent))).encode())
    print(f"PACKAGED: {path} | bytes={path.stat().st_size} | sha256={line.split()[0]}")
    return path.stat().st_size, line.split()[0]


def check(folder: pathlib.Path) -> list[str]:
    packages = _packages(folder)
    problems = [] if packages else [f"No packages in {folder}"]
    expected = "".join(map(_line, packages)).encode()
    sums = folder / "SHA256SUMS.txt"
    if not sums.is_file() or sums.read_bytes() != expected:
        problems.append("SHA256SUMS.txt does not fit the packages")
    for path in packages:
        sidecar = path.with_name(f"{path.name}.sha256")
        if not sidecar.is_file() or sidecar.read_bytes() != _line(path).encode():
            problems.append(f"{sidecar.name} does not fit its package")
    return problems


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: release_sums.py <folder>")
    found = check(pathlib.Path(sys.argv[1]))
    print("\n".join(found) or "CHECKSUMS OK")
    sys.exit(1 if found else 0)
