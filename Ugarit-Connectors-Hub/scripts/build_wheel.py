#!/usr/bin/env python3
"""Builds the wheel of the Python driver, with the client library inside.

Usage: build_wheel.py <output folder> <client library> [more libraries]
"""
import base64
import hashlib
import re
import sys
import sysconfig
import zipfile
from pathlib import Path

DRIVER = Path(__file__).resolve().parent.parent / "connectors" / "python"


def build(out_dir: Path, libraries: list[Path]) -> Path:
    version = re.search(r'__version__ = "([^"]+)"', (DRIVER / "ugarit/__init__.py").read_text(encoding="utf-8"))[1]
    platform = re.sub(r"[-.]", "_", sysconfig.get_platform())
    if platform.startswith("mingw"):
        platform = "win_amd64"  # The library works with every Python for Windows.
    tag = f"py3-none-{platform}"
    info = f"ugarit-{version}.dist-info"
    readme = (DRIVER / "README.md").read_text(encoding="utf-8")
    files = {f"ugarit/{path.name}": path.read_bytes() for path in sorted((DRIVER / "ugarit").glob("*.py"))}
    files |= {f"ugarit/{path.name}": path.read_bytes() for path in libraries}
    files[f"{info}/METADATA"] = (
        f"Metadata-Version: 2.1\nName: ugarit\nVersion: {version}\nSummary: Python DB-API 2.0 driver for UgaritDB\n"
        f"Requires-Python: >=3.10\nRequires-Dist: cffi>=1.15\nDescription-Content-Type: text/markdown\n\n{readme}").encode()
    files[f"{info}/WHEEL"] = f"Wheel-Version: 1.0\nGenerator: ugarit\nRoot-Is-Purelib: false\nTag: {tag}\n".encode()
    record = "".join(f"{name},sha256={base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip('=')},{len(data)}\n"
                     for name, data in files.items())
    files[f"{info}/RECORD"] = f"{record}{info}/RECORD,,\n".encode()
    out_dir.mkdir(parents=True, exist_ok=True)
    wheel = out_dir / f"ugarit-{version}-{tag}.whl"
    with zipfile.ZipFile(wheel, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return wheel


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    print(build(Path(sys.argv[1]), [Path(name) for name in sys.argv[2:]]))
