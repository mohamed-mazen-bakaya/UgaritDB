#!/usr/bin/env python3
"""Verify that the UgaritDB tree around this package provides the client ABI in versions.json."""
import json
import pathlib
import re
import sys


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    dbms = json.loads((root / "versions.json").read_text(encoding="utf-8"))["dbms"]
    header = (root / dbms["path"] / "include" / "ugarit" / "libugarit.h").resolve()
    if not header.is_file():
        print(f"ERROR: Missing C17 SDK header {header}", file=sys.stderr)
        return 1

    found = dict(re.findall(
        r"#define UGARIT_CLIENT_ABI_VERSION_(MAJOR|MINOR|PATCH) (\d+)U", header.read_text(encoding="utf-8")))
    actual = ".".join(found.get(part, "?") for part in ("MAJOR", "MINOR", "PATCH"))
    if actual != dbms["abi_version"]:
        print(f"ERROR: UgaritDB client ABI is {actual}, expected {dbms['abi_version']}", file=sys.stderr)
        return 1
    print(f"[DBMS ABI OK] {actual}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
