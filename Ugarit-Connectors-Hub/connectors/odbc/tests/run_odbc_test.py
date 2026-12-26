#!/usr/bin/env python3
"""Runs a program with a connection string for a driver that is not installed.

Usage: run_odbc_test.py <driver library> <command> [arguments]
The last argument that the command gets is the connection string.
"""
import os
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path


def on_windows(driver, command):
    import winreg
    name = f"ugarit-test-{uuid.uuid4().hex[:12]}"
    root = r"Software\ODBC\ODBC.INI"
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"{root}\{name}") as key:
        winreg.SetValueEx(key, "Driver", 0, winreg.REG_SZ, str(driver))
    try:
        return subprocess.run([*command, f"DSN={name}"]).returncode
    finally:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, rf"{root}\{name}")


def on_unix(driver, command):
    with tempfile.TemporaryDirectory(prefix="ugarit-odbc-") as directory:
        (Path(directory) / "odbcinst.ini").write_text(f"[UgaritDB]\nDriver={driver}\n", encoding="utf-8")
        (Path(directory) / "odbc.ini").write_text("", encoding="utf-8")
        settings = {**os.environ, "ODBCSYSINI": directory, "ODBCINI": f"{directory}/odbc.ini"}
        return subprocess.run([*command, "DRIVER={UgaritDB}"], env=settings).returncode


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    library = Path(sys.argv[1]).resolve(strict=True)
    sys.exit((on_windows if os.name == "nt" else on_unix)(library, sys.argv[2:]))
