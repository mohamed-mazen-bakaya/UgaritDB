#!/usr/bin/env python3
"""Gate D6 Python cffi ABI verification for include/ugarit/libugarit.h."""

import argparse
import subprocess
import sys
from pathlib import Path
from cffi import FFI


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify C17 libugarit.h parses cleanly with Python cffi")
    parser.add_argument("--compiler", required=True)
    parser.add_argument("--header", required=True)
    parser.add_argument("--include-dir", required=True)
    parser.add_argument("--framework-include-dir", required=True)
    args = parser.parse_args()

    header_path = Path(args.header)
    if not header_path.is_file():
        print(f"Header not found: {header_path}", file=sys.stderr)
        return 1

    cmd = [
        args.compiler,
        "-std=c17",
        "-E",
        "-P",
        "-DUGARIT_CFFI_CDEF",
        "-I", args.include_dir,
        "-I", args.framework_include_dir,
        str(header_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        print(f"Preprocessor failed ({proc.returncode}):\n{proc.stderr}", file=sys.stderr)
        return proc.returncode

    ffi = FFI()
    ffi.cdef(proc.stdout)

    assert ffi.sizeof("ugarit_status_t") == 4
    assert ffi.sizeof("ugarit_connect_options_t") > 0

    col_enum = ffi.typeof("enum ugarit_column_type").relements
    assert col_enum["UGARIT_COL_INT64"] == 1
    assert col_enum["UGARIT_COL_DOUBLE"] == 2
    assert col_enum["UGARIT_COL_TEXT"] == 3
    assert col_enum["UGARIT_COL_BLOB"] == 4
    assert col_enum["UGARIT_COL_BOOL"] == 5

    val_enum = ffi.typeof("enum ugarit_value_type").relements
    assert val_enum["UGARIT_VAL_NULL"] == 0
    assert val_enum["UGARIT_VAL_BOOL"] == 1
    assert val_enum["UGARIT_VAL_INT64"] == 2
    assert val_enum["UGARIT_VAL_DOUBLE"] == 3
    assert val_enum["UGARIT_VAL_TEXT"] == 4

    print("d6_cffi_abi_gate: OK (libugarit.h C17 + cffi verified)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
