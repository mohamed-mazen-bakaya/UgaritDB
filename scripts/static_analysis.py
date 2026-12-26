#!/usr/bin/env python3
"""Run the Clang static analyzer on the library and the programs. Any finding fails.

Usage: static_analysis.py <build folder of a Clang preset> [jobs]"""
import concurrent.futures
import json
import pathlib
import shlex
import subprocess
import sys


def analyze(entry: dict[str, str]) -> tuple[str, int, str]:
    command = shlex.split(entry["command"])
    skip = command.index("-o")
    del command[skip:skip + 2]
    command.remove("-c")
    command[1:1] = ["--analyze", "-Xclang", "-analyzer-output=text", "-Xclang", "-analyzer-werror"]
    result = subprocess.run(command, cwd=entry["directory"], capture_output=True, text=True)
    return entry["file"], result.returncode, result.stderr


def main() -> int:
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    root = pathlib.Path(__file__).resolve().parent.parent
    entries = [entry for entry in json.loads((pathlib.Path(sys.argv[1]) / "compile_commands.json").read_text(encoding="utf-8"))
               if pathlib.Path(entry["file"]).is_relative_to(root / "src") or pathlib.Path(entry["file"]).is_relative_to(root / "tools")]
    assert entries, "No source files in compile_commands.json"
    failed = 0
    with concurrent.futures.ThreadPoolExecutor(int(sys.argv[2]) if len(sys.argv) == 3 else 2) as pool:
        for name, code, report in pool.map(analyze, entries):
            if code != 0:
                failed += 1
                print(f"{name}\n{report}")
    print(f"STATIC ANALYSIS: {len(entries)} files, {failed} with findings")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
