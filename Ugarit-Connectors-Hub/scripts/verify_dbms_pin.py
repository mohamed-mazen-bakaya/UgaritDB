#!/usr/bin/env python3
"""Verify that sibling ../Ugarit-DBMS matches the pinned tag, commit, and C17 ABI version."""
import json
import os
import re
import subprocess
import sys


def run_git(repo_dir: str, *args: str) -> str:
    p = subprocess.run(["git", "-C", repo_dir, *args], capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {p.stderr.strip()}")
    return p.stdout.strip()


def main() -> int:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    meta = json.load(open(os.path.join(root, "versions.json"), "r", encoding="utf-8"))
    dbms = meta["dbms"]
    dbms_dir = os.path.normpath(os.path.join(root, dbms["sibling_path"]))
    if not os.path.isdir(dbms_dir):
        print(f"ERROR: Ugarit-DBMS sibling directory not found at {dbms_dir}", file=sys.stderr)
        return 1

    hdr = os.path.join(dbms_dir, "include", "ugarit", "libugarit.h")
    if not os.path.isfile(hdr):
        print(f"ERROR: Missing C17 SDK header {hdr}", file=sys.stderr)
        return 1

    hdr_text = open(hdr, "r", encoding="utf-8").read()
    if "UGARIT_CLIENT_ABI_VERSION_MAJOR 1U" not in hdr_text:
        print("ERROR: UGARIT_CLIENT_ABI_VERSION_MAJOR 1U not found in libugarit.h", file=sys.stderr)
        return 1

    tag_commit = run_git(dbms_dir, "rev-parse", f"{dbms['tag']}^{{commit}}")
    if tag_commit != dbms["commit"]:
        print(f"ERROR: Tag {dbms['tag']} resolves to {tag_commit}, expected {dbms['commit']}", file=sys.stderr)
        return 1

    print(f"[DBMS PIN OK] {dbms['sibling_path']} @ {dbms['tag']} ({tag_commit[:12]}, ABI {dbms['abi_version']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
