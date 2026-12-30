#!/usr/bin/env python3
"""Package a clean LF-only self-contained source ZIP + SHA-256 sidecar into releases-zips/."""
import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import zipfile

import release_sums
from verify_framework_pin import (
    LEGACY_TREE_FORMAT,
    LF_TREE_FORMAT,
    compute_framework_tree_sha256,
    is_text_rel,
    resolve_framework_dir,
    resolve_script_dir,
    resolve_tag_commit,
    run_git,
)


def git_ls_files(repo_dir: str) -> list[str]:
    p = subprocess.run(["git", "-C", repo_dir, "ls-files"], capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"git ls-files failed in {repo_dir}: {p.stderr.strip()}")
    return sorted(line.strip().replace("\\", "/") for line in p.stdout.splitlines() if line.strip())


def main() -> int:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", required=True, help="Release/stage label, e.g. v1-D1, v1-D1-r2, v1")
    args = ap.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]*", args.label):
        ap.error("Invalid stage label")

    with open(os.path.join(root, "versions.json"), "r", encoding="utf-8") as f:
        meta = json.load(f)
    layers = []
    for key, name, rel, resolve in (("framework", "Framework", "third_party/Ugarit-Framwork", resolve_framework_dir), ("ugaritscript", "UgaritScript", "third_party/UgaritScript", resolve_script_dir)):
        pin = meta[key]
        tree_format = pin.get("tree_hash_format", LEGACY_TREE_FORMAT)
        if tree_format not in {LEGACY_TREE_FORMAT, LF_TREE_FORMAT}:
            raise RuntimeError(f"Unknown {name} tree hash format: {tree_format!r}")
        folder = resolve(root, pin["submodule_path"])
        head = run_git(folder, "rev-parse", "HEAD")
        tree = compute_framework_tree_sha256(folder, tree_format)
        # The tag has to be on exactly this commit, so a lower layer is released before UgaritDB.
        if head != pin["commit"] or resolve_tag_commit(folder, pin["tag"]) != pin["commit"] or tree != pin["tree_sha256"]:
            raise RuntimeError(f"{name} does not match versions.json pin; refusing to package.")
        layers.append((rel, folder, {"tag": pin["tag"], "commit": head, "tree_sha256": tree, "tree_hash_format": tree_format}))

    entries: list[tuple[str, bytes]] = []
    for rel in git_ls_files(root):
        # The connectors hub ships as its own package.
        if rel.startswith("Ugarit-Connectors-Hub/"):
            continue
        with open(os.path.join(root, rel), "rb") as f:
            data = f.read()
        if is_text_rel(rel):
            data = data.replace(b"\r\n", b"\n")
        entries.append((rel, data))

    for archive_rel, folder, pin in layers:
        for srel in git_ls_files(folder):
            with open(os.path.join(folder, srel), "rb") as f:
                data = f.read()
            if is_text_rel(srel, pin["tree_hash_format"]):
                data = data.replace(b"\r\n", b"\n")
            entries.append((f"{archive_rel}/{srel}", data))
        entries.append((f"{archive_rel}/.ugarit-release-pin.json", (json.dumps(pin, indent=2) + "\n").encode("utf-8")))
    entries.sort(key=lambda item: item[0])

    out_dir = os.path.join(root, "releases-zips")
    os.makedirs(out_dir, exist_ok=True)
    zip_name = f"Ugarit-DBMS-{args.label}-src.zip"
    zip_path = os.path.join(out_dir, zip_name)

    if os.path.exists(zip_path + ".sha256"):
        raise FileExistsError(f"Refusing to overwrite the published sidecar for {zip_name}")
    with zipfile.ZipFile(zip_path, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for arc_rel, data in entries:
            zi = zipfile.ZipInfo(arc_rel, date_time=(2026, 12, 12, 10, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = (0o644 << 16)
            zf.writestr(zi, data)

    release_sums.record(pathlib.Path(zip_path), force=False)
    print(f"files={len(entries)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
