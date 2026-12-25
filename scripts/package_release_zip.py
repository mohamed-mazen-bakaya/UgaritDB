#!/usr/bin/env python3
"""Package a clean LF-only self-contained source ZIP + SHA-256 sidecar into releases-zips/."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import zipfile

from verify_framework_pin import (
    LEGACY_TREE_FORMAT,
    LF_TREE_FORMAT,
    compute_framework_tree_sha256,
    is_text_rel,
    resolve_framework_dir,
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
    fw = meta["framework"]
    tree_format = fw.get("tree_hash_format", LEGACY_TREE_FORMAT)
    if tree_format not in {LEGACY_TREE_FORMAT, LF_TREE_FORMAT}:
        raise RuntimeError(f"Unknown Framework tree hash format: {tree_format!r}")
    sub_rel = fw.get("submodule_path", "../Ugarit-Framwork")
    sub_dir = resolve_framework_dir(root, sub_rel)
    archive_fw_rel = "third_party/Ugarit-Framwork"

    actual_head = run_git(sub_dir, "rev-parse", "HEAD")
    actual_tag_commit = resolve_tag_commit(sub_dir, fw["tag"])
    actual_tree_sha = compute_framework_tree_sha256(sub_dir, tree_format)
    if actual_head != fw["commit"] or actual_tag_commit != fw["commit"] or actual_tree_sha != fw["tree_sha256"]:
        raise RuntimeError("Framework submodule does not match versions.json pin; refusing to package.")

    entries: list[tuple[str, bytes]] = []
    for rel in git_ls_files(root):
        # The connectors hub ships as its own package.
        if rel == sub_rel or rel.startswith("Ugarit-Connectors-Hub/"):
            continue
        with open(os.path.join(root, rel), "rb") as f:
            data = f.read()
        if is_text_rel(rel):
            data = data.replace(b"\r\n", b"\n")
        entries.append((rel, data))

    for srel in git_ls_files(sub_dir):
        arc_rel = f"{archive_fw_rel}/{srel}"
        with open(os.path.join(sub_dir, srel), "rb") as f:
            data = f.read()
        if is_text_rel(srel, tree_format):
            data = data.replace(b"\r\n", b"\n")
        entries.append((arc_rel, data))

    pin_bytes = (
        json.dumps(
            {
                "tag": fw["tag"],
                "commit": actual_head,
                "tree_sha256": actual_tree_sha,
                "tree_hash_format": tree_format,
            },
            indent=2,
        )
        + "\n"
    ).encode("utf-8")
    entries.append((f"{archive_fw_rel}/.ugarit-release-pin.json", pin_bytes))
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

    with open(zip_path, "rb") as f:
        sha256 = hashlib.sha256(f.read()).hexdigest()
    size_bytes = os.path.getsize(zip_path)

    with open(zip_path + ".sha256", "w", encoding="utf-8", newline="\n") as f:
        f.write(f"{sha256}  {zip_name}\n")

    sums_path = os.path.join(out_dir, "SHA256SUMS.txt")
    lines = []
    if os.path.isfile(sums_path):
        with open(sums_path, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip() and not line.strip().endswith(zip_name):
                    lines.append(line.rstrip("\r\n"))
    lines.append(f"{sha256}  {zip_name}")
    lines.sort(key=lambda line: line.split(maxsplit=1)[1])
    with open(sums_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")

    print(f"PACKAGED: {zip_path} | files={len(entries)} | bytes={size_bytes} | sha256={sha256}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
