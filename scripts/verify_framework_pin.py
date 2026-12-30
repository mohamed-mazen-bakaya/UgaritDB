#!/usr/bin/env python3
"""Verify that Ugarit-Framwork and UgaritScript match their pinned tag, commit, and tree SHA-256 in versions.json."""
import argparse
import hashlib
import json
import os
import subprocess
import sys

TEXT_EXTS = {".c", ".h", ".cpp", ".hpp", ".py", ".sh", ".txt", ".json", ".yml", ".yaml", ".md", ".dict", ".svg", ".ai"}
TEXT_NAMES = {"CMakeLists.txt", "CMakePresets.json", ".clang-tidy", ".gitignore", ".gitmodules"}
LEGACY_TREE_FORMAT = "legacy-v1"
LF_TREE_FORMAT = "lf-v2"


def is_text_rel(rel: str, tree_format: str = LF_TREE_FORMAT) -> bool:
    ext = os.path.splitext(rel)[1].lower()
    base = os.path.basename(rel)
    if ext in TEXT_EXTS or base in TEXT_NAMES:
        return True
    if tree_format == LEGACY_TREE_FORMAT:
        return "/fuzz/corpus/" in rel or rel.startswith("fuzz/corpus/")
    return base in {"LICENSE", "NOTICE", ".gitattributes"}


def resolve_framework_dir(root: str, configured_rel: str, override: str | None = None) -> str:
    candidates: list[str] = []
    if override:
        candidates.append(override)
    if configured_rel:
        candidates.append(os.path.join(root, configured_rel))
    candidates.extend([
        os.path.join(root, "..", "ugarit-framework"),
        os.path.join(root, "..", "Ugarit-Framwork"),
        os.path.join(root, "..", "IBS-Ugarit-Framwork"),
        os.path.join(root, "third_party", "Ugarit-Framwork"),
    ])
    for cand in candidates:
        norm = os.path.normpath(cand)
        if os.path.isfile(os.path.join(norm, "CMakeLists.txt")):
            return norm
    return os.path.normpath(candidates[0])


def resolve_script_dir(root: str, configured_rel: str, override: str | None = None) -> str:
    candidates = [override] if override else []
    if configured_rel:
        candidates.append(os.path.join(root, configured_rel))
    candidates += [os.path.join(root, "..", "UgaritScript"), os.path.join(root, "..", "ugaritscript"), os.path.join(root, "third_party", "UgaritScript")]
    for cand in candidates:
        if os.path.isfile(os.path.join(cand, "CMakeLists.txt")):
            return os.path.normpath(cand)
    return os.path.normpath(candidates[0])


def compute_framework_tree_sha256(sub_dir: str, tree_format: str = LF_TREE_FORMAT) -> str:
    entries: list[str] = []
    if os.path.exists(os.path.join(sub_dir, ".git")):
        rels = [
            line.strip().replace("\\", "/")
            for line in run_git(sub_dir, "ls-files").splitlines()
            if line.strip()
        ]
        for rel in sorted(rels):
            if os.path.basename(rel) == ".ugarit-release-pin.json":
                continue
            full = os.path.join(sub_dir, rel)
            with open(full, "rb") as f:
                data = f.read()
            if is_text_rel(rel, tree_format):
                data = data.replace(b"\r\n", b"\n")
            digest = hashlib.sha256(data).hexdigest()
            entries.append(f"{rel}:{digest}\n")
    else:
        for dp, dns, fns in os.walk(sub_dir):
            dns[:] = sorted(d for d in dns if d != ".git")
            for fn in sorted(fns):
                if fn in (".git", ".ugarit-release-pin.json"):
                    continue
                full = os.path.join(dp, fn)
                rel = os.path.relpath(full, sub_dir).replace("\\", "/")
                with open(full, "rb") as f:
                    data = f.read()
                if is_text_rel(rel, tree_format):
                    data = data.replace(b"\r\n", b"\n")
                digest = hashlib.sha256(data).hexdigest()
                entries.append(f"{rel}:{digest}\n")
    entries.sort()
    h = hashlib.sha256()
    for line in entries:
        h.update(line.encode("utf-8"))
    return h.hexdigest()


def run_git(repo_dir: str, *args: str) -> str:
    p = subprocess.run(
        ["git", "-C", repo_dir, *args],
        capture_output=True,
        text=True,
    )
    if p.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} in {repo_dir} failed: {p.stderr.strip()}")
    return p.stdout.strip()


def resolve_tag_commit(repo_dir: str, tag: str) -> str:
    # A fully qualified ref avoids ambiguous names. rev-list peels an
    # annotated tag without a brace expression that MSYS Git can reinterpret.
    return run_git(repo_dir, "rev-list", "-1", f"refs/tags/{tag}", "--")


def tag_leads_to(repo_dir: str, tag_commit: str, commit: str) -> bool:
    """Whether the commit is the one of the tag, or a newer one that is not released yet."""
    # A packaged release still needs the tag on the exact commit, see package_release_zip.py.
    return subprocess.run(["git", "-C", repo_dir, "merge-base", "--is-ancestor", tag_commit, commit], capture_output=True).returncode == 0


def changed_since(repo_dir: str, commit: str) -> list[str]:
    """Files of the folder that differ from the commit, and files that Git does not know."""
    listed = run_git(repo_dir, "diff", "--name-only", commit, "--")
    listed += "\n" + run_git(repo_dir, "ls-files", "--others", "--exclude-standard")
    return [rel for rel in listed.split("\n") if rel]


def is_documentation(rel: str) -> bool:
    # A packaged release still needs the exact commit, see package_release_zip.py.
    return rel == "README.md" or rel.startswith(("assets/logo/", "ugarit-framework-logo/"))


def verify(name: str, fw: dict, sub_dir: str) -> int:
    """0 when the folder has exactly what versions.json names"""
    sub_rel = fw.get("submodule_path", name)
    expected_tag = fw.get("tag", "")
    expected_commit = fw.get("commit", "")
    expected_tree_sha = fw.get("tree_sha256", "")
    tree_format = fw.get("tree_hash_format", LEGACY_TREE_FORMAT)

    if not os.path.exists(sub_dir):
        print(f"ERROR: Submodule directory missing: {sub_dir}", file=sys.stderr)
        return 1
    if not expected_tag or not expected_commit or not expected_tree_sha:
        print(f"ERROR: versions.json pin of {name} is missing tag, commit, or tree_sha256", file=sys.stderr)
        return 1

    if tree_format not in {LEGACY_TREE_FORMAT, LF_TREE_FORMAT}:
        print(f"ERROR: Unknown {name} tree hash format {tree_format!r}", file=sys.stderr)
        return 1
    has_git = os.path.exists(os.path.join(sub_dir, ".git"))
    if has_git:
        try:
            tag_commit = resolve_tag_commit(sub_dir, expected_tag)
            if tag_leads_to(sub_dir, tag_commit, expected_commit):
                changed = changed_since(sub_dir, expected_commit)
                if changed and all(is_documentation(rel) for rel in changed):
                    newer = "" if tag_commit == expected_commit else "a commit newer than "
                    print(f"[{name.upper()} PIN OK] {sub_rel} has the code of {newer}{expected_tag} ({expected_commit[:12]}) "
                          f"and {len(changed)} newer logo or README files")
                    return 0
        except RuntimeError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
    actual_tree_sha = compute_framework_tree_sha256(sub_dir, tree_format)
    if actual_tree_sha != expected_tree_sha:
        print(
            f"ERROR: {name} tree SHA-256 ({actual_tree_sha}) != expected ({expected_tree_sha})",
            file=sys.stderr,
        )
        return 1

    if not has_git:
        pin_path = os.path.join(sub_dir, ".ugarit-release-pin.json")
        if not os.path.isfile(pin_path):
            print(f"ERROR: Archive missing {name} pin manifest {pin_path}", file=sys.stderr)
            return 1
        with open(pin_path, "r", encoding="utf-8") as f:
            pin = json.load(f)
        if pin.get("tree_hash_format", LEGACY_TREE_FORMAT) != tree_format:
            print("ERROR: Archive pin hash format does not match versions.json", file=sys.stderr)
            return 1
        if pin.get("tag") != expected_tag:
            print(
                f"ERROR: Archive pin tag ({pin.get('tag')}) != versions.json tag ({expected_tag})",
                file=sys.stderr,
            )
            return 1
        if pin.get("commit") != expected_commit:
            print(
                f"ERROR: Archive pin commit ({pin.get('commit')}) != versions.json commit ({expected_commit})",
                file=sys.stderr,
            )
            return 1
        if pin.get("tree_sha256") != expected_tree_sha:
            print(
                f"ERROR: Archive pin tree_sha256 ({pin.get('tree_sha256')}) != versions.json ({expected_tree_sha})",
                file=sys.stderr,
            )
            return 1

        if name != "Framework":
            print(f"[{name.upper()} PIN OK] {sub_rel} @ {expected_tag} (archive tree_sha256 verified)")
            return 0
        sbom_script = os.path.join(sub_dir, "scripts", "generate_sbom.py")
        if not os.path.isfile(sbom_script):
            print(f"ERROR: Framework SBOM verifier missing at {sbom_script}", file=sys.stderr)
            return 1
        p = subprocess.run([sys.executable, sbom_script, "--verify"], capture_output=True, text=True)
        if p.returncode != 0:
            print(f"ERROR: Framework archive SBOM verification failed:\n{p.stdout}\n{p.stderr}", file=sys.stderr)
            return 1
        print(f"[{name.upper()} PIN OK] {sub_rel} @ {expected_tag} (archive tree_sha256 + SBOM verified)")
        return 0

    try:
        head = run_git(sub_dir, "rev-parse", "HEAD")
        tag_commit = resolve_tag_commit(sub_dir, expected_tag)
        dirty = run_git(sub_dir, "status", "--porcelain")
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if head != expected_commit:
        print(
            f"ERROR: Submodule HEAD ({head}) != versions.json commit ({expected_commit})",
            file=sys.stderr,
        )
        return 1

    if not tag_leads_to(sub_dir, tag_commit, expected_commit):
        print(
            f"ERROR: Tag {expected_tag} ({tag_commit}) does not lead to the expected commit ({expected_commit})",
            file=sys.stderr,
        )
        return 1

    if dirty:
        print(f"ERROR: Submodule working tree is dirty:\n{dirty}", file=sys.stderr)
        return 1

    newer = "" if tag_commit == expected_commit else "newer than "
    print(f"[{name.upper()} PIN OK] {sub_rel} @ {newer}{expected_tag} ({head[:12]}, tree {actual_tree_sha[:12]})")
    return 0


def main() -> int:
    root_default = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=root_default)
    ap.add_argument("--versions", default=None, help="Path to a trusted external versions.json, if supplied")
    ap.add_argument("--framework-dir", default=os.environ.get("UGARIT_FRAMEWORK_DIR"), help="Optional override path to Ugarit-Framwork")
    ap.add_argument("--script-dir", default=os.environ.get("UGARITSCRIPT_DIR"), help="Optional override path to UgaritScript")
    args = ap.parse_args()

    root = os.path.abspath(args.root)
    versions_path = args.versions or os.path.join(root, "versions.json")
    if not os.path.isfile(versions_path):
        print(f"ERROR: versions.json not found at {versions_path}", file=sys.stderr)
        return 1

    with open(versions_path, "r", encoding="utf-8") as f:
        meta = json.load(f)

    framework, script = meta.get("framework", {}), meta.get("ugaritscript", {})
    framework_dir = resolve_framework_dir(root, framework.get("submodule_path", "third_party/Ugarit-Framwork"), args.framework_dir)
    script_dir = resolve_script_dir(root, script.get("submodule_path", "third_party/UgaritScript"), args.script_dir)
    # Both are checked, so that one run shows everything that is wrong.
    results = [verify("Framework", framework, framework_dir), verify("UgaritScript", script, script_dir)]
    return max(results)


if __name__ == "__main__":
    sys.exit(main())
