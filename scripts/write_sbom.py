#!/usr/bin/env python3
"""Write the software bill of materials (SPDX 2.3 JSON) of an installed tree into its document folder.

Usage: write_sbom.py <installed tree> [openssl program]"""
import datetime
import hashlib
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ZSTD_VERSION = "1.6.0"


def _commit() -> str:
    result = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True)
    return result.stdout.strip() if result.returncode == 0 else "unknown"


def write(tree: pathlib.Path, openssl: str = "openssl") -> pathlib.Path:
    versions = json.loads((ROOT / "versions.json").read_text(encoding="utf-8"))
    framework, script = versions["framework"], versions["ugaritscript"]
    commit = _commit()
    openssl_version = subprocess.run([openssl, "version"], capture_output=True, text=True, check=True).stdout.split()[1]

    def package(key: str, name: str, version: str, source: str, **more: object) -> dict[str, object]:
        return {"SPDXID": f"SPDXRef-{key}", "name": name, "versionInfo": version, "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False, "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION",
                "copyrightText": "NOASSERTION", "sourceInfo": source, **more}

    packages = [
        package("UgaritDB", versions["product"], versions["version"], f"commit {commit}"),
        package("Framework", "Ugarit-Framwork", framework["tag"],
                f"commit {framework['commit']}, tree sha256 {framework['tree_sha256']}, linked statically"),
        package("UgaritScript", "UgaritScript", script["tag"],
                f"commit {script['commit']}, tree sha256 {script['tree_sha256']}, linked statically"),
        package("OpenSSL", "OpenSSL", openssl_version, "TLS and cryptography, version of the build", externalRefs=[{
            "referenceCategory": "SECURITY", "referenceType": "cpe23Type",
            "referenceLocator": f"cpe:2.3:a:openssl:openssl:{openssl_version}:*:*:*:*:*:*:*"}]),
        package("Zstandard", "Zstandard", ZSTD_VERSION, "source in the framework, linked statically", licenseDeclared="BSD-3-Clause", externalRefs=[{
            "referenceCategory": "SECURITY", "referenceType": "cpe23Type",
            "referenceLocator": f"cpe:2.3:a:facebook:zstandard:{ZSTD_VERSION}:*:*:*:*:*:*:*"}]),
    ]
    relations = [("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-UgaritDB"),
                 ("SPDXRef-UgaritDB", "STATIC_LINK", "SPDXRef-Framework"),
                 ("SPDXRef-UgaritDB", "STATIC_LINK", "SPDXRef-UgaritScript"),
                 ("SPDXRef-UgaritScript", "DEPENDS_ON", "SPDXRef-Framework"),
                 ("SPDXRef-UgaritDB", "DEPENDS_ON", "SPDXRef-OpenSSL"),
                 ("SPDXRef-UgaritDB", "STATIC_LINK", "SPDXRef-Zstandard")]
    files = []
    for path in sorted(path for folder in ("bin", "lib") for path in tree.rglob(f"{folder}/*") if path.is_file()):
        key = "SPDXRef-File-" + re.sub(r"[^A-Za-z0-9.]", "-", path.name)
        data = path.read_bytes()
        files.append({"SPDXID": key, "fileName": "./" + path.relative_to(tree).as_posix(),
                      "checksums": [{"algorithm": "SHA1", "checksumValue": hashlib.sha1(data).hexdigest()},
                                    {"algorithm": "SHA256", "checksumValue": hashlib.sha256(data).hexdigest()}],
                      "licenseConcluded": "NOASSERTION", "copyrightText": "NOASSERTION"})
        relations.append(("SPDXRef-UgaritDB", "CONTAINS", key))
    assert files, f"No programs in {tree}"

    document = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{versions['product']}-{versions['version']}",
        "documentNamespace": f"https://ugaritdb.invalid/sbom/{commit}/{hashlib.sha256(json.dumps(files).encode()).hexdigest()}",
        "creationInfo": {"created": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "creators": ["Tool: scripts/write_sbom.py"]},
        "packages": packages, "files": files,
        "relationships": [{"spdxElementId": a, "relationshipType": kind, "relatedSpdxElement": b} for a, kind, b in relations],
    }
    out = next(tree.rglob("share/doc/UgaritDBMS")) / "sbom.spdx.json"
    out.write_bytes((json.dumps(document, indent=2) + "\n").encode())
    print(f"SBOM: {out} | {len(packages)} packages, {len(files)} files")
    return out


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    write(pathlib.Path(sys.argv[1]), *sys.argv[2:])
