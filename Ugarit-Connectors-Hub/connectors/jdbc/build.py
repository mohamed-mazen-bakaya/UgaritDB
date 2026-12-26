#!/usr/bin/env python3
"""Builds ugarit-jdbc.jar and puts Bouncy Castle beside it. Needs a JDK from version 17."""
import argparse
import pathlib
import shutil
import subprocess
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
LIBRARIES = ("bcprov", "bcutil", "bctls")


def build(out: pathlib.Path, libraries: pathlib.Path) -> pathlib.Path:
    found = []
    for name in LIBRARIES:
        jars = sorted(libraries.glob(f"{name}-jdk18on-*.jar"))
        if len(jars) != 1:
            raise SystemExit(f"{libraries} must hold one {name}-jdk18on-*.jar")
        found += jars
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as directory:
        classes = pathlib.Path(directory, "classes")
        sources = [str(path) for path in sorted((HERE / "src").rglob("*.java"))]
        subprocess.run(["javac", "--release", "17", "-Xlint:all", "-Werror", "-encoding", "UTF-8", "-d", str(classes),
                        "-cp", str(libraries / "*"), *sources], check=True)
        service = classes / "META-INF" / "services" / "java.sql.Driver"
        service.parent.mkdir(parents=True)
        service.write_text("ugarit.jdbc.Driver\n", encoding="utf-8")
        manifest = pathlib.Path(directory, "manifest")
        lines = ["Implementation-Title: UgaritDB JDBC driver", "Implementation-Version: 1.0", "Automatic-Module-Name: ugarit.jdbc",
                 f"Class-Path: {found[0].name}", *(f"  {jar.name}" for jar in found[1:])]  # Two spaces: a continued line, and a separator.
        manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
        jar = out / "ugarit-jdbc.jar"
        subprocess.run(["jar", "--create", "--file", str(jar), "--manifest", str(manifest), "-C", str(classes), "."], check=True)
    for library in found:
        if library.parent.resolve() != out.resolve():
            shutil.copy2(library, out)
    return jar


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bouncycastle", type=pathlib.Path, required=True, help="Folder with the jars bcprov, bcutil and bctls (jdk18on)")
    ap.add_argument("--out", type=pathlib.Path, required=True)
    args = ap.parse_args()
    print(build(args.out, args.bouncycastle))
