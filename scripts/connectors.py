"""The connectors that the installers offer, taken from the package that
Ugarit-Connectors-Hub/scripts/package_release.py builds."""
import pathlib
import shutil
import tarfile
import zipfile

# Name: (title, what it is for)
CONNECTORS = {
    "pgproxy": ("PostgreSQL adapter", "for DBeaver, HeidiSQL and psql"),
    "mysqlproxy": ("MySQL adapter", "for MySQL Workbench and MySQL drivers"),
    "odbc": ("ODBC driver", "for Excel, Power BI and pyodbc"),
    "jdbc": ("JDBC driver", "for DBeaver, DataGrip and Java 17 or newer"),
    "dbgate": ("DbGate plugin", "for DbGate 7"),
    "python": ("Python driver", "for Python 3.10 or newer"),
    "go": ("Go driver", "source code, for Go 1.21 or newer"),
    "rust": ("Rust crate", "source code, for Rust 1.70 or newer"),
}
# These use the client library, which the installers call "client".
NEED_CLIENT = ("go", "rust")
FOLDERS = {"dbgate": "dbgate-plugin-ugarit"}


def unpack(archive: pathlib.Path, out: pathlib.Path) -> pathlib.Path:
    """Unpacks the connectors package into a new folder and returns its root."""
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as package:
            package.extractall(out)
    else:
        with tarfile.open(archive, "r:gz") as package:
            package.extractall(out, filter="data")
    roots = list(out.iterdir())
    assert len(roots) == 1, f"{archive} is not a connectors package"
    return roots[0]


def files(root: pathlib.Path, name: str, share: str) -> dict[str, pathlib.Path]:
    """The files of one connector by their place in the installation. `share` is the folder for documents and sources."""
    windows = (root / "bin" / "ugarit_client.dll").is_file()
    if name == "client":
        if windows:
            return {f"{folder}/{file}": root / folder / file
                    for folder, file in (("bin", "ugarit_client.dll"), ("lib", "libugarit_client.dll.a"))}
        return {"lib/libugarit_client.so": root / "lib" / "libugarit_client.so"}

    folder = FOLDERS.get(name, name)
    found = {f"{share}/{folder}/{path.relative_to(root / folder).as_posix()}": path
             for path in sorted((root / folder).rglob("*")) if path.is_file() and path.suffix != ".ps1"}
    assert found, f"The connectors package has no {folder}"
    if name in ("pgproxy", "mysqlproxy"):
        program = f"ugarit-{name}.exe" if windows else f"ugarit-{name}"
        found[f"bin/{program}"] = root / "bin" / program
    elif name == "odbc" and windows:
        found[f"{share}/odbc/ugaritodbc.dll"] = root / "bin" / "ugaritodbc.dll"
    elif name == "odbc":
        found["lib/libugaritodbc.so"] = root / "lib" / "libugaritodbc.so"
    return found
