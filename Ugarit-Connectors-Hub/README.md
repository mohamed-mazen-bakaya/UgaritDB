# Ugarit Connectors Hub

Client connectors, wire bridges and language drivers for **UgaritDB**. The hub
lives in the UgaritDB repository and builds as a separate package. The UgaritDB
installers for Windows and Linux take that package and let the user choose connectors.

## Build and test
UgaritDB is taken from the parent folder, so there is no commit to pin.
Run these from `Ugarit-Connectors-Hub/`:
```bash
cmake --preset windows-clang-debug
cmake --build --preset windows-clang-debug
ctest --preset windows-clang-debug
```
On Linux, use a `linux-*` preset. The Framework is found the same way as for
UgaritDB. To choose another copy, pass `-DUGARIT_FRAMEWORK_DIR=...`.

The tests of the Go and Rust drivers run on Linux if `go` and `cargo` are installed. Two
tests need files that are not part of this repository:
`-DUGARIT_BOUNCYCASTLE_DIR=` with the jars bcprov, bcutil and bctls 1.87 (jdk18on) for JDBC, and
`-DUGARIT_DBGATE_TOOLS_DIR=` with the npm package `dbgate-tools` 7.4.0 for the DbGate plugin.

## Package
```bash
python connectors/jdbc/build.py --bouncycastle <jars> --out <folder>
python scripts/package_release.py --label v1 --jdbc <folder>
```
This writes `releases-zips/Ugarit-Connectors-v1-win64.zip` on Windows, or
`Ugarit-Connectors-v1-linux-x86_64.tar.gz` on Linux, with a SHA-256 file. Packaging needs Node for the DbGate plugin.
The package holds the programs and libraries in `bin/` (`lib/` on Linux), the
Python wheel in `python/`, the jars in `jdbc/`, the plugin in `dbgate-plugin-ugarit/`,
and the sources of the Go module and the Rust crate in `go/` and `rust/`. On Linux,
OpenSSL 3 comes from the system, and the ODBC driver is built only if unixODBC is there.

## Connectors
| Phase | Directory | Clients | Status |
|---|---|---|---|
| **K1** | `connectors/pgproxy/` | DBeaver Community, DbGate Community, HeidiSQL, `psql` (PGWire v3) | Implemented |
| **K2** | `connectors/jdbc/` | DBeaver Community, DataGrip, Java/JVM 17+ (`jdbc:ugarit://...`) | Implemented |
| **K3** | `connectors/odbc/` | Windows ODBC, Excel, Power BI, `pyodbc`, unixODBC | Implemented |
| **K4** | `connectors/dbgate-plugin/` | DbGate Community 7 (Node.js plugin, no native library) | Implemented |
| **K4** | `connectors/python/` | Python 3.10+ (DB-API 2.0 over `libugarit.h` with `cffi`) | Implemented |
| **K4** | `connectors/go/` | Go 1.21+ (`database/sql` over `libugarit.h` with cgo) | Implemented |
| **K4** | `connectors/rust/` | Rust 1.70+ (safe crate over `libugarit.h`) | Implemented |
| **K5** | `connectors/mysqlproxy/` | MySQL Workbench and MySQL drivers (protocol of MySQL 8) | Implemented |

## Security
- Connectors authenticate to `ugarit-server` over TLS 1.3 (no 0-RTT) with SCRAM-SHA-256-PLUS.
- There are no embedded admin credentials. CA verification is strict and client mTLS certificates are optional.
