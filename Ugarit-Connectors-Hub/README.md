# Ugarit Connectors Hub

Client connectors, wire bridges and language drivers for **UgaritDB**. The hub
lives in the UgaritDB repository and builds as a separate package. The UgaritDB
build and its installers do not include it.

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

## Package
```bash
python scripts/package_release.py --label v1
```
This writes `releases-zips/Ugarit-Connectors-v1-win64.zip` on Windows, or
`Ugarit-Connectors-v1-linux-x86_64.tar.gz` on Linux, with a SHA-256 file.

## Connectors
| Phase | Directory | Clients | Status |
|---|---|---|---|
| **K1** | `connectors/pgproxy/` | DBeaver Community, DbGate Community, HeidiSQL, `psql` (PGWire v3) | Implemented |
| **K2** | `connectors/jdbc/` | DBeaver Community, DataGrip, Java/JVM 17+ (`jdbc:ugarit://...`) | Planned |
| **K3** | `connectors/odbc/` | Windows ODBC, Excel, Power BI, `pyodbc`, unixODBC / iODBC | Planned |
| **K4** | `connectors/dbgate-plugin/` | DbGate Community (native Node.js plugin) | Planned |
| **K4** | `connectors/python/` | Python 3 (`cffi` DB-API 2.0 over `libugarit.h`) | Planned |

## Security
- Connectors authenticate to `ugarit-server` over TLS 1.3 (no 0-RTT) with SCRAM-SHA-256-PLUS.
- There are no embedded admin credentials. CA verification is strict and client mTLS certificates are optional.
