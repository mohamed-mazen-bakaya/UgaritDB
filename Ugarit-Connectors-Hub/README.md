# Ugarit Connectors Hub

Monorepo for all official **Ugarit-DBMS** database client connectors, wire bridges, and language drivers.

## Dependency Pin
- Consumes `../Ugarit-DBMS` (pinned to tag `v2`, commit `becc0e659991d71fc832e48104d05d88a448ccbe`, C17 Client SDK ABI `1.0.0`).
- Verify the pin anytime:
  ```bash
  python3 scripts/verify_dbms_pin.py
  ```

## Connector Modules (`K1`–`K4`)
| Phase | Directory | Target Clients / Ecosystem | Status |
|---|---|---|---|
| **K1** | `connectors/pgproxy/` | **DBeaver Community**, **DbGate Community**, **HeidiSQL**, `psql` (PGWire v3) | Next |
| **K2** | `connectors/jdbc/` | **DBeaver Community**, DataGrip, Java/JVM 17+ (`jdbc:ugarit://...`) | Planned |
| **K3** | `connectors/odbc/` | **Windows ODBC**, Excel, Power BI, `pyodbc`, unixODBC / iODBC | Planned |
| **K4** | `connectors/dbgate-plugin/` | **DbGate Community** (native Node.js plugin) | Planned |
| **K4** | `connectors/python/` | **Python 3** (`cffi` DB-API 2.0 over `libugarit.h`) | Planned |

## Security & Protocol Rules
- All connectors authenticate upstream to `ugarit-server` over **TLS 1.3 (no 0-RTT)** and **SCRAM-SHA-256-PLUS**.
- Zero embedded admin credentials; strict CA verification and optional client mTLS certificates.
