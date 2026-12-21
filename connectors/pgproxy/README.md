# K1: PostgreSQL Wire v3 Adapter (`ugarit-pgproxy`)

- **Target Clients:** **DBeaver Community**, **DbGate Community**, **HeidiSQL**, `psql`
- **Protocol:** PostgreSQL v3 wire protocol (`127.0.0.1` loopback listener by default) translating `pg_catalog` / `information_schema` introspection and Simple/Extended Query messages to `Ugarit-DBMS` over TLS 1.3 + SCRAM-SHA-256-PLUS (`libugarit.h`).
- **Status:** Implemented & verified on Windows + Linux

## Quickstart (DBeaver, DbGate, HeidiSQL)
1. Start `ugarit-server` (e.g., on `127.0.0.1:5433` with TLS cert `server.crt`).
2. Start `ugarit-pgproxy`:
   ```bash
   ugarit-pgproxy --listen 127.0.0.1 --port 5432 --upstream-host 127.0.0.1 --upstream-port 5433 --ca path/to/server.crt
   ```
3. In **DBeaver Community**, **DbGate Community**, or **HeidiSQL**, create a **PostgreSQL** connection:
   - **Host:** `127.0.0.1`
   - **Port:** `5432`
   - **Database:** `ugarit`
   - **Username / Password:** your Ugarit-DBMS user (e.g. `operator`)
   - **SSL mode:** Disabled on local loopback (`ugarit-pgproxy` secures the upstream link to `ugarit-server` with TLS 1.3 + SCRAM-SHA-256-PLUS)
