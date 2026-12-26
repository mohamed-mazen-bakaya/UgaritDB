# K1: PostgreSQL Wire v3 Adapter (`ugarit-pgproxy`)

- **Target Clients:** **DBeaver Community**, **DbGate Community**, **HeidiSQL**, `psql`
- **Protocol:** PostgreSQL v3 wire protocol (`127.0.0.1` loopback listener by default) translating `pg_catalog` / `information_schema` introspection and Simple/Extended Query messages to `UgaritDB` over TLS 1.3 + SCRAM-SHA-256-PLUS (`libugarit.h`).
- **System tables:** the adapter fills `pg_catalog` and `information_schema` from the server with the rights of the connected user and answers the queries of the clients with SQLite, which is linked into the program. A query that it cannot translate gives an error. Schemas appear as schemas. `SET search_path` has no effect, so write `sales.orders` for a table outside `public`.
- **Checked with:** DBeaver 26.3, HeidiSQL 12.23, `psql` 17, the PostgreSQL drivers of Java (42.7) and Python (psycopg 3.2)
- **Values:** `DECIMAL`, `DATE` and `TIMESTAMP` arrive as text, as in the protocol of the server
- **Build:** needs the header and library of SQLite 3.44 or later (`libsqlite3-dev`, or `sqlite3` of MSYS2)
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
   - **Username / Password:** your UgaritDB user (e.g. `operator`)
   - **SSL mode:** Disabled on local loopback (`ugarit-pgproxy` secures the upstream link to `ugarit-server` with TLS 1.3 + SCRAM-SHA-256-PLUS)
