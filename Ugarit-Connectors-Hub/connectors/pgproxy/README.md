# K1: PostgreSQL Wire v3 Adapter (`ugarit-pgproxy`)

- **Target Clients:** **DBeaver Community**, **DbGate Community**, **HeidiSQL**, `psql`
- **Protocol:** PostgreSQL v3 wire protocol (`127.0.0.1` loopback listener by default) translating `pg_catalog` / `information_schema` introspection and Simple/Extended Query messages to `UgaritDB` over TLS 1.3 + SCRAM-SHA-256-PLUS (`libugarit.h`).
- **System tables:** the adapter fills `pg_catalog` and `information_schema` from the server with the rights of the connected user and answers the queries of the clients with SQLite, which is linked into the program. A query that it cannot translate gives an error. Schemas appear as schemas.
- **search_path:** `SET`, `SET LOCAL`, `RESET`, `SHOW`, `set_config` and the connection option `-c search_path=sales,public` work. The other settings of PostgreSQL except `lock_timeout` are accepted and have no effect.
- **Locks:** `SELECT ... FOR UPDATE`, `LOCK TABLE` and `lock_timeout` work as in UgaritDB, so a `lock_timeout` of 0 means an error at once, and not an endless wait. `SET LOCAL lock_timeout` has no effect. A deadlock has the SQLSTATE `40P01`, and a lock that was not free in time `55P03`.
- **Cancel:** the stop button of a client, `Ctrl+C` in `psql` and the time limits that drivers set with a cancel request end the statement with the SQLSTATE `57014`.
- **Cluster:** `--upstream-host db1,db2:5434` connects each client to the main server, and `--target standby`, `prefer-standby` or `any` to others. The client sees which one it got in `in_hot_standby`, `transaction_read_only` and `pg_is_in_recovery()`, so `target_session_attrs` of libpq and `targetServerType` of the Java driver work with one proxy beside each server. When the main server stops, the connections end, and new ones reach the next main server. A change on a standby gives the SQLSTATE `25006`.
- **COPY:** `COPY table TO STDOUT` and `COPY (SELECT ...) TO STDOUT` send text or CSV, with the options `HEADER`, `DELIMITER`, `NULL`, `QUOTE` and `ESCAPE`. `COPY ... FROM STDIN` is not supported.
- **Checked with:** DBeaver 26.3, HeidiSQL 12.23, Oracle SQL Developer 26.2, `psql` 17, the PostgreSQL drivers of Java (42.7) and Python (psycopg 3.2)
- **Editing rows:** checked on the screen with DBTEST in DBeaver 26.3.1 and HeidiSQL 12.23: changing texts, dates, times, `DECIMAL` and `BOOLEAN`, and adding and deleting rows. HeidiSQL also edits tables without a key. DBeaver shows them, but by its own rule it changes only tables with a unique key
- **Editing rows in tests:** the data grid of DBeaver uses the PostgreSQL driver of Java. `ctest -R pgproxy_java` edits rows of the sample database DBTEST with that driver, in autocommit and in transactions, when the hub is configured with `-DUGARIT_PGJDBC_JAR=<postgresql-42.7.jar>`
- **Values:** `DECIMAL`, `DATE` and `TIMESTAMP` arrive as `numeric`, `date` and `timestamp`, as text or in binary form. A server from before December 2026 gives them as text. `BLOB` is `bytea`, also for parameters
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

## Oracle SQL Developer
Checked on the screen with DBTEST and version 26.2.0:
1. In **Tools > Preferences > Database > Third Party JDBC Drivers**, add the file `postgresql-42.7.jar` (from https://jdbc.postgresql.org).
2. Create a connection with the database type **PostgreSQL**. Enter the host, the port of `ugarit-pgproxy`, your user and password, and click **Choose Database**.

- **Works:** tables, views, procedures, functions and triggers in the tree, the columns and data of a table, the model with the foreign keys, queries, scripts, changes, and `BEGIN` with `ROLLBACK`
- **Autocommit:** SQL Developer turns it on for PostgreSQL connections, so each change is kept at once. Write `BEGIN;` before changes that you want to be able to take back
- **Indexes:** its list of indexes shows an error, because SQL Developer sends SQL with two names for one column, which PostgreSQL refuses too. The model of a table shows the indexes
- **Fonts:** its standard font has no Hindi and Bengali letters and shows boxes. The data is right
