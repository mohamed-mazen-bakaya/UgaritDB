# K1: PostgreSQL Wire v3 Adapter (`ugarit-pgproxy`)

- **Target Clients:** DBeaver Community, DbGate Community, HeidiSQL, `psql`
- **Protocol:** PostgreSQL v3 wire protocol (`127.0.0.1` loopback listener by default) translating `pg_catalog` / `information_schema` introspection and Simple/Extended Query messages to `Ugarit-DBMS` over TLS 1.3 + SCRAM-SHA-256-PLUS (`libugarit.h`).
- **Status:** Next
