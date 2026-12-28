# JDBC driver

For DBeaver, DataGrip and programs on Java 17 or newer. It speaks the UgaritDB
protocol itself: TLS 1.3 with a login that is bound to the connection. There is
no native library.

    jdbc:ugarit://127.0.0.1:5433?ca=C:/path/server.crt

| Setting | Meaning |
|---|---|
| `user`, `password` | Required. Give them as properties, not in the address |
| `ca` | Required: file with the certificate that the server is checked against |
| `cert`, `key` | Client certificate and its PKCS#8 key, if the server asks for one |
| `timeout` | Seconds to wait for a connection, 30 if not set |
| `target` | Which server of a cluster: `main` (default with several), `standby`, `prefer-standby` or `any` |

For a cluster, name all servers: `jdbc:ugarit://db1,db2:5434?ca=...`. When the main server stops, `isValid` is false, so
a connection pool opens a new connection to the next one. A change on a standby gives the state `25006`.

Add `ugarit-jdbc.jar` and the three `bc*.jar` files beside it to the class path.
Java before version 25 cannot bind a login to a connection, so Bouncy Castle does
the TLS there. The driver class is `ugarit.jdbc.Driver`.

In DBeaver: Database > Driver Manager > New, class `ugarit.jdbc.Driver`, address
`jdbc:ugarit://{host}[:{port}]`, port 5433, and all four jars under Libraries.
Set `ca` in the driver properties of the connection.

## Transactions over several systems

`ugarit.jdbc.UgaritXADataSource` is for transaction managers, which commit the changes of several databases and message
queues together or not at all. Set `url`, `user`, `password` and, with `setProperties`, the settings from above.
A branch that is prepared stays on the server after a crash of either side, and `recover` finds it again.
Users see only their own branches, administrators all.

## Limits

- With a server from before December 2026, DECIMAL, DATE and TIMESTAMP columns of a
  result have the type VARCHAR. `getBigDecimal`, `getDate` and `getTimestamp` work.
- Changing rows through a result and `createBlob` are not supported. `getBytes`,
  `getBlob`, `setBytes` and `setBinaryStream` work with BLOB columns.
- All rows of a result are in memory.

## Build

    python build.py --bouncycastle <folder with bcprov, bcutil and bctls> --out <folder>
