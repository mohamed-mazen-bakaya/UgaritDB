# K4: DbGate plugin (`dbgate-plugin-ugarit`)

Adds UgaritDB to DbGate 7: tables, views, keys, indexes, routines, the data
grid, and queries. It speaks the UgaritDB protocol itself over TLS 1.3 and
SCRAM-SHA-256-PLUS, so it needs no native library.

## Install
Copy the folder `dbgate-plugin-ugarit` to `%USERPROFILE%\.dbgate\plugins` on
Windows, or to `~/.dbgate/plugins` on Linux. Then restart DbGate.

Add a connection of type **UgaritDB**. On the **SSL** tab, turn on SSL and choose the
certificate of the server as **CA Cert**. The connection is refused without it.

For a cluster, write all servers into the field **Server**: `db1,db2:5434`. DbGate then uses the main server, or a
standby when the connection is read only.

## Limits
- Write `BEGIN TRANSACTION;` in a script. After `BEGIN` alone, DbGate takes the next statements for one block.
- The data grid shows `DECIMAL`, `DATE` and `TIMESTAMP` values as the server writes them. Results of queries name their types.
- `BLOB` values are bytes in the data grid and in imports and exports.

## Build
```bash
node build.js
```
This writes `dist/backend.js` and `dist/frontend.js`. It needs only Node.

The plugin uses the plugin interface of DbGate, and its license is GPL-3.0, as that of DbGate.
