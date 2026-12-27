# Go driver

A `database/sql` driver over the client library `ugarit_client`. It needs Go 1.21
and a C compiler, because it uses cgo.

```go
import (
    "database/sql"
    _ "ugaritdb.org/connectors/go"
)

db, err := sql.Open("ugarit", "ugarit://user:password@127.0.0.1:5433?ca=/path/server.crt")
```

Characters such as `@` or `/` in the password must be percent-encoded, or use
`sql.OpenDB(ugarit.NewConnector(ugarit.Config{...}))`.

For a cluster, name all servers: `ugarit://user:password@db1,db2:5434?ca=...&target=main`. The setting `target` is
`main` (default with several), `standby`, `prefer-standby` or `any`. When the main server stops, the pool of
`database/sql` connects to the next one. A statement that was running then gives an error.

The module is not published. Point to this folder in your `go.mod`:

    require ugaritdb.org/connectors/go v0.0.0
    replace ugaritdb.org/connectors/go => ../path/to/go

Tell the linker where the library is with `CGO_LDFLAGS=-L<folder>`. When the program
runs, the library must be on `PATH` (Windows) or `LD_LIBRARY_PATH` (Linux).

DECIMAL, DATE and TIMESTAMP values are returned as strings, and BLOB values as `[]byte`.
When a context ends, the server stops the running statement.
