# Rust crate

A safe wrapper over the client library `ugarit_client`, without other crates. It
needs Rust 1.70.

```rust
let mut db = ugarit::Config::new("127.0.0.1", "user", "password", "/path/server.crt").connect()?;
let mut change = db.transaction()?;
change.execute("INSERT INTO t VALUES (?, ?)", &[1.into(), "one".into()])?;
change.commit()?;
let rows = db.query("SELECT id, name FROM t", &[])?.rows;
```

For a cluster, `host` names all servers, such as `"db1,db2:5434"`, and `Config::target` says which one is wanted. Without it
that is the main server. When `db.is_open()` is false, connect again to reach the next main server.

The crate is not published. Use it with a path in `Cargo.toml`:
`ugarit = { path = "../path/to/rust" }`.

Set `UGARIT_CLIENT_LIB_DIR` to the folder of the library when you build. When the
program runs, the library must be on `PATH` (Windows) or `LD_LIBRARY_PATH` (Linux).

DECIMAL, DATE and TIMESTAMP values are text, and BLOB values are bytes. `db.canceller()`
gives another thread the means to stop a running statement. A transaction that is dropped without
`commit()` is rolled back.
