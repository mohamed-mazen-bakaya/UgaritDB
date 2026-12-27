# K4: Python DB-API 2.0 driver (`ugarit`)

For Python 3.10 and newer. It uses `cffi` and the UgaritDB client library, over TLS 1.3 and SCRAM-SHA-256-PLUS.

```bash
pip install ugarit-1.0.0-py3-none-win_amd64.whl     # or the manylinux/linux wheel
```
```python
import ugarit

with ugarit.connect("127.0.0.1", 5433, "operator", password, ca_file="server.crt") as db:
    cur = db.cursor()
    cur.execute("INSERT INTO sales VALUES (?, ?)", (1, 250))
    for row in cur.execute("SELECT * FROM sales WHERE amount > ?", (100,)):
        print(row)
db.close()
```
- Parameters use `?`. The driver writes them as quoted SQL literals.
- A transaction starts with the first statement. End it with `commit()` or `rollback()`, or use `autocommit=True`.
- `DECIMAL`, `DATE` and `TIMESTAMP` results are `str`, because the server sends them as text.
- `BLOB` values are `bytes`, also as parameters.
- `db.cancel()` stops the statement that another thread runs on the connection. The error has the detail `ugarit.CANCELLED`.
- When a statement fails in a transaction, call `rollback()`.
- For a cluster, give all servers: `ugarit.connect("db1,db2:5434", ...)` or a list. `target` is `"main"` (default with several),
  `"standby"`, `"prefer-standby"` or `"any"`. After the main server has stopped, `db.closed` is true. Connect again to reach the next one.
- The wheel holds the client library. To use another one, set `UGARIT_CLIENT_LIBRARY` to its path.