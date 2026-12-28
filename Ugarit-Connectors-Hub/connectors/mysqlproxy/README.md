# K5: MySQL Adapter (`ugarit-mysqlproxy`)

- **Target clients:** **MySQL Workbench** and other programs and drivers that speak the protocol of MySQL 8
- **How it works:** the adapter takes connections of MySQL clients, on `127.0.0.1` by default, translates their SQL and sends it to UgaritDB over TLS 1.3 + SCRAM-SHA-256-PLUS (`libugarit.h`). It reports itself as MySQL `8.4.0-UgaritDB-v1`.
- **Databases:** the schemas of UgaritDB appear as the databases of MySQL. `USE sales` chooses a schema, and `CREATE DATABASE` makes one. `DROP DATABASE` works only when it is empty.
- **System tables:** `SHOW`, `DESCRIBE`, `information_schema` and the variables in `performance_schema` come from the server with the rights of the connected user. SQLite, which is linked into the program, answers the queries on them.

## Quickstart
1. Start `ugarit-server`, for example on port 5433 with the certificate `server.crt`.
2. Start the adapter:
   ```bash
   ugarit-mysqlproxy --port 3306 --upstream-host 127.0.0.1 --upstream-port 5433 --ca path/to/server.crt
   ```
   Choose another `--port` if a MySQL server already uses 3306.
3. Connect the client to `127.0.0.1` and this port, with a user of UgaritDB, such as `operator`.

## Login and encryption
- Clients log in with `caching_sha2_password`, the standard of MySQL 8. Only UgaritDB can check a password, so the client sends it to the adapter, either inside TLS or encrypted with an RSA key.
- TLS is always offered, with a certificate that the adapter makes at its start, or with `--cert` and `--key`. A client that checks the certificate needs the second way.
- With `--listen` and another address than `127.x.x.x`, clients must use TLS.
- All clients reach the server from the address of the adapter. After a wrong password the server lets this address wait, and with it the others.

## SQL
- **Translated:** backticks, `"texts"`, `LIMIT 5, 10`, `/` and `DIV`, `<=>`, `IF`, `CONCAT`, `DATE_ADD`, `INTERVAL`, `DATE_FORMAT` with a fixed format, `DATEDIFF`, `CAST`, aliases in `GROUP BY` and `HAVING`, `JOIN … USING`, `INSERT … SET`, `TRUNCATE` and more. Numbers and texts take the type of their column, as in `WHERE id = '5'`.
- **Types:** all integers are `BIGINT`, `TINYINT(1)` is `BOOLEAN`, `DATETIME` is `TIMESTAMP`, `VARCHAR(20)` and `ENUM` are `TEXT` with a check. `JSON`, `TIME` and the large texts are `TEXT`. `UNSIGNED` is not checked.
- **`AUTO_INCREMENT`** uses a sequence of UgaritDB with the name `schema.table.column.auto_increment`. `ENGINE=ColumnStore` makes a column table, every other engine a row table.
- **Transactions:** a statement that fails does not end the transaction, as in MySQL. `autocommit`, savepoints and `SELECT … FOR UPDATE` work. Isolation is always snapshot isolation (`REPEATABLE READ`). `SERIALIZABLE` and `READ ONLY` give an error. `CREATE`, `ALTER` and `DROP` commit an open transaction.
- **Errors** have the numbers of MySQL, such as 1062 for a duplicate key, 1213 for a deadlock and 1205 for a lock that was not free in time.
- **Prepared statements**, several statements in one request, `KILL QUERY` and the stop button of clients work.

## Different from MySQL
- Texts are compared with regard to capital letters: `'A' = 'a'` is false. Names of tables and columns are found without regard to them.
- Times are in UTC, and another `time_zone` gives an error.
- An `UPDATE` counts all rows that it finds, also those that already had the new values.
- `foreign_key_checks = 0` and most other variables are accepted and have no effect.
- One request may have 1 MiB, and the rows of one result 16 MiB. These are the limits of the server.
- **Not supported, with a clear error:** `REPLACE`, `INSERT IGNORE`, `ON DUPLICATE KEY UPDATE`, `UPDATE` and `DELETE` with a `LIMIT` that is smaller than the rows found, `DELETE` and `UPDATE` with a join, `ALTER TABLE … MODIFY`, `CHANGE` and `RENAME`, adding a key to an existing table, `DEFAULT CURRENT_TIMESTAMP`, `GROUP_CONCAT`, `REGEXP`, `WITH ROLLUP`, `LOCK TABLES`, `LOAD DATA`, temporary tables, events and users and roles with `CREATE USER 'a'@'%'`.
- **MySQL Workbench:** of the administration pages only "Server Status" works. The others read tables that only a MySQL server has. Users are managed with the SQL of UgaritDB. The data grid of Workbench 26.10 sends a text with an apostrophe without escaping it, which gives an error. Write such a change as an `UPDATE` statement.
- The text of procedures, functions and triggers is not shown. They are written in the SQL of UgaritDB.

## Cluster
`--upstream-host db1,db2:5434` connects each client to the main server, and `--target standby`, `prefer-standby` or `any` to others. `@@read_only` tells which one it is. When the main server stops, the connections end, and new ones reach the next main server. A change on a standby gives the error 1290.

## MySQL Workbench
Checked on the screen with DBTEST in Workbench 26.10: the list of schemas, tables, views and columns, queries, scripts with several statements, transactions, the stop button, and changing, adding and deleting rows in the data grid.

## Build and tests
- Needs the header and library of SQLite 3.44 or later (`libsqlite3-dev`, or `sqlite3` of MSYS2).
- `ctest -R mysqlproxy` runs the adapter with the sample database DBTEST, with random broken input, and with a cluster whose main server stops.
- **Checked with:** PyMySQL 1.2, MySQL Connector/Python 26.10, MySQL Workbench 26.10 with its MySQL Shell
