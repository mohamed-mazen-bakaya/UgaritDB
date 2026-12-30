<p align="center">
  <img src="assets/logo/svg/ugaritdb_logo_dark.svg" alt="UgaritDB" width="560" />
</p>

# UgaritDB

UgaritDB is a durable relational engine for transactions and analytics. Its data is on encrypted, compressed pages, and an amount of memory that you set keeps what is in use. It is built over **Ugarit-Framwork** (`C23` OS/crypto/framing + `C++20` WAL, MVCC, catalog, checkpoint, backup, and SCRAM/TLS).

## Release v1 Roadmap
- **D1 — Database Lifecycle:** Open, recover, checkpoint, orphan sweep, and online backup/restore over `Ugarit-Framwork`.
- **D2 — Real SQL Front-End:** Quote-aware lexer, recursive-descent AST parser, binder (`NULL` vs `'NULL'`), UgaritScript `U0` hooks.
- **D3 — Row Engine & MVCC:** Rows and indexes in a tree of pages, Snapshot Isolation (`First-Updater-Wins`).
- **D4 — RBAC & Security:** Account and role lifecycle, `GRANT`/`REVOKE`, `127.0.0.1` default bind, mandatory bootstrap credentials.
- **D5 — TLS 1.3 Server & Pool:** Wire Protocol v1, SCRAM-SHA-256 (`600,000` default / `100,000` floor), `PLUS` no-downgrade, bounded queues.
- **D6 — C17-Safe Client SDK & CLIs:** `include/ugarit/libugarit.h` (`-std=c17` + `cffi`, TLS 1.3 + SCRAM-SHA-256-PLUS), `ugarit-cli`, `ugarit-admin`, and `ugarit-server`.

## Supported systems

- **Windows** 10 version 1903 or newer on x86-64. The tests run on Windows 11. Names of files and folders can have letters of all
  languages.
- **Linux** on x86-64. The tests run on Debian 13.
- **ARM processors** are not tested.
- **macOS** is not supported. The files in `packaging/macos` are only a preparation: the Framework uses functions for files and key
  devices that macOS does not have.

## Embedded transaction lifecycle

Use Database::begin_transaction(), commit_transaction(), and
abort_transaction() for caller-managed SQL transactions. Database::close()
returns WRITE_BUSY while any read or write transaction is active and leaves
the database open. Commit or abort those transactions before retrying close.
Keep the Database alive while using it. Coordinate direct access through the
borrowed store, catalog, and WAL pointers with database shutdown.

A write transaction can be larger than one batch of the log (20 MiB). Its changes stay
in memory until the commit, so load very large amounts of data in several transactions.
After a power loss a transaction is there as a whole or not at all.

Row statements hold a shared database lifecycle lock. Administrative SQL,
schema changes, and lifecycle operations take an exclusive lock. WAL commits
still have a defined durable order. Use a separate transaction for each
concurrent caller.

## Storage, memory and encryption

A new database keeps tables, indexes and its catalog in one file of pages. Each block of pages
is compressed, encrypted with AES-256-GCM and checked when it is read. A damaged block is
named in the error, and its content is never used as data. The log and temporary files are encrypted too.
Column tables store their rows in blocks of values that are packed by dictionaries, run lengths and bits.
`information_schema.column_storage` shows the methods and sizes of each column.

**Memory.** `memory_mb` in the configuration of the server is one amount for everything: half for
the rows that statements hold, three eighths for pages of the database, and one eighth for changes
that a checkpoint has not written yet. Without a value it is a quarter of the installed memory. A database can
be much larger than this. Sorts, joins, groups, `DISTINCT` and windows that need more continue in
encrypted temporary files, in `temp_dir` and with `temp_mb` at most. One group, one part of a window and the result that
goes to the client have to fit in memory. `statement_memory_mb` limits a single statement. `SHOW HEALTH`
has the lines `memory` and `vacuum`. Embedding applications use `DatabaseConfig::page_cache_bytes`,
`checkpoint_memory_bytes`, `statements_memory_bytes`, `temp_dir` and `max_temp_bytes`.

**Large queries.** Tables are read in batches of values, and filters, calculations, joins and groups work on
a whole batch at once, with AVX2 where the processor has it. Queries over tables with more than 20,000 rows run in several threads.
All queries share `query_threads` of the server configuration, one for each processor by default. `SET parallel_workers = 2`
gives the queries of a session fewer, and `EXPLAIN` shows the line `PARALLEL`. The results are the same with any number.
`ANALYZE` helps to choose the best join: without it every table counts as small. Embedding applications use
`DatabaseConfig::query_threads` and `parallel_min_rows`.

**Free space.** Space of deleted rows is used again. `VACUUM` gives it back to the disk, for the whole database
or with `VACUUM name` also merges the changes of one table, while other sessions go on. The server
does this by itself when a column table has many changes, or when at least half of the file and 64 MiB are free.

**A database of an older version** opens and works as before, with all its data in memory. This
command makes a backup and then moves the database to pages. The server must be stopped:

```bash
ugarit-admin convert --data-dir <folder>
```

The backup and its key are next to the folder, with `-before-convert` in their names. Older versions of UgaritDB
cannot open a database after the conversion.

**Keys.** The key store of the database, `keystore.dat`, has the keys. Windows protects it for the user of the
server, and on Linux only that user can read it. It can be encrypted with one more key that is not
in the folder of the database: a file on another disk, or a key in a device with a PKCS#11 module.

```
keystore_key_file = <file from ugarit-admin backup create-key>
# or
keystore_pkcs11_uri = pkcs11:token=<token>;object=<key>?module-path=<module>&pin-source=file:<file with the PIN>
keystore_pkcs11_module_sha256 = <SHA-256 of the module>
```

The key store gets this protection with the next start. `ugarit-admin unprotect-keystore` removes it. The
database cannot be opened without that key, so keep a copy or a backup.

`ALTER DATABASE CHANGE KEY` writes all data again with a new key, while the other sessions go on, and deletes the
old keys. It needs an administrator and, for a while, free space for a second copy of the data. `old_keys_deleted` is false when the
log archive is behind; run it again when `SHOW HEALTH` shows the archive as `OK`. Backups and the archive have their own copy of
the keys, wrapped by the backup key.

## Backups and restore to a point in time

`BACKUP DATABASE TO '<folder>'` makes a backup while the server is in use, for example from `ugarit-cli`. The other
sessions go on reading and writing. The backup has every row that was confirmed before it started, and its files are
read back and checked before the statement returns. It needs an administrator, the full path of a folder on the
server, and a key that is made once:

```bash
ugarit-admin backup create-key --out <file>
```

The data in a backup is compressed with Zstandard and encrypted. The log files in it stay as they are. A version of UgaritDB
from before this change cannot restore a compressed backup. `backup_compression = off` in the configuration, or
`--no-compression` with `ugarit-admin backup create`, makes one that it can read. Backups from before go on working.

Set `backup_key_file = <file>` in the configuration of the server. Without this file nobody can read the backups,
so keep a copy in another place.

With `archive_dir = <folder>` the server also copies its log to that folder, best on another disk. Every change is
there after at most `archive_interval_seconds` (60), and when the server stops. A backup and the archive together give
back the state of any later moment, such as the second before a table was dropped. The time is in UTC:

```bash
ugarit-admin backup restore --backup-dir <backup> --archive-dir <archive> --kek-file <file> --data-dir <new folder> --to-time '2026-12-31 11:59:59'
```

Without `--to-time` or `--to-lsn` the newest archived change is the end. The moment must be at least a second after the
start of the backup. A log file that is damaged or missing before that moment stops the restore, and the target folder
is not touched. `backup verify` checks a backup without restoring it. After a restore, make a new backup: the
restored database starts a new log. If the archive folder cannot be written, `SHOW HEALTH` shows `log_archive` as
`FAILED`, and the server keeps its log until the copy succeeds or the size limit of the log is reached.
Embedding applications use `DatabaseConfig::backup_keys`, `archive_dir` and `archive_interval`.

Files of the archive are not deleted automatically. Those from before the oldest backup that you keep can go.

## D2 SQL front end

The C++20 API in `ugarit/dbms/sql.hpp` parses one statement of up to 1 MiB. The
initial grammar covers `CREATE [ROW] TABLE`, `DROP TABLE`, multi-row
`INSERT ... VALUES`, and single-table `SELECT` with an optional equality or
`IS [NOT] NULL` predicate. Unquoted names fold to lowercase. Double-quoted
names preserve case, and single-quoted strings remain text, including `'NULL'`.
New names, string literals, and comments must be valid UTF-8. Identifiers
are at most 128 bytes, and new names exclude control and invisible formatting
characters. Double-quoted references resolve legacy names by their stored
bytes, including names with control characters or older non-UTF-8 encodings.
Older persisted values remain readable through the existing decoding path.
The SQL parser has an optional Linux Clang sanitizer fuzz target. Configure with
UGARIT_DBMS_BUILD_FUZZER=ON and run fuzz_sql_parser.
Queries may join up to 73 tables per statement (1 FROM table + 72 JOIN clauses,
enforced by `kMaxJoinedTables = 73` in `src/cpp/sql_parser.cpp`). Intermediate join
a statement that needs more memory or temporary space than its limits fails with `UGARIT_ERR_LIMIT_EXCEEDED`.

The binder resolves SELECT and INSERT columns against a supplied catalog
transaction and checks literal types and required INSERT values.

`Database::execute_ddl()` stages table and index creation and removal, plus UgaritScript
procedure and function headers, in the caller's MVCC transaction. The caller
commits successful changes. A catalog failure aborts the transaction so partial
DDL cannot be committed. Routine definitions use separate procedure and function
namespaces and survive WAL recovery and checkpoints. `Database::get_routine()`
reads a signature from a transaction's catalog snapshot.

UgaritScript U0 signatures can declare scalar or `TABLE (...)` parameters and
function results. Table columns can be marked `NOT NULL`. Unqualified
`VARCHAR` is an alias for `TEXT`. The catalog reads scalar signatures created
by the D2 preview and uses a versioned encoding for table signatures.

Run `d2_sql_frontend_test` to check parsing, binding, transactional DDL, and
recovery of both catalog formats. UgaritScript bodies and `CALL` belong to U1.

## D3 row engine and snapshot isolation

`Database::execute_dml(tx, sql, result)` executes single-table SELECT,
multi-row INSERT, UPDATE with literal assignments, and DELETE. The caller
opens the transaction and commits successful writes. SELECT returns typed rows
and writes return the affected row count. Equality can use a primary key or a
materialized secondary index. Other predicates read bounded pages of
snapshot-visible rows. SELECT and DELETE support LIMIT, including zero.
A limit counts matching rows. `SELECT … LIMIT n OFFSET m` skips the first
`m` matching rows before returning up to `n` projected rows. Use a single
embedded read transaction for a consistent multi-page snapshot. Network
requests use separate snapshots, so updates between pages can shift rows.
Choose a page size that fits the listener's 1 MiB result frame.
UPDATE without WHERE affects
all visible rows, as does DELETE without WHERE or LIMIT.

The preview supports a single-column primary key and keyless tables. It stores
rows in the Framework MVCC store and uses its WAL and checkpoints. Duplicate
keys abort the write transaction, including earlier rows in the same INSERT
or UPDATE. A primary-key change moves the row to its new key in the same
transaction. Effective row writes hold a shared schema guard until the
transaction ends. Independent rows can be written by overlapping transactions.
Competing writes to the same row or unique index key fail with a conflict, or
wait, see [Waiting for locks](#waiting-for-locks).
DDL takes an exclusive catalog lock and rejects snapshots that missed a
guarded write. Keyless inserts use generated 128-bit IDs. Rows created by the
earlier sequence-based engine remain readable and writable.

`CREATE [UNIQUE] INDEX index_name ON table_name (column_name)` backfills one
non-BLOB column in the caller's transaction. Unique indexes allow multiple NULLs.
INSERT, UPDATE, DELETE and primary-key moves update entries atomically. Use
`DROP INDEX index_name ON table_name` to remove both the definition and entries.
Manage SQL row indexes using SQL DDL. DROP INDEX detaches the definition
in one transaction and queues its entries for reclamation. For earlier
catalog-only definitions, reads scan and writes require dropping and
recreating the index through SQL.

A query can read the primary key or an index when `WHERE` compares its columns
with values by `=`, or its next column by `<`, `>` or `BETWEEN`, and also for
`ORDER BY ... LIMIT`. An index on several columns serves its first columns alone
if the others are `NOT NULL`. The estimated cost decides between an index and
reading the whole table, see [How a query runs](#how-a-query-runs).
Indexes on several columns from 1.0.0 stay correct for uniqueness, but queries
use them only after `REINDEX TABLE`.

Five kinds of indexes are stored with the table, so a restart does not build them again:

| `CREATE INDEX i ON t USING ...` | For |
|---|---|
| `BTREE (a, b)`, the default | `=`, `<`, `>`, `BETWEEN` and `ORDER BY` |
| `HASH (a, b)` | `=` on all of its columns, also with long texts |
| `BITMAP (a)` | Columns with few different values. `AND`, `OR` and `IN` over several bitmap indexes read only the rows that match. |
| `FULLTEXT (a) LANGUAGE german` | Words in a text. Languages: `simple` (the default), `english`, `german`, `arabic` |
| `SPATIAL (a)` | Where a column of type `GEOMETRY` meets another geometry or is near it |

`TEXT_MATCH(column, 'query')` finds texts, with and without an index, and `TEXT_RANK(column, 'query')` sorts them
from 0 to 1. A query has words that must all be there, `"words in this order"`, `one OR other`, `-without` and
`begin*`. Capital letters and accents make no difference, and with a language neither do the usual endings of
words: `cafe` finds `Café`, and `strasse` finds `Straßen`. A column with a full-text index is searched in the
language of the index. A third argument chooses another one. Rows that a transaction adds, changes or removes
appear in its own searches at once.

A column of type `GEOMETRY` keeps points, lines and areas as text: `POINT(1 2)`, `LINESTRING(0 0,3 4)`,
`POLYGON((0 0,4 0,4 4,0 0))` with holes as further rings, `MULTIPOINT`, `MULTILINESTRING`, `MULTIPOLYGON` and
`GEOMETRYCOLLECTION`. The functions are:

| Functions | For |
|---|---|
| `ST_POINT(x, y)`, `ST_MAKEENVELOPE(x1, y1, x2, y2)`, `ST_MAKELINE`, `ST_GEOMFROMTEXT`, `ST_GEOMFROMGEOJSON` | Making a geometry |
| `ST_INTERSECTS`, `ST_DISJOINT`, `ST_CONTAINS`, `ST_WITHIN`, `ST_COVERS`, `ST_DWITHIN(a, b, distance)` | Comparing two |
| `ST_DISTANCE`, `ST_AREA`, `ST_LENGTH`, `ST_PERIMETER`, `ST_X`, `ST_Y`, `ST_NPOINTS` | Measuring |
| `ST_DISTANCESPHERE` | Metres between two points of longitude and latitude, on a sphere |
| `ST_SRID`, `ST_SETSRID(g, srid)`, `ST_TRANSFORM(g, srid)`, `ST_ASEWKT` | Coordinate systems |
| `ST_CENTROID`, `ST_ENVELOPE`, `ST_ASTEXT`, `ST_ASGEOJSON`, `ST_GEOMETRYTYPE`, `ST_ISEMPTY`, `ST_ISVALID` | The rest |

A spatial index serves `ST_INTERSECTS`, `ST_CONTAINS`, `ST_WITHIN`, `ST_COVERS`, `ST_DWITHIN` and
`ST_DISTANCE(a, b) < number` when one side is the column and the other a constant geometry.

A geometry can name its coordinate system in front: `SRID=4326;POINT(36.3 33.5)`. Without a number the coordinates are those of
a plane. `ST_POINT`, `ST_MAKEENVELOPE` and `ST_GEOMFROMTEXT` take the number as a last argument.

- `4326` (WGS 84, as in GPS) and `4258` have longitude and latitude in degrees. Distances, lengths and areas are then in metres and square
  metres on the ellipsoid of the earth, also over the date line and around the poles, and with the index. A line between two
  places is less than 0.2 % longer than the shortest way.
- `3857` (maps in the web), `3395`, `3035` (Europe) and the UTM zones of WGS 84, ETRS89 and NAD83 are planes in metres.
  `information_schema.spatial_ref_sys` lists all of them. `ST_TRANSFORM(g, 32637)` moves a geometry into another one.
- Two geometries of different systems are refused. `CHECK (ST_SRID(place) = 4326)` keeps other systems out of a column.

A column of type `JSON` takes only valid JSON and keeps it without spaces, with every digit of its numbers. Of two equal keys the last
one stays. A `JSON` value inside of another one stays JSON, while a text becomes a string.

| Function | Result |
|---|---|
| `doc -> 'key'`, `doc -> 0`, `doc ->> 'key'` | A part as JSON, and as text |
| `JSON_VALUE(doc, path [RETURNING type])`, `JSON_QUERY(doc, path)`, `JSON_EXTRACT`, `JSON_EXISTS`, `JSON_CONTAINS(doc, part)` | Reading, with paths such as `$.items[0].name`, `$.items[last]` and `$.items[*]` |
| `JSON_OBJECT('id', id, 'name', name)`, `JSON_ARRAY(1, 2)` | Making it from values. `ABSENT ON NULL` and `NULL ON NULL` decide about `NULL` |
| `JSON_ARRAYAGG(x ORDER BY y)`, `JSON_OBJECTAGG(key, value)` | Making it from rows |
| `JSON_SET(doc, path, value, ...)`, `JSON_INSERT`, `JSON_REPLACE`, `JSON_REMOVE`, `JSON_ARRAY_APPEND`, `JSON_MERGE_PATCH` | The document with a change |
| `CAST(text AS JSON)`, `text IS JSON`, `JSON_PRETTY(doc)` | Texts into JSON and back |
| `JSON_TABLE(doc, '$.items[*]' COLUMNS (nr FOR ORDINALITY, id BIGINT, name TEXT PATH '$.title'))` in `FROM` | Rows and columns |

A column of type `XML` keeps well-formed XML as text. `XMLELEMENT`, `XMLATTRIBUTES`, `XMLFOREST`, `XMLCONCAT`, `XMLAGG(x ORDER BY y)`,
`XMLCOMMENT` and `XMLPI` make it out of rows, and `XMLPARSE` and `XMLSERIALIZE` turn texts into XML and back. Searches are
XPath 1.0:

| Function | Result |
|---|---|
| `XMLEXISTS('//item[@price > 5]' PASSING doc)`, `XMLQUERY('//item' PASSING doc)` | Whether there is something, and the XML that was found |
| `XPATH_STRING(doc, path)`, `XPATH_NUMBER(doc, path)`, `XPATH_BOOLEAN(doc, path)` | A value from the document |
| `XMLTABLE('//item' PASSING doc COLUMNS nr FOR ORDINALITY, price DECIMAL(8,2) PATH '@price')` in `FROM` | Rows and columns |

A path with prefixes begins with `declare namespace p = "address";`, and `XMLTABLE` takes `XMLNAMESPACES('address' AS p)`. XML
never loads files or addresses: a document with a `DOCTYPE` is refused, and so are its entities.

A property graph shows stored tables as vertices and edges. It keeps no data of its own, so each query sees the rows of the moment:

```sql
CREATE PROPERTY GRAPH staff
  VERTEX TABLES (hr.employees LABEL employee PROPERTIES (id, name))
  EDGE TABLES (hr.employees AS reports_to
    SOURCE KEY (id) REFERENCES employees (id) DESTINATION KEY (manager_id) REFERENCES employees (id));

SELECT * FROM GRAPH_TABLE (staff
  MATCH p = ANY SHORTEST (boss WHERE boss.id = 1)<-[r IS reports_to]-+(e IS employee)
  COLUMNS (e.name, PATH_LENGTH(p) AS level, LISTAGG(r.name, ' > ') AS way));
```

Keys come from the primary keys and properties from the columns, and an edge table with foreign keys needs only
`SOURCE a DESTINATION b`. A pattern has edges `-[e]->`, `<-[e]-` and `-[e]-`, labels with `IS a|b`, conditions with `WHERE`, and the
quantifiers `{2}`, `{1,3}`, `+` and `*`. Paths of any length need `ANY SHORTEST`, `TRAIL` (no edge twice), `ACYCLIC` (no vertex
twice) or `SIMPLE` (only the first vertex can come again, at the end) before them. Along the edges of a path `COUNT`, `SUM`, `AVG`,
`MIN`, `MAX` and `LISTAGG` work. The rights, policies and labels of the tables hold here too.
`information_schema.property_graphs` lists the graphs.

A foreign table shows rows that are elsewhere: in a CSV or Parquet file, in PostgreSQL, or in any database with an ODBC
driver. It can be used in every `SELECT` like another table, and only read. It is switched off until the configuration names
the sources, for example `foreign_sources = csv, parquet, postgresql, odbc`. Files must be below the folder `foreign_dir`.

```sql
CREATE SERVER files FOREIGN DATA WRAPPER csv;
CREATE FOREIGN TABLE bonus (employee BIGINT, amount DECIMAL(10,2)) SERVER files
  OPTIONS (filename 'bonus.csv', header 'true', delimiter ';', null 'NA');
CREATE SERVER lake FOREIGN DATA WRAPPER parquet;
CREATE FOREIGN TABLE sales SERVER lake OPTIONS (filename 'sales.parquet'); -- The columns come from the file.
CREATE SERVER shop FOREIGN DATA WRAPPER postgresql
  OPTIONS (host 'db.example.com', dbname 'shop', user 'reader', password '...', ca_file '/etc/ssl/shop-ca.pem');
CREATE FOREIGN TABLE orders (id BIGINT, word TEXT OPTIONS (column_name 'The Word')) SERVER shop
  OPTIONS (schema_name 'public', table_name 'Orders');
CREATE SERVER other FOREIGN DATA WRAPPER odbc OPTIONS (connection 'DSN=other;UID=reader;PWD=...');
SELECT e.name, b.amount FROM hr.employees e JOIN bonus b ON b.employee = e.id;
GRANT USAGE ON FOREIGN SERVER files TO clerk; -- Beside SELECT on the table
```

- Only administrators create servers and foreign tables. A role needs `SELECT` on the table and `USAGE` on its server.
  Policies, masks and column levels work as for other tables.
- PostgreSQL is asked over TLS, except on the same computer (`tls 'on'` or `'off'` decides otherwise), and with
  SCRAM-SHA-256. The session there is read only.
- Only the needed columns are asked for. PostgreSQL and ODBC sources also get comparisons of `BIGINT` columns with numbers;
  all other conditions are checked here.
- Each query reads the source as it is then. It is not part of the snapshot of a transaction. A materialized view keeps a
  copy.
- Parquet: no lists or structures, no encryption, and no compression with Brotli or LZO. GZIP, Snappy, LZ4 and Zstandard work.
- The password of a server is stored in the encrypted database. `information_schema.foreign_servers`, the audit log and the
  list of slow queries do not show it.

A pipe is the way in the other direction: it reads a topic of Apache Kafka all the time and writes the messages into a table. It is
switched on with `kafka` in `foreign_sources`.

```sql
CREATE SERVER events FOREIGN DATA WRAPPER kafka
  OPTIONS (brokers 'kafka1:9093,kafka2:9093', user 'ugarit', password '...', login 'scram', tls 'on', ca_file '/etc/ssl/kafka-ca.pem');
CREATE PIPE new_orders FROM SERVER events TOPIC 'orders' START FIRST ON ERROR STOP AS
  INSERT INTO web_orders SELECT JSON_VALUE(message, '$.id' RETURNING BIGINT), JSON_VALUE(message, '$.country'), sent_at FROM messages;
ALTER PIPE new_orders PAUSE;   -- And RESUME, START FIRST, START LAST
SELECT * FROM information_schema.pipes;
```

- The table `messages` has the columns `partition_number`, `message_offset`, `sent_at`, `message_key`, `message` (NULL when it is no
  text) and `message_bytes`. The `SELECT` can filter, calculate, group, and join with tables of the database.
- The rows and the place in the topic are written in one transaction. So each message is used exactly once, also after a crash of
  the server. In a cluster the main server reads, and the next one goes on at the same place.
- `ON ERROR STOP` waits with the message that does not fit, and `SHOW HEALTH` reports it. `ON ERROR SKIP` leaves it out and counts it.
- A continuous view over the table gives sums by minute or hour that stay current, and a stream passes the rows on.
- Messages of transactions that Kafka has not committed are not read. Compression with GZIP, Snappy, LZ4
  and Zstandard works.
- Only administrators create and see pipes.

A pipe from a stream sends the changes of tables to a topic, and Kafka passes them on to the other systems:

```sql
CREATE STREAM order_changes ON sales.orders, sales.order_items KEEP '7 days';
CREATE PIPE orders_out FROM STREAM order_changes TO SERVER events TOPIC 'erp.orders' START FIRST ON ERROR STOP;
```

- Each change is one message, about a tenth of a second after the commit. Its text is JSON:
  `{"change_id":"1234.0.8f3a21bc","commit_number":1234,"changed_at":"...","table_name":"sales.orders","operation":"UPDATE","old_row":{...},"new_row":{...}}`.
  Changes that are rolled back are never sent.
- The key of a message is the table and its primary key, `{"table_name":"sales.orders","key":{"id":7}}`, and it chooses the partition as
  in the Java client. So the changes of a row stay in order. The changes of a table without a primary key have no key and are all in
  one partition. When an `UPDATE` changes the primary key, two messages come: `DELETE` with the old key and `INSERT` with the new
  one, with the same `change_id`.
- Each change is in the topic once, also after a crash of the database or of Kafka and after broken connections: a batch that is sent
  again has the same numbers, and Kafka leaves it out. Kafka forgets these numbers after a day, or when it loses data. If a batch
  was on its way then, it can come twice, and readers see that by its `change_id`.
- When Kafka cannot be reached, the changes wait in the stream. If `KEEP` removes some before they were sent, the pipe stops with an
  error. `START FIRST` begins with the oldest change that is left, and `START LAST` with the next one.
- The topic has to be there. The user needs the right to write to it, and `IdempotentWrite` on the cluster with Kafka before 3.0.
- `ON ERROR SKIP` leaves out a change that is larger than `max.message.bytes` of the topic. `ON ERROR STOP` waits until that is raised.
- The messages show all columns, whatever policies and masks say. Who may read the topic is decided in Kafka.
- In `information_schema.pipes`, `places` is the last change that was sent. It is `last_change_id` in `information_schema.streams` when
  nothing waits. `DROP STREAM` is refused while a pipe sends it.
- A copy of the database that is restored from a backup sends too. Without `kafka` in `foreign_sources` it sends nothing.

A stream gives other programs every change of some tables, in the order of the commits.

```sql
CREATE STREAM order_changes ON sales.orders, sales.order_items KEEP '7 days';
SELECT * FROM STREAM_CHANGES(order_changes, NULL, 500);
SELECT * FROM STREAM_CHANGES(order_changes, '1234.0.8f3a21bc', 500);
```

- Each row has a `change_id`, the number and the time of the commit, the table, the operation, and the old and the new row
  as JSON. A program saves the last `change_id` together with its work and asks for what comes behind it. So it misses no
  change and gets none twice, also after a crash of the program or of the database.
- The changes are written in the same transaction as the rows. A transaction that is rolled back leaves none. Cascades,
  triggers, `COPY` and partitions that leave a table are changes too. Another storage or a new column is none.
- `KEEP` removes older changes. A program that waited longer gets an error and not a gap. It then reads the tables again and
  goes on from `last_change_id` in `information_schema.streams`. Without `KEEP` the stream keeps everything.
- A role needs `GRANT USAGE ON STREAM order_changes TO role` and `SELECT` on all columns of the tables. When a row policy or a
  mask of a table applies to the caller, the stream is refused, because it would show what they hide.

`CREATE MATERIALIZED VIEW ... CONTINUOUS AS` keeps the result of a query up to date.

```sql
CREATE MATERIALIZED VIEW sales.by_country CONTINUOUS AS
SELECT country, COUNT(*) AS customers, MIN(created_at) AS first FROM sales.customers GROUP BY country;
```

- The database adds only what has changed to the groups, about ten times a second and in the background. A view is always the
  state after some commit and never half a transaction. `REFRESH MATERIALIZED VIEW` waits for all commits so far.
- The query reads one stored table and has `GROUP BY`, `COUNT`, `SUM`, `AVG`, `MIN` or `MAX`, with `WHERE` and `HAVING`. It has
  no joins, subqueries, `DISTINCT`, functions of users and functions such as `now()`. Another continuous view can be its table.
- When the smallest or the largest value of a group is deleted, the rows of that group are read again. An index on the columns of
  `GROUP BY` makes this fast in a row table.
- `information_schema.continuous_views` shows whether a view has all changes. When a value is not possible, such as a `SUM` that
  is too large for `BIGINT`, the view keeps its last result, `SHOW HEALTH` reports it, and the database tries again.

`PREDICT` uses trained models in the ONNX format, which scikit-learn, PyTorch and most other tools can export. Models are
switched off until the configuration has `onnx_models = yes`. Files must be below the folder `model_dir`.

```sql
CREATE MODEL churn FROM 'churn.onnx';
CREATE MODEL loaded AS SELECT file FROM uploads WHERE id = 1; -- From a BLOB
SELECT id, PREDICT(churn USING age, country, orders) AS answer,
       PREDICT(churn, 'output_probability', 'yes' USING age, country, orders) AS chance
FROM customers ORDER BY chance DESC LIMIT 20;
GRANT USAGE ON MODEL churn TO clerk;
```

- `PREDICT(model, output, class USING values)` gives one value of an output: by the name of a class, or by its position from 1.
  Without a class it gives the only value, or all values as a JSON text. Without an output it takes the first one. An input with many
  values, such as a picture or a series, is one JSON text with an array.
- `information_schema.models` lists the inputs, in the order that `USING` needs, and the outputs with their classes.
- `NULL` goes into the model as a missing number (NaN). When an input is a text or a whole number, the result is `NULL`.
  Models that were trained in the database take `NULL` everywhere.
- Supported are linear models, decision trees and forests, boosted trees, support vector machines, and neural networks with dense,
  convolution, pooling, normalization, recurrent (RNN, LSTM, GRU) and attention layers, and what prepares their inputs. The tests compare
  the results with ONNX Runtime. Nearest neighbours, graphs inside of operators and values in other files are refused by `CREATE MODEL`.
- Models are read and calculated by code of UgaritDB itself, which cannot reach files or the network. A statement with
  `PREDICT` keeps its limits of time and memory, one row uses at most 256 MiB, and a file has at most 64 MiB.
- Only administrators create models. They are stored in the encrypted database, so backups contain them.

`CREATE MODEL ... TRAIN` makes a model from the rows of a query, inside of the database:

```sql
CREATE OR REPLACE MODEL stays TRAIN boosted_trees (trees = 200, depth = 4) TARGET stayed AS
  SELECT age, country, orders, stayed FROM customers WHERE created_at < '2026-01-01';
SELECT id, PREDICT(stays, 'probabilities', 'yes' USING age, country, orders) FROM customers WHERE created_at >= '2026-01-01';
```

| Kind | Options and their defaults |
|---|---|
| `linear_regression` | `l2` (0) |
| `logistic_regression` | `l2` (1), `steps` (200) |
| `decision_tree` | `depth` (6), `min_rows` (5), `classes` |
| `random_forest` | `trees` (100), `depth` (12), `min_rows` (2), `columns` (for each division), `classes`, `seed` (1) |
| `boosted_trees` | `trees` (100), `depth` (4), `min_rows` (5), `rate` (0.1), `l2` (1), `classes`, `seed` (1) |
| `k_means`, without `TARGET` | `clusters` (3), `steps` (100), `seed` (1) |

A target of numbers gives the output `value`, and one of texts or `BOOLEAN` the outputs `label` and `probabilities`; `classes = 1` takes numbers
as classes too. `k_means` gives `cluster`, from 1, and `distances`. The same rows and options always give the same model. It is stored in the ONNX
format like every other model.

Rows that come one after the other in time are grouped and compared with:

| Function | Result |
|---|---|
| `TIME_BUCKET('15 minutes', time[, origin])` | The beginning of the bucket that a time falls into. Weeks begin on Monday. With numbers it is `TIME_BUCKET(10, n)` |
| `DATE_ADD(time, '-1 month')`, `EPOCH_SECONDS(time)` | A time moved by an interval, and its seconds since 1970 |
| `generate_series(start, end[, step])` in `FROM` | One row for each step, for times or numbers, so that gaps show up with `LEFT JOIN`. It can use columns of the tables before it |
| `FIRST_VALUE`, `LAST_VALUE(x IGNORE NULLS) OVER (...)` | The last known value in a gap |
| `INTERPOLATE(x) OVER (ORDER BY time)` | Values on the line between the known ones |

Windows take a frame: `ROWS 9 PRECEDING` or `RANGE BETWEEN INTERVAL '1 hour' PRECEDING AND CURRENT ROW`. An interval is
a text such as `'1 day 12 hours'`, with units from microseconds to years. For example, by hour with a moving average:

```sql
SELECT time_bucket('1 hour', at) AS hour, avg(used) FROM load GROUP BY hour ORDER BY hour;
SELECT at, avg(used) OVER (ORDER BY at RANGE INTERVAL '10 minutes' PRECEDING) FROM load;
```

`FORECAST` says how a series goes on, and `FORECAST_CHECK` how good such a forecast would have been until now:

```sql
SELECT * FROM FORECAST((SELECT TIME_BUCKET('1 month', ordered) AS month, COUNT(*) AS orders
                        FROM sales.orders GROUP BY TIME_BUCKET('1 month', ordered)), 6);
SELECT AVG(ABS(actual - value)) AS error, AVG(ABS(actual - simple)) AS simple_error
FROM FORECAST_CHECK((SELECT month, amount FROM sold), 12);
SELECT s.name, f.at, f.value FROM shops s CROSS JOIN FORECAST((SELECT month, amount FROM sold WHERE shop = s.name), 3) f;
```

- The arguments are a query with a time and a number, the number of steps, and optionally the points in a season and the
  confidence in percent, which is 95. Without a season, or with `NULL`, it is a year for months and weeks, a week for days and
  a day for shorter times. `0` means that there is none.
- The rows of `FORECAST` have `at`, `value`, `low`, `high` and `method`. The real value should be between `low` and `high` about as often as
  the confidence says, as long as the future behaves like the past. In practice it is there a little less often.
- `FORECAST_CHECK` hides the last steps, forecasts them from what was before, and shows `actual` beside `value`, `low` and `high`.
  `simple` is the value one season ago, or else the last one. A forecast that is not better than `simple` is of little use.
- The database tries exponential smoothing with and without a trend and a season, also on logarithms, and the two simple methods. It takes the
  one that would have been best for the end of the series. The same rows always give the same forecast.
- The times need the same distance, and each one a value. A gap is an error that names the first missing time. Leave out a month that has
  not ended yet, because its small number looks like a fall. There can be 4 to 100,000 points and up to 10,000 steps.
- The rights, row policies, masks and limits of the query hold here too.

`CHECK TABLE t` and `CHECK INDEX i ON t` compare the indexes with the rows and show missing and extra entries.
`REINDEX TABLE t` and `REINDEX INDEX i ON t` build them again while other sessions read and write. All bitmap
indexes of a table are built together, and `VACUUM t` does it too. Both statements need an administrator.

`ALTER TABLE` changes a table with all its rows, in one transaction:

```sql
ALTER TABLE t RENAME TO u;
ALTER TABLE u RENAME COLUMN a TO b;                       -- And RENAME CONSTRAINT x TO y
ALTER TABLE u ALTER COLUMN b TYPE DECIMAL(10,2) USING b / 100.0;  -- Without USING the values are converted
ALTER TABLE u ALTER COLUMN b SET NOT NULL;                -- DROP NOT NULL, SET DEFAULT 5, DROP DEFAULT
ALTER TABLE u ADD CONSTRAINT positive CHECK (b > 0);      -- UNIQUE (...), PRIMARY KEY (...), FOREIGN KEY (...) REFERENCES ...
ALTER TABLE u DROP CONSTRAINT IF EXISTS positive;
```

A new constraint checks the rows that are there. When one does not fit, nothing changes.

`CREATE SCHEMA sales` allows tables and views named `sales.orders` in every
statement. Names without a schema belong to `public`. `DROP SCHEMA` refuses a
schema that still has tables or views. Sequences and routines have no schema.

Each range or hash partition has its own storage. Queries read only the partitions that can
match, which `EXPLAIN` shows as `PARTITION_PRUNE`. `ALTER TABLE table ADD PARTITION name VALUES FROM (...) TO (...)` adds a range,
`ALTER TABLE table DROP PARTITION name` frees its space without touching the others, and
`ALTER TABLE table DETACH PARTITION name` makes it a table of its own. Partitions from before this
storage are divided by the next `VACUUM`.

`ALTER TABLE table SET RETENTION '30 days'` removes ranges of a `DATE` or `TIMESTAMP` column by themselves, once all their
times are older than that. **Their rows are deleted.** `SET RETENTION NULL` ends it. Each removal is in the audit log, and
`SHOW HEALTH` has the line `retention`. Embedding applications use `DatabaseConfig::automatic_retention`.

`LABEL ON COLUMN table.column IS 'confidential'` limits who can read a column. The levels are `public`, `internal`,
`confidential` and `secret`, from the lowest. `LABEL ON ROLE role IS 'internal'` gives a role a level, and `IS NULL` removes
either. A column and a role without a label are `public`. A role reads a column only when it has a grant for it and its own level is
at least that of the column, in every kind of query, also through views. The level of one role does not help the grants
of another. Administrators read everything. Because errors tell something about stored values, changes to keys, unique columns, columns
in a `CHECK` and foreign keys need the level of the labelled columns that they are compared with. A materialized view gets the highest label of what its query reads
on all its columns, and an administrator can change it. Labels from versions before
these levels stay notes that restrict nothing until they are set again.
`information_schema.columns` and, for administrators, `information_schema.roles` show the labels.

`GROUP BY ROLLUP (country, city)` adds the sums for each country and for everything, `CUBE (a, b)` those for every combination, and
`GROUPING SETS ((a, b), (a), ())` exactly the named ones. `GROUPING(a)` is 1 in a row where `a` is NULL because it is a sum over all `a`.

| Aggregate functions | |
|---|---|
| `STDDEV`, `STDDEV_POP`, `VARIANCE`, `VAR_POP` | Spread of a column |
| `CORR(y, x)`, `COVAR_SAMP`, `COVAR_POP`, `REGR_SLOPE`, `REGR_INTERCEPT`, `REGR_R2` | Two columns together |
| `MEDIAN(x)`, `PERCENTILE_CONT(0.9) WITHIN GROUP (ORDER BY x)`, `PERCENTILE_DISC` | Values at a place of the order |
| `STRING_AGG(name, ', ' ORDER BY name)`, `LISTAGG` | All texts of a group |
| `BOOL_AND`, `BOOL_OR` | Whether something is true for all or for one |

The statistical functions work as window functions too, and give the same result for any order of the rows and any number of threads.

`LAG(value, offset, default)` and `LEAD` read other rows of a window. In
UgaritScript, `t = SELECT ...` fills a table variable, and `:t` can stand for a
table in any `SELECT` and in `INSERT ... SELECT`.

Run `d3_sql_row_test` to check row and index results, overlapping writes,
schema conflicts, and power-loss recovery. D4 adds role-based authorization.

### How a query runs

`ANALYZE TABLE name` counts the rows of a table and keeps the frequent values of
each column and the borders of equal groups of the others. With these numbers the
engine estimates how many rows each step gives, and chooses the cheapest way:

- the order of the joins. Up to 10 tables it compares all orders, beyond that it
  adds the cheapest join each time. The order in the statement does not matter.
- a hash table, sorted inputs, or an index for each join
- an index or the whole table, for row and for column tables
- a hash table or sorted rows for `GROUP BY`; an index, the first rows only or a
  complete sort for `ORDER BY`

Run `ANALYZE TABLE` again after large changes. Joins keep the order of the
statement while one of their tables has no statistics.

| Statement | Shows |
|---|---|
| `EXPLAIN SELECT ...` | the chosen steps with the estimated rows. Nothing runs |
| `EXPLAIN ANALYZE SELECT ...` | also the real rows, and the rows read from each table |
| `EXPLAIN LOGICAL SELECT ...` | what is calculated, before the engine chooses how |

`INDEX_LOOKUP` names the index, and `FILTER_PUSHED` the conditions that a table
checks before a join. Text ranges in column tables use only the primary key.

### Waiting for locks

A change of a row that another open transaction has changed returns an error at
once. `SET lock_timeout = '5s'` lets the statements of a session wait instead.
The value is a number of milliseconds or a text with `ms`, `s` or `min`;
`RESET lock_timeout` or 0 goes back to the error at once, and `SHOW lock_timeout`
shows the value. Reading never waits. The time limit of statements and cancel end a
wait too.

| Statement | Effect until the transaction ends |
| --- | --- |
| `SELECT ... FOR UPDATE [OF t] [NOWAIT \| WAIT seconds]` | Locks the rows of the result, so that no other session changes or locks them |
| `SELECT ... FOR SHARE [OF t] [NOWAIT \| WAIT seconds]` | Keeps the rows as they are; many sessions can hold it on a row |
| `LOCK TABLE t [, ...] [IN EXCLUSIVE MODE] [NOWAIT \| WAIT seconds]` | No other session changes or locks rows of the table |
| `LOCK TABLE t [, ...] IN SHARE MODE [NOWAIT \| WAIT seconds]` | Nobody changes the table; many sessions can hold it |

`FOR UPDATE` and `FOR SHARE` need `SELECT` and `UPDATE` on the table, and a query
whose rows are rows of its tables, so no `DISTINCT`, `UNION`, `GROUP BY` or
aggregates. `LOCK TABLE` needs `BEGIN` before it, and `UPDATE`, or for
`IN SHARE MODE` only `SELECT`.

A statement on its own, and the first statement of a transaction, reads the
newest rows after it has waited. A later statement of a transaction keeps the
snapshot of the transaction, so if the row has changed meanwhile it fails with
"Transaction conflict; retry the transaction". Lock the rows with the first
statement to avoid that.

When sessions wait for each other, the one that closes the circle gets the error
"Deadlock detected; retry the transaction" and the others go on. `ROLLBACK`, or
`ROLLBACK TO SAVEPOINT`, gives back the locks taken since.
`information_schema.locks` shows administrators who holds and who waits for what.

### Transactions over several databases

A program that changes UgaritDB and another system together prepares the transaction in both, and commits when both have agreed:

```sql
BEGIN;
UPDATE accounts SET balance = balance - 100 WHERE id = 1;
PREPARE TRANSACTION 'transfer 4711';    -- From here on it can always be committed.
COMMIT PREPARED 'transfer 4711';        -- Or ROLLBACK PREPARED, from any session
```

A prepared transaction is on disk with its locks. It outlives the session, a crash and a restart, and in a cluster the loss of the main
server. `information_schema.prepared_transactions` shows users their own and administrators all. Only its user or an administrator ends it.
One that is forgotten keeps its locks, so end it when the program does not come back. The JDBC driver has an `XADataSource`,
so that transaction managers of Java do all this by themselves.

### Notes on SQL

- **Binary values:** `X'00FF'` is a value of a `BLOB` column. `HEX`, `UNHEX` and `OCTET_LENGTH` work on it.
  A `BLOB` column cannot have an index.
- **Numbers:** The division of two whole numbers gives a whole number, so `7 / 2` is 3. Write `7 / 2.0` for 3.5.
- **`SELECT DISTINCT ... ORDER BY`** sorts by columns or expressions of the result, also if they were renamed.
- **`COPY table TO STDOUT`** or `COPY (SELECT ...) TO STDOUT` returns the rows as lines of CSV.
- **`DROP TABLE name CASCADE`** also drops the foreign keys of other tables that point to it.
- **`SET search_path TO sales, public`** chooses the schemas for names without a schema, for this session. New
  tables go to the first one. `SHOW` and `RESET search_path` work too. Bodies of routines, views and
  triggers do not use the path of the caller.
- **Cancel:** Ctrl+C in `ugarit-cli` stops the running statement and keeps the connection. Programs call
  `ugarit_client_cancel()` from another thread. The cancelled statement changes nothing.

## Governance & Maturity

This part of UgaritDB keeps data good and shows how well they are looked after. It has these parts, and each is
useful alone: change or add rows, import of files, quality rules, data domains with an owner, guardrails, levels of
maturity, and command-line tools. Its code is in `src/cpp/governance`.

### Change or add: `ON CONFLICT` and `MERGE`

`INSERT ... ON CONFLICT` says what happens with a new row whose key is in the table:

```sql
INSERT INTO sales.customers VALUES (7, 'Anna Weber', 'anna@example.com', 'Germany', 'Berlin', '2026-12-29 10:00:00')
  ON CONFLICT (id) DO UPDATE SET email = excluded.email, city = excluded.city;
INSERT INTO sales.customers SELECT * FROM incoming ON CONFLICT DO NOTHING;
```

- The columns after `ON CONFLICT` are those of the primary key or of a unique index, in any order.
  `DO NOTHING` can leave them out, and then every key counts.
- `excluded` is the new row with its default values, and the name of the table is the row that is there. A
  `WHERE` at the end can leave a row as it is.
- A `NULL` in a key is equal to nothing, so such a row is always added.

`MERGE` brings the rows of a table, a view or a query into a table:

```sql
MERGE INTO sales.products AS p USING new_prices AS n ON p.id = n.id
  WHEN MATCHED AND n.price IS NULL THEN DELETE
  WHEN MATCHED THEN UPDATE SET price = n.price, stock = n.stock
  WHEN NOT MATCHED THEN INSERT (id, name, category, price) VALUES (n.id, n.name, n.category, n.price);
```

- The first `WHEN` that fits a row decides. `DO NOTHING` leaves the row out.
- Both statements calculate everything before the first change. If two new rows would change the same
  row, the statement gives an error and changes nothing.
- Constraints, foreign keys, triggers, row policies, masks and the audit log work as for `INSERT`, `UPDATE` and
  `DELETE`. A user needs the right for each action that the statement names, and `SELECT`. The count of the
  result has all added, changed and deleted rows.
- `ON CONFLICT` works for two sessions with the same new key: the second one waits, and then changes the
  row. With `lock_timeout` 0 it gets an error, like `UPDATE`.

### Import of files: `COPY FROM`

```sql
COPY sales.customers FROM '/data/customers.csv' WITH (FORMAT CSV, HEADER, DELIMITER ';', NULL 'NA',
  ON_ERROR SKIP, REJECT_TABLE sales.customers_rejected, REJECT_LIMIT 1000, BATCH 10000);
```

- The file is read part by part, and errors name the line. Only administrators can use files. Other sessions
  go on during the import.
- `DELIMITER` and `NULL` work for `COPY TO` too. With `NULL 'NA'` an empty field is an empty text.
- `ON_ERROR SKIP` leaves out a line that has the wrong number of fields or a wrong value, or that breaks a constraint, a key or a
  foreign key. The result has the count of the stored and of the rejected lines. `STOP` is the default.
- `REJECT_TABLE` gets the time, the file, the line, the reason and the text of each rejected line. The table
  is made if it does not exist. More rejected lines than `REJECT_LIMIT` are an error.
- Without `BATCH` all is one transaction. With `BATCH` each part has its own, so the memory stays small and
  `statement_timeout` counts for each part. After an error the message says which lines are done. `BATCH` does not work
  between `BEGIN` and `COMMIT`.

### Quality rules

```sql
CREATE QUALITY RULE has_email ON sales.customers CHECK (email IS NOT NULL) ON FAILURE WARN AT LEAST 95 PERCENT EVERY '1 day';
CREATE QUALITY RULE one_email ON sales.customers UNIQUE (email);
CREATE QUALITY RULE known_city ON sales.customers CHECK (city <> '') ON FAILURE REFUSE;
CHECK QUALITY sales.customers;    -- Without a table: all rules
SELECT table_name, rule_name, score, status FROM information_schema.quality_rules;
DROP QUALITY RULE one_email ON sales.customers;
```

- `CHECK` is a condition on one row, without a subquery. As with a constraint, a condition that is `NULL` fits.
  `UNIQUE` counts the rows whose values are there more than once.
- `REFUSE` refuses new and changed rows that do not fit, for every statement, also `COPY` and `MERGE`. Unlike a
  constraint, the rule can begin while the table has bad rows: they stay and count in the score until someone
  corrects them. `WARN`, the default, only counts. A `UNIQUE` rule can only warn.
- The score is the part of the rows that fit, in percent. The status is `OK`, or `BAD` below `AT LEAST`, which is 100
  by default, or `ERROR` with the problem when the condition could not be calculated.
- `EVERY` lets the main server check the rule by itself. `CHECK QUALITY` checks at once. Both read a snapshot, so
  other sessions go on. `information_schema.quality_results` has the last 100 results of each rule.
- `SHOW HEALTH` has the line `quality`, which is `FAILED` while the last result of a rule is not `OK`, so the
  [alerts](#alerts) send a message.
- `CREATE OR REPLACE` changes a rule, and keeps its results if it still measures the same. Rules follow their table
  and columns when these get new names. A column that a rule uses cannot be dropped.

### Data domains

A data domain is a group of tables with an owner, and says what these tables must have:

```sql
CREATE ROLE sales_owners;
CREATE DATA DOMAIN customer_data OWNER sales_owners PURPOSE 'Orders and support'
  REQUIRE (KEY, QUALITY 95, LABELS, AUDIT);
ALTER TABLE sales.customers SET DATA DOMAIN customer_data;    -- NULL takes it out
SELECT * FROM information_schema.governance;
```

| Requirement | The table has |
| --- | --- |
| `KEY` | a primary key |
| `QUALITY n` | a quality rule, and the last score of each rule is at least `n` percent |
| `LABELS` | a label on each column (`LABEL ON COLUMN ... IS 'public'`) |
| `AUDIT` | an audit policy for it or for all tables |
| `RETENTION` | a time after which old partitions go (`SET RETENTION`) |

- `information_schema.governance` has a line for each table and requirement with `OK` or `MISSING`, and
  `SHOW HEALTH` has the line `governance`. The owner is good when at least one user has the role.
- Only administrators create and change domains. A user with the owner role can create, check and drop quality rules of
  its tables, and sees its domains in the views. For a rule the user also needs `SELECT` on the columns and `EXECUTE` on the functions in it,
  and a table with a row policy or a mask leaves its rules to administrators, because a score tells something about hidden values.
- `ALTER DATA DOMAIN` changes `OWNER`, `PURPOSE`, `REQUIRE` and `GUARD`, each alone or together. `information_schema.data_domains` and
  `data_domain_tables` list them.
- `information_schema.governance_changes` has every statement that changed a rule or a domain, with the user and the time in UTC. Only
  administrators read it.

### Guardrails

A domain can refuse dangerous statements on its tables. Guardrails count for administrators too:

```sql
ALTER DATA DOMAIN customer_data GUARD (REQUIREMENTS, DROP, WHERE, ROWS 10000);    -- Or GUARD NONE
```

| Guardrail | Refuses |
| --- | --- |
| `REQUIREMENTS` | a change that takes away what the domain requires, such as the last quality rule, a label or the audit policy, and a table that enters without it or leaves |
| `DROP` | `DROP TABLE`, and `DROP PARTITION` |
| `WHERE` | `UPDATE` and `DELETE` without `WHERE` |
| `ROWS n` | a statement that changes or deletes more than `n` rows of a table, also through a foreign key |

New rows and `SET RETENTION` go on as before. An administrator who needs such a statement turns the guardrail off first, and
`governance_changes` shows it. A low score does not refuse anything: it is a matter for `quality`.

### Levels of maturity

`information_schema.data_maturity` has the level of each domain and what is missing for the next one:

| Level | Name | The domain |
| --- | --- | --- |
| 1 | Known | has an owner with a user, and a purpose |
| 2 | Managed | has tables, each with a primary key and a quality rule |
| 3 | Defined | has all that it requires |
| 4 | Measured | has only rules with `EVERY`, a new result of each, and good scores |
| 5 | Guarded | has the guardrails `REQUIREMENTS`, `DROP` and `WHERE`, and a `REFUSE` rule for each table |

### Tools for scripts and pipelines

```text
ugarit-admin governance report [--json]
ugarit-admin governance check --min-level 3 [--domain customer_data] [--run-quality]
ugarit-admin governance export --out governance.sql
ugarit-admin governance apply governance.sql [--dry-run]
```

Each works on a running server with `--port <port> --ca <pem> --user <name> --password-stdin`, and on a stopped one with
`--data-dir <folder> --admin-user <name> --admin-password-stdin`.

- `check` ends with exit code 1 when a domain is below the level, so a build stops there.
- `export` writes domains, quality rules and guardrails as SQL for version control. `apply` runs such a file in one
  transaction, shows what changed, and takes only these statements. The roles must exist. What is not in the file stays as it is.
  A second run says `No changes`.

## D4 authentication and roles

An operator calls `Database::bootstrap_admin(username, password)` once per
database, including an existing D3 database. It requires an explicitly supplied
password of 12 to 1024 bytes. Use `Database::authenticate()` with the exact SQL
username to obtain an opaque `SqlSession`. The session is valid for one open
database instance. Each `Database::execute_sql()` call checks current
permissions and commits one statement.

Administrators can use `CREATE USER`, `CREATE USER name AS ADMIN`, `ALTER USER name PASSWORD`,
`DROP USER`, and `CREATE ROLE` or `DROP ROLE`. Supply passwords for user
creation and reset as the separate `execute_sql()` argument. Over the network,
use `ugarit-cli --create-user name [--admin]` and `--change-password name`, or
`ugarit_client_create_user()` and `ugarit_client_change_password()`. They keep the
password on the client and send `CREATE USER name VERIFIER 'SCRAM-SHA-256$...'` or
`ALTER USER name VERIFIER '...'`. While the server is stopped, `ugarit-admin
create-user` and `change-password` do the same. A password reset
or user deletion invalidates that account's existing sessions, including open
TLS connections. Dropping a user removes its memberships. Dropping a role
removes its memberships and table grants in the same commit. Reusing the name
starts with fresh permissions. The last administrator is protected from
deletion. For rotation, create a second administrator, verify it can sign in,
and use that account to drop the outgoing administrator. A second administrator
can also reset a lost administrator password. Keep a second authorized
administrator available for recovery.

Use `GRANT [ROLE] role TO user` and `REVOKE [ROLE] role FROM user` to manage
role membership. `GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE table_name TO role`
and the corresponding `REVOKE ... FROM role` control row access. Multiple roles
combine permissions. Filtered updates and deletes also require SELECT.
INSERT requires SELECT on tables with a primary key or unique index because
uniqueness errors would reveal existing rows.
Administrators control schema changes. The catalog persists salted SCRAM-SHA-256
verifiers and authorization records. New verifiers include their iteration
count. Existing version 1 verifiers retain their original 600,000 iterations
and are upgraded on password reset. Take a backup before upgrading a D4
installation. D4 builds through r4 cannot read the new verifier format
after a user is created or a password is reset. Dropping a table removes its grants.
Administrator setup, user creation, and password reset derive verifiers outside
the database lifecycle lock. Before committing, the database rechecks the open
instance and authorization. A reset also rechecks the target credential. Temporary verifier copies are cleared after use.

Row policies, masks and grants on columns hold for every way to read a table:
joins, subqueries, views, `UPDATE`, `DELETE` and routines with invoker rights.
Once a table has row policies, a role that none of them names sees no rows of
it; `CREATE POLICY p ON t TO role USING (TRUE)` shows a role everything. An
`UPDATE` cannot create a row that the policies hide from the user, or copy from
a masked column.

`nextval` and `currval` need `GRANT USAGE ON SEQUENCE sequence_name TO role`.
Numbers do not follow transactions, so a rollback leaves a gap. The catalog
views and `SHOW TABLES` list the objects that the user holds a privilege on.
`SHOW HEALTH` and the `metrics`, `health`, `locks`, `slow_queries` and `audit_log` views
need an administrator.

Text functions count characters of UTF-8 text, and build at most 16 MiB of text.
`DatabaseConfig::statement_timeout` and `max_statement_memory_bytes` limit one
statement; the server sets them from `statement_timeout_seconds` (300) and
`statement_memory_mb` (1024). A statement over a limit fails and changes nothing.

An audit policy logs every statement that reaches its table, also through a
join, view, routine or trigger. A statement that cannot be logged fails. Entries
stay when the transaction is rolled back. `ROLLBACK TO SAVEPOINT` restores what
the transaction had written at the savepoint, on the same snapshot, and frees the
locks taken since.

Use the authenticated API for application SQL. The existing raw transaction
and catalog APIs remain trusted embedding interfaces. Test with
`d4_sql_security_test` and `d5_loopback_tls_test`.

### D5 deployment listener

An embedding application can start a listener on one assigned IPv4 or IPv6 address with
`TlsServer` in `ugarit/dbms/tls_server.hpp`. The default address is 127.0.0.1.
Configure the address, certificate and private key on the server host. Use a
certificate whose Subject Alternative Name includes the IP address clients
verify. Choose a fixed port for a deployment. Port zero requests an available
port for tests. The host manages firewall policy and certificate renewal.

```cpp
ugarit::dbms::TlsServer server;
ugarit::dbms::TlsServerConfig config;
config.certificate_file = cert_path;
config.private_key_file = key_path;
config.port = port;
auto status = server.start(database, admin_session, config, listen_address);
```

Check the returned status before advertising the port. The listener accepts a
single numeric unicast address and rejects wildcard, multicast, scoped link-local IPv6 and IPv4-mapped IPv6 addresses. The deployment client verifies the certificate and negotiates ALPN
`ugarit-dbms-v1`, then completes SCRAM-SHA-256-PLUS before sending SQL. Login
backoff uses the IP address observed on the socket. Clients behind a proxy or
NAT share its source-address limit. Stop the listener before destroying the
database. After a restart, clients establish a new session and authenticate again.

Run `d5_deployment_tls_test` for administrator access, address selection, TLS
identity, authenticated SQL and listener restart. Its default test address is
127.0.0.2. To exercise a private container interface, set
`UGARIT_TEST_LISTEN_IPV4` to that container's assigned address.

### D5 compatibility loopback listener

`LoopbackServer::start()` takes an open database, an authenticated administrator
session from that database, a TLS certificate chain, and its PEM private key.
It binds exclusively to IPv4 `127.0.0.1`. Port zero selects an available port,
returned by `port()`. Stop the listener before destroying the database.
The host application supplies its certificate. The private key file stays in
the deployment environment. On POSIX, the server requires a regular key file
owned by its effective user with no group or other permissions. On Windows, Ugarit checks the file owner and DACL on the handle used to read the PEM. Grant access only to the service account, SYSTEM and local Administrators. Reparse-point keys are rejected.
Clients must verify the certificate and the IP address. The listener accepts
TLS 1.3 and requires ALPN `ugarit-d5-local`. Existing D4 clients need the D5
authentication exchange to connect.

Eight threads run the statements of all clients (`workers`). A client that waits, also inside a
transaction, needs no thread, so 1,000 open clients work with eight workers. `max_clients` limits the logged-in
clients. The Enterprise edition allows up to 1024 and Lite 16, which is also the default. Sixteen more can log in or wait (`queue`).
With `shared_sessions = 8` all clients together have at most eight transactions open: a client keeps a session until its
transaction ends, and the statements of the others wait for up to 30 seconds. Settings such as `SET lock_timeout` stay with their client.

### REST interface

`rest_port = 8443` in the configuration of the server, or `--rest-port 8443`, adds HTTPS with JSON for programs without a
driver. It is off by default, listens at the same address with the same certificate, and has the same users, rights,
row policies, masks and limits as the drivers. `GET /v1/openapi.json` describes it in OpenAPI 3.1.

```sh
curl --cacert ca.crt -u ann https://db.example:8443/v1/query \
  -H 'Content-Type: application/json' \
  -d '{"sql": "SELECT name FROM staff WHERE id = $1", "parameters": [7]}'
```

The answer is `{"columns": [...], "rows": [["Ann"]], "affected_rows": 0}`. BIGINT values are whole JSON numbers, which some
languages round above 2^53. DECIMAL and dates are text, and a BLOB is base64. Values in `parameters` are never read as SQL.
Each request with a password checks it again, which takes a moment on purpose. For more than a few statements, `POST /v1/session`
with the password returns a token for `Authorization: Bearer`. A session keeps its transaction and settings between requests,
runs one statement at a time and ends with `DELETE /v1/session`, or after 300 seconds without a request, which rolls back an open transaction.

### Alerts

The server can tell people when something is wrong. Every part of `SHOW HEALTH` that is not `OK`, such as a full disk of the
log, a failed backup or a log archive that is behind, sends one message, and one more when it has been good again for
30 seconds (`alert_calm_seconds`). Rules on other numbers can be added. A restart sends nothing twice.

```ini
alert_url = https://hooks.example.com/ugaritdb       # A POST with JSON; many chat programs show its "text"
alert_smtp = smtps://mail.example.com:465            # or smtp://mail.example.com:587 with STARTTLS
alert_from = db@example.com
alert_to = ann@example.com, ben@example.com
alert_user = db@example.com                          # Without it there is no login
alert_password_file = <a file like admin_password_file; on Windows from ugarit-admin protect-secret>
alert_system_log = yes                               # syslog, or the event log of Windows
alert_ca = <certificates to trust instead of those of the system>
alert_rule = disk_free_mb < 1024
alert_rule = errors_total_per_minute > 100 for 300
```

`ugarit-server --config <file> --test-alerts` sends one test message to each receiver and stops. A rule compares a number with
`<`, `<=`, `>` or `>=`, and with `for` it must hold for so many seconds. A rule with a wrong name stops the start and lists all numbers;
those in `SHOW HEALTH` have names such as `pages.cache_hit_percent`. A receiver that does not answer gets the message later, for up to
the last 64 alerts. The alerts come from the server itself, so a server that does not run sends none.

### Versions and known security problems

`information_schema.components` shows the versions of UgaritDB, UgaritScript, the framework, OpenSSL and Zstandard as they run now. With a list of
known problems it also shows which of them need an update. The list is a file, so it works without the internet:

```json
{"updated": "2026-12-30", "problems": [
  {"id": "CVE-2026-0001", "component": "OpenSSL", "from": "3.0.0", "fixed": "3.0.19", "severity": "high", "summary": "..."}]}
```

`from` is the first version with the problem and `fixed` the first one without it. Both can be missing. UgaritDB does not come with
such a list: whoever looks after the servers takes it from the security notices, for example those of
[OpenSSL](https://openssl-library.org/news/vulnerabilities/).

```ini
security_list = /etc/ugarit-dbms/security-problems.json
security_accept = CVE-2026-0001     # Looked at, and does not matter here
```

The status is `OPEN`, `ACCEPTED`, `OK`, or `UNCHECKED` without a list. `SHOW HEALTH` has the line `components`, which is `FAILED` with an
open problem, with a list that cannot be read, and with one older than 90 days, so an [alert](#alerts) goes out. The server
reads a changed file by itself. Linux distributions often correct OpenSSL without a new version number; such a problem belongs in `security_accept`.

`ugarit-admin components [--security-list <file>] [--accept <id>]... [--json]` checks the installed programs without a database, and ends
with exit code 1 when the line would be `FAILED`.

### Objects that nobody uses

`information_schema.object_usage` shows to administrators for each table, view, index, routine and package its size, its last use, and
what still needs it, such as a view, a foreign key, a trigger or a job:

```sql
SELECT object_type, object_name, table_name, size_bytes, unused_days
FROM information_schema.object_usage
WHERE needed_for IS NULL AND unused_days >= 90 ORDER BY size_bytes DESC;
```

- `last_read` and `last_write` are the last times that a statement used the object, also inside a view, a routine or a trigger. A table with a
  `last_write` but no `last_read` gets data that nobody reads. `EXPLAIN`, `ANALYZE`, backups, `RUN TESTS`
  and the checks of quality rules are no use. The routines of a package count together.
- `known_since` is when the database began to watch the object. `unused_days` counts from the last use, or from then. So the first
  answer after an update comes when the days have passed. A new name begins again.
- The times are kept at most once an hour for each object, a minute after the use, and a normal stop loses nothing. In a cluster a read on any server counts.
- `size_bytes` is about the space in the file on this server at the last checkpoint.
- `needed_for` rather names too much: a routine that has the same word as a table counts as needing it. What only programs outside the
  database use, once a year for example, is not known here. UgaritDB removes nothing by itself.

`SHOW HEALTH` has the line `unused_objects` with the number for 90 days, counted once an hour. It is never an alert.
`ugarit-admin unused [--days N] [--json]` prints the list, with the connection options of
[`ugarit-admin governance`](#tools-for-scripts-and-pipelines).

### Limits of the server

Default deadlines are 10 seconds for the TLS
handshake, 15 seconds for the whole authentication exchange, 30 seconds for a
partial frame or write, and 300 seconds between queries. An operator can also
configure an absolute session lifetime. The default wire payload limit is 16 MiB.
Set `max_frame_payload_bytes` to enforce a smaller limit. Each worker writes one
result at a time and waits for completion before reading the next query.
The SQL engine checks the result budget as it collects rows. Clients can use
`LIMIT ... OFFSET ...` to fit requests within that budget.

SCRAM-SHA-256-PLUS is mandatory. The client derives the proof from the
challenge's salt and stored iteration count. The server verifies the proof
using the database verifier. Both bind the exchange to the TLS session using
the 32-byte `EXPORTER-Channel-Binding` value. The client verifies the server
signature before sending SQL. Framework login backoff applies to new connection
attempts. Network SQL checks current roles and credentials on each request.
The listener obtains the synthetic-challenge secret from the database keystore.
It survives restart and restore. Early malformed authentication messages count
toward the connection source's backoff. Provision users through the authenticated
local API, supplying passwords separately from SQL. One background worker per open
database handles bootstrap, account creation and password changes. The default queue
holds 16 waiting jobs. Set `DatabaseConfig::provisioning_queue_capacity` (1 to 256)
when opening the database. A full queue returns `UGARIT_ERR_LIMIT_EXCEEDED` and
the caller can retry. Authorization and credential freshness are rechecked before commit.

To request client certificates, set `TlsServerConfig::client_certificates` to
`ClientCertificateMode::optional` or `required` and supply a PEM trust bundle in
`client_ca_file`. Both modes validate a presented chain and require clientAuth
extended key usage on the leaf. Required mode also rejects connections without
a certificate. All three modes still require SCRAM. For single-host IPv6 testing,
run `d5_ipv6_tls_test` with the loopback address `::1`.

All frames use the Framework's 12-byte UGWF header with version and flags
`0x0100`. Payload fields use big-endian integers. Both listener entry points use the same frame and payload formats.

| Message | Payload |
| --- | --- |
| AUTH_CLIENT_FIRST (1) | SCRAM client-first with the `p=tls-exporter,,` GS2 header |
| AUTH_SERVER_FIRST (2) | SCRAM combined nonce, salt, and iteration count |
| AUTH_CLIENT_FINAL (3) | SCRAM channel binding, nonce, and proof |
| AUTH_SERVER_FINAL (4) | SCRAM server signature |
| QUERY (16) | One SQL statement |
| RESULT (17) | Affected row count (u64), column count (u32), then row count (u32). Each column has a length-prefixed name, type byte, and flag byte. Then come row values. |
| CANCEL (18) | Empty. Stops the statement that runs on this connection. It has no answer of its own. |
| ERROR (255) | Status code (u32), status detail (u32) and a length-prefixed message. The detail of a cancelled statement is 100. |

Length-prefixed strings use a u32 byte count. Column type bytes follow
`ColumnType`. Column flags use bit 0 for nullable and bit 1 for primary key.
Each value has a tag byte followed by its data. Tags 0 to 4 represent NULL
(no data), boolean (one byte), signed BIGINT (eight bytes), DOUBLE (eight
IEEE 754 bytes), and length-prefixed text, respectively. Values of a BLOB column
have the tag of text and hold the bytes as they are.

Run `d5_loopback_tls_test` to verify certificate checks, SCRAM and channel
binding, queue capacity, independent concurrent clients, the result size cap,
credential reset, revocation, and shutdown. The test uses Python, the OpenSSL
command-line tool, and a test-only C++ client.

## Several servers with the same data

A cluster keeps the same data on several servers. One of them is the main server and takes all changes. The others are standbys:
they get every change at once and answer queries. When the main server stops, the others choose the next one by themselves within a
few seconds. With three servers one can be lost, with five two.

A change is confirmed when the majority of the servers has it on disk, so no confirmed row is lost with a server. A server without
the majority refuses changes and still answers queries. That is why there are never two main servers, and why two servers are not
enough to lose one.

**Setting it up.** Storage format 2 is needed (`ugarit-admin convert`). On the first server, while it is stopped:

```bash
ugarit-admin cluster create-key --out cluster.key          # copy it to all servers, readable only for the server
ugarit-admin cluster create --data-dir <dir> --cluster-key-file cluster.key --name one \
    --address one.example.com:7443 --client-address one.example.com:5433
```

On each other server, make an empty database without a user with `ugarit-admin init --data-dir <dir>`. Then every server gets these
lines in its configuration, with its own name and addresses, and starts:

```ini
cluster_name = two
cluster_listen = 10.0.0.2:7443                    # Where the other servers connect to
cluster_address = two.example.com:7443            # The same place as the others see it. Default: cluster_listen
cluster_client_address = two.example.com:5433     # What clients are told
cluster_key_file = /etc/ugarit-dbms/cluster.key
```

A new server waits until it is named on one that runs. Then it gets all data and is ready:

```bash
ugarit-admin cluster add --server one.example.com:7443 --cluster-key-file cluster.key --name two --address two.example.com:7443
```

The servers speak TLS 1.3 with each other, and the key file proves that they belong together. Whoever has it can read and change all data.

**Commands.** All take `--server`, the cluster address of any server that runs, and `--cluster-key-file`. The others go on meanwhile.

| Command | |
| --- | --- |
| `cluster status` | All servers with role, state, position in the log and delay |
| `cluster add --name --address [--no-vote]` | One more server. Without a vote it only gets the data, for example in another city |
| `cluster remove --name` | Takes a server out. Its data stay on it, and `cluster leave --data-dir <dir>` lets it go on alone |
| `cluster promote --name` | Makes this standby the main server, for example before maintenance. No change is lost |
| `cluster check` | Compares the rows of all servers. A server with other rows than the majority gets a new copy. Also runs every 24 hours (`cluster_check_hours`) |

`SELECT * FROM information_schema.cluster_servers` shows administrators the same list on every server, `SHOW server_role` tells everyone
`main` or `standby`, and `SHOW HEALTH` has the part `cluster`, so an alert goes out when a server is missing.

A server that was away gets the changes that it missed. If they are no longer in the log, which keeps `cluster_keep_log_mb`
(256) for this, it gets a copy of all data. Nothing has to be done for either.

**Clients.** All drivers take several servers, such as `db1,db2,db3:5434`, and a `target`:

| Target | |
| --- | --- |
| `main` | The server that takes changes. Default with several servers. If there is none at the moment, the client waits for the next one |
| `standby`, `prefer-standby` | A server for queries. The second also takes the main server when no standby answers |
| `any` | Any server, in random order, so that the connections spread over all |

When the main server stops, its connections break, as with one server. A program that connects again, or a connection pool, reaches the
new main server. A statement whose answer did not arrive may have been done, so check it before you repeat it.

**Queries on the server with time.** Whatever server a program is connected to, a larger query runs on another one when that has less to do.
The other server first waits until it has every change that the session can see, so the result is the same as before. This holds for queries
outside of transactions that only read. If the other server does not answer, the query runs where it was asked.
`cluster_share_queries = off` switches this off, and a number instead of `auto` says how many statements a server runs itself before it asks another.
`running_statements` in `information_schema.cluster_servers` shows the load, and the metric `shared_queries` how many went away.

**Good to know**

- A standby can be some milliseconds behind the main server (`delay_ms`). Read from the main server what must include the last change.
- On a standby, changes, `NEXTVAL`, locks and reads that an audit policy records are refused with the name of the main server.
- Each server has its own configuration, key store, backups and log archive. `ALTER DATABASE CHANGE KEY`, `ugarit-admin rotate-wal-key` and files for foreign tables
  or models are for one server alone.
- Start several servers on different machines. With all of them on one disk they are lost together.

## Tables divided over several servers

In a cluster, all servers have all rows of a table, unless it has `COPIES`. Then each of its partitions is on that many servers
only, so large tables need less disk on each server, and more servers hold more data.

```sql
CREATE TABLE orders (id BIGINT PRIMARY KEY, customer BIGINT, total DECIMAL(12,2))
    PARTITION BY HASH (id) PARTITIONS 12 COPIES 2;

ALTER TABLE orders SET COPIES 3;                           -- Two of three servers can be lost
ALTER TABLE orders SET COPIES 2 ON SERVERS (one, two, four);
ALTER TABLE orders PARTITION orders_2025 ON SERVERS (berlin);  -- This partition stays there
ALTER TABLE orders PARTITION orders_2025 ON ANY SERVER;
ALTER TABLE orders SET COPIES ALL;                         -- All rows on all servers again
```

All statements stay the same, on every server. A server that does not have a row gets it from one that does.
A new server takes over its share by itself, and partitions move while others read and write.
`SELECT * FROM information_schema.cluster_partitions` shows administrators where each partition is, and which are being copied.

**Queries** run where the rows are: each server reads its partitions, joins them and forms the groups, and the server
with the query puts the results together. `EXPLAIN` shows the servers. The rows travel instead when the transaction has already
written, when the table has row policies or masks, and with `FOR UPDATE`, subqueries, or functions such as `NOW()` in the query.

**Transactions** change any number of partitions, and all of it is done or nothing. All changes still go through the log of the main server, so
more servers make room for more data and faster queries, but not for more changes in a second.

**When a server is lost,** its partitions are read from the other copies. With `COPIES 1` there is none, so its rows cannot be read until
it is back. `cluster remove` waits until the others have everything that only this server had. If it never comes back,
`cluster remove --lose-rows` removes it, and the rows without another copy are lost.

**Backups** of any server have all rows. A server that keeps only some of them first collects the others in its data folder, so it needs
free space for the whole database. `cluster leave` asks for `SET COPIES ALL` first, so that nothing is missing afterwards.

## The three layers
UgaritDB is the third of three projects. `Ugarit-Framwork` is the first and depends on none of the others. `UgaritScript`, the procedural language, uses only the Framework. UgaritDB uses both.

- **Order of a release:** Framework, UgaritScript, UgaritDB. A layer that did not change needs no new release. The two lower ones are static libraries in the programs of UgaritDB, so a server gets a change in them only with a new package of UgaritDB, and nothing but UgaritDB is installed on a server.
- **UgaritScript** is a repository of its own next to this one, in `../UgaritScript`. Another place can be given with `-DUGARITSCRIPT_DIR=...`. What is said below about the pin of the Framework is true for UgaritScript too.
- **Checkpoint recovery:** Checkpoint reports failures from dropped-table cleanup. When cleanup reaches the WAL capacity limit, checkpoint can proceed and leave the remaining cleanup for a later pass.
- **Pinned version:** The Framework is a repository of its own next to this one, in `../ugarit-framework` or `../Ugarit-Framwork`. Another place can be given with `-DUGARIT_FRAMEWORK_DIR=...`. [`versions.json`](versions.json) records the tag (`v1`), the commit and the tree digest. CTest and CI compare them with [`scripts/verify_framework_pin.py`](scripts/verify_framework_pin.py). Between two releases the commit can be newer than the tag. A package is only built when the tag is on exactly this commit.
- **Source packaging:** The `lf-v2` tree hash normalizes known text files, including LICENSE, and keeps binary fixtures byte-for-byte. Existing ZIPs and their original checksums remain versioned independently.
- **CMake integration:** `CMakeLists.txt` builds the Framework with `add_subdirectory(... EXCLUDE_FROM_ALL)` and links only the `ugarit::framework` alias target so DBMS compiler/sanitizer flags apply uniformly and Framework's internal tests/fuzzers stay disabled.
- **Installed SDK scope:** Prebuilt installed `find_package()` SDK distribution is deferred to the C17-stable `libugarit.h` package in Release v4.

## Quick Build
```bash
git clone --branch v1 https://git.intelligent-business-solutions.com/ibs/Ugarit-Framwork.git
git clone https://git.intelligent-business-solutions.com/ibs/ugaritdb.git
git clone https://git.intelligent-business-solutions.com/ibs/ugaritscript.git UgaritScript
cd ugaritdb
cmake --preset windows-clang-debug
cmake --build --preset windows-clang-debug
ctest --preset windows-clang-debug --output-on-failure
```

`python3 scripts/static_analysis.py build/<Clang preset>` runs the Clang static
analyzer over the library and the programs, and CI does the same. The packages
contain a list of their components, `sbom.spdx.json`, written by
`scripts/write_sbom.py`. `python3 scripts/release_sums.py <folder>` checks the
checksums of all packages in a folder.

The DBMS CMake version is the v1 series version. The stage and revision in
versions.json identify the development snapshot. The archive pin and embedded
SBOM check package consistency. Verify the archive SHA-256 using a digest
obtained over a trusted channel. To independently anchor the bundled Framework
pin, pass the versions.json from the published commit to the verifier with
--versions. Use the independent checksum to authenticate the full archive.

## DBTEST, the sample database
Every version contains DBTEST, a small made-up company to try and test UgaritDB with: 7 departments, 60 employees,
200 customers, 120 products, 1,000 orders, 7 stores with their places on the earth and 200 orders as JSON
in the schemas `hr` and `sales`, with foreign keys, views, a
materialized view, a sequence, a trigger, a function, a procedure and the role `dbtest_reader`. The products have names in
the ten languages with the most speakers (`sales.product_names`): English, Chinese, Hindi, Spanish, Arabic, French, Bengali,
Portuguese, Indonesian and Urdu. The names of the customers are in these languages and in German. A version always
creates the same rows. DBTEST is a database of its own, so it needs a new folder and does not touch other data:

```bash
ugarit-admin create-dbtest --data-dir <new folder> --admin-user operator --admin-password-stdin
```

The first line of the input is the password for the new administrator. Start `ugarit-server` with a configuration
that has this folder as `data_dir`, and a port that is free. The script is `dbtest.sql` in the documentation folder.
To add the same data to an existing database that has no schemas `hr` and `sales`, run it with
`ugarit-cli ... < dbtest.sql` and the password in `UGARIT_PASSWORD`.
Other clients can run the script through the PostgreSQL adapter if they send it whole, such as `psql -c "$(cat dbtest.sql)"`.
Clients that split a script at semicolons, such as `psql -f`, cut the statement of the trigger `products_stock` in two.
The tests `dbtest_create` and `dbtest_load` check it in every build.

## Connectors
[`Ugarit-Connectors-Hub/`](Ugarit-Connectors-Hub/README.md) holds the client connectors, such as the PostgreSQL proxy for DBeaver, DbGate and HeidiSQL, and the MySQL proxy for MySQL Workbench. It has its own build and its own package. The Windows and Linux installers take
that package with `--connectors <file>` and let the user choose:

- **Windows (`.msi`):** a page with a checkbox for each connector. To add or remove one later, open UgaritDB in
  "Installed apps" and choose Change. Without the wizard: `msiexec /i <file>.msi /qn ADDLOCAL=ProductFeature,Connector_odbc,Connector_python`.
  The files go to `C:\Program Files\Ugarit-DBMS\connectors`. The ODBC driver is registered with Windows.
- **Linux (`.deb`, `.rpm`):** one package for each connector, `ugarit-connector-<name>`. The Go and Rust packages need `ugarit-client`.
- **Linux (`.tar.gz`):** `install.sh` asks for each connector, or takes `--connectors odbc,python` or `--connectors all`.

The names are `pgproxy`, `mysqlproxy`, `odbc`, `jdbc`, `dbgate`, `python`, `go` and `rust`. No connector is installed unless it is chosen.
The Python wheel, the DbGate plugin and the JDBC jars then have to be added to Python, DbGate or the Java program, as their README files say.

## Windows Installer & Service
- **MSI Package:** `python scripts/build_windows_msi.py --label <label> --connectors <Ugarit-Connectors-...-win64.zip> --verify` builds `releases-zips/Ugarit-DBMS-<label>-win64.msi` via WiX (`wixl`), bundles `ugarit-server.exe`, `ugarit-admin.exe`, `ugarit-cli.exe`, required MSYS2 runtime DLLs, the C17 SDK (`include/ugarit/libugarit.h` + static libs), and PowerShell service scripts, then verifies `msiexec /a` extraction with zero MSYS2 directories on `PATH`.
- **DPAPI Secret & Config:** `ugarit-admin protect-secret --out <path>` seals the admin password with Windows DPAPI user scope and an owner-only NTFS DACL. `ugarit-server --config <path>` loads settings including `admin_password_dpapi_file`, and `ugarit-server --windows-service --service-name UgaritDBMS --config <path>` runs under the Windows Service Control Manager (`packaging/windows/Install-UgaritService.ps1`).
