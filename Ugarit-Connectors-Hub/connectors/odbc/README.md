# K3: ODBC 3.8 driver (`ugaritodbc`)

For 64-bit programs that use ODBC, such as Excel, Power BI and `pyodbc`. It
connects over TLS 1.3 and SCRAM-SHA-256-PLUS.

## Install
The UgaritDB installers for Windows and Linux register the driver when you choose it there.
The steps below are for the separate connectors package.

On Windows, unpack the package where it should stay. Then run in PowerShell as administrator:
```powershell
powershell -ExecutionPolicy Bypass -File odbc\install-odbc-driver.ps1
```
Add a data source, for example for Excel. This needs no administrator:
```powershell
Add-OdbcDsn -Name UgaritDB -DriverName UgaritDB -DsnType User -SetPropertyValue "Server=127.0.0.1","Port=5433","CAFile=C:\ugarit\server.crt"
```
On Linux, install unixODBC and add this to `/etc/odbcinst.ini`:
```ini
[UgaritDB]
Driver=/opt/ugarit-connectors/lib/libugaritodbc.so
```

## Connect
```text
DRIVER={UgaritDB};Server=127.0.0.1;Port=5433;UID=operator;PWD=...;CAFile=C:\ugarit\server.crt
```
| Setting | Meaning |
|---|---|
| `Server`, `Port` | Default `127.0.0.1` and `5433`. For a cluster all servers: `Server=db1,db2:5434` |
| `Target` | Which server of a cluster: `main` (default with several), `standby`, `prefer-standby` or `any` |
| `UID`, `PWD` | User name and password |
| `CAFile` | The certificate that the server is checked against. Required |
| `CertFile`, `KeyFile` | Client certificate, if the server asks for one |
| `Timeout` | Seconds to wait for the server. Default 30 |

When the server stops, or another one becomes the main server, `SQL_ATTR_CONNECTION_DEAD` is true, so a connection pool opens a
new connection to the next main server. A change on a standby gives the state `25006`.

## Excel

Data > Get Data > From Other Sources > From Microsoft Query or From ODBC, then the DSN. Numbers and dates arrive as such, so
sums, date formats and pivot tables work.

Tested on 27 December 2026 with Excel 16.0 (build 20821) and the sample database DBTEST: tables of 1,000 and 2,000 rows, the
sum of a `DECIMAL` column, dates, texts in three scripts, `NULL`, and a pivot table over three joined tables. To repeat the test on
a computer with Excel, configure the hub with `-DUGARIT_TEST_EXCEL=ON` and run `ctest -R excel`.

## Power BI Desktop

Get data > ODBC, then the DSN. If the DSN holds the user and the password, choose "Default or Custom" and leave the field empty.
Otherwise choose "Database" and give both there. Power BI shows the schemas with their tables and views.

Tested by hand on 27 December 2026 with Power BI Desktop 2.161.851.0 (December 2026) and DBTEST, in the mode "Import": customers,
orders, order items and products were loaded with numbers, dates, `NULL` and texts in three scripts. Power BI found the three
relationships between the tables by itself, and its sums for each country are equal to those of the server. DirectQuery and the
Power BI service were not tested.

## Limits
- Results are read only, and are read completely before the first row is returned.
- With a server from before December 2026, `DECIMAL`, `DATE` and `TIMESTAMP` columns of a query are described as text.
  Programs can read them as numbers and dates. `SQLColumns` gives their real types.
- Parameters are input only. The driver writes them into the statement as checked and quoted literals.
- `BLOB` columns are `SQL_LONGVARBINARY`. Read as text, they give hexadecimal digits.
- Transactions use snapshot isolation only.
- `SQLCancel` from another thread and `SQL_ATTR_QUERY_TIMEOUT` stop a running statement.
