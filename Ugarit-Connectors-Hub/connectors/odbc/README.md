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

## Limits
- Results are read only, and are read completely before the first row is returned.
- `DECIMAL`, `DATE` and `TIMESTAMP` columns of a query are described as text, because the server sends them as text.
  Programs can read them as numbers and dates. `SQLColumns` gives their real types.
- Parameters are input only. The driver writes them into the statement as checked and quoted literals.
- `BLOB` columns are `SQL_LONGVARBINARY`. Read as text, they give hexadecimal digits.
- Transactions use snapshot isolation only.
- `SQLCancel` from another thread and `SQL_ATTR_QUERY_TIMEOUT` stop a running statement.
