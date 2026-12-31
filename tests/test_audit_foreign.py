#!/usr/bin/env python3
"""N9: foreign tables of a real PostgreSQL and of ODBC drivers, and servers that do not keep to the protocol.

A case without the programs that it needs ends with 77 (skipped)."""

import glob
import os
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from test_audit_server import Server
from test_d6_sdk_cli_e2e import generate_self_signed_tls

SKIPPED = 77
SECRET = "Outside, Secret-1 'x'"
ROWS = 5000
COLUMNS = "id BIGINT NOT NULL, amount DECIMAL(12,2), half DOUBLE, yes BOOLEAN, word TEXT, day DATE, moment TIMESTAMP, data BLOB"


def rows():
    for i in range(ROWS):
        if i % 11 == 0:
            yield (i, *[None] * 7)
        else:
            yield (i, f"{i * 37 % 100000 - 500}.{i % 100:02}", i / 8, i % 3 == 0, ["", "Aleppo", "حلب 😀", "it's; \"so\" and so"][i % 4],
                   f"{1950 + i % 100}-{1 + i % 12:02}-{1 + i % 28:02}", f"2026-0{1 + i % 9}-01 {i % 24:02}:{i % 60:02}:00", f"{i:08x}")


def literal(value, data):
    if value is None:
        return "NULL"
    return str(value) if isinstance(value, (int, float)) else "'" + data(value).replace("'", "''") + "'"


def inserts(table, data):
    """data makes the literal of the bytes, which are hexadecimal in rows()."""
    values = ["(" + ", ".join([literal(v, str) for v in row[:7]] + [data(row[7])]) + ")" for row in rows()]
    return [f"INSERT INTO {table} VALUES " + ", ".join(values[i:i + 500]) for i in range(0, ROWS, 500)]


QUERIES = [
    "SELECT COUNT(*), COUNT(amount), SUM(amount), MIN(day), MAX(moment), SUM(half) FROM #",
    "SELECT * FROM # WHERE id BETWEEN 100 AND 180 ORDER BY id",
    "SELECT word, yes, COUNT(*) FROM # GROUP BY word, yes ORDER BY word, yes",
    "SELECT data, id FROM # WHERE amount < 0 AND yes ORDER BY id LIMIT 20",
    "SELECT e.id, e.name, d.name, o.amount FROM hr.employees e JOIN hr.departments d ON d.id = e.department_id LEFT JOIN # o ON o.id = e.id ORDER BY e.id",
    "SELECT e.id, (SELECT SUM(o.amount) FROM # o WHERE o.id % 90 = e.id) FROM hr.employees e WHERE e.id <= 20 ORDER BY e.id",
]


def compare(server, outside, inside="inside"):
    for query in QUERIES:
        ours, theirs = (server.run(query.replace("#", table)).stdout for table in (inside, outside))
        assert ours == theirs and len(ours.splitlines()) > 1, f"{query}\n{ours[:3000]}\ninstead of\n{theirs[:3000]}"


def refused(server, statement, *parts, **options):
    result = server.run(statement, check=False, **options)
    text = result.stdout + result.stderr
    assert result.returncode != 0 and all(part in text for part in parts), text
    assert SECRET not in text


class Postgres:
    """A server of its own in a new folder."""

    suffix = ".exe" if os.name == "nt" else ""

    @staticmethod
    def installed():
        places = [*sorted(glob.glob("/usr/lib/postgresql/*/bin")), *glob.glob("C:/Program Files/PostgreSQL/*/bin")]
        # MSYS2 has a shell script with the name initdb beside the program.
        return shutil.which("initdb" + Postgres.suffix, path=os.pathsep.join([*places[::-1], os.environ.get("PATH", "")]))

    def __init__(self, folder, certificates):
        initdb = self.installed()
        self.programs, self.data = Path(initdb).parent, folder / "data"
        self.prefix = []
        if os.name != "nt" and os.geteuid() == 0:  # PostgreSQL does not run as root.
            self.prefix = ["runuser", "-u", "postgres", "--"]
            shutil.chown(folder, "postgres")
        secret = folder / "password"
        secret.write_text(SECRET + "\n", encoding="utf-8")
        for name in ("server.crt", "server.key"):
            shutil.copy(certificates / name, folder / name)
            os.chmod(folder / name, 0o600)
        if self.prefix:
            for name in ("password", "server.crt", "server.key"):
                shutil.chown(folder / name, "postgres")
        self.call("initdb", "-D", self.data, "-U", "outside", "-A", "scram-sha-256", f"--pwfile={secret}", "-E", "UTF8", "--no-locale", "-N")
        with socket.create_server(("127.0.0.1", 0)) as free:
            self.port = free.getsockname()[1]
        self.options = (f"-c port={self.port} -c listen_addresses=127.0.0.1 -c unix_socket_directories={folder} -c fsync=off -c ssl=on "
                        f"-c ssl_cert_file={folder / 'server.crt'} -c ssl_key_file={folder / 'server.key'}")
        self.folder = folder

    def call(self, program, *arguments, text=None):
        result = subprocess.run([*self.prefix, str(self.programs / (program + self.suffix)), *map(str, arguments)], input=text, capture_output=True, text=True, encoding="utf-8",
                                cwd="/" if os.name != "nt" else None, env={**os.environ, "PGPASSWORD": SECRET}, timeout=120)
        assert result.returncode == 0, result.stderr
        return result.stdout

    def sql(self, text):
        return self.call("psql", "-h", "127.0.0.1", "-p", self.port, "-U", "outside", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-qAt", text=text)

    def __enter__(self):
        subprocess.run([*self.prefix, str(self.programs / ("pg_ctl" + self.suffix)), "-D", str(self.data), "-w", "-l", str(self.folder / "log"), "-o", self.options, "start"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120, cwd="/" if os.name != "nt" else None)
        return self

    def __exit__(self, *_):
        self.call("pg_ctl", "-D", self.data, "-w", "-m", "immediate", "stop")


def dbtest(programs, root, name, *settings):
    """A database with DBTEST and the table inside, which has the rows of rows()."""
    server = Server(programs, root, name, *settings)
    script = (Path(__file__).parent.parent / "packaging" / "dbtest" / "dbtest.sql").read_text(encoding="utf-8")
    statements = [line.rstrip(";") for line in script.splitlines() if line and not line.startswith("--")]
    with server:
        server.run(*statements, f"CREATE TABLE inside ({COLUMNS})",
                   *inserts("inside", lambda hex: "NULL" if hex is None else f"X'{hex}'"))
    return Server(programs, root, name, *settings, fresh=False)


def postgres(programs, root):
    if not Postgres.installed():
        print("PostgreSQL is not installed")
        sys.exit(SKIPPED)
    with tempfile.TemporaryDirectory() as directory, dbtest(programs, root, "postgres", "foreign_sources = postgresql") as server:
        with Postgres(Path(directory), root) as outside:
            outside.sql("CREATE SCHEMA shop; CREATE TABLE shop.\"Order Lines\" (id bigint, amount numeric(12,2), half float8, yes boolean, \"The Word\" text, day date, moment timestamp, data bytea);"
                        + ";".join(inserts('shop."Order Lines"', lambda hex: "NULL" if hex is None else f"'\\x{hex}'")) + ";")
            quoted = SECRET.replace("'", "''")

            def create(name, more):
                server.run(f"CREATE SERVER {name} FOREIGN DATA WRAPPER postgresql OPTIONS (port '{outside.port}', dbname 'postgres', user 'outside', {more})")

            columns = COLUMNS.replace("word TEXT", "word TEXT OPTIONS (column_name 'The Word')")
            for name, more in {"plain": f"host '127.0.0.1', password '{quoted}', tls 'off'",
                               "safe": f"host '127.0.0.1', password '{quoted}', tls 'on', ca_file '{root / 'ca.crt'}'"}.items():
                create(name, more)
                server.run(f"CREATE FOREIGN TABLE {name}_lines ({columns}) SERVER {name} OPTIONS (schema_name 'shop', table_name 'Order Lines')")
                compare(server, f"{name}_lines")
            # A comparison with a number is made there.
            outside.sql("ALTER SYSTEM SET log_statement = 'all'; SELECT pg_reload_conf();")
            time.sleep(1)
            server.run("SELECT half FROM plain_lines WHERE id = 77 AND amount > 0")
            log = (Path(directory) / "log").read_text(encoding="utf-8")
            asked = [line for line in log.splitlines() if "Order Lines" in line][-1]
            assert "77" in asked and '"half"' in asked and '"day"' not in asked, asked

            create("wrong_password", "host '127.0.0.1', password 'no', tls 'off'")
            create("no_password", "host '127.0.0.1', tls 'off'")
            create("unknown_ca", f"host '127.0.0.1', password '{quoted}', tls 'on'")
            create("other_name", f"host '127.0.0.2', password '{quoted}', tls 'on', ca_file '{root / 'ca.crt'}'")
            for name, message in {"wrong_password": "password authentication failed", "no_password": "wants a password", "unknown_ca": "not trusted", "other_name": ""}.items():
                server.run(f"CREATE FOREIGN TABLE t_{name} (id BIGINT) SERVER {name} OPTIONS (schema_name 'shop', table_name 'Order Lines')")
                refused(server, f"SELECT * FROM t_{name}", message)
            server.run("CREATE FOREIGN TABLE missing (id BIGINT) SERVER plain", "CREATE FOREIGN TABLE wrong (id BIGINT OPTIONS (column_name 'The Word')) SERVER plain OPTIONS (schema_name 'shop', table_name 'Order Lines')",
                       "CREATE FOREIGN TABLE slow (id BIGINT) SERVER plain", "CREATE FOREIGN TABLE \"x\"\"; DROP TABLE missing; --\" (id BIGINT) SERVER plain")
            refused(server, "SELECT * FROM missing", "missing", "42P01")
            refused(server, "SELECT * FROM wrong", "no BIGINT")
            refused(server, "SELECT * FROM \"x\"\"; DROP TABLE missing; --\"", "42P01")
            # Nothing is changed there, also not by a view that would.
            outside.sql("CREATE TABLE touched (id bigint); CREATE FUNCTION touch() RETURNS bigint LANGUAGE sql AS 'INSERT INTO touched VALUES (1) RETURNING id'; CREATE VIEW writes AS SELECT touch() AS id;")
            server.run("CREATE FOREIGN TABLE writes (id BIGINT) SERVER plain")
            refused(server, "SELECT * FROM writes", "read-only")
            assert outside.sql("SELECT count(*) FROM touched").strip() == "0"
        refused(server, "SELECT * FROM plain_lines", "127.0.0.1")
        assert "5000" in server.run("SELECT COUNT(*) FROM inside").stdout


def odbc(programs, root):
    folder = root / "odbc"
    folder.mkdir()
    if os.name == "nt":
        names = subprocess.run(["reg", "query", r"HKLM\SOFTWARE\ODBC\ODBCINST.INI\ODBC Drivers"], capture_output=True, text=True).stdout
        driver = "Microsoft Access Text Driver (*.txt, *.csv)"
        found = driver in names
    else:
        driver = "SQLite3"
        found = os.path.exists("/etc/odbcinst.ini") and "[SQLite3]" in Path("/etc/odbcinst.ini").read_text()
    if not found:
        print(f"There is no ODBC driver {driver}")
        sys.exit(SKIPPED)
    with dbtest(programs, root, "odbc_test", "foreign_sources = odbc") as server:
        if os.name == "nt":
            with open(folder / "lines.csv", "w", encoding="utf-8", newline="") as file:
                file.write("id,half,word\r\n")
                for row in rows():
                    word = "" if row[4] is None else '"' + row[4].replace('"', '""') + '"'
                    file.write(f"{row[0]},{'' if row[2] is None else row[2]},{word}\r\n")
            (folder / "schema.ini").write_text("[lines.csv]\nFormat=CSVDelimited\nColNameHeader=True\nCharacterSet=65001\nCol1=id Long\nCol2=half Double\nCol3=word Memo\n")
            connection = f"Driver={{{driver}}};Dbq={folder};"
            server.run(f"CREATE SERVER other FOREIGN DATA WRAPPER odbc OPTIONS (connection '{connection}')",
                       "CREATE FOREIGN TABLE lines (id BIGINT, half DOUBLE, word TEXT) SERVER other OPTIONS (table_name 'lines.csv')")
            for query in ("SELECT COUNT(*), COUNT(half), SUM(half) FROM #", "SELECT id, half FROM # WHERE id BETWEEN 100 AND 180 ORDER BY id",
                          "SELECT e.name, o.half, o.word FROM hr.employees e JOIN # o ON o.id = e.id WHERE o.id % 4 IN (1, 2) ORDER BY e.id"):
                ours, theirs = (server.run(query.replace("#", table)).stdout for table in ("inside", "lines"))
                assert ours == theirs and len(ours.splitlines()) > 1, f"{query}\n{ours[:3000]}\ninstead of\n{theirs[:3000]}"
        else:
            path = folder / "other.db"
            other = sqlite3.connect(path)
            other.execute('CREATE TABLE "Order Lines" (id bigint, amount text, half double, yes bit, word text, day text, moment text, data blob, long text)')
            other.executemany('INSERT INTO "Order Lines" VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                              [(*row[:7], None if row[7] is None else bytes.fromhex(row[7]), "é😀x" * 20000 if row[0] == 5 else None) for row in rows()])
            other.commit()
            other.close()
            server.run(f"CREATE SERVER other FOREIGN DATA WRAPPER odbc OPTIONS (connection 'Driver={driver};Database={path}')",
                       f"CREATE FOREIGN TABLE lines ({COLUMNS}) SERVER other OPTIONS (table_name 'Order Lines')",
                       "CREATE FOREIGN TABLE longer (id BIGINT, long TEXT) SERVER other OPTIONS (table_name 'Order Lines')")
            compare(server, "lines")
            assert "60000" in server.run("SELECT LENGTH(long) FROM longer WHERE id = 5").stdout
            assert "é😀x" * 20000 in server.run("SELECT long FROM longer WHERE id = 5").stdout
        server.run("CREATE FOREIGN TABLE missing (id BIGINT) SERVER other", "CREATE SERVER no FOREIGN DATA WRAPPER odbc OPTIONS (connection 'Driver=None such;PWD=" + SECRET.replace("'", "''") + "')",
                   "CREATE FOREIGN TABLE nowhere (id BIGINT) SERVER no")
        refused(server, "SELECT * FROM missing", "ODBC")
        refused(server, "SELECT * FROM nowhere", "ODBC")


class Liar:
    """A server that answers with the given bytes. None: it says nothing."""

    def __init__(self, answers):
        self.answers = answers
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            with connection:
                try:
                    connection.settimeout(20)
                    for answer in self.answers:
                        connection.recv(65536)
                        if answer is None:
                            time.sleep(12)
                            break
                        connection.sendall(answer)
                    connection.shutdown(socket.SHUT_WR)
                    connection.recv(65536)
                except OSError:
                    pass


def message(kind, body=b""):
    return kind + struct.pack(">I", len(body) + 4) + body


def hostile(programs, root):
    hello = message(b"R", struct.pack(">I", 0)) + message(b"Z", b"I")
    row = lambda *values: message(b"D", struct.pack(">H", len(values)) + b"".join(struct.pack(">I", len(v)) + v for v in values))
    scram = message(b"R", struct.pack(">I", 10) + b"SCRAM-SHA-256\0\0")
    end = message(b"C", b"SELECT 1\0") + message(b"Z", b"I")
    cases = {
        "good": ([hello, row(b"5") + end], None),
        "in_parts": ([hello, row(b"5")[:7], ], "127.0.0.1"),
        "closes": ([], "127.0.0.1"),
        "garbage": ([b"HTTP/1.1 400 Bad Request\r\n\r\n"], "127.0.0.1"),
        "huge": ([hello, b"D\xff\xff\xff\xff"], "127.0.0.1"),
        "short": ([hello, b"D\0\0\0\0"], "127.0.0.1"),
        "count": ([hello, message(b"D", b"\xff\xff") + end], "no PostgreSQL message"),
        "empty_row": ([hello, message(b"D") + end], "no PostgreSQL message"),
        "long_value": ([hello, message(b"D", b"\0\1\x7f\xff\xff\xffab") + end], "no PostgreSQL message"),
        "no_number": ([hello, row(b"5x") + end], "no BIGINT"),
        "error": ([hello, message(b"E", b"SERROR\0C42501\0Mnot for you\0\0") + message(b"Z", b"I")], "not for you"),
        "open_error": ([hello, message(b"E", b"M")], "127.0.0.1"),
        "old_login": ([message(b"R", struct.pack(">I", 5) + b"salt")], "scram-sha-256"),
        "plain_login": ([message(b"R", struct.pack(">I", 3))], "needs TLS"),
        "wrong_nonce": ([scram, message(b"R", struct.pack(">I", 11) + b"r=abc,s=c2FsdA==,i=4096")], "SCRAM"),
        "many_rounds": ([scram, message(b"R", struct.pack(">I", 11) + b"r=abc,s=c2FsdA==,i=4000000000")], "SCRAM"),
        "silent": ([hello, None], ""),
    }
    with Server(programs, root, "hostile", "foreign_sources = postgresql", "statement_timeout_seconds = 5") as server:
        for name, (answers, wanted) in cases.items():
            liar = Liar(answers)
            server.run(f"CREATE SERVER s_{name} FOREIGN DATA WRAPPER postgresql OPTIONS (host '127.0.0.1', port '{liar.port}', dbname 'd', user 'u', password 'p')",
                       f"CREATE FOREIGN TABLE {name} (id BIGINT) SERVER s_{name}")
            start = time.monotonic()
            if wanted is None:
                assert "5" in server.run(f"SELECT * FROM {name}").stdout.split()
            else:
                refused(server, f"SELECT * FROM {name}", wanted)
            assert time.monotonic() - start < 11, name
            liar.listener.close()


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        generate_self_signed_tls(root)
        {"postgres": postgres, "odbc": odbc, "hostile": hostile}[sys.argv[1]](sys.argv[2:], root)
    print("PASSED")
