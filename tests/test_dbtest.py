#!/usr/bin/env python3
"""Creates DBTEST, the sample database, with the shipped programs and checks what is in it."""

import datetime
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from test_audit_server import ADMIN, Server
from test_d6_sdk_cli_e2e import restrict_owner_only, run_cmd

SCRIPT = Path(__file__).resolve().parent.parent / "packaging" / "dbtest" / "dbtest.sql"
READER = "reader password 1"


def check(server):
    def rows(sql, **options):
        return [line.split("\t") for line in server.run(sql, **options).stdout.splitlines()[1:]]

    for table, count in (("hr.departments", 7), ("hr.employees", 60), ("sales.customers", 200), ("sales.products", 120),
                         ("sales.languages", 10), ("sales.product_names", 1200), ("sales.orders", 1000), ("sales.order_items", 2000), ("hr.staff", 56), ("sales.order_totals", 1000)):
        assert rows(f"SELECT COUNT(*) FROM {table}") == [[str(count)]], (table, rows(f"SELECT COUNT(*) FROM {table}"))
    # The same rows in every build and on every system.
    assert rows("SELECT SUM(quantity * unit_price) FROM sales.order_items") == [[REVENUE]], \
        rows("SELECT SUM(quantity * unit_price) FROM sales.order_items")
    assert rows("SELECT MIN(ordered), MAX(ordered) FROM sales.orders") == [["2024-01-01", "2025-12-28"]]
    assert len(rows("SELECT country FROM sales.units_by_country")) == 6
    assert rows("SELECT with_vat(100.0, 19.0)") == [["119"]]
    assert ["1", "Blue Harbor 1", "Latakia"] in rows("CALL customers_in('Syria')")
    assert rows("SELECT nextval('order_ids')") == [["1001"]]
    server.run("UPDATE sales.products SET stock = stock - 1 WHERE id = 2")
    assert rows("SELECT product_id, old_stock, new_stock FROM sales.stock_changes") == [["2", "106", "105"]]
    for refused in ("INSERT INTO sales.orders VALUES (2000, 9999, 10, '2026-01-01', 'new')",
                    "UPDATE sales.orders SET status = 'lost' WHERE id = 1", "DELETE FROM hr.departments WHERE id = 2"):
        assert server.run(refused, check=False).returncode == 1, refused

    # The ten languages with the most speakers, in the names of products and customers
    assert rows("SELECT n.name FROM sales.product_names n JOIN sales.languages l ON l.code = n.language WHERE n.product_id = 3 ORDER BY l.place") == \
        [[f"{name} 3"] for name in ("Notebook", "笔记本", "नोटबुक", "Cuaderno", "دفتر", "Cahier", "খাতা", "Caderno", "Buku catatan", "نوٹ بک")]
    for name in ("Blue Harbor 1", "明月商店 12", "कमल भंडार 13", "Compañía Peña 14", "شركة النور 7", "Café Étoile 4", "পদ্মা ট্রেডার্স 15",
                 "Irmãos Conceição 16", "Toko Melati 17", "گلستان کتب خانہ 18"):
        assert rows(f"SELECT id FROM sales.customers WHERE name = '{name}'") == [[name.split()[-1]]], name

    # The stores nearest to Berlin, documents that say the same as the tables, and sums of sums
    assert rows("SELECT name, ROUND(ST_DISTANCE(place, (SELECT place FROM sales.stores WHERE id = 1)) / 1000) FROM sales.stores ORDER BY 2 LIMIT 3") == \
        [["Berlin", "0"], ["Hamburg", "256"], ["Milano", "843"]]
    assert rows("SELECT COUNT(*) FROM sales.web_orders") == [["200"]]
    assert rows("SELECT SUM(t.quantity * t.price) FROM sales.web_orders w CROSS JOIN JSON_TABLE(w.document, '$.items[*]' COLUMNS (quantity BIGINT, price DECIMAL(10,2))) AS t") == \
        rows("SELECT SUM(quantity * unit_price) FROM sales.order_items WHERE order_id > 800")
    assert rows("SELECT revenue FROM sales.revenue WHERE year IS NULL AND category IS NULL") == [[REVENUE]]
    assert len(rows("SELECT * FROM sales.revenue")) == 13

    server.run(READER, options=("--create-user", "reader"))
    server.run("GRANT dbtest_reader TO reader")
    reader = {"user": "reader", "password": READER}
    assert rows("SELECT name FROM hr.employees WHERE id = 1", **reader) == [["Anna Haddad"]]
    assert rows("SELECT manager FROM hr.staff WHERE id = 2", **reader) == [["Anna Haddad"]]
    assert server.run("SELECT salary FROM hr.employees", check=False, **reader).returncode == 1


def create(programs, root):
    """ugarit-admin create-dbtest makes a new database, and never writes into an existing one."""
    command = [programs[0], "create-dbtest", "--data-dir", str(root / "dbtest"), "--admin-user", "operator",
               "--admin-password-stdin", "--keystore-mode", "file0600"]
    assert "CREATE_DBTEST OK" in run_cmd(command, stdin_text=ADMIN + "\n").stdout
    assert run_cmd(command, stdin_text=ADMIN + "\n", check=False).returncode != 0
    with Server(programs, root, "dbtest", fresh=False) as server:
        check(server)


def load(programs, root):
    """ugarit-cli loads the script into a database that has other data."""
    with Server(programs, root, "other") as server:
        server.run("CREATE TABLE mine (id BIGINT PRIMARY KEY)")
        command = [part for part in server.command() if part != "--password-stdin"]
        with SCRIPT.open("rb") as script:
            result = subprocess.run(command, stdin=script, capture_output=True, env={**os.environ, "UGARIT_PASSWORD": ADMIN})
        assert result.returncode == 0, result.stderr
        check(server)


def restore(programs, root):
    """A table is dropped by mistake. The backup and the archive of the log bring back the second before."""
    admin = programs[0]
    key, backup, archive, data = root / "backup.key", root / "backup", root / "archive", root / "dbtest"
    run_cmd([admin, "backup", "create-key", "--out", str(key)])
    assert run_cmd([admin, "backup", "create-key", "--out", str(key)], check=False).returncode != 0  # Never replaced
    run_cmd([admin, "create-dbtest", "--data-dir", str(data), "--admin-user", "operator", "--admin-password-stdin",
             "--keystore-mode", "file0600"], stdin_text=ADMIN + "\n")
    run_cmd([admin, "checkpoint", "--data-dir", str(data), "--keystore-mode", "file0600"])  # So the rows are in the page file.
    settings = (f"backup_key_file = {key}", f"archive_dir = {archive}", "archive_interval_seconds = 1")
    with Server(programs, root, "dbtest", *settings, fresh=False) as server:
        server.run(f"BACKUP DATABASE TO '{backup}'")
        assert "VERIFY OK" in run_cmd([admin, "backup", "verify", "--backup-dir", str(backup), "--kek-file", str(key)]).stdout
        # The copy of the pages is compressed, and still nobody can read it.
        pages, copy = (next(folder.glob("pages-*.dat")).stat().st_size for folder in (data, backup))
        assert copy < pages / 2, (pages, copy)
        assert not files_with(backup, b"Anna Haddad")
        time.sleep(1.1)
        server.run("INSERT INTO sales.customers (id, name, email, country, city, created_at) "
                   "VALUES (900, 'Late customer', 'late@example.com', 'Germany', 'Berlin', '2026-01-01 00:00:00')")
        time.sleep(0.05)
        before = datetime.datetime.now(datetime.timezone.utc)
        time.sleep(0.05)
        server.run("DROP TABLE sales.order_items CASCADE")
        assert server.run("SELECT COUNT(*) FROM sales.order_items", check=False).returncode == 1
        time.sleep(2.5)  # The archive has the change without a command, while the server runs.
        command = [admin, "backup", "restore", "--backup-dir", str(backup), "--kek-file", str(key), "--archive-dir", str(archive),
                   "--keystore-mode", "file0600"]
        result = run_cmd([*command, "--data-dir", str(root / "restored"), "--to-time", before.strftime("%Y-%m-%d %H:%M:%S.%f")])
        assert "RESTORE OK" in result.stdout and " last_change=20" in result.stdout, result.stdout
        run_cmd([*command, "--data-dir", str(root / "newest")])
        for wrong in ("2020-01-01 00:00:00", "2026-13-01 00:00:00", "yesterday"):
            assert run_cmd([*command, "--data-dir", str(root / "wrong"), "--to-time", wrong], check=False).returncode != 0, wrong
    with Server(programs, root, "restored", fresh=False) as server:
        assert "Late customer" in server.run("SELECT name FROM sales.customers WHERE id = 900").stdout
        server.run("DELETE FROM sales.customers WHERE id = 900")
        check(server)
    with Server(programs, root, "newest", fresh=False) as server:
        assert "Late customer" in server.run("SELECT name FROM sales.customers WHERE id = 900").stdout
        assert server.run("SELECT COUNT(*) FROM sales.order_items", check=False).returncode == 1


def files_with(folder, text):
    return [str(path) for path in folder.rglob("*") if path.is_file() and text in path.read_bytes()]


def letters(programs, root):
    """Names of files and folders can have letters of all languages, on Windows too."""
    folder = root / "D\u00e4t\u00e4 \u0633\u0648\u0642 \u20ac"
    folder.mkdir()
    restore(programs, folder)
    table = folder / "Stra\u00dfe.csv"
    with Server(programs, folder, "restored", fresh=False) as server:
        server.run(f"COPY hr.departments TO '{table}' WITH (FORMAT csv, HEADER true)", "CREATE TABLE copied (id BIGINT PRIMARY KEY, name TEXT, city TEXT)",
                   f"COPY copied FROM '{table}' WITH (FORMAT csv, HEADER true)")
        assert server.run("SELECT COUNT(*) FROM copied").stdout.split()[-1] == "7"
    assert sorted(path.name for path in root.iterdir()) == [folder.name]
    assert {"dbtest", "restored", "backup", "archive", table.name} <= {path.name for path in folder.iterdir()}


def convert(programs, root, old):
    """A database of an older version opens as it is. ugarit-admin convert makes a backup and moves it to pages."""
    admin = programs[0]
    for name in ("old", "own"):
        run_cmd([old, str(root / name)], stdin_text=ADMIN + "\n")
    assert files_with(root / "old", b"Anna Haddad")
    with Server(programs, root, "old", fresh=False) as server:
        assert server.run("SELECT COUNT(*) FROM hr.employees").stdout.split()[-1] == "60"
        refused = server.run("ALTER DATABASE CHANGE KEY", check=False)
        assert refused.returncode == 1 and "convert" in refused.stderr, refused.stderr
    command = [admin, "convert", "--keystore-mode", "file0600", "--data-dir"]
    result = run_cmd([*command, str(root / "old")]).stdout
    assert "BACKUP OK" in result and "CONVERT OK" in result, result
    assert "already=true" in run_cmd([*command, str(root / "old")]).stdout
    assert not files_with(root / "old", b"Anna Haddad")
    # The backup has the database in the old format.
    run_cmd([admin, "backup", "restore", "--backup-dir", str(root / "old-before-convert"), "--kek-file",
             str(root / "old-before-convert.key"), "--data-dir", str(root / "before"), "--keystore-mode", "file0600"])
    assert files_with(root / "before", b"Anna Haddad")
    key = root / "backup.key"
    run_cmd([admin, "backup", "create-key", "--out", str(key)])
    assert run_cmd([*command, str(root / "own"), "--kek-file", str(key)], check=False).returncode != 0
    assert "CONVERT OK" in run_cmd([*command, str(root / "own"), "--kek-file", str(key), "--kek-id", "mine", "--backup-dir",
                                    str(root / "own backup")]).stdout
    assert "VERIFY OK" in run_cmd([admin, "backup", "verify", "--backup-dir", str(root / "own backup"), "--kek-file", str(key)]).stdout
    for name in ("old", "own", "before"):
        with Server(programs, root, name, fresh=False) as server:
            check(server)


def keys(programs, root):
    """The data gets a new key, and a key in a file outside of the database protects the key store."""
    admin = programs[0]
    data, key = root / "dbtest", root / "keystore.key"
    run_cmd([admin, "backup", "create-key", "--out", str(key)])
    run_cmd([admin, "create-dbtest", "--data-dir", str(data), "--admin-user", "operator", "--admin-password-stdin",
             "--keystore-mode", "file0600"], stdin_text=ADMIN + "\n")
    old = (data / "keystore.dat").read_bytes()
    protection = ("--keystore-key-file", str(key))
    command = [admin, "change-key", "--data-dir", str(data), "--keystore-mode", "file0600"]
    assert "active_key_id=2 old_keys_deleted=true" in run_cmd([*command, *protection]).stdout
    now = (data / "keystore.dat").read_bytes()
    assert old[:8] != now[:8]
    # The database does not open without the key, nor with the old key store.
    assert run_cmd(command, check=False).returncode != 0
    (data / "keystore.dat").write_bytes(old)
    restrict_owner_only(data / "keystore.dat")
    assert run_cmd(command, check=False).returncode != 0
    (data / "keystore.dat").write_bytes(now)
    with Server(programs, root, "dbtest", f"keystore_key_file = {key}", fresh=False) as server:
        assert server.run("ALTER DATABASE CHANGE KEY").stdout.split()[-2] == "3"
        check(server)
    assert "UNPROTECT_KEYSTORE OK" in run_cmd([admin, "unprotect-keystore", "--data-dir", str(data), "--keystore-mode", "file0600",
                                               *protection]).stdout
    with Server(programs, root, "dbtest", fresh=False) as server:
        assert server.run("SELECT COUNT(*) FROM hr.employees").stdout.split()[-1] == "60"


def python(programs, root):
    """Routines in Python: the settings of the server, and a statement of several lines from the command line."""
    data = root / "dbtest"
    run_cmd([programs[0], "create-dbtest", "--data-dir", str(data), "--admin-user", "operator", "--admin-password-stdin",
             "--keystore-mode", "file0600"], stdin_text=ADMIN + "\n")
    create = ["CREATE FUNCTION median(pay TABLE (salary DECIMAL(12,2))) RETURNS DOUBLE LANGUAGE PYTHON AS $$", "import statistics", "",
              "values = [row['salary'] for row in pay];", "return statistics.median(values)", "$$;"]
    with Server(programs, root, "dbtest", fresh=False) as server:
        refused = server.run(*create, check=False)
        assert refused.returncode == 1 and "switched off" in refused.stderr + refused.stdout, refused
    with Server(programs, root, "dbtest", f"python = {sys.executable}", "python_memory_mb = 256", "python_processes = 2", fresh=False) as server:
        server.run(*create)
        found = server.run("DO BEGIN", "DECLARE pay TABLE (salary DECIMAL(12,2));", "pay = SELECT salary FROM hr.employees;", "PRINT median(:pay);", "END").stdout.split()[-1]
        salaries = [float(line) for line in server.run("SELECT salary FROM hr.employees").stdout.splitlines()[1:]]
        assert float(found) == statistics.median(salaries), found
        assert any(line.startswith("python") and "OK" in line for line in server.run("SHOW HEALTH").stdout.splitlines())


REVENUE = "1232754.00"

if __name__ == "__main__":
    case = {"create": create, "load": load, "restore": restore, "letters": letters, "convert": convert, "keys": keys, "python": python}[sys.argv[1]]
    with tempfile.TemporaryDirectory() as folder:
        case(sys.argv[2:5], Path(folder), *(sys.argv[5:6] if case is convert else ()))
    print(f"dbtest {sys.argv[1]} PASSED")
