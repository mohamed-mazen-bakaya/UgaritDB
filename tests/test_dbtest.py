#!/usr/bin/env python3
"""Creates DBTEST, the sample database, with the shipped programs and checks what is in it."""

import datetime
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from test_audit_server import ADMIN, Server
from test_d6_sdk_cli_e2e import run_cmd

SCRIPT = Path(__file__).resolve().parent.parent / "packaging" / "dbtest" / "dbtest.sql"
READER = "reader password 1"


def check(server):
    def rows(sql, **options):
        return [line.split("\t") for line in server.run(sql, **options).stdout.splitlines()[1:]]

    for table, count in (("hr.departments", 7), ("hr.employees", 60), ("sales.customers", 200), ("sales.products", 120),
                         ("sales.orders", 1000), ("sales.order_items", 2000), ("hr.staff", 56), ("sales.order_totals", 1000)):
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
    settings = (f"backup_key_file = {key}", f"archive_dir = {archive}", "archive_interval_seconds = 1")
    with Server(programs, root, "dbtest", *settings, fresh=False) as server:
        server.run(f"BACKUP DATABASE TO '{backup}'")
        assert "VERIFY OK" in run_cmd([admin, "backup", "verify", "--backup-dir", str(backup), "--kek-file", str(key)]).stdout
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


REVENUE = "1232754.00"

if __name__ == "__main__":
    case = {"create": create, "load": load, "restore": restore}[sys.argv[1]]
    with tempfile.TemporaryDirectory() as folder:
        case(sys.argv[2:5], Path(folder))
    print(f"dbtest {sys.argv[1]} PASSED")
