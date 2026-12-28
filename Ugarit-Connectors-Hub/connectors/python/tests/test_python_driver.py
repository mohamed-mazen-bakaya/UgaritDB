#!/usr/bin/env python3
"""The Python driver against a running server. Start it with tests/with_server.py."""
import datetime
import decimal
import os
import re
import sys
import threading
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parent.parent))
import ugarit  # noqa: E402
from ugarit import _native  # noqa: E402

SERVER = {"host": os.environ["UGARIT_TEST_HOST"], "port": int(os.environ["UGARIT_TEST_PORT"]),
          "user": os.environ["UGARIT_TEST_USER"], "password": os.environ["UGARIT_TEST_PASSWORD"],
          "ca_file": os.environ["UGARIT_TEST_CA"]}


class Driver(unittest.TestCase):
    def setUp(self):
        self.db = ugarit.connect(**SERVER)
        self.addCleanup(self.db.close)
        self.cur = self.db.cursor()
        self.table = "py_" + self.id().rsplit(".", 1)[1].lower()

    def rows(self, sql, parameters=()):
        return self.cur.execute(sql, parameters).fetchall()

    def test_header_matches(self):
        header = (HERE.parents[4] / "include/ugarit/libugarit.h").read_text(encoding="utf-8")
        body = re.sub(r"\s+", "", re.sub(r"/\*.*?\*/|^#.*?$|UGARIT_API", "", header, flags=re.DOTALL | re.MULTILINE))
        source = Path(_native.__file__).read_text(encoding="utf-8")
        for declaration in re.findall(r"^(?!typedef int32_t)[a-z].*\);$", source.split('"""')[3], re.MULTILINE):
            self.assertIn(re.sub(r"\s+", "", declaration), body)
        options = re.search(r"typedef struct ugarit_connect_options \{.*?\}", source, re.DOTALL)[0]
        self.assertIn(re.sub(r"\s+", "", options), body)

    def test_values(self):
        for kind in ("ROW", "COLUMN"):
            t = self.table + kind
            self.cur.execute(f"CREATE {kind} TABLE {t} (id BIGINT PRIMARY KEY, d DOUBLE, t TEXT, b BOOLEAN, m DECIMAL(10,2), dt DATE, ts TIMESTAMP)")
            values = [
                (1, 1e-7, "it's \"? -- /* */ \\ \u00e9\U0001f600\n", True, decimal.Decimal("-12.30"), datetime.date(2026, 1, 2),
                 datetime.datetime(2026, 1, 2, 3, 4, 5)),
                (-(2**63), -1.7976931348623157e308, "", False, decimal.Decimal("0"), None, None),
                (2**63 - 1, 0.1 + 0.2, None, None, None, None, None)]
            self.cur.executemany(f"INSERT INTO {t} VALUES (?, ?, ?, ?, ?, ?, ?)", values)
            self.assertEqual(self.cur.rowcount, 3)
            for row in values:
                got = self.rows(f"SELECT * FROM {t} WHERE id = ?", (row[0],))
                want = tuple(str(v) if isinstance(v, (decimal.Decimal, datetime.date)) else v for v in row)
                if want[4] == "0":
                    want = want[:4] + ("0.00",) + want[5:]
                self.assertEqual(got, [want])
            self.assertEqual([c[1] for c in self.cur.description], [1, 2, 3, 5, 3, 3, 3])
            self.assertEqual(self.cur.description[0][1], ugarit.NUMBER)
            self.assertNotEqual(self.cur.description[0][1], ugarit.STRING)

    def test_injection_and_placeholders(self):
        self.cur.execute(f"CREATE TABLE {self.table} (id BIGINT PRIMARY KEY, \"what?\" TEXT)")
        evil = "'); DROP TABLE x; --"
        self.cur.execute(f"INSERT INTO {self.table} (id, \"what?\") VALUES (?, ?) -- really?\n", (1, evil))
        self.assertEqual(self.rows(f"SELECT \"what?\", '?' /* ? */ FROM {self.table} WHERE \"what?\" = ?", (evil,)), [(evil, "?")])
        self.assertEqual(self.rows("SELECT 5 -?", (-3,)), [(8,)])
        for parameters in ((), (1, 2), "x", {"a": 1}):
            with self.assertRaises(ugarit.ProgrammingError):
                self.cur.execute("SELECT ?", parameters)
        for bad in (float("nan"), 2**63):
            with self.assertRaises(ugarit.DataError):
                self.cur.execute("SELECT ?", (bad,))

    def test_binary(self):
        data = b"\x00\xff'\\\n"
        for kind in ("ROW", "COLUMN"):
            t = self.table + kind
            self.cur.execute(f"CREATE {kind} TABLE {t} (id BIGINT PRIMARY KEY, b BLOB)")
            self.cur.executemany(f"INSERT INTO {t} VALUES (?, ?)", [(1, data), (2, bytearray(b"")), (3, None), (4, memoryview(data)[1:3])])
            self.assertEqual(self.rows(f"SELECT b FROM {t} ORDER BY id"), [(data,), (b"",), (None,), (data[1:3],)])
            self.assertEqual(self.cur.description[0][1], ugarit.BINARY)
            self.assertEqual(self.rows(f"SELECT id FROM {t} WHERE b = ?", (data,)), [(1,)])

    def test_cancel(self):
        t = self.table
        self.cur.execute(f"CREATE TABLE {t} (id BIGINT PRIMARY KEY)")
        self.cur.execute(f"INSERT INTO {t} VALUES " + ", ".join(f"({i})" for i in range(300)))
        self.db.commit()
        self.db.cancel()  # Nothing runs.
        timer = threading.Timer(0.3, self.db.cancel)
        start = time.monotonic()
        timer.start()
        with self.assertRaises(ugarit.OperationalError) as caught:
            self.cur.execute(f"SELECT COUNT(*) FROM {t} a WHERE (SELECT COUNT(*) FROM {t} b JOIN {t} c ON b.id < c.id WHERE b.id > a.id) > 5")
        self.assertLess(time.monotonic() - start, 10)
        timer.join()
        self.assertEqual(caught.exception.detail, ugarit.CANCELLED)
        self.db.rollback()
        self.assertEqual(self.rows(f"SELECT COUNT(*) FROM {t}"), [(300,)])
        self.db.close()
        with self.assertRaises(ugarit.InterfaceError):
            self.db.cancel()

    def test_transactions(self):
        self.cur.execute(f"CREATE TABLE {self.table} (id BIGINT PRIMARY KEY)")
        self.db.commit()
        self.cur.execute(f"INSERT INTO {self.table} VALUES (1)")
        with ugarit.connect(**SERVER) as other:
            count = f"SELECT COUNT(*) FROM {self.table}"
            self.assertEqual(other.cursor().execute(count).fetchone(), (0,))
            other.rollback()
            self.db.rollback()
            self.assertEqual(self.rows(count), [(0,)])
            self.cur.execute(f"INSERT INTO {self.table} VALUES (2)")
            self.cur.execute("SAVEPOINT s")
            self.cur.execute(f"INSERT INTO {self.table} VALUES (3)")
            self.cur.execute("ROLLBACK TO SAVEPOINT s")
            self.assertTrue(self.db.in_transaction)
            self.db.commit()
            self.assertEqual(other.cursor().execute(count).fetchone(), (1,))
            other.rollback()
            self.cur.execute(f"INSERT INTO {self.table} VALUES (9)")
            self.cur.execute("PREPARE TRANSACTION 'python one'")
            self.assertFalse(self.db.in_transaction)
            other.cursor().execute("ROLLBACK PREPARED 'python one'")
            self.assertFalse(other.in_transaction)
        other.close()
        with self.assertRaises(ZeroDivisionError):
            with self.db:
                self.cur.execute(f"INSERT INTO {self.table} VALUES (4)")
                raise ZeroDivisionError
        self.db.commit()
        self.db.autocommit = True
        self.cur.execute(f"INSERT INTO {self.table} VALUES (5)")
        self.db.rollback()
        self.assertEqual(self.rows(f"SELECT id FROM {self.table} ORDER BY id"), [(2,), (5,)])

    def test_errors(self):
        with self.assertRaises(ugarit.ProgrammingError) as caught:
            self.cur.execute("SELECT * FROM no_such_table_py")
        self.assertEqual(caught.exception.status, 2)
        self.db.rollback()
        self.cur.execute(f"CREATE TABLE {self.table} (id BIGINT PRIMARY KEY, n BIGINT NOT NULL)")
        self.cur.execute(f"INSERT INTO {self.table} VALUES (1, 1)")
        self.db.commit()
        with self.assertRaises(ugarit.IntegrityError):
            self.cur.execute(f"INSERT INTO {self.table} VALUES (1, 1)")
        self.db.rollback()
        with self.assertRaises(ugarit.InterfaceError):
            ugarit.connect(**{**SERVER, "ca_file": None})
        with self.assertRaises(ugarit.ProgrammingError):
            self.cur.execute(f"DELETE FROM {self.table}").fetchone()
        self.db.close()
        with self.assertRaises(ugarit.InterfaceError):
            self.cur.execute("SELECT 1")
        with self.assertRaises(ugarit.InterfaceError):
            self.db.commit()

    def test_procedure_and_users(self):
        self.cur.execute(f"CREATE TABLE {self.table} (id BIGINT PRIMARY KEY, amount BIGINT)")
        self.cur.execute(f"INSERT INTO {self.table} VALUES (1, 250)")
        self.cur.execute(f"CREATE PROCEDURE p_{self.table} (IN p BIGINT, OUT o TABLE (id BIGINT, amount BIGINT)) LANGUAGE UGARITSCRIPT "
                         f"AS BEGIN o = SELECT id, amount FROM {self.table} WHERE id = :p; END")
        self.cur.callproc(f"p_{self.table}", (1,))
        self.assertEqual(self.cur.fetchmany(5), [(1, 250)])
        self.db.commit()
        self.db.create_user("py_user", "first-password-1")
        self.db.change_password("py_user", "second-password-2")
        ugarit.connect(**{**SERVER, "user": "py_user", "password": "second-password-2"}).close()

    def test_z_wrong_password(self):
        # Last, because the server then delays logins from this address.
        with self.assertRaises(ugarit.OperationalError) as caught:
            ugarit.connect(**{**SERVER, "password": "wrong-password-1"})
        self.assertEqual(caught.exception.status, 6)


if __name__ == "__main__":
    unittest.main(verbosity=2)