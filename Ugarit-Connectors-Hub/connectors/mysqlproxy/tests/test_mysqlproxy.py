#!/usr/bin/env python3
"""ugarit-mysqlproxy with the sample database DBTEST. Start it with tests/with_server.py and the path of the program."""
import random
import socket
import struct
import sys
import threading
import time

from my_client import Client, MySqlError, proxy


def refused(code, *args, **kwargs):
    try:
        Client(*args, **kwargs)
    except MySqlError as e:
        assert e.code == code, e
        return
    raise AssertionError(("should be refused with", code))


def login(port):
    for new_end in (True, False):
        c = Client(port, new_end=new_end, database="sales")
        assert c.version.startswith("8.4") and c.q("SELECT DATABASE(), CONNECTION_ID()") == [("sales", str(c.id))]
        assert c.q("SHOW STATUS LIKE 'Ssl_cipher'")[0][1]
        c.close()
    Client(port, plugin="mysql_native_password").close()
    refused(1049, port, database="nothing")
    refused(1045, port, password="")
    refused(1045, port, password="wrong")
    time.sleep(2)  # The server lets a source wait after a wrong password.


def queries(c):
    assert c.q("USE sales") == 0
    assert c.q("SELECT 7/2, 7 DIV 2, 7 % 4, 1/0, 1 <=> NULL, NOT 1 = 2") == [("3.5", "3", "3", None, "0", "1")]
    assert c.q("SELECT CONCAT('a', 1), CONCAT('a', NULL), LENGTH('ä'), IF(1 > 2, 'x', 'y'), \"it's\", 'a\\nb'") == [("a1", None, "2", "y", "it's", "a\nb")]
    assert c.names()[:3] == ["CONCAT('a', 1)", "CONCAT('a', NULL)", "LENGTH('ä')"]
    assert c.q("SELECT DATE_FORMAT('2026-05-06 07:08:09', '%d.%m.%Y %H:%i'), DATE_ADD('2026-01-31', INTERVAL 1 MONTH), DATEDIFF('2026-03-01', '2026-02-01')") == [("06.05.2026 07:08", "2026-02-28", "28")]
    assert c.q("SELECT p.ID, `Name` AS N FROM `sales`.`products` p WHERE p.id = '1' LIMIT 0, 5") == [("1", "Compact Desk 1")]
    first, second = c.cols
    assert (first["name"], first["org_name"], first["org_table"], first["schema"]) == ("ID", "id", "products", "sales") and first["flags"] & 2 and second["name"] == "N", c.cols
    assert c.q("SELECT YEAR(ordered) AS y, COUNT(*) AS n FROM orders GROUP BY y HAVING n > 10 ORDER BY y DESC") == [("2025", "500"), ("2024", "500")]
    assert c.q("(SELECT id FROM customers ORDER BY id DESC LIMIT 1) UNION (SELECT id FROM orders ORDER BY id LIMIT 2) ORDER BY id") == [("1",), ("2",), ("200",)]
    assert c.q("SELECT COUNT(*) FROM orders WHERE 1 AND id BETWEEN 1 AND 5") == [("5",)]
    assert c.q("SELECT id AS 'Order No', `status` 'my status' FROM orders WHERE id = 1") == [("1", "shipped")] and c.names() == ["Order No", "my status"]
    assert c.all("SELECT 1; SET @a = 2; SELECT @a + 1") == [[("1",)], 0, [("3",)]]
    c.fails("SELECT * FROM nothing", 1146)
    c.fails("SELECT nothing FROM orders", 1054)
    c.fails("SELEC 1", 1064)
    c.fails("SELECT (1", 1064)
    c.fails("SELECT 'a", 1064)
    c.fails("SELECT name FROM products WHERE name REGEXP 'a'", 1235)
    c.fails("SET nothing = 1", 1193)
    c.fails("SET GLOBAL sql_mode = ''", 1227)
    c.fails("KILL 999999", 1094)
    c.q("SET sql_mode = CONCAT(@@sql_mode, ',ANSI_QUOTES')")
    assert c.q('SELECT "id" FROM "customers" WHERE "id" = 1') == [("1",)]
    c.q("SET sql_mode = DEFAULT")


def lists(c):
    assert {r[0] for r in c.q("SHOW DATABASES")} >= {"sales", "hr", "public", "information_schema"}
    tables = dict(c.q("SHOW FULL TABLES FROM sales"))
    assert tables["orders"] == "BASE TABLE" and tables["order_totals"] == "VIEW", tables
    described = {r[0]: r[1:] for r in c.q("DESCRIBE sales.products")}
    assert described["id"][:3] == ("bigint", "NO", "PRI") and described["price"][0] == "decimal(10,2)", described
    assert "REFERENCES `hr`.`employees` (`id`)" in c.q("SHOW CREATE TABLE sales.orders")[0][1]
    assert sorted(c.q("SELECT TABLE_NAME FROM information_schema.TABLES WHERE table_schema = 'SALES' AND table_type = 'VIEW'")) == [("order_totals",), ("revenue",)]
    assert c.q("SHOW VARIABLES LIKE 'lower\\_case\\_table%'") == [("lower_case_table_names", "2")]
    # What MySQL Workbench 26 asks at its start and for its lists
    c.q("SET SESSION explain_json_format_version=2")
    c.q("SET ROLE ALL")
    assert c.q("SHOW STATUS LIKE 'mle_status'") == []
    assert c.q("SELECT LIBRARY_NAME FROM information_schema.LIBRARIES WHERE LIBRARY_SCHEMA = 'sales' AND LIBRARY_NAME like '%'") == []
    assert c.q("SELECT INDEX_NAME FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = 'sales' AND TABLE_NAME = 'orders' AND INDEX_NAME like '%'")[0] == ("PRIMARY",)
    c.fails("SHOW TABLES FROM nothing", 1049)
    c.fails("DESCRIBE nothing", 1146)
    c.fails("SELECT * FROM information_schema.TABLES WHERE nothing = 1", 1235)


def tables(c, other):
    c.q("CREATE DATABASE shop DEFAULT CHARACTER SET utf8mb4")
    c.fails("CREATE DATABASE shop", 1007)
    c.q("USE shop")
    c.q("""CREATE TABLE `Items` (`Id` int unsigned NOT NULL AUTO_INCREMENT, `Name` varchar(20) NOT NULL, price decimal(10,2) DEFAULT '9.50', active tinyint(1) NOT NULL DEFAULT '1',
           kind enum('a','b') DEFAULT 'a', made datetime, day date, raw blob, n int, PRIMARY KEY (`id`), UNIQUE KEY uk (`name`)) ENGINE=InnoDB AUTO_INCREMENT=100 DEFAULT CHARSET=utf8mb4""")
    c.q("CREATE TABLE parts (id int PRIMARY KEY AUTO_INCREMENT, item int, CONSTRAINT f FOREIGN KEY (item) REFERENCES items (id) ON DELETE CASCADE)")
    c.q("CREATE TABLE IF NOT EXISTS items (id int)")
    c.fails("CREATE TABLE items (id int)", 1050)
    assert c.q("INSERT INTO items (name, price, active, made, day, raw, n) VALUES ('one', 1.555, true, '2026-1-2 3:4:5', NOW(), x'00ff', 7/2), ('two', '2', 0, NULL, '2026-01-02', 'abc', '5')") == 2
    first = c.last_id
    assert first >= 100 and c.q("SELECT LAST_INSERT_ID(), ROW_COUNT()")[0][0] == str(first)
    assert c.q("SELECT id, name, price, active, kind, made, raw, n FROM items ORDER BY id") == [
        (str(first), "one", "1.56", "1", "a", "2026-01-02 03:04:05", b"\x00\xff", "4"), (str(first + 1), "two", "2.00", "0", "a", None, b"abc", "5")]
    for sql, code in {"INSERT INTO items (name) VALUES ('one')": 1062, "INSERT INTO items (name) VALUES (NULL)": 1048, "INSERT INTO items (price) VALUES (1)": 1364,
                      "INSERT INTO items (name) VALUES ('a name that is much too long')": 1406, "INSERT INTO items (name, price) VALUES ('x', 'abc')": 1366,
                      "INSERT INTO items (name, made) VALUES ('x', '2026-13-01')": 1292, "INSERT INTO items (name, kind) VALUES ('x', 'z')": 3819, "INSERT INTO items (id, name) VALUES (1)": 1136,
                      "INSERT INTO parts (item) VALUES (1)": 1452, "UPDATE items SET price = 1 LIMIT 1": 1235, "DROP TABLE nothing": 1051, "ALTER TABLE items MODIFY name text": 1235}.items():
        c.fails(sql, code)
    assert c.q("UPDATE items SET price = price * 2, active = 1 - active WHERE name IN ('one') LIMIT 1") == 1
    assert c.q("SELECT price, active FROM items WHERE price = 3.12 AND active = 0") == [("3.12", "0")]
    c.q("ALTER TABLE items ADD COLUMN note varchar(5) DEFAULT 'x', ADD INDEX k (note)")
    # Another session sees the new table at once, also with its old list of tables.
    other.q("USE shop")
    c.q("CREATE TABLE later (id int AUTO_INCREMENT PRIMARY KEY, ok bool)")
    time.sleep(1.1)
    assert other.q("INSERT INTO later (ok) VALUES (1)") == 1 and other.last_id == 1

    # A failed statement does not end a transaction.
    c.q("START TRANSACTION")
    assert c.status & 1 and c.q("DELETE FROM items WHERE name = 'two'") == 1
    c.fails("SELECT * FROM nothing", 1146)
    c.fails("INSERT INTO items (name) VALUES ('one')", 1062)
    c.q("SAVEPOINT a")
    c.q("DELETE FROM items")
    c.fails("ROLLBACK TO b", 1305)
    c.q("ROLLBACK TO SAVEPOINT a")
    assert c.q("SELECT COUNT(*) FROM items") == [("1",)] and other.q("SELECT COUNT(*) FROM items") == [("2",)]
    c.q("ROLLBACK")
    assert not c.status & 1 and c.q("SELECT COUNT(*) FROM items") == [("2",)]
    c.q("START TRANSACTION")
    c.q("DELETE FROM items")
    c.q("PREPARE TRANSACTION 'my one'")
    assert not c.status & 1
    other.q("ROLLBACK PREPARED 'my one'")
    c.q("SET autocommit = 0")
    c.q("DELETE FROM items")
    c.q("ROLLBACK")
    c.q("DELETE FROM items WHERE name = 'two'")
    c.q("SET autocommit = 1")
    assert other.q("SELECT COUNT(*) FROM items") == [("1",)]

    # Two sessions take numbers at the same time.
    ids = []

    def insert(x):
        for _ in range(25):
            x.q("INSERT INTO later (ok) VALUES (0), (1)")
            ids.append(x.last_id)
    threads = [threading.Thread(target=insert, args=(x,)) for x in (c, other)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(set(ids)) == 50 and c.q("SELECT COUNT(*), COUNT(DISTINCT id) FROM later") == [("101", "101")]


def prepared(c):
    c.q("CREATE TABLE p (id int AUTO_INCREMENT PRIMARY KEY, n bigint, d double, s text, t datetime, b blob, m decimal(12,3), ok bool)")
    id_, params, cols = c.prepare("INSERT INTO p (n, d, s, t, b, m, ok) VALUES (?, ?, ?, ?, ?, ?, ?)")
    assert params == 7 and not cols
    assert c.execute(id_, (-5, -1.25, "ä'\\\"?", "2026-01-02 03:04:05.000060", b"\0\xff'", "-1.5", 1)) == 1
    assert c.execute(id_, (None,) * 7) == 1 and c.last_id == 2
    id_, params, cols = c.prepare("SELECT n, d, s, b, m, ok FROM p WHERE id = ? OR n = ? ORDER BY id LIMIT ?")
    assert params == 3 and [x["name"] for x in cols] == ["n", "d", "s", "b", "m", "ok"]
    assert c.execute(id_, (2, -5, 5)) == [(-5, -1.25, "ä'\\\"?", b"\0\xff'", "-1.500", 1), (None,) * 6]
    c.command(0x18, struct.pack("<IH", id_, 0) + b"1")
    assert c.execute(id_, (9, 9, 5)) != []  # the long value 1 in place of the first 9
    c.command(0x19, struct.pack("<I", id_))
    try:
        c.execute(id_)
        raise AssertionError("closed")
    except MySqlError as e:
        assert e.code == 1243


def kill(port, c):
    slow = Client(port)
    result = []

    def run():
        try:
            result.append(slow.q("SELECT COUNT(*) FROM sales.orders a, sales.orders b, sales.orders c WHERE a.id + b.id + c.id = 7"))
        except MySqlError as e:
            result.append(e.code)
    t = threading.Thread(target=run)
    t.start()
    time.sleep(0.7)
    c.q(f"KILL QUERY {slow.id}")
    t.join(20)
    assert result == [1317] and slow.q("SELECT 1") == [("1",)]
    c.q(f"KILL {slow.id}")
    try:
        slow.q("SELECT 1")
        raise AssertionError("killed")
    except OSError:
        pass


def random_input(port):
    """Broken packets and statements must end in an error or a closed connection, never in the end of the adapter."""
    seed = random.randrange(1 << 30)
    print("random input, seed", seed)
    r = random.Random(seed)
    for _ in range(60):  # before the login
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.recv(200)
            body = r.randbytes(r.choice((0, 1, 32, 40, 200)))
            try:
                s.sendall(len(body).to_bytes(3, "little") + b"\1" + body + r.randbytes(r.randrange(20)))
            except OSError:
                pass
    good = ["SELECT a.id, 'x' AS b FROM sales.orders a JOIN sales.customers c USING (id) WHERE a.id IN (1, '2') AND NOT a.id BETWEEN 3 AND 4 GROUP BY a.id HAVING b > 1 ORDER BY b LIMIT 1, 2",
            "INSERT INTO nowhere (a, `b`) VALUES (1, DEFAULT), (?, x'00') ON DUPLICATE KEY UPDATE a = 1", "UPDATE sales.nothing o SET o.id = 1 + 2, b = NULL WHERE a <=> 1 LIMIT 3",
            "CREATE TABLE nowhere.x (id int(3) unsigned AUTO_INCREMENT, b enum('a','b') DEFAULT 'a', KEY (id), FOREIGN KEY (b) REFERENCES y (z) ON DELETE SET NULL) ENGINE=x",
            "SELECT DATE_ADD(NOW(), INTERVAL -1 DAY) + INTERVAL 1 HOUR, CAST('1' AS DECIMAL(5,2)), 7 DIV 2, IF(1, 2, 3), EXTRACT(YEAR FROM '2026-01-01')", "SHOW FULL COLUMNS FROM orders FROM sales LIKE 'a%'",
            "ALTER TABLE nowhere.x ADD COLUMN (a int, b text), DROP INDEX c, ADD CONSTRAINT q UNIQUE (a)", "(SELECT 1) UNION (SELECT 2) ORDER BY 1", "SELECT TABLE_NAME FROM information_schema.TABLES WHERE LEFT(TABLE_NAME, 1) = 'x'",
            "SET @a = 1, SESSION sql_mode = 'ANSI'", "EXPLAIN FORMAT=JSON SELECT CASE WHEN 1 THEN 2 END", "SHOW CREATE TABLE sales.orders"]
    c, count = Client(port, multi=False), 0
    end = time.time() + 12
    while time.time() < end:
        words = r.choice(good).split(" ")
        for _ in range(r.randrange(1, 4)):
            k = r.randrange(len(words))
            what = r.randrange(5)
            if what == 0:
                del words[k]
            elif what == 1:
                words.insert(k, r.choice(r.choice(good).split(" ")))
            elif what == 2:
                words[k] = words[k][:r.randrange(len(words[k]) + 1)]
            elif what == 3:
                words.insert(k, r.choice(("(", ")", "'", "`", ",", ".", "/*", "@", "0x", "\0", "-", "?", "AS", "NOT", "\xff")))
            else:
                words = words[:k + 1]
            words = words or ["x"]
        sql = " ".join(words)
        count += 1
        try:
            c.q(sql)
        except MySqlError as e:
            assert e.code != 1053, (sql, e)
        except OSError as e:
            raise AssertionError(("the connection ended after", sql)) from e
        if count % 7 == 0:
            try:
                id_, n, _ = c.prepare(sql)
                c.execute(id_, [1] * n)
                c.command(0x19, struct.pack("<I", id_))
            except MySqlError:
                pass
        if count % 50 == 0:
            c.command(r.choice((4, 9, 0x18, 0x19, 0x1C, 0x55, 0x17)), r.randbytes(r.randrange(12)))
            c.sock.close()
            c = Client(port, multi=False)
    c.close()
    for deep in ("SELECT " + "(" * 100000 + "1" + ")" * 100000, "SELECT " + "1" + " + 1" * 2000, "SELECT " + "IF(1," * 5000):
        c = Client(port)
        try:
            c.q(deep)
        except MySqlError:
            pass
        assert c.q("SELECT 1") == [("1",)]
        c.close()
    print(count, "random statements")


program = sys.argv[1]
with proxy(program, "--max-connections", "6") as port:
    login(port)
    client, second = Client(port), Client(port)
    for test in (lambda: queries(client), lambda: lists(client), lambda: tables(client, second), lambda: prepared(client), lambda: kill(port, client)):
        test()
    clients = [Client(port) for _ in range(4)]
    refused(1040, port)
    for x in clients:
        x.close()
    time.sleep(0.6)
    random_input(port)
    big = "x" * 900_000
    assert client.q(f"SELECT CHAR_LENGTH('{big}')") == [("900000",)]
    client.fails(f"SELECT '{big}{big}'", 1153)
    for table in ("parts", "items", "later", "p"):
        client.q(f"DROP TABLE shop.{table}")
    client.q("DROP DATABASE shop")
with proxy(program, "--listen", "0.0.0.0") as port:  # Without TLS only on this computer
    refused(3159, port, tls=False)
    Client(port).close()
print("MySQL adapter test passed")
