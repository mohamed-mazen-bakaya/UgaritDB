#!/usr/bin/env python3
"""The Python driver and a cluster whose main server stops. Start it with tests/with_cluster.py."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ugarit  # noqa: E402

SERVERS = os.environ["UGARIT_TEST_CLUSTER"].split(",")


def connect(target=None, host=SERVERS):
    return ugarit.connect(host, user=os.environ["UGARIT_TEST_USER"], password=os.environ["UGARIT_TEST_PASSWORD"],
                          ca_file=os.environ["UGARIT_TEST_CA"], autocommit=True, target=target)


def value(db, sql):
    return db.cursor().execute(sql).fetchone()[0]


def refused(db, sql):
    try:
        db.cursor().execute(sql)
    except ugarit.OperationalError as error:
        return error.status
    raise AssertionError(f"{sql} worked")


main, standby = connect(), connect("standby")
assert main.server != standby.server and value(main, "SHOW server_role") == "main", (main.server, standby.server)
main.cursor().execute("CREATE TABLE py_cluster (id BIGINT PRIMARY KEY)")
main.cursor().execute("INSERT INTO py_cluster VALUES (1)")
assert value(standby, "SELECT COUNT(*) FROM sales.orders") == 1000
assert refused(standby, "INSERT INTO py_cluster VALUES (2)") == 14 and not standby.closed
# New connections spread over all servers.
assert len({connect("any").server for _ in range(40)}) == 3
assert connect("prefer-standby").server != main.server
alone = f"{main.server[0]}:{main.server[1]}"
assert connect("prefer-standby", alone).server == main.server
try:
    connect("standby", alone)
    raise AssertionError("the main server is no standby")
except ugarit.Error as error:
    assert error.status == 2, error

print("KILL", flush=True)
assert sys.stdin.readline() == "KILLED\n"
refused(main, "INSERT INTO py_cluster VALUES (3)")
assert main.closed
before, main = main.server, connect()
assert main.server != before
main.cursor().execute("INSERT INTO py_cluster VALUES (4)")
assert value(main, "SELECT SUM(id) FROM py_cluster") == 5
print("Python cluster test passed")
