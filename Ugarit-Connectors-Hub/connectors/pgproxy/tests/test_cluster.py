#!/usr/bin/env python3
"""PostgreSQL clients and a cluster whose main server stops. Start it with tests/with_cluster.py and the path of ugarit-pgproxy."""
import contextlib
import os
import subprocess
import sys

from test_k1_pgproxy_e2e import pg_connect, pg_simple_query, settings

USER, PASSWORD = os.environ["UGARIT_TEST_USER"], os.environ["UGARIT_TEST_PASSWORD"]


@contextlib.contextmanager
def proxy(*options):
    process = subprocess.Popen([sys.argv[1], "--port", "0", "--upstream-port", "1", "--upstream-host", os.environ["UGARIT_TEST_CLUSTER"],
                                "--ca", os.environ["UGARIT_TEST_CA"], "--exit-on-stdin-eof", *options], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        yield int(process.stdout.readline().split()[1])
    finally:
        process.kill()
        process.wait()


def rows(s, sql):
    _, found, error = pg_simple_query(s, sql)
    assert error is None, (sql, error)
    return found


def role(s):
    """The three ways in which clients ask for it"""
    shown = rows(s, "SHOW transaction_read_only")[0][0]
    assert rows(s, "SELECT pg_catalog.pg_is_in_recovery()")[0][0] in (("t", "1") if shown == "on" else ("f", "0"))
    assert rows(s, "SELECT current_setting('in_hot_standby')") == [[shown]]
    return shown


with proxy() as main_port, proxy("--target", "standby") as standby_port:
    main, standby = pg_connect(main_port, USER, PASSWORD), pg_connect(standby_port, USER, PASSWORD)
    # target_session_attrs of libpq and targetServerType of the Java driver use these.
    assert settings[main]["in_hot_standby"] == "off" and settings[standby]["in_hot_standby"] == "on"
    assert role(main) == "off" and role(standby) == "on"
    rows(main, "CREATE TABLE pg_cluster (id BIGINT PRIMARY KEY)")
    rows(main, "INSERT INTO pg_cluster VALUES (1)")
    assert rows(standby, "SELECT COUNT(*) FROM sales.orders") == [["1000"]]
    error = pg_simple_query(standby, "INSERT INTO pg_cluster VALUES (2)")[2]
    assert "C25006" in error and "SERROR" in error, error
    assert role(standby) == "on"

    print("KILL", flush=True)
    assert sys.stdin.readline() == "KILLED\n"
    # The client loses its connection, as with a PostgreSQL server that stops, and opens a new one.
    try:
        pg_simple_query(main, "INSERT INTO pg_cluster VALUES (3)")
        raise AssertionError("the main server is gone")
    except (RuntimeError, OSError):
        pass
    main = pg_connect(main_port, USER, PASSWORD)
    assert settings[main]["in_hot_standby"] == "off"
    rows(main, "INSERT INTO pg_cluster VALUES (4)")
    assert rows(main, "SELECT SUM(id) FROM pg_cluster") == [["5"]]
print("PostgreSQL cluster test passed")
