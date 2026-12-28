#!/usr/bin/env python3
"""MySQL clients and a cluster whose main server stops. Start it with tests/with_cluster.py and the path of ugarit-mysqlproxy."""
import os
import sys

from my_client import Client, MySqlError, proxy

hosts = dict(port="1", host=os.environ["UGARIT_TEST_CLUSTER"])
with proxy(sys.argv[1], **hosts) as main_port, proxy(sys.argv[1], "--target", "standby", **hosts) as standby_port:
    main, standby = Client(main_port), Client(standby_port)
    assert main.q("SELECT @@read_only") == [("0",)] and standby.q("SELECT @@read_only") == [("1",)]
    main.q("CREATE TABLE my_cluster (id int AUTO_INCREMENT PRIMARY KEY)")
    assert main.q("INSERT INTO my_cluster VALUES (NULL)") == 1
    assert standby.q("SELECT COUNT(*) FROM sales.orders") == [("1000",)]
    standby.fails("INSERT INTO sales.languages SELECT * FROM sales.languages", 1290)

    print("KILL", flush=True)
    assert sys.stdin.readline() == "KILLED\n"
    # The client loses its connection, as with a MySQL server that stops, and opens a new one.
    try:
        main.q("INSERT INTO my_cluster VALUES (NULL)")
        raise AssertionError("the main server is gone")
    except MySqlError as e:
        assert e.code == 1053, e
    except OSError:
        pass
    main = Client(main_port)
    assert main.q("SELECT @@read_only") == [("0",)]
    main.q("INSERT INTO my_cluster VALUES (NULL)")
    assert main.last_id > 1 and main.q("SELECT COUNT(*) FROM my_cluster") == [("2",)]
print("MySQL cluster test passed")
