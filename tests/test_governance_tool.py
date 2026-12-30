#!/usr/bin/env python3
"""ugarit-admin governance with DBTEST, on a stopped database and over the network."""

import json
import sys
import tempfile
import time
from datetime import date
from pathlib import Path

from test_audit_server import ADMIN, Server
from test_d6_sdk_cli_e2e import run_cmd

SETUP = """-- Who owns the customers; a comment with a semicolon
CREATE DATA DOMAIN customer_data OWNER dbtest_reader PURPOSE 'Orders; and the support of "customers"' REQUIRE (KEY, QUALITY 95);
/* Two rules;
   one refuses */
CREATE QUALITY RULE has_email ON sales.customers
    CHECK (email IS NOT NULL AND email <> ';') AT LEAST 95 PERCENT EVERY '1 day';
CREATE QUALITY RULE known_city ON sales.customers CHECK (city <> '') ON FAILURE REFUSE EVERY '1 day';
ALTER TABLE sales.customers SET DATA DOMAIN customer_data;
ALTER DATA DOMAIN customer_data GUARD (REQUIREMENTS, DROP, WHERE)
"""


# A server checks a rule with EVERY by itself, at a time that the test does not know.
EVERY = " EVERY '1 day'"


def scenario(govern, root):
    def fails(code, *words, options):
        result = govern(*options, check=False)
        assert result.returncode == code, (options, result.returncode, result.stdout, result.stderr)
        for word in words:
            assert word in result.stdout + result.stderr, (word, result.stdout, result.stderr)

    setup, copy = root / "setup.sql", root / "copy.sql"
    setup.write_text(SETUP.replace(EVERY, ""), encoding="utf-8")
    assert "No data domain" in govern("report").stdout
    assert json.loads(govern("report", "--json").stdout) == {"domains": []}
    fails(1, "No data domain", options=("check",))

    # A dry run shows the changes and makes none.
    dry = govern("apply", str(setup), "--dry-run").stdout
    assert dry.count("\n+ ") + dry.startswith("+ ") == 5 and "nothing was changed" in dry, dry
    assert "No data domain" in govern("report").stdout
    assert "APPLY OK" in govern("apply", str(setup)).stdout
    fails(1, "line 2", "already exists", "Nothing was changed", options=("apply", str(setup)))

    # The levels, and the exit code for a pipeline
    fails(1, "FAILED\tcustomer_data", "level 3 is needed", "a user with the role", options=("check",))
    report = json.loads(govern("report", "--json").stdout)["domains"][0]
    assert report["name"] == "customer_data" and report["level"] == 0 and report["next_level"] == "Known", report
    assert {line["principle"]: line["status"] for line in report["requirements"]} == {"Ownership": "MISSING", "Integrity": "OK", "Quality": "MISSING"}, report
    govern.sql("GRANT dbtest_reader TO operator")
    fails(1, "level 2", options=("check", "--domain", "customer_data"))
    rules = [rule.strip() + ";" for rule in SETUP.split(";\n") if EVERY in rule]
    copy.write_text("\n".join(rule[rule.index("CREATE QUALITY"):].replace("CREATE", "CREATE OR REPLACE", 1) for rule in rules), encoding="utf-8")
    assert len(rules) == 2 and "APPLY OK" in govern("apply", str(copy)).stdout
    assert "level 5 (Guarded)" in govern("check", "--min-level", "5", "--run-quality").stdout
    assert "OK" in govern("check").stdout
    fails(1, "Unknown data domain other", options=("check", "--domain", "other"))
    assert "level 5" in govern("report").stdout

    # An export brings the same definitions back, and a second time there is nothing to do.
    govern("export", "--out", str(copy))
    assert govern("export").stdout.replace("\r\n", "\n") == copy.read_text(encoding="utf-8")
    assert "No changes" in govern("apply", str(copy)).stdout
    assert "level 5" in govern("check", "--min-level", "5").stdout  # The results are still there.
    copy.write_text(copy.read_text(encoding="utf-8").replace("95 PERCENT", "96 PERCENT"), encoding="utf-8")
    changed = govern("apply", str(copy)).stdout
    assert "\n+ " in changed and "AT LEAST 96 PERCENT" in changed, changed
    assert "level 5" in govern("check", "--min-level", "5").stdout

    # All or nothing, and only statements of this framework
    copy.write_text("ALTER DATA DOMAIN customer_data PURPOSE 'x';\n\nALTER DATA DOMAIN nothing REQUIRE NONE;", encoding="utf-8")
    fails(1, "line 3", options=("apply", str(copy)))
    assert "'x'" not in govern("export").stdout
    for wrong in ("DROP TABLE sales.customers", "COMMIT", "CHECK QUALITY", "DROP SOMETHING", "CREATE DATA DOMAIN d OWNER 'open"):
        copy.write_text(f"ALTER DATA DOMAIN customer_data PURPOSE 'x';\n{wrong};", encoding="utf-8")
        fails(1, "line 2", options=("apply", str(copy)))
    fails(1, "cannot read", options=("apply", str(root / "no.sql")))
    for wrong in (("apply",), ("report", "--dry-run"), ("check", "--min-level", "6"), ("check", "--json"), ("report", "file"), ("other",)):
        fails(2, "Usage", options=wrong)


class Tool:
    def __init__(self, command, sql):
        self.command, self.sql = command, sql

    def __call__(self, action, *options, check=True):
        return run_cmd([*self.command[:2], action, *self.command[2:], *options], stdin_text=ADMIN + "\n", check=check)


def components(programs, root):
    """Versions and unused objects are answers for scripts too."""
    def call(*options):
        result = run_cmd([programs[0], "components", *options], check=False)
        return result.returncode, result.stdout + result.stderr

    code, text = call()
    assert code == 0 and "OpenSSL\t" in text and "UNCHECKED" in text, text
    known = root / "problems.json"
    problem = {"id": "T-1", "component": "OpenSSL", "fixed": "99.0", "severity": "high", "summary": "for the \"test\""}
    known.write_text(json.dumps({"updated": date.today().isoformat(), "problems": [problem]}), encoding="utf-8")
    code, text = call("--security-list", str(known))
    assert code == 1 and "OPEN\tT-1\thigh\tfixed in 99.0" in text, text
    code, text = call("--security-list", str(known), "--json")
    line = [one for one in json.loads(text)["components"] if one["name"] == "OpenSSL"]
    assert code == 1 and len(line) == 1 and line[0]["status"] == "OPEN" and line[0]["summary"] == problem["summary"], text
    code, text = call("--security-list", str(known), "--accept", "T-1")
    assert code == 0 and "ACCEPTED" in text, text
    code, text = call("--security-list", str(root / "none.json"))
    assert code == 1 and "cannot be read" in text, text
    assert call("--wrong")[0] == 2


def unused(command):
    def call(*options, check=True):
        return run_cmd([command[0], "unused", *command[2:], *options], stdin_text=ADMIN + "\n", check=check)

    assert "Nothing was unused for 90 days" in call().stdout
    names = [(one["type"], one["name"], one["table"]) for one in json.loads(call("--days", "0", "--json").stdout)["objects"]]
    assert ("INDEX", "customers_country", "sales.customers") in names and not any(name == "sales.customers" for _, name, _ in names), names
    assert "INDEX\tcustomers_country on sales.customers\t" in call("--days", "0").stdout
    for wrong in (("--days", "-1"), ("--min-level", "2"), ("file",)):
        assert call(*wrong, check=False).returncode == 2, wrong


def create(programs, root, name="dbtest"):
    run_cmd([programs[0], "create-dbtest", "--data-dir", str(root / name), "--admin-user", "operator", "--admin-password-stdin", "--keystore-mode", "file0600"], stdin_text=ADMIN + "\n")


def stopped(programs, root):
    create(programs, root)

    def tool(name):
        def sql(statement):
            with Server(programs, root, name, fresh=False) as server:
                server.run(statement)

        return Tool([programs[0], "governance", "--data-dir", str(root / name), "--admin-user", "operator", "--admin-password-stdin", "--keystore-mode", "file0600"], sql)

    govern = tool("dbtest")
    with Server(programs, root, "dbtest", fresh=False):
        time.sleep(2)  # It begins to watch the objects.
    unused(govern.command)
    scenario(govern, root)

    # Another DBTEST gets the same definitions, and reaches the same level by its own results.
    govern("export", "--out", str(root / "all.sql"))
    create(programs, root, "other")
    other = tool("other")
    other.sql("GRANT dbtest_reader TO operator")
    assert "APPLY OK" in other("apply", str(root / "all.sql")).stdout
    assert other("export").stdout == govern("export").stdout
    assert other("check", "--min-level", "4", check=False).returncode == 1
    assert "level 5" in other("check", "--min-level", "5", "--run-quality").stdout

    # A backup has all of it.
    run_cmd([programs[0], "backup", "create-key", "--out", str(root / "backup.key")])
    run_cmd([programs[0], "backup", "create", "--data-dir", str(root / "dbtest"), "--backup-dir", str(root / "backup"), "--kek-file", str(root / "backup.key"), "--kek-id", "k", "--keystore-mode", "file0600"])
    run_cmd([programs[0], "backup", "restore", "--backup-dir", str(root / "backup"), "--data-dir", str(root / "restored"), "--kek-file", str(root / "backup.key"), "--keystore-mode", "file0600"])
    restored = tool("restored")
    assert restored("export").stdout == govern("export").stdout
    assert "level 5" in restored("check", "--min-level", "5").stdout


def server(programs, root):
    components(programs, root)
    create(programs, root)
    with Server(programs, root, "dbtest", fresh=False) as running:
        scenario(Tool([programs[0], "governance", "--port", str(running.port), "--ca", str(running.ca), "--user", "operator", "--password-stdin"], running.run), root)
        # An owner without administrator rights sees the report too.
        running.run("reader password 1", options=("--create-user", "reader"))
        running.run("GRANT dbtest_reader TO reader")
        report = run_cmd([programs[0], "governance", "report", "--port", str(running.port), "--ca", str(running.ca), "--user", "reader", "--password-stdin"], stdin_text="reader password 1\n")
        assert "customer_data: level" in report.stdout, report.stdout


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        {"stopped": stopped, "server": server}[sys.argv[1]](sys.argv[2:5], Path(folder))
    print("governance tool", sys.argv[1], "PASSED")
