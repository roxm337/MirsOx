"""Changes to a production installation that fail, are rolled back or need a backup."""

import signal
import subprocess
import sys
import time

from verify import eventually
from verify_production import APP, docker, install, main


def failures(server):
    """A change that cannot work is refused, or undone if only the start shows it."""
    sites, own = (server.root / "config" / n for n in ("sites.toml", "compose.yaml"))
    good, normal = sites.read_text(), own.read_text()
    started = server.compose("ps", "-q", "gateway")
    sites.write_text(good.replace("shop-app", "missing-app"))
    assert "FAIL    No connection" in server.mirsox("up", expect=1)
    sites.write_text(good.replace('path = "/"', 'path = "/;"'))
    assert "Invalid or duplicate route" in server.mirsox("up", expect=1)
    assert server.compose("ps", "-q", "gateway") == started
    # Settings that undo the isolation of a service never start.
    own.write_text(
        normal.replace("  gateway:\n", "  agent: {pid: host}\n  gateway:\n", 1)
    )
    assert "agent" in server.mirsox("up", expect=1)
    assert server.compose("ps", "-q", "gateway") == started
    own.write_text(normal)
    sites.write_text(good + "# A comment changes the generation\n")
    own.write_text(
        normal.replace(
            "  gateway:\n",
            "  gateway:\n    healthcheck: {test: [CMD, 'false'], retries: 1,"
            " interval: 1s, start_period: 1s}\n",
        )
    )
    output = server.mirsox("up", expect=1)
    assert "the former one runs again" in output, output
    assert (sites.read_text(), own.read_text()) == (good, normal)
    assert "comment changes" in (sites.parent / "sites.toml.refused").read_text()
    server.tls = server.port("gateway", 8443)
    assert server.visit()[0] == 200
    print("A change that does not work never replaces one that does", flush=True)


def interrupted(server):
    """The connection to the server drops while the services restart."""
    sites = server.root / "config/sites.toml"
    good = sites.read_text()
    sites.write_text(good + "# Interrupted\n")
    process = subprocess.Popen(
        [sys.executable, "-u", "mirsox", "up"],
        cwd=server.root,
        env=server.env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )
    while "Validated" not in process.stdout.readline():
        assert process.poll() is None
    time.sleep(2)
    process.send_signal(signal.SIGHUP)
    output = process.communicate(timeout=60)[0]
    assert process.returncode == 1 and "Your sites can be offline" in output, output
    output = server.mirsox("rollback")
    assert "The configuration that worked runs again" in output, output
    assert sites.read_text() == good
    refused = sites.with_name("sites.toml.refused").read_text()
    assert refused.endswith("# Interrupted\n")
    server.tls = server.port("gateway", 8443)
    assert server.visit()[0] == 200
    print("An interrupted change can be dropped with one command", flush=True)


def application_down(server):
    """The way back does not need a working application."""
    sites = server.root / "config/sites.toml"
    good = sites.read_text()
    sites.write_text(good + "# Not needed\n")
    server.mirsox("up")
    # Its name still exists, but nothing listens. nginx needs the name to start.
    docker("rm", "-f", APP)
    options = ("--name", APP, "--network", APP, "--network-alias", "shop-app")
    docker("run", "-d", *options, server.gateway, "sleep", "600")
    output = server.mirsox("rollback")
    assert "until the application works again" in output, output
    assert sites.read_text() == good
    docker("rm", "-f", APP)
    docker("run", "-d", *options, server.agent, "origin", "catalog")
    server.compose("restart", "-t", "2", "gateway")
    server.tls = server.port("gateway", 8443)
    eventually(lambda: server.visit()[0] == 200)
    print("A rollback works while the application is down", flush=True)


def earlier(server, token):
    """Roll back over a renamed route that a rule depends on."""
    sites = server.root / "config/sites.toml"
    text = sites.read_text().replace(
        '{ id = "pages"', '{ id = "login", path = "/login" }, { id = "pages"'
    )
    login = "login = { requests = 50, seconds = 60 }\n"
    sites.write_text(text + login)
    assert "login added" in server.mirsox("up")
    state = server.api("sites/shop", token)
    policy = state["policy"]
    policy["rules"] = [{"id": "closed", "action": "block", "route": "login"}]
    change = {"expected_revision": state["revision"], "policy": policy}
    server.api("sites/shop", token, "PUT", change)
    server.tls = server.port("gateway", 8443)
    eventually(lambda: server.visit("/login")[0] == 403)
    renamed = text.replace('id = "login",', 'id = "signin", renamed_from = "login",')
    sites.write_text(renamed + login.replace("login", "signin"))
    assert "login renamed to signin" in server.mirsox("up")
    before = server.api("sites/shop", token)
    assert before["policy"]["rules"][0]["route"] == "signin"
    output = server.mirsox("rollback")
    assert "Restored from revision" in output, output
    assert sites.read_text() == text + login
    after = server.api("sites/shop", token)
    assert after["revision"] > before["revision"]
    assert after["policy"]["rules"][0]["route"] == "login"
    server.tls = server.port("gateway", 8443)
    eventually(lambda: server.visit("/login")[0] == 403)
    assert server.visit()[0] == 200
    audit = [row["detail"] for row in server.api("sites/shop/audit", token)]
    assert any("Restored from revision" in detail for detail in audit), audit
    server.mirsox("rollback")
    state = server.api("sites/shop", token)
    assert state["policy"]["rules"][0]["route"] == "signin"
    print("Rollback works across a renamed route and keeps its rule", flush=True)


def lost(server):
    """The whole database is gone. The backup of this profile brings it back."""
    server.mirsox("backup", ".runtime/saved")
    server.compose("down", "-v", "-t", "2")
    server.mirsox("restore", ".runtime/saved")
    server.mirsox("up")
    token = server.sign_in()
    state = server.api("sites/shop", token)
    assert state["policy"]["rules"][0]["id"] == "closed"
    server.tls = server.port("gateway", 8443)
    assert server.visit()[0] == 200
    print("A backup restores accounts and policies", flush=True)


def run(server):
    install(server)
    failures(server)
    interrupted(server)
    application_down(server)
    earlier(server, server.owner())
    lost(server)


if __name__ == "__main__":
    main(run)
