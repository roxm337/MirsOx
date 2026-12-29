"""Move an installation with real data from the demo profile to the production profile."""

import json
import socket

from verify import PROJECT, eventually
from verify_production import APP, HOST, docker, issue, main


def before(server):
    """Someone protects a real application with the edited demo files."""
    file = server.root / "demo/sites.toml"
    text = file.read_text().replace("shop.test", HOST)
    text = text.replace('service = "catalog"', 'service = "shop-app"')
    file.write_text(text.replace('service = "forum"', 'service = "shop-app"'))
    override = {
        "services": {"gateway": {"networks": {"own": {}}}},
        "networks": {"own": {"external": True, "name": APP}},
    }
    (server.root / "compose.override.yaml").write_text(json.dumps(override))
    (server.root / ".env").write_text(
        "# Mine\nWAF_CONSOLE_HOSTS=waf.example.internal\n"
    )
    server.run("./demo/init.sh")
    server.compose("up", "-d", "--no-build", "--wait")
    server.tls = server.port("gateway", 8443)
    token = (server.root / ".runtime/admin_token").read_text().strip()
    state = server.api("sites/shop", token)
    policy = state["policy"]
    policy["rules"] = [{"id": "kept", "action": "block", "path": "/private"}]
    policy["quotas"]["pages"] = {"requests": 777, "seconds": 60}
    change = {"expected_revision": state["revision"], "policy": policy}
    revision = server.api("sites/shop", token, "PUT", change)["revision"]
    server.owner()
    ban = {"address": "192.0.2.9", "seconds": 3000}
    server.api("sites/shop/bans", token, "POST", ban, 204)
    eventually(lambda: server.visit("/private")[0] == 403)
    eventually(lambda: server.api("sites/shop/events?q=", token)["events"])
    return token, revision


def adopt(server, shared, revision):
    assert "--adopt" in server.mirsox("init", expect=1)
    output = server.mirsox("init", "--adopt")
    assert "Copied compose.override.yaml" in output, output
    settings = (server.root / ".env").read_text()
    assert "# Mine" in settings and "WAF_CONSOLE_HOSTS=waf.example.internal" in settings
    # Nothing has changed for visitors yet.
    assert server.visit()[0] == 200
    with socket.create_server(("127.0.0.1", 0)) as busy:
        taken = {"WAF_LISTEN_HTTPS": f"127.0.0.1:{busy.getsockname()[1]}"}
        output = server.mirsox("up", env=taken, expect=1)
        assert "Another program already uses port" in output, output
    assert server.visit()[0] == 200
    cert, key = issue(server.files, "real", HOST)
    server.mirsox("certificate", "shop", "--cert", str(cert), "--key", str(key))
    output = server.mirsox("up")
    assert f"https://{HOST} answers 200" in output, output
    server.tls = server.port("gateway", 8443)
    services = set(server.compose("ps", "-a", "--services").split())
    assert not services & {"catalog", "forum"}, services
    networks = docker("network", "ls", "--format", "{{.Name}}").split()
    assert not {f"{PROJECT}_catalog", f"{PROJECT}_forum"} & set(networks)
    assert server.api("login") == {"shared": False}
    server.api("session", shared, expect=401)
    token = server.sign_in()
    state = server.api("sites/shop", token)
    assert state["revision"] == revision and state["active_bans"] == 1, state
    assert state["policy"]["quotas"]["pages"]["requests"] == 777
    assert server.visit("/private")[0] == 403
    events = server.api("sites/shop/events?q=", token)["events"]
    assert len(events) > 1 and server.visit(host="community.test")[0] == 200
    print("An installation moves to production with all its data", flush=True)


def way_back(server, revision):
    """Until the operator is sure, removing one line returns to the former profile."""
    file = server.root / ".env"
    lines = file.read_text().splitlines()
    kept = [n for n in lines if not n.startswith(("COMPOSE_FILE=", "WAF_SHARED"))]
    file.write_text("\n".join(kept) + "\n")
    server.run("./demo/init.sh")
    services = ("bootstrap", "agent", "control", "collector", "gateway")
    up = ("up", "-d", "--no-build", "--wait", "--force-recreate", *services)
    server.compose(*up)
    server.tls = server.port("gateway", 8443)
    assert server.visit()[0] == 200
    token = (server.root / ".runtime/admin_token").read_text().strip()
    assert server.api("sites/shop", token)["revision"] == revision
    print("The former profile still runs with the same data", flush=True)


def run(server):
    token, revision = before(server)
    adopt(server, token, revision)
    way_back(server, revision)


if __name__ == "__main__":
    main(run)
