"""Move a real MirsOx v0.1.2 installation to a release archive, and go back."""

import json
import os
import re
import subprocess
import tarfile
from pathlib import Path

from verify import ROOT, eventually
from verify_adoption import before
from verify_production import HOST, docker, issue, main
from verify_update import STORE, Releases, running

SOURCE = "https://github.com/roxm337/MirsOx"
TAG, COMMIT = "v0.1.2", "bf9dc698bc3097d21d59980287251cf3beffe717"


def former(server, folder):
    """Clone and build the version, as its users did."""
    server.root = folder / "former"
    clone = ["git", "clone", "-q", "--depth", "1", "--branch", TAG, SOURCE]
    subprocess.run([*clone, server.root], check=True, capture_output=True)
    assert server.run("git", "rev-parse", "HEAD").strip() == COMMIT
    # Its image has the same name as the one under test.
    file = server.root / "compose.yaml"
    text = file.read_text()
    assert "mirsox-agent:dev" in text
    file.write_text(text.replace("mirsox-agent:dev", f"mirsox-agent:{TAG}"))
    server.run("docker", "compose", "build", "-q", "agent")
    server.enroll = ("create", "alice", "shop:operator", "community:operator")
    print(f"Built MirsOx {TAG} from {COMMIT[:7]}", flush=True)


def candidate(folder):
    """The archive in MIRSOX_ARCHIVE, or one of the present files and image."""
    if given := os.environ.get("MIRSOX_ARCHIVE"):
        return None, Path(given)
    compose = (ROOT / "compose.yaml").read_text()
    image = re.search(r"^  image: (\S+)$", compose, re.MULTILINE)[1]
    releases = Releases(folder, image)
    return releases, releases.publish("0.9.0")


def stored(server, token):
    """What an operator would miss."""
    shop, community = (server.api(f"sites/{s}", token) for s in ("shop", "community"))
    events = server.api("sites/shop/events?q=", token)["events"]
    return {
        "revisions": [shop["revision"], community["revision"]],
        "history": server.api("sites/shop/revisions", token),
        "policies": [shop["policy"], community["policy"]],
        "bans": shop["active_bans"],
        "events": [(e["request_id"], e["action"]) for e in events],
    }


def keeps(old, new, where="policy"):
    """A new version can add settings to a policy, but not change or drop one."""
    if isinstance(old, dict):
        for name, value in old.items():
            assert name in new, (where, name)
            keeps(value, new[name], f"{where}.{name}")
    else:
        assert old == new, (where, old, new)


def compare(old, new):
    for name in ("revisions", "history", "bans"):
        assert old[name] == new[name], (name, old[name], new[name])
    for number, policy in enumerate(old["policies"]):
        keeps(policy, new["policies"][number])
    missing = [event for event in old["events"] if event not in new["events"]]
    assert old["events"] and not missing, missing


def move(server, archive, folder):
    shared, _ = before(server)
    old, source = stored(server, shared), server.root
    assert old["bans"] == 1 and old["policies"][0]["rules"], old
    with tarfile.open(archive) as packed:
        packed.extractall(folder / "new", filter="data")
    [server.root] = (folder / "new").iterdir()
    # The steps of the guide
    server.mirsox("init", "--from", str(source))
    cert, key = issue(server.files, "real", HOST)
    server.mirsox("certificate", "shop", "--cert", str(cert), "--key", str(key))
    server.mirsox("check")
    output = server.mirsox("up")
    assert f"https://{HOST} answers 200" in output, output
    server.tls = server.port("gateway", 8443)
    release = json.loads((server.root / "release.json").read_text())
    for service in ("agent", "control", "collector"):
        assert running(server, service) == release["image"]
    assert server.visit()[0] == 200 and server.visit("/private")[0] == 403
    server.api("session", shared, expect=401)
    # The account and its authenticator are from the former version too.
    token = server.sign_in()
    compare(old, stored(server, token))
    count = len(old["events"])
    eventually(lambda: len(stored(server, token)["events"]) > count)
    print(f"MirsOx {TAG} moves to {release['version']} with all its data", flush=True)
    return source, shared, old


def return_to(server, source, shared, old):
    """The way back in the guide. The former version meets the newer database."""
    server.root = source
    server.compose("up", "-d", "--no-build", "--force-recreate", "--wait")
    server.tls = server.port("gateway", 8443)
    assert running(server) == f"mirsox-agent:{TAG}"
    eventually(lambda: server.visit("/private")[0] == 403)
    assert server.visit()[0] == 200
    now = stored(server, shared)
    assert now["bans"] == old["bans"], now
    assert now["policies"] == old["policies"], (old["policies"], now["policies"])
    print(f"The former folder returns to {TAG}", flush=True)


def run(server):
    folder = server.files.parent
    releases = None
    try:
        releases, archive = candidate(folder)
        former(server, folder)
        return_to(server, *move(server, archive, folder))
    finally:
        if releases:
            docker("rm", "-f", "-v", STORE, check=False)


if __name__ == "__main__":
    main(run)
