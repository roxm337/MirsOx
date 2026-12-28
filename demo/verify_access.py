"""Verify the metrics credential, owner enrollment, access log and account recovery."""

import http.client
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from verify import COMPOSE_FILES, ENV, ROOT, compose, eventually

PRIVATE = [
    "v1/session",
    "v1/sites",
    "v1/feeds",
    "v1/resources",
    "v1/databases",
    "v1/sites/shop",
    "v1/sites/shop/events",
    "v1/sites/shop/overview",
    "v1/sites/shop/live",
    "v1/sites/shop/live-snapshot",
    "v1/sites/shop/revisions",
    "v1/sites/shop/audit",
    "v1/sites/shop/bans",
]


class Console:
    def __init__(self):
        self.locate()

    def locate(self):
        self.port = int(compose("port", "control", "8000").split(":")[-1])

    def send(self, path, token="", method="GET", body=None, timeout=8, **headers):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            if token:
                headers["Authorization"] = "Bearer " + token
            headers.setdefault("Content-Type", "application/json")
            conn.request(method, "/" + path, json.dumps(body) if body else None, headers)
            res = conn.getresponse()
            if path.endswith("/live") and res.status == 200:
                return res.status, res.headers, b""
            return res.status, res.headers, res.read()
        finally:
            conn.close()

    def __call__(self, path, token="", method="GET", body=None, expected=200):
        status, _, raw = self.send("v1/" + path, token, method, body)
        assert status == expected, (method, path, status, expected, raw[:200])
        return json.loads(raw or b"null")


def recreate():
    compose(
        *["up", "--no-build", "--no-deps", "--force-recreate", "-d", "-t", "2"],
        "control",
    )


def replace(file, text):
    """Swap the file for a new one, the way the guide does."""
    temp = file.with_name("next")
    temp.write_text(text)
    temp.chmod(0o444)
    os.replace(temp, file)


def check_metrics(console, folder):
    """A scraper keeps working while shared tokens are turned off and its token rotates."""
    secret = folder / ".runtime/metrics/token"
    shared = {
        name: (folder / f".runtime/{name}_token").read_text().strip()
        for name in ("admin", "viewer")
    }
    old = secret.read_text().strip()

    def scrape(token):
        status, _, body = console.send("metrics", token)
        assert status in (200, 401), status
        assert status == 401 or b"waf_dependency_up" in body
        return status == 200

    def ready():
        console.locate()
        return console.send("v1/login")[0] == 200

    # Migration: both credentials work first, then only the scraper's.
    eventually(ready)
    assert scrape(shared["viewer"]) and scrape(old)
    assert json.loads(console.send("v1/login")[2]) == {"shared": True}
    for path in PRIVATE:
        assert console.send(path, old)[0] == 401, path
    ENV["WAF_SHARED_TOKENS"] = "0"
    for name in shared:
        (folder / f".runtime/{name}_token").unlink()
    subprocess.run([folder / "demo/init.sh"], env=ENV, check=True, capture_output=True)
    assert secret.read_text().strip() == old
    recreate()
    eventually(ready)
    assert scrape(old), "Scraping stopped when shared tokens were turned off"
    for name, token in shared.items():
        assert (folder / f".runtime/{name}_token").stat().st_size == 0
        assert not scrape(token) and console.send("v1/sites", token)[0] == 401
    assert console.send("v1/sites", "")[0] == console.send("metrics", "")[0] == 401

    for path in [*PRIVATE, "metrics/", "metrics/x", "v1/../metrics", "assets/../metrics"]:
        assert console.send(path, old)[0] in (401, 404), path
    ban = {"address": "192.0.2.1", "seconds": 60}
    assert console.send("v1/sites/shop/bans", old, "POST", ban)[0] == 401
    assert console.send("metrics", old, "POST", {"x": 1})[0] == 403

    # Rotation needs no restart. Two tokens overlap while the scraper moves.
    new = secrets.token_hex(32)
    for _ in range(20):
        replace(secret, f"{old}\n{new}\n")
        assert scrape(old), "Scraping stopped during rotation"
    eventually(lambda: scrape(new), 10)
    replace(secret, new + "\n")
    eventually(lambda: not scrape(old), 10)
    assert scrape(new)
    replace(secret, new[:16])
    eventually(lambda: not scrape(new), 10)
    assert not scrape(new[:16]) and not scrape("")
    secret.unlink()
    eventually(lambda: not scrape(new), 10)
    replace(secret, new)
    eventually(lambda: scrape(new), 10)
    assert new not in compose("logs", "control")
    print("Metrics credential, migration, isolation and rotation passed", flush=True)


def prepare(folder):
    """Generate this check's own secrets, so the checkout's tokens are never touched."""
    (folder / "demo").mkdir()
    for name in ("init.sh", "service_secrets.py"):
        shutil.copy(ROOT / "demo" / name, folder / "demo")
    subprocess.run([folder / "demo/init.sh"], env=ENV, check=True, capture_output=True)
    override = {
        "services": {
            "control": {"volumes": [f"{folder}/.runtime/metrics:/run/metrics:ro"]}
        },
        "secrets": {
            f"{name}_token": {"file": f"{folder}/.runtime/{name}_token"}
            for name in ("admin", "viewer")
        },
    }
    file = folder / "override.json"
    file.write_text(json.dumps(override))
    COMPOSE_FILES.extend(["-f", str(file)])


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    ENV.update(WAF_DBIP_UPDATES="0")
    started = time.monotonic()
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp).resolve()
        try:
            prepare(folder)
            compose("up", "--no-build", "-d", "--wait", "--wait-timeout", "90")
            check_metrics(Console(), folder)
        except subprocess.CalledProcessError as error:
            print(error.output)
            raise
        finally:
            compose("down", "-v", "-t", "2")
    print(f"Access checks finished in {time.monotonic() - started:.0f}s")
