"""Exercise what MirsOx records about itself. Every request here is synthetic."""

import http.client
import json
import subprocess
import urllib.request

from verify import COMPOSE_FILES, ENV, PROJECT, ROOT, compose, eventually

PAYLOAD = '{"input":"<script>alert(1)</script>"}'


def raw(*args, expect=0):
    done = subprocess.run(
        ["docker", "compose", *COMPOSE_FILES, "-p", PROJECT, *args],
        cwd=ROOT,
        env=ENV,
        capture_output=True,
    )
    assert expect is None or done.returncode == expect, (args, done.stderr[-400:])
    return done.stdout.decode(errors="replace")


def curl(path="/", *extra, host="shop.test", agent="Mozilla/5.0"):
    """Request from inside the gateway. curl negotiates HTTP/2 unless told otherwise."""
    code = raw(
        "exec",
        "-T",
        "gateway",
        "curl",
        "-sk",
        "--max-time",
        "5",
        "--resolve",
        f"{host}:8443:127.0.0.1",
        "-A",
        agent,
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        *extra,
        f"https://{host}:8443{path}",
        expect=None,
    )
    return int(code)


def fetch(path, method="GET", body=None, token="viewer"):
    port = compose("port", "control", "8000").split(":")[-1]
    secret = (ROOT / f".runtime/{token}_token").read_text().strip()
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/{path}",
        json.dumps(body).encode() if body else None,
        {"Authorization": f"Bearer {secret}", "Content-Type": "application/json"},
        method=method,
    )
    with urllib.request.urlopen(req, timeout=8) as res:
        return res.read().decode()


def events(query, site="shop"):
    return json.loads(fetch(f"v1/sites/{site}/events?{query}"))["events"]


def sql(query):
    return compose("exec", "-T", "db", "psql", "-U", "waf", "-qAt", "-c", query)


def flood(path, count):
    """Send many attacks over one HTTP/2 connection."""
    raw(
        "exec",
        "-T",
        "gateway",
        "curl",
        "-sk",
        "--parallel",
        "--parallel-max",
        "40",
        "--resolve",
        "shop.test:8443:127.0.0.1",
        "-A",
        "Mozilla/5.0",
        "-o",
        "/dev/null",
        "-X",
        "POST",
        f"https://shop.test:8443{path}[1-{count}]",
        expect=None,
    )


def response_blocks():
    for version in ("--http1.1", "--http2"):
        for path in ("/listing", "/listing/long"):
            curl(path + "?probe=private-test-marker", version)
    eventually(lambda: len(events("reason=response")) == 4)
    for event in events("reason=response"):
        assert (event["action"], event["status"]) == ("blocked", 403), event
        assert event["crs"]["blocking_rule"] == 959100, event
        assert event["crs"]["rules"] == [
            {"id": 950130, "category": "Data leakage", "severity": 3}
        ], event
        assert event["crs_strikes"] is None
    assert not events("action=error") and not events("action=allowed&q=200")
    print("Stopped responses are CRS blocks over HTTP/1.1 and HTTP/2", flush=True)


def run():
    response_blocks()


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    ENV.update(WAF_DBIP_UPDATES="0")
    try:
        compose("up", "--no-build", "-d", "--wait", "--wait-timeout", "90")
        run()
    except (subprocess.CalledProcessError, http.client.HTTPException) as error:
        print(getattr(error, "output", error))
        raise
    finally:
        compose("down", "-v", "-t", "2")
