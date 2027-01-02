"""Verify named accounts against a fresh Compose deployment."""

import base64
import hmac
import http.client
import json
import secrets
import subprocess
import time

from verify import COMPOSE_FILES, ENV, PROJECT, ROOT, compose, eventually


def account(*args, password=None):
    return subprocess.run(
        [
            "docker",
            "compose",
            *COMPOSE_FILES,
            "-p",
            PROJECT,
            "exec",
            "-T",
            "control",
            "control",
            "account",
            *args,
        ],
        cwd=ROOT,
        env=ENV,
        input=(password or "") + "\n",
        text=True,
        stdout=subprocess.PIPE,
        check=True,
    ).stdout.strip()


def code(key):
    # Leave enough time to submit all attempts within the same TOTP window.
    eventually(lambda: time.time() % 30 < 24, timeout=10)
    step = int(time.time()) // 30
    mac = hmac.digest(base64.b32decode(key), step.to_bytes(8, "big"), "sha1")
    offset = mac[-1] & 15
    value = int.from_bytes(mac[offset : offset + 4], "big") & 0x7FFFFFFF
    return f"{value % 1000000:06d}"


def run():
    port = int(compose("port", "control", "8000").split(":")[-1])

    def request(path, token="", method="GET", body=None, expected=200):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        conn.request(method, "/v1/" + path, json.dumps(body) if body else None, headers)
        response = conn.getresponse()
        assert response.status == expected, (method, path, response.status, expected)
        assert response.getheader("Cache-Control") == "no-store"
        assert response.getheader("Referrer-Policy") == "no-referrer"
        assert response.getheader("X-Frame-Options") == "DENY"
        if path.endswith("/live") and expected == 200:
            return conn, response
        data = response.read()
        conn.close()
        if expected == 200:
            return json.loads(data)

    eventually(lambda: request("login") == {"shared": False})
    for name in ["admin", "viewer"]:
        request(
            "session",
            (ROOT / (".runtime/" + name + "_token")).read_text().strip(),
            expected=401,
        )
    password = secrets.token_urlsafe(22)

    def credentials(name, *roles):
        key = account("create", name, *roles, password=password).split()[-1]
        assert key not in account("list")
        return {"name": name, "password": password, "code": code(key)}

    def login(data, expected=200):
        result = request("login", method="POST", body=data, expected=expected)
        if result:
            return result["token"]

    mixed = credentials("mixed", "shop:operator", "community:viewer")
    login(dict(mixed, password="wrong"), 401)
    login(dict(mixed, code=f"{(int(mixed['code']) + 1) % 1000000:06d}"), 401)
    token = login(mixed)
    login(mixed, 401)
    assert request("session", token)["grants"] == {
        "shop": "operator",
        "community": "viewer",
    }
    assert request("session", token)["all_sites"] is True
    request("sites/community", token)
    request("sites/community/bans", token, expected=403)
    request("sites/community/thresholds", token, "PUT", {}, 403)
    # IP lists apply to every site, so one site is not enough to decide about them.
    decision = {"action": "suspend", "note": "Check"}
    request("feeds", token)
    request("feeds/cins", token, "POST", decision, 403)
    everywhere = login(credentials("owner", "shop:operator", "community:operator"))
    request("feeds/cins", everywhere, "POST", decision, 409)
    request(
        "sites/shop/bans", token, "POST", {"address": "192.0.2.1", "seconds": 60}, 204
    )
    assert any(row["actor"] == "mixed" for row in request("sites/shop/audit", token))
    conn, stream = request("sites/shop/live", token)
    assert stream.readline().startswith(b"data:")
    account("access", "mixed", "community:viewer")
    request("session", token, expected=401)
    # The server must close the stream even while new samples are arriving.
    eventually(lambda: stream.readline() == b"", timeout=6)
    conn.close()
    print("Mixed roles, audit, MFA and stream revocation passed", flush=True)

    viewer = login(credentials("reader", "shop:viewer"))
    assert request("session", viewer)["all_sites"] is False
    assert [s["id"] for s in request("sites", viewer)] == ["shop"]
    for path in [
        "sites/community",
        "sites/community/live",
        "sites/%63ommunity",
        "resources",
        "databases",
        "sites/shop/audit",
        "feeds/cins",
    ]:
        request(path, viewer, expected=403)
    request("sites/community", viewer, "PUT", {}, 403)
    request("session", viewer, "DELETE", expected=204)
    request("sites", viewer, expected=401)
    token = login(credentials("expired", "shop:operator"))
    compose(
        "exec",
        "-T",
        "db",
        "psql",
        "-U",
        "waf",
        "-c",
        "UPDATE console_sessions SET expires=now() WHERE name='expired'",
    )
    request("session", token, expected=401)
    token = login(credentials("removed", "shop:viewer"))
    account("remove", "removed")
    request("session", token, expected=401)
    limited = credentials("limited", "shop:viewer")
    for _ in range(5):
        login(dict(limited, password="wrong"), 401)
    login(limited, 401)
    print(
        "Site isolation, logout, expiry, removal and attempt limits passed", flush=True
    )
    # Allow the hour to roll over while the snapshot cache refreshes.
    hour = int(time.time()) // 3600
    login(limited, 401)
    eventually(
        lambda: (
            request("resources", everywhere)["failed_sign_ins_this_hour"]
            or int(time.time()) // 3600 != hour
        )
    )

    # Without a database, a known session still opens the page that explains the outage.
    request("resources", everywhere)
    leaving = login(credentials("leaving", "shop:operator", "community:operator"))
    request("resources", leaving)
    compose("stop", "-t", "2", "db")
    eventually(lambda: request("resources", everywhere)["postgres_seconds"] is None)
    for path in ["session", "sites", "sites/shop", "feeds"]:
        request(path, everywhere, expected=503)
    request("resources", "acct-" + "0" * 64, expected=503)
    request("session", leaving, "DELETE", expected=503)
    request("resources", leaving, expected=503)
    compose("start", "db")
    eventually(lambda: request("resources", everywhere)["postgres_seconds"])
    eventually(lambda: request("session", everywhere))
    request("session", everywhere, "DELETE", expected=204)
    request("resources", everywhere, expected=401)
    print("System health stays open during a database outage", flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    ENV.update(WAF_SHARED_TOKENS="0", WAF_DBIP_UPDATES="0")
    try:
        compose("up", "--no-build", "-d", "--wait", "--wait-timeout", "90")
        run()
    finally:
        compose("down", "-v", "-t", "2")
