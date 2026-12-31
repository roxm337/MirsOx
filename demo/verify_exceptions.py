"""CRS exceptions: one field, path and site, until a date, and never a stopped gateway."""

import http.client
import json
import socket
import ssl
import subprocess
import threading
import time

from verify import ROOT, compose, eventually
from websockets.sync.client import connect

ARABIC = "مرحبا هذا المنتج رائع"
JSON = "application/json"
FORM = "application/x-www-form-urlencoded"
FOLDER = "/tmp/mirsox-rules"
CONTEXT = ssl.create_default_context(cafile=str(ROOT / ".runtime/demo-ca.pem"))


class Stack:
    def __init__(self):
        self.locate()
        self.token = (ROOT / ".runtime/admin_token").read_text().strip()

    def locate(self):
        """Docker can assign other ports after a restart."""
        self.port = int(compose("port", "gateway", "8443").split(":")[-1])
        self.admin = int(compose("port", "control", "8000").split(":")[-1])

    def api(self, path="", method="GET", data=None, expected=200, site="shop"):
        return self.root(f"/v1/sites/{site}{path}", method, data, expected)

    def root(self, path, method="GET", data=None, expected=200, token=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.admin, timeout=5)
        try:
            conn.request(
                method,
                path,
                json.dumps(data) if data else None,
                {
                    "Content-Type": JSON,
                    "Authorization": "Bearer " + (token or self.token),
                },
            )
            res = conn.getresponse()
            body = json.loads(res.read() or b"null")
            assert res.status == expected, (path, res.status, body)
            return body
        finally:
            conn.close()

    def raw(self, site="shop"):
        host = site + ".test"
        plain = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        return CONTEXT.wrap_socket(plain, server_hostname=host)

    def post(self, path, body, site="shop", kind=JSON, **headers):
        conn = http.client.HTTPSConnection(site + ".test", self.port, timeout=5)
        try:
            conn.sock = self.raw(site)
            data = body if isinstance(body, str) else json.dumps(body)
            fields = {"User-Agent": "Mozilla/5.0", "Content-Type": kind, **headers}
            conn.request("POST", path, data.encode(), fields)
            res = conn.getresponse()
            res.read()
            return res.status
        finally:
            conn.close()

    def publish(
        self, exceptions, site="shop", wait="applied", expected=200, observe=()
    ):
        state = self.api(site=site)
        policy = state["policy"]
        policy["crs"] = {"exceptions": exceptions, "observe": list(observe)}
        for quota in policy["quotas"].values():
            quota.update(requests=10000, seconds=1)
        change = {"expected_revision": state["revision"], "policy": policy}
        change["note"] = "Exceptions check"
        result = self.api("", "PUT", change, expected, site)
        if expected == 200:
            self.settled(result["revision"], site, wait)
        return result

    def settled(self, revision, site="shop", wait="applied"):
        def done():
            state = self.api(site=site)
            current = state["agent_revision"] == revision
            return current and state["exceptions"]["state"] == wait

        eventually(done, 75)


def exception(field, path="/api/comment", rule=942100, seconds=3600):
    return {
        "rule": rule,
        "path": path,
        "field": field,
        "until": int(time.time()) + seconds,
        "owner": "sam",
        "reason": "Arabic comments",
    }


def observe(route=None, seconds=3600):
    found = exception("text", seconds=seconds)
    found = {key: found[key] for key in ("until", "owner", "reason")}
    return {**found, "route": route} if route else found


def running():
    """The version that nginx itself reports, through its health check."""
    return compose("exec", "-T", "gateway", "cat", "/tmp/waf-rules-loaded").strip()


def narrow(stack):
    text = {"text": ARABIC}
    assert stack.post("/api/comment", text) == 403
    assert stack.post("/api/comment", text, "community") == 403
    assert "crs" not in stack.api()["policy"], "Stored policies changed"
    before = stack.api(site="community")["revision"]
    stack.publish(
        [
            exception("json.text"),
            exception("comment[body]"),
            exception("json.items[].note", "/api/v1.2"),
        ]
    )
    form = "comment%5Bbody%5D=" + ARABIC
    items = [{"note": "hello"}] * 49 + [{"note": ARABIC}]
    for path, body, kind in (
        ("/api/comment", text, JSON),
        ("/api/comment/7?page=2", text, JSON),
        ("/api/comment", form, FORM),
        ("/api/v1.2", {"items": items}, JSON),
    ):
        assert stack.post(path, body, kind=kind) == 200, (path, body)
    attack = {"text": "1' UNION SELECT password FROM users-- "}
    script = {"text": "<script>alert(1)</script>"}
    for path, body, kind in (
        # Other paths, fields and attacks in the same field
        ("/api/comments", text, JSON),
        ("/api", text, JSON),
        ("/API/comment", text, JSON),
        ("/?/api/comment", text, JSON),
        ("/api/v1x2", {"items": items}, JSON),
        ("/api/comment", {"title": ARABIC}, JSON),
        ("/api/comment", {"text": ARABIC, "title": ARABIC}, JSON),
        ("/api/comment", "comment%5Btitle%5D=" + ARABIC, FORM),
        ("/api/v1.2", {"items": items + [{"note": ARABIC}]}, JSON),
        ("/api/comment", attack, JSON),
        ("/api/comment", script, JSON),
    ):
        assert stack.post(path, body, kind=kind) == 403, (path, body)
    assert stack.post("/api/comment", text, "community") == 403
    assert stack.api(site="community")["revision"] == before
    print("An exception covers one field, path and site", flush=True)


def conflicting_hosts(stack):
    """No way of naming the shop makes the community site use its exception."""
    text = {"text": ARABIC}
    names = {"X-Forwarded-Host": "shop.test", "X-Host": "shop.test"}
    assert stack.post("/api/comment", text, "community", **names) == 403
    body = json.dumps(text).encode()

    def send(site, target, *hosts):
        head = [f"POST {target} HTTP/1.1", *(f"Host: {h}" for h in hosts)]
        head += [f"Content-Type: {JSON}", f"Content-Length: {len(body)}"]
        head += ["User-Agent: Mozilla/5.0", "Connection: close", "", ""]
        with stack.raw(site) as conn:
            conn.sendall("\r\n".join(head).encode() + body)
            return int(conn.recv(4096).split()[1])

    assert send("shop", "/api/comment", "SHOP.test:443") == 200
    url = "https://shop.test/api/comment"
    for status, *request in (
        (421, "community", "/api/comment", "shop.test"),
        (421, "community", url, "community.test"),
        (400, "community", "/api/comment", "community.test", "shop.test"),
        (400, "community", "/api/comment", "shop.test", "community.test"),
        (403, "community", "/api/comment", "COMMUNITY.test:443"),
    ):
        assert send(*request) == status, request
    # HTTP/2 can name the site twice.
    names = [
        "-H",
        "Host: shop.test",
        f"https://community.test:{stack.port}/api/comment",
    ]
    status = subprocess.check_output(
        ["curl", "-sk", "--http2", "--noproxy", "*", "-o", "/dev/null"]
        + ["-w", "%{http_version} %{http_code}", "-A", "Mozilla/5.0"]
        + ["--resolve", f"community.test:{stack.port}:127.0.0.1"]
        + ["-H", "Content-Type: " + JSON, "-d", body.decode(), *names],
        text=True,
    )
    assert status in ("2 421", "2 400", "2 403"), status
    print("Conflicting host names never reach another site's exception", flush=True)


def refused_input(stack):
    for change in (
        {"rule": 949110},
        {"rule": 901001},
        {"path": "/api/comment/"},
        {"path": "/x' SecRuleEngine Off"},
        {"field": "a;b"},
        {"field": '/.*/"'},
        {"until": int(time.time()) + 91 * 86400},
        {"until": 0},
        {"owner": ""},
        {"reason": " "},
        {"extra": 1},
    ):
        stack.publish([{**exception("text"), **change}], expected=422)
    many = [exception("text", rule=942100 + i) for i in range(21)]
    stack.publish(many, expected=422)
    stack.publish([exception("text")] * 2, expected=422)
    print("Unsafe, unlimited and duplicate exceptions are refused", flush=True)


def without_interruption(stack):
    """An open WebSocket and steady traffic on both sites survive a reload."""
    statuses, stop = [], threading.Event()

    def visit(site):
        while not stop.is_set():
            statuses.append(stack.post("/other", {"text": "hello"}, site))
            # Stay below the 40 requests per second that one visitor may send.
            time.sleep(0.06)

    before = running()
    with connect(
        f"wss://community.test:{stack.port}/chat/room",
        sock=socket.create_connection(("127.0.0.1", stack.port), timeout=5),
        ssl=CONTEXT,
        server_hostname="community.test",
        user_agent_header="Mozilla/5.0",
    ) as ws:
        ws.send("before")
        assert ws.recv(timeout=5) == "before"
        threads = [threading.Thread(target=visit, args=("shop",)) for _ in range(2)]
        for thread in threads:
            thread.start()
        try:
            stack.publish([exception("json.text"), exception("json.title")])
        finally:
            stop.set()
            for thread in threads:
                thread.join()
        assert running() != before
        ws.send("after")
        assert ws.recv(timeout=5) == "after"
    assert len(statuses) > 100 and set(statuses) == {200}, set(statuses)
    assert stack.post("/api/comment", {"title": ARABIC}) == 200
    print(f"A reload kept a WebSocket and {len(statuses)} requests", flush=True)


def ends(stack):
    """ModSecurity itself ends an exception, without the console or a new policy."""
    stack.publish([exception("json.text", seconds=25), exception("text", rule=942999)])
    assert stack.api()["exceptions"]["unknown_rules"] == [942999]
    end = next(
        e["until"]
        for e in stack.api()["policy"]["crs"]["exceptions"]
        if e["field"] == "json.text"
    )
    assert stack.post("/api/comment", {"text": ARABIC}) == 200
    audit = [(r["operation"], r["subject"]) for r in stack.api("/audit")]
    assert ("CRS exception added", "Rule 942100") in audit, audit
    assert ("CRS exception removed", "Rule 942100") in audit, audit
    compose("stop", "-t", "2", "control", "agent")
    compose("start", "agent")
    time.sleep(max(0, end - time.time()) + 1.5)
    eventually(lambda: stack.post("/api/other", {"text": "hello"}) == 200)
    assert stack.post("/api/comment", {"text": ARABIC}) == 403
    compose("up", "--no-build", "-d", "--no-recreate", "--wait")
    stack.locate()
    # Ended exceptions stay in the policy and must not get in the way of a change.
    state = stack.api()
    change = {"expected_revision": state["revision"], "policy": state["policy"]}
    stack.settled(stack.api("", "PUT", change)["revision"])
    stack.publish([])
    assert "crs" not in stack.api()["policy"]
    print("An exception ends on time with the console switched off", flush=True)


ATTACK = {"items": [{"note": "1' UNION SELECT password FROM users-- "}]}


def observed(stack):
    """One route records what CRS would block. Everything else keeps blocking."""
    for wrong in (
        [observe("missing")],
        [observe("login", 8 * 86400)],
        [observe("login"), observe("login")],
        [{**observe(), "owner": ""}],
        [{**observe(), "mode": "off"}],
    ):
        stack.publish([], observe=wrong, expected=422)
    assert stack.post("/login", ATTACK) == 403
    stack.publish([], observe=[observe("login")])
    for path, site, status in (
        ("/login", "shop", 200),
        ("/", "shop", 403),
        ("/loginx", "shop", 403),
        ("/login", "community", 403),
        ("/_waf_verify", "shop", 403),
    ):
        assert stack.post(path, ATTACK, site) == status, (path, site)
    assert stack.post("/login", '{"broken') == 200
    assert stack.post("/", '{"broken') == 400

    def passed(token=None):
        query = "/v1/sites/shop/events?action=observed&reason=inspection"
        return stack.root(query, token=token)["events"]

    eventually(lambda: len(passed()) == 2)
    broken, attack = passed()
    assert broken["crs"]["blocking_rule"] == 200002, broken["crs"]
    crs = attack["crs"]
    assert (crs["blocking_rule"], crs["observed"]) == (949110, True), crs
    assert (attack["status"], attack["crs_strikes"]) == (200, None), attack
    rule = next(r for r in crs["rules"] if r["id"] == 942100)
    assert rule["fields"] == ["json.items[].note"], rule
    assert "UNION" not in json.dumps(attack)
    viewer = (ROOT / ".runtime/viewer_token").read_text().strip()
    assert "fields" not in json.dumps(passed(viewer))

    def summed(token=None):
        rows = stack.root("/v1/sites/shop/inspection?window=1h", token=token)
        return [r for r in rows if r["rule"] == 942100 and r["route"] == "login"]

    # The first attack was blocked, the second one observed.
    row = summed()[0]
    assert (row["blocked"], row["observed"]) == (1, 1), row
    assert row["field"] == "json.items[].note" and summed(viewer)[0]["field"] is None
    # The field from the evidence works as an exception.
    stack.publish([exception("json.items[].note", "/login")])
    assert stack.post("/login", {"items": [{"note": ARABIC}]}) == 200
    audit = [(r["operation"], r["subject"]) for r in stack.api("/audit")]
    for operation in ("CRS observation started", "CRS observation ended"):
        assert (operation, "Route login") in audit, audit
    print("CRS observes one route, records it and blocks elsewhere", flush=True)


def observation_ends(stack):
    """ModSecurity itself ends an observation of the whole site."""
    stack.publish([], observe=[observe(seconds=25)])
    end = stack.api()["policy"]["crs"]["observe"][0]["until"]
    for path in ("/login", "/"):
        assert stack.post(path, ATTACK) == 200, path
    # Visitors must never reach the verification endpoint around CRS.
    assert stack.post("/_waf_verify", ATTACK) == 403
    assert stack.post("/", ATTACK, "community") == 403
    compose("stop", "-t", "2", "control")
    time.sleep(max(0, end - time.time()) + 1.5)
    for path in ("/login", "/"):
        assert stack.post(path, ATTACK) == 403, path
    assert stack.post("/", {"text": "hello"}) == 200
    compose("up", "--no-build", "-d", "--no-recreate", "--wait")
    stack.locate()
    stack.publish([])
    assert "crs" not in stack.api()["policy"]
    print("An observation ends on time with the console switched off", flush=True)


def run(*checks):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    try:
        compose("up", "--no-build", "-d", "--wait", "--wait-timeout", "120")
        stack = Stack()
        stack.settled(stack.api()["revision"])
        for check in checks:
            check(stack)
    except subprocess.CalledProcessError as error:
        print(error.output)
        raise
    finally:
        compose("down", "-v", "-t", "2")


if __name__ == "__main__":
    run(
        narrow,
        conflicting_hosts,
        refused_input,
        without_interruption,
        ends,
        observed,
        observation_ends,
    )
