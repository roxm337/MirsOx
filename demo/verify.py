"""Exercise the built images on a fresh, uniquely named Compose network."""

import http.client
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import time
from datetime import datetime
from pathlib import Path

from websockets.sync.client import connect

ROOT = Path(__file__).resolve().parents[1]
PROJECT = "mirsox-check-" + secrets.token_hex(6)
COMPOSE_FILES = ["-f", "compose.yaml"]
if os.getenv("WAF_TEST_TCMALLOC") == "1":
    COMPOSE_FILES.extend(["-f", "compose.tcmalloc.yaml"])
ENV = dict(
    os.environ,
    WAF_SHARED_TOKENS="1",
    WAF_FEEDS="0",
    WAF_REPORT_WEBHOOK="",
    WAF_ALERT_WEBHOOK="",
    WAF_TLS_PORT="0",
    WAF_ADMIN_PORT="0",
)


def compose(*args):
    return subprocess.check_output(
        ["docker", "compose", *COMPOSE_FILES, "-p", PROJECT, *args],
        cwd=ROOT,
        env=ENV,
        text=True,
        stderr=subprocess.STDOUT,
    ).strip()


# Our own image has no shell. This one is part of the stack anyway.
TOOLS = re.search(r"image: (redis:\S+)", (ROOT / "compose.yaml").read_text())[1]


def inside(service, script, *args, user="", data=None):
    """Run a script with the files, user and network of a service, also a stopped one."""
    container = compose("ps", "-aq", service).splitlines()[0]
    described = subprocess.check_output(["docker", "inspect", container], text=True)
    info = json.loads(described)[0]
    network = f"container:{container}" if info["State"]["Running"] else "none"
    options = ["--rm", "-i", "--volumes-from", container, "--network", network]
    options += ["--user", user or info["Config"]["User"], "--entrypoint", "sh"]
    return subprocess.run(
        ["docker", "run", *options, TOOLS, "-ec", script, "sh", *args],
        input=data,
        text=True,
        check=True,
        capture_output=True,
    ).stdout.strip()


def eventually(probe, timeout=30):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if probe():
                return
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.25)
    raise TimeoutError("Service or policy did not become ready")


# nginx also has the script that loads CRS exceptions as a child process.
WORKERS = (
    "for p in $(cat /proc/1/task/1/children); do"
    " if grep -qs 'nginx: worker' /proc/$p/cmdline; then echo $p; fi; done"
)


def workers():
    return set(compose("exec", "-T", "gateway", "sh", "-c", WORKERS).split())


def run():
    port = int(compose("port", "gateway", "8443").split(":")[-1])
    admin = int(compose("port", "control", "8000").split(":")[-1])
    ctx = ssl.create_default_context(cafile=str(ROOT / ".runtime/demo-ca.pem"))
    token = (ROOT / ".runtime/admin_token").read_text().strip()

    viewer = (ROOT / ".runtime/viewer_token").read_text().strip()

    def api(path, method="GET", data=None, expected=200, auth=True):
        headers = {"Content-Type": "application/json"}
        if auth:
            credential = viewer if auth == "viewer" else token
            headers["Authorization"] = f"Bearer {credential}"
        conn = http.client.HTTPConnection("127.0.0.1", admin, timeout=3)
        try:
            conn.request(
                method, "/v1/sites/" + path, json.dumps(data) if data else None, headers
            )
            res = conn.getresponse()
            assert res.status == expected, (path, res.status)
            return json.loads(res.read() or b"null")
        finally:
            conn.close()

    def visit(path="/", host="shop.test", ua="Mozilla/5.0", body=None, **headers):
        conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=3)
        try:
            conn.sock = ctx.wrap_socket(
                socket.create_connection(("127.0.0.1", port), timeout=3),
                server_hostname=host,
            )
            conn.request(
                "POST" if body else "GET",
                path,
                body,
                {
                    "User-Agent": ua,
                    "Accept": "*/*",
                    "Content-Type": "application/json",
                    **headers,
                },
            )
            res = conn.getresponse()
            return res.status, res.headers, res.read()
        finally:
            conn.close()

    eventually(lambda: visit()[0] == 200)
    api("shop", auth=False, expected=401)
    api("unknown", expected=404)
    result = visit("/?probe=private-test-marker", **{"X-Forwarded-For": "192.0.2.4"})
    assert result[2] == b"Catalog\n"
    peer = result[1]["Demo-Peer"]
    assert peer and peer != "192.0.2.4"
    assert visit(Host="community.test")[0] == 421
    assert visit("/_waf_check")[0] == 404
    # The gateway, rule engine and origin could each read these paths differently.
    for path in ("/private;x", "/login;x/y", "/private%3Bx", "/private#x", "/a//b"):
        assert visit(path)[0] == 400, path
    assert visit("/?next=/private;x")[0] == 200
    assert visit(ua="ExampleBot")[0] == 403
    assert visit(host="community.test", ua="ExampleBot")[0] == 200
    assert visit(body='{"input":"ordinary text"}')[0] == 200
    assert visit(body='{"input":"<script>alert(1)</script>"}')[0] == 403
    # A response that CRS stops makes nginx log a serious error for that request.
    try:
        visit("/listing?probe=private-test-marker")
        raise AssertionError("CRS was expected to stop this response")
    except http.client.HTTPException:
        pass
    eventually(lambda: "Gateway alert" in compose("logs", "collector"))
    logs = compose("logs", "--no-log-prefix")
    assert "private-test-marker" not in logs
    assert not re.search(rf"(?<![\d.]){re.escape(peer)}(?![\d.])", logs)
    eventually(lambda: api("shop/events?reason=response")["events"])
    stopped = api("shop/events?reason=response")["events"]
    assert [(e["action"], e["status"]) for e in stopped] == [("blocked", 403)]
    assert stopped[0]["crs"]["blocking_rule"] == 959100
    assert [r["id"] for r in stopped[0]["crs"]["rules"]] == [950130]
    assert not api("shop/events?action=error")["events"]
    for origin in ("forum", "catalog", "cache", "limits", "db", "agent"):
        service = json.loads(compose("ps", "--format", "json", origin))
        assert not any(p.get("PublishedPort") for p in service.get("Publishers") or [])
    with connect(
        f"wss://community.test:{port}/chat",
        sock=socket.create_connection(("127.0.0.1", port), timeout=3),
        ssl=ctx,
        proxy=None,
        open_timeout=3,
    ) as ws:
        assert ws.recv(timeout=2) == "Welcome"
    print(
        "TLS, isolation, request metadata, bots, CRS, logging and WebSocket passed",
        flush=True,
    )

    assert [visit("/login")[0] for _ in range(3)] == [200] * 3
    refusal = visit("/login/next")
    assert refusal[0] == 429 and 1 <= int(refusal[1]["Retry-After"]) <= 30
    assert visit()[0] == 200
    api("shop/bans", "POST", {"address": peer, "seconds": 60}, 204)
    assert api("shop/bans")[0]["address"] == peer
    assert not api("community/bans")
    assert visit()[0] == 403 and visit(host="community.test")[0] == 200
    api("shop/bans/" + peer, "DELETE", expected=204)
    assert visit()[0] == 200

    assert not api("shop/bans")
    # Events arrive in batches. Wait for the last denial before taking the summary.
    for reason in ("quota", "ban"):
        eventually(lambda reason=reason: api("shop/events?reason=" + reason)["events"])
    summary = api("shop/overview?window=15m")
    assert summary["counts"]["limited"] == 1 and summary["reasons"]["bots"] == 1
    assert len(summary["series"]) == 60
    inspection = api("shop/events?reason=inspection")["events"][0]
    assert inspection["status"] == 403
    crs = inspection["crs"]
    assert crs and crs["blocking_rule"] == 949110 and crs["score"] >= 5, crs
    assert any(
        rule["id"] == 941100
        and rule["category"] == "Cross-site scripting"
        and rule["severity"] == 2
        for rule in crs["rules"]
    ), crs
    # Operators see the name of a matched field. Viewers do not, and nobody sees a value.
    parts = {"id", "severity", "category"}
    assert all(set(r) - {"fields"} == parts for r in crs["rules"]), crs
    named = {field for r in crs["rules"] for field in r.get("fields", ())}
    assert named and all(re.fullmatch(r"[\w.\[\]-]{1,100}", f) for f in named), named
    public = api("shop/events?reason=inspection", auth="viewer")["events"][0]["crs"]
    assert all(set(r) == parts for r in public["rules"]), public
    assert all(e["crs"] is None for e in api("shop/events?reason=bots")["events"])
    assert inspection["crs_strikes"] == 1
    assert (
        api("shop/events?q=941100")["events"][0]["request_id"]
        == inspection["request_id"]
    )
    assert not api("community/events?q=941100")["events"]
    assert "alert(1)" not in json.dumps(inspection)
    assert "alert(1)" not in compose("logs", "gateway", "collector")
    print("CRS blocking score, rule attribution and redaction passed", flush=True)
    events = api("shop/events?limit=1")
    assert events["more"] and events["events"][0]["address"] == peer
    after = api("shop/events?before=" + str(events["events"][0]["seq"]))
    assert after["events"][0]["seq"] < events["events"][0]["seq"]
    visible = api("shop/events", auth="viewer")["events"]
    assert all(e["address"] is None for e in visible)
    assert '"fields"' not in json.dumps(visible)
    assert "private-test-marker" not in json.dumps(visible)
    ref = inspection["client"]
    client_path = "shop/clients/" + ref
    public = api(client_path, auth="viewer")
    assert public["address"] is None and peer not in json.dumps(public)
    assert "intel" not in public and public["crs"] == 1 and public["events"]
    assert api(client_path)["address"] == peer
    api("community/clients/" + ref, expected=404)
    api("shop/clients/abcd", expected=422)
    api("shop/lookup", "POST", {"address": peer}, 403, auth="viewer")
    api("shop/lookup", "POST", {"address": "invalid"}, 422)
    assert api("shop/lookup", "POST", {"address": peer})["reference"] == ref
    assert (
        api("shop/lookup", "POST", {"address": "::ffff:192.0.2.1"})["address"]
        == "192.0.2.1"
    )
    api("shop/events?crawler=fake", expected=422)
    denied = api("shop/events?action=denied", auth="viewer")["events"]
    assert {e["action"] for e in denied} == {"blocked", "limited"}
    assert not api("community/events?action=denied")["events"]
    for kind, rows in summary["rankings"].items():
        assert sum(r["total"] for r in rows) == len(denied)
        for row in rows:
            matches = [e for e in denied if e[kind] == row["id"]]
            assert len(matches) == row["total"]
            assert sum(e["action"] == "blocked" for e in matches) == row["blocked"]
    assert peer not in json.dumps(api("shop/overview", auth="viewer")["rankings"])
    slow = api(f"shop/events?min_ms={summary['p95']}")["events"]
    assert slow and all(e["ms"] >= summary["p95"] for e in slow)
    api("shop/events?min_ms=-1", expected=422)
    api("shop/events?bucket_end=-1", expected=422)
    for window in ("15m", "1h", "24h", "7d"):
        report = api("shop/overview?window=" + window)
        end = round(datetime.fromisoformat(report["measured"]).timestamp() * 1000)
        for i, point in enumerate(reversed(report["series"])):
            if point["total"]:
                batch = api(f"shop/events?window={window}&bucket_end={end}")["events"]
                assert len(batch) == point["total"]
                for action in ("blocked", "limited", "error"):
                    assert sum(e["action"] == action for e in batch) == point[action]
            end -= report["seconds"] * 1000 // 60
    print(
        "Dashboard rankings, interval drill-down and latency filters passed", flush=True
    )
    api("shop/audit", expected=403, auth="viewer")
    api("shop/bans", expected=403, auth="viewer")
    api("shop/thresholds", "PUT", {"errors": 1, "denied": 1}, 403, auth="viewer")
    api("shop/thresholds", "PUT", {"errors": 0, "denied": 1})
    eventually(lambda: api("shop/incidents"), 15)
    case = api("shop/incidents")[0]
    assert case["state"] == "open" and not api("community/incidents")
    incident = "/incidents/" + case["request_id"]
    change = {"state": "resolved", "note": "Resolved during local verification"}
    api("community" + incident, "PUT", change, 404)
    api("shop" + incident, "PUT", change)
    assert api("shop/incidents?resolved=true")[0]["note"] == change["note"]
    assert api("shop/audit")[0]["operation"] == "Incident updated"
    print(
        "Event filters, privacy, viewer access, alert rules, incident isolation and audit passed",
        flush=True,
    )

    api("shop/geography", expected=401, auth=False)
    api("shop/events?country=JPN", expected=422)
    locations = api("shop/geography", auth="viewer")
    denied = api("shop/events?action=denied", auth="viewer")["events"]
    assert sum(r["total"] for r in locations) == len(denied)
    assert sum(r["confirmed"] for r in locations) == 1
    for r in locations:
        assert len(api("shop/events?country=" + r["code"])["events"]) == r["total"]
    assert api("community/geography") == []
    schedule = {"cadence": "daily", "deliver": False}
    api("shop/schedule", "PUT", schedule, 403, auth="viewer")
    api("shop/schedule", "PUT", {**schedule, "deliver": True}, 422)
    api("shop/schedule", "PUT", {**schedule, "cadence": "hourly"}, 422)
    api("shop/schedule", "PUT", schedule)
    eventually(lambda: api("shop/schedule")["archive"], 18)
    saved = api("shop/schedule", auth="viewer")
    assert (
        saved["schedule"]["cadence"] == "daily"
        and saved["archive"][0]["delivery"] == "local"
    )
    archive = "/archive/" + str(saved["archive"][0]["seq"])
    snap = api("shop" + archive, auth="viewer")
    assert peer not in json.dumps(snap) and sum(snap["countries"].values()) == len(
        denied
    )
    api("community" + archive, expected=404)
    api("shop/schedule", "PUT", schedule)
    assert api("shop/schedule")["schedule"]["due"] == saved["schedule"]["due"]
    api("shop/schedule", "PUT", {"cadence": "off", "deliver": False})
    assert api("shop/schedule")["schedule"] is None and api("shop" + archive) == snap
    print(
        "Geography, report scheduling, archive isolation and permissions passed",
        flush=True,
    )
    profile = {"revision": 0, "name": "Demo storefront", "team": "Operations"}
    api("shop/profile", "PUT", profile, 403, auth="viewer")
    api("shop/profile", "PUT", profile)
    api("shop/profile", "PUT", profile, 409)
    assert api("shop", auth="viewer")["profile"] == dict(
        profile, revision=1, site="shop"
    )
    assert not api("community")["profile"]
    api("shop/live-snapshot", expected=401, auth=False)
    api("shop/live", expected=401, auth=False)
    api("unknown/live", expected=404)
    api("shop/report?window=1h", expected=422)
    api("shop/report?window=7d", expected=401, auth=False)
    for window in ("24h", "7d"):
        report = api("shop/report?window=" + window, auth="viewer")
        assert report["total"] == report["metered"] == sum(report["actions"].values())
        assert report["total"] == sum(r["requests"] for r in report["routes"])
        assert report["categories"] and report["incidents"] == 1 and report["sent"] > 0
        assert not api("community/report?window=" + window)["categories"]
        assert peer not in json.dumps(report)
    assert visit()[0] == 200
    stream = http.client.HTTPConnection("127.0.0.1", admin, timeout=6)
    try:
        stream.request(
            "GET", "/v1/sites/shop/live", headers={"Authorization": "Bearer " + viewer}
        )
        res = stream.getresponse()
        assert res.status == 200 and res.headers["Content-Type"].startswith(
            "text/event-stream"
        )
        for _ in range(2):
            line = res.readline()
            assert line.startswith(b"data:") and peer.encode() not in line
            sample = json.loads(line[5:])
            assert sample["collecting"] and sample["alerts"]["denied"]
            assert res.readline().strip() == b""
        assert sample["requests"] > 0 and sample["sent"] > 0 and sample["latest"]
    finally:
        stream.close()
    print(
        "Live stream, bandwidth, alert timestamps and scoped reports passed", flush=True
    )

    state = api("shop")
    policy = state["policy"]
    api(
        "shop", "PUT", {"expected_revision": 1, "policy": {**policy, "quotas": {}}}, 422
    )
    for group in ("vpn", "proxy", "tor", None):
        policy["networks"] = {group: [peer]} if group else {}
        update = {"expected_revision": state["revision"], "policy": policy}
        state = api("shop", "PUT", update)
        api("shop", "PUT", update, 409)
        eventually(
            lambda desired=state["revision"]: api("shop")["agent_revision"] == desired,
            10,
        )
        assert visit()[0] == (403 if group else 200)
        assert visit(host="community.test")[0] == 200
    print(
        "Rate limits, bans, CIDRs, policy propagation and conflicts passed", flush=True
    )

    def sql(query):
        return compose("exec", "-T", "db", "psql", "-U", "waf", "-qAt", "-c", query)

    # Exercise real receiver leases without contacting an external endpoint.
    claim = (ROOT / "agent/src/bin/control/claim.sql").read_text()
    sql("""
        INSERT INTO hook_targets VALUES ('incident','demo');
        INSERT INTO audit(site,operation,subject,detail)
        VALUES ('lease-test','Automatic incident','local','summary'),
               ('lease-test','Operator note','local','private');
        DELETE FROM hook_targets;
    """)

    def claim_event(target):
        return sql(
            "PREPARE acquire(text,bytea,text[]) AS "
            + claim
            + f"; EXECUTE acquire('incident','{target}',ARRAY['lease-test'])"
        )

    assert not claim_event("different")
    leased = claim_event("demo")
    assert "summary" in leased and "private" not in leased
    assert not claim_event("demo")
    sql("UPDATE deliveries SET due=now() WHERE site='lease-test'")
    retried = claim_event("demo")
    assert retried.split("|")[0] == leased.split("|")[0] and "|2|" in retried
    sql(
        "DELETE FROM deliveries WHERE site='lease-test'; DELETE FROM audit WHERE site='lease-test'"
    )

    series = (ROOT / "agent/src/bin/control/series.sql").read_text()
    live = (ROOT / "agent/src/bin/control/live.sql").read_text()
    counts = sql(
        """
        BEGIN;
        INSERT INTO traffic(site,request_id,at,client,method,route,status,action,reason,ms,sent)
        SELECT 'rollup-test','test-'||i,date_trunc('milliseconds',now())-i*interval '1 millisecond',
            'test','GET','pages',200,'allowed','allow',1,42
        FROM generate_series(0,18000) i;
        INSERT INTO traffic(site,request_id,at,client,method,route,status,action,reason,ms)
        VALUES ('rollup-test','missing',now(),'test','GET','pages',403,'blocked','custom',1);
        PREPARE counts(text,bigint) AS """
        + series
        + """;
        PREPARE live(text) AS """
        + live
        + """;
        EXECUTE live('rollup-test');
        DELETE FROM traffic WHERE site='rollup-test' AND request_id='missing';
        EXECUTE live('rollup-test');
        EXECUTE counts('rollup-test',900);
        DELETE FROM traffic WHERE site='rollup-test';
        SELECT count(*) FROM traffic_seconds WHERE site='rollup-test';
        ROLLBACK;
    """
    ).splitlines()
    missing, complete = map(json.loads, counts[:2])
    assert (
        missing["sent"] is None
        and missing["denied"] == 1
        and missing["requests"] == 10001
    )
    assert complete["requests"] == 10000 and complete["sent"] == 420000
    assert sorted(counts[2:-1]) == ["0|allowed|allow|15000", "1|allowed|allow|3001"]
    assert counts[-1] == "0"
    print(
        "Webhook leases, destination isolation, live byte counts and series retention passed",
        flush=True,
    )

    # A saved policy must reach the agent without another publish, even if writing
    # the snapshot fails after the commit.
    def publications():
        return sql(
            "SELECT operation FROM audit WHERE site='shop' AND subject='Revision "
            f"{state['revision'] + 1}' ORDER BY seq"
        ).split("\n")

    sql(
        "CREATE TABLE held AS SELECT * FROM revisions WHERE site='community';"
        "DELETE FROM revisions WHERE site='community'"
    )
    update = {"expected_revision": state["revision"], "policy": policy}
    api("shop", "PUT", update, 503)
    assert publications() == ["Policy saved"]
    sql("INSERT INTO revisions SELECT * FROM held; DROP TABLE held")
    eventually(lambda: api("shop")["agent_revision"] == state["revision"] + 1, 15)
    eventually(lambda: publications() == ["Policy saved", "Policy published"])
    state = api("shop")

    # Stalled viewer reads, abandoned or not, must leave room for operator work.
    lock = subprocess.Popen(
        ["docker", "compose", *COMPOSE_FILES, "-p", PROJECT, "exec", "-T", "db"]
        + ["psql", "-U", "waf", "-qAt", "-c"]
        + ["BEGIN; LOCK TABLE traffic; SELECT pg_sleep(6); COMMIT"],
        cwd=ROOT,
        env=ENV,
        stdout=subprocess.DEVNULL,
    )
    try:
        eventually(
            lambda: (
                sql(
                    "SELECT count(*) FROM pg_locks WHERE granted"
                    " AND mode='AccessExclusiveLock' AND relation='traffic'::regclass"
                )
                == "1"
            )
        )
        for _ in range(8):
            stalled = http.client.HTTPConnection("127.0.0.1", admin, timeout=0.1)
            stalled.request(
                "GET",
                "/v1/sites/shop/events?window=7d",
                headers={"Authorization": f"Bearer {viewer}"},
            )
            try:
                stalled.getresponse()
                raise AssertionError("The read was expected to stall")
            except TimeoutError:
                pass
            finally:
                stalled.close()
        assert api("shop/thresholds")["denied"]
        update["expected_revision"] = state["revision"]
        state = api("shop", "PUT", update)
        api("shop/bans", "POST", {"address": "192.0.2.77", "seconds": 60}, 204)
        api("shop/bans/192.0.2.77", "DELETE", expected=204)
        assert lock.poll() is None, "The lock ended before the checks"
    finally:
        lock.wait(timeout=20)
    eventually(lambda: api("shop/events?window=7d")["events"])
    print(
        "Publication recovery and operator work during stalled reads passed",
        flush=True,
    )

    assert api("shop/revisions/1")["policy"]["networks"] == {}
    assert api("shop/revisions/2")["policy"]["networks"]["vpn"]

    # Exercise live feed replacement on this disposable project's state volume.
    # Real downloads are disabled here so no external data can affect this test.
    def replace_feeds(data):
        replace = "cat > /state/test.json && mv /state/test.json /state/feeds.json"
        inside("control", replace, data=json.dumps(data))

    def publish_rules(rules):
        nonlocal state
        policy["rules"] = rules
        state = api(
            "shop", "PUT", {"expected_revision": state["revision"], "policy": policy}
        )
        eventually(lambda: api("shop")["agent_revision"] == state["revision"])

    cidr = peer + ("/128" if ":" in peer else "/32")
    watch = {"id": "watch", "action": "observe", "path": "/private", "route": "pages"}
    block = {
        "id": "deny-post",
        "action": "block",
        "route": "pages",
        "method": "POST",
        "network": cidr,
        "path": "/private",
        "user_agent": "Mozilla",
    }
    exception = dict(
        id="scheduled",
        action="except",
        route="pages",
        **{"except": "bots"},
        method="GET",
        network=cidr,
        owner="demo",
        expires=int(time.time()) + 300,
    )
    for bad in [
        [watch, watch],
        [dict(watch, action="monitor")],
        [dict(watch, accept="not-a-type")],
        [dict(watch, content_type="text/*")],
        [dict(block, route="missing")],
        [dict(exception, expires=None)],
        [dict(exception, network=None)],
        [dict(watch, path="/../x")],
        [dict(watch, bot_source="fake")],
    ]:
        api(
            "shop",
            "PUT",
            {
                "expected_revision": state["revision"],
                "policy": {**policy, "rules": bad},
            },
            422,
        )

    def matched(rule):
        return api("shop/events?q=" + rule)["events"]

    monitor = dict(
        block,
        id="uptime",
        action="monitor",
        accept="text/html",
        content_type="application/json",
    )
    publish_rules([monitor])
    assert (
        visit(
            "/private", body="{}", Accept="text/plain", **{"X-Waf-Accept": "text/html"}
        )[0]
        == 200
    )
    assert (
        visit(
            "/private",
            body="{}",
            Accept="text/plain, TEXT/HTML;q=0.5",
            **{"Content-Type": "application/json; charset=utf-8"},
        )[0]
        == 200
    )
    eventually(lambda: matched("uptime"))
    assert len(matched("uptime")) == 1 and matched("uptime")[0]["action"] == "observed"
    assert matched("uptime")[0]["reason"] == "monitor"
    publish_rules([watch, block, exception])
    assert visit("/private/child?ignored=1")[0] == 200
    eventually(lambda: matched("watch"))
    assert matched("watch")[0]["action"] == "observed"
    assert visit("/private/child", body="{}")[0] == 403
    assert visit("/pr%69vate", body="{}")[0] == 403
    assert visit("/privateer", body="{}")[0] == 200
    assert visit("/?next=/private", body="{}")[0] == 200
    eventually(lambda: matched("deny-post"))
    assert matched("deny-post")[0]["reason"] == "custom"
    assert visit(ua="ExampleBot")[0] == 200
    assert visit(ua="ExampleBot", body="{}")[0] == 403
    assert visit("/login", ua="ExampleBot")[0] in (403, 429)
    assert not api("community/events?q=deny-post")["events"]
    api("shop/bans", "POST", {"address": peer, "seconds": 60}, 204)
    assert visit(ua="ExampleBot")[0] == 403
    api("shop/bans/" + peer, "DELETE", expected=204)
    html = {"id": "no-html", "action": "block", "route": "pages", "accept": "text/html"}
    publish_rules([html])
    # A byte outside ASCII must not hide the header from the rule.
    for accept in ("text/html", "text/html, x/\xe9"):
        assert visit(Accept=accept)[0] == 403, accept
    assert visit(Accept="application/json")[0] == 200
    crawler = {**exception, "bot_source": "google", "network": None}
    publish_rules([crawler])
    assert visit(ua="ExampleBot")[0] == 403
    now = int(time.time())
    replace_feeds(
        {
            "google": {
                "group": "bots",
                "ranges": [cidr],
                "updated": now,
                "expires": now + 60,
            }
        }
    )
    eventually(lambda: visit(ua="ExampleBot")[0] == 200)
    eventually(lambda: matched("google"))
    assert matched("google")[0]["bot_source"] == "google"
    assert matched("google")[0]["rule_id"] == "scheduled"
    assert [v["id"] for v in api(client_path)["intel"]["sources"]] == ["google"]
    groups = api("shop/bots?window=7d", auth="viewer")["groups"]
    assert {g["source"] for g in groups} == {"unlisted", "google"}
    for group in groups:
        selected = api("shop/events?crawler=" + group["source"])["events"]
        assert len(selected) == group["total"]
        assert (
            sum(e["action"] in ("blocked", "limited") for e in selected)
            == group["denied"]
        )
    assert not api("community/events?crawler=google")["events"]
    replace_feeds(
        {
            "google": {
                "group": "bots",
                "ranges": [cidr],
                "updated": now - 120,
                "expires": now - 1,
            }
        }
    )
    eventually(lambda: not api(client_path)["intel"]["sources"], 5)
    assert api("shop/events?crawler=listed")["events"]
    replace_feeds({})
    print(
        "Client privacy, current IP intelligence, expiry and bot history passed",
        flush=True,
    )
    eventually(lambda: visit(ua="ExampleBot")[0] == 403)
    publish_rules([dict(exception, expires=now - 10)])
    assert visit(ua="ExampleBot")[0] == 403
    publish_rules([])
    assert visit("/private", body="{}")[0] == 200
    print(
        "Ordered custom rules, exceptions, crawler IPs, expiry and removal passed",
        flush=True,
    )

    assert policy["filters"]["malicious"] == "observe"
    policy["filters"]["malicious"] = "block"
    state = api(
        "shop", "PUT", {"expected_revision": state["revision"], "policy": policy}
    )
    eventually(lambda: api("shop")["agent_revision"] == state["revision"])
    assert visit()[0] == 200
    prefix = "/128" if ":" in peer else "/32"
    now = int(time.time())
    replace_feeds(
        {
            "fixture": {
                "group": "malicious",
                "ranges": [peer + prefix],
                "updated": now,
                "expires": now + 60,
            }
        }
    )
    eventually(lambda: visit()[0] == 403, 5)
    assert visit(host="community.test")[0] == 200
    eventually(lambda: api("shop/events?action=blocked&reason=malicious")["events"])
    eventually(
        lambda: api("community/events?action=observed&reason=malicious")["events"]
    )
    replace_feeds({})
    eventually(lambda: visit()[0] == 200, 5)
    print(
        "Malicious feed reload, per-site blocking, observation and removal passed",
        flush=True,
    )
    assert visit(body='{"input":"<script>alert(1)</script>"}')[0] == 403
    eventually(lambda: api("shop/events?q=949110")["events"][0]["crs_strikes"] == 2)
    assert not api("shop/bans")
    print(
        "Site-scoped CRS search and observation-only strike history passed", flush=True
    )
    original = api("shop")["policy"]

    def publish_guard(policy, expected=200):
        change = api(
            "shop",
            "PUT",
            {"expected_revision": api("shop")["revision"], "policy": policy},
            expected,
        )
        if expected == 200:
            eventually(lambda: api("shop")["agent_revision"] == change["revision"])

    guard = {"routes": ["pages"], "threshold": 20, "mode": "observe", "attack_until": 0}
    trial = {
        **original,
        "filters": {**original["filters"], "bots": "observe"},
        "defense": guard,
    }
    for invalid in [
        {"routes": ["unknown"]},
        {"threshold": 0},
        {"attack_until": int(time.time()) + 90000},
    ]:
        publish_guard({**trial, "defense": {**guard, **invalid}}, 422)
    publish_guard(trial)
    bot = {"ua": "ExampleBot", "Accept": "text/html"}
    assert visit(**bot)[0] == 200
    eventually(
        lambda: any(
            "bot" in (e.get("risk") or {}).get("signals", [])
            for e in api("shop/events?reason=bots")["events"]
        )
    )
    guard["mode"] = "challenge"
    publish_guard(trial)
    status, headers, html = visit(**bot)
    assert status == 403 and "no-store" in headers["Cache-Control"]
    ticket = re.search(rb'data-ticket="([a-f0-9.]+)"', html)[1].decode()
    exchange = {"body": "{}", "X-Waf-Ticket": ticket}
    assert visit("/_waf_verify", **exchange)[0] == 403
    assert visit("/_waf_verify", host="community.test", **bot, **exchange)[0] == 403
    verified = visit("/_waf_verify", **bot, **exchange)
    assert verified[0] == 204
    assert visit("/_waf_verify", **bot, **exchange)[0] == 403
    cookie = verified[1]["Set-Cookie"].split(";")[0]
    assert cookie.startswith("__Host-waf_clearance=")
    assert visit(Cookie=cookie, **bot)[0] == 200
    api("shop/bans", "POST", {"address": peer, "seconds": 60}, 204)
    assert visit(Cookie=cookie, **bot)[0] == 403
    api("shop/bans/" + peer, "DELETE", expected=204)
    guard.update(mode="off", attack_until=int(time.time()) + 12)
    trial["quotas"] = {**original["quotas"], "pages": {"requests": 2, "seconds": 2}}
    publish_guard(trial)
    eventually(lambda: visit(Cookie=cookie, **bot)[0] == 403, 5)
    assert visit(host="community.test")[0] == 200
    status, _, plain = visit(body="{}")
    assert status == 403 and b"data-ticket" not in plain
    html = visit(Accept="text/html")[2]
    exchange["X-Waf-Ticket"] = re.search(rb'data-ticket="([a-f0-9.]+)"', html)[
        1
    ].decode()
    cookie = visit("/_waf_verify", **exchange)[1]["Set-Cookie"].split(";")[0]
    assert visit(Cookie=cookie)[0] == 200
    assert visit(Cookie=cookie)[0] == 429
    eventually(lambda: visit()[0] == 200, 16)
    assert time.time() >= guard["attack_until"]
    publish_guard(original)
    print(
        "Risk evidence, ticket binding and replay, bans, reduced quotas and automatic expiry passed",
        flush=True,
    )

    def resources(endpoint="/v1/resources", authorized=True):
        conn = http.client.HTTPConnection("127.0.0.1", admin, timeout=5)
        try:
            conn.request(
                "GET",
                endpoint,
                headers={"Authorization": f"Bearer {viewer}"} if authorized else {},
            )
            res = conn.getresponse()
            assert res.status == (200 if authorized else 401)
            raw = res.read().decode()
            assert viewer not in raw and peer not in raw
            if endpoint == "/metrics" and authorized:
                assert res.headers["Content-Type"].startswith("text/plain")
                return raw
            return json.loads(raw)
        finally:
            conn.close()

    for endpoint in ("/metrics", "/v1/resources"):
        resources(endpoint, False)
    stats = resources()
    assert stats["redis_bytes"] > 0 and stats["redis_limit"] == 128 * 1024 * 1024
    assert (
        stats["pool_max"] >= stats["pool_busy"]
        and stats["postgres_seconds"] is not None
    )
    for service in ("control", "agent", "collector"):
        assert stats[service]["memory_bytes"] > 0 and stats[service]["cpu_cores"] >= 0
    assert 'waf_dependency_up{service="redis"} 1' in resources("/metrics")
    compose("stop", "-t", "2", "collector")
    assert visit()[0] == 200 and visit(ua="ExampleBot")[0] == 403
    eventually(lambda: resources()["collector"] is None, 16)
    assert 'waf_heartbeat_fresh{service="collector"} 0' in resources("/metrics")

    # Closed loopback port makes each delivery fail locally. Force a restart
    # during the first lease, then expire that lease to exercise recovery.
    def restart_hooks(port):
        nonlocal admin
        endpoint = f"https://127.0.0.1:{port}/"
        ENV.update(WAF_ALERT_WEBHOOK=endpoint, WAF_REPORT_WEBHOOK=endpoint)
        compose(
            "up",
            "--no-build",
            "--no-deps",
            "--force-recreate",
            "-d",
            "-t",
            "1",
            "control",
        )
        admin = int(compose("port", "control", "8000").split(":")[-1])
        eventually(lambda: api("shop/schedule")["webhook"])

    restart_hooks(1)
    api("shop/schedule", "PUT", {"cadence": "daily", "deliver": True})
    sql(
        "INSERT INTO audit(site,operation,subject,detail) VALUES ('shop','Automatic incident','fixture','summary')"
    )

    def claimed():
        return (
            sql("SELECT count(*) FROM deliveries WHERE attempts=1 AND site='shop'")
            == "2"
        )

    eventually(claimed)
    restart_hooks(2)
    sql("UPDATE deliveries SET due=now(),attempts=5 WHERE site='shop'")
    assert (
        sql(
            "SELECT count(*) FROM deliveries d JOIN hook_targets t ON d.target=t.target"
        )
        == "0"
    )
    restart_hooks(1)
    eventually(lambda: sql("SELECT count(*) FROM deliveries WHERE site='shop'") == "0")
    assert api("shop/schedule")["archive"][0]["delivery"] == "failed"
    print(
        "Incident and report retries survive restart and remain bound to the receiver",
        flush=True,
    )

    compose("stop", "-t", "2", "db")
    eventually(lambda: resources()["postgres_seconds"] is None, 10)
    assert resources()["agent"] and resources()["redis_seconds"] is not None
    assert 'waf_dependency_up{service="postgres"} 0' in resources("/metrics")
    print(
        "Authenticated resource metrics, stale heartbeat and partial outage passed",
        flush=True,
    )
    compose("stop", "-t", "2", "control")
    assert visit()[0] == 200 and visit(ua="ExampleBot")[0] == 403
    compose("stop", "-t", "2", "cache")
    assert visit()[0] == 503
    compose("start", "cache")
    eventually(lambda: visit()[0] == 200)
    compose("stop", "-t", "2", "limits")
    assert visit()[0] == 503
    compose("start", "limits")
    eventually(lambda: visit()[0] == 200)
    compose("stop", "-t", "2", "agent")
    assert visit()[0] == 503
    print("Control outage, Redis failure and recovery, and agent failure passed")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    try:
        compose("up", "--no-build", "-d")
        run()
    except subprocess.CalledProcessError as error:
        print(error.output)
        raise
    finally:
        compose("down", "-v", "-t", "2")
