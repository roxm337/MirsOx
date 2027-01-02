"""Exercise what MirsOx records about itself. Every request here is synthetic."""

import hashlib
import json
import re
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

from recovery import Recovery
from verify import (
    COMPOSE_FILES,
    ENV,
    PROJECT,
    ROOT,
    WORKERS,
    compose,
    eventually,
    inside,
    workers,
)

PAYLOAD = '{"input":"<script>alert(1)</script>"}'
TYPED = ["-H", "Content-Type: application/json", "-d"]


def raw(*args, expect=0):
    done = subprocess.run(
        ["docker", "compose", *COMPOSE_FILES, "-p", PROJECT, *args],
        cwd=ROOT,
        env=ENV,
        capture_output=True,
        check=False,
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


def resources():
    return json.loads(fetch("v1/resources"))


def restart(service):
    # Compose would run bootstrap again.
    subprocess.run(
        ["docker", "restart", "--time", "5", compose("ps", "-aq", service)],
        check=True,
        stdout=subprocess.DEVNULL,
    )


def new_workers():
    """Each nginx worker loses its first record after the collector restarts."""
    old = workers()
    raw("exec", "-T", "gateway", "nginx", "-s", "reload")
    eventually(lambda: workers() and not old & workers())


def metric(name):
    """The value of one metric line, labels included, or None if it is absent."""
    for line in fetch("metrics").splitlines():
        if line.rsplit(" ", 1)[0] == name:
            return float(line.rsplit(" ", 1)[1])


def warned(condition):
    return any(w["condition"] == condition for w in resources()["warnings"])


def flood(path, count):
    raw(
        *["exec", "-T", "gateway", "curl", "-sk", "--parallel", "--resolve"],
        *["shop.test:8443:127.0.0.1", "-A", "Mozilla/5.0", "-o", "/dev/null"],
        *["-X", "POST", f"https://shop.test:8443{path}[1-{count}]"],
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


def attribution():
    config = hashlib.sha256((ROOT / "demo/sites.toml").read_bytes()).hexdigest()
    curl("/allowed")
    curl("/", *TYPED, PAYLOAD)
    eventually(lambda: len(events("reason=inspection&route=pages")) == 6)
    state = json.loads(fetch("v1/sites/shop"))
    assert state["generation"] == config[:16]
    change = {"expected_revision": state["revision"], "policy": state["policy"]}
    revision = json.loads(fetch("v1/sites/shop", "PUT", change, "admin"))["revision"]
    eventually(lambda: json.loads(fetch("v1/sites/shop"))["agent_revision"] == revision)
    curl("/allowed")
    eventually(lambda: len(events("action=allowed")) == 2)
    new, old = events("action=allowed")
    assert (old["revision"], new["revision"]) == (state["revision"], revision)
    # CRS refused this one before the policy check, so no revision took part.
    refused = events("reason=inspection&route=pages")[0]
    assert refused["revision"] is None
    [stopped, *_] = events("reason=response")
    assert stopped["revision"] == state["revision"]
    # Compare with what the running gateway reports about itself.
    started = raw("logs", "--no-log-prefix", "gateway")
    [modsecurity] = set(re.findall(r"libmodsecurity3 version ([\d.]+)", started))
    nginx = raw("exec", "-T", "gateway", "sh", "-c", "nginx -v 2>&1")
    rules = "/etc/modsecurity.d/owasp-crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf"
    text = raw("exec", "-T", "gateway", "cat", rules)
    [crs] = set(re.findall(r"ver:'OWASP_CRS/([\d.]+)'", text))
    engine = (
        f"nginx {nginx.strip().split('/')[1]}, ModSecurity {modsecurity}, CRS {crs}"
    )
    for event in (new, old, refused, stopped):
        assert event["generation"] == config[:16]
        assert event["engine"] == engine, (event["engine"], engine)
    sql(
        "INSERT INTO traffic(site,request_id,at,client,method,route,status,action,reason,ms)"
        " VALUES('shop','before-upgrade',now(),'x','GET','pages',200,'observed','bots',1)"
    )
    [earlier] = events("q=before-upgrade")
    assert [earlier[key] for key in ("revision", "generation", "engine")] == [None] * 3
    print("Events name the policy, configuration and engine that decided", flush=True)


MARK = "zz-private"
ADDRESS = "127.0.0.77"


def confidential():
    """Send marked data everywhere a visitor can put it, on every kind of outcome."""
    fields = ["--interface", ADDRESS]
    for name in ("Authorization: Bearer", "Cookie: session=", "Referer:", "X-Custom:"):
        fields += ["-H", f"{name} {MARK}-{name[:3]}"]
    body = json.dumps({"name": MARK + "-body"})
    attack = json.dumps({"input": f"<script>{MARK}</script>"})
    path = f"/{MARK}-path?q={MARK}-query"
    assert curl(path, *fields) == 200
    assert curl(path, *fields, *TYPED, body) == 200
    assert curl(path, *fields, agent=f"ExampleBot {MARK}") == 403
    assert curl(path, *fields, *TYPED, attack) == 403
    assert curl(path + "&x=<script>alert(1)</script>", *fields) == 403
    assert curl(f"/{MARK}//path?q={MARK}", *fields) == 400
    curl(f"/listing?q={MARK}-query", *fields)
    curl(f"/_waf_verify?q={MARK}", *fields, "-X", "POST")


def clean(text, where):
    assert text and MARK not in text.lower(), where
    assert not re.search(rf"(?<![\d.]){re.escape(ADDRESS)}(?!\d)", text), where


def privacy():
    confidential()
    eventually(lambda: len(events("reason=response")) == 5)
    eventually(lambda: metric("waf_gateway_severe_errors_total"))
    for service in compose("ps", "--services").split():
        if logs := raw("logs", "--no-log-prefix", service):
            clean(logs, service)
    for path in ("metrics", "v1/resources", "v1/sites/shop/events?limit=500"):
        clean(fetch(path), path)
    for view in ("overview", "report?window=24h", "live-snapshot"):
        clean(fetch("v1/sites/shop/" + view), view)
    recovery = Recovery([*COMPOSE_FILES, "-p", PROJECT], ENV)
    with tempfile.TemporaryDirectory() as folder:
        backup = Path(folder) / "backup"
        recovery.backup(backup)
        with (backup / "waf.dump").open("rb") as dump:
            restore = ["exec", "-T", "db", "pg_restore", "-f", "-"]
            text = recovery.run(*restore, stdin=dump).decode()
    assert "COPY public.traffic " in text
    clean(text, "backup")
    print("Logs, API, metrics and backup hold no visitor data", flush=True)


def evidence():
    # Attacks on the verification endpoint must not hold their place in the evidence table.
    # Those that CRS refused are events without a route. The burst limit refuses the rest.
    flood("/_waf_verify?q=<script>alert(1)</script>&n=", 200)
    eventually(lambda: resources()["collection"]["coverage"]["received"] >= 200)
    assert resources()["collection"]["evidence_pending"] == 0
    # A byte outside UTF-8 must not separate a block from its rule.
    curl("/", "-H", "Referer: \udcff", "-H", "Content-Type: text/plain", "-d", PAYLOAD)
    curl("/?q=<script>alert(1)</script>", "-H", "Referer: \udcff")
    # Neither must a header that looks like part of the connector message.
    for text in ('[file "', '[unique_id "x"]', '[hostname "'):
        curl("/", "-H", f"Referer: {text}", *TYPED, PAYLOAD)
    eventually(lambda: len(events("reason=inspection&route=pages")) == 5)
    for event in events("reason=inspection&route=pages"):
        assert event["crs"]["blocking_rule"] == 949110, event
    assert metric("waf_crs_evidence_missing_total") == 0
    print("CRS evidence survives floods and unusual bytes", flush=True)


def coverage():
    def settled():
        c = resources()["collection"]["coverage"]
        return c["requests"] == c["received"] + c["missing"] and c["requests"]

    # nginx accepts any method length. Such a request used to vanish from the totals.
    assert curl("/", "-X", "A" * 4500) == 403
    eventually(lambda: events("q=other"))
    raw("exec", "-T", "gateway", "curl", "-sk", "https://127.0.0.1:8443/", expect=None)
    raw("exec", "-T", "gateway", "curl", "-s", "http://127.0.0.1:8443/", expect=None)
    eventually(lambda: metric('waf_records_discarded_total{cause="unknown_site"}') == 1)
    eventually(settled)
    before = resources()["collection"]
    assert before["coverage"]["missing"] == 0 and not before["gaps"], before
    assert metric("waf_records_missing_total") == 0
    total = before["coverage"]["requests"]
    assert metric("waf_gateway_requests_total") == total

    # nginx counts a readiness check that it answers too late. That is not a lost record.
    stall = f"set -- $({WORKERS}); kill -STOP $@; sleep 7; kill -CONT $@"
    raw("exec", "-T", "gateway", "sh", "-c", stall)
    assert curl("/after-stall") == 200
    eventually(lambda: resources()["collection"]["coverage"]["requests"] > total)
    # A shortfall counts as a loss after two checks agree.
    time.sleep(11)
    after = resources()["collection"]
    assert after["coverage"]["missing"] == 0 and not after["gaps"], after

    # Docker can stop the check at any moment, and the folder of its notes can fill up.
    # It starts again from here, without taking its own earlier requests for lost records.
    for damage in ("rm /tmp/waf-probes", "echo '1 x' > /tmp/waf-probes"):
        epoch = resources()["collection"]["coverage"]["epoch"]
        raw("exec", "-T", "gateway", "sh", "-c", damage)
        eventually(
            lambda e=epoch: resources()["collection"]["coverage"]["epoch"] != e, 20
        )
        assert curl("/after-damage") == 200
        time.sleep(11)
        after = resources()["collection"]
        assert after["coverage"]["missing"] == 0 and not after["gaps"], after

    compose("stop", "-t", "5", "collector")
    for _ in range(12):
        assert curl("/unrecorded") == 200
    eventually(lambda: warned("collector"), 40)
    # Until it returns, nobody knows what is missing. The console says so.
    [gap] = json.loads(fetch("v1/sites/shop/overview?window=1h"))["gaps"]
    assert gap["cause"] == "unverified" and gap["to"] - gap["from"] < 60, gap
    restart("collector")
    eventually(lambda: metric("waf_records_missing_total") == 12, 40)
    new_workers()
    [gap] = resources()["collection"]["gaps"]
    assert gap["cause"] == "not_received" and gap["events"] == 12, gap
    assert 0 < gap["to"] - gap["from"] < 120, gap
    shown = {"from": gap["from"], "to": gap["to"], "cause": "not_received"}
    for view in ("overview?window=1h", "report?window=24h"):
        for site in ("shop", "community"):
            assert json.loads(fetch(f"v1/sites/{site}/{view}"))["gaps"] == [shown]
    eventually(lambda: warned("events_missing"))
    print("Lost records are counted and shown with their period", flush=True)


def redis(command):
    secret = (ROOT / ".runtime/redis_limits").read_text().strip()
    return subprocess.run(
        ["docker", "compose", *COMPOSE_FILES, "-p", PROJECT]
        + ["exec", "-T", "limits", "redis-cli"],
        cwd=ROOT,
        env=ENV,
        text=True,
        capture_output=True,
        check=True,
        input=f"AUTH agent {secret}\n{command}\n",
    ).stdout


def quota_store():
    eventually(lambda: metric('waf_dependency_up{service="redis_limits"}') == 1)
    limits = resources()["limits"]
    assert limits["bytes"] and limits["limit"] == 3 * 1024 * 1024, limits
    assert resources()["cache"]["limit"] == 128 * 1024 * 1024
    evicted = 'waf_redis_evicted_keys_total{store="limits"}'
    assert metric(evicted) == 0
    keys = "redis.call('ZADD','waf:v1:shop:quota:pages:'..i,1,i)"
    loaded = redis(f'SCRIPT LOAD "for i=1,60000 do {keys} end"')
    redis("EVALSHA " + loaded.split()[-1] + " 0")
    eventually(lambda: metric(evicted))
    eventually(lambda: warned("quota_evictions"))
    assert metric('waf_redis_evicted_keys_total{store="cache"}') == 0
    assert [curl("/login") for _ in range(4)] == [200, 200, 200, 429]
    started = metric('waf_redis_start_time_seconds{store="limits"}')
    compose("restart", "-t", "2", "limits")
    eventually(lambda: warned("quota_reset"))
    assert metric('waf_redis_start_time_seconds{store="limits"}') > started

    # Control can observe the restart before the agent reconnects. Only a
    # fail-closed response is transient. A retained quota (429) must fail.
    def quota_ready():
        code = curl("/login")
        assert code in (200, 503), code
        return code == 200

    eventually(quota_ready, 10)
    stages = 'waf_stage_duration_seconds_count{stage="redis_limits"}'
    eventually(lambda: metric(stages))
    buckets = 'waf_stage_duration_seconds_bucket{stage="redis_limits",le="+Inf"}'
    eventually(lambda: metric(buckets) == metric(stages))
    print("Quota store evictions and restarts are visible on their own", flush=True)


def database_outage():
    compose("stop", "-t", "2", "db")
    confidential()
    eventually(lambda: resources()["buffer"]["pending"] >= 7, 20)
    show = "cat /buffer/status.json; gzip -dcf /buffer/*.batch*"
    buffered = inside("collector", show)
    assert '"clients"' in buffered
    clean(buffered, "buffer")
    eventually(lambda: warned("postgres"), 40)
    assert metric('waf_warning{condition="postgres"}') == 1
    assert metric("waf_gateway_ready") == 1
    assert metric("waf_event_buffer_oldest_age_seconds") >= 5
    logs = compose("logs", "--no-log-prefix", "control")
    assert "Warning: PostgreSQL does not answer" in logs
    assert resources()["collector"]["gateway"]["request"]["count"]
    # The receiver is a closed port. The attempt shows that no database was needed.
    eventually(lambda: "Delivery failed for a system warning" in raw("logs", "control"))

    # Fill the buffer with copies, up to its limit of 4,096 files.
    copies = (
        "cd /buffer; set -- *.batch*; n=$(ls | grep -c batch); i=100;"
        ' while [ "$n" -lt 4096 ]; do cp "$1" "$(printf %020d $i)-${1#*-}";'
        " i=$((i+1)); n=$((n+1)); done"
    )
    inside("collector", copies)
    restart("collector")
    eventually(lambda: (resources()["buffer"] or {}).get("files") == 4096)
    eventually(lambda: warned("buffer"), 40)
    new_workers()
    eventually(lambda: curl("/too-much") == 200 and resources()["buffer"]["dropped"])
    gap = resources()["collection"]["gaps"][-1]
    assert (gap["cause"], gap["sites"]) == ("buffer_full", ["shop"]), gap
    # Restarted without a database, control waits for it and still warns.
    restart("control")
    message = "Warning: PostgreSQL does not answer"
    eventually(lambda: raw("logs", "control").count(message) == 2, 60)
    restart("db")
    eventually(lambda: resources()["buffer"]["pending"] == 0, 90)
    assert metric('waf_records_discarded_total{cause="duplicate"}') > 3000
    eventually(lambda: not warned("postgres") and not warned("buffer"), 40)
    assert "Resolved: PostgreSQL" in raw("logs", "control")
    causes = [g["cause"] for g in json.loads(fetch("v1/sites/shop/overview"))["gaps"]]
    assert "buffer_full" in causes
    print("Database outage and full buffer are reported without PostgreSQL", flush=True)


def steady(query):
    """The answer once it has stopped changing for three seconds."""
    found = []

    def unchanged():
        found.append(sql(query))
        time.sleep(1)
        return len(found) > 3 and len(set(found[-4:])) == 1

    eventually(unchanged)
    return found[-1]


def enforcement_failures():
    for service, condition in (
        ("cache", "ban_store"),
        ("limits", "quota_store"),
        ("agent", "gateway"),
    ):
        # Every one of these outages also makes the gateway not ready.
        eventually(lambda: not warned("gateway") and metric("waf_gateway_ready"), 40)
        before = len(events("action=error"))
        compose("stop", "-t", "2", service)
        assert curl("/") == 503, service
        eventually(lambda n=before: len(events("action=error")) == n + 1)
        assert events("action=error")[0]["reason"] == "unavailable", service
        eventually(lambda c=condition: warned(c), 40)
        assert metric("waf_gateway_ready") == 0, service
        restart(service)
        eventually(lambda: curl("/") == 200, 10)
    count = "SELECT count(*) FROM traffic WHERE action='allowed'"
    # The last visit above can still be on its way to the database.
    stored = steady(count)
    compose("stop", "-t", "2", "control")
    assert curl("/") == 200 and curl("/", agent="ExampleBot") == 403
    eventually(lambda: int(sql(count)) == int(stored) + 1)
    restart("control")
    print("Failures of the enforcement path refuse requests and warn", flush=True)


def health_checks():
    for service in ("agent", "control", "collector"):
        raw("exec", "-T", service, "healthcheck", service)
    for container in compose("ps", "-aq").split():
        info = json.loads(subprocess.check_output(["docker", "inspect", container]))[0]
        assert info["HostConfig"]["LogConfig"]["Config"]["max-size"] == "10m", container
    # The socket files stay on their volumes. Only a running process may pass.
    compose("stop", "-t", "2", "agent", "collector", "control")
    for service, socket in (
        ("agent", "/run/waf/agent.sock"),
        ("collector", "/telemetry/edge.sock"),
        ("control", "/state/policy.json"),
    ):
        once = ["run", "--rm", "-T", "--no-deps", "--entrypoint"]
        inside(service, f"test -e {socket}")
        raw(*once, "healthcheck", service, service, expect=1)
    print("Health checks need an answer from a running process", flush=True)


def run():
    evidence()
    response_blocks()
    attribution()
    coverage()
    privacy()
    quota_store()
    database_outage()
    enforcement_failures()
    health_checks()


def main():
    try:
        compose("up", "--no-build", "-d", "--wait", "--wait-timeout", "90")
        run()
    except subprocess.CalledProcessError as error:
        print(error.output)
        raise
    finally:
        compose("down", "-v", "-t", "2")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    ENV.update(WAF_DBIP_UPDATES="0", WAF_ALERT_WEBHOOK="https://127.0.0.1:1/")
    with tempfile.NamedTemporaryFile("w", suffix=".json") as override:
        # A small quota store fills up quickly.
        flags = ["--maxmemory", "3mb", "--maxmemory-policy", "allkeys-lru"]
        acl = ["--aclfile", "/run/secrets/limits_acl"]
        command = ["redis-server", *acl, "--save", "", "--appendonly", "no", *flags]
        json.dump({"services": {"limits": {"command": command}}}, override)
        override.flush()
        COMPOSE_FILES.extend(["-f", override.name])
        main()
