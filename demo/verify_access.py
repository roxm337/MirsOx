"""Verify the metrics credential, owner enrollment, access log and account recovery."""

import concurrent.futures
import http.client
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from verify import COMPOSE_FILES, ENV, PROJECT, ROOT, compose, eventually
from verify_accounts import account, code

PRIVATE = [
    "v1/session",
    "v1/sites",
    "v1/access",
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
            conn.request(
                method, "/" + path, json.dumps(body) if body else None, headers
            )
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

    def ready(self):
        self.locate()
        return self.send("v1/login")[0] == 200

    def recreate(self, **settings):
        ENV.update(settings)
        compose(
            *["up", "--no-build", "--no-deps", "--force-recreate", "-d", "-t", "2"],
            "control",
        )
        eventually(self.ready)

    def login(self, user, expected=200, **changes):
        body = {"name": user["name"], "password": user["password"], **changes}
        body.setdefault("code", code(user["key"]))
        result = self("login", method="POST", body=body, expected=expected)
        return result.get("token") or result


def sql(statement):
    return compose(
        *["exec", "-T", "db", "psql", "-U", "waf", "-XqAt", "-v", "ON_ERROR_STOP=1"],
        "-c",
        statement,
    )


@contextmanager
def locked(table, seconds):
    """Hold every query on one table, so concurrent work reaches the same point."""
    lock = subprocess.Popen(
        ["docker", "compose", *COMPOSE_FILES, "-p", PROJECT, "exec", "-T", "db"]
        + ["psql", "-U", "waf", "-qAt", "-c"]
        + [f"BEGIN; LOCK TABLE {table}; SELECT pg_sleep({seconds}); COMMIT"],
        cwd=ROOT,
        env=ENV,
        stdout=subprocess.DEVNULL,
    )
    held = (
        "SELECT count(*) FROM pg_locks WHERE granted AND mode='AccessExclusiveLock'"
        f" AND relation='{table}'::regclass"
    )
    try:
        eventually(lambda: sql(held) == "1")
        yield lock
    finally:
        lock.wait(timeout=20)


def waiting():
    return int(
        sql(
            "SELECT count(*) FROM pg_stat_activity WHERE usename='waf_control'"
            " AND wait_event_type='Lock'"
        )
    )


def create(name, *roles, command="create"):
    password = secrets.token_urlsafe(22)
    output = account(command, name, *roles, password=password)
    return {"name": name, "password": password, "key": output.split()[-1]}


def refused(*args, password="long enough password"):
    """The command must fail. Its output must not contain the password it was given."""
    result = subprocess.run(
        ["docker", "compose", *COMPOSE_FILES, "-p", PROJECT]
        + ["exec", "-T", "control", "control", "account", *args],
        cwd=ROOT,
        env=ENV,
        input=password + "\n",
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode != 0, args
    assert password not in result.stdout + result.stderr
    return result.stderr


def startup_error(*options):
    """Start one more control service with a bad setting. It must stop with an error."""
    result = subprocess.run(
        ["docker", "compose", *COMPOSE_FILES, "-p", PROJECT]
        + ["run", "--rm", "--no-deps", "-T", *options, "control"],
        cwd=ROOT,
        env=ENV,
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    assert result.returncode != 0, options
    return result.stdout + result.stderr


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

    # Migration: both credentials work first, then only the scraper's.
    eventually(console.ready)
    assert scrape(shared["viewer"]) and scrape(old)
    assert json.loads(console.send("v1/login")[2]) == {"shared": True}
    for path in PRIVATE:
        assert console.send(path, old)[0] == 401, path
    assert console("access", shared["admin"]) == []
    console("access", shared["viewer"], expected=403)
    for bad, reason in [
        (shared["viewer"], "Management tokens must differ"),
        (f"{old} {shared['admin']}", "Management tokens must differ"),
        (old[:31], "Invalid metrics token"),
    ]:
        replace(secret, bad)
        error = startup_error()
        assert reason in error and bad not in error, reason
    replace(secret, old + "\n")
    ENV["WAF_SHARED_TOKENS"] = "0"
    for name in shared:
        (folder / f".runtime/{name}_token").unlink()
    subprocess.run([folder / "demo/init.sh"], env=ENV, check=True, capture_output=True)
    assert secret.read_text().strip() == old
    console.recreate()
    assert scrape(old), "Scraping stopped when shared tokens were turned off"
    for name, token in shared.items():
        assert (folder / f".runtime/{name}_token").stat().st_size == 0
        assert not scrape(token) and console.send("v1/sites", token)[0] == 401
    assert console.send("v1/sites", "")[0] == console.send("metrics", "")[0] == 401

    for path in [
        *PRIVATE,
        "metrics/",
        "metrics/x",
        "v1/../metrics",
        "assets/../metrics",
    ]:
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


def check_enrollment(console):
    """The first owner needs no token. A second enrollment is refused, even in a race."""
    assert account("list") == ""
    assert "at least 15" in refused("enroll", "ann", password="too-short")

    def enroll(name):
        try:
            return create(name, command="enroll")
        except subprocess.CalledProcessError:
            return None

    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        with locked("console_accounts", 8):
            jobs = [pool.submit(enroll, name) for name in ("ann", "ben", "cat", "dan")]
            eventually(lambda: waiting() == 4, 7)
        winners = [job.result() for job in jobs if job.result()]
    assert len(winners) == 1 and len(account("list").splitlines()) == 1
    owner = winners[0]
    assert "already exists" in refused("enroll", "late")
    refused("enroll", "late", "shop:operator")
    owner["token"] = console.login(owner)
    assert console.send("metrics", owner["token"])[0] == 200
    session = console("session", owner["token"])
    assert session["grants"] == {"shop": "operator", "community": "operator"}
    assert session["all_sites"] is True and session["activity"] is True
    log = compose("logs", "control", "db")
    assert owner["password"] not in log and owner["key"] not in log
    print("One-time owner enrollment without a shared token passed", flush=True)
    return owner


def check_activity(console, owner):
    """Sign-ins and account changes are recorded, bounded and visible to full operators only."""

    def activity(**match):
        rows = console("access", owner["token"])
        return [r for r in rows if all(r[k] == v for k, v in match.items())]

    assert [r["operation"] for r in activity(account=owner["name"])] == [
        "Signed in",
        "First owner enrolled",
    ]
    user = create("casey", "shop:operator")
    wrong = dict(user, password="wrong password entirely")
    for _ in range(3):
        console.login(wrong, 401)
    good = code(user["key"])
    console.login(user, 401, code=f"{(int(good) + 1) % 1000000:06d}")
    token = console.login(user, code=code(user["key"]))
    for path in ("sites/shop/audit", "sites/shop/bans"):
        console(path, token)
    assert console("session", token)["activity"] is False
    console("access", token, expected=403)
    used = {"code": code(user["key"])}
    console.login(user, 401, **used)
    for _ in range(12):
        console.login(wrong, 401)
        if activity(account="casey", detail="Attempt limit reached"):
            break
    failed = activity(account="casey", operation="Sign-in failed")
    totals = {}
    for row in failed:
        assert row["latest"] and row["attempts"] >= 1
        totals[row["detail"]] = totals.get(row["detail"], 0) + row["attempts"]
    assert totals["Wrong password"] >= 3 and totals["Correct password, wrong code"] >= 1
    assert "Attempt limit reached" in totals
    assert len(failed) <= 8, "Repeats must share a row"

    # Guessing names adds one row an hour, never a name, and gets the same answer.
    names = [f"typed-secret-{i}" for i in range(20)]
    answers = {
        console.send(
            "v1/login", "", "POST", {"name": n, "password": "x" * 20, "code": "000000"}
        )[::2]
        for n in names
    }
    known = {"name": "casey", "password": "x" * 20, "code": "000000"}
    answers.add(console.send("v1/login", "", "POST", known)[::2])
    assert len(answers) == 1 and next(iter(answers))[0] == 401
    unknown = activity(account=None)
    assert len(unknown) <= 2 and sum(r["attempts"] for r in unknown) == len(names)
    assert {r["detail"] for r in unknown} == {"Unknown account name"}
    stored = sql("SELECT row_to_json(a) FROM access_log a")
    assert "typed-secret" not in stored and user["password"] not in stored
    before = sql("SELECT count(*) FROM access_log")
    console.login(dict(user, name="Not A Name"), 401)
    assert sql("SELECT count(*) FROM access_log") == before

    console("session", token, "DELETE", expected=204)
    assert activity(account="casey", operation="Signed out")
    account("access", "casey", "shop:viewer", "community:viewer")
    change = activity(account="casey", operation="Access changed")[0]
    assert change["detail"] == "community:viewer shop:viewer (was shop:operator)"

    # Every kind of account below full operator is refused, and site logs stay separate.
    for name, roles in [
        ("reader", ["shop:viewer", "community:viewer"]),
        ("mixed", ["shop:operator", "community:viewer"]),
    ]:
        limited = console.login(create(name, *roles))
        assert console("session", limited)["activity"] is False
        console("access", limited, expected=403)
    for site in ("shop", "community"):
        for row in console(f"sites/{site}/audit", owner["token"]):
            assert "casey" not in json.dumps(row), row

    total = len(activity())
    first = console(f"access?before={activity()[0]['seq']}", owner["token"])
    assert len(first) == total - 1
    for bad in ("0", "x"):
        assert console.send("v1/access?before=" + bad, owner["token"])[0] in (400, 422)

    # The collector removes entries after 90 days. The control service cannot.
    sql("UPDATE access_log SET at=now()-interval '91 days' WHERE account='reader'")
    prune = (ROOT / "agent/src/bin/collector/prune.sql").read_text()
    sql(
        "SET ROLE waf_collector; PREPARE prune(text[]) AS "
        + prune
        + "; EXECUTE prune(ARRAY[]::text[])"
    )
    assert not activity(account="reader") and activity(account="casey")
    print("Access log, bounded failures and site separation passed", flush=True)


def check_saturated_reads(console, owner):
    """Slow traffic queries fill the read pool. A named operator must still get work done."""
    second = create("standby", "shop:operator")
    watcher = console.login(create("watcher", "shop:viewer"))
    state = console("sites/shop", owner["token"])
    # The code is used later, so take it early in its 30-second step.
    eventually(lambda: time.time() % 30 < 12, 25)
    login_code = code(second["key"])
    with locked("traffic", 8) as lock:
        # Viewers hold all of their connections, and operator reads hold the rest.
        for token in [watcher] * 4 + [owner["token"]] * 4:
            try:
                console.send("v1/sites/shop/events", token, timeout=0.1)
                raise AssertionError("The read was expected to stall")
            except TimeoutError:
                pass
        eventually(lambda: waiting() >= 6, 3)
        start = time.monotonic()
        ban = {"address": "192.0.2.77", "seconds": 60}
        console("sites/shop/bans", owner["token"], "POST", ban, 204)
        console("sites/shop/bans/192.0.2.77", owner["token"], "DELETE", expected=204)
        update = {"expected_revision": state["revision"], "policy": state["policy"]}
        console("sites/shop", owner["token"], "PUT", update)
        # The console loads both routes after a sign-in. Signing out must work too.
        token = console.login(second, code=login_code)
        console("session", token)
        assert [s["id"] for s in console("sites", token)] == ["shop"]
        console("session", token, "DELETE", expected=204)
        console("session", token, expected=401)
        elapsed = time.monotonic() - start
        assert waiting() >= 6 and lock.poll() is None, "The reads ended early"
        assert elapsed < 2.5, elapsed
    print(
        "Named sign-in, sign-out, bans and publication in stalled reads passed",
        flush=True,
    )


def check_incidents(console, owner):
    """An edit based on an old version is refused, and the saved note survives."""
    sql(
        "INSERT INTO traffic(site,request_id,at,client,method,route,status,action,reason,ms)"
        " VALUES ('shop','incident-test',now(),'test','GET','pages',403,'blocked','custom',1)"
    )
    target = "sites/shop/incidents/incident-test"

    def save(note, version=None, expected=200, state="open"):
        body = {"state": state, "note": note}
        if version is not None:
            body["expected_revision"] = version
        return console(target, owner["token"], "PUT", body, expected)

    def current():
        rows = console("sites/shop/incidents", owner["token"])
        return next(r for r in rows if r["request_id"] == "incident-test")

    save("", 3, 409)
    save("", -1, 422)
    assert save("long finding", 0)["incident_revision"] == 1
    save("second opener", 0, 409)
    assert save("longer finding", 1)["incident_revision"] == 2
    assert "reopen" in save("", 1, 409, "reviewing")["detail"]
    case = current()
    assert (case["note"], case["state"]) == ("longer finding", "open")
    event = console("sites/shop/events?q=incident-test", owner["token"])["events"][0]
    assert event["incident_revision"] == case["incident_revision"] == 2

    def race(note):
        body = {"state": "open", "note": note, "expected_revision": 2}
        return console.send("v1/" + target, owner["token"], "PUT", body)[0]

    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        assert sorted(pool.map(race, "abcdef")) == [200] + [409] * 5
    # Clients written for v0.1.2 do not send a version. They keep working.
    assert save("from an older client")["incident_revision"] == 4
    print("Concurrent incident edits passed", flush=True)


def check_hosts(console, owner):
    """Only listed names reach the console, and no other origin can read or post to it."""
    name = "waf.example.internal"

    def status(host, path="v1/login", token=""):
        return console.send(path, token, Host=host)[0]

    hostile = ["evil.test", "localhost.evil.test", "192.0.2.1", "", "localhost:x"]
    for host in [*hostile, name]:
        assert status(host) == status(host, "") == 400, host
        assert status(host, "v1/sites", owner["token"]) == 400, host
    assert status("localhost:18090") == status("127.0.0.1") == 200
    for bad in ("*.example.internal", "https://waf.test", "waf.test:8443"):
        error = startup_error("-e", "WAF_CONSOLE_HOSTS=" + bad)
        assert "WAF_CONSOLE_HOSTS takes" in error, error

    console.recreate(WAF_CONSOLE_HOSTS=name + ", control")
    for host in ("localhost", name, name + ":8443", "control:8000"):
        assert status(host) == status(host, "") == 200, host
        assert status(host, "v1/sites/shop/live", owner["token"]) == 200, host
    for host in [*hostile, "x." + name, "example.internal"]:
        assert status(host) == status(host, "v1/sites", owner["token"]) == 400, host

    # A page on another origin gets no CORS permission, and a form post is not JSON.
    foreign = {"Host": name, "Origin": "https://evil.test"}
    ask = {"Access-Control-Request-Method": "POST"}
    before = sql("SELECT coalesce(sum(attempts),0) FROM access_log")
    for path, method, body, headers, allowed in [
        ("v1/login", "GET", None, {}, {200}),
        ("v1/sites", "GET", None, {}, {401}),
        ("v1/login", "OPTIONS", None, ask, {405}),
        ("v1/sites/shop/bans", "OPTIONS", None, ask, {401}),
        ("v1/login", "POST", {"name": "a"}, {"Content-Type": "text/plain"}, {415}),
    ]:
        code_, answer, _ = console.send(path, "", method, body, **foreign, **headers)
        assert code_ in allowed, (path, method, code_)
        assert not [h for h in answer if h.lower().startswith("access-control-")]
        assert "Set-Cookie" not in answer
    assert sql("SELECT coalesce(sum(attempts),0) FROM access_log") == before
    print("Console hostnames, DNS rebinding and cross-origin checks passed", flush=True)


def check_recovery(console, owner):
    """Lost authenticator: remove, recreate, sign in. Nothing issued before works again."""
    stream = http.client.HTTPConnection("127.0.0.1", console.port, timeout=8)
    headers = {"Authorization": "Bearer " + owner["token"]}
    stream.request("GET", "/v1/sites/shop/live", headers=headers)
    response = stream.getresponse()
    assert response.readline().startswith(b"data:")
    for row in account("list").splitlines():
        if row.split()[0] != owner["name"]:
            account("remove", row.split()[0])
    account("remove", owner["name"])
    console("session", owner["token"], expected=401)
    eventually(lambda: response.readline() == b"", timeout=6)
    stream.close()
    console.login(owner, 401)

    roles = ("shop:operator", "community:operator")
    fresh = create(owner["name"], *roles)
    assert fresh["key"] != owner["key"]
    console.login(owner, 401)
    console.login(fresh, 401, code=code(owner["key"]))
    token = console.login(fresh)
    console("session", owner["token"], expected=401)
    console("sites/shop/bans", token)
    history = [
        r["operation"]
        for r in console("access", token)
        if r["account"] == owner["name"] and not r["latest"]
    ]
    assert history[:3] == ["Signed in", "Account recreated", "Account removed"]

    # The only owner can also start over. Enrollment opens again once no account is left.
    account("remove", owner["name"])
    again = create("newowner", command="enroll")
    console("access", token, expected=401)
    assert console("session", console.login(again))["activity"] is True
    print("Account recovery and repeat enrollment passed", flush=True)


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
            console = Console()
            check_metrics(console, folder)
            owner = check_enrollment(console)
            check_activity(console, owner)
            check_saturated_reads(console, owner)
            check_incidents(console, owner)
            check_hosts(console, owner)
            check_recovery(console, owner)
        except subprocess.CalledProcessError as error:
            print(error.output)
            raise
        finally:
            compose("down", "-v", "-t", "2")
    print(f"Access checks finished in {time.monotonic() - started:.0f}s")
