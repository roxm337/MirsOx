"""Exercise routing for real sites on disposable origins, certificates and requests."""

import http.client
import json
import os
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

from verify import COMPOSE_FILES, ENV, PROJECT, ROOT, compose, eventually

IMAGE = "owasp/modsecurity-crs:4.25-nginx-202612220412-lts"
# A sample of the headers with which sign-in proxies assert an identity.
SPOOFED = [
    "X-Forwarded-User",
    "X-Forwarded-Email",
    "X-Forwarded-Groups",
    "X-Forwarded-Client-Cert",
    "X-Forwarded-Preferred-Username",
    "X-Forwarded-Access-Token",
    "X-Auth-Request-User",
    "X-Auth-Request-Email",
    "X-WEBAUTH-USER",
    "X-WEBAUTH-ROLE",
    "Remote-User",
    "Remote-Email",
    "Remote-Groups",
    "Remote-Name",
    "X-Remote-Group",
    "X-authentik-username",
    "X-Consumer-Username",
    "X-Goog-Authenticated-User-Email",
    "Cf-Access-Authenticated-User-Email",
    "X-MS-CLIENT-PRINCIPAL-NAME",
    "Tailscale-User-Login",
    "X-SSL-Client-S-DN",
    "CF-Connecting-IPv6",
    "Fly-Client-IP",
    "Proxy-Client-IP",
    "X-Waf-Paths",
]
# One nginx stands in for every origin and reports what it received.
ORIGIN = """
worker_processes 1;
pid /tmp/fixture.pid;
error_log /dev/stderr crit;
events { worker_connections 1024; }
http {
    log_format seen 'SEEN $http_x_forwarded_host $request_uri';
    access_log /dev/stdout seen;
    client_max_body_size 0;
    default_type application/json;
    server {
        listen 8000;
        listen 8443 ssl;
        ssl_certificate /certs/origin.crt;
        ssl_certificate_key /certs/origin.key;
        # Answers after three seconds.
        location ~ ^/(slow|patient) {
            auth_basic closed;
            auth_basic_user_file /dev/null;
            auth_delay 3s;
        }
        location / {
            return 200 '{"address":"$server_addr","sni":"$ssl_server_name","path":"$request_uri",
                "leaked":"SPOOFED","custom":"$http_x_custom","client":"$http_x_real_ip"}';
        }
    }
}
""".replace(
    "SPOOFED",
    "".join("$http_" + name.lower().replace("-", "_") for name in SPOOFED),
)
ORIGINS = """
[origins.plain]
service = "fixture"
port = 8000
tls = false
resolve = true
[origins.hosts]
service = "old-origin"
port = 8000
tls = false
[origins.address]
address = "{address}"
port = 8443
tls_name = "app.origin.test"
ca = "origin-ca.pem"
[origins.name]
address = "app.origin.test"
port = 8443
ca = "origin-ca.pem"
[origins.wrong-name]
address = "{address}"
port = 8443
tls_name = "other.origin.test"
ca = "origin-ca.pem"
[origins.wrong-authority]
address = "app.origin.test"
port = 8443
ca = "other-ca.pem"
[origins.public-authority]
address = "app.origin.test"
port = 8443
[origins.missing]
address = "nowhere.origin.test"
port = 8443
"""


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)


def issue(folder, name, signer=None, hosts=()):
    """Create name.key and name.crt. A certificate without hosts is an authority."""
    key, request, extensions, cert = (
        folder / f"{name}.{suffix}" for suffix in ("key", "csr", "ext", "crt")
    )
    openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key)
    openssl("req", "-new", "-key", key, "-subj", f"/CN={name}", "-out", request)
    names = ",".join(f"DNS:{host}" for host in hosts)
    usage = (
        f"basicConstraints=critical,CA:FALSE\nsubjectAltName={names}\n"
        if hosts
        else "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n"
    )
    extensions.write_text(
        usage + "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"
    )
    sign = ["-signkey", key]
    if signer:
        sign = ["-CA", folder / f"{signer}.crt", "-CAkey", folder / f"{signer}.key"]
        sign += ["-CAserial", folder / "serial", "-CAcreateserial"]
    openssl(
        *["x509", "-req", "-sha256", "-days", "30", "-in", request, *sign],
        *["-extfile", extensions, "-out", cert],
    )


def site(name, origin="plain", settings="", routes=None, policy=""):
    """One [[sites]] entry. Routes map an ID to a path and further TOML fields."""
    routes = routes or {"pages": ("/", "")}
    listed = ", ".join(
        f'{{id="{key}", path="{path}"{", " + more if more else ""}}}'
        for key, (path, more) in routes.items()
    )
    quotas = "\n".join(
        f"{key} = {{requests={3 if key.startswith('login') else 1000}, seconds=30}}"
        for key in routes
    )
    return f"""
[[sites]]
id = "{name}"
host = "{name}.test"
origin = "{origin}"
routes = [{listed}]
{settings}
[sites.initial.filters]
bots = "observe"
[sites.initial.quotas]
{quotas}
{policy}
"""


PROXY = 'client_ip = {header="X-Forwarded-For", trusted_proxies=["127.0.0.1/32"]}\n'
REFUSED = ("wrong-name", "wrong-authority", "public-authority", "missing")
SITES = {
    **{name: site(name, name) for name in ("address", "name", "hosts", *REFUSED)},
    "shop": site(
        "shop",
        routes={
            "login": ("/login", ""),
            "login-file": ("/wp-login.php", ""),
            "known": ("/.well-known", ""),
            "upload": ("/upload", 'body_limit="5MiB"'),
            "slow": ("/slow", "idle_seconds=1"),
            "pages": ("/", ""),
        },
    ),
    # An origin that ignores letter case and has a front controller.
    "windows": site(
        "windows",
        settings='paths = {ignore_case=true, aliases={"/index.php"="/"}}\n'
        'body_limit = "2MiB"',
        routes={
            "login": ("/login", ""),
            "members": ("/members", ""),
            "pages": ("/", ""),
        },
        policy=f"""
[[sites.initial.rules]]
id = "deny-admin"
action = "block"
path = "/admin"
[sites.initial.defense]
routes = ["members"]
attack_until = {int(time.time()) + 3600}
""",
    ),
    "fixed": site(
        "fixed",
        "address",
        routes={"slow": ("/slow", "idle_seconds=1"), "pages": ("/", "")},
    ),
    "proxied": site("proxied", settings=PROXY),
    "narrow": site(
        "narrow",
        settings=PROXY + "client_limits = {requests_per_second=1, burst=2}",
    ),
    "wide": site(
        "wide",
        settings=PROXY + "client_limits = {requests_per_second=900, burst=900, "
        "connections=300}",
    ),
}


class Stack:
    def __init__(self, folder):
        self.config = folder / "sites.toml"
        self.certs = folder / "certs"
        self.certs.mkdir()
        self.sites = dict(SITES)
        self.issue_all()
        (folder / "origin.conf").write_text(ORIGIN)
        shared = [f"{folder}/origin.conf:/fixture/origin.conf:ro"]
        shared.append(f"{self.certs}:/certs:ro")
        origin = {
            "image": IMAGE,
            "entrypoint": ["nginx", "-g", "daemon off;", "-c", "/fixture/origin.conf"],
            "volumes": shared,
            "networks": {"catalog": {"aliases": ["app.origin.test"]}, "edge": {}},
        }
        self.services = {
            "bootstrap": {"volumes": [f"{self.config}:/config/sites.toml:ro"]},
            "gateway": {"volumes": [f"{self.certs}:/certs:ro"]},
            "fixture": origin,
            "spare": {**origin, "networks": ["catalog"], "profiles": ["spare"]},
        }
        self.override = folder / "routes.json"
        self.write_override()
        COMPOSE_FILES.extend(["-f", str(self.override)])
        folder.chmod(0o755)

    def write_override(self):
        networks = {"edge": {"enable_ipv6": True}}
        self.override.write_text(
            json.dumps({"services": self.services, "networks": networks})
        )

    def issue_all(self):
        issue(self.certs, "root")
        issue(self.certs, "policy", "root")
        issue(self.certs, "issuing", "policy")
        issue(self.certs, "origin", "issuing", ["app.origin.test"])
        issue(self.certs, "other")
        public = list(self.sites)
        issue(self.certs, "visitors", "root", [f"{name}.test" for name in public])
        read = {
            name: (self.certs / f"{name}.crt").read_text()
            for name in ("root", "policy", "issuing", "origin", "other")
        }
        chain = read["origin"] + read["issuing"] + read["policy"]
        (self.certs / "origin.crt").write_text(chain)
        (self.certs / "origin-ca.pem").write_text(read["root"])
        (self.certs / "other-ca.pem").write_text(read["other"])
        for name in public:
            for suffix in ("crt", "key"):
                source = (self.certs / f"visitors.{suffix}").read_bytes()
                (self.certs / f"{name}.{suffix}").write_bytes(source)
        for file in self.certs.iterdir():
            file.chmod(0o644)
        self.certs.chmod(0o755)

    def configure(self, address):
        text = ORIGINS.format(address=address) + "".join(self.sites.values())
        self.config.write_text(text)

    def start(self):
        compose("up", "--no-build", "-d", "--wait", "--wait-timeout", "90", "fixture")
        self.configure(self.address())
        # A name that only the hosts file knows, not DNS.
        self.services["gateway"]["extra_hosts"] = [f"old-origin:{self.address()}"]
        self.write_override()
        self.apply()

    def apply(self, *options):
        compose("up", "--no-build", "-d", "--wait", "--wait-timeout", "90", *options)
        self.port = int(compose("port", "gateway", "8443").split(":")[-1])
        self.admin = int(compose("port", "control", "8000").split(":")[-1])
        self.trust = ssl.create_default_context(cafile=str(self.certs / "root.crt"))

    def address(self, service="fixture", network="catalog", field="IPAddress"):
        found = subprocess.check_output(
            ["docker", "inspect", compose("ps", "-q", service)], text=True
        )
        networks = json.loads(found)[0]["NetworkSettings"]["Networks"]
        return networks[f"{PROJECT}_{network}"][field]

    def visit(self, name, path="/", body=None, method=None, headers=None, timeout=10):
        host = name + ".test"
        conn = http.client.HTTPSConnection(host, self.port, timeout=timeout)
        try:
            raw = socket.create_connection(("127.0.0.1", self.port), timeout=timeout)
            conn.sock = self.trust.wrap_socket(raw, server_hostname=host)
            sent = {"User-Agent": "Mozilla/5.0", "Accept": "*/*"}
            if body is not None:
                sent["Content-Type"] = "application/json"
            sent.update(headers or {})
            conn.request(
                method or ("GET" if body is None else "POST"), path, body, sent
            )
            res = conn.getresponse()
            return res.status, res.read()
        finally:
            conn.close()

    def api(self, path, data=None, method=None):
        token = (ROOT / ".runtime/admin_token").read_text().strip()
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.admin}/v1/sites/{path}",
            None if data is None else json.dumps(data).encode(),
            {"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            method=method,
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            return json.loads(response.read() or b"null")

    def recorded(self, name, query, expected):
        """Wait for a traffic record, and show the latest ones if it never arrives."""
        events = []

        def arrived():
            events[:] = self.api(f"{name}/events?{query}")["events"]
            return any(expected.items() <= event.items() for event in events)

        try:
            eventually(arrived)
        except TimeoutError:
            fields = ("status", "action", "reason", "route")
            latest = [[event[key] for key in fields] for event in events]
            raise AssertionError(f"No {expected} in {latest}") from None
        return events

    def seen(self, name):
        logs = compose("logs", "--no-log-prefix", "fixture").splitlines()
        return [line for line in logs if line.startswith(f"SEEN {name}.test ")]


def origins(stack):
    first = stack.address()
    for name in ("address", "name"):
        eventually(lambda name=name: stack.visit(name)[0] == 200)
        reply = json.loads(stack.visit(name)[1], strict=False)
        assert reply["sni"] == "app.origin.test" and reply["address"] == first, reply
    assert stack.visit("hosts")[0] == 200
    for name in REFUSED:
        assert stack.visit(name, body="{}")[0] == 502, name
        assert not stack.seen(name), name
    print("Origins by address and name, with refused certificates, passed", flush=True)

    # A silent origin times out, and the site stays available to other requests.
    for name in ("shop", "fixed"):
        started = time.monotonic()
        assert stack.visit(name, "/slow")[0] == 504
        assert time.monotonic() - started < 3
        assert stack.visit(name)[0] == 200, name
    assert stack.visit("shop", "/patient")[0] == 401
    print("Idle limits and a silent origin passed", flush=True)

    # Another container takes the old address, so the origin returns with a new one.
    compose("stop", "-t", "1", "fixture")
    compose("up", "--no-build", "--no-deps", "-d", "spare")
    compose("start", "fixture")
    second = stack.address()
    assert second != first, "The origin kept its address"
    eventually(lambda: f'"address":"{second}"'.encode() in stack.visit("name")[1], 20)
    compose("rm", "-sf", "spare")
    print("A name follows its origin to a new address", flush=True)


def matching(stack):
    def statuses(name, *paths, **options):
        return [stack.visit(name, path, **options)[0] for path in paths]

    # By default only the exact letter case belongs to a route.
    assert statuses("shop", *["/login"] * 4, "/Login") == [200] * 3 + [429, 200]
    files = ["/wp-login.php"] * 3 + ["/wp-login.php/x", "/wp-login.phpx"]
    assert statuses("shop", *files) == [200] * 3 + [429, 200]
    assert statuses("shop", "/.well-known/security.txt", "/a/../b") == [200, 400]

    paths = ["/login", "/Login", "/index.php/LOGIN", "/INDEX.PHP/login/next"]
    assert statuses("windows", *paths) == [200] * 3 + [429]
    blocked = ("/admin", "/Admin/users", "/index.php/ADMIN")
    assert statuses("windows", *blocked) == [403] * 3
    assert statuses("windows", "/administrator", "/index.php") == [200, 200]
    for path in ("/members", "/MEMBERS/list", "/Index.php/Members"):
        status, page = stack.visit("windows", path, headers={"Accept": "text/html"})
        assert status == 403 and b"data-ticket" in page, path
    unclear = ("/index.php/index.php/login", "/lo%C5%BFin", "/%E2%84%AAey")
    unclear += ("/login.", "/login%20/next", "/%FF", "/LOGIN~1")
    assert statuses("windows", *unclear) == [400] * len(unclear)
    plain = ("/index.php/index.php", "/login.", "/LOGIN~1")
    assert statuses("shop", *plain) == [200] * len(plain)
    # The origin still receives the path as the visitor sent it.
    arabic = "/%D9%85%D8%B1%D8%AD%D8%A8%D8%A7"
    for path in ("/Index.php/News", arabic):
        assert json.loads(stack.visit("windows", path)[1], strict=False)["path"] == path
    unmatched = {"status": 400, "action": "rejected", "route": "pages"}
    stack.recorded("windows", "limit=100", unmatched)
    print("File names, letter case and front controllers passed", flush=True)


def document(size, end=""):
    """A JSON body of exactly size bytes."""
    head, tail = b'{"input":"', end.encode() + b'"}'
    words = b"plain words " * (size // 12 + 1)
    return head + words[: size - len(head) - len(tail)] + tail


def bodies(stack):
    # Slow to inspect: the time must not count against the policy check that follows.
    items = json.dumps(["plain words " * 90] * 960).encode()
    assert len(items) < 1 << 20 and stack.visit("shop", "/", items)[0] == 200
    attack = "<script>alert(1)</script>"
    limits = {
        ("shop", "/upload"): 5 << 20,
        ("shop", "/"): 1 << 20,
        ("windows", "/"): 2 << 20,
    }
    for (name, path), limit in limits.items():
        started = time.monotonic()
        assert stack.visit(name, path, document(limit))[0] == 200, (name, path)
        print(f"  {limit >> 20} MiB of JSON took {time.monotonic() - started:.1f} s")
        assert stack.visit(name, path, document(limit, attack))[0] == 403, (name, path)
        over = document(limit + 1)
        before = len(stack.seen(name))
        assert stack.visit(name, path, over)[0] == 413, (name, path)
        # An iterator goes out in chunks, without a length to refuse up front.
        chunks = (over[i : i + 65536] for i in range(0, len(over), 65536))
        assert stack.visit(name, path, chunks)[0] == 413, (name, path)
        assert len(stack.seen(name)) == before
    boundary = "limit-test"
    part = f'--{boundary}\r\nContent-Disposition: form-data; name="file"; '
    part += 'filename="a.png"\r\nContent-Type: image/png\r\n\r\n'
    upload = part.encode() + os.urandom(4 << 20) + f"\r\n--{boundary}--\r\n".encode()
    kind = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
    assert stack.visit("shop", "/upload", upload, headers=kind)[0] == 200
    print("Body limits match inspection on every route", flush=True)


def hardening(stack):
    spoofed = {name: "admin" for name in SPOOFED}
    reply = json.loads(
        stack.visit("shop", headers={**spoofed, "X-Custom": "kept"})[1], strict=False
    )
    assert (reply["leaked"], reply["custom"]) == ("", "kept"), reply

    def gateway(script):
        return compose("exec", "-T", "gateway", "sh", "-c", script)

    assert "[warn]" not in gateway("nginx -t 2>&1")
    settings = gateway("nginx -T 2>/dev/null; cat /etc/modsecurity.d/modsecurity.conf")
    for line in ("worker_connections 5000;", "SecArgumentsLimit 1200"):
        assert line in settings, line
    for count, status in ((1100, 200), (1200, 400)):
        values = json.dumps(list(range(count)))
        assert stack.visit("shop", body=values)[0] == status, count
    assert int(gateway("ulimit -n")) >= 8192

    def curl(service, target, *options):
        return compose(
            *["exec", "-T", service, "curl", "-sk", "-A", "Mozilla/5.0", *options],
            *["--resolve", f"shop.test:8443:{target}", "https://shop.test:8443/"],
        )

    for target in ("127.0.0.1", "[::1]"):
        shown = curl("gateway", target, "-o", "/dev/null", "-w", "%{http_version}")
        assert shown == "2", shown
    # A visitor from another container, over IPv6 without a proxy in between.
    listener = stack.address("gateway", "edge", "GlobalIPv6Address")
    visitor = stack.address("fixture", "edge", "GlobalIPv6Address")
    assert (
        json.loads(curl("fixture", f"[{listener}]"), strict=False)["client"] == visitor
    )
    print("Identity headers, HTTP/2, IPv6 and explicit capacity passed", flush=True)

    # The burst limit counts an IPv6 /64 as one client, like quotas and bans.
    def burst(name, addresses):
        requests = "next\n".join(
            f"""url = https://{name}.test:8443/
resolve = {name}.test:8443:127.0.0.1
header = "X-Forwarded-For: {address}"
output = /dev/null
write-out = "%{{http_code}}\\n"
insecure
user-agent = Mozilla/5.0
"""
            for address in addresses
        )
        codes = subprocess.run(
            ["docker", "compose", *COMPOSE_FILES, "-p", PROJECT, "exec", "-T"]
            + [
                "gateway",
                "curl",
                "-s",
                "--parallel",
                "--parallel-max",
                "60",
                "-K",
                "-",
            ],
            cwd=ROOT,
            env=ENV,
            input=requests,
            text=True,
            check=True,
            stdout=subprocess.PIPE,
        ).stdout.split()
        assert len(codes) == 240 and set(codes) <= {"200", "429"}, codes
        return codes.count("429")

    one = [f"2001:db8:5:6::{i:x}" for i in range(1, 241)]
    assert burst("proxied", one) > 20
    assert burst("proxied", (f"2001:db8:6:{i:x}::1" for i in range(1, 241))) == 0
    assert burst("proxied", (f"::ffff:192.0.2.{i}" for i in range(1, 241))) == 0
    assert burst("narrow", one) > 200
    assert burst("wide", one) == 0
    print("Client limits and IPv6 networks passed", flush=True)

    # The verification endpoint. A ban applies, and only refusals by CRS are recorded.
    page = stack.visit("windows", "/members", headers={"Accept": "text/html"})[1]
    ticket = page.split(b'data-ticket="')[1].split(b'"')[0].decode()

    def exchange(query="", value=ticket):
        headers = {"X-Waf-Ticket": value}
        return stack.visit(
            "windows", "/_waf_verify" + query, method="POST", headers=headers
        )

    unknown = exchange(value="1.2.3")
    attack = exchange("?q=%3Cscript%3Ealert(1)%3C/script%3E")
    assert unknown == attack and attack[0] == 403, (unknown, attack)
    # This record has no route. The body checks left another one, with a route.
    query = "reason=inspection&route=-"
    recorded = stack.recorded("windows", query, {"status": 403})
    assert len(recorded) == 1 and recorded[0]["crs"]["blocking_rule"] == 949110
    assert recorded[0]["crs_strikes"] == 2 and recorded[0]["method"] == "POST"
    # The refused ticket came first and left no record.
    unrouted = stack.api("windows/events?route=-&limit=100")["events"]
    assert {event["reason"] for event in unrouted} == {"inspection", "size"}
    peer = recorded[0]["address"]
    stack.api("windows/bans", {"address": peer, "seconds": 60})
    assert exchange() == unknown
    stack.api("windows/bans/" + peer, method="DELETE")
    assert exchange()[0] == 204
    logs = compose("logs", "gateway", "collector")
    assert ticket not in logs and "alert(1)" not in logs
    print("Bans and evidence on the verification endpoint passed", flush=True)


def changing(stack):
    """Rename, add and remove routes of a live site."""

    def bootstrap(*command):
        try:
            return compose(
                *["run", "--rm", "--no-deps", "-T", "bootstrap", "bootstrap", *command]
            )
        except subprocess.CalledProcessError as error:
            return "FAILED " + error.output

    def publish(change):
        state = stack.api("shop")
        update = {
            "expected_revision": state["revision"],
            "policy": {**state["policy"], **change},
        }
        revision = stack.api("shop", update, "PUT")["revision"]
        eventually(lambda: stack.api("shop")["agent_revision"] == revision)

    def stored():
        return [r["revision"] for r in stack.api("shop/revisions")]

    quotas = stack.api("shop")["policy"]["quotas"]
    rule = {"id": "watch", "action": "observe", "route": "login-file"}
    publish(
        {
            "quotas": {**quotas, "login": {"requests": 5, "seconds": 30}},
            "defense": {"mode": "observe", "threshold": 100, "routes": ["login"]},
            "rules": [rule],
        }
    )
    stack.sites["shop"] = site(
        "shop",
        routes={
            "signin": ("/login", 'renamed_from="login"'),
            "search": ("/search", ""),
            "upload": ("/upload", 'body_limit="5MiB"'),
            "pages": ("/", ""),
        },
    )
    stack.configure(stack.address())
    # A rule still names a removed route. Nothing may change until it is gone.
    refused = bootstrap("plan")
    assert "FAILED" in refused and "login-file" in refused, refused
    assert "rule watch" in refused and "renamed_from" in refused, refused
    assert "FAILED" in bootstrap()
    assert stack.visit("shop")[0] == 200
    assert stored() == [2, 1]
    publish({"rules": []})
    planned = bootstrap("plan")
    summary = "login renamed to signin, known removed, login-file removed, "
    summary += "slow removed, search added"
    assert f"revision 4   {summary} with 1000 requests" in planned, planned
    assert stored() == [3, 2, 1]
    stack.apply("--force-recreate")
    eventually(lambda: stack.api("shop")["agent_revision"] == 4)
    policy = stack.api("shop")["policy"]
    assert policy["quotas"]["signin"] == {"requests": 5, "seconds": 30}
    assert set(policy["quotas"]) == {"signin", "search", "upload", "pages"}
    assert policy["defense"]["routes"] == ["signin"]
    eventually(lambda: stack.visit("shop")[0] == 200)
    statuses = [stack.visit("shop", "/login")[0] for _ in range(6)]
    assert statuses == [200] * 5 + [429], statuses
    first, second = (stack.api(f"shop/revisions/{n}") for n in (1, 2))
    assert first["restorable"] and first["policy"]["quotas"]["signin"]["requests"] == 3
    assert not second["restorable"] and second["policy"]["rules"][0]["id"] == "watch"
    assert "login-file" in second["route_changes"][0]
    audit = [(a["operation"], a["subject"]) for a in stack.api("shop/audit")]
    assert ("Policy saved", "Revision 4") in audit
    assert ("Policy published", "Revision 4") in audit
    assert "0 stored policies would change" in bootstrap("plan")
    bootstrap()
    assert stored() == [4, 3, 2, 1]
    print("Route changes keep limits, protection and history", flush=True)


def run(folder):
    stack = Stack(folder)
    stack.start()
    origins(stack)
    matching(stack)
    bodies(stack)
    hardening(stack)
    changing(stack)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    ENV.update(WAF_ARGUMENTS_LIMIT="1200", WAF_WORKER_CONNECTIONS="5000")
    with tempfile.TemporaryDirectory() as directory:
        try:
            run(Path(directory))
        except subprocess.CalledProcessError as error:
            print(error.output)
            raise
        except Exception:
            print(compose("logs", "--tail", "20", "agent", "control", "collector"))
            raise
        finally:
            # Without the profile, Compose would leave the spare container behind.
            compose("--profile", "spare", "down", "-v", "-t", "2")
