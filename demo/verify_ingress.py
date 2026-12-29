"""Send the acceptance matrix through the evidence overlay and reconcile every request."""

import asyncio
import gzip
import http.client
import json
import os
import random
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ingress_config import compare
from ingress_report import load_cases, read_images, report
from verify import COMPOSE_FILES, ENV, PROJECT, ROOT, compose
from websockets.asyncio.client import connect
from websockets.exceptions import InvalidStatus

FIXTURES = ROOT / "demo/fixtures"
OUTPUT = Path(os.getenv("WAF_INGRESS_REPORT") or ROOT / ".runtime/ingress-report.json")
AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
# These need the gateway in a special state, so they run alone and in this order.
LATER = ("burst", "held", "extra", "over-quota", "banned", "agent-down")


def prepare(directory):
    """Use the acceptance sites with new certificates, never the operator's keys."""
    certs = directory / "certs"
    certs.mkdir()
    for name in ("shop", "community", "docs"):
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-nodes", "-days", "2"]
            + ["-pkeyopt", "ec_paramgen_curve:prime256v1", "-subj", f"/CN={name}.test"]
            + ["-addext", f"subjectAltName=DNS:{name}.test"]
            + ["-keyout", certs / f"{name}.key", "-out", certs / f"{name}.crt"],
            check=True,
            capture_output=True,
        )
    for file in certs.iterdir():
        file.chmod(0o444)
    certs.chmod(0o755)
    authorities = directory / "ca.pem"
    authorities.write_text("".join(f.read_text() for f in certs.glob("*.crt")))
    sites = f"{FIXTURES / 'acceptance.toml'}:/config/sites.toml:ro"
    override = directory / "override.yaml"
    override.write_text(
        json.dumps(
            {
                "services": {
                    "bootstrap": {"volumes": [sites]},
                    "gateway": {"volumes": [f"{certs}:/certs:ro"]},
                }
            }
        )
    )
    COMPOSE_FILES.extend(["-f", "demo/compose.evidence.yaml", "-f", str(override)])
    ENV["WAF_DBIP_UPDATES"] = "0"
    return authorities


def content(case):
    """Request body and headers for a declared case."""
    headers = {
        "User-Agent": AGENT,
        "Accept": "*/*",
        "X-Mirsox-Case": case["id"],
        **({"Content-Type": case["type"]} if case["type"] else {}),
        **case["headers"],
    }
    body = case["body"].encode() or None
    if case["upload"]:
        edge = "mirsox-acceptance"
        head = (
            f'--{edge}\r\nContent-Disposition: form-data; name="file"; '
            'filename="photo.jpg"\r\nContent-Type: image/jpeg\r\n\r\n'
        ).encode()
        tail = f"\r\n--{edge}--\r\n".encode()
        size = case["upload"] - len(head) - len(tail)
        body = head + random.Random(size).randbytes(size) + tail
        headers["Content-Type"] = "multipart/form-data; boundary=" + edge
    if headers.get("Content-Encoding") == "gzip":
        body = gzip.compress(body)
    if case["chunked"]:
        headers["Transfer-Encoding"] = "chunked"
        body = iter([body[:5], body[5:]])
    return body, headers


class Matrix:
    def __init__(self, cases, inventory, authorities):
        self.cases = cases
        self.hosts = {site["site"]: site["host"] for site in inventory["sites"]}
        self.authorities = authorities
        self.context = ssl.create_default_context(cafile=str(authorities))
        self.port = int(compose("port", "gateway", "8443").split(":")[-1])
        self.observed = {}
        self.refusals = set()
        self.peer = None

    def socket(self, name):
        raw = socket.create_connection(("127.0.0.1", self.port), timeout=20)
        return self.context.wrap_socket(raw, server_hostname=name)

    def connection(self, case, name=None):
        host = self.hosts[case["site"]]
        conn = http.client.HTTPSConnection(host, self.port, timeout=20)
        conn.sock = self.socket(name or host)
        return conn

    def ask(self, conn, case):
        body, headers = content(case)
        try:
            conn.request(
                case["method"],
                case["path"],
                body,
                headers,
                encode_chunked=case["chunked"],
            )
        except (BrokenPipeError, ConnectionResetError):
            # The gateway can refuse a large body before the client has sent it all.
            pass
        return conn.getresponse()

    def exchange(self, conn, case):
        response = self.ask(conn, case)
        body = response.read()
        if case["class"] == "verification" and response.status == 403:
            headers = {k.lower() for k in response.headers} - {"date"}
            self.refusals.add((body, *sorted(headers)))
        for name, value in case["returns"].items():
            assert response.getheader(name) == value, (case["id"], name)
        self.peer = response.getheader("Demo-Peer") or self.peer
        return response.status

    def request(self, case, name=None):
        found = []
        for _ in range(case["count"]):
            conn = self.connection(case, name)
            try:
                found.append(self.exchange(conn, case))
            finally:
                conn.close()
        return found

    def shared(self, cases):
        """Send several cases in order on one connection that must stay open."""
        conn = self.connection(cases[0])
        port = conn.sock.getsockname()[1]
        try:
            found = [
                (case["id"], [self.exchange(conn, case) for _ in range(case["count"])])
                for case in cases
            ]
            assert conn.sock and conn.sock.getsockname()[1] == port, "Not reused"
            return found
        finally:
            conn.close()

    def http2(self, case):
        host = self.hosts[case["site"]]
        body, headers = content(case)
        command = ["curl", "-sS", "--http2", "--noproxy", "*", "--max-time", "20"]
        command += ["--cacert", str(self.authorities), "-X", case["method"]]
        command += ["--resolve", f"{host}:{self.port}:127.0.0.1"]
        command += ["-w", "%{http_version} %{http_code} %{num_connects}\n"]
        for name, value in headers.items():
            command += ["-H", f"{name}: {value}"]
        if body:
            command += ["--data-binary", "@-"]
        for _ in range(case["count"]):
            command += ["-o", os.devnull, f"https://{host}:{self.port}{case['path']}"]
        lines = subprocess.check_output(command, input=body or b"").decode().split("\n")
        found = [line.split() for line in lines if line]
        assert {version for version, _, _ in found} == {"2"}, "HTTP/2 was not used"
        assert sum(int(opened) for _, _, opened in found) == 1, "Not reused"
        return [int(status) for _, status, _ in found]

    def slow(self, case):
        conn = self.connection(case)
        try:
            response = self.ask(conn, case)
            begun = time.monotonic()
            lines = [response.readline() for _ in range(7)]
            assert lines == [b"tick\n"] * 7 and not response.read()
            assert time.monotonic() - begun > 5, "The response did not stay open"
            return [response.status]
        finally:
            conn.close()

    async def talk(self, case, session):
        # The sync client uses one TLS object from two threads. Now and then it
        # never sends the handshake.
        async with connect(
            f"wss://{self.hosts[case['site']]}:{self.port}{case['path']}",
            host="127.0.0.1",
            port=self.port,
            ssl=self.context,
            proxy=None,
            user_agent_header=AGENT,
            additional_headers={"X-Mirsox-Case": case["id"]},
        ) as ws:
            if case["status"] != 101:
                # This should have been refused. Let the report say what happened.
                return
            if not session:
                assert await asyncio.wait_for(ws.recv(), 5) == "Welcome"
                return
            # Frames are not inspected. The guide says so, and this shows it.
            for text in ["one", "two", "مرحبا", "<script>alert(1)</script>", "end"]:
                await ws.send(text)
                assert await asyncio.wait_for(ws.recv(), 5) == text
                await asyncio.sleep(1)

    def websocket(self, case, session=False):
        try:
            asyncio.run(self.talk(case, session))
        except InvalidStatus as refusal:
            return [refusal.response.status_code]
        return [101]

    def handshake(self, case):
        """The default listener must end the connection before any request."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        raw = socket.create_connection(("127.0.0.1", self.port), timeout=20)
        try:
            context.wrap_socket(raw, server_hostname=case["headers"].get("Host"))
        except ssl.SSLError:
            return ["refused"]
        finally:
            raw.close()
        return ["accepted"]

    def health(self, case):
        """The private listener is reachable only inside the gateway container."""
        url = "http://127.0.0.1:8090" + case["path"]
        write = ("-o", "/dev/null", "-w", "%{http_code}")
        return [int(compose("exec", "-T", "gateway", "curl", "-sS", *write, url))]

    def http(self, case):
        host = self.hosts.get(case["site"]) or case["headers"]["Host"]
        url = "http://127.0.0.1:8080" + case["path"]
        write = ("-o", "/dev/null", "-w", "%{http_code} %{redirect_url}", "-H")
        command = ("exec", "-T", "gateway", "curl", "-sS", *write, "Host: " + host, url)
        status, _, target = compose(*command).partition(" ")
        expected = f"https://{host}{case['path']}" if status == "308" else ""
        assert target == expected, (case["id"], target)
        return [int(status)]

    def send(self, case):
        kind = case["kind"]
        if case["http2"]:
            return self.http2(case)
        if kind == "unknown-host":
            return self.request({**case, "site": "shop"})
        if kind == "other-server-name":
            others = [h for s, h in self.hosts.items() if s != case["site"]]
            return self.request(case, others[0])
        if kind == "trailing-dot":
            # nginx still selects the site, so only its own check can refuse this.
            host = self.hosts[case["site"]] + "."
            return self.request({**case, "headers": {"Host": host}})
        if kind == "websocket-session":
            return self.websocket(case, session=True)
        return getattr(self, kind)(case)

    def ordinary(self):
        """Overlap everything that leaves the gateway in its normal state."""
        cases = [c for c in self.cases.values() if c["kind"] not in LATER]
        lines = {}
        for case in cases:
            if case["connection"]:
                lines.setdefault(case["connection"], []).append(case)
        with ThreadPoolExecutor(32) as pool:
            groups = [pool.submit(self.shared, line) for line in lines.values()]
            single = {}
            for case in cases:
                if not case["connection"]:
                    single[case["id"]] = pool.submit(self.send, case)
                    # Stay below the 40 requests per second that one visitor may send.
                    time.sleep(0.04)
            self.observed.update({key: job.result() for key, job in single.items()})
            for group in groups:
                self.observed.update(group.result())
        # A visitor must not learn whether CRS or the agent refused a ticket.
        assert len(self.refusals) == 1, "The refusals of a ticket differ"

    def named(self, kind):
        return [case for case in self.cases.values() if case["kind"] == kind]

    def limits(self):
        """Fill the burst allowance, then hold every connection one visitor may have."""
        [burst], [held], [extra] = map(self.named, ("burst", "held", "extra"))
        workers = 12

        def flood(_):
            conn = self.connection(burst)
            try:
                share = burst["count"] // workers
                return [self.exchange(conn, burst) for _ in range(share)]
            finally:
                conn.close()

        with ThreadPoolExecutor(workers) as pool:
            jobs = list(pool.map(flood, range(workers)))
        self.observed[burst["id"]] = [status for job in jobs for status in job]
        # The allowance of 80 requests refills at 40 per second.
        time.sleep(2.5)
        begun = time.monotonic()
        ready = threading.Barrier(held["count"] + 1, timeout=20)

        def hold(_):
            conn = self.connection(held)
            try:
                response = self.ask(conn, held)
                ready.wait()
                response.read()
                return response.status
            finally:
                conn.close()

        with ThreadPoolExecutor(held["count"]) as pool:
            jobs = [pool.submit(hold, i) for i in range(held["count"])]
            ready.wait()
            # Refill again, so only the connection limit can refuse the next requests.
            time.sleep(2.5)
            self.observed[extra["id"]] = self.request(extra)
            assert time.monotonic() - begun < 7.5, "Too slow to hold all connections"
            self.observed[held["id"]] = [job.result() for job in jobs]

    def policy(self):
        for case in self.named("over-quota"):
            self.observed[case["id"]] = self.request(case)
        admin = compose("port", "control", "8000").split(":")[-1]
        token = (ROOT / ".runtime/admin_token").read_text().strip()

        def bans(method, path="", data=None):
            conn = http.client.HTTPConnection("127.0.0.1", admin, timeout=5)
            try:
                conn.request(
                    method,
                    "/v1/sites/shop/bans" + path,
                    json.dumps(data) if data else None,
                    {
                        "Authorization": "Bearer " + token,
                        "Content-Type": "application/json",
                    },
                )
                assert conn.getresponse().status == 204, "Ban update failed"
            finally:
                conn.close()

        bans("POST", data={"address": self.peer, "seconds": 60})
        for case in self.named("banned"):
            self.observed[case["id"]] = self.request(case)
        bans("DELETE", "/" + self.peer)
        compose("stop", "-t", "2", "agent")
        for case in self.named("agent-down"):
            self.observed[case["id"]] = self.request(case)


def settled():
    """Wait until every service has finished writing its records."""
    end, previous = time.monotonic() + 30, None
    while time.monotonic() < end:
        logs = compose(
            "logs",
            "--no-color",
            "--no-log-prefix",
            *("gateway", "collector", "catalog", "forum"),
        ).splitlines()
        if len(logs) == previous:
            return logs
        previous = len(logs)
        time.sleep(2)
    raise TimeoutError("The receipts did not settle")


def configuration(inventory):
    dump = subprocess.run(
        ["docker", "compose", *COMPOSE_FILES, "-p", PROJECT]
        + ["exec", "-T", "gateway", "nginx", "-T"],
        cwd=ROOT,
        env=ENV,
        text=True,
        check=True,
        capture_output=True,
    ).stdout
    config = compare(dump, inventory)
    assert not config["exceptions"], "The acceptance sites have no CRS exceptions"
    mounted = compose("exec", "-T", "gateway", "cat", "/rendered/routes.json")
    if json.loads(mounted) != inventory:
        config["findings"].append(
            {"site": "gateway", "match": "routes.json", "problem": "not_reviewed"}
        )
    return config


def images():
    labels = '{{index .Config.Labels "com.docker.compose.service"}}'
    return read_images(
        subprocess.check_output(
            ["docker", "inspect", "--format"]
            + [labels + " {{.Config.Image}} {{.Image}}"]
            + compose("ps", "-aq").split(),
            text=True,
        )
    )


def summary(result):
    print(f"Generation {result['generation']}")
    for service, image in sorted(result["images"].items()):
        print(f"  {service:10} {image['image']} {image['digest']}")
    for line in result["matrix"]:
        print(
            f"  {line['site']:10} {line['class']:15} {line['match']:15}"
            f" {line['requests']:4} requests {line['deliveries']:4} delivered"
        )
    for known in result["known_false_blocks"]:
        rules = ", ".join(map(str, known["rules"]))
        print(f"KNOWN FALSE BLOCK {known['case']}: rule {rules}. {known['note']}")
    for failure in result["failures"]:
        print("FAIL " + failure)


def run(authorities):
    inventory = json.loads((FIXTURES / "acceptance.json").read_text())
    cases = load_cases(FIXTURES / "cases.toml")
    compose("up", "--no-build", "-d", "--wait", "--wait-timeout", "120")
    config = configuration(inventory)
    found = images()
    matrix = Matrix(cases, inventory, authorities)
    matrix.ordinary()
    matrix.limits()
    matrix.policy()
    observed = {
        key: Counter(str(status) for status in statuses)
        for key, statuses in matrix.observed.items()
    }
    result = report(settled(), inventory, config, found, cases, observed)
    OUTPUT.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    summary(result)
    assert result["passed"], f"{len(result['failures'])} problems. See {OUTPUT}"
    print(
        f"{result['requests']} recorded requests, {result['origins']} deliveries"
        f" and {len(cases)} cases reconciled with the reviewed inventory"
    )


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    # A run that stops early must not leave the last report behind.
    OUTPUT.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory() as folder:
        try:
            run(prepare(Path(folder)))
        except subprocess.CalledProcessError as error:
            print(error.output)
            raise
        finally:
            compose("down", "-v", "-t", "2")
