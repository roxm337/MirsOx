"""Exercise proxy attribution inside an isolated gateway using its loopback peer."""

import json
import os
import subprocess
import tempfile
import urllib.request
from pathlib import Path

from verify import COMPOSE_FILES, ENV, PROJECT, ROOT, eventually


def run(directory):
    # Containers read this folder as another user. Temporary folders are private on Linux.
    directory.chmod(0o755)
    config = directory / "sites.toml"
    config.write_text(
        (ROOT / "demo/sites.toml")
        .read_text()
        .replace(
            'host = "shop.test"',
            """host = "shop.test"
crs_bans = {threshold=2, seconds=5, max_seconds=10}
client_ip = {header="X-Forwarded-For", trusted_proxies=["127.0.0.1/32","192.0.2.10/32"]}""",
        )
    )
    override = directory / "proxy.yaml"
    fixture_dir = os.getenv("WAF_TEST_MMDB")
    if fixture_dir:
        config.write_text(
            config.read_text().replace(
                "[sites.initial.filters]",
                """[[sites.initial.rules]]
id="country-test"
action="block"
country="JP"
[[sites.initial.rules]]
id="asn-test"
action="block"
asn=15169
[sites.initial.filters]""",
                1,
            )
        )
    geo = f"{Path(fixture_dir).resolve() if fixture_dir else directory}:/geoip:ro"
    override.write_text(
        json.dumps(
            {
                "services": {
                    "bootstrap": {"volumes": [f"{config}:/config/sites.toml:ro", geo]},
                    "agent": {"volumes": [geo]},
                    "collector": {"volumes": [geo]},
                }
            }
        )
    )

    def compose(*args):
        return subprocess.check_output(
            [
                "docker",
                "compose",
                "-p",
                PROJECT,
                *COMPOSE_FILES,
                "-f",
                str(override),
                *args,
            ],
            cwd=ROOT,
            env=ENV,
            text=True,
        ).strip()

    def visit(
        forwarded="", host="shop.test", path="/", source="127.0.0.1", fixture=False
    ):
        return compose(
            "exec",
            "-T",
            "gateway",
            "curl",
            "--silent",
            "--show-error",
            "--insecure",
            "--max-time",
            "4",
            "--interface",
            source,
            "--resolve",
            f"{host}:8443:127.0.0.1",
            "-A",
            "Mozilla/5.0",
            "-H",
            f"X-Forwarded-For: {forwarded}",
            *(
                [
                    "-H",
                    "Content-Type: application/json",
                    "-d",
                    '{"input":"<script>alert(1)</script>"}',
                ]
                if fixture
                else []
            ),
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}:%header{demo-peer}",
            f"https://{host}:8443{path}",
        )

    try:
        compose("up", "--no-build", "-d", "--wait", "--wait-timeout", "60")
        port = compose("port", "control", "8000").split(":")[-1]
        token = (ROOT / ".runtime/admin_token").read_text().strip()

        def api(path, body=None):
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/sites/shop/{path}",
                data=json.dumps(body).encode() if body else None,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                },
            )
            with urllib.request.urlopen(req, timeout=4) as response:
                return json.loads(response.read() or b"null")

        if fixture_dir:
            assert visit("2001:218::1") == "403:"
            assert visit("1.0.0.1") == "403:"
            eventually(lambda: api("events?q=asn-test")["events"])
            assert api("events?q=country-test")["events"]
            assert api("lookup", {"address": "2001:218::1"})["intel"]["country"] == "JP"
            assert api("lookup", {"address": "1.0.0.1"})["intel"]["asn"] == 15169
            assert api("events?country=JP")["events"][0]["country"] == "JP"
            assert any(
                row["code"] == "JP" and row["blocked"] for row in api("geography")
            )
            print("IPv6 country and IPv4 ASN lookups passed")
        first, second = "198.51.100.4", "198.51.100.5"
        assert visit() == "400:"
        assert visit("invalid") == "400:"
        assert visit("192.0.2.10") == "400:"
        assert visit(first, source="127.0.0.2") == "200:127.0.0.2"
        assert visit(host="community.test") == "200:"
        assert visit(f"{second}, {first}, 192.0.2.10") == f"200:{first}"
        assert visit("2001:db8::1") == "200:2001:db8::1"
        for _ in range(3):
            assert visit(first, path="/login") == f"200:{first}"
        assert visit(first, path="/login") == "429:"
        assert visit(second, path="/login") == f"200:{second}"
        api("bans", {"address": first, "seconds": 60})
        assert api("lookup", {"address": first})["ban_seconds"] > 0
        assert visit(first) == "403:"
        assert visit(second) == f"200:{second}"
        eventually(
            lambda: any(
                e["address"] == first for e in api("events?reason=ban")["events"]
            )
        )
        print("Proxy attribution, isolation, quota, ban and telemetry checks passed")

        def active(address):
            return next((b for b in api("bans") if b["address"] == address), None)

        assert visit(second, fixture=True) == "403:"
        eventually(lambda: api("events?reason=inspection")["events"])
        assert not active(second)
        assert visit(second, fixture=True) == "403:"
        eventually(lambda: active(second))
        assert "2 confirmed blocks" in active(second)["note"]
        assert visit(second) == "403:"
        assert visit("198.51.100.6") == "200:198.51.100.6"
        eventually(lambda: not active(second), 12)
        assert visit(second) == f"200:{second}"
        for _ in range(2):
            assert visit(second, fixture=True) == "403:"
        eventually(lambda: active(second))
        if "3 confirmed blocks" in active(second)["note"]:
            # The two-second check ran between the two requests. Repeat once.
            eventually(lambda: not active(second), 12)
            assert visit(second, fixture=True) == "403:"
            eventually(lambda: active(second))
        assert "10s" in active(second)["note"], active(second)
        assert any(a["operation"] == "Automatic ban applied" for a in api("audit"))
        print("Opt-in CRS ban, expiry, escalation and audit passed")

        # A banned client that keeps attacking must not write to the audit log.
        loud = "198.51.100.8"
        for _ in range(2):
            assert visit(loud, fixture=True) == "403:"
        eventually(lambda: active(loud))
        for _ in range(4):
            assert visit(loud, fixture=True) == "403:"
        eventually(lambda: not active(loud), 12)
        operations = [a["operation"] for a in api("audit") if a["subject"] == loud]
        assert "Automatic ban applied" in operations
        assert "Active ban preserved" not in operations, operations
        assert len(operations) <= 4, operations
        print("Attacks during a ban leave no audit entries")

        # One IPv6 customer controls a /64. Changing address must not avoid a ban.
        network = "2001:db8:5:6:"
        for host_part in (":1", "a:b:c:d"):
            assert visit(network + host_part, fixture=True) == "403:"
        eventually(lambda: active("2001:db8:5:6::"))
        assert active("2001:db8:5:6::")["network"] == "2001:db8:5:6::/64"
        assert visit(network + ":77") == "403:"
        assert visit("2001:db8:5:7::1") == "200:2001:db8:5:7::1"
        assert api("lookup", {"address": network + ":88"})["ban_seconds"] > 0
        eventually(lambda: not active("2001:db8:5:6::"), 12)
        assert visit(network + ":77") == f"200:{network}:77"
        api("bans", {"address": "2001:db8:8::9", "seconds": 60})
        assert visit("2001:db8:8::a") == "403:"
        print("IPv6 bans and strikes cover the whole /64")

        # A database that needs 0.7 s for each write must not disable automatic bans.
        compose(
            "exec",
            "-T",
            "db",
            "psql",
            "-U",
            "waf",
            "-qc",
            "CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS"
            " 'BEGIN PERFORM pg_sleep(0.7); RETURN NULL; END';"
            "CREATE TRIGGER a_slow BEFORE INSERT ON traffic FOR EACH STATEMENT EXECUTE FUNCTION slow()",
        )
        third = "198.51.100.7"
        for _ in range(2):
            assert visit(third, fixture=True) == "403:"
        eventually(lambda: active(third))
        assert visit(third) == "403:"
        print("Automatic ban with slow database writes passed")
    except Exception:
        print(
            compose(
                "logs",
                "--tail",
                "6",
                "bootstrap",
                "gateway",
                "agent",
                "control",
                "collector",
            )
        )
        raise
    finally:
        compose("down", "-v", "-t", "2")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    with tempfile.TemporaryDirectory() as folder:
        run(Path(folder))
