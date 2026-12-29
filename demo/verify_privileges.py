"""Exercise runtime permissions and signed policy loading on disposable volumes."""

import json
import subprocess
import urllib.request

from verify import ENV, PROJECT, ROOT, compose, eventually


def redis(role, *args, server="cache", secret=None):
    return subprocess.run(
        [
            "docker",
            "compose",
            "-f",
            "compose.yaml",
            "-p",
            PROJECT,
            "exec",
            "-T",
            server,
            "redis-cli",
            "--user",
            role,
            "--askpass",
            *args,
        ],
        cwd=ROOT,
        env=ENV,
        text=True,
        check=True,
        capture_output=True,
        input=(ROOT / ".runtime" / f"redis_{secret or role}").read_text().strip() + "\n",
    ).stdout.strip()


def run():
    def shell(service, script):
        return compose("exec", "-T", service, "sh", "-ec", script)

    for service in ["collector", "control", "agent"]:
        shell(service, "test ! -e /run/secrets/db_password")
    shell(
        "agent",
        "test -r /run/secrets/policy_verify && test ! -e /run/secrets/policy_signing",
    )
    shell(
        "collector",
        "test ! -e /run/secrets/db_control && test ! -e /run/secrets/policy_signing",
    )
    shell(
        "control",
        "test ! -e /run/secrets/db_collector && test ! -e /run/secrets/client_key",
    )

    def sql(statement):
        return compose("exec", "-T", "db", "psql", "-U", "waf", "-Atc", statement)

    assert (
        sql("""SELECT bool_and(NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls))
          AND count(*)=2 FROM pg_roles WHERE rolname IN ('waf_collector','waf_control')""")
        == "t"
    )
    for role, table, privilege in [
        ("collector", "revisions", "INSERT"),
        ("collector", "console_accounts", "SELECT"),
        ("collector", "console_sessions", "SELECT"),
        ("control", "traffic", "DELETE"),
        ("control", "revisions", "UPDATE"),
        ("control", "audit", "DELETE"),
        ("control", "access_log", "DELETE"),
        ("control", "access_log", "UPDATE"),
        ("collector", "access_log", "INSERT"),
        ("collector", "access_log", "SELECT"),
    ]:
        assert (
            sql(f"SELECT has_table_privilege('waf_{role}','{table}','{privilege}')")
            == "f"
        )
    assert "NOAUTH" in compose(
        "exec", "-T", "cache", "redis-cli", "GET", "waf:v1:shop:applied"
    )
    assert redis("agent", "PING").endswith("PONG")
    assert redis("control", "PING").endswith("PONG")
    assert "NOPERM" in redis("agent", "SET", "waf:v1:shop:ban:192.0.2.1", "1")
    assert "NOPERM" in redis("control", "SET", "waf:v1:shop:applied", "42")
    assert "NOPERM" in redis("control", "GET", "waf:v1:shop:quota:a:b")
    # Quota records live on their own server, with no access to bans or tickets.
    quota = "waf:v1:shop:quota:pages:192.0.2.1"
    assert "NOPERM" in redis("agent", "ZADD", quota, "1", "x")
    separate = {"server": "limits", "secret": "limits"}
    assert redis("agent", "ZADD", quota, "1", "x", **separate).endswith("1")
    for key in ("ban:192.0.2.1", "used:x", "applied"):
        assert "NOPERM" in redis(
            "agent", "SET", "waf:v1:shop:" + key, "1", **separate
        )
    print("Service credentials, database grants and Redis ACLs passed", flush=True)

    # A single-address IPv6 ban from an earlier version moves to its /64 at startup.
    old, new = "waf:v1:shop:ban:2001:db8::5", "waf:v1:shop:ban:2001:db8::"
    redis("control", "SET", old, "earlier", "EX", "600")
    subprocess.run(
        ["docker", "restart", "--time", "2", compose("ps", "-q", "control")],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    eventually(lambda: redis("control", "GET", new).endswith("earlier"))
    assert not redis("control", "GET", old).endswith("earlier")
    assert int(redis("control", "TTL", new).split()[-1]) > 500
    print("Existing IPv6 bans migrated", flush=True)

    # Bans are saved as transactions. They must survive a Redis restart.
    port = compose("port", "control", "8000").split(":")[-1]
    token = (ROOT / ".runtime/admin_token").read_text().strip()
    urllib.request.urlopen(
        urllib.request.Request(
            f"http://127.0.0.1:{port}/v1/sites/shop/bans",
            json.dumps({"address": "192.0.2.90", "seconds": 600}).encode(),
            {"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        ),
        timeout=5,
    ).close()
    subprocess.run(
        ["docker", "restart", "--time", "2", compose("ps", "-q", "cache")],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    ban = "waf:v1:shop:ban:192.0.2.90"
    eventually(lambda: int(redis("control", "TTL", ban).split()[-1]) > 500)
    assert "AOF-loading-client" not in compose("logs", "cache")
    print("Bans survive a Redis restart", flush=True)

    path = "/state/policy.json"
    original = shell("control", f"cat {path}")
    envelope = json.loads(original)
    envelope["policy"]["sites"]["shop"]["revision"] = 999
    compose(
        "exec",
        "-T",
        "control",
        "sh",
        "-ec",
        'printf %s "$1" > /state/test.json && mv /state/test.json /state/policy.json',
        "fixture",
        json.dumps(envelope, separators=(",", ":")),
    )
    eventually(lambda: "Rejected snapshot" in compose("logs", "--tail", "10", "agent"))
    assert redis("control", "GET", "waf:v1:shop:applied").endswith("1")
    # Compose start would rerun bootstrap and replace the changed policy.
    subprocess.run(
        ["docker", "restart", "--time", "2", compose("ps", "-q", "agent")],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    eventually(
        lambda: "Invalid policy signature" in compose("logs", "--tail", "10", "agent")
    )
    print("Changed policy rejected on reload and startup")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    ENV.update(WAF_DBIP_UPDATES="0")
    try:
        compose("up", "-d", "--no-build", "--wait", "--wait-timeout", "90")
        run()
    except subprocess.CalledProcessError as error:
        print(error.output)
        raise
    finally:
        compose("down", "-v", "-t", "2")
