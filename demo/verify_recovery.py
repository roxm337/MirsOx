"""Restore a disposable deployment, then check that a genuine old policy stays rejected."""

import json
import secrets
import subprocess
import tempfile
import urllib.request
from pathlib import Path

from recovery import Recovery
from verify import COMPOSE_FILES, ENV, PROJECT, ROOT, compose, eventually, inside
from verify_accounts import account


def up(*services):
    compose("up", "--no-build", "-d", "--wait", "--wait-timeout", "90", *services)


def sql(statement):
    return compose(
        "exec",
        "-T",
        "db",
        "psql",
        "-U",
        "waf",
        "-XAt",
        "-v",
        "ON_ERROR_STOP=1",
        "-c",
        statement,
    )


def site(data=None):
    port = compose("port", "control", "8000").split(":")[-1]
    token = (ROOT / ".runtime/admin_token").read_text().strip()
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/v1/sites/shop",
        method="GET" if data is None else "PUT",
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
        },
        data=json.dumps(data).encode() if data else None,
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.load(resp)


def run(dest):
    recovery = Recovery([*COMPOSE_FILES, "-p", PROJECT], ENV)
    up()
    previously_signed = inside("control", "cat /state/policy.json")
    account("create", "recovery", "shop:viewer", password=secrets.token_urlsafe(24))
    sql(
        "INSERT INTO console_sessions VALUES ('fixture','recovery',now()+interval '1 hour')"
    )
    original = site()
    assert original["revision"] == 1
    site(
        {
            "expected_revision": 1,
            "policy": original["policy"],
            "note": "recovery fixture",
        }
    )
    eventually(lambda: site()["agent_revision"] == 2)
    recovery.backup(dest)
    key = dest.parent / "backup.key"
    key.write_text(secrets.token_hex(32))
    key.chmod(0o600)
    encrypted = dest.parent / "protected"
    recovery.encrypted("backup", encrypted, key)
    recovery.encrypted("verify", encrypted, key)
    try:
        recovery.restore(dest)
    except ValueError as exc:
        assert "empty database" in str(exc)
    else:
        raise AssertionError("Nonempty restore target accepted")
    compose("down", "-v", "-t", "2")
    up("db")
    pin = dest / "current.json"
    saved = pin.read_bytes()
    pin.write_bytes(saved + b" ")
    try:
        recovery.restore(dest)
    except ValueError as exc:
        assert "checksum mismatch" in str(exc)
    else:
        raise AssertionError("Damaged backup accepted")
    pin.write_bytes(saved)
    recovery.encrypted("restore", encrypted, key)
    show = ("run", "--rm", "-T", "--no-deps", "bootstrap", "bootstrap", "checkpoint")
    assert recovery.run(*show) == saved
    up()
    eventually(lambda: site()["agent_revision"] == 2)
    assert site()["policy"] == original["policy"]
    assert "recovery" in account("list")
    assert sql("SELECT count(*) FROM console_sessions") == "0"
    assert sql("SELECT count(*) FROM audit WHERE detail='recovery fixture'") == "1"
    print(
        "Clean restore, account, audit, session invalidation and policy activation passed",
        flush=True,
    )
    replay = "cat > /state/replay && mv /state/replay /state/policy.json"
    inside("control", replay, data=previously_signed)
    eventually(lambda: "Rejected snapshot" in compose("logs", "--tail", "10", "agent"))
    assert site()["agent_revision"] == 2
    subprocess.run(
        ["docker", "restart", "--time", "2", compose("ps", "-q", "agent")],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    eventually(
        lambda: (
            "Policy does not match current checkpoint"
            in compose("logs", "--tail", "10", "agent")
        )
    )
    sql("DELETE FROM revisions WHERE site='shop' AND revision=2")
    try:
        compose("run", "--rm", "--no-deps", "-T", "bootstrap")
    except subprocess.CalledProcessError as exc:
        assert "Policy revision rollback" in exc.output, exc.output
    else:
        raise AssertionError(
            "Older database was allowed to replace the trusted checkpoint"
        )
    print(
        "Signed replay rejected on reload and restart, older database rejected on bootstrap"
    )


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    ENV.update(WAF_DBIP_UPDATES="0")
    with tempfile.TemporaryDirectory() as temp:
        try:
            run(Path(temp) / "backup")
        finally:
            compose("down", "-v", "-t", "2")
