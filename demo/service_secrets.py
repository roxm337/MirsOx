"""Provision service secrets in the private .runtime directory from init.sh."""

import hashlib
import hmac
import os
import secrets
import subprocess
import tempfile
from pathlib import Path

root = Path(".runtime")


def install(name, data):
    with tempfile.NamedTemporaryFile(dir=root, delete=False) as f:
        f.write(data)
        os.fchmod(f.fileno(), 0o444)
    os.replace(f.name, root / name)


def password(name):
    path = root / name
    if not path.exists():
        install(name, secrets.token_hex(32).encode())
    value = path.read_text().strip()
    if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError(f"Invalid {name}")
    return value.encode()


for role in ("control", "collector"):
    password(f"db_{role}")

# Preserve the existing pseudonyms across the database credential migration.
if not (root / "client_key").exists():
    install(
        "client_key",
        hmac.digest((root / "db_password").read_bytes(), b"waf-client-v1", "sha256"),
    )

private = root / "policy_signing"
if not private.exists():
    if (root / "policy_verify").exists():
        raise RuntimeError("Restore the missing policy signing key before continuing")
    install(
        "policy_signing",
        subprocess.check_output(
            ["openssl", "genpkey", "-algorithm", "ED25519", "-outform", "DER"]
        ),
    )
public = subprocess.check_output(
    [
        "openssl",
        "pkey",
        "-inform",
        "DER",
        "-in",
        str(private),
        "-pubout",
        "-outform",
        "DER",
    ]
)
if len(public) != 44 or public[:12] != bytes.fromhex("302a300506032b6570032100"):
    raise ValueError("Expected an Ed25519 public key")
if (root / "policy_verify").exists():
    if (root / "policy_verify").read_bytes() != public[12:]:
        raise ValueError("Mismatched policy keys")
else:
    install("policy_verify", public[12:])

common = "+ping +script|load +time +set +zadd +zremrangebyscore +zrange"
# Two servers. Visitors control how much the limits store holds, so it has no access
# to bans, challenge tickets or heartbeats. Passwords come from redis_<secret>.
limits = {
    ("agent", "limits"): f"{common} +evalsha +exists +zcard +pexpire ~waf:v1:*:quota:* ~waf:v1:*:limited:*",
    ("metrics", "metrics"): "+info",
}
cache = {
    (
        "agent",
        "agent",
    ): "+ping +mget +set %R~waf:v1:*:ban:* %R~waf:v1:*:recent-crs:* ~waf:v1:*:used:* %W~waf:v1:*:applied %W~waf:v1:system:*",
    (
        "control",
        "control",
    ): f"{common} +evalsha +info +scan +ttl +pttl +get +mget +setex +del +zrem +zcount +multi +exec ~waf:v1:*:ban:* ~waf:v1:*:active ~waf:v1:*:recent-crs:* %R~waf:v1:*:applied %R~waf:v1:system:*",
    ("metrics", "metrics"): "+info",
}
# Redis reloads its append-only file with the default user's permissions. Limiting them
# makes it refuse saved transactions, so every ban would vanish on restart. The cache
# therefore disables anonymous login entirely instead of restricting it.
for file, default, roles in (
    ("redis.acl", "off ~* &* +@all", cache),
    ("limits.acl", "on nopass -@all +ping", limits),
):
    lines = [f"user default {default}"]
    for (name, secret), grants in roles.items():
        digest = hashlib.sha256(password(f"redis_{secret}")).hexdigest()
        lines.append(f"user {name} on #{digest} -@all {grants}")
    acl = ("\n".join(lines) + "\n").encode()
    if not (root / file).exists() or (root / file).read_bytes() != acl:
        install(file, acl)
