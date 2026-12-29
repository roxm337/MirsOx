"""Back up the MirsOx database and trusted policy checkpoint. Restore only to an empty database."""

import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DB = ("exec", "-T", "db")
PIN = "/policy-trust/current.json"
# ./mirsox names the file of the production profile.
SITES = os.getenv("WAF_SITES_FILE", "demo/sites.toml")


def checksum(file):
    digest = hashlib.sha256()
    with file.open("rb") as src:
        for block in iter(lambda: src.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def identity():
    names = (".runtime/policy_verify", ".runtime/client_key")
    # One name for both profiles, so that a backup of the demo profile fits the other.
    sites = {"demo/sites.toml": checksum(ROOT / SITES)}
    return sites | {name: checksum(ROOT / name) for name in names}


class Recovery:
    def __init__(self, options=("-f", "compose.yaml"), env=None):
        self.command = ["docker", "compose", *options]
        self.env = env

    def run(self, *args, **kwargs):
        kwargs.setdefault("stdout", subprocess.PIPE)
        return subprocess.run(
            [*self.command, *args], cwd=ROOT, env=self.env, check=True, **kwargs
        ).stdout

    def backup(self, dest):
        dest.mkdir(mode=0o700)
        dump = dest / "waf.dump"

        def checkpoint():
            return self.run("exec", "-T", "control", "cat", PIN)

        before = checkpoint()
        if json.loads(before)["generation"] != checksum(ROOT / SITES):
            raise ValueError(f"Running configuration differs from {SITES}")
        with dump.open("xb") as out:
            self.run(
                *DB,
                "pg_dump",
                "-U",
                "waf",
                "-Fc",
                "--no-acl",
                "--no-owner",
                "--exclude-table-data=public.console_sessions",
                "--exclude-table-data=public.recent_clients",
                "--exclude-table-data=public.deliveries",
                "waf",
                stdout=out,
            )
            os.fsync(out.fileno())
        if before != checkpoint():
            raise ValueError(
                "Policy changed during backup. Retry into a new directory."
            )
        with dump.open("rb") as src:
            self.run(*DB, "pg_restore", "--list", stdin=src, stdout=subprocess.DEVNULL)
        (dest / "current.json").write_bytes(before)
        (dest / "sites.toml").write_bytes((ROOT / SITES).read_bytes())
        manifest = {
            "identity": identity(),
            "files": {
                name: checksum(dest / name)
                for name in ("waf.dump", "current.json", "sites.toml")
            },
        }
        (dest / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")

    def restore(self, dest):
        manifest = json.loads((dest / "manifest.json").read_bytes())
        if manifest["identity"] != identity():
            raise ValueError("Configuration or deployment keys differ from the backup")
        for name in ("waf.dump", "current.json", "sites.toml"):
            if checksum(dest / name) != manifest["files"][name]:
                raise ValueError(f"Backup checksum mismatch for {name}")
        if (
            self.run(
                *DB,
                "psql",
                "-U",
                "waf",
                "-XAtc",
                "SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace",
            ).strip()
            != b"0"
        ):
            raise ValueError("Restore requires an empty database")
        # Never overwrite the trusted checkpoint, including on a repeat restore.
        self.run(
            "run",
            "--rm",
            "-T",
            "--no-deps",
            "--entrypoint",
            "sh",
            "bootstrap",
            "-ec",
            """cd /policy-trust
            tmp=$(mktemp .restore.XXXXXXXX)
            trap 'rm "$tmp"' EXIT
            cat > "$tmp"
            chmod 644 "$tmp"
            if test -e current.json; then
                cmp "$tmp" current.json || { echo 'Existing checkpoint differs' >&2; exit 1; }
            else
                ln "$tmp" current.json
            fi""",
            input=(dest / "current.json").read_bytes(),
        )
        with (dest / "waf.dump").open("rb") as src:
            self.run(
                *DB,
                "pg_restore",
                "--single-transaction",
                "--no-owner",
                "--no-acl",
                "-U",
                "waf",
                "-d",
                "waf",
                stdin=src,
            )
        self.run(
            *DB,
            "psql",
            "-U",
            "waf",
            "-X",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            "UPDATE report_archive SET delivery='failed' WHERE delivery='pending'",
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("backup", "restore"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    recovery = Recovery()
    if args.action == "backup":
        recovery.backup(args.directory)
    else:
        recovery.restore(args.directory)
    print(f"Completed {args.action} for {args.directory}")
