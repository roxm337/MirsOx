"""Back up the MirsOx database and trusted policy checkpoint. Restore only to an empty database."""

import argparse
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DB = ("exec", "-T", "db")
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


FILES = ("waf.dump", "current.json", "sites.toml", "manifest.json")


def backup_key(key):
    with key.open("rb") as secret:
        info = os.fstat(secret.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise ValueError("Use a private backup key file with mode 0600")
        value = secret.read(1025).rstrip(b"\n")
    if not 32 <= len(value) <= 1024 or not all(33 <= c <= 126 for c in value):
        raise ValueError(
            "Use a single random backup key of 32 to 1024 printable characters"
        )
    return value


def require_gpg():
    """Fail before the database dump instead of after it."""
    need = "Install GnuPG 2.2.7 or newer for encrypted backups"
    try:
        said = subprocess.run(["gpg", "--version"], capture_output=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        raise ValueError(need) from None
    version = re.match(rb"gpg \(.*\) (\d+)\.(\d+)\.(\d+)", said.stdout)
    if not version or tuple(map(int, version.groups())) < (2, 2, 7):
        raise ValueError(need)


def transfer(source, target, value, decrypt=False):
    """Use GnuPG integrity protection and never expose the key in argv or env."""
    suffix = ".gpg"
    with tempfile.TemporaryDirectory() as home:
        for name in FILES:
            src = source / (name + suffix if decrypt else name)
            dst = target / (name if decrypt else name + suffix)
            if src.is_symlink() or not src.is_file():
                raise ValueError(f"Missing or invalid backup file: {src.name}")
            action = (
                ["--decrypt"]
                if decrypt
                else [
                    "--cipher-algo",
                    "AES256",
                    "--compress-algo",
                    "none",
                    "--symmetric",
                ]
            )
            with dst.open("xb") as out:
                result = subprocess.run(
                    [
                        "gpg",
                        "--no-options",
                        "--homedir",
                        home,
                        "--batch",
                        "--status-fd",
                        "2",
                        "--no-symkey-cache",
                        "--pinentry-mode",
                        "loopback",
                        "--passphrase-fd",
                        "0",
                        "--output",
                        "-",
                        *action,
                        str(src.resolve()),
                    ],
                    input=value + b"\n",
                    stdout=out,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                if result.returncode or (
                    decrypt
                    and b"[GNUPG:] DECRYPTION_OKAY" not in result.stderr.splitlines()
                ):
                    raise ValueError(
                        f"GnuPG failed for {src.name}. Check the key, file integrity and disk space"
                    )
                os.fsync(out.fileno())


class Recovery:
    def __init__(self, options=("-f", "compose.yaml"), env=None):
        self.command = ["docker", "compose", *options]
        self.env = env

    def run(self, *args, **kwargs):
        kwargs.setdefault("stdout", subprocess.PIPE)
        return subprocess.run(
            [*self.command, *args], cwd=ROOT, env=self.env, check=True, **kwargs
        ).stdout

    def encrypted(self, action, dest, key):
        value = backup_key(key)
        require_gpg()
        if action == "backup":
            # The encrypted manifest is written last.
            dest.mkdir(mode=0o700)
            with tempfile.TemporaryDirectory(dir=ROOT / ".runtime") as private:
                plain = Path(private) / "plain"
                self.backup(plain)
                transfer(plain, dest, value)
        else:
            with tempfile.TemporaryDirectory(dir=ROOT / ".runtime") as private:
                plain = Path(private)
                transfer(dest, plain, value, decrypt=True)
                if action == "verify":
                    self.verify(plain)
                else:
                    self.restore(plain)

    def backup(self, dest):
        dest.mkdir(mode=0o700)
        dump = dest / "waf.dump"

        def checkpoint():
            return self.run("exec", "-T", "control", "bootstrap", "checkpoint")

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

    def verify(self, dest):
        if (dest / "manifest.json.gpg").is_file():
            raise ValueError("This backup is encrypted. Add --key-file with its key")
        for name in FILES:
            path = dest / name
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"Invalid backup file: {name}")
        manifest = json.loads((dest / "manifest.json").read_bytes())
        if manifest["identity"] != identity():
            raise ValueError("Configuration or deployment keys differ from the backup")
        for name in ("waf.dump", "current.json", "sites.toml"):
            if checksum(dest / name) != manifest["files"][name]:
                raise ValueError(f"Backup checksum mismatch for {name}")

    def restore(self, dest):
        self.verify(dest)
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
        # This never overwrites a trusted checkpoint, including on a repeated restore.
        self.run(
            *("run", "--rm", "-T", "--no-deps"),
            *("bootstrap", "bootstrap", "restore-checkpoint"),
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


def stop(number, frame):
    """End like Ctrl-C, so that the unencrypted copy is removed. Only the first signal
    counts, because another one would interrupt the removal."""
    for other in SIGNALS:
        signal.signal(other, signal.SIG_IGN)
    raise KeyboardInterrupt(number)


SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


if __name__ == "__main__":
    for number in SIGNALS:
        # nohup and background jobs ignore some of them on purpose.
        if signal.getsignal(number) != signal.SIG_IGN:
            signal.signal(number, stop)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("backup", "restore", "verify"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--key-file", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    recovery = Recovery()
    if args.key_file:
        recovery.encrypted(args.action, args.directory, args.key_file)
    elif args.action == "backup":
        recovery.backup(args.directory)
    elif args.action == "verify":
        recovery.verify(args.directory)
    else:
        recovery.restore(args.directory)
    print(f"Completed {args.action} for {args.directory}")
