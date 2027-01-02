"""Verify encrypted backups using the real GnuPG executable and synthetic data."""

import hashlib
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import recovery


@unittest.skipUnless(shutil.which("gpg"), "GnuPG required")
class Encryption(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.runtime = self.root / ".runtime"
        self.runtime.mkdir(mode=0o700)
        self.key = self.root / "key"
        self.key.write_text(secrets.token_hex(32))
        self.key.chmod(0o600)
        self.dest = self.root / "encrypted"
        self.payload = {name: secrets.token_bytes(5000) for name in recovery.FILES}
        self.job = recovery.Recovery()
        self.job.backup = self.save
        self.job.restore = mock.Mock(side_effect=self.check)
        patch = mock.patch.object(recovery, "ROOT", self.root)
        patch.start()
        self.addCleanup(patch.stop)

    def save(self, path):
        path.mkdir()
        for name, data in self.payload.items():
            (path / name).write_bytes(data)

    def check(self, path):
        for name, data in self.payload.items():
            self.assertEqual((path / name).read_bytes(), data)

    def test_round_trip_and_integrity(self):
        self.job.encrypted("backup", self.dest, self.key)
        self.assertEqual(
            {p.name for p in self.dest.iterdir()}, {n + ".gpg" for n in recovery.FILES}
        )
        self.job.encrypted("restore", self.dest, self.key)
        self.job.restore.assert_called_once()
        self.job.restore.reset_mock()
        self.assertEqual(list(self.runtime.iterdir()), [])
        target = self.dest / "manifest.json.gpg"
        target.write_bytes(target.read_bytes()[:-8])
        with self.assertRaisesRegex(ValueError, "GnuPG failed"):
            self.job.encrypted("restore", self.dest, self.key)
        self.key.write_text(secrets.token_hex(32))
        with self.assertRaisesRegex(ValueError, "GnuPG failed"):
            self.job.encrypted("restore", self.dest, self.key)
        self.job.restore.assert_not_called()
        self.assertEqual(list(self.runtime.iterdir()), [])

    def test_public_key_file_refused(self):
        self.key.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "0600"):
            self.job.encrypted("backup", self.dest, self.key)

    def test_missing_gpg_found_before_the_dump(self):
        self.job.backup = mock.Mock()
        for found in (
            FileNotFoundError("gpg"),
            subprocess.CompletedProcess([], 0, b"gpg (GnuPG) 2.2.6\n"),
        ):
            with (
                mock.patch.object(recovery.subprocess, "run", side_effect=[found]),
                self.assertRaisesRegex(ValueError, "Install GnuPG 2.2.7"),
            ):
                self.job.encrypted("backup", self.dest, self.key)
        self.job.backup.assert_not_called()
        self.assertFalse(self.dest.exists())

    def test_forgotten_key_option_is_named(self):
        self.job.encrypted("backup", self.dest, self.key)
        with self.assertRaisesRegex(ValueError, "Add --key-file"):
            self.job.verify(self.dest)

    def test_interruption_removes_the_unencrypted_copy(self):
        self.install()
        sites = self.root / "config/sites.toml"
        generation = hashlib.sha256(sites.read_bytes()).hexdigest()
        # Stands in for Docker: a checkpoint, then a dump that does not end by itself.
        tools = self.root / "tools"
        tools.mkdir()
        docker = tools / "docker"
        docker.write_text(
            '#!/bin/sh\ncase "$*" in\n'
            f'*checkpoint*) echo \'{{"generation":"{generation}"}}\' ;;\n'
            "*pg_dump*) echo private; exec sleep 60 ;;\nesac\n"
        )
        docker.chmod(0o700)
        env = {**os.environ, "PATH": f"{tools}:{os.environ['PATH']}"}
        # A background job ignores Ctrl-C, and the command would inherit that.
        former = signal.signal(signal.SIGINT, signal.default_int_handler)
        self.addCleanup(signal.signal, signal.SIGINT, former)
        for number, group in (
            (signal.SIGINT, True),
            (signal.SIGHUP, True),
            (signal.SIGTERM, False),
        ):
            with self.subTest(signal=number.name):
                target = self.root / number.name
                command = subprocess.Popen(
                    [
                        *(sys.executable, self.root / "mirsox", "backup", target),
                        *("--key-file", self.key),
                    ],
                    env=env,
                    start_new_session=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                self.addCleanup(command.wait)
                self.addCleanup(command.kill)
                end = time.monotonic() + 20
                while not any(
                    p.stat().st_size for p in self.runtime.glob("*/plain/waf.dump")
                ):
                    self.assertLess(time.monotonic(), end, "The dump did not start")
                    time.sleep(0.02)
                (os.killpg if group else os.kill)(command.pid, number)
                self.assertNotEqual(command.wait(timeout=20), 0)
                self.assertEqual(list(self.runtime.rglob("waf.dump")), [])
                self.assertEqual(list(target.iterdir()), [])

    def install(self):
        source = Path(__file__).resolve().parents[1]
        cli = self.root / "mirsox"
        shutil.copy(source / "mirsox", cli)
        (self.root / "demo").mkdir()
        shutil.copy(source / "demo/recovery.py", self.root / "demo")
        env = self.root / ".env"
        env.write_text(
            "COMPOSE_FILE=compose.yaml:deploy/production.yaml:config/compose.yaml\n"
        )
        env.chmod(0o600)
        (self.root / "config").mkdir()
        sites = self.root / "config/sites.toml"
        sites.write_bytes(self.payload["sites.toml"])
        for name in ("client_key", "policy_verify"):
            (self.runtime / name).write_bytes(secrets.token_bytes(32))
        return cli, sites

    def test_offline_cli_verifies_matching_installation(self):
        cli, sites = self.install()
        with mock.patch.object(recovery, "SITES", "config/sites.toml"):
            identity = recovery.identity()
        self.payload["manifest.json"] = json.dumps(
            {
                "identity": identity,
                "files": {
                    name: hashlib.sha256(self.payload[name]).hexdigest()
                    for name in recovery.FILES[:-1]
                },
            }
        ).encode()
        self.job.encrypted("backup", self.dest, self.key)
        args = [cli, "verify-backup", self.dest, "--key-file", self.key]
        subprocess.run(args, check=True, capture_output=True)
        sites.write_text("changed")
        result = subprocess.run(args, check=False, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"Configuration or deployment keys differ", result.stderr)
