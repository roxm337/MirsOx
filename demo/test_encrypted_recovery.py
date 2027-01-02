"""Verify encrypted backups using the real GnuPG executable and synthetic data."""

import hashlib
import json
import secrets
import shutil
import subprocess
import tempfile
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

    def test_offline_cli_verifies_matching_installation(self):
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
