"""Production credential rotation and deployment boundaries."""

import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from test_mirsox import SOURCE, load


class Hardening(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.cli = load(self.root)
        self.cli.ENV.write_text(f"COMPOSE_FILE={self.cli.FILES}\n")
        self.cli.ENV.chmod(0o600)

    def test_rotation(self):
        token = self.cli.RUNTIME / "metrics/token"
        token.parent.mkdir(parents=True)
        self.cli.RUNTIME.chmod(0o700)
        old = "a" * 64
        token.write_text(old)
        output = io.StringIO()

        def rotate(action):
            with contextlib.redirect_stdout(output):
                self.cli.metrics(SimpleNamespace(action=action))
            return token.read_text().split()

        first, new = rotate("stage")
        self.assertEqual(first, old)
        self.assertRegex(new, "^[0-9a-f]{64}$")
        self.assertNotEqual(new, old)
        with self.assertRaises(self.cli.Problem):
            rotate("stage")
        self.assertEqual(rotate("cancel"), [old])
        _, next_token = rotate("stage")
        self.assertEqual(rotate("finish"), [next_token])
        self.assertEqual(token.stat().st_mode & 0o777, 0o444)
        for secret in (old, new, next_token):
            self.assertNotIn(secret, output.getvalue())
        with self.assertRaises(self.cli.Problem):
            rotate("finish")

    def test_remote_updates_require_verification(self):
        for archive, signature in [(None, None), ("file", "bundle")]:
            options = SimpleNamespace(
                without_signature=True, archive=archive, signature=signature
            )
            with self.assertRaisesRegex(self.cli.Problem, "local --archive"):
                self.cli.update(options)

    def test_external_actions_are_pinned(self):
        workflows = SOURCE.parent / ".github/workflows"
        found = 0
        for path in workflows.glob("*.yml"):
            for ref in re.findall(
                r"^\s*(?:-\s+)?uses:\s*([^\s#]+)", path.read_text(), re.MULTILINE
            ):
                if not ref.startswith("./"):
                    self.assertRegex(ref, "@[0-9a-f]{40}$", path.name)
                    found += 1
        self.assertGreater(found, 0)

    @unittest.skipUnless(shutil.which("docker"), "requires Docker Compose")
    def test_production_model(self):
        def render(override):
            file = self.root / "override.json"
            file.write_text(json.dumps(override))
            command = [
                "docker",
                "compose",
                "-f",
                "compose.yaml",
                "-f",
                "deploy/production.yaml",
                "-f",
                str(file),
                "config",
                "--format",
                "json",
            ]
            return json.loads(
                subprocess.check_output(
                    command,
                    cwd=SOURCE.parent,
                    env={**os.environ, "WAF_SHARED_TOKENS": "1"},
                )
            )

        original = render({})
        self.assertFalse(list(self.cli.deployment_problems(original, original)))
        for name in (*self.cli.SERVICES, *self.cli.STORES):
            self.assertEqual(original["services"][name]["pids_limit"], 512)
        for service in ("cache", "limits"):
            self.assertNotIn(
                "redis_metrics",
                [entry["source"] for entry in original["services"][service]["secrets"]],
            )
        for override in [
            {"services": {"agent": {"pids_limit": -1}}},
            {"services": {"control": {"ulimits": {"core": 1024}}}},
            {"networks": {"storage": {"internal": False}}},
            {"services": {"db": {"networks": ["edge"]}}},
            {"services": {"gateway": {"networks": ["enforcement"]}}},
            {"services": {"collector": {"secrets": ["db_password"]}}},
            {"services": {"control": {"image": "example:latest"}}},
            {"services": {"gateway": {"volumes": ["database:/data:ro"]}}},
            {"services": {"cache": {"volumes": ["./local:/data"]}}},
            {"secrets": {"redis_agent": {"file": "./another-file"}}},
            {"volumes": {"redis": {"name": "shared_redis"}}},
        ]:
            with self.subTest(override=override):
                self.assertTrue(
                    list(self.cli.deployment_problems(render(override), original))
                )
