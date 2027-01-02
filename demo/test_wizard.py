"""Exercise the local setup UI without modifying a running deployment."""

import http.client
import json
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

from test_mirsox import SOURCE, load


@unittest.skipIf(sys.version_info < (3, 11), "Wizard needs tomllib")
class WizardTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.cli = load(self.root)
        config = mock.patch.dict(os.environ, COMPOSE_FILE="", COMPOSE_PROJECT_NAME="")
        config.start()
        self.addCleanup(config.stop)
        module = runpy.run_path(str(SOURCE.parent / "deploy/wizard/server.py"))
        self.app = module["Wizard"](self.cli)
        self.app.run = mock.Mock(return_value="  ok      site ready")
        self.fields = {
            "site": "shop",
            "host": "shop.example.com",
            "origin": "http://app:8000",
        }

    def configure(self):
        cli = self.cli
        cli.RUNTIME.mkdir(mode=0o700)
        cli.CONFIG.mkdir()
        cli.ENV.write_text(f"COMPOSE_FILE={cli.FILES}\n")
        cli.ENV.chmod(0o600)
        cli.SITES.write_text(self.app.site(self.fields))
        return self.app.snapshot()["revision"]

    def test_preview_never_writes_or_prompts(self):
        revision = self.app.snapshot()["revision"]
        values = dict(self.fields, revision=revision)
        text = self.app.action("preview", values)["text"]
        self.assertEqual(self.app.entries(text)[0]["block"], text)
        self.assertNotIn("block", self.app.entries(text.replace("1200", "15"))[0])
        for changes in [
            {"site": "../test"},
            {"origin": "https://10.0.0.2:443"},
            {"origin": "http://app:70000"},
            {"network": "a\nb"},
            {"origin": "https://app:443", "tls": "a\nb"},
        ]:
            with self.subTest(changes), self.assertRaises(ValueError):
                self.app.action("preview", values | changes)
        self.app.run.assert_not_called()
        self.assertFalse(list(self.root.iterdir()))

    def test_adoption_needs_credentials_and_explicit_consent(self):
        cli = self.cli
        cli.RUNTIME.mkdir(mode=0o700)
        docker = mock.Mock(returncode=1, stdout="")
        cli.run = mock.Mock(return_value=docker)
        with self.assertRaisesRegex(ValueError, "Docker"):
            self.app.snapshot()
        docker.returncode = 0
        docker.stdout = "mirsox_database\n"
        with self.assertRaisesRegex(ValueError, "Restore"):
            self.app.snapshot()
        (cli.RUNTIME / "db_password").write_text("private")
        state = self.app.snapshot()
        self.assertEqual(state["adoption"], "mirsox")
        self.assertNotIn("private", json.dumps(state))
        values = dict(self.fields, revision=state["revision"])
        with self.assertRaisesRegex(ValueError, "Confirm adoption"):
            self.app.action("init", values)
        self.app.run.assert_not_called()

        def adopt(*args):
            self.assertEqual(args[:-1], ("init", "--adopt", "--sites"))
            self.assertEqual(Path(args[-1]).read_text(), self.app.site(values))

        self.app.run.side_effect = adopt
        self.app.action("init", dict(values, confirm="adopt"))
        self.app.run.assert_called_once()
        self.assertFalse(Path(self.app.run.call_args.args[-1]).exists())

    def test_partial_setup_preserves_sites_and_rechecks_database(self):
        cli = self.cli
        cli.CONFIG.mkdir()
        cli.SITES.write_text(self.app.site(self.fields))
        cli.RUNTIME.mkdir(mode=0o700)
        (cli.RUNTIME / "db_password").write_text("private")
        docker = mock.Mock(returncode=0, stdout="other_mirsox_database\n")
        cli.run = mock.Mock(return_value=docker)
        state = self.app.snapshot()
        self.assertTrue(state["resume"])
        self.assertFalse(state["adoption"])
        values = {"revision": state["revision"]}
        with self.assertRaisesRegex(ValueError, "Confirm keeping"):
            self.app.action("init", values)
        values["resume"] = "keep"
        docker.stdout = "mirsox_database\n"
        with self.assertRaisesRegex(ValueError, "changed"):
            self.app.action("init", values)
        self.app.run.assert_not_called()
        docker.stdout = ""
        self.app.action("init", values)
        self.app.run.assert_called_once_with("init", "--sites", str(cli.SITES))

    def test_stale_edits_and_invalid_drafts_never_replace_the_file(self):
        revision = self.configure()
        original = self.cli.SITES.read_text()
        for text in ["[", "", original + original, "[[sites]]\nid='bad'"]:
            with self.assertRaises(ValueError):
                self.app.action("save", {"revision": revision, "text": text})
        self.assertEqual(self.cli.SITES.read_text(), original)
        self.cli.SITES.write_text("# changed elsewhere")
        with self.assertRaisesRegex(ValueError, "changed"):
            self.app.action("save", {"revision": revision, "text": original})
        self.assertEqual(self.cli.SITES.read_text(), "# changed elsewhere")

    def test_deployment_requires_current_check_and_confirmation(self):
        revision = self.configure()
        values = {"revision": revision}
        confirmed = dict(values, confirm="apply")
        with self.assertRaises(ValueError):
            self.app.action("up", confirmed)
        self.assertTrue(self.app.action("check", values)["checked"])
        with self.assertRaises(ValueError):
            self.app.action("up", values)
        text = self.cli.SITES.read_text().replace("shop.example", "app.example")
        next_state = self.app.action("save", dict(values, text=text))
        self.assertFalse(next_state["checked"])
        with self.assertRaises(ValueError):
            self.app.action("up", confirmed)
        confirmed["revision"] = next_state["revision"]
        self.app.action("check", confirmed)
        self.app.action("up", confirmed)
        self.app.run.assert_called_with("up")
        self.assertFalse(self.app.snapshot()["checked"])

    def test_failed_certificate_install_cleans_uploads(self):
        revision = self.configure()
        self.app.run.side_effect = ValueError("installation failed")
        with self.assertRaisesRegex(ValueError, "installation failed"):
            self.app.action(
                "certificate",
                {
                    "revision": revision,
                    "cert": "BEGIN CERTIFICATE",
                    "key": "PRIVATE KEY",
                },
            )
        self.assertFalse(list(self.cli.RUNTIME.iterdir()))

    def test_http_boundary_and_shutdown(self):
        shutil.copy(SOURCE, self.root)
        shutil.copytree(SOURCE.parent / "deploy/wizard", self.root / "deploy/wizard")
        with subprocess.Popen(
            [sys.executable, self.root / "mirsox", "setup", "--port", "0"],
            stdout=subprocess.PIPE,
            text=True,
        ) as process:
            try:
                process.stdout.readline()
                link = urlsplit(process.stdout.readline().strip())
                self.assertEqual(link.hostname, "127.0.0.1")
                headers = {
                    "Content-Type": "application/json",
                    "Origin": "http://" + link.netloc,
                    "Authorization": "Bearer " + link.fragment,
                }

                def post(path, changes=None):
                    conn = http.client.HTTPConnection(link.netloc, timeout=10)
                    try:
                        conn.request("POST", path, "{}", headers | (changes or {}))
                        response = conn.getresponse()
                        self.assertEqual(
                            response.getheader("Cache-Control"), "no-store"
                        )
                        return response.status, json.loads(response.read())
                    finally:
                        conn.close()

                for header in [
                    {"Authorization": ""},
                    {"Origin": "https://example.com"},
                    {"Host": "other.test"},
                    {"Content-Type": "text/plain"},
                ]:
                    self.assertEqual(post("/close", header)[0], 403)
                self.assertEqual(post("/close")[0], 200)
                self.assertEqual(process.wait(timeout=5), 0)
            finally:
                if process.poll() is None:
                    process.terminate()
