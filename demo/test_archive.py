"""Unit tests for the release archive."""

import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "ghcr.io/roxm337/mirsox@sha256:" + "a" * 64
spec = spec_from_file_location("archive", ROOT / "deploy/archive.py")
archive = module_from_spec(spec)
spec.loader.exec_module(archive)


class Archive(unittest.TestCase):
    def pack(self, **changes):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        given = {"version": "1.2.3", "image": IMAGE, "commit": "c", "moment": 9}
        return archive.pack(**{**given, **changes}, folder=Path(folder.name))

    def test_the_same_input_gives_the_same_bytes(self):
        first = self.pack().read_bytes()
        self.assertEqual(first, self.pack().read_bytes())
        self.assertNotEqual(first, self.pack(version="1.2.4").read_bytes())

    def test_content(self):
        with tarfile.open(self.pack()) as packed:
            entries = {e.name.removeprefix("mirsox-1.2.3/"): e for e in packed}
            files = {
                name: packed.extractfile(entry).read()
                for name, entry in entries.items()
            }
        self.assertEqual({e.uid for e in entries.values()}, {0})
        for name in ("mirsox", "demo/init.sh", "gateway/rules.sh"):
            self.assertEqual(entries[name].mode, 0o755, name)
        self.assertEqual(entries["compose.yaml"].mode, 0o644)
        for part in ("test", "verify", ".github", "agent/", ".runtime", "docs/"):
            self.assertFalse([name for name in files if part in name], part)
        compose = files["compose.yaml"].decode()
        self.assertEqual(compose.count(IMAGE), 2)
        for text in ("mirsox-agent:dev", "build:", "pull_policy"):
            self.assertNotIn(text, compose)
        described = json.loads(files["release.json"])
        self.assertEqual(set(described["files"]), set(files) - {"release.json"})
        self.assertEqual(len(described["images"]), 4)
        self.assertTrue(all("@sha256:" in name for name in described["images"]))
        # Every file that Compose mounts from the folder must be there.
        for line in compose.splitlines():
            path = line.strip().removeprefix("- ").partition(":")[0]
            if path.startswith("./") and not path.startswith("./.runtime"):
                name = path[2:]
                known = [n for n in files if n == name or n.startswith(name + "/")]
                self.assertTrue(known, path)

    def test_an_image_without_its_digest_is_refused(self):
        for changes in (
            {"image": "ghcr.io/roxm337/mirsox:1.2.3"},
            {"version": "1.2"},
            {"version": "../1.2.3"},
        ):
            with self.subTest(changes), self.assertRaises(SystemExit):
                self.pack(**changes)
        with self.assertRaises(SystemExit):
            archive.released("services:\n  db:\n    image: postgres:17\n", IMAGE)

    def test_mirsox_accepts_it(self):
        """The command that installs it reads the same format."""
        path = self.pack()
        check = f"""
import sys
sys.path.insert(0, {str(ROOT / "demo")!r})
from pathlib import Path
from test_mirsox import load
files = load(Path("/nowhere")).unpack(Path({str(path)!r}), "1.2.3")
print(len(files))
"""
        done = subprocess.run(
            [sys.executable, "-c", check], capture_output=True, text=True, check=True
        )
        with tarfile.open(fileobj=io.BytesIO(path.read_bytes())) as packed:
            self.assertEqual(int(done.stdout), len(packed.getnames()))


if __name__ == "__main__":
    unittest.main()
