"""Every image from outside names its exact content, so a build never changes by itself."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Built from this repository
OWN = {"mirsox-agent:dev", "mirsox-tcmalloc:dev"}


class Images(unittest.TestCase):
    def test_outside_images_are_pinned(self):
        files = [*ROOT.glob("compose*.yaml"), *ROOT.glob("deploy/*.yaml")]
        files += [ROOT / "agent/Dockerfile", *ROOT.glob("demo/*/Dockerfile")]
        found = set()
        for file in files:
            text = file.read_text()
            stages = set(re.findall(r"^FROM .+ AS (\S+)$", text, re.MULTILINE))
            names = re.findall(r"^\s*(?:FROM|image:) (\S+)", text, re.MULTILINE)
            for name in set(names) - OWN - stages:
                with self.subTest(file=file.name, image=name):
                    self.assertRegex(
                        name, r"^[a-z0-9./-]+:[\w.-]+@sha256:[0-9a-f]{64}$"
                    )
                found.add(name)
        self.assertGreaterEqual(len(found), 5)
        # The same tag must not mean two different things in one release.
        self.assertEqual(len(found), len({name.partition("@")[0] for name in found}))


if __name__ == "__main__":
    unittest.main()
