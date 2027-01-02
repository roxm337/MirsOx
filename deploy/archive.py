#!/usr/bin/env python3
"""Pack the files of a release. Every image in it is named by its exact content."""

import argparse
import gzip
import hashlib
import io
import json
import re
import subprocess
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# What runs on a server, and nothing that only developers need.
CONTENT = (
    "CHANGELOG.md",
    "LICENSE",
    "NOTICE",
    "README.md",
    "SECURITY.md",
    "brand/mirsox-banner.svg",
    "compose.yaml",
    "control/static",
    "demo/init.sh",
    "demo/recovery.py",
    "demo/service_secrets.py",
    "demo/sites.toml",
    "deploy/production.yaml",
    "deploy/sites.example.toml",
    "deploy/wizard/server.py",
    "deploy/wizard/index.html",
    "deploy/wizard/style.css",
    "deploy/wizard/app.js",
    "gateway",
    "geoip/README.md",
    "guides",
    "mirsox",
)
OWN = "mirsox-agent:dev"
PINNED = re.compile(r"[a-z0-9./:_-]+(?::[\w.-]+)?@sha256:[0-9a-f]{64}")
VERSION = re.compile(r"\d+\.\d+\.\d+(?:-[a-z0-9.]+)?")


def tracked():
    """Only files that git knows, so nothing private can slip in."""
    if (ROOT / ".git").exists():
        command = ["git", "ls-files", "-z", "--", *CONTENT]
        names = subprocess.check_output(command, cwd=ROOT, text=True).split("\0")
        found = sorted(name for name in names if name)
    else:
        # A copy for tests
        paths = [
            p for name in CONTENT for p in (ROOT / name, *(ROOT / name).rglob("*"))
        ]
        found = sorted({str(p.relative_to(ROOT)) for p in paths if p.is_file()})
    for wanted in CONTENT:
        if not any(n == wanted or n.startswith(wanted + "/") for n in found):
            raise SystemExit(f"Missing in git: {wanted}")
    return found


def released(compose, image):
    """The Compose file of a release downloads the tested image and never builds one."""
    text = compose.replace(OWN, image)
    text = text.replace("  pull_policy: never\n", "")
    text = re.sub(r"^    build: \./agent\n", "", text, flags=re.MULTILINE)
    images = sorted(set(re.findall(r"^\s*image: (\S+)$", text, re.MULTILINE)))
    loose = [name for name in images if not PINNED.fullmatch(name)]
    if loose or "build:" in text or "pull_policy" in text or image not in images:
        raise SystemExit(f"Not every image is pinned: {loose or images}")
    return text, images


def pack(version, image, commit, moment, folder):
    if not VERSION.fullmatch(version) or not PINNED.fullmatch(image):
        raise SystemExit("Use a version like 0.2.0 and an image with its digest")
    files = {name: (ROOT / name).read_bytes() for name in tracked()}
    text, images = released(files["compose.yaml"].decode(), image)
    files["compose.yaml"] = text.encode()
    description = {
        "version": version,
        "commit": commit,
        "image": image,
        "images": images,
        "files": {n: hashlib.sha256(files[n]).hexdigest() for n in sorted(files)},
    }
    files["release.json"] = (json.dumps(description, indent=2) + "\n").encode()
    top = f"mirsox-{version}"
    raw = io.BytesIO()
    # The same input always gives the same bytes.
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name in sorted(files):
            entry = tarfile.TarInfo(f"{top}/{name}")
            entry.size, entry.mtime = len(files[name]), moment
            source = ROOT / name
            runs = source.exists() and source.stat().st_mode & 0o100
            entry.mode = 0o755 if runs else 0o644
            archive.addfile(entry, io.BytesIO(files[name]))
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / f"{top}.tar.gz"
    packed = io.BytesIO()
    with gzip.GzipFile("", "wb", 9, packed, moment) as out:
        out.write(raw.getvalue())
    target.write_bytes(packed.getvalue())
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("image", help="for example ghcr.io/owner/mirsox@sha256:...")
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    found = ["unknown", "0"]
    if (ROOT / ".git").exists():
        git = ("git", "show", "-s", "--format=%H %ct", "HEAD")
        found = subprocess.check_output(git, cwd=ROOT, text=True).split()
    print(pack(args.version, args.image, found[0], int(found[1]), args.out))
