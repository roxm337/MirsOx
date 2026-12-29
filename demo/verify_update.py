"""Install release archives from a private registry, update them and go back."""

import json
import os
import re
import shutil
import subprocess
import sys
import tarfile

from verify import PROJECT, ROOT, eventually
from verify_adoption import before
from verify_production import HOST, docker, issue, main

REGISTRY = (
    "registry:3@sha256:b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586"
)
STORE = PROJECT + "-registry"
SKIP = shutil.ignore_patterns(".git", ".venv", ".runtime", ".env", "config", "dist")


class Releases:
    """Pretended releases of the image under test. Each has its own image and files."""

    def __init__(self, folder, image):
        self.folder, self.image = folder, image
        docker("run", "-d", "--name", STORE, "-p", "127.0.0.1::5000", REGISTRY)
        self.port = docker("port", STORE, "5000").splitlines()[0].rpartition(":")[2]
        self.images = {}

    def publish(self, version, name=None, old="", new=""):
        """Build an image that differs by a label, and pack it with one changed file."""
        tag = f"localhost:{self.port}/mirsox:{version}"
        subprocess.run(
            ["docker", "build", "-q", "-t", tag, "-"],
            input=f"FROM {self.image}\nLABEL release={version}\n",
            text=True,
            check=True,
            capture_output=True,
        )

        def pushed():
            try:
                return docker("push", "-q", tag)
            except subprocess.CalledProcessError:
                return ""

        eventually(pushed)
        found = json.loads(docker("image", "inspect", tag))[0]["RepoDigests"]
        [digest] = [entry for entry in found if entry.startswith("localhost:")]
        self.images[version] = digest
        # The server must download it by its digest.
        docker("rmi", tag, digest, check=False)
        source = self.folder / f"source-{version}"
        shutil.copytree(ROOT, source, ignore=SKIP)
        if name:
            text = (source / name).read_text()
            assert old in text
            (source / name).write_text(text.replace(old, new, 1))
        command = [sys.executable, "deploy/archive.py", version, digest]
        subprocess.run(
            [*command, "--out", self.folder],
            cwd=source,
            check=True,
            capture_output=True,
        )
        return self.folder / f"mirsox-{version}.tar.gz"


def running(server, service="agent"):
    container = server.compose("ps", "-q", service)
    return docker("inspect", "--format", "{{.Config.Image}}", container)


def move(server, archive, folder):
    """A new folder takes over an installation that used the demo files from git."""
    shared, revision = before(server)
    with tarfile.open(archive) as packed:
        packed.extractall(folder, filter="data")
    former = server.root
    server.root = folder / "mirsox-0.9.0"
    server.mirsox("init", "--from", str(former))
    cert, key = issue(server.files, "real", HOST)
    # The first command that needs the image downloads it, and says so.
    install = ("certificate", "shop", "--cert", str(cert), "--key", str(key))
    output = server.mirsox(*install)
    assert "Downloading localhost" in output, output
    server.mirsox("up")
    server.tls = server.port("gateway", 8443)
    assert server.visit()[0] == 200 and server.visit("/private")[0] == 403
    server.api("session", shared, expect=401)
    server.token = server.sign_in()
    assert server.api("sites/shop", server.token)["revision"] == revision
    assert (former / ".runtime/db_password").exists()
    print("A release takes over an installation from another folder", flush=True)
    return revision


def by_hand(server, archive, signature):
    """The command of the guide, in a folder that is private like most home folders."""
    guide = (ROOT / "guides/production.md").read_text()
    command = re.search(
        r"^COSIGN=.*?^  --bundle [^\n]*", guide, re.DOTALL | re.MULTILINE
    )
    home = server.files / "home"
    home.mkdir(mode=0o700)
    shutil.copy(archive, home)
    shutil.copy(signature, home / f"{archive.name}.sigstore.json")
    names = {"VERSION": "0.9.1", "SOURCE": "https://example.test", "FILE": archive.name}
    done = subprocess.run(
        ["sh", "-c", command[0]],
        cwd=home,
        env={**os.environ, **names},
        text=True,
        capture_output=True,
        check=False,
    )
    assert done.returncode, done.stdout
    return done.stderr


def update(server, releases, revision):
    archive = releases.publish(
        "0.9.1", "gateway/forward.inc", "proxy_connect_timeout 3s;",
        "proxy_connect_timeout 4s;",
    )  # fmt: skip
    # Nobody signed this one, so it must not install by accident.
    fake = server.files / "fake.sigstore.json"
    fake.write_text("{}")
    given = ("update", "0.9.1", "--archive", str(archive))
    output = server.mirsox(*given, "--signature", str(fake), expect=1)
    assert "The signature is not valid. Nothing was changed" in output, output
    # Cosign could read both files, and refused them for the right reason.
    assert "bundle does not contain cert" in output, output
    assert "bundle does not contain cert" in by_hand(server, archive, fake)
    assert running(server) == releases.images["0.9.0"]
    output = server.mirsox(*given, "--without-signature")
    assert "MirsOx 0.9.1 runs" in output, output
    server.tls = server.port("gateway", 8443)
    assert running(server) == releases.images["0.9.1"]
    loaded = server.compose("exec", "-T", "gateway", "nginx", "-T")
    assert "proxy_connect_timeout 4s;" in loaded
    assert server.visit()[0] == 200 and server.visit("/private")[0] == 403
    assert server.api("sites/shop", server.sign_in())["revision"] == revision
    print("An update replaces the image and the files and keeps the data", flush=True)


def refused(server, releases, revision):
    """The new database does not start. The services never stop, and the old one returns."""
    health = "test: [CMD, pg_isready, -U, waf]\n      interval: 2s\n      retries: 30"
    never = "test: [CMD, 'false']\n      interval: 1s\n      retries: 2"
    archive = releases.publish("0.9.1-rc.1", "compose.yaml", health, never)
    before = server.compose("ps", "-q", "gateway")
    given = ("update", "0.9.1-rc.1", "--archive", str(archive), "--without-signature")
    output = server.mirsox(*given, expect=1)
    assert "The files of MirsOx 0.9.0 are back" in output, output
    assert "offline" not in output, output
    assert server.compose("ps", "-q", "gateway") == before
    database = json.loads(docker("inspect", server.compose("ps", "-q", "db")))[0]
    assert "pg_isready" in database["Config"]["Healthcheck"]["Test"], database["Config"]
    assert database["State"]["Health"]["Status"] == "healthy"
    assert server.visit()[0] == 200 and server.visit("/private")[0] == 403

    def reconnected():
        try:
            return server.api("sites/shop", server.token)["revision"] == revision
        except AssertionError:
            return False

    eventually(reconnected)
    print("A refused update stops nothing and returns the database", flush=True)


def broken(server, releases):
    archive = releases.publish(
        "0.9.2", "gateway/default.conf.template", "server_tokens off;", "broken on;"
    )
    given = ("update", "0.9.2", "--archive", str(archive), "--without-signature")
    output = server.mirsox(*given, expect=1)
    assert "The files of MirsOx 0.9.1 are back" in output, output
    server.tls = server.port("gateway", 8443)
    assert running(server) == releases.images["0.9.1"]
    assert server.visit()[0] == 200
    print("A broken release returns to the one before by itself", flush=True)


def back(server, releases, revision):
    output = server.mirsox("rollback", "--release")
    assert "MirsOx 0.9.0 runs again" in output, output
    server.tls = server.port("gateway", 8443)
    for service in ("agent", "control", "collector"):
        assert running(server, service) == releases.images["0.9.0"]
    loaded = server.compose("exec", "-T", "gateway", "nginx", "-T")
    assert "proxy_connect_timeout 3s;" in loaded
    assert server.visit()[0] == 200 and server.visit("/private")[0] == 403
    assert server.api("sites/shop", server.sign_in())["revision"] == revision
    print("One command returns to the former release", flush=True)


def run(server):
    folder = server.files.parent
    compose = (ROOT / "compose.yaml").read_text()
    image = re.search(r"^  image: (\S+)$", compose, re.MULTILINE)[1]
    releases = Releases(folder, image)
    try:
        first = releases.publish("0.9.0")
        # The archive names our image by its usual name only in the source files.
        revision = move(server, first, folder)
        refused(server, releases, revision)
        update(server, releases, revision)
        broken(server, releases)
        back(server, releases, revision)
    finally:
        docker("rm", "-f", "-v", STORE, check=False)


if __name__ == "__main__":
    main(run)
