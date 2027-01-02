"""Install the production profile from a clean copy and renew its certificates."""

import contextlib
import hashlib
import http.client
import json
import os
import pty
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from verify import ENV, PROJECT, ROOT, eventually
from verify_accounts import code

APP = PROJECT + "-app"
HOST = "shop.example.test"
PASSWORD = "a long enough passphrase"
AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"


def docker(*args, check=True):
    done = subprocess.run(
        ["docker", *args], check=check, text=True, capture_output=True
    )
    return done.stdout.strip()


def issue(folder, name, *hosts, days=90):
    """A certificate for public names, signed by itself."""
    cert, key = folder / f"{name}.pem", folder / f"{name}-key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-nodes", "-days", str(days)]
        + ["-pkeyopt", "ec_paramgen_curve:prime256v1", "-subj", f"/CN={hosts[0]}"]
        + ["-addext", "subjectAltName=" + ",".join(f"DNS:{host}" for host in hosts)]
        + ["-keyout", key, "-out", cert],
        check=True,
        capture_output=True,
    )
    return cert, key


class Server:
    """A clean copy of the project, as an operator would have on a new server."""

    # How this version creates its first account
    enroll = ("enroll", "alice")

    def __init__(self, folder):
        self.root = Path(folder) / "mirsox"
        self.files = Path(folder) / "certificates"
        self.files.mkdir()
        private = (".git", ".venv", ".runtime", ".env", "config", "target")
        ignore = shutil.ignore_patterns(*private, "__pycache__", "*.mmdb")
        shutil.copytree(ROOT, self.root, ignore=ignore)
        self.env = {
            **ENV,
            "COMPOSE_PROJECT_NAME": PROJECT,
            "WAF_LISTEN_HTTP": "127.0.0.1:0",
        }
        self.env.update(WAF_DBIP_UPDATES="0", WAF_LISTEN_HTTPS="127.0.0.1:0")
        # The profile must turn shared tokens off by itself.
        assert self.env["WAF_SHARED_TOKENS"] == "1"

    def run(self, *command, expect=0, **options):
        done = subprocess.run(
            command,
            cwd=self.root,
            env={**self.env, **options.pop("env", {})},
            text=True,
            stdin=options.pop("stdin", subprocess.DEVNULL),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
            **options,
        )
        if expect is not None:
            assert done.returncode == expect, (command, done.returncode, done.stdout)
        return done.stdout

    def mirsox(self, *args, expect=0, **options):
        return self.run(sys.executable, "mirsox", *args, expect=expect, **options)

    def compose(self, *args, **options):
        return self.run("docker", "compose", *args, **options).strip()

    def port(self, service, port):
        return int(self.compose("port", service, str(port)).split(":")[-1])

    def connect(self, host=HOST):
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        port = self.port("gateway", 8443) if not hasattr(self, "tls") else self.tls
        plain = socket.create_connection(("127.0.0.1", port), timeout=10)
        return context.wrap_socket(plain, server_hostname=host)

    def visit(self, path="/", host=HOST):
        conn = http.client.HTTPSConnection(host, timeout=10)
        conn.sock = self.connect(host)
        try:
            conn.request("GET", path, headers={"User-Agent": AGENT})
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def plain(self, path="/", host=HOST):
        port = self.port("gateway", 8080)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            conn.request("GET", path, headers={"Host": host})
            response = conn.getresponse()
            return response.status, response.getheader("Location"), response.read()
        finally:
            conn.close()

    def served(self):
        with self.connect() as conn:
            return hashlib.sha256(conn.getpeercert(True)).hexdigest()

    def api(self, path, token="", method="GET", data=None, expect=200):
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.port("control", 8000), timeout=10
        )
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        try:
            conn.request(
                method, "/v1/" + path, json.dumps(data) if data else None, headers
            )
            response = conn.getresponse()
            body = response.read()
            assert response.status == expect, (path, response.status, body)
            return json.loads(body) if body.startswith((b"{", b"[")) else None
        finally:
            conn.close()

    def owner(self):
        """Enroll the first owner, sign in and return the session."""
        command = ["docker", "compose", "exec", "-T", "control", "control"]
        done = subprocess.run(
            [*command, "account", *self.enroll],
            cwd=self.root,
            env=self.env,
            input=PASSWORD + "\n",
            text=True,
            check=True,
            capture_output=True,
        )
        self.key = done.stdout.split()[-1]
        return self.sign_in()

    def sign_in(self, name="alice"):
        data = {"name": name, "password": PASSWORD, "code": code(self.key)}
        return self.api("login", method="POST", data=data)["token"]

    def forget(self):
        """Start again with init. The secrets stay."""
        for name in (".env", "config/sites.toml", "config/compose.yaml"):
            (self.root / name).unlink()

    def close(self):
        self.compose("down", "-v", "-t", "2", "--remove-orphans", expect=None)
        docker("rm", "-f", APP, APP + "-tls", check=False)
        docker("network", "rm", APP, check=False)


def application(image):
    """The operator's own application, in its own container and network."""
    subnet = os.getenv("WAF_TEST_SUBNET")
    docker("network", "create", *(["--subnet", subnet] if subnet else []), APP)
    options = ("--name", APP, "--network", APP, "--network-alias", "shop-app")
    docker("run", "-d", *options, image, "origin", "catalog")


def empty(server):
    """Nothing is enabled, and nothing happens, until the operator names a site."""
    assert "Run ./mirsox init first" in server.mirsox("check", expect=1)
    server.mirsox("init")
    for name, mode in ((".env", 0o600), (".runtime", 0o700), ("config", 0o755)):
        assert (server.root / name).stat().st_mode & 0o777 == mode, name
    tokens = [server.root / ".runtime" / f"{n}_token" for n in ("admin", "viewer")]
    assert not any(token.exists() for token in tokens)
    assert "no site yet" in server.mirsox("check", expect=1)
    assert "Already set up" in server.mirsox("init", expect=1)
    config = server.compose("config")
    for sample in ("catalog", "forum", "admin_token", "demo/sites.toml"):
        assert sample not in config, sample
    override = server.root / "config/compose.yaml"
    override.write_text('services:\n  control:\n    ports: ["0.0.0.0:18091:8000"]\n')
    assert "loopback console" in server.mirsox("check", expect=1)
    server.forget()
    print("A clean copy enables no sample application and no shared token", flush=True)


TLS = """
pid /tmp/nginx.pid;
error_log /dev/stderr;
events {}
http {
  access_log off;
  client_body_temp_path /tmp/body;
  proxy_temp_path /tmp/proxy;
  fastcgi_temp_path /tmp/fastcgi;
  uwsgi_temp_path /tmp/uwsgi;
  scgi_temp_path /tmp/scgi;
  server {
    listen 8443 ssl;
    ssl_certificate /c/wiki.pem;
    ssl_certificate_key /c/wiki-key.pem;
    location / { return 204; }
  }
}
"""


def questions(server):
    """On a terminal, init asks for what is missing and repeats a wrong answer."""
    leader, follower = pty.openpty()
    process = subprocess.Popen(
        [sys.executable, "mirsox", "init", "--origin", "https://10.0.0.5:8443"],
        cwd=server.root,
        env=server.env,
        stdin=follower,
        stdout=follower,
        stderr=follower,
    )
    os.close(follower)
    os.write(leader, f"shop\nNot a name\n{HOST}\nshop.internal.test\n".encode())
    output = b""
    # Linux reports the end of a terminal as an error.
    with contextlib.suppress(OSError):
        while part := os.read(leader, 4096):
            output += part
    assert process.wait(30) == 0, output
    assert b"Use a lowercase DNS name" in output
    text = (server.root / "config/sites.toml").read_text()
    assert f'host = "{HOST}"' in text and 'address = "10.0.0.5"' in text
    assert 'tls_name = "shop.internal.test"' in text
    server.forget()
    print("Init asks for what is missing on a terminal", flush=True)


def private_origin(server):
    """An application on another address, with a certificate from its own authority."""
    cert, key = issue(server.files, "wiki", "wiki.internal.test")
    key.chmod(0o644)
    other, _ = issue(server.files, "stranger", "wiki.internal.test")
    (server.files / "nginx.conf").write_text(TLS)
    server.files.chmod(0o755)
    options = ("--name", APP + "-tls", "--network", APP, "--entrypoint", "nginx")
    mount = ("-v", f"{server.files}:/c:ro", server.gateway)
    docker("run", "-d", *options, *mount, "-g", "daemon off;", "-c", "/c/nginx.conf")
    found = json.loads(docker("inspect", APP + "-tls"))[0]["NetworkSettings"]
    address = found["Networks"][APP]["IPAddress"]
    origin = ("--origin", f"https://{address}:8443", "--network", APP)
    shop = ("--site", "shop", "--host", HOST, *origin)
    name = ("--origin-name", "wiki.internal.test")
    for authority, expected in (
        (other, "FAIL    No connection"),
        (cert, f"The application at {address}:8443 answers 204"),
    ):
        server.mirsox("init", *shop, *name, "--origin-ca", str(authority))
        output = server.mirsox("check", expect=1)
        assert expected in output, output
        server.forget()
    print(
        "A private application must prove its name before anything starts", flush=True
    )


def first_site(server):
    options = ("--site", "shop", "--host", HOST, "--origin", "http://shop-app:8000")
    bad = server.mirsox("init", "--site", "shop", "--host", "Shop;x", expect=1)
    assert "lowercase DNS name" in bad
    server.mirsox("init", *options, "--network", APP)
    output = server.mirsox("check", expect=1)
    assert "FAIL    No certificate" in output and "Nothing was changed" in output, (
        output
    )
    other, other_key = issue(server.files, "other", "other.example.test")
    cert, key = issue(server.files, "first", HOST)
    ended, ended_key = issue(server.files, "ended", HOST, days=1)
    for files, reason in (
        ((other, other_key), "is not valid for"),
        ((cert, other_key), "does not match its key"),
        ((ended, ended_key), "ends within a day"),
        ((key, key), "is not a PEM certificate"),
    ):
        pair = ("--cert", str(files[0]), "--key", str(files[1]))
        assert reason in server.mirsox("certificate", "shop", *pair, expect=1), reason
    pair = ("--cert", str(cert), "--key", str(key))
    assert "Next: ./mirsox up" in server.mirsox("certificate", *pair)
    output = server.mirsox("check")
    assert "answers 200" in output and "Ready. Nothing was changed" in output, output
    label = f"label=com.docker.compose.project={PROJECT}"
    for kind in ("container", "volume", "network"):
        listing = docker(kind, "ls", "-q", "--filter", label)
        assert not listing, (kind, "The check created something")
    output = server.mirsox("up")
    assert f"https://{HOST} answers 200" in output and "account enroll" in output, (
        output
    )
    server.tls = server.port("gateway", 8443)
    assert server.visit() == (200, b"Catalog\n")
    services = set(server.compose("ps", "--services").split())
    core = {"db", "cache", "limits", "agent", "control", "collector", "gateway"}
    assert services == core, services
    for name in ("agent", "collector", "control"):
        container = server.compose("ps", "-q", name)
        inspected = json.loads(docker("inspect", container))[0]
        options = inspected["HostConfig"]
        assert options["PidsLimit"] == 512, name
        assert any(
            limit["Name"] == "core" and limit["Soft"] == limit["Hard"] == 0
            for limit in options["Ulimits"]
        ), name
        assert inspected["Config"]["User"].split(":")[0] in ("101", "10001")
        assert options["ReadonlyRootfs"] and not options["Privileged"], name
        assert "ALL" in options["CapDrop"], name
        assert any(
            option.startswith("no-new-privileges") for option in options["SecurityOpt"]
        ), name
    assert server.api("login") == {"shared": False}
    print("The first site runs after init, certificate, check and up", flush=True)


def port_80(server):
    assert server.plain("/cart?a=1")[:2] == (308, f"https://{HOST}/cart?a=1")
    assert server.plain(host="other.example.test")[0] == 421
    folder = server.root / ".runtime/acme/.well-known/acme-challenge"
    folder.mkdir(parents=True)
    (folder / "token").write_text("proof")
    (folder / "link").symlink_to("/etc/passwd")
    folder.parent.chmod(0o755)
    challenge = "/.well-known/acme-challenge/"
    eventually(lambda: server.plain(challenge + "token")[2] == b"proof")
    for path in ("link", "", "missing", "../../../etc/passwd", "%2e%2e/%2e%2e/x"):
        assert server.plain(challenge + path)[0] in (308, 400, 403, 404), path
    print("Port 80 serves certificate challenges and redirects the rest", flush=True)


def renewal(server):
    """A renewed certificate reaches visitors without a failed request."""
    results, stop = [], threading.Event()

    def visitor():
        while not stop.is_set():
            results.append(server.visit()[0])
            time.sleep(0.1)

    thread = threading.Thread(target=visitor)
    former = server.served()
    thread.start()
    try:
        cert, key = issue(server.files, "second", HOST, days=10)
        pair = ("--cert", str(cert), "--key", str(key))
        output = server.mirsox("certificate", "shop", *pair)
        assert "Visitors get it now" in output, output
        second = server.served()
        assert second != former
        warning = "The certificate of a site ends in 9 days"
        eventually(lambda: warning in server.compose("logs", "control"), 45)
        # As certbot calls it after a renewal.
        lineage = server.files / "live"
        lineage.mkdir()
        cert, key = issue(server.files, "third", HOST)
        shutil.copy(cert, lineage / "fullchain.pem")
        shutil.copy(key, lineage / "privkey.pem")
        environment = {"RENEWED_LINEAGE": str(lineage)}
        server.mirsox("certificate", "--certbot", env=environment)
        third = server.served()
        assert third not in (former, second)
        resolved = "Resolved: The certificate of a site"
        eventually(lambda: resolved in server.compose("logs", "control"), 45)
        # nginx cannot start with this file. The certificate goes back as well.
        write = "echo 'broken_setting on;' > /etc/nginx/conf.d/broken.conf"
        server.compose("exec", "-T", "gateway", "sh", "-c", write)
        server.mirsox("certificate", "shop", *pair, expect=1)
        kept = (server.root / ".runtime/certs/shop.crt").read_bytes()
        assert kept == cert.read_bytes()
        remove = ("rm", "/etc/nginx/conf.d/broken.conf")
        server.compose("exec", "-T", "gateway", *remove)
        assert server.served() == third
    finally:
        stop.set()
        thread.join()
    assert len(results) > 20 and set(results) == {200}, set(results)
    print("Certificates renew without an interruption", flush=True)


def main(check):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    config = subprocess.check_output(
        ["docker", "compose", "-f", "compose.yaml", "config", "--format", "json"],
        cwd=ROOT,
        env=ENV,
    )
    services = json.loads(config)["services"]
    with tempfile.TemporaryDirectory() as folder:
        server = Server(folder)
        server.gateway = services["gateway"]["image"]
        server.agent = services["agent"]["image"]
        try:
            application(server.agent)
            check(server)
        finally:
            server.close()


def second_site(server):
    """Add a site while the first one runs. Its certificate comes before it goes live."""
    blog = "blog.example.test"
    sites = server.root / "config/sites.toml"
    good = sites.read_text()
    first = good[good.index("[[sites]]") :]
    sites.write_text(good + first.replace('"shop"', '"blog"', 1).replace(HOST, blog))
    text = sites.read_text().replace('origin = "blog"', 'origin = "shop"')
    sites.write_text(text)
    assert "FAIL    No certificate" in server.mirsox("up", expect=1)
    # Its challenge works before the site exists.
    challenge = "/.well-known/acme-challenge/token"
    assert server.plain(challenge, host=blog)[2] == b"proof"
    cert, key = issue(server.files, "blog", blog)
    pair = ("--cert", str(cert), "--key", str(key))
    assert "Next: ./mirsox up" in server.mirsox("certificate", "blog", *pair)
    # A renewal that covers both, in the middle of an edit that is not valid yet
    lineage = server.files / "both"
    lineage.mkdir()
    cert, key = issue(server.files, "both-names", HOST, blog)
    shutil.copy(cert, lineage / "fullchain.pem")
    shutil.copy(key, lineage / "privkey.pem")
    environment = {"RENEWED_LINEAGE": str(lineage)}
    before = server.served()
    sites.write_text(text + "[[sites]]\nid = ")
    output = server.mirsox("certificate", "--certbot", env=environment)
    assert "Installed for shop" in output and "blog" not in output, output
    assert server.served() != before
    sites.write_text(text)
    output = server.mirsox("certificate", "--certbot", env=environment)
    assert "Installed for blog" in output and "Next: ./mirsox up" in output, output
    output = server.mirsox("up")
    assert f"https://{blog} answers 200" in output, output
    server.tls = server.port("gateway", 8443)
    assert server.visit(host=blog)[0] == server.visit()[0] == 200
    print("A second site joins without touching the first", flush=True)


def install(server):
    """The shortest way to a running site, for the other suites."""
    options = ("--site", "shop", "--host", HOST, "--origin", "http://shop-app:8000")
    server.mirsox("init", *options, "--network", APP)
    cert, key = issue(server.files, "first", HOST)
    server.mirsox("certificate", "--cert", str(cert), "--key", str(key))
    server.mirsox("up")
    server.tls = server.port("gateway", 8443)


def run(server):
    empty(server)
    questions(server)
    private_origin(server)
    first_site(server)
    port_80(server)
    renewal(server)
    second_site(server)


if __name__ == "__main__":
    main(run)
