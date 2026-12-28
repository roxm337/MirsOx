"""Exercise routing for real sites on disposable origins, certificates and requests."""

import http.client
import json
import socket
import ssl
import subprocess
import tempfile
from pathlib import Path

from verify import COMPOSE_FILES, compose, eventually

IMAGE = "owasp/modsecurity-crs:4.25-nginx-202612220412-lts"
# One nginx stands in for every origin and reports what it received.
ORIGIN = """
worker_processes 1;
pid /tmp/fixture.pid;
error_log /dev/stderr crit;
events { worker_connections 1024; }
http {
    log_format seen 'SEEN $http_x_forwarded_host $request_uri';
    access_log /dev/stdout seen;
    client_max_body_size 0;
    default_type application/json;
    server {
        listen 8000;
        listen 8443 ssl;
        ssl_certificate /certs/origin.crt;
        ssl_certificate_key /certs/origin.key;
        location / {
            return 200 '{"address":"$server_addr","sni":"$ssl_server_name","path":"$request_uri"}';
        }
    }
}
"""
ORIGINS = """
[origins.plain]
service = "fixture"
port = 8000
tls = false
[origins.address]
address = "{address}"
port = 8443
tls_name = "app.origin.test"
ca = "origin-ca.pem"
[origins.name]
address = "app.origin.test"
port = 8443
ca = "origin-ca.pem"
[origins.wrong-name]
address = "{address}"
port = 8443
tls_name = "other.origin.test"
ca = "origin-ca.pem"
[origins.wrong-authority]
address = "app.origin.test"
port = 8443
ca = "other-ca.pem"
[origins.public-authority]
address = "app.origin.test"
port = 8443
[origins.missing]
address = "nowhere.origin.test"
port = 8443
"""


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)


def issue(folder, name, signer=None, hosts=()):
    """Create name.key and name.crt. A certificate without hosts is an authority."""
    key, request, extensions, cert = (
        folder / f"{name}.{suffix}" for suffix in ("key", "csr", "ext", "crt")
    )
    openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key)
    openssl("req", "-new", "-key", key, "-subj", f"/CN={name}", "-out", request)
    names = ",".join(f"DNS:{host}" for host in hosts)
    usage = (
        f"basicConstraints=critical,CA:FALSE\nsubjectAltName={names}\n"
        if hosts
        else "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n"
    )
    extensions.write_text(
        usage + "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"
    )
    sign = ["-signkey", key]
    if signer:
        sign = ["-CA", folder / f"{signer}.crt", "-CAkey", folder / f"{signer}.key"]
        sign += ["-CAserial", folder / "serial", "-CAcreateserial"]
    openssl(
        *["x509", "-req", "-sha256", "-days", "30", "-in", request, *sign],
        *["-extfile", extensions, "-out", cert],
    )


def site(name, origin="plain", settings="", routes=None):
    """One [[sites]] entry. Routes map an ID to a path and further TOML fields."""
    routes = routes or {"pages": ("/", "")}
    listed = ", ".join(
        f'{{id="{key}", path="{path}"{", " + more if more else ""}}}'
        for key, (path, more) in routes.items()
    )
    quotas = "\n".join(
        f"{key} = {{requests={3 if key == 'login' else 1000}, seconds=30}}"
        for key in routes
    )
    return f"""
[[sites]]
id = "{name}"
host = "{name}.test"
origin = "{origin}"
routes = [{listed}]
{settings}
[sites.initial.filters]
bots = "observe"
[sites.initial.quotas]
{quotas}
"""


class Stack:
    def __init__(self, folder):
        self.config = folder / "sites.toml"
        self.certs = folder / "certs"
        self.certs.mkdir()
        self.sites = {
            name: site(name, origin=name)
            for name in ("address", "name", "wrong-name", "wrong-authority")
            + ("public-authority", "missing")
        }
        self.issue_all()
        (folder / "origin.conf").write_text(ORIGIN)
        shared = [f"{folder}/origin.conf:/fixture/origin.conf:ro"]
        shared.append(f"{self.certs}:/certs:ro")
        origin = {
            "image": IMAGE,
            "entrypoint": ["nginx", "-g", "daemon off;", "-c", "/fixture/origin.conf"],
            "volumes": shared,
            "networks": {"catalog": {"aliases": ["app.origin.test"]}},
        }
        override = folder / "routes.json"
        override.write_text(
            json.dumps(
                {
                    "services": {
                        "bootstrap": {
                            "volumes": [f"{self.config}:/config/sites.toml:ro"]
                        },
                        "gateway": {"volumes": [f"{self.certs}:/certs:ro"]},
                        "fixture": origin,
                        "spare": {
                            **origin,
                            "networks": ["catalog"],
                            "profiles": ["spare"],
                        },
                    }
                }
            )
        )
        COMPOSE_FILES.extend(["-f", str(override)])
        folder.chmod(0o755)

    def issue_all(self):
        issue(self.certs, "root")
        issue(self.certs, "policy", "root")
        issue(self.certs, "issuing", "policy")
        issue(self.certs, "origin", "issuing", ["app.origin.test"])
        issue(self.certs, "other")
        public = ["shop", *self.sites]
        issue(self.certs, "visitors", "root", [f"{name}.test" for name in public])
        read = {
            name: (self.certs / f"{name}.crt").read_text()
            for name in ("root", "policy", "issuing", "origin", "other")
        }
        chain = read["origin"] + read["issuing"] + read["policy"]
        (self.certs / "origin.crt").write_text(chain)
        (self.certs / "origin-ca.pem").write_text(read["root"])
        (self.certs / "other-ca.pem").write_text(read["other"])
        for name in public:
            for suffix in ("crt", "key"):
                source = (self.certs / f"visitors.{suffix}").read_bytes()
                (self.certs / f"{name}.{suffix}").write_bytes(source)
        for file in self.certs.iterdir():
            file.chmod(0o644)
        self.certs.chmod(0o755)

    def configure(self, address):
        text = ORIGINS.format(address=address) + "".join(self.sites.values())
        self.config.write_text(text)

    def start(self):
        compose("up", "--no-build", "-d", "--wait", "--wait-timeout", "90", "fixture")
        self.configure(self.address())
        self.apply()

    def apply(self):
        compose("up", "--no-build", "-d", "--wait", "--wait-timeout", "90")
        self.port = int(compose("port", "gateway", "8443").split(":")[-1])
        self.admin = int(compose("port", "control", "8000").split(":")[-1])
        self.trust = ssl.create_default_context(cafile=str(self.certs / "root.crt"))

    def address(self, service="fixture"):
        found = subprocess.check_output(
            ["docker", "inspect", compose("ps", "-q", service)], text=True
        )
        networks = json.loads(found)[0]["NetworkSettings"]["Networks"]
        return next(iter(networks.values()))["IPAddress"]

    def visit(self, name, path="/", body=None, method=None, headers=None, timeout=10):
        host = name + ".test"
        conn = http.client.HTTPSConnection(host, self.port, timeout=timeout)
        try:
            raw = socket.create_connection(("127.0.0.1", self.port), timeout=timeout)
            conn.sock = self.trust.wrap_socket(raw, server_hostname=host)
            sent = {"User-Agent": "Mozilla/5.0", "Accept": "*/*"}
            if body is not None:
                sent["Content-Type"] = "application/json"
            sent.update(headers or {})
            conn.request(
                method or ("GET" if body is None else "POST"), path, body, sent
            )
            res = conn.getresponse()
            return res.status, res.read()
        finally:
            conn.close()

    def seen(self, name):
        logs = compose("logs", "--no-log-prefix", "fixture").splitlines()
        return [line for line in logs if line.startswith(f"SEEN {name}.test ")]


def origins(stack):
    first = stack.address()
    for name in ("address", "name"):
        eventually(lambda name=name: stack.visit(name)[0] == 200)
        reply = json.loads(stack.visit(name)[1])
        assert reply["sni"] == "app.origin.test" and reply["address"] == first, reply
    for name in ("wrong-name", "wrong-authority", "public-authority", "missing"):
        assert stack.visit(name, body="{}")[0] == 502, name
        assert not stack.seen(name), name
    print("Origins by address and name, with refused certificates, passed", flush=True)

    # Another container takes the old address, so the origin returns with a new one.
    compose("stop", "-t", "1", "fixture")
    compose("up", "--no-build", "--no-deps", "-d", "spare")
    compose("start", "fixture")
    second = stack.address()
    assert second != first, "The origin kept its address"
    eventually(lambda: f'"address":"{second}"'.encode() in stack.visit("name")[1], 20)
    compose("rm", "-sf", "spare")
    print("A name follows its origin to a new address", flush=True)


def run(folder):
    stack = Stack(folder)
    stack.start()
    origins(stack)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    with tempfile.TemporaryDirectory() as directory:
        try:
            run(Path(directory))
        except subprocess.CalledProcessError as error:
            print(error.output)
            raise
        finally:
            # Without the profile, Compose would leave the spare container behind.
            compose("--profile", "spare", "down", "-v", "-t", "2")
