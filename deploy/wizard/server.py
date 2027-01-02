"""Short-lived loopback UI for the production CLI. Never served by control."""

import hashlib
import json
import re
import secrets
import subprocess
import sys
import tempfile
import time
import tomllib
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace

STATIC = Path(__file__).parent
MAX_BODY = 512 * 1024
IDLE = 15 * 60


class Wizard:
    def __init__(self, cli):
        self.cli = cli
        self.checked = None

    def run(self, *args):
        cli = self.cli
        result = cli.run(
            sys.executable, "mirsox", *args, stdin=subprocess.DEVNULL, check=False
        )
        if result.returncode:
            # Keep Docker diagnostics, host paths and credentials in the terminal.
            print(result.stdout, result.stderr, file=sys.stderr)
            hints = {
                "init": "Initialization failed. Check Docker and any existing installation.",
                "certificate": "Certificate installation failed. Check the hostname, validity and matching key.",
                "check": "Checks failed. Review the site, certificate and origin.",
                "up": "Startup failed. Check the running configuration before retrying.",
            }
            if args[0] == "check":
                failures = [
                    line.strip()
                    for line in result.stdout.splitlines()
                    if line.startswith("  FAIL ")
                ]
                if failures:
                    raise ValueError("\n".join(failures[:10]))
            raise ValueError(hints[args[0]] + " See the setup terminal for details.")
        print(result.stdout, flush=True)
        return result.stdout

    def entries(self, text):
        """Offer guided edits only for exact, unmodified CLI-generated blocks."""
        try:
            config = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return []
        sites = config.get("sites")
        if not isinstance(sites, list):
            return []
        result = []
        for item in sites:
            if not isinstance(item, dict):
                continue
            site, host = item.get("id"), item.get("host")
            if not isinstance(site, str) or not isinstance(host, str):
                continue
            entry = {"site": site, "host": host}
            result.append(entry)
            origins = config.get("origins")
            if not isinstance(origins, dict):
                continue
            origin = origins.get(site)
            if not isinstance(origin, dict):
                continue
            address = origin.get("address")
            if not isinstance(address, str):
                continue
            if ":" in address:
                address = f"[{address}]"
            scheme = "https" if origin.get("tls", True) else "http"
            values = {
                **entry,
                "origin": f"{scheme}://{address}:{origin.get('port')}",
                "tls": origin.get("tls_name", ""),
            }
            if not isinstance(values["tls"], str):
                continue
            try:
                block = self.site(values)
            except ValueError:
                continue
            if text.count(block) == 1:
                entry.update(values, block=block)
        return result

    def snapshot(self):
        c = self.cli
        c.private_files(c.ROOT)
        for file in (c.SITES, c.OWN):
            if file.is_symlink():
                raise ValueError("Use regular configuration files for setup.")
        digest = hashlib.sha256()
        for file in (c.SITES, c.OWN, c.ENV):
            digest.update(
                hashlib.sha256(file.read_bytes()).digest() if file.exists() else b"-"
            )
        initialized = "deploy/production.yaml" in c.setting("COMPOSE_FILE")
        partial = not initialized and any(
            path.exists() for path in (c.SITES, c.OWN, c.ENV, c.RUNTIME)
        )
        adoption = ""
        keep_network = c.OWN.exists()
        if partial:
            project = c.setting("COMPOSE_PROJECT_NAME", "mirsox")
            if not re.fullmatch("[a-z0-9][a-z0-9_-]*", project):
                raise ValueError("Check COMPOSE_PROJECT_NAME in the terminal.")
            volume = project + "_database"
            # A failed Docker connection must never look like an empty installation.
            volumes = c.run(
                "docker",
                "volume",
                "ls",
                "--format",
                "{{.Name}}",
                "--filter",
                "name=" + volume,
                check=False,
            )
            if volumes.returncode:
                raise ValueError("Start Docker and reopen the private setup link.")
            if volume in volumes.stdout.splitlines():
                password = c.RUNTIME / "db_password"
                if not password.is_file() or not password.stat().st_size:
                    raise ValueError(
                        "Existing database found. Restore its original .runtime directory "
                        "before continuing, or use ./mirsox init --project with a new name."
                    )
                adoption = project
                override = c.ROOT / "compose.override.yaml"
                if not keep_network:
                    if override.is_symlink():
                        raise ValueError("Use a regular compose.override.yaml file.")
                    if override.exists():
                        keep_network = True
                        digest.update(override.read_bytes())
        digest.update(repr((partial, adoption, keep_network)).encode())
        text = c.SITES.read_text() if initialized or c.SITES.exists() else ""
        revision = digest.hexdigest()
        return {
            "initialized": initialized,
            "partial": partial,
            "adoption": adoption,
            "resume": partial and c.SITES.exists(),
            "keepNetwork": keep_network,
            "text": text,
            "entries": self.entries(text),
            "revision": revision,
            "checked": self.checked == revision,
            "source": c.release() is None,
        }

    def site(self, data):
        c = self.cli
        site, host, origin, tls, network = (
            data.get(k, "") for k in ("site", "host", "origin", "tls", "network")
        )
        if not c.NAME.fullmatch(site):
            raise ValueError(
                "Use a site ID starting with a lowercase letter, up to 32 letters, digits or hyphens."
            )
        if len(host) > 253 or not c.HOST.fullmatch(host):
            raise ValueError(
                "Enter a lowercase public hostname without a scheme or path."
            )
        match = c.ORIGIN.fullmatch(origin)
        if not match or not 1 <= int(match[3] or 443) <= 65535 or len(match[2]) > 253:
            raise ValueError(
                "Use an HTTP or HTTPS origin with a valid port and no path."
            )
        if tls and (not c.HOST.fullmatch(tls) or match[1] != "https"):
            raise ValueError(
                "Use a lowercase certificate hostname with an HTTPS origin."
            )
        if match[1] == "https" and c.numeric(match[2].strip("[]")) and not tls:
            raise ValueError(
                "Enter the application certificate name for an HTTPS address."
            )
        if network and not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,126}", network):
            raise ValueError("Enter one Docker network name.")
        return c.first_site(
            SimpleNamespace(
                site=site, host=host, origin=origin, origin_name=tls, origin_ca=None
            )
        )

    def action(self, name, data):
        c = self.cli
        if not isinstance(data, dict) or not all(
            isinstance(v, str) for v in data.values()
        ):
            raise ValueError("Invalid setup request.")
        current = self.snapshot()
        if name == "state":
            return current
        if data.get("revision") != current["revision"]:
            raise ValueError(
                "Configuration changed in another process. Reload before continuing."
            )
        if name == "preview":
            return {"text": self.site(data)}
        if name == "init":
            if current["initialized"]:
                raise ValueError("Already initialized.")
            args = ["init"]
            if current["adoption"]:
                if data.get("confirm") != "adopt":
                    raise ValueError("Confirm adoption of the existing installation.")
                args.append("--adopt")
            if current["resume"]:
                if data.get("resume") != "keep":
                    raise ValueError("Confirm keeping the existing site configuration.")
                self.run(*args, "--sites", str(c.SITES))
            else:
                text = self.site(data)
                if data.get("network"):
                    if current["keepNetwork"]:
                        raise ValueError("Existing network settings will be kept.")
                    args.extend(("--network", data["network"]))
                # Adoption would otherwise import demo/sites.toml. Use only the
                # reviewed site, through the CLI's existing file interface.
                with tempfile.TemporaryDirectory() as folder:
                    path = Path(folder, "sites.toml")
                    c.replace(path, text, 0o600)
                    self.run(*args, "--sites", str(path))
        elif not current["initialized"]:
            raise ValueError("Initialize the installation first.")
        elif name in ("save", "draft"):
            text = data.get("text", "")
            try:
                sites = tomllib.loads(text).get("sites")
            except tomllib.TOMLDecodeError as error:
                raise ValueError(f"Invalid TOML. {error}") from None
            if not isinstance(sites, list) or not sites:
                raise ValueError("Include at least one [[sites]] entry.")
            for field in ("id", "host"):
                values = [
                    entry.get(field) for entry in sites if isinstance(entry, dict)
                ]
                if (
                    len(values) != len(sites)
                    or not all(isinstance(v, str) and v for v in values)
                    or len(set(values)) != len(values)
                ):
                    raise ValueError(f"Each site must have a unique {field}.")
            if name == "draft":
                return {"entries": self.entries(text)}
            with c.alone():
                if self.snapshot()["revision"] != current["revision"]:
                    raise ValueError("Configuration changed. Reload before saving.")
                c.replace(c.SITES, text, c.SITES.stat().st_mode & 0o777)
            self.checked = None
        elif name == "certificate":
            cert, key = data.get("cert", ""), data.get("key", "")
            if (
                "BEGIN CERTIFICATE" not in cert
                or "PRIVATE KEY" in cert
                or "PRIVATE KEY" not in key
            ):
                raise ValueError(
                    "Select a PEM certificate chain and separate private key."
                )
            self.checked = None
            with tempfile.TemporaryDirectory(dir=c.RUNTIME) as folder:
                chain, private = Path(folder, "chain.pem"), Path(folder, "key.pem")
                c.replace(chain, cert, 0o600)
                c.replace(private, key, 0o600)
                self.run("certificate", "--cert", str(chain), "--key", str(private))
        elif name == "check":
            self.checked = None
            report = self.run("check")
            self.checked = current["revision"]
            return {
                **self.snapshot(),
                "results": [
                    line.strip()
                    for line in report.splitlines()
                    if line.startswith(("  ok ", "  notice "))
                ],
            }
        elif name == "up":
            if not current["checked"] or data.get("confirm") != "apply":
                raise ValueError("Run checks and confirm deployment first.")
            self.run("up")
            self.checked = None
            return {"complete": True}
        else:
            raise ValueError("Unknown setup action.")
        return self.snapshot()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, status, body, mime="application/json"):
        if isinstance(body, dict):
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        )
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        files = {
            "/": (STATIC / "index.html", "text/html; charset=utf-8"),
            "/style.css": (STATIC / "style.css", "text/css"),
            "/app.js": (STATIC / "app.js", "text/javascript"),
            "/icon.svg": (
                self.server.app.cli.ROOT / "control/static/icon.svg",
                "image/svg+xml",
            ),
        }
        if self.headers.get_all("Host") != [self.server.host] or self.path not in files:
            return self.send(404, {})
        file, mime = files[self.path]
        self.send(200, file.read_bytes(), mime)

    def do_POST(self):
        s = self.server
        if (
            self.headers.get_all("Host") != [s.host]
            or self.headers.get_all("Origin") != ["http://" + s.host]
            or self.headers.get_all("Content-Type") != ["application/json"]
            or len(self.headers.get_all("Authorization") or []) != 1
            or not secrets.compare_digest(
                self.headers.get("Authorization", "").encode(), s.auth
            )
            or time.monotonic() >= s.expires
        ):
            return self.send(
                403, {"error": "Open the private link from the setup terminal."}
            )
        lengths = self.headers.get_all("Content-Length") or []
        if (
            len(lengths) != 1
            or not re.fullmatch("[0-9]{1,6}", lengths[0])
            or int(lengths[0]) > MAX_BODY
            or "Transfer-Encoding" in self.headers
        ):
            return self.send(413, {"error": "Request exceeds the 512 KiB limit."})
        try:
            data = json.loads(self.rfile.read(int(lengths[0])))
            if self.path == "/close":
                s.done = True
                return self.send(200, {"closed": True})
            result = s.app.action(self.path[1:], data)
        except (ValueError, RecursionError) as error:
            return self.send(400, {"error": str(error)})
        except (OSError, s.app.cli.Problem) as error:
            print(error, file=sys.stderr)
            return self.send(
                409, {"error": "Setup could not continue. Check the terminal."}
            )
        s.expires = time.monotonic() + IDLE
        self.send(200, result)


class LocalServer(HTTPServer):
    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(4)
        return sock, addr


def serve(cli, port):
    if not 0 <= port <= 65535:
        raise cli.Problem("Choose a port from 0 to 65535")
    with LocalServer(("127.0.0.1", port), Handler) as server:
        token = secrets.token_urlsafe(32)
        server.auth = ("Bearer " + token).encode()
        server.app = Wizard(cli)
        server.host = f"127.0.0.1:{server.server_port}"
        server.expires = time.monotonic() + IDLE
        server.timeout = 1
        server.done = False
        print(
            f"Private setup link (expires after 15 minutes idle)\nhttp://{server.host}/#{token}",
            flush=True,
        )
        try:
            while not server.done and time.monotonic() < server.expires:
                server.handle_request()
        except KeyboardInterrupt:
            pass
