"""Unit tests for ./mirsox. No containers. They stop it at every step and start again."""

import contextlib
import io
import os
import subprocess
import tempfile
import unittest
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

SOURCE = Path(__file__).resolve().parents[1] / "mirsox"
NONE = SimpleNamespace()


class Killed(BaseException):
    """The process ends here. Nothing after this reaches the disk."""


def load(root):
    loader = SourceFileLoader("mirsox", str(SOURCE))
    loader.path = str(SOURCE)
    module = module_from_spec(spec_from_loader("mirsox", loader))
    with mock.patch("sys.dont_write_bytecode", True):
        loader.exec_module(module)
    module.ROOT = root
    module.RUNTIME, module.CONFIG = root / ".runtime", root / "config"
    module.ENV = root / ".env"
    module.SITES = module.CONFIG / "sites.toml"
    module.OWN = module.CONFIG / "compose.yaml"
    module.CERTS = module.RUNTIME / "certs"
    module.HISTORY = module.RUNTIME / "history"
    module.STATE = module.RUNTIME / "state.json"
    module.KEPT = {
        "sites.toml": module.SITES,
        "compose.yaml": module.OWN,
        "env": module.ENV,
    }
    return module


class Host:
    """A server whose services run the files that were in place at the last restart."""

    def __init__(self, test):
        folder = tempfile.TemporaryDirectory()
        test.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.running = None
        for path in (".runtime/certs", "config"):
            (self.root / path).mkdir(parents=True)
        self.command = self.process()

    def process(self):
        """Each command is a new process and knows only what is on the disk."""
        module = load(self.root)

        def restart(sites):
            module.stopping = True
            self.running = self.files()
            if "broken" in self.running[0]:
                raise module.Offline("shop: a request through the gateway got 502")
            module.stopping = False

        def bootstrap(step):
            if "refused" in self.files()[0]:
                raise module.Problem("Site shop: no stored policy fits this site file")

        module.restart, module.bootstrap = restart, bootstrap
        module.ready = lambda: None
        module.checked = lambda applications=True: []
        module.inventory = lambda file=None: {"sites": []}
        module.provision = lambda: None
        module.compose = lambda *args, **options: None
        module.stores = lambda: "same"
        return module

    def write(self, name):
        # The number of each file, so that a mixture shows.
        for path in (self.command.SITES, self.command.OWN, self.command.ENV):
            path.write_text(f"{name}\n")

    def files(self):
        paths = (self.command.SITES, self.command.OWN, self.command.ENV)
        return tuple(path.read_text().strip() for path in paths)

    def run(self, name, stop_after=None, error=Killed):
        """Run a command. Optionally end it at the given write. Returns its message."""
        module = self.command = self.process()
        real, count = os.replace, [0]

        def replace(source, target):
            count[0] += 1
            dead = error is Killed and count[0] > (stop_after or 1e9)
            if dead or count[0] == stop_after:
                raise error()
            real(source, target)

        def gone(*args, **options):
            if error is Killed and count[0] >= (stop_after or 1e9):
                raise Killed
            return remove(*args, **options)

        remove = os.unlink
        output = io.StringIO()
        with (
            mock.patch("os.replace", replace),
            mock.patch("os.unlink", gone),
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(output),
        ):
            try:
                getattr(module, name)(NONE)
            except (module.Problem, Killed, KeyboardInterrupt, OSError) as problem:
                return str(problem) or type(problem).__name__
        return None

    def writes(self, name):
        """How many files a command writes, to stop it at each of them."""
        with mock.patch("os.replace", wraps=os.replace) as replace:
            self.run(name)
            return replace.call_count


class Configuration(unittest.TestCase):
    def installed(self, *names):
        host = Host(self)
        for name in names:
            host.write(name)
            self.assertIsNone(host.run("up"))
            self.assertEqual(host.running, (name,) * 3)
        return host

    def whole(self, host, *allowed):
        """The files are one configuration, and it is the one that runs."""
        self.assertIn(host.files(), [(name,) * 3 for name in allowed])
        self.assertEqual(host.running, host.files())
        self.assertFalse(host.command.edited())
        self.assertFalse(host.command.unfinished())

    def test_a_change_that_does_not_work_is_undone(self):
        host = self.installed("one", "two")
        host.write("broken")
        self.assertIn("the former one runs again", host.run("up"))
        self.whole(host, "two")
        for name in ("sites.toml", "compose.yaml", "env"):
            refused = host.command.CONFIG / f"{name}.refused"
            self.assertEqual(refused.read_text(), "broken\n")
        self.assertIsNone(host.run("rollback"))
        self.whole(host, "one")

    def test_a_change_that_the_policies_refuse_stops_nothing(self):
        host = self.installed("one")
        host.write("refused")
        self.assertIn("no stored policy fits", host.run("up"))
        self.assertEqual(host.running, ("one",) * 3)
        self.assertEqual(host.files(), ("refused",) * 3)

    def test_rollback_first_drops_an_edit_that_does_not_run(self):
        host = self.installed("one", "two")
        host.write("three")
        self.assertIsNone(host.run("rollback"))
        self.whole(host, "two")
        refused = host.command.CONFIG / "sites.toml.refused"
        self.assertEqual(refused.read_text(), "three\n")
        for expected in ("one", "two", "one"):
            self.assertIsNone(host.run("rollback"))
            self.whole(host, expected)

    def test_rollback_to_a_configuration_that_fails_now(self):
        host = self.installed("one", "two")
        [earlier] = [
            path
            for path in host.command.HISTORY.glob("*/sites.toml")
            if path.read_text() == "one\n"
        ]
        earlier.write_text("broken\n")
        self.assertIn("the present one runs again", host.run("rollback"))
        self.whole(host, "two")

    def test_rollback_that_cannot_start_changes_no_file(self):
        host = self.installed("one", "two")
        process = host.process

        def refusing():
            module = process()

            def refuse(applications=True):
                raise module.Problem("No certificate")

            module.checked = refuse
            return module

        host.process = refusing
        self.assertEqual(host.run("rollback"), "No certificate")
        self.whole(host, "two")

    def test_nothing_to_return_to(self):
        host = self.installed("one")
        self.assertIn("no earlier configuration", host.run("rollback"))
        self.whole(host, "one")
        # The first change after the installation failed half way.
        host.write("two")
        self.assertIsNone(host.run("rollback"))
        self.whole(host, "one")

    def test_every_command_can_stop_at_any_moment(self):
        """Afterwards, both ways out lead to a complete configuration that runs."""
        for error in (Killed, KeyboardInterrupt, OSError):
            for command, edit in (
                ("up", "three"),
                ("up", "broken"),
                ("rollback", None),
            ):
                host = self.installed("one", "two")
                if edit:
                    host.write(edit)
                writes = host.writes(command)
                self.assertGreater(writes, 3)
                for moment in range(1, writes + 1):
                    for way_out in ("up", "rollback"):
                        label = (error.__name__, command, edit, moment, way_out)
                        with self.subTest(label):
                            host = self.installed("one", "two")
                            if edit:
                                host.write(edit)
                            host.run(command, moment, error)
                            message = host.run(way_out)
                            if message:
                                self.assertIn("runs again", message)
                            self.whole(host, "one", "two", "three")

    def test_interrupted_restart_says_what_to_do(self):
        host = self.installed("one")
        module = host.process()

        def interrupted(sites):
            module.stopping = True
            raise KeyboardInterrupt

        module.restart = interrupted
        arguments = SimpleNamespace(command="up", function=module.up)
        module.arguments = lambda: arguments
        with (
            mock.patch("signal.signal"),
            contextlib.redirect_stdout(io.StringIO()),
            self.assertRaises(SystemExit) as end,
        ):
            module.main()
        self.assertIn("Run ./mirsox rollback", str(end.exception))


class Certificates(unittest.TestCase):
    def setUp(self):
        self.host = Host(self)
        self.command = self.host.command

    def pair(self, name):
        return tuple(
            path.read_text() if path.exists() else None
            for path in (self.command.CERTS / f"{name}.{k}" for k in ("crt", "key"))
        )

    def test_a_pair_is_replaced_completely_or_not_at_all(self):
        names = ["shop", "blog"]
        for error in (Killed, KeyboardInterrupt, OSError):
            for moment in range(1, 12):
                with self.subTest(error=error.__name__, moment=moment):
                    self.setUp()
                    for kind in ("crt", "key"):
                        (self.command.CERTS / f"shop.{kind}").write_text("old")
                    self.command.up = lambda args: self.command.install(
                        names, b"new", b"new", []
                    )
                    process = self.host.process
                    self.host.process = lambda command=self.command: command
                    self.host.run("up", moment, error)
                    self.host.process = process
                    if error is not Killed:
                        # nginx could restart before anyone runs another command.
                        self.assertIn(self.pair("shop"), [("old",) * 2, ("new",) * 2])
                    # The next command, whatever it is
                    module = process()
                    module.finish()
                    shop, blog = self.pair("shop"), self.pair("blog")
                    self.assertIn(shop, [("old",) * 2, ("new",) * 2])
                    self.assertIn(blog, [(None,) * 2, ("new",) * 2])
                    self.assertEqual(shop[0] == "new", blog[0] == "new")

    def test_only_what_browsers_and_nginx_accept(self):
        folder = self.host.root

        def issue(*options, key="ec", names="subjectAltName=DNS:shop.example.com"):
            made = [folder / "cert", folder / "key"]
            command = ["openssl", "req", "-x509", "-nodes", "-subj"]
            command += ["/CN=shop.example.com", "-keyout", made[1], "-out", made[0]]
            command += {
                "ec": ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"],
                "weak": ["-newkey", "rsa:1024"],
            }[key]
            command += ["-addext", names] if names else []
            subprocess.run([*command, *options], check=True, capture_output=True)
            return [path.read_bytes() for path in made]

        def problem(pair, host="shop.example.com"):
            return self.command.certificate_problem(host, *pair) or "accepted"

        good = issue("-days", "90")
        self.assertEqual(problem(good), "accepted")
        self.assertIn("not valid for", problem(good, "blog.example.com"))
        self.assertIn("ends within a day", problem(issue("-days", "1")))
        self.assertIn("match its key", problem([good[0], issue("-days", "9")[1]]))
        self.assertIn("not a PEM", problem([b"text", good[1]]))
        self.assertIn("match its key", problem([good[0], b"text"]))
        self.assertIn("not valid for", problem(issue("-days", "90", names=None)))
        self.assertIn("cannot be used", problem(issue("-days", "90", key="weak")))
        broken = (
            good[0] + b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        )
        self.assertIn("cannot be used", problem([broken, good[1]]))
        wild = issue("-days", "90", names="subjectAltName=DNS:*.example.com")
        self.assertEqual(problem(wild), "accepted")
        self.assertIn("not valid for", problem(wild, "a.shop.example.com"))
        with mock.patch("time.time", return_value=1_000_000_000):
            self.assertEqual(problem(good), "is not valid yet")


class Settings(unittest.TestCase):
    def setUp(self):
        self.command = Host(self).command

    def test_values_are_read_as_compose_reads_them(self):
        text = "# note\nA=1\nB = 'two words' \nC=443 # public\nD=\"x # y\"\n"
        self.command.ENV.write_text(text)
        expected = {"A": "1", "B": "two words", "C": "443", "D": "x # y"}
        self.assertEqual(self.command.settings(), expected)
        self.command.save_settings(A="3", E="4")
        self.assertIn("# note\n", self.command.ENV.read_text())
        self.assertEqual(self.command.settings(), {**expected, "A": "3", "E": "4"})
        self.assertEqual(self.command.ENV.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(self.command.Problem):
            self.command.save_settings(A="1\nWAF_SHARED_TOKENS=1")

    def test_ports(self):
        self.assertEqual(self.command.listen("443"), ("127.0.0.1", 443))
        self.assertEqual(self.command.listen("192.0.2.1:80"), ("192.0.2.1", 80))
        self.assertEqual(self.command.listen("[2001:db8::1]:80"), ("2001:db8::1", 80))
        for value in ("", "x", "443\nA=1", "70000", "443 # public", "a.test:443"):
            with self.subTest(value), self.assertRaises(self.command.Problem):
                self.command.listen(value)

    def site(self, **options):
        names = ("site", "host", "origin", "origin_name", "origin_ca")
        given = SimpleNamespace(**{name: options.get(name) for name in names})
        # Neither a pipe nor /dev/null is a terminal. A script must never wait.
        with mock.patch("sys.stdin", io.StringIO()):
            return self.command.first_site(given)

    def test_a_script_gets_an_error_instead_of_a_question(self):
        good = {"site": "shop", "host": "shop.example.com"}
        for options, text in (
            ({"site": "shop"}, "Missing option. Public name"),
            (
                {**good, "origin": "https://10.0.0.5:8443"},
                "Missing option. Name in the",
            ),
            (
                {**good, "origin": "https://[2001:db8::5]"},
                "Missing option. Name in the",
            ),
            ({**good, "origin": "ftp://x"}, "Use an address like"),
            ({**good, "site": 'a"\n'}, "Use lowercase letters"),
            ({**good, "origin": "https://x", "origin_name": "a b"}, "--origin-name"),
        ):
            with self.subTest(text), self.assertRaises(self.command.Problem) as found:
                self.site(**options)
            self.assertIn(text, str(found.exception))
        self.assertIn(
            'address = "cafe.de"', self.site(**good, origin="https://cafe.de")
        )
        text = self.site(**good, origin="https://10.0.0.5", origin_name="a.example.com")
        self.assertIn('tls_name = "a.example.com"', text)

    def test_a_network_never_replaces_a_private_one(self):
        text = self.command.own_compose(["storage", "123", "true"])
        for name in ("storage", "123", "true"):
            self.assertIn(f'"app-{name}":', text)
            self.assertIn(f'name: "{name}"', text)


if __name__ == "__main__":
    unittest.main()
