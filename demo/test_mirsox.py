"""Unit tests for ./mirsox. No containers. They stop it at every step and start again."""

import contextlib
import copy
import fcntl
import hashlib
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

SOURCE = Path(__file__).resolve().parents[1] / "mirsox"
NONE = SimpleNamespace(release=False)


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
    module.RELEASE = root / "release.json"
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
        self.running = self.version = self.database = None
        for path in (".runtime/certs", "config"):
            (self.root / path).mkdir(parents=True)
        (self.root / ".runtime").chmod(0o700)
        self.command = self.process()

    def process(self):
        """Each command is a new process and knows only what is on the disk."""
        module = load(self.root)

        def restart(sites):
            module.stopping = True
            module.remember(unproven=True)
            self.running, self.version = self.files(), self.program()
            if "broken" in self.running[0] or "broken" in str(self.version):
                raise module.Offline("shop: a request through the gateway got 502")
            module.remember(unproven=None)
            module.stopping = False

        def bootstrap(step):
            if "refused" in self.files()[0]:
                raise module.Problem("Site shop: no stored policy fits this site file")

        module.restart, module.bootstrap = restart, bootstrap
        module.ready = lambda: None
        module.checked = lambda applications=True: []
        module.production_services = mock.Mock()
        module.inventory = lambda file=None: {"sites": []}
        module.provision = lambda: None

        def compose(*args, **options):
            if args[0] == "up" and args[-1] == "db":
                self.database = (self.program(), self.files())

        module.compose = compose
        module.stores = lambda: "same"
        module.images = lambda: None
        module.verify_signature = lambda archive, signature, version: None

        def start_new_version():
            # A new process in real life. The same fault ends both.
            new = self.process()
            try:
                new.up(NONE)
            except new.Problem as problem:
                print(problem)
                return 1
            return 0

        module.start_new_version = start_new_version
        return module

    def program(self):
        """Every file of MirsOx itself, with its content."""
        names = ("release.json", "mirsox", "gateway/a.inc", "only-old", "only-new")
        found = {n: self.root / n for n in names if (self.root / n).exists()}
        return {name: path.read_text() for name, path in found.items()}

    def write(self, name):
        # The number of each file, so that a mixture shows.
        for path in (self.command.SITES, self.command.OWN, self.command.ENV):
            path.write_text(f"{name}\n")
        self.command.ENV.chmod(0o600)

    def files(self):
        paths = (self.command.SITES, self.command.OWN, self.command.ENV)
        return tuple(path.read_text().strip() for path in paths)

    def run(self, name, stop_after=None, error=Killed, options=NONE):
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
                getattr(module, name)(options)
            except (module.Problem, Killed, KeyboardInterrupt, OSError) as problem:
                return str(problem) or type(problem).__name__
        return None

    def writes(self, name, options=NONE):
        """How many files a command writes, to stop it at each of them."""
        with mock.patch("os.replace", wraps=os.replace) as replace:
            self.run(name, options=options)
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
        self.assertEqual(host.database, (host.program(), host.files()))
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

    def test_the_first_change_can_stop_at_any_moment(self):
        """Nothing older exists, and the services may run what the files no longer say."""
        for error in (Killed, KeyboardInterrupt, OSError):
            host = self.installed("one")
            host.write("broken")
            for moment in range(1, host.writes("up") + 1):
                with self.subTest(error=error.__name__, moment=moment):
                    host = self.installed("one")
                    host.write("broken")
                    host.run("up", moment, error)
                    message = host.run("rollback")
                    if message:
                        self.assertIn("no earlier configuration", message)
                    self.whole(host, "one")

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
            mock.patch("os.umask"),
            contextlib.redirect_stdout(io.StringIO()),
            self.assertRaises(SystemExit) as end,
        ):
            module.main()
        self.assertIn("Run ./mirsox rollback", str(end.exception))


def contents(version, extra, marker=None):
    """The files of a pretended release."""
    files = {
        "mirsox": f"code {version}",
        "gateway/a.inc": marker or version,
        extra: "x",
    }
    digests = {n: hashlib.sha256(t.encode()).hexdigest() for n, t in files.items()}
    files["release.json"] = json.dumps({"version": version, "files": digests})
    return files


class Updates(unittest.TestCase):
    OLD = contents("0.2.0", "only-old")
    NEW = contents("0.2.1", "only-new")
    BROKEN = contents("0.2.1", "only-new", "broken")

    def pack(self, host, files, top="mirsox-0.2.1/", kind=tarfile.REGTYPE):
        path = host.root / ".runtime" / "given.tar.gz"
        with tarfile.open(path, "w:gz") as archive:
            for name, text in files.items():
                entry = tarfile.TarInfo(top + name)
                entry.type, entry.linkname = kind, "/etc/passwd"
                entry.size = len(text) if kind == tarfile.REGTYPE else 0
                archive.addfile(entry, io.BytesIO(text.encode()))
        return path

    def options(self, host, files, version="0.2.1", **more):
        given = {"archive": self.pack(host, files), "signature": None}
        flags = {"without_signature": True, "overwrite": False, "release": False}
        return SimpleNamespace(version=version, **{**given, **flags, **more})

    def installed(self):
        host = Host(self)
        for name, text in self.OLD.items():
            path = host.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_text(text)
        host.write("one")
        self.assertIsNone(host.run("up"))
        return host

    def whole(self, host, *allowed):
        """One version with all of its files, and it is the one that runs."""
        self.assertIn(host.program(), allowed)
        now = (host.program(), host.files())
        self.assertEqual((host.version, host.running), now)
        self.assertEqual(host.database, now)
        self.assertFalse(host.command.edited())
        self.assertFalse(host.command.unfinished())

    def test_update_and_the_way_back(self):
        host = self.installed()
        self.assertIsNone(host.run("update", options=self.options(host, self.NEW)))
        self.whole(host, self.NEW)
        # Changes in config afterwards do not hide the former version.
        for name in ("two", "three"):
            host.write(name)
            self.assertIsNone(host.run("up"))
        back = SimpleNamespace(release=True)
        self.assertIsNone(host.run("rollback", options=back))
        self.whole(host, self.OLD)
        self.assertEqual(host.files(), ("one",) * 3)
        # As without --release, a second time undoes the first.
        self.assertIsNone(host.run("rollback", options=back))
        self.whole(host, self.NEW)
        self.assertEqual(host.files(), ("three",) * 3)

    def test_without_an_update_there_is_no_earlier_version(self):
        host = self.installed()
        host.write("two")
        self.assertIsNone(host.run("up"))
        back = SimpleNamespace(release=True)
        self.assertIn("no earlier version", host.run("rollback", options=back))
        self.whole(host, self.OLD)

    def test_an_update_that_does_not_work_is_undone(self):
        host = self.installed()
        message = host.run("update", options=self.options(host, self.BROKEN))
        self.assertIn("The files of MirsOx 0.2.0 are back", message)
        self.whole(host, self.OLD)
        # Nothing in config changed, so nothing is set aside.
        self.assertFalse(list(host.command.CONFIG.glob("*.refused")))

    def test_an_update_that_is_refused_before_the_start_leaves_no_files(self):
        host = self.installed()
        process, made = host.process, []

        def picky():
            module = process()
            made.append(module)

            def refuse(applications=True):
                raise module.Problem("Port 443 is in use")

            # The second process is the new version.
            if len(made) == 2:
                module.checked = refuse
            return module

        host.process = picky
        message = host.run("update", options=self.options(host, self.NEW))
        self.assertIn("The files of MirsOx 0.2.0 are back", message)
        self.assertEqual(len(made), 2)
        self.whole(host, self.OLD)

    def test_an_update_can_stop_at_any_moment(self):
        for error in (Killed, KeyboardInterrupt, OSError):
            for files in (self.NEW, self.BROKEN):
                host = self.installed()
                writes = host.writes("update", self.options(host, files))
                self.assertGreater(writes, 15)
                for moment in range(1, writes + 1):
                    for way_out in ("up", "rollback"):
                        label = (
                            error.__name__,
                            files["gateway/a.inc"],
                            moment,
                            way_out,
                        )
                        with self.subTest(label):
                            host = self.installed()
                            options = self.options(host, files)
                            host.run("update", moment, error, options)
                            message = host.run(way_out)
                            if message:
                                expected = "runs again|no earlier configuration"
                                self.assertRegex(message, expected)
                            self.whole(host, self.OLD, self.NEW)

    def test_only_a_complete_and_unchanged_archive_is_used(self):
        host = self.installed()
        changed = {**self.NEW, "gateway/a.inc": "changed"}
        described = {k: v for k, v in self.NEW.items() if k != "mirsox"}
        for files, options, text in (
            (changed, {}, "does not match its own description"),
            (described, {}, "does not match its own description"),
            ({**self.NEW, "more": "x"}, {}, "does not match its own description"),
            ({**self.NEW, "../up": "x"}, {}, "Unexpected entry"),
            ({**self.NEW, ".env": "x"}, {}, "Unexpected entry"),
            ({**self.NEW, "config/sites.toml": "x"}, {}, "Unexpected entry"),
            ({"mirsox": "x"}, {}, "not a release"),
            (self.OLD, {}, "does not match its own description"),
            (self.OLD, {"version": "0.2.0"}, "0.2.0 already"),
            (self.OLD, {"version": "0.2.0-rc.1"}, "0.2.0 already"),
            (self.OLD, {"version": "../x"}, "Use a version like"),
        ):
            with self.subTest(text=text, files=sorted(files), options=options):
                message = host.run(
                    "update", options=self.options(host, files, **options)
                )
                self.assertIn(text, message)
                self.whole(host, self.OLD)
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE):
            options = self.options(host, self.NEW)
            options.archive = self.pack(host, {"mirsox": ""}, kind=kind)
            self.assertIn("Unexpected entry", host.run("update", options=options))
        options.archive.write_bytes(b"text")
        self.assertIn("not a release", host.run("update", options=options))
        options.archive = self.pack(host, self.NEW, top="/mirsox-0.2.1/")
        self.assertIn("Unexpected entry", host.run("update", options=options))
        self.whole(host, self.OLD)

    def test_own_changes_and_git_copies_are_kept(self):
        host = self.installed()
        (host.root / "gateway/a.inc").write_text("mine")
        self.assertIsNone(host.run("up"))
        options = self.options(host, self.NEW)
        self.assertIn("gateway/a.inc", host.run("update", options=options))
        self.assertEqual(host.program()["gateway/a.inc"], "mine")
        options.overwrite = True
        self.assertIsNone(host.run("update", options=options))
        self.assertIsNone(host.run("rollback"))
        self.assertEqual(host.program()["gateway/a.inc"], "mine")
        host.write("not running")
        self.assertIn("do not run yet", host.run("update", options=options))
        (host.root / "release.json").unlink()
        self.assertIn("comes from git", host.run("update", options=options))

    def test_edits_of_release_files_are_set_aside_before_they_are_undone(self):
        for command in ("up", "rollback"):
            with self.subTest(command):
                host = self.installed()
                (host.root / "gateway/a.inc").write_text("broken by me")
                message = host.run(command)
                self.assertEqual("runs again" in (message or ""), command == "up")
                self.whole(host, self.OLD)
                kept = host.command.CONFIG / "mirsox-gateway-a.inc.refused"
                self.assertEqual(kept.read_text(), "broken by me")

    def test_a_deleted_file_of_the_release_stops_no_command(self):
        def lost(host, name="only-old"):
            (host.root / name).unlink()
            return {k: v for k, v in self.OLD.items() if k != name}

        host = self.installed()
        rest = lost(host)
        self.assertIsNone(host.run("up"))
        self.whole(host, rest)
        self.assertIsNone(host.run("update", options=self.options(host, self.NEW)))
        self.whole(host, self.NEW)
        back = SimpleNamespace(release=True)
        self.assertIsNone(host.run("rollback", options=back))
        self.whole(host, rest)
        host = self.installed()
        lost(host, "gateway/a.inc")
        # Docker makes a folder in place of a missing file.
        (host.root / "gateway/a.inc").mkdir()
        self.assertIsNone(host.run("rollback"))
        self.whole(host, self.OLD)

    def test_nothing_is_deleted_when_the_former_files_are_unknown(self):
        host = Host(self)
        host.write("one")
        self.assertIsNone(host.run("up"))
        # A release unpacked over a copy from git
        for name, text in self.OLD.items():
            (host.root / name).parent.mkdir(exist_ok=True)
            (host.root / name).write_text(text)
        host.write("broken")
        self.assertIn("the former one runs again", host.run("up"))
        self.assertEqual(host.program(), self.OLD)
        self.assertEqual(host.running, ("one",) * 3)
        self.assertIsNone(host.run("up"))
        self.whole(host, self.OLD)
        # A snapshot that this user cannot read
        [kept] = host.command.HISTORY.glob(f"{host.command.state()['applied']}/program")
        self.addCleanup(kept.chmod, 0o700)
        kept.chmod(0)
        host.write("broken")
        self.assertIn("Permission denied", host.run("up"))
        self.assertEqual(host.program(), self.OLD)
        kept.chmod(0o700)
        self.assertIsNone(host.run("rollback"))
        self.whole(host, self.OLD)

    def test_a_refused_update_returns_the_database_too(self):
        host = self.installed()
        process = host.process

        def picky():
            module = process()

            def refuse(step):
                if "0.2.1" in host.program()["release.json"]:
                    raise module.Problem("No stored policy fits")

            module.bootstrap = refuse
            return module

        host.process = picky
        options = self.options(host, self.NEW)
        writes = host.writes("update", options)
        self.whole(host, self.OLD)
        for error in (Killed, KeyboardInterrupt, OSError):
            for moment in range(1, writes + 1):
                with self.subTest(error=error.__name__, moment=moment):
                    host.run("update", moment, error, self.options(host, self.NEW))
                    if host.command.edited() or host.command.unfinished():
                        host.run("rollback")
                    self.whole(host, self.OLD)

    def test_own_files_with_new_names_are_not_replaced(self):
        host = self.installed()
        (host.root / "only-new").write_text("mine")
        for overwrite in (False, True):
            options = self.options(host, self.NEW, overwrite=overwrite)
            self.assertIn(
                "names of yours: only-new", host.run("update", options=options)
            )
            self.assertEqual((host.root / "only-new").read_text(), "mine")
        (host.root / "only-new").write_text(self.NEW["only-new"])
        self.assertIsNone(host.run("update", options=options))
        self.whole(host, self.NEW)

    def test_under_sudo_everything_belongs_to_the_owner(self):
        host = self.installed()
        deep = {**contents("0.2.1", "new/deep/file")}
        given, old = self.options(host, deep), set(host.root.rglob("*"))
        owned = set()

        def chown(path, *owner):
            owned.add(os.stat(path).st_ino)

        with (
            mock.patch("os.geteuid", return_value=0),
            mock.patch("os.chown", side_effect=chown),
        ):
            self.assertIsNone(host.run("update", options=given))
            made = set(host.root.rglob("*")) - old
            self.assertIn(host.root / "new/deep", made)
            wrong = {p for p in made if p.stat().st_ino not in owned}
            self.assertFalse(wrong)

    def test_the_lock_stays_closed_while_the_new_version_works(self):
        host = self.installed()
        lock, ready = host.root / ".runtime/lock", host.root / "ready"
        (host.root / "mirsox").write_text(
            "import pathlib, time\n"
            "pathlib.Path('ready').write_text('x')\n"
            "while not pathlib.Path('go').exists(): time.sleep(0.02)\n"
        )
        code = (
            f"import sys; sys.path.insert(0, {str(SOURCE.parent / 'demo')!r})\n"
            "from pathlib import Path\nfrom test_mirsox import load\n"
            f"command = load(Path({str(host.root)!r}))\n"
            "with command.alone(): command.start_new_version()\n"
        )

        def free():
            with lock.open("a") as file:
                try:
                    fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return False
                return True

        def until(test):
            end = time.monotonic() + 20
            while not test():
                self.assertLess(time.monotonic(), end)
                time.sleep(0.02)

        old = subprocess.Popen([sys.executable, "-c", code])
        self.addCleanup(old.wait)
        self.addCleanup((host.root / "go").write_text, "x")
        until(ready.exists)
        old.send_signal(signal.SIGKILL)
        old.wait()
        self.assertFalse(free())
        (host.root / "go").write_text("x")
        until(free)

    def test_the_signature_is_checked_before_anything_changes(self):
        host = self.installed()
        command = load(host.root)
        archive = Path("/x/mirsox-0.2.1.tar.gz")
        signature = Path("/x/mirsox-0.2.1.tar.gz.sigstore.json")
        answer = SimpleNamespace(returncode=0, stderr="")
        with mock.patch.object(command, "run", return_value=answer) as run:
            with contextlib.redirect_stdout(io.StringIO()):
                command.verify_signature(archive, signature, "0.2.1")
            given = run.call_args.args
            signer = given[given.index("--certificate-identity") + 1]
            self.assertTrue(
                signer.endswith("/.github/workflows/release.yml@refs/tags/v0.2.1")
            )
            answer.returncode, answer.stderr = 1, "no matching identity"
            with self.assertRaisesRegex(command.Problem, "Nothing was changed"):
                command.verify_signature(archive, signature, "0.2.1")
        options = self.options(host, self.NEW, without_signature=False)
        options.signature = options.archive
        process = host.process

        def refusing():
            module = process()

            def refuse(*args):
                raise module.Problem("The signature is not valid")

            module.verify_signature = refuse
            return module

        host.process = refusing
        self.assertIn("signature is not valid", host.run("update", options=options))
        self.whole(host, self.OLD)

    def test_a_missing_image_is_downloaded_only_in_a_release(self):
        host = self.installed()
        host.write("ours")
        host.command.SITES.write_text("[[sites]]\n")
        command = load(host.root)
        command.image = lambda service: "registry.example/mirsox@sha256:1"
        calls = []

        def run(*args, **options):
            calls.append(args[:3])
            missing = args[1:3] == ("image", "inspect")
            return SimpleNamespace(returncode=int(missing), stdout="{}", stderr="")

        command.run = run
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            command.inventory(command.SITES)
        self.assertIn("Downloading registry.example/mirsox\n", output.getvalue())
        self.assertEqual([call[1] for call in calls], ["image", "pull", "run"])
        (host.root / "release.json").unlink()
        with self.assertRaisesRegex(command.Problem, "docker compose build agent"):
            command.inventory(command.SITES)

    def test_versions_in_order(self):
        order = self.installed().command.order
        names = ["0.2.0-rc", "0.2.0-rc.2", "0.2.0-rc.10", "0.2.0", "0.2.1"]
        names += ["0.10.0-rc.1", "0.10.0", "1.0.0"]
        mixed = [names[i] for i in (3, 1, 7, 5, 0, 4, 2, 6)]
        self.assertEqual(sorted(mixed, key=order), names)


class ProductionSafety(unittest.TestCase):
    def setUp(self):
        self.root = Host(self).root
        self.command = load(self.root)

    def test_private_files_checked_before_opening_lock(self):
        runtime = self.command.RUNTIME
        runtime.chmod(0o755)
        with self.assertRaisesRegex(self.command.Problem, "chmod 700"):
            self.command.private_files(self.root)
        runtime.chmod(0o700)
        self.command.ENV.write_text("A=1")
        self.command.ENV.chmod(0o644)
        with self.assertRaisesRegex(self.command.Problem, "chmod 600"):
            self.command.private_files(self.root)
        self.command.ENV.chmod(0o600)
        self.command.private_files(self.root)
        (runtime / "lock").symlink_to(self.root / "absent")
        with self.assertRaisesRegex(self.command.Problem, "symlink"):
            self.command.private_files(self.root)

    def test_demo_refuses_link_before_creating_credentials(self):
        setup = self.root / "demo/init.sh"
        setup.parent.mkdir()
        shutil.copy(SOURCE.parent / "demo/init.sh", setup)
        runtime = self.command.RUNTIME
        (runtime / "certs/shop.key").symlink_to(self.root / "absent")
        result = subprocess.run(
            ["sh", setup], check=False, capture_output=True, text=True
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("symbolic link", result.stderr)
        self.assertFalse((runtime / "db_password").exists())

    def test_a_loose_mode_never_stops_a_renewal(self):
        (self.command.RUNTIME / "metrics").mkdir()
        self.command.ENV.write_text("A=1")
        self.command.ENV.chmod(0o644)
        self.command.RUNTIME.chmod(0o755)
        self.command.CONFIG.rename(self.root / "elsewhere")
        self.command.CONFIG.symlink_to(self.root / "elsewhere")
        with self.assertRaises(self.command.Problem):
            self.command.private_files(self.root)
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            self.command.private_files(self.root, urgent=True)
        for advice in ("chmod 600", "chmod 700", "instead of a symlink"):
            self.assertIn(advice, said.getvalue())
        (self.command.RUNTIME / "certs/shop.key").symlink_to(self.command.ENV)
        with (
            contextlib.redirect_stderr(said),
            self.assertRaisesRegex(self.command.Problem, "Remove the symlink"),
        ):
            self.command.private_files(self.root, urgent=True)

    def test_only_urgent_commands_go_on_with_a_loose_mode(self):
        self.command.ENV.write_text("A=1")
        self.command.ENV.chmod(0o644)
        for name, goes_on in (("certificate", True), ("rollback", True), ("up", False)):
            done = mock.Mock()
            chosen = SimpleNamespace(command=name, function=done)
            said = io.StringIO()
            with (
                self.subTest(name=name),
                mock.patch.object(self.command, "arguments", return_value=chosen),
                mock.patch.object(self.command.signal, "signal"),
                mock.patch("os.umask"),
                contextlib.redirect_stderr(said),
            ):
                try:
                    self.command.main()
                except SystemExit as refused:
                    said.write(str(refused))
                self.assertEqual(done.called, goes_on)
                self.assertIn("chmod 600", said.getvalue())

    def model(self):
        """The merged model and the one that MirsOx comes with."""
        names = (*self.command.SERVICES, "db", "cache", "limits")
        services = {name: {"networks": {"storage": None}} for name in names}
        services["control"] |= {
            "ports": [{"target": 8000, "host_ip": "127.0.0.1"}],
            "environment": {"WAF_SHARED_TOKENS": "0"},
        }
        services["gateway"] = {
            "networks": {"edge": None},
            "ports": [{"target": 8443}],
            "environment": {"MODSEC_RULE_ENGINE": "On"},
            "volumes": [{"type": "bind", "source": "/srv/mirsox/gateway"}],
        }
        for name in ("agent", "control", "collector"):
            services[name] |= {
                "user": "10001:10001",
                "read_only": True,
                "cap_drop": ["ALL"],
                "security_opt": ["no-new-privileges:true"],
            }
        shipped = {"services": copy.deepcopy(services)}
        self.command.effective = lambda files=None: (
            shipped if files else {"services": services}
        )
        self.command.provision = mock.Mock()
        self.command.compose = mock.Mock()
        return services, shipped["services"]

    def test_unsafe_overrides_stop_before_provisioning(self):
        services, _ = self.model()
        self.command.production_services()

        def mount(source):
            return {"volumes": [{"type": "bind", "source": source}]}

        for name, changes in (
            ("control", {"ports": [{"target": 8000}]}),
            ("control", {"ports": [{"target": 8000, "host_ip": "::"}]}),
            ("control", {"environment": {"WAF_SHARED_TOKENS": "1"}}),
            ("control", {"secrets": [{"source": "admin_token"}]}),
            ("gateway", {"environment": {"MODSEC_RULE_ENGINE": "Off"}}),
            ("agent", {"privileged": True}),
            ("agent", {"user": "0:0"}),
            ("control", {"cap_add": ["SYS_ADMIN"]}),
            ("gateway", {"cap_add": ["NET_ADMIN"]}),
            ("collector", {"read_only": False}),
            ("collector", {"network_mode": "host"}),
            ("db", {"ports": [{"target": 5432}]}),
            ("cache", {"ports": [{"target": 6379}]}),
            ("agent", {"cap_drop": []}),
            ("collector", {"security_opt": []}),
            ("control", {"security_opt": ["no-new-privileges:false"]}),
            (
                "agent",
                {"security_opt": ["no-new-privileges:true", "seccomp:unconfined"]},
            ),
            ("gateway", {"pid": "host"}),
            ("db", {"ipc": "host"}),
            ("bootstrap", {"devices": [{"source": "/dev/sda"}]}),
            ("control", mount("/var/run/docker.sock")),
            ("gateway", mount("/run/")),
            ("gateway", mount("/")),
        ):
            with (
                self.subTest(name=name, changes=changes),
                mock.patch.dict(services[name], changes),
                self.assertRaisesRegex(self.command.Problem, name),
            ):
                self.command.ground()
        self.command.provision.assert_not_called()
        for changes in (mount("/srv/geoip"), {"security_opt": ["seccomp:own.json"]}):
            with mock.patch.dict(services["gateway"], changes):
                self.command.production_services()

    def test_a_container_of_the_operator_cannot_publish_the_stores(self):
        services, _ = self.model()
        services["tunnel"] = {
            "networks": {"storage": None, "edge": None},
            "ports": [{"target": 5432}],
        }
        with self.assertRaisesRegex(self.command.Problem, "tunnel: publish its ports"):
            self.command.production_services()
        services["tunnel"]["ports"][0]["host_ip"] = "127.0.0.1"
        self.command.production_services()
        services["tunnel"] = {"networks": {"edge": None}, "ports": [{"target": 80}]}
        self.command.production_services()

    def test_files_that_ran_before_run_again_with_a_notice(self):
        services, _ = self.model()
        services["agent"]["cap_drop"] = []
        for step in (
            lambda: self.command.prepare(returning=True),
            lambda: self.command.ground(returning=True),
        ):
            said = io.StringIO()
            self.command.provision.reset_mock()
            self.command.bootstrap = mock.Mock()
            with contextlib.redirect_stderr(said):
                step()
            self.command.provision.assert_called_once_with()
            self.assertEqual(said.getvalue().count("Notice: agent: keep"), 1)
        with self.assertRaisesRegex(self.command.Problem, "agent: keep"):
            self.command.prepare()

    def test_going_back_does_not_wait_for_the_safety_of_the_files(self):
        services, _ = self.model()
        services["agent"]["cap_drop"] = []
        self.command.remember(unproven=None)
        self.command.put_back = lambda number: None
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertTrue(self.command.abandon("1"))


class Visits(unittest.TestCase):
    """What up concludes from a request through the gateway, without Docker"""

    def setUp(self):
        self.command = load(Host(self).root)
        origin = {"service": "shop-app", "port": 8000, "tls": False}
        self.site = {"site": "shop", "host": "shop.test", "origin": origin}
        (self.command.CERTS / "shop.crt").write_bytes(b"")
        self.command.gateway_port = lambda: ("127.0.0.1", 443)
        self.command.served = lambda site, port: "same"
        self.command.fingerprint = lambda cert: "same"
        self.command.application_networks = lambda: ["bridge"]
        self.command.image = lambda service: "gateway"

    def verify(self, status, returncode, answer):
        self.command.visit = lambda site, port: status
        done = SimpleNamespace(returncode=returncode, stdout=answer, stderr="")
        self.command.run = mock.Mock(return_value=done)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.command.verify([self.site])
        return output.getvalue()

    def test_an_application_that_is_down_is_not_a_bad_configuration(self):
        refused = "curl: (7) Failed to connect\n000"
        for status, returncode, answer in (
            (502, 7, refused),
            (504, 28, "curl: (28) Timed out\n000"),
            (503, 0, "503"),
        ):
            with self.subTest(status=status):
                said = self.verify(status, returncode, answer)
                self.assertIn(f"Visitors get {status} until", said)
                self.assertIn("The application at shop-app:8000", said)

    def test_a_gateway_that_cannot_reach_a_good_application_fails(self):
        for status in (502, 503, 504):
            with (
                self.subTest(status=status),
                self.assertRaisesRegex(self.command.Problem, f"got {status}"),
            ):
                self.verify(status, 0, "200")
        # A wrong name never depends on the application.
        with self.assertRaisesRegex(self.command.Problem, "got 421"):
            self.verify(421, 7, "000")
        self.command.run.assert_not_called()
        self.assertIn("answers 404", self.verify(404, 7, "000"))


class Recovering(unittest.TestCase):
    def test_the_reason_of_a_failed_backup_is_shown(self):
        command = load(Host(self).root)
        command.ready = lambda: None
        trace = "Traceback (most recent call last):\n  File x\n    code\n"
        for error, expected in (
            (f"pg_dump: no space left\n{trace}Error: exit 1", 2),
            (f"{trace}ValueError: Restore requires an empty database", 1),
            ("", 1),
        ):
            script = mock.MagicMock(returncode=1)
            script.__enter__.return_value = script
            script.communicate.return_value = ("", error)
            with (
                mock.patch.object(command.subprocess, "Popen", return_value=script),
                self.assertRaises(command.Problem) as raised,
            ):
                command.recovery("backup", "x")
            text = str(raised.exception)
            self.assertEqual(len(text.splitlines()), expected, text)
            self.assertNotIn("File x", text)


class MovingIn(unittest.TestCase):
    """init --from, with the real command and without Docker"""

    def setUp(self):
        self.former, self.host = Host(self), Host(self)
        for name, text in (
            (".runtime/db_password", "secret"),
            (".runtime/certs/shop.key", "key"),
            ("demo/sites.toml", "[[sites]] # mine"),
            (".env", "MINE=1\n"),
        ):
            path = self.former.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_text(text)
        (self.former.root / ".runtime/db_password").chmod(0o444)
        for name in ("geoip", "demo"):
            (self.host.root / name).mkdir()
        sample = "[[sites]] # sample"
        (self.host.root / "demo/sites.toml").write_text(sample)
        listed = {"demo/sites.toml": hashlib.sha256(sample.encode()).hexdigest()}
        description = {"version": "0.2.0", "files": listed}
        (self.host.root / "release.json").write_text(json.dumps(description))
        shutil.rmtree(self.host.root / "config")

    def init(self, *arguments, volume=True):
        command = self.host.process()
        command.existing = lambda project: (
            volume and project == "mirsox",
            (command.RUNTIME / "db_password").exists(),
        )
        with mock.patch("sys.argv", ["mirsox", "init", *arguments]):
            chosen = command.arguments()
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            try:
                command.init(chosen)
            except command.Problem as problem:
                return str(problem)
        return output.getvalue()

    def sites(self):
        return (self.host.root / "config/sites.toml").read_text()

    def test_a_mistake_in_an_option_can_be_corrected(self):
        source = ("--from", str(self.former.root))
        self.assertIn("Invalid Docker network", self.init(*source, "--network", "a b"))
        self.assertIn("no installation named", self.init(*source, "--project", "other"))
        self.assertIn("no installation named", self.init(*source, volume=False))
        # These would keep the accounts and protect the samples.
        self.assertIn("--from", self.init("--adopt"))
        self.assertIn("Next: ./mirsox check", self.init(*source))
        self.assertEqual(self.sites(), "[[sites]] # mine")
        self.assertIn("MINE=1", (self.host.root / ".env").read_text())
        (self.host.root / "config/sites.toml").write_text("edited")
        self.assertIn("own secrets already", self.init(*source))
        self.assertEqual(self.sites(), "edited")

    def test_other_secrets_are_never_replaced(self):
        (self.host.root / ".runtime/db_password").write_text("another")
        message = self.init("--from", str(self.former.root))
        self.assertIn("own secrets already", message)
        text = (self.host.root / ".runtime/db_password").read_text()
        self.assertEqual(text, "another")

    def test_move_keeps_settings_private_even_for_complete_installations(self):
        env = self.former.root / ".env"
        env.write_text(f"COMPOSE_FILE={self.host.command.FILES}\n")
        env.chmod(0o644)
        self.assertIn(
            "Next: ./mirsox check", self.init("--from", str(self.former.root))
        )
        self.assertEqual(self.host.command.ENV.stat().st_mode & 0o777, 0o600)
        self.assertEqual(env.stat().st_mode & 0o777, 0o644)

    def test_move_refuses_links_in_certificates(self):
        link = self.former.root / ".runtime/certs/other.key"
        link.symlink_to(self.former.root / ".env")
        self.assertIn("symlink", self.init("--from", str(self.former.root)))
        self.assertFalse(self.host.command.ENV.exists())

    def test_invalid_config_stops_before_copying_secrets(self):
        link = self.former.root / "config/sites.toml"
        link.symlink_to(self.former.root / "demo/sites.toml")
        self.assertIn("symlink", self.init("--from", str(self.former.root)))
        self.assertFalse((self.host.root / ".runtime/db_password").exists())

    def test_under_sudo_everything_belongs_to_the_owner(self):
        owned = set()

        def chown(path, *owner):
            owned.add(os.stat(path).st_ino)

        old = set(self.host.root.rglob("*"))
        with (
            mock.patch("os.geteuid", return_value=0),
            mock.patch("os.chown", side_effect=chown),
        ):
            self.init("--from", str(self.former.root))
        made = set(self.host.root.rglob("*")) - old
        self.assertIn(self.host.root / ".runtime/certs/shop.key", made)
        self.assertFalse({p for p in made if p.stat().st_ino not in owned})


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
