import configparser
import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
WORKSTATION = ROOT / "editions/workstation"
SNAPD = WORKSTATION / "snapd"
USR = SNAPD / "root/usr"
UNITS = USR / "lib/systemd/system"
RUNTIME = USR / "libexec/luminusos/snapd/reconcile.py"


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class WorkstationSnapdTests(unittest.TestCase):
    def test_only_testing_45_installs_snapd_integration(self):
        recipe = (WORKSTATION / "Containerfile").read_text()
        start = recipe.index("testing:0|testing:1)")
        block = recipe[start : recipe.index("*) exit 1", start)]
        self.assertIn('"${fedora_version}"', block)
        self.assertIn("python3 -I -B /ctx/snapd/install.py", block)
        self.assertIn("python3 -I -B /ctx/snapd/build-client.py", recipe)
        stage = recipe.split("FROM python-tools AS snap-client")[1].split("\nFROM ")[0]
        self.assertIn("--home-dir /tmp/snap-builder", stage)
        self.assertIn("--reuid=snap-builder --regid=snap-builder", stage)
        self.assertIn("--clear-groups --no-new-privs", stage)
        self.assertIn("from=snap-client", recipe)
        self.assertIn("/client/snap-client", block)
        self.assertIn("/client/snap-client.sha256", block)
        self.assertIn("systemctl enable luminusos-snapd", block)
        self.assertIn("features snapd --json=short", recipe)
        self.assertIn("test ! -e /usr/bin/snap", recipe)
        self.assertFalse(
            (WORKSTATION / "files/system/usr/lib/sysupdate.d/snapd.feature").exists()
        )

    def test_opt_in_does_not_add_a_version_to_the_nvidia_transfer_set(self):
        definitions = USR / "lib/sysupdate.d"
        self.assertEqual([p.name for p in definitions.iterdir()], ["snapd.feature"])
        self.assertIn("Enabled=no", (definitions / "snapd.feature").read_text())
        watch = (UNITS / "luminusos-snapd.path").read_text()
        self.assertIn("PathChanged=/etc/sysupdate.d/snapd.feature.d", watch)
        service = (UNITS / "luminusos-snapd.service").read_text()
        self.assertIn(
            "ExecStart=/usr/bin/python3 -I -B /usr/libexec/luminusos/snapd/reconcile.py",
            service,
        )
        for unit in ("snapd.service", "snapd.socket", "var-lib-snapd-snap-.mount"):
            config = (UNITS / (unit + ".d") / "50-luminusos.conf").read_text()
            self.assertIn("ConditionPathExists=/run/luminusos-snapd/allowed", config)
        self.assertIn(
            "RemoveOnStop=yes", (UNITS / "snapd.socket.d/50-luminusos.conf").read_text()
        )
        self.assertIn(
            "RemoveOnStop=yes",
            (
                USR / "lib/systemd/user/snapd.session-agent.socket.d/50-luminusos.conf"
            ).read_text(),
        )

    def test_snapd_waits_for_nvidia_handoff_without_requiring_it(self):
        unit = configparser.ConfigParser()
        unit.read(UNITS / "luminusos-snapd.service")
        handoff = "luminusos-nvidia-handoff.service"
        self.assertIn(handoff, unit["Unit"]["After"].split())
        for dependency in ("Wants", "Requires"):
            self.assertNotIn(handoff, unit["Unit"].get(dependency, "").split())

    def test_image_setup_leaves_user_defaults_and_existing_accounts_intact(self):
        install = load(SNAPD / "install.py")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "var/home").mkdir(parents=True)
            (root / "home").symlink_to("var/home")
            config = root / "etc/default/useradd"
            config.parent.mkdir(parents=True)
            accounts = root / "etc/passwd"
            existing = "example:x:1000:1000::/var/home/example:/bin/bash\n"
            accounts.write_text(existing)
            config.write_text("GROUP=100\nHOME=/var/home\n")
            with patch.object(install, "fetch"):
                install.install(root)
            self.assertEqual(config.read_text(), "GROUP=100\nHOME=/var/home\n")
            self.assertEqual(accounts.read_text(), existing)
            self.assertEqual(os.readlink(root / "home"), "var/home")
        self.assertFalse((SNAPD / "root/etc/default/useradd").exists())

    def test_installer_pins_only_the_producer_and_collector(self):
        install = load(SNAPD / "install.py")
        self.assertEqual(
            {Path(f).name for f in install.SOURCES},
            {"producer.py", "image.py", "release.py", "cli.py", "measure.py"},
        )
        for name, digest in install.SOURCES.items():
            self.assertRegex(digest, "^[a-f0-9]{64}$")
            self.assertIn(name.split("/")[0], ("extensions", "tests"))
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "producer.py"
            with (
                patch.object(install, "download", lambda url: b"corrupt"),
                self.assertRaises(ValueError),
            ):
                install.fetch("producer.py", "a" * 64, out)
            self.assertFalse(out.exists())

    def test_client_build_rejects_an_unexpected_archive_before_extraction(self):
        builder = load(SNAPD / "build-client.py")
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "source.tar.xz"
            archive.write_bytes(b"wrong source")
            with self.assertRaisesRegex(ValueError, "digest"):
                builder.extract(archive, Path(directory))

    def test_client_rejects_module_changes_before_compiling(self):
        builder = load(SNAPD / "build-client.py")
        for name in ("go.mod", "go.sum"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                source = Path(directory)
                for filename in ("go.mod", "go.sum"):
                    (source / filename).write_text("reviewed\n")

                def run(command, *, target=source / name, **kwargs):
                    if command[:3] == ["go", "mod", "vendor"]:
                        target.write_text("changed\n")
                    self.assertNotIn(command[:2], (["go", "test"], ["go", "build"]))

                with (
                    patch.object(builder, "extract", return_value=source),
                    patch.object(subprocess, "run", side_effect=run),
                    self.assertRaisesRegex(ValueError, "module"),
                ):
                    builder.build(source / "source.tar.xz", source)

    def test_client_refreshes_vendor_before_offline_tests_and_build(self):
        builder = load(SNAPD / "build-client.py")
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)
            for filename in ("go.mod", "go.sum"):
                (source / filename).write_text("reviewed\n")
            commands = []

            def run(command, *, cwd, check, env=None):
                self.assertTrue(check)
                self.assertEqual(cwd, source)
                if command[0] == "git":
                    self.assertEqual(command[1], "apply")
                    commands.append(command[1])
                    self.assertIn(SNAPD / "var-home.patch", command)
                    self.assertIn(SNAPD / "client-dependencies.patch", command)
                    return
                commands.append(command[1])
                if command[1:3] == ["mod", "vendor"]:
                    self.assertEqual(env["GOPROXY"], "https://proxy.golang.org")
                    self.assertEqual(env["GOSUMDB"], "sum.golang.org")
                    return
                self.assertEqual(env["GOPROXY"], "off")
                self.assertIn("-mod=vendor", env["GOFLAGS"])
                if command[1] == "test":
                    for package in (
                        "./snap/snapenv",
                        "./asserts",
                        "./asserts/assertstest",
                    ):
                        self.assertIn(package, command)
                if command[1] == "build":
                    (source / "snap-client").write_bytes(b"client")

            with (
                patch.object(builder, "extract", return_value=source),
                patch.object(subprocess, "run", side_effect=run),
            ):
                builder.build(source / "source.tar.xz", source)
            self.assertEqual(commands, ["apply", "mod", "test", "build"])
            self.assertEqual((source / "snap-client").stat().st_mode & 0o777, 0o644)


@dataclass(frozen=True)
class Entry:
    path: str
    content: bytes
    kind: str = "file"
    mode: int = stat.S_IFREG | 0o755
    user: str = "root"
    group: str = "root"
    target: str = ""


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.client = load(RUNTIME.with_name("client.py"))
        self.client.LAUNCHER_SHA256 = hashlib.sha256(b"fedora").hexdigest()
        self.launcher = Entry("/usr/bin/snap", b"fedora")

    def test_only_client_contents_change(self):
        confine = Entry("/usr/libexec/snapd/snap-confine", b"helper")
        daemon = Entry("/usr/libexec/snapd/snapd", b"daemon")
        entries = [daemon, self.launcher, confine]
        self.assertEqual(
            self.client.replace_launcher(entries, b"patched"),
            [daemon, Entry("/usr/bin/snap", b"patched"), confine],
        )

    def test_drop_only_the_fedora_launchers_build_id(self):
        alias = Entry(
            "/usr/lib/.build-id/e2/0806b53a19e6d33969798f2ef135afbf1443b6",
            b"",
            kind="symlink",
            target="../../../../usr/bin/snap",
        )
        other = Entry(
            "/usr/lib/.build-id/61/other",
            b"",
            kind="symlink",
            target="../../../../usr/libexec/snapd/snapd",
        )
        self.assertEqual(
            self.client.replace_launcher([alias, self.launcher, other], b"patched"),
            [Entry("/usr/bin/snap", b"patched"), other],
        )

    def test_refuse_missing_ambiguous_or_changed_launcher(self):
        for entries in (
            [],
            [self.launcher, self.launcher],
            [Entry("/usr/bin/snap", b"other")],
            [Entry("/usr/bin/snap", b"fedora", kind="symlink")],
            [Entry("/usr/bin/snap", b"fedora", mode=stat.S_IFREG | 0o4755)],
        ):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                self.client.replace_launcher(entries, b"patched")

    def test_bad_client_digest_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "digest"):
            self.client.check_client(b"changed", b"0" * 64)

    def test_producer_receives_the_workstation_backend(self):
        daemon = Entry("/usr/libexec/snapd/snapd", b"daemon")
        confine = Entry("/usr/libexec/snapd/snap-confine", b"helper")
        packages = {b"snapd": [self.launcher, daemon], b"snap-confine": [confine]}
        inputs = {
            "snap-client": b"patched",
            "snap-client.sha256": hashlib.sha256(b"patched").hexdigest().encode(),
        }

        class FedoraRPM:
            def payload(self, rpm):
                return packages[rpm]

        producer = SimpleNamespace(
            SystemRpmBackend=FedoraRPM,
            DAEMON="usr/libexec/snapd/snapd",
            image=SimpleNamespace(MAX_FILE_SIZE=100),
            read_regular=lambda path, limit: inputs[path.name][:limit],
            Services=SimpleNamespace,
            main=lambda *, services: services.rpm,
        )
        with patch.dict(sys.modules, producer=producer), patch("sys.path", sys.path[:]):
            backend = self.client.main()
            self.assertEqual(backend.payload(b"snap-confine"), [confine])
            self.assertEqual(
                backend.payload(b"snapd"), [Entry("/usr/bin/snap", b"patched"), daemon]
            )
            inputs["snap-client"] = b"tampered"
            with self.assertRaisesRegex(ValueError, "digest"):
                backend.payload(b"snapd")


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.snap = load(RUNTIME)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for name in ("RUN", "STATE", "CACHE", "PUBLIC"):
            path = self.root / name
            path.mkdir()
            setattr(self.snap, name, path)

    def test_only_explicit_enabled_boolean_authorizes_activation(self):
        for state in (
            {"id": "snapd", "enabled": "true"},
            {"id": "other", "enabled": True},
            {},
            None,
        ):
            with (
                self.subTest(state=state),
                patch.object(self.snap, "run", return_value=json.dumps(state)),
                self.assertRaises(ValueError),
            ):
                self.snap.enabled()
        for value in (True, False):
            with patch.object(
                self.snap,
                "run",
                return_value=json.dumps({"id": "snapd", "enabled": value}),
            ):
                self.assertIs(self.snap.enabled(), value)

    def test_disabled_without_owned_state_never_downloads_or_changes_policy(self):
        with (
            patch.object(self.snap, "enabled", return_value=False),
            patch.object(self.snap, "run") as run,
        ):
            self.snap.reconcile()
        run.assert_not_called()

    def test_offline_cache_must_be_regular_and_match_the_digest(self):
        data = b"signed RPM"
        wanted = hashlib.sha256(data).hexdigest()
        cache = self.snap.CACHE / "test.rpm"
        cache.write_bytes(data)
        with patch.object(self.snap, "run") as run:
            self.assertEqual(self.snap.package(cache.name, wanted), cache)
        run.assert_not_called()
        other = self.root / "original"
        cache.rename(other)
        cache.symlink_to(other)
        with self.assertRaises(ValueError):
            self.snap.package(cache.name, wanted)
        self.assertEqual(other.read_bytes(), data)

    def test_bad_download_never_replaces_cached_bytes(self):
        cache = self.snap.CACHE / "test.rpm"
        cache.write_bytes(b"bad")

        def corrupt(*args, **kwargs):
            Path(args[args.index("--output") + 1]).write_bytes(b"bad")

        with (
            patch.object(self.snap, "run", side_effect=corrupt),
            self.assertRaises(ValueError),
        ):
            self.snap.package(cache.name, "0" * 64)
        self.assertEqual(cache.read_bytes(), b"bad")
        self.assertEqual(list(self.snap.CACHE.iterdir()), [cache])

    def test_conflicting_extension_cannot_be_overwritten_or_removed(self):
        foreign = self.snap.PUBLIC / self.snap.IMAGE
        foreign.write_bytes(b"admin")
        with self.assertRaises(ValueError):
            self.snap.check_ownership()
        with patch.object(self.snap, "enabled", return_value=False):
            self.snap.reconcile()
        self.assertEqual(foreign.read_bytes(), b"admin")

    def test_link_substitution_is_rejected_even_if_bytes_match(self):
        anchor = self.snap.RUN / self.snap.IMAGE
        anchor.write_bytes(b"managed")
        public = self.snap.PUBLIC / anchor.name
        os.link(anchor, public)
        self.snap.check_ownership()
        public.unlink()
        public.symlink_to(anchor)
        with self.assertRaises(ValueError):
            self.snap.check_ownership()

    def test_unknown_policy_takes_precedence_over_activation(self):
        with (
            patch.object(self.snap, "run", return_value="400 snappy pp") as run,
            self.assertRaises(ValueError),
        ):
            self.snap.install_policy(self.root / "snappy.pp.bz2")
        self.assertEqual(run.call_count, 1)
        self.assertFalse((self.snap.STATE / "policy").exists())

    def test_busy_session_retains_policy_and_image(self):
        anchor = self.snap.RUN / self.snap.IMAGE
        anchor.write_bytes(b"managed")
        os.link(anchor, self.snap.PUBLIC / anchor.name)
        (self.snap.RUN / "allowed").touch()
        with (
            patch.object(self.snap, "refresh"),
            patch.object(self.snap, "stop", side_effect=RuntimeError("busy")),
            patch.object(self.snap, "remove_policy") as remove,
            self.assertRaises(RuntimeError),
        ):
            self.snap.withdraw()
        remove.assert_not_called()
        self.assertFalse((self.snap.RUN / "allowed").exists())
        self.assertTrue((self.snap.PUBLIC / anchor.name).samefile(anchor))

    def test_departed_session_does_not_block_the_next_desktop_agent(self):
        def lookup(uid):
            if uid == 60578:
                raise KeyError(uid)
            self.assertEqual(uid, 60579)
            return SimpleNamespace(pw_name="desktop")

        sessions = [
            {"uid": 60578, "state": "closing"},
            {"uid": 60579, "state": "active"},
        ]
        for state in ("inactive", "active", "deactivating"):
            with (
                self.subTest(state=state),
                patch.object(self.snap, "users", return_value=[60578, 60579]),
                patch.object(self.snap.pwd, "getpwuid", side_effect=lookup),
                patch.object(self.snap, "USER_WANT", self.root / "session.socket"),
                patch.object(self.snap, "enabled", return_value=True),
                patch.object(self.snap, "prepare_data"),
                patch.object(self.snap, "run") as run,
            ):
                run.side_effect = lambda *args, current=state: (
                    json.dumps(sessions) if args[0] == "loginctl" else current
                )
                self.snap.start()
            if state != "inactive":
                run.assert_any_call("loginctl", "list-users", "--json=short")
            manager = ("systemctl", "--user", "--machine=desktop@.host")
            run.assert_any_call(*manager, "daemon-reload")
            run.assert_any_call(*manager, "start", self.snap.USER_UNITS[0])
            self.assertTrue((self.snap.RUN / "allowed").exists())

    def test_agent_errors_are_ignored_only_after_the_manager_stops(self):
        sessions = json.dumps(
            [{"uid": 1000, "state": "active"}, {"uid": 60578, "state": "closing"}]
        )
        for state in ("active", "failed", "unknown", "inactive"):
            with (
                self.subTest(state=state),
                patch.object(self.snap, "users", return_value=[1000]),
                patch.object(self.snap, "USER_WANT", self.root / "session.socket"),
                patch.object(self.snap, "enabled", return_value=True),
                patch.object(self.snap, "prepare_data"),
                patch.object(self.snap, "run", side_effect=[None, state, sessions]),
                patch.object(
                    self.snap,
                    "user",
                    side_effect=[None, subprocess.CalledProcessError(1, "systemctl")],
                ),
            ):
                if state == "inactive":
                    self.snap.start()
                else:
                    with self.assertRaises(subprocess.CalledProcessError):
                        self.snap.start()

    def test_missing_user_requires_confirmation_that_the_manager_stopped(self):
        failure = subprocess.CalledProcessError(1, "systemctl show")
        for state, error in (
            ("active", KeyError),
            (failure, subprocess.CalledProcessError),
        ):
            with (
                self.subTest(state=state),
                patch.object(self.snap, "users", return_value=[60578]),
                patch.object(self.snap.pwd, "getpwuid", side_effect=KeyError(60578)),
                patch.object(self.snap, "USER_WANT", self.root / "session.socket"),
                patch.object(self.snap, "enabled", return_value=True),
                patch.object(self.snap, "prepare_data"),
                patch.object(self.snap, "run", side_effect=[None, state, "[]", state]),
                self.assertRaises(error),
            ):
                self.snap.start()

    def test_manager_can_stop_while_logind_lists_users(self):
        for final_state in ("inactive", "active", "failed"):
            with (
                self.subTest(final_state=final_state),
                patch.object(
                    self.snap, "run", side_effect=["deactivating", "[]", final_state]
                ),
            ):
                self.assertEqual(
                    self.snap.session_ending(60578), final_state == "inactive"
                )

    def test_rollback_discovers_units_before_stopping_each_session(self):
        reloaded = set()

        def session(uid, action, *args):
            if action == "daemon-reload":
                reloaded.add(uid)
            elif action == "stop" and uid not in reloaded:
                raise subprocess.CalledProcessError(5, ("systemctl", action, *args))
            return "inactive"

        with (
            patch.object(self.snap, "run", return_value="inactive"),
            patch.object(self.snap, "users", return_value=[0, 1000]),
            patch.object(self.snap, "user", side_effect=session) as user,
            patch.object(self.snap, "require_idle"),
            patch.object(self.snap, "mounted_snaps", return_value=[]),
            patch.object(self.snap.os.path, "lexists", return_value=False),
        ):
            self.snap.stop()
        for uid in (0, 1000):
            user.assert_any_call(uid, "stop", *self.snap.USER_UNITS)

    def test_stop_failure_does_not_claim_success(self):
        with (
            patch.object(
                self.snap,
                "run",
                side_effect=subprocess.CalledProcessError(1, "systemctl"),
            ),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            self.snap.stop()

    def test_another_module_at_the_same_priority_is_preserved(self):
        (self.snap.STATE / "policy").write_text(self.snap.POLICY)

        def pretend(*args, **kwargs):
            if args[1] == "-lfull":
                return "200 snappy pp"
            if "-E" in args:
                (Path(kwargs["cwd"]) / "snappy.pp").write_bytes(b"admin")
                return ""
            self.fail(f"unexpected command {args}")

        with (
            patch.object(self.snap, "run", side_effect=pretend),
            self.assertRaises(ValueError),
        ):
            self.snap.remove_policy()
        self.assertTrue((self.snap.STATE / "policy").exists())

    def test_a_running_snap_prevents_detach(self):
        process = self.root / "proc/102"
        process.mkdir(parents=True)
        (process / "exe").symlink_to("/var/lib/snapd/snap/example/x1/bin/application")
        with self.assertRaises(RuntimeError):
            self.snap.require_idle(process.parent)
        (process / "exe").unlink()
        (process / "exe").symlink_to("/usr/bin/true")
        self.snap.require_idle(process.parent)

    def test_selection_revoked_during_download_stops_before_policy_install(self):
        def probe(*command):
            self.assertEqual(command[3], RUNTIME.with_name("client.py"))
            if "measurement-request" in command:
                return "{}"
            if "export-policy" in command:
                return ""
            self.fail(command)

        with (
            patch.object(self.snap, "package", return_value="rpm"),
            patch.object(self.snap, "enabled", return_value=False),
            patch.object(self.snap, "run", side_effect=probe),
            patch.object(self.snap, "install_policy") as install,
            self.assertRaises(RuntimeError),
        ):
            self.snap.build(self.root)
        install.assert_not_called()

    def test_no_previous_session_or_policy_is_removed_when_activation_is_refused(self):
        with (
            patch.object(self.snap, "run", return_value="Permissive"),
            patch.object(self.snap, "build") as build,
            patch.object(self.snap, "withdraw") as remove,
            self.assertRaises(RuntimeError),
        ):
            self.snap.activate()
        build.assert_not_called()
        remove.assert_not_called()

    def test_policy_is_unloaded_only_after_refresh(self):
        anchor = self.snap.RUN / self.snap.IMAGE
        anchor.write_bytes(b"managed")
        os.link(anchor, self.snap.PUBLIC / anchor.name)
        (self.snap.RUN / "allowed").touch()
        with (
            patch.object(self.snap, "stop"),
            patch.object(
                self.snap, "refresh", side_effect=RuntimeError("refresh failed")
            ),
            patch.object(self.snap, "remove_policy") as remove,
            self.assertRaises(RuntimeError),
        ):
            self.snap.withdraw()
        remove.assert_not_called()
        self.assertTrue(anchor.exists())

    def test_recovery_after_failed_reload_reactivates_the_selected_image(self):
        anchor = self.snap.RUN / self.snap.IMAGE
        anchor.write_bytes(b"managed")
        os.link(anchor, self.snap.PUBLIC / anchor.name)
        (self.snap.RUN / "allowed").touch()
        with (
            patch.object(self.snap, "run", return_value="Enforcing"),
            patch.object(self.snap, "owned_policy", return_value=True),
            patch.object(self.snap, "ready", return_value=False),
            patch.object(
                self.snap, "withdraw", side_effect=RuntimeError("busy")
            ) as withdraw,
            self.assertRaises(RuntimeError),
        ):
            self.snap.activate()
        withdraw.assert_called_once()
