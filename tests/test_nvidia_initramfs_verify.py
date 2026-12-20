import argparse
import gzip
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import shutil
import signal
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
VERIFY = ROOT / "editions/workstation/files/system/usr/libexec/luminusos/verify-pair"
PUBLISH = ROOT / "editions/workstation/files/system/usr/libexec/luminusos/nvidia-pair"
GPG = [
    "gpg",
    "--batch",
    "--yes",
    "--no-tty",
    "--pinentry-mode",
    "loopback",
    "--passphrase",
    "",
]
GRAPHICAL_ENV = {
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "DBUS_SESSION_BUS_ADDRESS",
    "GPG_TTY",
    "PINENTRY_USER_DATA",
}


def safe_env():
    return {key: value for key, value in os.environ.items() if key not in GRAPHICAL_ENV}


class VerifyPairTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = self.root / "store"
        self.store.mkdir()
        self.digest = "sha256:" + "b" * 64
        self.kernel = "6.12.0-test"
        self.arch = "x86_64"
        self.keyring = self.root / "keyring"
        self.keyring.write_bytes(b"key")
        self.dest = self.root / "snapshot"

    def invoke(self, store=None, digest=None, kernel=None, arch=None, dest=None):
        return subprocess.run(
            [
                str(VERIFY),
                "--store",
                str(store or self.store),
                "--digest",
                digest or self.digest,
                "--kernel",
                kernel or self.kernel,
                "--arch",
                arch or self.arch,
                "--keyring",
                str(self.keyring),
                "--snapshot-dir",
                str(dest or self.dest),
            ],
            text=True,
            capture_output=True,
            check=False,
            env=safe_env(),
        )

    def test_invalid_digest_is_rejected_before_opening_store(self):
        result = self.invoke(digest="sha256:" + "B" * 64)
        self.assertEqual(result.returncode, 1)
        self.assertIn("invalid expected identity", result.stderr)

    def test_missing_store_is_reported(self):
        result = self.invoke(store=self.root / "missing")
        self.assertEqual(result.returncode, 1)
        self.assertIn("No such file", result.stderr)

    def test_existing_destination_is_not_replaced(self):
        self.dest.mkdir()
        (self.dest / "keep").write_text("preserve")
        result = self.invoke()
        self.assertEqual(result.returncode, 1)
        self.assertIn("snapshot destination already exists", result.stderr)
        self.assertEqual((self.dest / "keep").read_text(), "preserve")

    def test_directory_symlink_is_rejected(self):
        real = self.root / "real"
        real.mkdir()
        link = self.root / "link"
        link.symlink_to(real, target_is_directory=True)
        result = self.invoke(store=link)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Not a directory", result.stderr)

    def test_store_intermediate_symlink_is_rejected(self):
        bundle, _ = self.make_bundle()
        link = self.root / "alias"
        link.symlink_to(self.root, target_is_directory=True)
        result = self.invoke(store=link / "store")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Not a directory", result.stderr)
        self.assertFalse(self.dest.exists())
        self.assertTrue(bundle.exists())

    def test_verify_pair_is_executable(self):
        self.assertTrue(os.access(VERIFY, os.X_OK))

    def test_real_gpg_with_deep_snapshot_path(self):
        self.make_bundle()
        parent = self.root / ("orchestrator-" + "x" * 80)
        parent.mkdir()
        dest = parent / "snapshot"
        self.assertGreaterEqual(len(str(dest)), 75)
        result = self.invoke(dest=dest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((dest / "binding.json").is_file())

    def test_gpg_home_fallback_ignores_long_tmpdir(self):
        loader = importlib.machinery.SourceFileLoader("verify_short_home", str(VERIFY))
        module = importlib.util.module_from_spec(
            importlib.util.spec_from_loader(loader.name, loader)
        )
        loader.exec_module(module)
        original = module.tempfile.mkdtemp
        homes = []

        def create(*, prefix, dir):
            if dir == "/missing":
                raise OSError("unavailable")
            home = original(prefix=prefix, dir=dir)
            homes.append(home)
            return home

        with (
            mock.patch.object(module, "GPG_HOME_DIRS", ("/missing", "/tmp")),
            mock.patch.object(module.tempfile, "mkdtemp", side_effect=create),
            mock.patch.dict(os.environ, {"TMPDIR": "/tmp/" + "x" * 100}),
            self.assertRaisesRegex(ValueError, "keyring import failed"),
        ):
            module.verify_signatures(self.root, self.keyring)
        self.assertEqual(len(homes), 1)
        self.assertLessEqual(len(os.fsencode(homes[0])), 40)
        self.assertFalse(Path(homes[0]).exists())

    def test_gpg_home_fails_closed_without_short_candidate(self):
        loader = importlib.machinery.SourceFileLoader("verify_no_home", str(VERIFY))
        module = importlib.util.module_from_spec(
            importlib.util.spec_from_loader(loader.name, loader)
        )
        loader.exec_module(module)
        with (
            mock.patch.object(module, "GPG_HOME_DIRS", ("/missing",)),
            self.assertRaisesRegex(ValueError, "no short writable directory for GPG"),
        ):
            module.verify_signatures(self.root, self.keyring)

    def make_bundle(self, expired=False):
        home = self.root / "gnupg"
        home.mkdir(mode=0o700)
        (home / "gpg-agent.conf").write_text(
            "allow-loopback-pinentry\npinentry-program /bin/false\n"
        )
        self.addCleanup(
            subprocess.run,
            ["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            env=safe_env(),
        )
        env = {**safe_env(), "GNUPGHOME": str(home)}
        self.gpg_time = ["--faked-system-time", "20200101T000000"] if expired else []
        subprocess.run(
            [
                *GPG,
                *self.gpg_time,
                "--quick-generate-key",
                "Test <test@example.com>",
                "ed25519",
                "sign",
                "1d" if expired else "0",
            ],
            env=env,
            capture_output=True,
            check=True,
        )
        self.keyring.write_bytes(subprocess.check_output([*GPG, "--export"], env=env))
        keys = subprocess.check_output(
            [*GPG, "--with-colons", "--list-keys"], env=env, text=True
        )
        self.fingerprint = next(
            line.split(":")[9] for line in keys.splitlines() if line.startswith("fpr:")
        )
        bundle = self.store / self.digest[7:] / self.kernel
        bundle.mkdir(parents=True)
        name = b"TRAILER!!!\0"
        fields = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(name), 0]
        header = b"070701" + b"".join(f"{field:08x}".encode() for field in fields)
        (bundle / "early.cpio.gz").write_bytes(gzip.compress(header + name + b"\0" * 3))
        runtime = bytearray(1152)
        runtime[1024:1028] = bytes.fromhex("e2e1f5e0")
        (bundle / "runtime.raw").write_bytes(runtime)
        (bundle / "source-and-notices.tar.gz").write_bytes(b"source")
        self.rebuild_bundle(bundle, env)
        return bundle, env

    def rebuild_bundle(self, bundle, env, driver_version="620.70.06"):
        def record(name):
            data = (bundle / name).read_bytes()
            return {
                "filename": name,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }

        def write_json(name, data):
            (bundle / name).write_text(json.dumps(data))

        artifacts = ("early.cpio.gz", "runtime.raw", "source-and-notices.tar.gz")
        version = "45.20261125.1"
        write_json(
            "pair-manifest.json",
            {
                "schema_version": 1,
                "feature": "nvidia",
                "version": version,
                "kernel_release": self.kernel,
                "driver_version": driver_version,
                **{
                    key: record(name)
                    for key, name in zip(
                        ("early_cpio_gz", "runtime_raw", "source_and_notices_tar_gz"),
                        artifacts,
                        strict=True,
                    )
                },
            },
        )
        write_json(
            "snapshot.json",
            {
                "schema_version": 1,
                "channel": "testing-feature-staging",
                "feature": "nvidia",
                "version": version,
                "kernel_release": self.kernel,
                "driver_version": driver_version,
                "artifacts": [
                    record(name) for name in sorted((*artifacts, "pair-manifest.json"))
                ],
                "gpg_key_fingerprint": self.fingerprint,
                "repository": "luminusOS/images",
                "workflow": "test",
                "sha": "a" * 40,
                "run_id": 1,
                "run_attempt": 1,
            },
        )
        names = sorted((*artifacts, "pair-manifest.json", "snapshot.json"))
        (bundle / "SHA256SUMS").write_text(
            "".join(f"{record(name)['sha256']}  {name}\n" for name in names)
        )
        write_json(
            "binding.json",
            {
                "schema": 1,
                "image_digest": self.digest,
                "architecture": self.arch,
                "kernel": self.kernel,
                "version": version,
                "snapshot_sha256": record("snapshot.json")["sha256"],
                "pair_manifest_sha256": record("pair-manifest.json")["sha256"],
            },
        )
        for name in ("binding.json", "SHA256SUMS"):
            subprocess.run(
                [
                    *GPG,
                    *self.gpg_time,
                    "--detach-sign",
                    "--output",
                    str(bundle / f"{name}.gpg"),
                    str(bundle / name),
                ],
                env=env,
                capture_output=True,
                check=True,
            )

    def test_expired_key_is_rejected(self):
        self.make_bundle(expired=True)
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expired", result.stderr)

    def test_pinentry_attempt_fails_closed(self):
        _, env = self.make_bundle()
        result = subprocess.run(
            ["gpg-connect-agent", "GET_PASSPHRASE --data no-cache X X X", "/bye"],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertIn("ERR ", result.stdout)

    def test_signed_bundle_is_published(self):
        bundle, _ = self.make_bundle()
        binary = shutil.which("gpg")
        self.assertIsNotNone(binary)
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        wrapper = bin_dir / "gpg"
        wrapper.write_text(
            "#!/usr/bin/python3\n"
            "import os, sys\n"
            f"os.execv({binary!r}, {[binary, *GPG[1:]]!r} + sys.argv[1:])\n"
        )
        wrapper.chmod(0o700)
        publisher_env = safe_env()
        publisher_env["PATH"] = f"{bin_dir}:{publisher_env.get('PATH', os.defpath)}"
        source = self.root / "source"
        source.mkdir()
        for name in (
            "early.cpio.gz",
            "runtime.raw",
            "source-and-notices.tar.gz",
            "pair-manifest.json",
            "snapshot.json",
            "SHA256SUMS",
            "SHA256SUMS.gpg",
        ):
            shutil.copyfile(bundle / name, source / name)
        binding = self.root / "binding.json"
        shutil.copyfile(bundle / "binding.json", binding)
        shutil.copyfile(bundle / "binding.json.gpg", self.root / "binding.json.gpg")
        shutil.rmtree(bundle.parent)
        result = subprocess.run(
            [
                str(PUBLISH),
                "publish",
                "--source",
                str(source),
                "--binding",
                str(binding),
                "--binding-sig",
                str(binding) + ".gpg",
                "--keyring",
                str(self.keyring),
                "--store",
                str(self.store),
                "--expected-image-digest",
                self.digest,
                "--expected-architecture",
                self.arch,
                "--expected-kernel",
                self.kernel,
                "--expected-version",
                "45.20261125.1",
            ],
            text=True,
            capture_output=True,
            check=False,
            env=publisher_env,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"status": "ok"})
        self.assertEqual(self.dest.stat().st_mode & 0o777, 0o700)
        self.assertEqual(
            {p.name for p in self.dest.iterdir()}, {p.name for p in bundle.iterdir()}
        )

    def test_invalid_erofs_is_rejected_after_signing(self):
        bundle, env = self.make_bundle()
        (bundle / "runtime.raw").write_bytes(b"x" * 1152)
        self.rebuild_bundle(bundle, env)
        result = self.invoke()
        self.assertIn("invalid EROFS image", result.stderr)
        self.assertFalse(self.dest.exists())

    def test_rejects_invalid_signed_binding_schema(self):
        bundle, env = self.make_bundle()
        binding = json.loads((bundle / "binding.json").read_text())
        binding["schema"] = 2
        (bundle / "binding.json").write_text(json.dumps(binding))
        subprocess.run(
            [
                *GPG,
                "--detach-sign",
                "--output",
                str(bundle / "binding.json.gpg"),
                str(bundle / "binding.json"),
            ],
            env=env,
            capture_output=True,
            check=True,
        )
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid binding", result.stderr)

    def test_binding_identity_mismatch(self):
        bundle, env = self.make_bundle()
        for field, value in (
            ("image_digest", "sha256:" + "a" * 64),
            ("architecture", "aarch64"),
            ("kernel", "other"),
        ):
            with self.subTest(field=field):
                binding = json.loads((bundle / "binding.json").read_text())
                old = binding[field]
                binding[field] = value
                (bundle / "binding.json").write_text(json.dumps(binding))
                subprocess.run(
                    [
                        *GPG,
                        "--detach-sign",
                        "--output",
                        str(bundle / "binding.json.gpg"),
                        str(bundle / "binding.json"),
                    ],
                    env=env,
                    capture_output=True,
                    check=True,
                )
                result = self.invoke()
                self.assertIn("binding identity mismatch", result.stderr)
                binding[field] = old
                (bundle / "binding.json").write_text(json.dumps(binding))

    def test_tampered_artifacts_are_rejected(self):
        bundle, _ = self.make_bundle()
        for name in (
            "runtime.raw",
            "early.cpio.gz",
            "snapshot.json",
            "binding.json.gpg",
            "SHA256SUMS.gpg",
        ):
            with self.subTest(name=name):
                path = bundle / name
                original = path.read_bytes()
                path.write_bytes(original + b"x")
                result = self.invoke()
                self.assertNotEqual(result.returncode, 0, name)
                path.write_bytes(original)

    def test_nonregular_and_extra_files_are_rejected(self):
        bundle, _ = self.make_bundle()
        path = bundle / "runtime.raw"
        backup = self.root / "backup"
        shutil.move(path, backup)
        for kind in ("symlink", "fifo", "hardlink"):
            with self.subTest(kind=kind):
                if kind == "symlink":
                    path.symlink_to(backup)
                elif kind == "fifo":
                    os.mkfifo(path)
                else:
                    os.link(backup, path)
                result = self.invoke()
                self.assertNotEqual(result.returncode, 0)
                path.unlink()
        shutil.move(backup, path)
        (bundle / "extra").write_text("extra")
        self.assertIn("unexpected pair contents", self.invoke().stderr)

    def test_publication_failures_restore_process_state(self):
        self.make_bundle()
        loader = importlib.machinery.SourceFileLoader("verify_pair_test", str(VERIFY))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        args = argparse.Namespace(
            store=str(self.store),
            digest=self.digest,
            kernel=self.kernel,
            arch=self.arch,
            keyring=str(self.keyring),
            snapshot_dir=str(self.dest),
            revision=None,
        )
        original_rename = module.rename_noreplace
        original_fsync = os.fsync
        original_open = os.open
        original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        original_handler = signal.getsignal(signal.SIGTERM)
        for scenario in (
            "before",
            "after",
            "fsync",
            "race",
            "cleanup_os",
            "cleanup_runtime",
            "fsync_cleanup_os",
            "fsync_cleanup_runtime",
        ):
            with self.subTest(scenario=scenario):
                opened = []
                published = False
                failed_fsync = False

                def track_open(*args, opened=opened, **kwargs):
                    fd = original_open(*args, **kwargs)
                    opened.append(fd)
                    return fd

                def rename(*args, scenario=scenario):
                    nonlocal published
                    if scenario == "race":
                        self.dest.mkdir()
                    original_rename(*args)
                    published = True
                    if scenario == "after":
                        os.kill(os.getpid(), signal.SIGTERM)

                def fsync(fd, scenario=scenario):
                    nonlocal failed_fsync
                    if scenario == "before" and stat.S_ISDIR(os.fstat(fd).st_mode):
                        os.kill(os.getpid(), signal.SIGTERM)
                    if scenario.startswith("fsync") and published and not failed_fsync:  # noqa: B023
                        failed_fsync = True
                        raise OSError("publication fsync failed")
                    original_fsync(fd)

                def cleanup(
                    path,
                    *args,
                    scenario=scenario,
                    original_rmtree=shutil.rmtree,
                    **kwargs,
                ):
                    if "cleanup_" in scenario:
                        error = OSError if scenario.endswith("_os") else RuntimeError
                        raise error("cleanup failed")
                    return original_rmtree(path, *args, **kwargs)

                def validation(*args, scenario=scenario):
                    if scenario.startswith("cleanup_"):
                        raise ValueError("primary validation error")

                with (
                    mock.patch.object(
                        module, "verify_signatures", return_value=("", "")
                    ),
                    mock.patch.object(module, "validate", side_effect=validation),
                    mock.patch.object(module, "rename_noreplace", side_effect=rename),
                    mock.patch.object(os, "fsync", side_effect=fsync),
                    mock.patch.object(os, "open", side_effect=track_open),
                    mock.patch.object(shutil, "rmtree", side_effect=cleanup),
                    self.assertRaises((OSError, RuntimeError, ValueError)) as caught,
                ):
                    module.run(args)
                if scenario.startswith("cleanup_"):
                    self.assertIn("primary validation error", str(caught.exception))
                    self.assertIn("cleanup failed", str(caught.exception))
                if scenario.startswith("fsync_cleanup_"):
                    self.assertIn("publication fsync failed", str(caught.exception))
                    self.assertIn("cleanup failed", str(caught.exception))
                if scenario == "fsync":
                    self.assertIn("publication fsync failed", str(caught.exception))
                    self.assertNotIn("rollback failed", str(caught.exception))
                self.assertEqual(signal.getsignal(signal.SIGTERM), original_handler)
                self.assertEqual(
                    signal.pthread_sigmask(signal.SIG_BLOCK, set()), original_mask
                )
                for fd in set(opened):
                    with self.assertRaises(OSError):
                        os.fstat(fd)
                if scenario == "race":
                    self.assertTrue(self.dest.is_dir())
                    self.dest.rmdir()
                else:
                    self.assertFalse(self.dest.exists())
                for stage in self.root.glob(".verify-pair-*"):
                    shutil.rmtree(stage)

    def test_sigterm_after_pending_check_rolls_back_publication(self):
        self.make_bundle()
        loader = importlib.machinery.SourceFileLoader("verify_pair_race", str(VERIFY))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        args = argparse.Namespace(
            store=str(self.store),
            digest=self.digest,
            kernel=self.kernel,
            arch=self.arch,
            keyring=str(self.keyring),
            snapshot_dir=str(self.dest),
            revision=None,
        )
        original_pending = signal.sigpending
        original_open = os.open
        original_handler = signal.getsignal(signal.SIGTERM)
        original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        opened = []
        injected = False

        def pending():
            nonlocal injected
            pending_signals = original_pending()
            if not injected:
                self.assertTrue(self.dest.is_dir())
                self.assertNotIn(signal.SIGTERM, pending_signals)
                injected = True
                os.kill(os.getpid(), signal.SIGTERM)
            return pending_signals

        def track_open(*args, **kwargs):
            fd = original_open(*args, **kwargs)
            opened.append(fd)
            return fd

        with (
            mock.patch.object(module, "verify_signatures", return_value=("", "")),
            mock.patch.object(module, "validate"),
            mock.patch.object(signal, "sigpending", side_effect=pending),
            mock.patch.object(os, "open", side_effect=track_open),
            self.assertRaisesRegex(InterruptedError, "^SIGTERM$"),
        ):
            module.run(args)
        self.assertTrue(injected)
        self.assertFalse(self.dest.exists())
        self.assertEqual(list(self.root.glob(".verify-pair-*")), [])
        for fd in set(opened):
            with self.assertRaises(OSError):
                os.fstat(fd)
        self.assertEqual(signal.getsignal(signal.SIGTERM), original_handler)
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), original_mask)

    def test_gpg_cleanup_failures_preserve_verification_error(self):
        loader = importlib.machinery.SourceFileLoader(
            "verify_pair_cleanup", str(VERIFY)
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        stage = self.root / "stage"
        stage.mkdir()
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        for error_type in (OSError, RuntimeError):
            with self.subTest(error_type=error_type):
                calls = []

                def command(command, *, calls=calls, **kwargs):
                    calls.append(command[0])
                    if command[0] == "gpg":
                        raise ValueError("primary signature error")
                    raise OSError("agent cleanup error")

                with (
                    mock.patch.object(module.subprocess, "run", side_effect=command),
                    mock.patch.object(
                        module.shutil,
                        "rmtree",
                        side_effect=error_type("home cleanup error"),
                    ),
                    self.assertRaisesRegex(
                        RuntimeError, "primary signature error"
                    ) as caught,
                ):
                    module.verify_signatures(stage, self.keyring)
                self.assertIn("agent cleanup error", str(caught.exception))
                self.assertIn("home cleanup error", str(caught.exception))
                self.assertEqual(calls, ["gpg", "gpgconf"])
                self.assertEqual(
                    signal.pthread_sigmask(signal.SIG_BLOCK, set()), previous_mask
                )
                for home in stage.iterdir():
                    shutil.rmtree(home)


class VerifyRevisionTests(unittest.TestCase):
    """The layout systemd-sysupdate downloads: one directory per revision."""

    def setUp(self):
        self.pair = VerifyPairTests()
        self.pair.setUp()
        self.addCleanup(self.pair.doCleanups)
        self.revision = make_revision(self.pair)
        self.certificate = self.pair.root / "certificate.der"

    def invoke(self, **overrides):
        values = {
            "store": self.pair.store,
            "kernel": self.pair.kernel,
            "arch": self.pair.arch,
            "keyring": self.pair.keyring,
            "snapshot-dir": self.pair.dest,
            "revision": self.revision.name,
            "channel": "testing",
            "os-version-id": "45",
            "certificate": self.certificate,
            **overrides,
        }
        command = [str(VERIFY)]
        for name, value in values.items():
            command += [f"--{name}", str(value)]
        return subprocess.run(
            command, text=True, capture_output=True, check=False, env=safe_env()
        )

    def test_signed_revision_is_accepted(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            sorted(path.name for path in self.pair.dest.iterdir()),
            sorted(path.name for path in self.revision.iterdir()),
        )

    def test_interrupted_download_temporaries_are_ignored(self):
        (self.revision / ".#sysupdateruntime.rawabc").write_text("partial")
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_incomplete_revision_is_rejected(self):
        (self.revision / "runtime.raw").unlink()
        self.assertIn("unexpected pair contents", self.invoke().stderr)

    def test_changed_file_is_rejected(self):
        (self.revision / "source-and-notices.tar.gz").write_bytes(b"other")
        self.assertIn("binding identity mismatch", self.invoke().stderr)
        self.assertFalse(self.pair.dest.exists())

    def test_unsigned_binding_change_is_rejected(self):
        binding = self.revision / "binding.json"
        binding.write_text(binding.read_text() + " ")
        self.assertIn("signature invalid", self.invoke().stderr)

    def test_identity_must_match_this_host(self):
        other = self.pair.root / "other.der"
        other.write_bytes(b"another certificate")
        for name, value in (
            ("channel", "stable"),
            ("os-version-id", "46"),
            ("arch", "aarch64"),
            ("certificate", other),
        ):
            with self.subTest(name=name):
                result = self.invoke(**{name: value})
                self.assertEqual(result.returncode, 1)
                self.assertIn("binding identity mismatch", result.stderr)

    def test_revision_must_match_its_directory(self):
        renamed = self.revision.rename(self.revision.with_name("rev_620.70.06-2"))
        result = self.invoke(revision=renamed.name)
        self.assertIn("binding identity mismatch", result.stderr)

    def test_revision_names_cannot_escape_the_store(self):
        for name in ("..", "rev_620.70.06-0", "rev_620.70.06-1/..", "current"):
            with self.subTest(name=name):
                self.assertIn(
                    "invalid expected identity", self.invoke(revision=name).stderr
                )


def make_revision(pair, name="rev_620.70.06-1", certificate=b"certificate"):
    """Turns a signed pair bundle into a signed sysupdate revision directory."""
    bundle, env = pair.make_bundle()
    (pair.root / "certificate.der").write_bytes(certificate)
    revision = pair.store / pair.kernel / name
    revision.parent.mkdir(exist_ok=True)
    bundle.rename(revision)
    bundle.parent.rmdir()
    for extra in ("SHA256SUMS", "SHA256SUMS.gpg", "binding.json.gpg"):
        (revision / extra).unlink()
    write_revision_binding(pair, revision, env, certificate)
    return revision


def write_revision_binding(pair, revision, env, certificate=b"certificate"):
    files = (
        "early.cpio.gz",
        "runtime.raw",
        "source-and-notices.tar.gz",
        "pair-manifest.json",
        "snapshot.json",
    )
    (revision / "binding.json").write_text(
        json.dumps(
            {
                "schema": 2,
                "channel": "testing",
                "feature": "nvidia",
                "driver_version": revision.name.removeprefix("rev_").rsplit("-", 1)[0],
                "revision": int(revision.name.rsplit("-", 1)[1]),
                "kernel": pair.kernel,
                "architecture": pair.arch,
                "os_version_id": "45",
                "module_signing_cert_sha256": hashlib.sha256(certificate).hexdigest(),
                "files": {
                    name: hashlib.sha256((revision / name).read_bytes()).hexdigest()
                    for name in files
                },
            }
        )
    )
    (revision / "binding.json.gpg").unlink(missing_ok=True)
    subprocess.run(
        [
            *GPG,
            "--detach-sign",
            "--output",
            str(revision / "binding.json.gpg"),
            str(revision / "binding.json"),
        ],
        env=env,
        capture_output=True,
        check=True,
    )


if __name__ == "__main__":
    unittest.main()
