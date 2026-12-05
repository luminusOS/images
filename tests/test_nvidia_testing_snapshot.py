import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from test_nvidia_pair_manifest import KERNEL, VERSION, PairTestCase

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / ".github/scripts/workflow")
)
import nvidia_testing_snapshot as snapshot


def run_gpg(args, *, env, check=True):
    result = subprocess.run(args, env=env, capture_output=True, check=False)
    if check and result.returncode:
        raise AssertionError(
            f"{args[0]} failed: returncode={result.returncode}, "
            f"stdout={result.stdout!r}, stderr={result.stderr!r}"
        )
    return result


class SnapshotTests(PairTestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = tempfile.TemporaryDirectory()
        cls.home = Path(cls.keys.name)
        os.chmod(cls.home, 0o700)
        cls.env = dict(os.environ, GNUPGHOME=str(cls.home))
        cls.addClassCleanup(cls.keys.cleanup)
        cls.addClassCleanup(run_gpg, ["gpgconf", "--kill", "gpg-agent"], env=cls.env)
        run_gpg(
            [
                "gpg",
                "--batch",
                "--passphrase",
                "",
                "--quick-generate-key",
                "Test <test@example.invalid>",
                "ed25519",
                "sign",
                "0",
            ],
            env=cls.env,
        )
        listing = run_gpg(
            ["gpg", "--batch", "--with-colons", "--list-secret-keys"],
            env=cls.env,
        ).stdout.decode()
        cls.fingerprint = next(
            line.split(":")[9]
            for line in listing.splitlines()
            if line.startswith("fpr:")
        )
        cls.secret = run_gpg(
            ["gpg", "--batch", "--export-secret-keys", cls.fingerprint], env=cls.env
        ).stdout
        cls.public = cls.home / "public.pgp"
        cls.public.write_bytes(
            run_gpg(["gpg", "--batch", "--export", cls.fingerprint], env=cls.env).stdout
        )

    def setUp(self):
        super().setUp()
        self.manifest_path = self.bundle / "pair-manifest.json"
        self.publish()
        self.output = self.root / "snapshot"
        self.meta = {
            "repository": "org/repo",
            "workflow": "test.yml",
            "sha": "a" * 40,
            "run_id": 1,
            "run_attempt": 1,
        }

    def build_snapshot(self):
        snapshot.build_nvidia_testing_snapshot(
            self.manifest_path,
            self.bundle,
            self.output,
            signing_key=self.secret,
            expected_gpg_pubkey_path=self.public,
            expected_gpg_fingerprint=self.fingerprint,
            execution=self.meta,
        )

    def verify_snapshot(self, **kwargs):
        args = {
            "expected_gpg_pubkey_path": self.public,
            "expected_gpg_fingerprint": self.fingerprint,
            "expected_version": VERSION,
            "expected_kernel_release": KERNEL,
        }
        args.update(kwargs)
        return snapshot.verify_nvidia_testing_snapshot(self.output, **args)

    def test_roundtrip(self):
        self.build_snapshot()
        self.assertEqual(self.verify_snapshot()["feature"], "nvidia")

    def test_snapshot_metadata_is_signed(self):
        self.build_snapshot()
        sums = (self.output / "SHA256SUMS").read_text().splitlines()
        self.assertEqual(
            [line.split("  ")[1] for line in sums],
            sorted((*snapshot.NAMES, "snapshot.json")),
        )
        path = self.output / "snapshot.json"
        doc = json.loads(path.read_text())
        self.assertNotIn("sha256sums_sha256", doc)
        doc["run_attempt"] += 1
        path.write_text(json.dumps(doc))
        with self.assertRaisesRegex(ValueError, "checksums mismatch"):
            self.verify_snapshot()

    def test_rollback_sync_failure(self):
        with (
            patch.object(snapshot.early, "sync_directory", side_effect=OSError("sync")),
            self.assertRaisesRegex(OSError, "sync"),
        ):
            self.build_snapshot()
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".nvidia-*")))

    def test_rollback_sigterm_after_rename(self):
        rename = snapshot._rename_noreplace

        def interrupted(source, destination):
            self.assertFalse(list(self.root.glob(".nvidia-gpg-*")))
            self.assertFalse(list(self.root.glob(".nvidia-verify-*")))
            rename(source, destination)
            os.kill(os.getpid(), signal.SIGTERM)

        with (
            patch.object(snapshot, "_rename_noreplace", side_effect=interrupted),
            self.assertRaises(InterruptedError),
        ):
            self.build_snapshot()
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".nvidia-*")))

    def test_verifier_sigterm_in_subprocess(self):
        self.build_snapshot()
        script = r"""
import os, signal, sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
import nvidia_testing_snapshot as s
def wait(*args, **kwargs):
    print("READY", flush=True)
    signal.pause()
signal.signal(signal.SIGTERM, signal.SIG_DFL)
target = s if sys.argv[2] == "gpg" else s.shutil
name = "_gpg" if sys.argv[2] == "gpg" else "copyfileobj"
try:
    with patch.object(target, name, side_effect=wait):
        s.verify_nvidia_testing_snapshot(Path(sys.argv[3]), expected_gpg_pubkey_path=Path(sys.argv[4]), expected_gpg_fingerprint=sys.argv[5], expected_version=sys.argv[6], expected_kernel_release=sys.argv[7])
except InterruptedError:
    assert signal.getsignal(signal.SIGTERM) == signal.SIG_DFL
    assert not list(Path(sys.argv[3]).parent.glob(".nvidia-gpg-*"))
    assert not list(Path(sys.argv[3]).parent.glob(".nvidia-verify-*"))
    print("CLEAN")
    sys.exit(0)
sys.exit(9)
"""
        for phase in ("gpg", "copy"):
            with self.subTest(phase=phase):
                proc = subprocess.Popen(
                    [
                        sys.executable,
                        "-c",
                        script,
                        str(snapshot.__file__ and Path(snapshot.__file__).parent),
                        phase,
                        str(self.output),
                        str(self.public),
                        self.fingerprint,
                        VERSION,
                        KERNEL,
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    self.assertEqual(proc.stdout.readline().strip(), "READY")
                    os.kill(proc.pid, signal.SIGTERM)
                    stdout, stderr = proc.communicate(timeout=10)
                    self.assertEqual(proc.returncode, 0, stderr)
                    self.assertIn("CLEAN", stdout)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.communicate()
                    for path in self.root.glob(".nvidia-gpg-*"):
                        run_gpg(
                            ["gpgconf", "--kill", "gpg-agent"],
                            env=dict(os.environ, GNUPGHOME=str(path)),
                        )
                        shutil.rmtree(path)
                    for path in self.root.glob(".nvidia-verify-*"):
                        shutil.rmtree(path)

    def test_rejects_symlink_for_each_snapshot_file(self):
        self.build_snapshot()
        for name in sorted(snapshot.ALL_NAMES):
            with self.subTest(name=name):
                path = self.output / name
                saved = self.root / "saved"
                path.rename(saved)
                path.symlink_to(saved)
                try:
                    with self.assertRaises((ValueError, OSError)):
                        self.verify_snapshot()
                finally:
                    path.unlink()
                    saved.rename(path)

    def test_rejects_expired_signing_key(self):
        self.build_snapshot()
        with tempfile.TemporaryDirectory() as home:
            env = dict(os.environ, GNUPGHOME=home)
            fake = ["--faked-system-time", "20200101T000000"]
            try:
                run_gpg(
                    [
                        "gpg",
                        "--batch",
                        *fake,
                        "--passphrase",
                        "",
                        "--quick-generate-key",
                        "Expired <expired@example.invalid>",
                        "ed25519",
                        "sign",
                        "30d",
                    ],
                    env=env,
                )
                listing = run_gpg(
                    ["gpg", "--batch", "--with-colons", "--list-keys"],
                    env=env,
                ).stdout.decode()
                fingerprint = next(
                    line.split(":")[9]
                    for line in listing.splitlines()
                    if line.startswith("fpr:")
                )
                public = self.root / "expired.pgp"
                public.write_bytes(
                    run_gpg(["gpg", "--batch", "--export", fingerprint], env=env).stdout
                )
                signature = self.output / "SHA256SUMS.gpg"
                signature.unlink()
                run_gpg(
                    [
                        "gpg",
                        "--batch",
                        "--faked-system-time",
                        "20200102T000000",
                        "--pinentry-mode",
                        "loopback",
                        "--passphrase",
                        "",
                        "--local-user",
                        fingerprint,
                        "--output",
                        str(signature),
                        "--detach-sign",
                        str(self.output / "SHA256SUMS"),
                    ],
                    env=env,
                )
                verified = run_gpg(
                    [
                        "gpg",
                        "--batch",
                        "--status-fd",
                        "1",
                        "--verify",
                        str(signature),
                        str(self.output / "SHA256SUMS"),
                    ],
                    env=env,
                    check=False,
                )
                self.assertIn(
                    b"[GNUPG:] EXPKEYSIG ",
                    verified.stdout,
                    f"returncode={verified.returncode}, stdout={verified.stdout!r}, "
                    f"stderr={verified.stderr!r}",
                )
                with self.assertRaisesRegex(ValueError, "OpenPGP operation failed"):
                    self.verify_snapshot(
                        expected_gpg_pubkey_path=public,
                        expected_gpg_fingerprint=fingerprint,
                    )
            finally:
                run_gpg(
                    ["gpgconf", "--kill", "gpg-agent"],
                    env=env,
                )

    def test_rejects_different_public_key(self):
        self.build_snapshot()
        with tempfile.TemporaryDirectory() as home:
            env = dict(os.environ, GNUPGHOME=home)
            try:
                self._check_different_public_key(env)
            finally:
                run_gpg(["gpgconf", "--kill", "gpg-agent"], env=env)

    def _check_different_public_key(self, env):
        run_gpg(
            [
                "gpg",
                "--batch",
                "--passphrase",
                "",
                "--quick-generate-key",
                "Other <other@example.invalid>",
                "ed25519",
                "sign",
                "0",
            ],
            env=env,
        )
        other = self.root / "other.pgp"
        other.write_bytes(run_gpg(["gpg", "--batch", "--export"], env=env).stdout)
        with self.assertRaises(ValueError):
            self.verify_snapshot(expected_gpg_pubkey_path=other)

    def test_gpg_home_cleaned_on_error_and_signal(self):
        for interrupted in (False, True):

            def fail(*args, interrupted=interrupted, **kwargs):
                self.assertEqual(len(list(self.root.glob(".nvidia-gpg-*"))), 1)
                if interrupted:
                    os.kill(os.getpid(), signal.SIGTERM)
                raise ValueError("failure")

            with (
                self.subTest(interrupted=interrupted),
                patch.object(snapshot, "_gpg", side_effect=fail),
            ):
                with self.assertRaises(InterruptedError if interrupted else ValueError):
                    self.build_snapshot()
                self.assertFalse(self.output.exists())
                self.assertFalse(list(self.root.glob(".nvidia-*")))

    def test_rejects_tampering(self):
        for name in (
            "early.cpio.gz",
            "runtime.raw",
            "source-and-notices.tar.gz",
            "pair-manifest.json",
            "snapshot.json",
            "SHA256SUMS.gpg",
        ):
            with self.subTest(name=name):
                self.build_snapshot()
                path = self.output / name
                data = bytearray(path.read_bytes())
                data[len(data) // 2] ^= 1
                path.write_bytes(data)
                with self.assertRaises((ValueError, OSError)):
                    self.verify_snapshot()
                import shutil

                shutil.rmtree(self.output)

    def test_rejects_missing_extra_and_identity(self):
        self.build_snapshot()
        for args in (
            {"expected_version": "45.ffffffffffff"},
            {"expected_kernel_release": "wrong"},
            {"expected_gpg_fingerprint": "A" * 40},
        ):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.verify_snapshot(**args)
        (self.output / "extra").touch()
        with self.assertRaises(ValueError):
            self.verify_snapshot()
        (self.output / "extra").unlink()
        (self.output / "SHA256SUMS.gpg").unlink()
        with self.assertRaises((ValueError, OSError)):
            self.verify_snapshot()

    def test_cleanup_on_failure_and_sigterm(self):
        for error in (RuntimeError("failure"), InterruptedError("signal")):
            with (
                self.subTest(error=error),
                patch.object(snapshot, "_sign", side_effect=error),
            ):
                with self.assertRaises(type(error)):
                    self.build_snapshot()
                self.assertFalse(self.output.exists())
                self.assertEqual(
                    sorted(p.name for p in self.root.iterdir()), ["bundle", "inputs"]
                )

    def test_sigterm_cleanup(self):
        def terminate(*args, **kwargs):
            os.kill(os.getpid(), signal.SIGTERM)

        with (
            patch.object(snapshot, "_sign", side_effect=terminate),
            self.assertRaises(InterruptedError),
        ):
            self.build_snapshot()
        self.assertFalse(self.output.exists())
        self.assertEqual(
            sorted(p.name for p in self.root.iterdir()), ["bundle", "inputs"]
        )
