import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

MODULE = (
    Path(__file__).resolve().parents[1]
    / ".github/scripts/workflow/m20_kernel_devel_rpm.py"
)
spec = importlib.util.spec_from_file_location("m20_kernel_devel_rpm", MODULE)
rpm_verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rpm_verify)

CORE = {
    "name": "kernel-core",
    "epoch": "0",
    "version": "6.12.1",
    "release": "200.fc41",
    "arch": "x86_64",
}
KERNEL = "6.12.1-200.fc41.x86_64"
TOOLS_AVAILABLE = all(
    shutil.which(name) for name in ("rpm", "rpmbuild", "gpg", "gpgconf")
)
CAN_SIGN = (
    subprocess.run(
        [sys.executable, "-c", "import rpm; assert callable(rpm.addSign)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    ).returncode
    == 0
)


def run(*args, env=None):
    return subprocess.run(args, env=env, check=True, capture_output=True).stdout


@unittest.skipUnless(TOOLS_AVAILABLE, "rpm, rpmbuild, gpg and gpgconf are required")
class RPMVerificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="m20-rpm-test-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        home = cls.root / "gnupg"
        home.mkdir(mode=0o700)
        cls.env = dict(os.environ, GNUPGHOME=str(home), LC_ALL="C")
        cls.addClassCleanup(
            lambda: subprocess.run(
                ["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        )
        for name in ("first", "second"):
            run(
                "gpg",
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--quick-generate-key",
                f"{name} <{name}@example.invalid>",
                "rsa2048",
                "sign",
                "1d",
                env=cls.env,
            )
            (cls.root / f"{name}.asc").write_bytes(
                run("gpg", "--armor", "--export", name, env=cls.env)
            )
        lines = (
            run("gpg", "--batch", "--with-colons", "--list-keys", "first", env=cls.env)
            .decode()
            .splitlines()
        )
        cls.fingerprint = next(
            line.split(":")[9] for line in lines if line.startswith("fpr:")
        )
        second_lines = (
            run("gpg", "--batch", "--with-colons", "--list-keys", "second", env=cls.env)
            .decode()
            .splitlines()
        )
        cls.second_fingerprint = next(
            line.split(":")[9] for line in second_lines if line.startswith("fpr:")
        )
        cls.unsigned = cls.build("one", signed=False)
        if CAN_SIGN:
            cls.signed = cls.build("one", signed=True)
            cls.other_bytes = cls.build("two", signed=True)

    @classmethod
    def build(cls, contents, signed):
        top = cls.root / f"build-{contents}-{signed}"
        top.mkdir()
        specfile = top / "fixture.spec"
        specfile.write_text(f"""Name: kernel-devel
Version: 6.12.1
Release: 200.fc41
Summary: fixture
License: MIT
%description
fixture
%install
mkdir -p %{{buildroot}}/usr/share
echo {contents} > %{{buildroot}}/usr/share/fixture
%files
/usr/share/fixture
""")
        run(
            "rpmbuild",
            "-bb",
            "--target",
            "x86_64",
            "--define",
            f"_topdir {top}",
            str(specfile),
            env=cls.env,
        )
        package = next((top / "RPMS").rglob("*.rpm"))
        if signed:
            run(
                sys.executable,
                "-c",
                "import rpm,sys; rpm.addMacro('_gpg_name', 'first'); assert rpm.addSign(sys.argv[1])",
                str(package),
                env=cls.env,
            )
        return package

    def verify(self, path=None, **kwargs):
        path = path or self.signed
        args = {
            "key_path": self.root / "first.asc",
            "expected_fingerprint": self.fingerprint,
            "expected_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "expected_core": CORE,
            "expected_release": KERNEL,
        }
        args.update(kwargs)
        return rpm_verify.verify_kernel_devel(path, **args)

    @unittest.skipUnless(CAN_SIGN, "Python rpm signing bindings are unavailable")
    def test_real_signed_happy_path_and_receipt_shape(self):
        result = self.verify()
        self.assertEqual(
            result,
            {
                "nevra": {**CORE, "name": "kernel-devel"},
                "sha256": hashlib.sha256(self.signed.read_bytes()).hexdigest(),
                "gpg_fingerprint": self.fingerprint,
            },
        )
        receipt_path = MODULE.with_name("m20_candidate_receipt.py")
        receipt_spec = importlib.util.spec_from_file_location(
            "m20_receipt", receipt_path
        )
        receipt = importlib.util.module_from_spec(receipt_spec)
        receipt_spec.loader.exec_module(receipt)
        document = {
            "schema": 1,
            "execution": {
                "repository_id": "123",
                "repository": "luminusOS/images",
                "workflow": ".github/workflows/build.yml",
                "revision": "a" * 40,
                "run": "456",
                "attempt": "2",
            },
            "platform": "linux/amd64",
            "manifest_digest": "sha256:" + "b" * 64,
            "kernel": {"release": KERNEL, "core": CORE},
            "kernel_devel": result,
        }
        self.assertEqual(
            receipt.require_receipt(json.dumps(document).encode(), expected=document),
            document,
        )

    def test_real_unsigned_rejected(self):
        with self.assertRaises(ValueError):
            self.verify(self.unsigned)

    @unittest.skipUnless(CAN_SIGN, "Python rpm signing bindings are unavailable")
    def test_real_wrong_key_rejected(self):
        with self.assertRaises(ValueError):
            self.verify(key_path=self.root / "second.asc")
        with self.assertRaises(ValueError):
            self.verify(
                key_path=self.root / "second.asc",
                expected_fingerprint=self.second_fingerprint,
            )

    @unittest.skipUnless(CAN_SIGN, "Python rpm signing bindings are unavailable")
    def test_real_tampered_rpm_rejected(self):
        data = bytearray(self.signed.read_bytes())
        data[-1] ^= 1
        path = self.root / "tampered.rpm"
        path.write_bytes(data)
        with self.assertRaises(ValueError):
            self.verify(path)

    @unittest.skipUnless(CAN_SIGN, "Python rpm signing bindings are unavailable")
    def test_real_same_nevra_different_bytes_rejected(self):
        with self.assertRaises(ValueError):
            self.verify(
                self.other_bytes,
                expected_sha256=hashlib.sha256(self.signed.read_bytes()).hexdigest(),
            )

    @unittest.skipUnless(CAN_SIGN, "Python rpm signing bindings are unavailable")
    def test_nevra_fields_and_kernel_release_rejected(self):
        for key, value in (
            ("name", "other"),
            ("epoch", "1"),
            ("version", "7"),
            ("release", "9"),
            ("arch", "aarch64"),
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify(expected_core={**CORE, key: value})
        with self.assertRaises(ValueError):
            self.verify(expected_release="wrong")

    def test_symlink_and_nonregular_rejected(self):
        link = self.root / "link.rpm"
        link.symlink_to(self.unsigned)
        with self.assertRaises(ValueError):
            self.verify(link)
        with self.assertRaises(ValueError):
            rpm_verify.verify_kernel_devel(
                self.root,
                key_path=self.root / "first.asc",
                expected_fingerprint=self.fingerprint,
                expected_sha256="a" * 64,
                expected_core=CORE,
                expected_release=KERNEL,
            )

    def test_mixed_public_keys_and_wrong_fingerprint_rejected(self):
        both = self.root / "both.asc"
        both.write_bytes(
            (self.root / "first.asc").read_bytes()
            + (self.root / "second.asc").read_bytes()
        )
        for args in ({"key_path": both}, {"expected_fingerprint": "A" * 40}):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.verify(self.unsigned, **args)
        empty = self.root / "empty.asc"
        empty.write_bytes(b"")
        with self.assertRaises(ValueError):
            self.verify(self.unsigned, key_path=empty)

    @unittest.skipUnless(CAN_SIGN, "Python rpm signing bindings are unavailable")
    def test_source_replaced_after_snapshot_does_not_change_verification(self):
        original = self.root / "replace.rpm"
        shutil.copyfile(self.signed, original)
        real = rpm_verify._verify_signature

        def replace(*args, **kwargs):
            shutil.copyfile(self.other_bytes, original)
            return real(*args, **kwargs)

        with patch.object(rpm_verify, "_verify_signature", side_effect=replace):
            self.assertEqual(
                self.verify(original)["sha256"],
                hashlib.sha256(self.signed.read_bytes()).hexdigest(),
            )

    @unittest.skipUnless(CAN_SIGN, "Python rpm signing bindings are unavailable")
    def test_consumer_reads_verified_snapshot_after_source_replacement(self):
        original = self.root / "consumer-source.rpm"
        shutil.copyfile(self.signed, original)
        verified_bytes = original.read_bytes()
        real = rpm_verify._verify_signature

        def replace(*args, **kwargs):
            shutil.copyfile(self.other_bytes, original)
            return real(*args, **kwargs)

        with (
            patch.object(rpm_verify, "_verify_signature", side_effect=replace),
            rpm_verify.verified_kernel_devel_rpm(
                original,
                key_path=self.root / "first.asc",
                expected_fingerprint=self.fingerprint,
                expected_sha256=hashlib.sha256(verified_bytes).hexdigest(),
                expected_core=CORE,
                expected_release=KERNEL,
            ) as (result, snapshot),
        ):
            self.assertNotEqual(original.read_bytes(), verified_bytes)
            self.assertEqual(snapshot.read_bytes(), verified_bytes)
            self.assertEqual(
                hashlib.sha256(snapshot.read_bytes()).hexdigest(), result["sha256"]
            )
            self.assertEqual(stat.S_IMODE(snapshot.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(snapshot.parent.stat().st_mode), 0o700)
        self.assertFalse(snapshot.exists())
        self.assertFalse(snapshot.parent.exists())

    def test_oversized_rpm_is_rejected_and_temp_removed(self):
        paths = []
        temporary_directory = tempfile.TemporaryDirectory

        def capture(*args, **kwargs):
            directory = temporary_directory(*args, **kwargs)
            paths.append(Path(directory.name))
            return directory

        with (
            patch.object(
                rpm_verify.tempfile, "TemporaryDirectory", side_effect=capture
            ),
            self.assertRaisesRegex(ValueError, "input too large"),
        ):
            self.verify(self.unsigned, max_rpm_bytes=self.unsigned.stat().st_size - 1)
        self.assertEqual(len(paths), 1)
        self.assertFalse(paths[0].exists())

    @unittest.skipUnless(CAN_SIGN, "Python rpm signing bindings are unavailable")
    def test_context_cleans_snapshot_when_consumer_raises(self):
        with (
            self.assertRaisesRegex(RuntimeError, "consumer failure"),
            rpm_verify.verified_kernel_devel_rpm(
                self.signed,
                key_path=self.root / "first.asc",
                expected_fingerprint=self.fingerprint,
                expected_sha256=hashlib.sha256(self.signed.read_bytes()).hexdigest(),
                expected_core=CORE,
                expected_release=KERNEL,
                max_rpm_bytes=self.signed.stat().st_size,
            ) as (_, snapshot),
        ):
            self.assertTrue(snapshot.exists())
            raise RuntimeError("consumer failure")
        self.assertFalse(snapshot.exists())
        self.assertFalse(snapshot.parent.exists())

    def test_invalid_rpm_size_limit_is_rejected(self):
        self.assertEqual(rpm_verify.DEFAULT_MAX_RPM_BYTES, 128 * 1024 * 1024)
        for value in (0, -1, True, None, 1.5):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.verify(self.unsigned, max_rpm_bytes=value)

    def test_rpm_growing_during_copy_is_rejected_and_temp_removed(self):
        source = self.root / "growing.rpm"
        source.write_bytes(b"x" * 1024)
        paths = []
        temporary_directory = tempfile.TemporaryDirectory
        fdopen = os.fdopen

        def capture(*args, **kwargs):
            directory = temporary_directory(*args, **kwargs)
            paths.append(Path(directory.name))
            return directory

        class GrowingReader:
            def __init__(self, file):
                self.file = file
                self.grown = False

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.file.close()

            def fileno(self):
                return self.file.fileno()

            def read(self, size):
                data = self.file.read(size)
                if not self.grown:
                    with source.open("ab") as output:
                        output.write(b"y")
                    self.grown = True
                return data

        def wrap(fd, mode, *args, **kwargs):
            file = fdopen(fd, mode, *args, **kwargs)
            return GrowingReader(file) if mode == "rb" else file

        with (
            patch.object(
                rpm_verify.tempfile, "TemporaryDirectory", side_effect=capture
            ),
            patch.object(rpm_verify.os, "fdopen", side_effect=wrap),
            self.assertRaisesRegex(ValueError, "input too large"),
        ):
            self.verify(source, max_rpm_bytes=1024)
        self.assertEqual(source.stat().st_size, 1025)
        self.assertEqual(len(paths), 1)
        self.assertFalse(paths[0].exists())

    def test_algorithm_policy_rejects_weak_and_absent(self):
        for signature in (
            "(none)",
            "RSA/SHA1, test",
            "DSA/SHA256, test",
            "RSA/MD5, test",
            "RSA/SHA256ish, test",
        ):
            with self.subTest(signature=signature), self.assertRaises(ValueError):
                rpm_verify._require_signature_tags(
                    signature, "(none)", "(none)", "(none)"
                )

    def test_checksig_requires_matching_successful_header_signature(self):
        tags = "RSA/SHA256, test\n(none)\n(none)\n(none)\n"
        good = "Header V4 RSA/SHA256 Signature, key ID 1234: OK\n"
        for output in (
            "Header SHA256 digest: OK\n",
            "Header V4 RSA/SHA1 Signature, key ID 1234: OK\n",
            good.replace(": OK", ": NOKEY"),
            good + "Payload SHA256 digest: BAD\n",
        ):
            with (
                self.subTest(output=output),
                patch.object(rpm_verify, "_run", side_effect=[output, tags]),
                self.assertRaises(ValueError),
            ):
                rpm_verify._verify_signature(Path("file"), Path("db"), Path("root"))

    def test_checksig_rejects_disagreement_with_signature_tag(self):
        good = "Header V4 RSA/SHA256 Signature, key ID 1234: OK\n"
        tags = "RSA/SHA512, test\n(none)\n(none)\n(none)\n"
        with (
            patch.object(rpm_verify, "_run", side_effect=[good, tags]),
            self.assertRaises(ValueError),
        ):
            rpm_verify._verify_signature(Path("file"), Path("db"), Path("root"))
