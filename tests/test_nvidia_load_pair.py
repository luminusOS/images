import hashlib
import json
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import test_nvidia_initramfs_load as fixtures
import test_nvidia_initramfs_verify as verifier_fixtures

ACTIVATE = (
    Path(__file__).resolve().parents[1]
    / "editions/workstation/files/system/usr/libexec/luminusos/nvidia-handoff-activate"
)


class LoadActivationTests(unittest.TestCase):
    setUp = fixtures.LoaderTests.setUp
    write_manifest = fixtures.LoaderTests.write_manifest
    save_manifest = fixtures.LoaderTests.save_manifest
    run_loader = fixtures.LoaderTests.run_loader
    args = fixtures.LoaderTests.args

    def test_revision_is_required_and_validated(self):
        for value in (None, "620.70.06-1", "rev_620.70.06-0", "rev_../x-1"):
            with self.subTest(value=value):
                command = self.args()
                index = command.index("--revision")
                if value is None:
                    del command[index : index + 2]
                else:
                    command[index + 1] = value
                result = subprocess.run(
                    command, capture_output=True, text=True, check=False
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.handoff / "handoff.json").exists())
                self.assertFalse(self.log.exists())

    def test_binding_must_match_manifest(self):
        binding = self.snapshot / "binding.json"
        record = json.loads(binding.read_text())
        record["files"]["pair-manifest.json"] = "b" * 64
        binding.write_text(json.dumps(record))
        result = self.run_loader()
        self.assertEqual(result.returncode, 1)
        self.assertIn("invalid driver binding", result.stderr)
        self.assertFalse((self.handoff / "handoff.json").exists())

    def test_wrong_firmware_version_never_loads_modules(self):
        self.revision = "rev_625.12.34-1"
        with mock.patch.object(fixtures.early, "DRIVER", "625.12.34"):
            self.write_manifest()
        result = self.run_loader()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse(self.log.exists())
        self.assertFalse((self.handoff / "handoff.json").exists())

    def test_invalid_bindings_never_load_modules(self):
        binding = self.snapshot / "binding.json"
        original = binding.read_text()
        for field, value in (
            ("kernel", "other"),
            ("architecture", "arm64"),
            ("schema", True),
            ("schema", 1),
            ("feature", "other"),
            ("driver_version", "1.0"),
            ("revision", 2),
            ("revision", True),
            ("files", []),
            ("extra", "unexpected"),
        ):
            with self.subTest(field=field, value=value):
                record = json.loads(original)
                record[field] = value
                binding.write_text(json.dumps(record))
                result = self.run_loader()
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertFalse(self.log.exists())
                self.assertFalse((self.handoff / "handoff.json").exists())
        for raw in (
            None,
            original.replace('"45"', "NaN"),
            original[:-1] + ', "schema": 2}',
        ):
            with self.subTest(raw=raw):
                if raw is None:
                    binding.unlink()
                else:
                    binding.write_text(raw)
                result = self.run_loader()
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertFalse(self.log.exists())
                self.assertFalse((self.handoff / "handoff.json").exists())

    def activate(self, store, kernel):
        extensions = self.root / "extensions"
        extensions.mkdir(exist_ok=True)
        fake_sysext = self.root / "sysext"
        fake_sysext.write_text(
            "#!/usr/bin/python3\n"
            "import json, sys\n"
            "if sys.argv[1:] == ['status', '--json=short']:\n"
            "    print(json.dumps([{'hierarchy': '/usr', 'extensions': ['luminus-nvidia'], 'since': None}]))\n"
        )
        fake_sysext.chmod(0o755)
        result = subprocess.run(
            [
                str(ACTIVATE),
                "--handoff-dir",
                str(self.handoff),
                "--extensions-dir",
                str(extensions),
                "--store",
                str(store),
                "--booted-kernel",
                kernel,
                "--ldconfig-cmd",
                "/bin/true",
                "--sysext-cmd",
                str(fake_sysext),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "activated")
        return (extensions / "luminus-nvidia.raw").read_bytes()

    def test_loaded_handoff_activates_the_runtime_of_its_revision(self):
        store = self.root / "store"
        source = store / "test-kernel" / self.revision
        source.mkdir(parents=True)
        runtime = (self.snapshot / "runtime.raw").read_bytes()
        (source / "runtime.raw").write_bytes(runtime)

        loaded = self.run_loader()
        self.assertEqual(loaded.returncode, 0, loaded.stderr)
        record = json.loads((self.handoff / "handoff.json").read_text())
        self.assertEqual(
            record,
            {
                "revision": self.revision,
                "kernel": "test-kernel",
                "driver": "620.70.06",
                "runtime_sha256": hashlib.sha256(runtime).hexdigest(),
                "early_sha256": hashlib.sha256(
                    (self.snapshot / "early.cpio.gz").read_bytes()
                ).hexdigest(),
                "status": "loaded",
            },
        )
        self.assertEqual(self.activate(store, "test-kernel"), runtime)

    def test_signed_verified_revision_loads_and_activates(self):
        self.verify_and_activate(fixtures.early.DRIVER)

    def test_new_signed_driver_on_the_same_kernel(self):
        driver = "625.12.34"
        self.revision = f"rev_{driver}-2"
        archive = self.snapshot / "early.cpio.gz"
        archive.unlink()
        with mock.patch.object(fixtures.early, "DRIVER", driver):
            fixtures.early.build(
                self.root / "modules", self.root / "blobs", "test-kernel", archive
            )
        self.verify_and_activate(driver)
        record = json.loads((self.handoff / "handoff.json").read_text())
        self.assertEqual(record["driver"], driver)
        self.assertEqual(record["revision"], self.revision)
        for name in fixtures.early.FIRMWARE:
            self.assertEqual(
                (self.firmware / "nvidia" / driver / name).read_bytes(), name.encode()
            )

    def verify_and_activate(self, driver):
        verifier = verifier_fixtures.VerifyPairTests()
        verifier.setUp()
        try:
            verifier.kernel = "test-kernel"
            bundle, env = verifier.make_bundle()
            shutil.copyfile(self.snapshot / "early.cpio.gz", bundle / "early.cpio.gz")
            verifier.rebuild_bundle(bundle, env, driver)
            revision = verifier.store / verifier.kernel / self.revision
            revision.parent.mkdir()
            bundle.rename(revision)
            for extra in ("SHA256SUMS", "SHA256SUMS.gpg", "binding.json.gpg"):
                (revision / extra).unlink()
            verifier_fixtures.write_revision_binding(verifier, revision, env)
            certificate = self.root / "certificate.der"
            certificate.write_bytes(b"certificate")
            verified = subprocess.run(
                [
                    str(verifier_fixtures.VERIFY),
                    "--store",
                    str(verifier.store),
                    "--kernel",
                    verifier.kernel,
                    "--arch",
                    "x86_64",
                    "--keyring",
                    str(verifier.keyring),
                    "--snapshot-dir",
                    str(verifier.dest),
                    "--revision",
                    self.revision,
                    "--channel",
                    "testing",
                    "--os-version-id",
                    "45",
                    "--certificate",
                    str(certificate),
                ],
                capture_output=True,
                text=True,
                check=False,
                env=verifier_fixtures.safe_env(),
            )
            self.assertEqual(verified.returncode, 0, verified.stderr)
            self.snapshot = verifier.dest
            self.digest = hashlib.sha256(
                (self.snapshot / "pair-manifest.json").read_bytes()
            ).hexdigest()
            result = self.run_loader()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                self.activate(verifier.store, verifier.kernel),
                (revision / "runtime.raw").read_bytes(),
            )
        finally:
            verifier.doCleanups()


if __name__ == "__main__":
    unittest.main()
