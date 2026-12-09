import hashlib
import json
import shutil
import subprocess
import unittest
from pathlib import Path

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

    def test_image_digest_is_required_and_validated(self):
        for value in (None, "a" * 64, "sha256:" + "A" * 64):
            with self.subTest(value=value):
                command = self.args()
                index = command.index("--image-digest")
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
        record["pair_manifest_sha256"] = "b" * 64
        binding.write_text(json.dumps(record))
        result = self.run_loader()
        self.assertEqual(result.returncode, 1)
        self.assertIn("invalid image binding", result.stderr)
        self.assertFalse((self.handoff / "handoff.json").exists())

    def test_dated_version_is_accepted(self):
        binding = self.snapshot / "binding.json"
        record = json.loads(binding.read_text())
        record["version"] = "45.20261125.1"
        binding.write_text(json.dumps(record))
        result = self.run_loader()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.handoff / "handoff.json").exists())

    def test_invalid_bindings_never_load_modules(self):
        binding = self.snapshot / "binding.json"
        original = binding.read_text()
        for field, value in (
            ("image_digest", "sha256:bad"),
            ("image_digest", "sha256:" + "b" * 64),
            ("kernel", "other"),
            ("architecture", "arm64"),
            ("schema", True),
            ("version", "invalid"),
            ("version", "45.latest"),
            ("snapshot_sha256", "bad"),
            ("sha256sums_sha256", "bad"),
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
            original.replace('"45.0123456789ab"', "NaN"),
            original[:-1] + ', "schema": 1}',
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

    def test_loaded_handoff_activates_booted_image_runtime(self):
        image_digest = "sha256:" + "a" * 64
        binding = self.snapshot / "binding.json"
        record = json.loads(binding.read_text())
        record["sha256sums_sha256"] = "d" * 64
        binding.write_text(json.dumps(record))
        self.assertNotEqual(image_digest[7:], self.digest)
        store = self.root / "store"
        source = store / image_digest[7:] / "test-kernel"
        source.mkdir(parents=True)
        runtime = (self.snapshot / "runtime.raw").read_bytes()
        (source / "runtime.raw").write_bytes(runtime)
        extensions = self.root / "extensions"
        extensions.mkdir()

        loaded = self.run_loader()
        self.assertEqual(loaded.returncode, 0, loaded.stderr)
        record = json.loads((self.handoff / "handoff.json").read_text())
        self.assertEqual(
            record,
            {
                "digest": image_digest,
                "kernel": "test-kernel",
                "driver": "620.70.06",
                "runtime_sha256": hashlib.sha256(runtime).hexdigest(),
                "early_sha256": hashlib.sha256(
                    (self.snapshot / "early.cpio.gz").read_bytes()
                ).hexdigest(),
                "status": "loaded",
            },
        )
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
                "--booted-digest",
                image_digest,
                "--booted-kernel",
                "test-kernel",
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
        self.assertEqual((extensions / "luminus-nvidia.raw").read_bytes(), runtime)
        self.assertEqual(json.loads(result.stdout)["status"], "activated")

    def test_signed_verified_pair_loads_and_activates(self):
        verifier = verifier_fixtures.VerifyPairTests()
        verifier.setUp()
        try:
            verifier.kernel = "test-kernel"
            verifier.digest = self.image_digest
            bundle, env = verifier.make_bundle()
            shutil.copyfile(self.snapshot / "early.cpio.gz", bundle / "early.cpio.gz")
            verifier.rebuild_bundle(bundle, env)
            result = verifier.invoke()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.snapshot = verifier.dest
            self.digest = hashlib.sha256(
                (self.snapshot / "pair-manifest.json").read_bytes()
            ).hexdigest()
            binding = self.snapshot / "binding.json"
            authenticated_binding = binding.read_text()
            tampered = json.loads(authenticated_binding)
            tampered["image_digest"] = "sha256:" + "b" * 64
            binding.write_text(json.dumps(tampered))
            result = self.run_loader()
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertFalse(self.log.exists())
            self.assertFalse((self.handoff / "handoff.json").exists())
            binding.write_text(authenticated_binding)
            extensions = self.root / "extensions"
            extensions.mkdir()
            result = self.run_loader()
            self.assertEqual(result.returncode, 0, result.stderr)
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
                    str(verifier.store),
                    "--booted-digest",
                    self.image_digest,
                    "--booted-kernel",
                    verifier.kernel,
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
            self.assertEqual(
                (extensions / "luminus-nvidia.raw").read_bytes(),
                (bundle / "runtime.raw").read_bytes(),
            )
        finally:
            verifier.doCleanups()


if __name__ == "__main__":
    unittest.main()
