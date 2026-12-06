import contextlib
import importlib.machinery
import importlib.util
import io
import json
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import test_nvidia_initramfs_verify as pair_fixture

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = ROOT / "editions/workstation/files/system/usr/libexec/luminusos/sysext"


def load():
    loader = importlib.machinery.SourceFileLoader("features_nvidia", str(PROGRAM))
    module = importlib.util.module_from_spec(
        importlib.util.spec_from_loader(loader.name, loader)
    )
    loader.exec_module(module)
    return module


class NvidiaFeaturesTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.module = load()
        self.module.NVIDIA_STORE = str(self.root / "nvidia")
        self.module.discovery = lambda: [
            {"id": "dummy", "suggested": True, "description": "Dummy"}
        ]
        self.module.read_selection = list
        self.module.MARKER = str(self.root / "activated")
        self.module.bootc_status = lambda **kwargs: {}
        self.module.target_identity = lambda status, which: {
            "digest": "sha256:" + "a" * 64,
            "version": "45.123456789abc",
        }
        self.module.os_release_image_version = lambda: "45.123456789abc"
        self.mok = mock.patch.object(
            self.module, "nvidia_mok_allowed", return_value=True
        )
        self.valid = mock.patch.object(
            self.module, "nvidia_pair_valid", return_value=True
        )
        self.mok.start()
        self.valid.start()
        self.addCleanup(self.mok.stop)
        self.addCleanup(self.valid.stop)

    def invoke(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            result = self.module.features_cli(list(args))
        return result, out.getvalue(), err.getvalue()

    def test_list_preserves_discovery_and_includes_nvidia(self):
        result, output, _ = self.invoke("list")
        self.assertEqual(result, 0)
        self.assertIn("dummy\tdisabled suggested\tDummy", output)
        self.assertIn("nvidia\tdisabled\t", output)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_mok_denied_fails_closed(self):
        self.module.nvidia_mok_allowed.return_value = False
        result, _, error = self.invoke("enable", "nvidia")
        self.assertNotEqual(result, 0)
        self.assertIn("mokutil", error)
        self.assertFalse((self.root / "nvidia/enabled").exists())
        self.module.nvidia_pair_valid.assert_not_called()

    def test_missing_or_invalid_pair_fails_closed(self):
        self.module.nvidia_pair_valid.return_value = False
        result, _, _ = self.invoke("enable", "nvidia")
        self.assertNotEqual(result, 0)
        self.assertFalse((self.root / "nvidia/enabled").exists())

    def test_enable_creates_regular_marker(self):
        result, output, _ = self.invoke("enable", "nvidia")
        marker = self.root / "nvidia/enabled"
        self.assertEqual(result, 0)
        self.assertIn("boot", output)
        self.assertTrue(marker.is_file())
        self.assertFalse(marker.is_symlink())
        self.assertEqual(stat.S_IMODE(marker.stat().st_mode), 0o644)

    def test_disable_is_idempotent_and_does_not_run_commands(self):
        marker = self.root / "nvidia/enabled"
        marker.parent.mkdir()
        marker.touch()
        with mock.patch.object(self.module.subprocess, "run") as run:
            self.assertEqual(self.invoke("disable", "nvidia")[0], 0)
            self.assertEqual(self.invoke("disable", "nvidia")[0], 0)
        self.assertFalse(marker.exists())
        run.assert_not_called()

    def test_enable_rejects_symlink_marker(self):
        marker = self.root / "nvidia/enabled"
        marker.parent.mkdir()
        target = self.root / "target"
        target.write_text("preserve")
        marker.symlink_to(target)
        self.assertNotEqual(self.invoke("enable", "nvidia")[0], 0)
        self.assertEqual(target.read_text(), "preserve")

    def test_symlink_ancestor_is_rejected_for_enable_disable_and_list(self):
        parent = self.root / "var/lib"
        parent.mkdir(parents=True)
        outside = self.root / "outside"
        (outside / "nvidia").mkdir(parents=True)
        marker = outside / "nvidia/enabled"
        marker.write_text("preserve")
        (parent / "luminusos").symlink_to(outside, target_is_directory=True)
        self.module.NVIDIA_STORE = str(parent / "luminusos/nvidia")

        for command in (("enable", "nvidia"), ("disable", "nvidia"), ("list",)):
            with self.subTest(command=command):
                result, _, _ = self.invoke(*command)
                self.assertNotEqual(result, 0)
                self.assertEqual(marker.read_text(), "preserve")

    def test_mok_json_must_be_strict_boolean(self):
        self.mok.stop()
        for value in (
            '{"allow_activation": 1}',
            '{"allow_activation": true, "allow_activation": true}',
            "garbage",
        ):
            with self.subTest(value=value):
                process = mock.Mock(returncode=0, stdout=value)
                with mock.patch.object(
                    self.module.subprocess, "run", return_value=process
                ):
                    self.assertFalse(self.module.nvidia_mok_allowed())
        self.mok.start()

    def test_real_signed_pair_is_checked_and_tampering_is_rejected(self):
        fixture = pair_fixture.VerifyPairTests(
            methodName="test_signed_bundle_is_published"
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        bundle, _ = fixture.make_bundle()
        version = json.loads((bundle / "binding.json").read_text())["version"]
        self.valid.stop()
        self.module.NVIDIA_STORE = str(fixture.store)
        self.module.NVIDIA_VERIFY = str(pair_fixture.VERIFY)
        self.module.KEYRING = str(fixture.keyring)
        self.module.target_identity = lambda status, which: {
            "digest": fixture.digest,
            "version": version,
        }
        self.module.os_release_image_version = lambda: version
        with mock.patch.object(
            self.module.os,
            "uname",
            return_value=mock.Mock(release=fixture.kernel, machine=fixture.arch),
        ):
            self.assertEqual(self.invoke("enable", "nvidia")[0], 0)
            (fixture.store / "enabled").unlink()
            (bundle / "runtime.raw").write_bytes(b"tampered")
            self.assertNotEqual(self.invoke("enable", "nvidia")[0], 0)
            self.assertFalse((fixture.store / "enabled").exists())
        self.valid.start()


if __name__ == "__main__":
    unittest.main()
