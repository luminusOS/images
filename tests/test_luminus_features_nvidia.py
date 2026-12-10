import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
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
        self.module.NVIDIA_CHANNEL = str(self.root / "channel")
        self.component = self.root / "sysupdate.nvidia.component.d"
        self.module.NVIDIA_COMPONENT_DIR = str(self.component)
        self.cmdline = self.root / "cmdline"
        self.cmdline.write_text("quiet\n")
        self.module.NVIDIA_CMDLINE = str(self.cmdline)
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
        self.assertEqual(list(self.root.iterdir()), [self.cmdline])

    def test_mok_denied_fails_closed(self):
        self.module.nvidia_mok_allowed.return_value = False
        result, _, error = self.invoke("enable", "nvidia")
        self.assertNotEqual(result, 0)
        self.assertIn("mokutil", error)
        self.assertFalse((self.root / "nvidia/enabled").exists())
        self.module.nvidia_pair_valid.assert_not_called()

    def test_enable_and_disable_write_only_the_component_dropin(self):
        dropin = self.component / "50-enabled.conf"
        with mock.patch.object(self.module.subprocess, "run") as run:
            for command, value, state in (
                ("enable", "yes", True),
                ("enable", "yes", True),
                ("disable", "no", False),
                ("disable", "no", False),
            ):
                with self.subTest(command=command):
                    self.assertEqual(self.invoke(command, "nvidia")[0], 0)
                    self.assertEqual(
                        dropin.read_text(), f"[Component]\nEnabled={value}\n"
                    )
                    self.assertEqual(stat.S_IMODE(dropin.stat().st_mode), 0o644)
                    self.assertEqual(self.module.nvidia_enabled(), state)
        run.assert_not_called()
        self.assertEqual([p.name for p in self.component.iterdir()], [dropin.name])

    def test_dropin_failure_rolls_back_only_a_new_marker(self):
        self.component.write_text("not a directory")
        for was_enabled in (False, True):
            with self.subTest(was_enabled=was_enabled):
                self.module.nvidia_set_enabled(was_enabled)
                result, _, error = self.invoke("enable", "nvidia")
                self.assertNotEqual(result, 0)
                self.assertIn("opt-in failed", error)
                self.assertEqual((self.root / "nvidia/enabled").is_file(), was_enabled)

    def test_disable_dropin_failure_preserves_marker(self):
        self.module.nvidia_set_enabled(True)
        self.component.write_text("not a directory")
        self.assertNotEqual(self.invoke("disable", "nvidia")[0], 0)
        self.assertTrue((self.root / "nvidia/enabled").is_file())

    def test_list_reports_what_boot_would_select(self):
        self.module.nvidia_set_enabled(True)
        for cmdline, dropins, state in (
            ("quiet", {}, "disabled"),
            ("quiet luminusos.nvidia=1", {}, "enabled"),
            ('other="x luminusos.nvidia=1"', {}, "disabled"),
            ("luminusos.nvidia=1 luminusos.safe-mode=1", {}, "disabled"),
            ("quiet", {"50.conf": "[Component]\nEnabled=yes\n"}, "enabled"),
            ("luminusos.nvidia=1", {"50.conf": "[Component]\n"}, "disabled"),
            (
                "luminusos.nvidia=1",
                {"50.conf": "[Component]\nEnabled=no\n"},
                "disabled",
            ),
            (
                "luminusos.safe-mode=1",
                {"50.conf": "[Component]\nEnabled=yes\n"},
                "disabled",
            ),
        ):
            with self.subTest(cmdline=cmdline, dropins=dropins):
                shutil.rmtree(self.component, ignore_errors=True)
                self.component.mkdir()
                for name, text in dropins.items():
                    (self.component / name).write_text(text)
                self.cmdline.write_text(cmdline + "\n")
                self.assertIn(f"nvidia\t{state}\t", self.invoke("list")[1])

    def test_enable_fails_and_restores_when_a_later_dropin_overrides_it(self):
        self.component.mkdir()
        (self.component / "90-admin.conf").write_text("[Component]\nEnabled=no\n")
        for previous in (None, "[Component]\nEnabled=no\n"):
            with self.subTest(previous=previous):
                ours = self.component / "50-enabled.conf"
                if previous:
                    ours.write_text(previous)
                result, output, error = self.invoke("enable", "nvidia")
                self.assertNotEqual(result, 0)
                self.assertIn("overrides", error)
                self.assertNotIn("enabled;", output)
                self.assertEqual(ours.read_text() if ours.exists() else None, previous)
                self.assertFalse((self.root / "nvidia/enabled").exists())

    def test_disable_fails_when_a_later_dropin_overrides_it(self):
        self.module.nvidia_set_enabled(True)
        self.component.mkdir()
        (self.component / "90-admin.conf").write_text("[Component]\nEnabled=yes\n")
        result, output, error = self.invoke("disable", "nvidia")
        self.assertNotEqual(result, 0)
        self.assertIn("overrides", error)
        self.assertNotIn("disabled;", output)
        self.assertTrue((self.root / "nvidia/enabled").is_file())

    def test_dropin_directory_mode_ignores_umask(self):
        previous = os.umask(0o077)
        self.addCleanup(os.umask, previous)
        self.assertEqual(self.invoke("enable", "nvidia")[0], 0)
        self.assertEqual(stat.S_IMODE(self.component.stat().st_mode), 0o755)

    def test_enable_uses_real_mok_check(self):
        self.mok.stop()
        self.module.NVIDIA_PAIR = str(
            ROOT / "editions/workstation/files/system/usr/libexec/luminusos/nvidia-pair"
        )
        cert = self.root / "certificate.der"
        cert.write_bytes(b"certificate")
        self.module.NVIDIA_CERT = str(cert)
        mokutil = self.root / "mokutil"
        for state, key, exit_code, allowed in (
            ("SecureBoot disabled\\n", "", 0, True),
            ("SecureBoot disabled\\nPlatform is in Setup Mode\\n", "", 0, True),
            ("SecureBoot enabled\\n", "is not enrolled", 0, False),
            ("SecureBoot enabled\\n", "is already enrolled", 0, True),
            ("SecureBoot disabled\\nSecureBoot enabled (enforced)\\n", "", 0, False),
            ("SecureBoot disabled\\nSecureBoot disabled\\n", "", 0, False),
            ("SecureBoot disabled\\nunexpected line\\n", "", 0, False),
            ("", "", 0, False),
            ("SecureBoot disabled\\n", "", 1, False),
        ):
            with self.subTest(state=state, key=key, exit_code=exit_code):
                mokutil.write_text(
                    "#!/bin/sh\n"
                    f'if [ "$1" = "--sb-state" ]; then printf "{state}"; '
                    f"exit {exit_code}; "
                    f'else printf "{key}\\n"; fi\n'
                )
                mokutil.chmod(0o755)
                with mock.patch.dict(
                    os.environ, {"PATH": f"{self.root}:{os.environ['PATH']}"}
                ):
                    result, _, _ = self.invoke("enable", "nvidia")
                marker = self.root / "nvidia/enabled"
                self.assertEqual(result == 0, allowed)
                self.assertEqual(marker.exists(), allowed)
                if marker.exists():
                    marker.unlink()
        self.mok.start()

    def test_missing_or_invalid_pair_fails_closed(self):
        self.module.nvidia_pair_valid.return_value = False
        result, _, _ = self.invoke("enable", "nvidia")
        self.assertNotEqual(result, 0)
        self.assertFalse((self.root / "nvidia/enabled").exists())

    def test_testing_download_publishes_before_enabling(self):
        self.module.nvidia_pair_valid.side_effect = [False, True]
        digest = "sha256:" + "a" * 64
        self.module.bootc_status = lambda **kwargs: {
            "status": {
                "booted": {
                    "image": {
                        "image": {"image": "ghcr.io/luminusos/workstation:testing-45"}
                    }
                }
            }
        }
        self.module.KEYRING = str(self.root / "keyring")
        Path(self.module.NVIDIA_CHANNEL).write_text("testing\n")
        Path(self.module.KEYRING).write_bytes(b"key")
        calls = []

        def run(args, **kwargs):
            calls.append(args)
            if args[0] == "curl":
                dest = Path(args[args.index("--output") + 1])
                self.assertEqual(stat.S_IMODE(dest.parent.stat().st_mode), 0o700)
                dest.write_bytes(b"data")
            return mock.Mock(returncode=0)

        with mock.patch.object(self.module.subprocess, "run", side_effect=run):
            self.assertEqual(self.invoke("enable", "nvidia")[0], 0)
        downloads = [args for args in calls if args[0] == "curl"]
        self.assertEqual(len(downloads), 9)
        self.assertEqual(
            {args[-1].rsplit("/", 1)[-1] for args in downloads},
            set(self.module.NVIDIA_DOWNLOAD_LIMITS),
        )
        self.assertTrue(
            all(
                args[args.index("--proto") + 1] == "=https"
                and args[args.index("--proto-redir") + 1] == "=https"
                for args in downloads
            )
        )
        self.assertTrue(
            all("/testing/nvidia/45.123456789abc/" in args[-1] for args in downloads)
        )
        self.assertTrue(all(f"/{digest[7:]}/" in args[-1] for args in downloads))
        publish = next(args for args in calls if "publish" in args)
        self.assertEqual(publish[publish.index("--expected-image-digest") + 1], digest)
        self.assertEqual(publish[publish.index("--keyring") + 1], self.module.KEYRING)
        self.assertEqual(
            publish[publish.index("--expected-version") + 1], "45.123456789abc"
        )
        self.assertEqual(
            publish[publish.index("--expected-kernel") + 1],
            self.module.os.uname().release,
        )
        self.assertEqual(
            publish[publish.index("--expected-architecture") + 1],
            self.module.os.uname().machine,
        )
        self.assertFalse(Path(publish[publish.index("--binding") + 1]).exists())

    def test_download_failures_do_not_enable_or_publish(self):
        self.module.nvidia_pair_valid.return_value = False
        Path(self.module.NVIDIA_CHANNEL).write_text("testing\n")
        self.module.KEYRING = str(self.root / "keyring")
        Path(self.module.KEYRING).write_bytes(b"key")
        for failure in ("404", "oversize", "signature", "http", "traversal", "stable"):
            with self.subTest(failure=failure):
                self.module.config = lambda failure=failure: {
                    "base_url": {
                        "http": "http://example.org/sysext",
                        "traversal": "https://example.org/../sysext",
                    }.get(failure, "https://example.org/sysext")
                }
                Path(self.module.NVIDIA_CHANNEL).write_text(
                    "stable\n" if failure == "stable" else "testing\n"
                )
                calls = []
                paths = []

                def run(args, failure=failure, calls=calls, paths=paths, **kwargs):
                    calls.append(args)
                    if args[0] == "curl":
                        dest = Path(args[args.index("--output") + 1])
                        paths.append(dest)
                        if failure == "404":
                            raise subprocess.CalledProcessError(22, args)
                        dest.write_bytes(b"data")
                        if failure == "oversize":
                            with dest.open("wb") as f:
                                f.truncate(
                                    int(args[args.index("--max-filesize") + 1]) + 1
                                )
                    elif failure == "signature":
                        raise subprocess.CalledProcessError(1, args)
                    return mock.Mock(returncode=0)

                with mock.patch.object(self.module.subprocess, "run", side_effect=run):
                    self.assertNotEqual(self.invoke("enable", "nvidia")[0], 0)
                self.assertFalse((self.root / "nvidia/enabled").exists())
                self.assertTrue(all(not path.exists() for path in paths))
                if failure != "signature":
                    self.assertFalse(any("publish" in args for args in calls))
                if failure in ("http", "traversal", "stable"):
                    self.assertEqual(calls, [])

    def test_existing_verified_pair_never_downloads(self):
        with mock.patch.object(self.module, "nvidia_download_pair") as download:
            self.assertEqual(self.invoke("enable", "nvidia")[0], 0)
        download.assert_not_called()

    def test_testing_keyring_is_isolated_from_stable(self):
        containerfile = (ROOT / "editions/workstation/Containerfile").read_text()
        workflows = (ROOT / ".github/workflows/containers.yml").read_text()
        self.assertIn("stable:0) ;;", containerfile)
        self.assertIn("testing:0|testing:1)", containerfile)
        self.assertIn("*) exit 1", containerfile)
        self.assertIn("image_channel=${{ inputs.channel }}", workflows)
        output = subprocess.run(
            [
                "gpg",
                "--batch",
                "--no-options",
                "--show-keys",
                "--with-colons",
                str(ROOT / "editions/workstation/sysext/testing-feature-staging.pgp"),
            ],
            check=True,
            capture_output=True,
            text=True,
            env={**os.environ, "GNUPGHOME": str(self.root)},
        ).stdout
        self.assertIn("6A85F04EFDC37CE6D1D40A7173F13761EDA03EE1", output)

    def test_download_real_signed_bundle_and_reject_bad_signature(self):
        fixture = pair_fixture.VerifyPairTests(
            methodName="test_signed_bundle_is_published"
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        bundle, _ = fixture.make_bundle()
        self.valid.stop()
        self.module.NVIDIA_STORE = str(self.root / "new-store")
        self.module.NVIDIA_PAIR = str(
            ROOT / "editions/workstation/files/system/usr/libexec/luminusos/nvidia-pair"
        )
        self.module.NVIDIA_VERIFY = str(pair_fixture.VERIFY)
        self.module.KEYRING = str(fixture.keyring)
        Path(self.module.NVIDIA_CHANNEL).write_text("testing\n")
        self.module.target_identity = lambda status, which: {
            "digest": fixture.digest,
            "version": "45.20261125.1",
        }
        self.module.os_release_image_version = lambda: "45.20261125.1"
        real_run = subprocess.run

        def run(args, **kwargs):
            if args[0] == "curl":
                shutil.copyfile(
                    bundle / args[-1].rsplit("/", 1)[-1],
                    args[args.index("--output") + 1],
                )
                return mock.Mock(returncode=0)
            return real_run(args, **kwargs)

        with (
            mock.patch.object(self.module.subprocess, "run", side_effect=run),
            mock.patch.object(
                self.module.os,
                "uname",
                return_value=mock.Mock(release=fixture.kernel, machine=fixture.arch),
            ),
        ):
            signature = bundle / "binding.json.gpg"
            original = signature.read_bytes()
            signature.write_bytes(b"invalid")
            self.assertNotEqual(self.invoke("enable", "nvidia")[0], 0)
            self.assertFalse(Path(self.module.NVIDIA_STORE).exists())
            signature.write_bytes(original)
            wrong_digest = "sha256:" + "c" * 64
            self.module.target_identity = lambda status, which: {
                "digest": wrong_digest,
                "version": "45.20261125.1",
            }
            self.assertNotEqual(self.invoke("enable", "nvidia")[0], 0)
            self.assertFalse(Path(self.module.NVIDIA_STORE).exists())
            self.module.target_identity = lambda status, which: {
                "digest": fixture.digest,
                "version": "45.20261125.1",
            }
            self.assertEqual(self.invoke("enable", "nvidia")[0], 0)
            (Path(self.module.NVIDIA_STORE) / "enabled").unlink()
            installed = (
                Path(self.module.NVIDIA_STORE) / fixture.digest[7:] / fixture.kernel
            )
            (installed / "runtime.raw").write_bytes(b"tampered")
            store = Path(self.module.NVIDIA_STORE)

            def tree():
                return {
                    str(p.relative_to(store)): p.read_bytes() if p.is_file() else None
                    for p in store.rglob("*")
                }

            before = tree()
            signature.write_bytes(b"invalid")
            self.assertNotEqual(self.invoke("enable", "nvidia")[0], 0)
            self.assertEqual(before, tree())
            signature.write_bytes(original)
            self.module.target_identity = lambda status, which: {
                "digest": wrong_digest,
                "version": "45.20261125.1",
            }
            self.assertNotEqual(self.invoke("enable", "nvidia")[0], 0)
            self.assertEqual(before, tree())
            self.module.target_identity = lambda status, which: {
                "digest": fixture.digest,
                "version": "45.20261125.1",
            }
            self.assertEqual(self.invoke("enable", "nvidia")[0], 0)
            self.assertEqual(
                (installed / "runtime.raw").read_bytes(),
                (bundle / "runtime.raw").read_bytes(),
            )
        self.valid.start()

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

    def test_symlink_ancestor_is_rejected_for_enable_and_disable(self):
        parent = self.root / "var/lib"
        parent.mkdir(parents=True)
        outside = self.root / "outside"
        (outside / "nvidia").mkdir(parents=True)
        marker = outside / "nvidia/enabled"
        marker.write_text("preserve")
        (parent / "luminusos").symlink_to(outside, target_is_directory=True)
        self.module.NVIDIA_STORE = str(parent / "luminusos/nvidia")

        for command in (("enable", "nvidia"), ("disable", "nvidia")):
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
