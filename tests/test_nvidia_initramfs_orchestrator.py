import argparse
import json
import os
import runpy
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
RUNNER = (
    ROOT
    / "editions/workstation/files/system/usr/lib/dracut/modules.d/95luminus-nvidia/nvidia-initramfs-run"
)
DIGEST = "sha256:" + "a" * 64
MANIFEST = "b" * 64


class OrchestratorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.sysroot = self.root / "sysroot"
        self.sysroot.mkdir()
        self.run_dir = self.root / "run"
        self.run_dir.mkdir()
        self.log = self.root / "calls"
        self.helpers = {}
        for name in ("probe-gate", "resolve-deployment", "verify-pair", "load-pair"):
            path = self.root / name
            path.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, pathlib, sys\n"
                "name = pathlib.Path(sys.argv[0]).name\n"
                "args = sys.argv[1:]\n"
                "with open(os.environ['CALLS'], 'a') as f: f.write(json.dumps([name, args]) + '\\n')\n"
                "code = int(os.environ.get(name.replace('-', '_').upper(), '0'))\n"
                "if name == 'resolve-deployment' and not code: print(os.environ['IMAGE'])\n"
                "if name == 'verify-pair' and not code:\n"
                " assert args[args.index('--digest') + 1] == os.environ['IMAGE']\n"
                " assert args[args.index('--kernel') + 1] == 'test-kernel'\n"
                " assert pathlib.Path(args[args.index('--store') + 1]).name == 'nvidia'\n"
                " p = pathlib.Path(args[args.index('--snapshot-dir') + 1]); p.mkdir(mode=0o700)\n"
                " (p / 'binding.json').write_text(json.dumps({'pair_manifest_sha256': os.environ['MANIFEST']}))\n"
                "if name == 'load-pair' and not code:\n"
                " assert args[args.index('--image-digest') + 1] == os.environ['IMAGE']\n"
                " assert args[args.index('--digest') + 1] == os.environ['MANIFEST']\n"
                " p = pathlib.Path(args[args.index('--handoff-dir') + 1]); (p / 'handoff.json').write_text('{}')\n"
                "if name == 'load-pair' and code == 2:\n"
                " p = pathlib.Path(args[args.index('--handoff-dir') + 1]); (p / 'partial-load-failed.json').write_text('{}')\n"
                "sys.exit(code)\n"
            )
            path.chmod(0o755)
            self.helpers[name] = path

    def enable(self):
        marker = self.sysroot / "var/lib/luminusos/nvidia/enabled"
        marker.parent.mkdir(parents=True)
        marker.touch()

    def run_runner(self, **codes):
        env = os.environ | {
            "CALLS": str(self.log),
            "IMAGE": DIGEST,
            "MANIFEST": MANIFEST,
            **{key.upper(): str(value) for key, value in codes.items()},
        }
        command = [
            str(RUNNER),
            "--sysroot",
            str(self.sysroot),
            "--run-dir",
            str(self.run_dir),
            "--keyring",
            str(self.root / "keyring"),
            "--kernel",
            "test-kernel",
        ]
        for name, path in self.helpers.items():
            command.extend((f"--{name}", str(path)))
        result = subprocess.run(
            command, env=env, capture_output=True, text=True, check=False
        )
        calls = (
            [json.loads(line) for line in self.log.read_text().splitlines()]
            if self.log.exists()
            else []
        )
        return result, calls

    def assert_released(self, calls):
        self.assertIn(["probe-gate", ["release"]], calls)

    def test_missing_opt_in(self):
        result, calls = self.run_runner()
        self.assertEqual(result.returncode, 0)
        self.assert_released(calls)
        self.assertEqual([c[0] for c in calls], ["probe-gate"])

    def test_opted_in_accepts_explicit_store_without_symlink_ancestors(self):
        runner = runpy.run_path(str(RUNNER))
        store = self.root / "separate/lib/luminusos/nvidia"
        store.mkdir(parents=True)
        (store / "enabled").touch()
        self.assertTrue(runner["opted_in"](str(store)))
        alias = self.root / "alias"
        alias.symlink_to(self.root / "separate")
        with self.assertRaises(OSError):
            runner["opted_in"](str(alias / "lib/luminusos/nvidia"))

    def test_verifier_error_is_sanitized_and_released(self):
        self.enable()
        verifier = self.helpers["verify-pair"]
        verifier.write_text(
            "#!/bin/sh\nprintf 'failure\\033[31m%0300d\\nignored\\n' 0 >&2\nexit 1\n"
        )
        result, calls = self.run_runner()
        self.assert_released(calls)
        self.assertIn("failure?[31m", result.stderr)
        self.assertNotIn("\033", result.stderr)
        self.assertNotIn("ignored", result.stderr)
        detail = result.stderr.splitlines()[-1].split(": ", 1)[1]
        self.assertEqual(len(detail), 200)

    def test_default_helper_paths(self):
        runner = runpy.run_path(str(RUNNER))
        parsed = []
        original = argparse.ArgumentParser.parse_args

        def capture(parser):
            parsed.append(original(parser, []))
            raise RuntimeError("captured")

        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(argparse.ArgumentParser, "parse_args", capture),
            self.assertRaisesRegex(RuntimeError, "captured"),
        ):
            runner["main"]()
        for name in self.helpers:
            self.assertEqual(
                getattr(parsed[0], name.replace("-", "_")),
                f"/usr/libexec/luminusos/{name}",
            )

    def test_release_failure_without_opt_in(self):
        result, calls = self.run_runner(probe_gate=1)
        self.assertEqual(result.returncode, 3)
        self.assert_released(calls)

    def test_release_failure_after_preload_failure(self):
        self.enable()
        result, calls = self.run_runner(load_pair=1, probe_gate=1)
        self.assertEqual(result.returncode, 3)
        self.assert_released(calls)

    def test_release_executable_missing(self):
        self.helpers["probe-gate"] = self.root / "missing-gate"
        result, _ = self.run_runner()
        self.assertEqual(result.returncode, 3)

    def test_release_executable_missing_after_preload_failure(self):
        self.enable()
        self.helpers["probe-gate"] = self.root / "missing-gate"
        result, calls = self.run_runner(load_pair=1)
        self.assertEqual(result.returncode, 3)
        self.assertIn("load-pair", [call[0] for call in calls])

    def test_symlink_marker_and_ancestor(self):
        for ancestor in (False, True):
            with (
                self.subTest(ancestor=ancestor),
                tempfile.TemporaryDirectory() as directory,
            ):
                self.sysroot = Path(directory) / "sysroot"
                self.sysroot.mkdir()
                self.log.unlink(missing_ok=True)
                if ancestor:
                    (self.sysroot / "var").symlink_to(
                        self.root, target_is_directory=True
                    )
                else:
                    marker = self.sysroot / "var/lib/luminusos/nvidia/enabled"
                    marker.parent.mkdir(parents=True)
                    marker.symlink_to(self.root / "target")
                result, calls = self.run_runner()
                self.assertEqual(result.returncode, 0)
                self.assert_released(calls)
                self.assertEqual([c[0] for c in calls], ["probe-gate"])

    def test_resolve_failure(self):
        self.enable()
        result, calls = self.run_runner(resolve_deployment=1)
        self.assertEqual(result.returncode, 0)
        self.assert_released(calls)
        self.assertNotIn("verify-pair", [c[0] for c in calls])

    def test_verify_failure(self):
        self.enable()
        result, calls = self.run_runner(verify_pair=1)
        self.assertEqual(result.returncode, 0)
        self.assert_released(calls)
        self.assertNotIn("load-pair", [c[0] for c in calls])

    def test_success(self):
        self.enable()
        result, calls = self.run_runner()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            [c[0] for c in calls], ["resolve-deployment", "verify-pair", "load-pair"]
        )
        self.assertTrue((self.run_dir / "handoff.json").exists())

    def test_load_failure(self):
        self.enable()
        for code in (1, 2):
            with self.subTest(code=code):
                self.log.unlink(missing_ok=True)
                result, calls = self.run_runner(load_pair=code)
                self.assertEqual(result.returncode, 0 if code == 1 else 2)
                if code == 1:
                    self.assert_released(calls)
                else:
                    self.assertNotIn("probe-gate", [c[0] for c in calls])
                    self.assertTrue(
                        (self.run_dir / "partial-load-failed.json").exists()
                    )


if __name__ == "__main__":
    unittest.main()
