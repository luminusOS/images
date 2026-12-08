import argparse
import contextlib
import io
import json
import os
import runpy
import subprocess
import sys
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
        self.firmware_dir = self.root / "firmware"
        self.firmware_param = self.root / "firmware-param"
        self.firmware_param.write_bytes(b"\n")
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
            "--firmware-dir",
            str(self.firmware_dir),
            "--firmware-path-param",
            str(self.firmware_param),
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
        self.assertEqual(parsed[0].firmware_dir, "/run/luminusos-nvidia-firmware")
        self.assertEqual(
            parsed[0].firmware_path_param, "/sys/module/firmware_class/parameters/path"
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
        self.assertEqual(self.firmware_dir.stat().st_mode & 0o777, 0o700)
        self.assertEqual(
            self.firmware_param.read_bytes(), os.fsencode(self.firmware_dir)
        )
        load_args = calls[-1][1]
        self.assertEqual(
            load_args[load_args.index("--firmware-dir") + 1], str(self.firmware_dir)
        )

    def test_load_failure(self):
        self.enable()
        for code in (1, 2):
            with self.subTest(code=code):
                self.log.unlink(missing_ok=True)
                result, calls = self.run_runner(load_pair=code)
                self.assertEqual(result.returncode, 0 if code == 1 else 2)
                if code == 1:
                    self.assert_released(calls)
                    self.assertEqual(self.firmware_param.read_bytes(), b"\0")
                    self.assertFalse(self.firmware_dir.exists())
                else:
                    self.assertNotIn("probe-gate", [c[0] for c in calls])
                    self.assertEqual(
                        self.firmware_param.read_bytes(), os.fsencode(self.firmware_dir)
                    )
                    self.assertTrue(self.firmware_dir.is_dir())
                    self.assertTrue(
                        (self.run_dir / "partial-load-failed.json").exists()
                    )

    def test_missing_loader_restores_existing_matching_path(self):
        self.enable()
        self.firmware_param.write_text(str(self.firmware_dir) + "\n")
        self.helpers["load-pair"] = self.root / "missing-loader"
        result, calls = self.run_runner()
        self.assertEqual(result.returncode, 0)
        self.assert_released(calls)
        self.assertEqual(self.firmware_param.read_text(), str(self.firmware_dir))
        self.assertTrue(self.firmware_dir.is_dir())

    def test_missing_loader_restores_empty_path(self):
        self.enable()
        self.helpers["load-pair"] = self.root / "missing-loader"
        result, calls = self.run_runner()
        self.assertEqual(result.returncode, 0)
        self.assert_released(calls)
        self.assertEqual(self.firmware_param.read_bytes(), b"\0")
        self.assertFalse(self.firmware_dir.exists())

    def test_unsafe_firmware_configuration_is_rejected(self):
        for kind in (
            "directory-symlink",
            "directory-writable",
            "param-symlink",
            "conflict",
        ):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                self.setUp()
                self.enable()
                if kind == "directory-symlink":
                    self.firmware_dir.symlink_to(directory, target_is_directory=True)
                elif kind == "directory-writable":
                    self.firmware_dir.mkdir(mode=0o777)
                    self.firmware_dir.chmod(0o777)
                elif kind == "param-symlink":
                    self.firmware_param.unlink()
                    self.firmware_param.symlink_to(Path(directory) / "parameter")
                else:
                    self.firmware_param.write_text("/third-party\n")
                result, calls = self.run_runner()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assert_released(calls)
                self.assertNotIn("load-pair", [c[0] for c in calls])
                if kind == "conflict":
                    self.assertEqual(self.firmware_param.read_text(), "/third-party\n")

    def test_firmware_path_byte_limit(self):
        for kind in ("255", "256", "multibyte"):
            with self.subTest(kind=kind):
                self.setUp()
                self.enable()
                prefix = os.fsencode(str(self.root) + "/")
                count = 255 - len(prefix)
                name = "a" * count
                if kind == "256":
                    name += "a"
                elif kind == "multibyte":
                    name = "a" * (count - 1) + "é"
                self.firmware_dir = self.root / name
                result, calls = self.run_runner()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual("load-pair" in [c[0] for c in calls], kind == "255")
                if kind != "255":
                    self.assertFalse(self.firmware_dir.exists())
                    self.assertEqual(self.firmware_param.read_bytes(), b"\n")
                    self.assert_released(calls)

    def test_unsafe_firmware_ancestors_and_non_normalized_paths(self):
        for kind in ("dotdot", "dot", "symlink", "writable"):
            with self.subTest(kind=kind):
                self.setUp()
                self.enable()
                parent = self.root / "parent"
                parent.mkdir()
                if kind == "dotdot":
                    self.firmware_dir = str(parent) + "/../firmware"
                elif kind == "dot":
                    self.firmware_dir = str(parent) + "/./firmware"
                elif kind == "symlink":
                    alias = self.root / "alias"
                    alias.symlink_to(parent, target_is_directory=True)
                    self.firmware_dir = alias / "firmware"
                else:
                    parent.chmod(0o777)
                    self.firmware_dir = parent / "firmware"
                result, calls = self.run_runner()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assert_released(calls)
                self.assertNotIn("load-pair", [c[0] for c in calls])
                self.assertEqual(self.firmware_param.read_bytes(), b"\n")

    def test_parameter_spaces_are_not_discarded(self):
        for value in ("   ", "trailing"):
            with self.subTest(value=value):
                self.setUp()
                self.enable()
                if value == "trailing":
                    self.firmware_dir = self.root / "firmware "
                    original = str(self.firmware_dir)
                else:
                    original = value
                self.firmware_param.write_text(original + "\n")
                result, calls = self.run_runner(load_pair=1)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assert_released(calls)
                if value == "trailing":
                    self.assertIn("load-pair", [c[0] for c in calls])
                    self.assertEqual(self.firmware_param.read_text(), original)
                    self.assertTrue(self.firmware_dir.is_dir())
                else:
                    self.assertNotIn("load-pair", [c[0] for c in calls])
                    self.assertEqual(self.firmware_param.read_text(), original + "\n")

    def test_rollback_attempts_cleanup_after_write_failure(self):
        runner = runpy.run_path(str(RUNNER))
        rollback = runner["rollback_firmware"]
        self.firmware_dir.mkdir()
        with mock.patch.dict(
            rollback.__globals__,
            {"write_firmware_param": mock.Mock(side_effect=OSError("write failed"))},
        ):
            rollback(self.firmware_param, b"", self.firmware_dir, True)
        self.assertFalse(self.firmware_dir.exists())

    def test_rollback_failure_and_nonempty_directory_for_both_preload_failures(self):
        for failure in ("exit", "oserror"):
            for scenario in ("write-error", "nonempty"):
                with self.subTest(failure=failure, scenario=scenario):
                    self.setUp()
                    self.enable()
                    runner = runpy.run_path(str(RUNNER))
                    main = runner["main"]
                    original_run = subprocess.run
                    original_write = main.__globals__["write_firmware_param"]
                    writes = 0

                    def run(
                        command,
                        *,
                        _scenario=scenario,
                        _failure=failure,
                        _run=original_run,
                        **kwargs,
                    ):
                        if command[0] == str(self.helpers["load-pair"]):
                            if _scenario == "nonempty":
                                (self.firmware_dir / "retained").touch()
                            if _failure == "oserror":
                                raise OSError("cannot execute")
                            return subprocess.CompletedProcess(command, 1)
                        return _run(command, **kwargs)

                    def write(path, value, _scenario=scenario, _write=original_write):
                        nonlocal writes
                        writes += 1
                        if writes == 2 and _scenario == "write-error":
                            raise OSError("rollback write failed")
                        _write(path, value)

                    argv = [
                        str(RUNNER),
                        "--sysroot",
                        str(self.sysroot),
                        "--run-dir",
                        str(self.run_dir),
                        "--firmware-dir",
                        str(self.firmware_dir),
                        "--firmware-path-param",
                        str(self.firmware_param),
                        "--kernel",
                        "test-kernel",
                    ]
                    for name, path in self.helpers.items():
                        argv.extend((f"--{name}", str(path)))
                    env = {
                        "CALLS": str(self.log),
                        "IMAGE": DIGEST,
                        "MANIFEST": MANIFEST,
                    }
                    stderr = io.StringIO()
                    with (
                        mock.patch.object(sys, "argv", argv),
                        mock.patch.dict(os.environ, env),
                        mock.patch.object(subprocess, "run", side_effect=run),
                        mock.patch.dict(
                            main.__globals__, {"write_firmware_param": write}
                        ),
                        contextlib.redirect_stderr(stderr),
                    ):
                        self.assertEqual(main(), 0)
                    self.assertIn("probe-gate", self.log.read_text())
                    if scenario == "write-error":
                        self.assertFalse(self.firmware_dir.exists())
                        self.assertIn("firmware rollback failed", stderr.getvalue())
                    else:
                        self.assertTrue((self.firmware_dir / "retained").exists())
                        self.assertEqual(self.firmware_param.read_bytes(), b"\0")
                        self.assertIn("firmware cleanup failed", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
