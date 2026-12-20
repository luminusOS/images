import hashlib
import io
import json
import os
import runpy
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REVISION = "rev_620.70.06-1"

SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "editions/workstation/files/system/usr/libexec/luminusos/nvidia-handoff-activate"
)


def make_fake_sysext(path: Path, *, merged: list[str] | None = None) -> Path:
    entries = [
        {"hierarchy": "/opt", "extensions": [], "since": None},
        {
            "hierarchy": "/usr",
            "extensions": ["luminus-nvidia"] if merged is None else merged,
            "since": None,
        },
    ]
    path.write_text(
        "#!/usr/bin/python3\n"
        "import json, sys\n"
        "if sys.argv[1:] == ['refresh']:\n"
        "    raise SystemExit(0)\n"
        "if sys.argv[1:] == ['status', '--json=short']:\n"
        f"    print({json.dumps(entries)!r})\n"
        "    raise SystemExit(0)\n"
        "raise SystemExit(2)\n"
    )
    path.chmod(0o755)
    return path


class ActivationTests(unittest.TestCase):
    def test_missing_handoff_is_inactive(self):
        with tempfile.TemporaryDirectory() as directory:
            cmdline = Path(directory) / "cmdline"
            cmdline.write_text("quiet splash\n")
            result = subprocess.run(
                [
                    str(SCRIPT),
                    "--handoff-dir",
                    f"{directory}/missing",
                    "--cmdline-path",
                    str(cmdline),
                    "--modprobe-conf",
                    f"{directory}/modprobe.conf",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), {"status": "inactive"})

    def test_empty_handoff_is_inactive(self):
        with tempfile.TemporaryDirectory() as directory:
            cmdline = Path(directory) / "cmdline"
            cmdline.write_text("quiet splash\n")
            result = subprocess.run(
                [
                    str(SCRIPT),
                    "--handoff-dir",
                    directory,
                    "--cmdline-path",
                    str(cmdline),
                    "--modprobe-conf",
                    f"{directory}/modprobe.conf",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), {"status": "inactive"})

    def test_partial_load_is_rejected_without_exposure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            handoff = root / "handoff"
            extensions = root / "extensions"
            handoff.mkdir()
            extensions.mkdir()
            (handoff / "partial-load-failed.json").write_text("{}")
            result = subprocess.run(
                [
                    str(SCRIPT),
                    "--handoff-dir",
                    str(handoff),
                    "--extensions-dir",
                    str(extensions),
                    "--sysext-cmd",
                    "/bin/false",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("partial", result.stderr)
            self.assertEqual(list(extensions.iterdir()), [])

    def test_matching_runtime_is_published(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            handoff = root / "handoff"
            extensions = root / "extensions"
            store = root / "store"
            handoff.mkdir()
            extensions.mkdir()
            kernel = "6.12.1"
            runtime = bytearray(1152)
            runtime[1024:1028] = bytes.fromhex("e2e1f5e0")
            runtime_hash = hashlib.sha256(runtime).hexdigest()
            source = store / kernel / REVISION
            source.mkdir(parents=True)
            (source / "runtime.raw").write_bytes(runtime)
            (handoff / "handoff.json").write_text(
                json.dumps(
                    {
                        "revision": REVISION,
                        "kernel": kernel,
                        "driver": "620.70.06",
                        "runtime_sha256": runtime_hash,
                        "early_sha256": "b" * 64,
                        "status": "loaded",
                    }
                )
            )
            fake_sysext = make_fake_sysext(root / "sysext")
            result = subprocess.run(
                [
                    str(SCRIPT),
                    "--handoff-dir",
                    str(handoff),
                    "--store",
                    str(store),
                    "--extensions-dir",
                    str(extensions),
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
            self.assertEqual((extensions / "luminus-nvidia.raw").read_bytes(), runtime)
            record = json.loads((handoff / "runtime-activated.json").read_text())
            self.assertEqual(record["runtime_sha256"], runtime_hash)


class HandoffValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.handoff = self.root / "handoff"
        self.extensions = self.root / "extensions"
        self.store = self.root / "store"
        self.handoff.mkdir()
        self.extensions.mkdir()
        self.kernel = "6.12.1"
        self.source = self.store / self.kernel / REVISION
        self.source.mkdir(parents=True)
        self.raw = self.source / "runtime.raw"
        image = bytearray(1152)
        image[1024:1028] = bytes.fromhex("e2e1f5e0")
        self.raw.write_bytes(image)
        self.record = {
            "revision": REVISION,
            "kernel": self.kernel,
            "driver": "620.70.06",
            "runtime_sha256": hashlib.sha256(image).hexdigest(),
            "early_sha256": "b" * 64,
            "status": "loaded",
        }
        self.write_record()
        self.sysext = make_fake_sysext(self.root / "sysext")
        self.command = [
            str(SCRIPT),
            "--handoff-dir",
            str(self.handoff),
            "--extensions-dir",
            str(self.extensions),
            "--store",
            str(self.store),
            "--modprobe-conf",
            str(self.root / "no-modprobe.conf"),
            "--modprobe-cmd",
            "/bin/true",
            "--udevadm-cmd",
            "/bin/true",
            "--booted-kernel",
            self.kernel,
            "--ldconfig-cmd",
            "/bin/true",
            "--sysext-cmd",
            str(self.sysext),
        ]

    def write_record(self):
        (self.handoff / "handoff.json").write_text(json.dumps(self.record))

    def run_command(self, command=None):
        return subprocess.run(
            command or self.command,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    def assert_rejected(self, expected, command=None):
        result = self.run_command(command)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stderr, f"nvidia-handoff-activate: {expected}\n")
        self.assertFalse((self.extensions / "luminus-nvidia.raw").exists())

    def test_status_not_loaded(self):
        self.record["status"] = "loading"
        self.write_record()
        self.assert_rejected("handoff status is not loaded")

    def test_driver_must_match_the_loaded_revision(self):
        self.record["driver"] = "625.12.34"
        self.write_record()
        self.assert_rejected("invalid handoff identity")

    def test_revision_cannot_escape_the_store(self):
        self.record["revision"] = "../.."
        self.write_record()
        self.assert_rejected("invalid handoff identity")

    def test_kernel_mismatch(self):
        self.record["kernel"] = "other"
        self.write_record()
        self.assert_rejected("booted kernel mismatch")

    def test_intermediate_symlink(self):
        self.source.rename(self.source.with_name("real"))
        self.source.symlink_to("real")
        self.assert_rejected("invalid runtime directory")

    def test_final_symlink(self):
        self.raw.unlink()
        self.raw.symlink_to("/dev/null")
        self.assert_rejected("cannot open runtime.raw")

    def test_fifo_without_writer(self):
        self.raw.unlink()
        os.mkfifo(self.raw)
        self.assert_rejected("invalid runtime.raw file")

    def test_hardlink(self):
        os.link(self.raw, self.source / "other.raw")
        self.assert_rejected("invalid runtime.raw file")

    def test_bad_hash(self):
        self.record["runtime_sha256"] = "c" * 64
        self.write_record()
        self.assert_rejected("runtime.raw hash mismatch")

    def test_bad_magic_with_matching_hash(self):
        image = bytes(1152)
        self.raw.write_bytes(image)
        self.record["runtime_sha256"] = hashlib.sha256(image).hexdigest()
        self.write_record()
        self.assert_rejected("invalid EROFS image")

    def test_refresh_failure_removes_extension_and_records_failure(self):
        command = self.command[:-1] + ["/bin/false"]
        result = self.run_command(command)
        self.assertEqual(result.returncode, 1)
        self.assertIn("systemd-sysext refresh failed", result.stderr)
        self.assertIn("cleanup refresh failed", result.stderr)
        self.assertFalse((self.extensions / "luminus-nvidia.raw").exists())
        failure = json.loads((self.handoff / "runtime-handoff-failed.json").read_text())
        self.assertEqual(failure["cause"], "systemd-sysext refresh failed")
        self.assertEqual(
            failure["cleanup_refresh_error"], "systemd-sysext refresh failed"
        )

    def test_refresh_failure_captures_and_sanitizes_stderr(self):
        fake = self.root / "sysext-err"
        fake.write_text(
            "#!/usr/bin/python3\n"
            "import sys\n"
            "sys.stderr.write('first line\\nFailed to mount \\x1b[31mraw\\n')\n"
            "raise SystemExit(1)\n"
        )
        fake.chmod(0o755)
        result = self.run_command(self.command[:-1] + [str(fake)])
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("\x1b", result.stderr)
        self.assertIn(
            "systemd-sysext refresh failed: Failed to mount ?[31mraw", result.stderr
        )
        self.assertFalse((self.extensions / "luminus-nvidia.raw").exists())
        failure = json.loads((self.handoff / "runtime-handoff-failed.json").read_text())
        self.assertEqual(
            failure["cause"],
            "systemd-sysext refresh failed: Failed to mount ?[31mraw",
        )

    def test_ignored_extension_triggers_rollback_and_skips_ldconfig(self):
        calls = self.root / "calls"
        fake_sysext = self.root / "sysext-ignored"
        fake_sysext.write_text(
            "#!/usr/bin/python3\n"
            "import json, sys\n"
            f"with open({str(calls)!r}, 'a') as f: f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            "if sys.argv[1:] == ['refresh']:\n"
            "    raise SystemExit(0)\n"
            "if sys.argv[1:] == ['status', '--json=short']:\n"
            "    print(json.dumps([{'hierarchy': '/usr', 'extensions': [], 'since': None}]))\n"
            "    raise SystemExit(0)\n"
            "raise SystemExit(2)\n"
        )
        fake_sysext.chmod(0o755)
        ldconfig_ran = self.root / "ldconfig-ran"
        fake_ldconfig = self.root / "ldconfig"
        fake_ldconfig.write_text(
            f"#!/usr/bin/python3\nopen({str(ldconfig_ran)!r}, 'w').write('ran')\n"
        )
        fake_ldconfig.chmod(0o755)
        command = self.command.copy()
        command[command.index("--ldconfig-cmd") + 1] = str(fake_ldconfig)
        command[command.index("--sysext-cmd") + 1] = str(fake_sysext)
        result = self.run_command(command)
        self.assertEqual(result.returncode, 1)
        self.assertIn("luminus-nvidia extension not merged into /usr", result.stderr)
        self.assertFalse((self.extensions / "luminus-nvidia.raw").exists())
        self.assertFalse((self.handoff / "runtime-activated.json").exists())
        self.assertFalse(ldconfig_ran.exists())
        failure = json.loads((self.handoff / "runtime-handoff-failed.json").read_text())
        self.assertEqual(
            failure["cause"], "luminus-nvidia extension not merged into /usr"
        )
        self.assertEqual(
            [json.loads(line) for line in calls.read_text().splitlines()],
            [["refresh"], ["status", "--json=short"], ["refresh"]],
        )

    def test_status_error_or_invalid_json_triggers_rollback(self):
        cases = (
            (
                "status-fail",
                "sys.stderr.write('dbus error\\n'); raise SystemExit(1)",
                "systemd-sysext status failed: dbus error",
            ),
            ("bad-json", "print('not-json')", "invalid systemd-sysext status output"),
            (
                "wrong-hierarchy",
                'print(\'[{"hierarchy":"/opt","extensions":["luminus-nvidia"]}]\')',
                "luminus-nvidia extension not merged into /usr",
            ),
        )
        for name, body, expected in cases:
            with self.subTest(case=name):
                self.setUp()
                fake = self.root / f"sysext-{name}"
                fake.write_text(
                    "#!/usr/bin/python3\n"
                    "import sys\n"
                    "if sys.argv[1:] == ['refresh']: raise SystemExit(0)\n"
                    f"{body}\n"
                )
                fake.chmod(0o755)
                result = self.run_command(self.command[:-1] + [str(fake)])
                self.assertEqual(result.returncode, 1)
                self.assertIn(expected, result.stderr)
                self.assertFalse((self.extensions / "luminus-nvidia.raw").exists())
                self.assertFalse((self.handoff / "runtime-activated.json").exists())
                failure = json.loads(
                    (self.handoff / "runtime-handoff-failed.json").read_text()
                )
                self.assertEqual(failure["cause"], expected)

    def test_ldconfig_invocation_failure_warning_and_missing_skip(self):
        ran = self.root / "ldconfig-ran"
        fake_ldconfig = self.root / "ldconfig"
        fake_ldconfig.write_text(
            "#!/usr/bin/python3\n"
            "import json, os, sys\n"
            f"open({str(ran)!r}, 'w').write(json.dumps({{'argv': sys.argv[1:], 'env': dict(os.environ)}}))\n"
        )
        fake_ldconfig.chmod(0o755)
        command = self.command.copy()
        command[command.index("--ldconfig-cmd") + 1] = str(fake_ldconfig)
        result = self.run_command(command)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        recorded = json.loads(ran.read_text())
        self.assertEqual(recorded["argv"], ["-X"])
        self.assertEqual(set(recorded["env"]), {"PATH", "LC_ALL"})

        failing_ldconfig = self.root / "ldconfig-fail"
        failing_ldconfig.write_text(
            "#!/usr/bin/python3\n"
            "import sys\n"
            "sys.stderr.write('cache write \\x1b[31mfailed\\n')\n"
            "raise SystemExit(1)\n"
        )
        failing_ldconfig.chmod(0o755)
        command[command.index("--ldconfig-cmd") + 1] = str(failing_ldconfig)
        result = self.run_command(command)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ldconfig failed (1): cache write ?[31mfailed", result.stderr)
        self.assertTrue((self.handoff / "runtime-activated.json").is_file())

        command[command.index("--ldconfig-cmd") + 1] = str(
            self.root / "missing-ldconfig"
        )
        result = self.run_command(command)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")

    def test_sigterm_during_sysext_status_rolls_back(self):
        ready = self.root / "status-ready"
        received = self.root / "status-term"
        calls = self.root / "status-calls"
        fake = self.root / "sysext-status-hang"
        fake.write_text(
            "#!/usr/bin/python3\n"
            "import json, signal, sys, time\n"
            f"with open({str(calls)!r}, 'a') as f: f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            "if sys.argv[1:] == ['refresh']:\n"
            "    raise SystemExit(0)\n"
            "if sys.argv[1:] == ['status', '--json=short']:\n"
            f"    signal.signal(signal.SIGTERM, lambda *_: open({str(received)!r}, 'w').write('term'))\n"
            f"    open({str(ready)!r}, 'w').write('ready')\n"
            "    while True:\n"
            "        time.sleep(1)\n"
            "raise SystemExit(2)\n"
        )
        fake.chmod(0o755)
        command = self.command[:-1] + [str(fake)]
        process = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        try:
            deadline = time.monotonic() + 5
            while not ready.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(ready.exists())
            process.send_signal(signal.SIGTERM)
            _, stderr = process.communicate(timeout=5)
            self.assertEqual(process.returncode, 1, stderr)
            self.assertEqual(stderr, "nvidia-handoff-activate: SIGTERM\n")
            self.assertTrue(received.exists())
            self.assertFalse((self.extensions / "luminus-nvidia.raw").exists())
            self.assertFalse((self.handoff / "runtime-activated.json").exists())
            self.assertTrue((self.handoff / "runtime-handoff-failed.json").exists())
            self.assertEqual(
                [json.loads(line) for line in calls.read_text().splitlines()],
                [["refresh"], ["status", "--json=short"], ["refresh"]],
            )
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()

    def test_refresh_gets_a_minimal_environment(self):
        marker = self.root / "environment.json"
        fake_sysext = self.root / "sysext"
        fake_sysext.write_text(
            "#!/usr/bin/python3\n"
            "import json, os, sys\n"
            "if sys.argv[1:] == ['refresh']:\n"
            f"    open({str(marker)!r}, 'w').write(json.dumps(dict(os.environ)))\n"
            "elif sys.argv[1:] == ['status', '--json=short']:\n"
            "    print(json.dumps([{'hierarchy': '/usr', 'extensions': ['luminus-nvidia'], 'since': None}]))\n"
            "else:\n"
            "    raise SystemExit(2)\n"
        )
        fake_sysext.chmod(0o755)
        command = self.command.copy()
        command[command.index("--sysext-cmd") + 1] = str(fake_sysext)
        result = self.run_command(command)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(set(json.loads(marker.read_text())), {"PATH", "LC_ALL"})
        self.assertEqual(
            (self.extensions / "luminus-nvidia.raw").read_bytes(), self.raw.read_bytes()
        )

    def test_sigterm_reaches_child_then_escalates(self):
        marker = self.root / "ready"
        received = self.root / "received"
        fake = self.root / "sysext"
        fake.write_text(
            "#!/usr/bin/python3\n"
            "import os,signal,time\n"
            f"if os.path.exists({str(marker)!r}): raise SystemExit(0)\n"
            f"signal.signal(signal.SIGTERM, lambda *_: open({str(received)!r}, 'w').write('term'))\n"
            f"open({str(marker)!r}, 'w').write('ready')\n"
            "while True: time.sleep(1)\n"
        )
        fake.chmod(0o755)
        command = self.command[:-1] + [str(fake)]
        process = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        try:
            deadline = time.monotonic() + 5
            while not marker.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(marker.exists())
            process.send_signal(signal.SIGTERM)
            _, stderr = process.communicate(timeout=5)
            self.assertEqual(process.returncode, 1, stderr)
            self.assertEqual(stderr, "nvidia-handoff-activate: SIGTERM\n")
            self.assertTrue(received.exists())
            self.assertFalse((self.extensions / "luminus-nvidia.raw").exists())
            self.assertTrue((self.handoff / "runtime-handoff-failed.json").exists())
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()

    def test_cleanup_failure_preserves_primary_and_restores_signal_state(self):
        module = runpy.run_path(str(SCRIPT))
        main = module["main"]
        globals_ = main.__globals__
        original_unlink = os.unlink
        old_handler = signal.getsignal(signal.SIGTERM)
        old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())

        def fail_extension(name, *args, **kwargs):
            if name == "luminus-nvidia.raw":
                raise OSError("simulated cleanup failure")
            return original_unlink(name, *args, **kwargs)

        with (
            mock.patch.object(sys, "argv", self.command),
            mock.patch.dict(
                globals_,
                {"run_child": mock.Mock(side_effect=RuntimeError("primary failure"))},
            ),
            mock.patch.object(os, "unlink", side_effect=fail_extension),
            mock.patch("sys.stderr") as stderr,
        ):
            self.assertEqual(main(), 1)
        self.assertIn(
            "primary failure; extension cleanup failed:",
            str(stderr.write.call_args_list),
        )
        self.assertEqual(signal.getsignal(signal.SIGTERM), old_handler)
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), old_mask)

    def test_failure_during_runtime_fsync_records_failure(self):
        module = runpy.run_path(str(SCRIPT))
        main = module["main"]
        fsync = os.fsync
        failed = False

        def fail_first_fsync(fd):
            nonlocal failed
            if not failed:
                failed = True
                raise OSError("simulated fsync failure")
            return fsync(fd)

        with (
            mock.patch.object(sys, "argv", self.command),
            mock.patch.object(os, "fsync", side_effect=fail_first_fsync),
            mock.patch("sys.stderr"),
        ):
            self.assertEqual(main(), 1)
        self.assertTrue((self.handoff / "runtime-handoff-failed.json").exists())
        self.assertEqual(list(self.extensions.iterdir()), [])

    def test_handler_restored_and_extension_fd_closed_before_unblock(self):
        main = runpy.run_path(str(SCRIPT))["main"]
        original_mask = signal.pthread_sigmask
        old_mask = original_mask(signal.SIG_BLOCK, set())
        old_handler = signal.getsignal(signal.SIGTERM)
        seen = []
        extension_fds = []
        original_close = os.close

        def check_close(fd):
            try:
                if os.path.samefile(f"/proc/self/fd/{fd}", self.extensions):
                    extension_fds.append(fd)
                    self.assertIn(
                        signal.SIGTERM, original_mask(signal.SIG_BLOCK, set())
                    )
            except FileNotFoundError:
                pass
            return original_close(fd)

        def inspect_unblock(how, mask):
            if (
                how == signal.SIG_SETMASK
                and signal.SIGTERM not in mask
                and (self.handoff / "runtime-activated.json").exists()
            ):
                seen.append(signal.getsignal(signal.SIGTERM))
                self.assertTrue(extension_fds)
                for fd in extension_fds:
                    with self.assertRaises(OSError):
                        os.fstat(fd)
            return original_mask(how, mask)

        with (
            mock.patch.object(sys, "argv", self.command),
            mock.patch.object(os, "close", side_effect=check_close),
            mock.patch.object(signal, "pthread_sigmask", side_effect=inspect_unblock),
            mock.patch("sys.stderr"),
            mock.patch("sys.stdout"),
        ):
            self.assertEqual(main(), 0)
        self.assertEqual(seen, [old_handler])
        self.assertEqual(signal.getsignal(signal.SIGTERM), old_handler)
        self.assertEqual(original_mask(signal.SIG_BLOCK, set()), old_mask)

    def test_late_failure_refreshes_again_and_records_cleanup_failure(self):
        for cleanup_failure in (False, True):
            with self.subTest(cleanup_failure=cleanup_failure):
                main = runpy.run_path(str(SCRIPT))["main"]
                namespace = main.__globals__
                atomic_json = namespace["atomic_json"]
                calls = []

                def fail_after_activation(
                    directory, name, value, atomic_json=atomic_json
                ):
                    atomic_json(directory, name, value)
                    if name == "runtime-activated.json":
                        raise OSError("late failure")

                def refresh(
                    *_args, calls=calls, cleanup_failure=cleanup_failure, **_kwargs
                ):
                    calls.append(1)
                    if cleanup_failure and len(calls) == 2:
                        raise RuntimeError("cleanup refresh failed")

                with (
                    mock.patch.object(sys, "argv", self.command),
                    mock.patch.dict(
                        namespace,
                        {"atomic_json": fail_after_activation, "run_child": refresh},
                    ),
                    mock.patch("sys.stderr") as stderr,
                ):
                    self.assertEqual(main(), 1)
                self.assertEqual(len(calls), 2)
                self.assertFalse((self.extensions / "luminus-nvidia.raw").exists())
                self.assertFalse((self.handoff / "runtime-activated.json").exists())
                failure = json.loads(
                    (self.handoff / "runtime-handoff-failed.json").read_text()
                )
                self.assertIn("late failure", failure["cause"])
                if cleanup_failure:
                    self.assertIn("cleanup refresh failed", str(failure))
                    self.assertIn(
                        "cleanup refresh failed", str(stderr.write.call_args_list)
                    )

    def test_failure_before_opening_extensions_records_failure(self):
        main = runpy.run_path(str(SCRIPT))["main"]
        namespace = main.__globals__
        with (
            mock.patch.object(sys, "argv", self.command),
            mock.patch.dict(
                namespace,
                {"directory_path": mock.Mock(side_effect=OSError("store failed"))},
            ),
            mock.patch("sys.stderr"),
        ):
            self.assertEqual(main(), 1)
        failure = json.loads((self.handoff / "runtime-handoff-failed.json").read_text())
        self.assertIn("store failed", failure["cause"])

    def test_extension_close_failure_rolls_back_and_refreshes(self):
        main = runpy.run_path(str(SCRIPT))["main"]
        namespace = main.__globals__
        refresh = mock.Mock()
        real_close = os.close
        old_handler = signal.getsignal(signal.SIGTERM)
        old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        injected = False

        def fail_close(fd):
            nonlocal injected
            try:
                is_extension = os.path.samefile(f"/proc/self/fd/{fd}", self.extensions)
            except FileNotFoundError:
                is_extension = False
            if (
                not injected
                and is_extension
                and (self.handoff / "runtime-activated.json").exists()
            ):
                self.assertIn(
                    signal.SIGTERM, signal.pthread_sigmask(signal.SIG_BLOCK, set())
                )
                injected = True
                real_close(fd)
                raise OSError("simulated extension close failure")
            return real_close(fd)

        with (
            mock.patch.object(sys, "argv", self.command),
            mock.patch.dict(namespace, {"run_child": refresh}),
            mock.patch.object(os, "close", side_effect=fail_close),
            mock.patch("sys.stderr"),
        ):
            self.assertEqual(main(), 1)
        self.assertTrue(injected)
        self.assertEqual(refresh.call_count, 2)
        self.assertFalse((self.extensions / "luminus-nvidia.raw").exists())
        self.assertFalse((self.handoff / "runtime-activated.json").exists())
        failure = json.loads((self.handoff / "runtime-handoff-failed.json").read_text())
        self.assertIn("simulated extension close failure", failure["cause"])
        self.assertEqual(signal.getsignal(signal.SIGTERM), old_handler)
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), old_mask)

    def test_rollback_close_failure_is_recorded_with_primary(self):
        main = runpy.run_path(str(SCRIPT))["main"]
        namespace = main.__globals__
        refresh = mock.Mock()
        real_close = os.close
        old_handler = signal.getsignal(signal.SIGTERM)
        old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        close_count = 0

        def fail_closes(fd):
            nonlocal close_count
            try:
                is_extension = os.path.samefile(f"/proc/self/fd/{fd}", self.extensions)
            except FileNotFoundError:
                is_extension = False
            if is_extension:
                close_count += 1
                self.assertIn(
                    signal.SIGTERM, signal.pthread_sigmask(signal.SIG_BLOCK, set())
                )
                real_close(fd)
                raise OSError(f"extension close failure {close_count}")
            return real_close(fd)

        with (
            mock.patch.object(sys, "argv", self.command),
            mock.patch.dict(namespace, {"run_child": refresh}),
            mock.patch.object(os, "close", side_effect=fail_closes),
            mock.patch("sys.stderr") as stderr,
        ):
            self.assertEqual(main(), 1)
        self.assertEqual(close_count, 2)
        self.assertEqual(refresh.call_count, 2)
        failure = json.loads((self.handoff / "runtime-handoff-failed.json").read_text())
        self.assertIn("extension close failure 1", failure["cause"])
        self.assertIn("extension close failure 2", failure["rollback_errors"])
        self.assertIn("extension close failure 1", str(stderr.write.call_args_list))
        self.assertIn("extension close failure 2", str(stderr.write.call_args_list))
        self.assertEqual(signal.getsignal(signal.SIGTERM), old_handler)
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), old_mask)

    def test_original_directory_close_failure_is_recorded_on_rollback(self):
        main = runpy.run_path(str(SCRIPT))["main"]
        namespace = main.__globals__
        refresh = mock.Mock(side_effect=[RuntimeError("initial refresh failed"), None])
        real_close = os.close

        def fail_close(fd):
            try:
                is_extension = os.path.samefile(f"/proc/self/fd/{fd}", self.extensions)
            except FileNotFoundError:
                is_extension = False
            real_close(fd)
            if is_extension:
                raise OSError("original directory close failure")

        with (
            mock.patch.object(sys, "argv", self.command),
            mock.patch.dict(namespace, {"run_child": refresh}),
            mock.patch.object(os, "close", side_effect=fail_close),
            mock.patch("sys.stderr") as stderr,
        ):
            self.assertEqual(main(), 1)
        failure = json.loads((self.handoff / "runtime-handoff-failed.json").read_text())
        self.assertIn("initial refresh failed", failure["cause"])
        self.assertIn("original directory close failure", failure["rollback_errors"])
        self.assertIn(
            "original directory close failure", str(stderr.write.call_args_list)
        )

    def test_late_failure_runs_real_cleanup_refresh(self):
        main = runpy.run_path(str(SCRIPT))["main"]
        namespace = main.__globals__
        atomic_json = namespace["atomic_json"]
        marker = self.root / "refresh-calls"
        fake = self.root / "refresh"
        fake.write_text(
            "#!/usr/bin/python3\n"
            "import json, sys\n"
            "if sys.argv[1:] == ['refresh']:\n"
            f"    with open({str(marker)!r}, 'a') as output: output.write('refresh\\n')\n"
            "elif sys.argv[1:] == ['status', '--json=short']:\n"
            "    print(json.dumps([{'hierarchy': '/usr', 'extensions': ['luminus-nvidia'], 'since': None}]))\n"
            "else:\n"
            "    raise SystemExit(2)\n"
        )
        fake.chmod(0o755)
        command = self.command[:-1] + [str(fake)]

        def late_failure(directory, name, value):
            atomic_json(directory, name, value)
            if name == "runtime-activated.json":
                raise OSError("late failure")

        with (
            mock.patch.object(sys, "argv", command),
            mock.patch.dict(namespace, {"atomic_json": late_failure}),
            mock.patch("sys.stderr"),
        ):
            self.assertEqual(main(), 1)
        self.assertEqual(marker.read_text().splitlines(), ["refresh", "refresh"])
        self.assertFalse((self.extensions / "luminus-nvidia.raw").exists())
        self.assertFalse((self.handoff / "runtime-activated.json").exists())

    def test_sigterm_before_commit_rolls_back_and_refreshes(self):
        main = runpy.run_path(str(SCRIPT))["main"]
        namespace = main.__globals__
        atomic_json = namespace["atomic_json"]
        refresh = mock.Mock()

        def interrupt_after_activation(directory, name, value):
            atomic_json(directory, name, value)
            if name == "runtime-activated.json":
                os.kill(os.getpid(), signal.SIGTERM)

        with (
            mock.patch.object(sys, "argv", self.command),
            mock.patch.dict(
                namespace,
                {"atomic_json": interrupt_after_activation, "run_child": refresh},
            ),
            mock.patch("sys.stderr"),
        ):
            self.assertEqual(main(), 1)
        self.assertEqual(refresh.call_count, 2)
        self.assertFalse((self.extensions / "luminus-nvidia.raw").exists())
        self.assertFalse((self.handoff / "runtime-activated.json").exists())
        self.assertTrue((self.handoff / "runtime-handoff-failed.json").exists())


class UserspaceOrchestrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.handoff = self.root / "handoff"
        self.extensions = self.root / "extensions"
        self.extensions.mkdir()
        self.store = self.root / "store"
        self.store.mkdir()
        self.manifest = "b" * 64
        self.kernel = "7.3.8-300.fc45.x86_64"
        self.source = self.store / self.kernel / REVISION
        self.source.mkdir(parents=True)
        image = bytearray(1152)
        image[1024:1028] = bytes.fromhex("e2e1f5e0")
        (self.source / "runtime.raw").write_bytes(image)
        self.runtime_hash = hashlib.sha256(image).hexdigest()
        self.cmdline = self.root / "cmdline"
        self.cmdline.write_text("quiet luminusos.nvidia=1 splash\n")
        self.modprobe_dir = self.root / "modprobe.d"
        self.modprobe_dir.mkdir()
        self.modprobe_conf = self.modprobe_dir / "luminusos-nvidia.conf"
        self.modprobe_conf.write_text("blacklist nouveau\n")
        self.firmware_dir = self.root / "luminusos" / "firmware"
        self.firmware_param = self.root / "firmware-param"
        self.firmware_param.write_bytes(b"\n")
        self.proc_dir = self.root / "proc"
        self.proc_dir.mkdir()
        self.dev_dir = self.root / "dev"
        self.dev_dir.mkdir(mode=0o755)
        self.dev_dir.chmod(0o755)
        self.log = self.root / "calls"
        self.cfg_path = self.root / "cfg.json"
        self._write_cfg()
        self.nouveau_module = self.root / "sys-module-nouveau"

        self.verify = self.root / "verify-pair"
        self.verify.write_text(
            "#!/usr/bin/python3\n"
            "import json, pathlib, sys\n"
            f"cfg = json.loads(pathlib.Path({str(self.cfg_path)!r}).read_text())\n"
            "args = sys.argv[1:]\n"
            f"with open({str(self.log)!r}, 'a') as f: f.write(json.dumps(['verify-pair', args]) + '\\n')\n"
            "code = int(cfg.get('VERIFY_CODE', 0))\n"
            "if args[args.index('--revision') + 1] in cfg.get('BAD_REVISIONS', []):\n"
            "    code = 1\n"
            "if code:\n"
            "    sys.stderr.write(cfg.get('VERIFY_ERR', 'verify failed\\n'))\n"
            "    sys.exit(code)\n"
            "p = pathlib.Path(args[args.index('--snapshot-dir') + 1])\n"
            "p.mkdir(mode=0o700)\n"
            "(p / 'binding.json').write_text(json.dumps({'files': {'pair-manifest.json': cfg['MANIFEST']}}))\n"
        )
        self.verify.chmod(0o755)

        self.load = self.root / "load-pair"
        self.load.write_text(
            "#!/usr/bin/python3\n"
            "import json, pathlib, sys\n"
            f"cfg = json.loads(pathlib.Path({str(self.cfg_path)!r}).read_text())\n"
            "args = sys.argv[1:]\n"
            f"with open({str(self.log)!r}, 'a') as f: f.write(json.dumps(['load-pair', args]) + '\\n')\n"
            "code = int(cfg.get('LOAD_CODE', 0))\n"
            "revision = args[args.index('--revision') + 1]\n"
            "if revision in cfg.get('UNLOADABLE_REVISIONS', []):\n"
            "    code = 1\n"
            "handoff = pathlib.Path(args[args.index('--handoff-dir') + 1])\n"
            "if code == 0:\n"
            "    (handoff / 'handoff.json').write_text(json.dumps({\n"
            "        'revision': revision,\n"
            "        'kernel': cfg['KERNEL'],\n"
            "        'driver': '620.70.06',\n"
            "        'runtime_sha256': cfg['RUNTIME_HASH'],\n"
            "        'early_sha256': 'c' * 64,\n"
            "        'status': 'loaded',\n"
            "    }))\n"
            "elif code == 2:\n"
            "    (handoff / 'partial-load-failed.json').write_text('{}')\n"
            "if code:\n"
            "    sys.stderr.write(cfg.get('LOAD_ERR', 'load failed\\n'))\n"
            "sys.exit(code)\n"
        )
        self.load.chmod(0o755)

        self.modprobe = self.root / "modprobe"
        self.modprobe.write_text(
            "#!/usr/bin/python3\n"
            "import json, sys\n"
            f"with open({str(self.log)!r}, 'a') as f: f.write(json.dumps(['modprobe', sys.argv[1:]]) + '\\n')\n"
        )
        self.modprobe.chmod(0o755)

        self.udevadm = self.root / "udevadm"
        self.udevadm.write_text(
            "#!/usr/bin/python3\n"
            "import json, sys\n"
            f"with open({str(self.log)!r}, 'a') as f: f.write(json.dumps(['udevadm', sys.argv[1:]]) + '\\n')\n"
        )
        self.udevadm.chmod(0o755)

        self.restorecon = self.root / "restorecon"
        self.restorecon.write_text(
            "#!/usr/bin/python3\n"
            "import json, sys\n"
            f"with open({str(self.log)!r}, 'a') as f: f.write(json.dumps(['restorecon', sys.argv[1:]]) + '\\n')\n"
        )
        self.restorecon.chmod(0o755)

        self.sysext = make_fake_sysext(self.root / "sysext")
        self.ldconfig = self.root / "ldconfig"
        self.ldconfig.write_text(
            "#!/usr/bin/python3\n"
            "import json, sys\n"
            f"with open({str(self.log)!r}, 'a') as f: f.write(json.dumps(['ldconfig', sys.argv[1:]]) + '\\n')\n"
        )
        self.ldconfig.chmod(0o755)

        self.pin = self.root / "nvidia-driver.pin"
        self.channel_file = self.root / "sysext-channel"
        self.channel_file.write_text("testing\n")
        self.os_release = self.root / "os-release"
        self.os_release.write_text("ID=fedora\nVERSION_ID=45\n")
        self.certificate = self.root / "certificate.der"
        self.nvidia_pair = self.root / "nvidia-pair"
        self.nvidia_pair.write_text(
            "#!/usr/bin/python3\n"
            "import json, pathlib\n"
            f"cfg = json.loads(pathlib.Path({str(self.cfg_path)!r}).read_text())\n"
            "print(json.dumps(cfg.get('MOK', {'allow_activation': True, 'status': 'enrolled'})))\n"
        )
        self.nvidia_pair.chmod(0o755)

    def add_revision(self, name):
        directory = self.store / self.kernel / name
        directory.mkdir(parents=True)
        shutil.copyfile(self.source / "runtime.raw", directory / "runtime.raw")

    def tried(self, calls, helper="verify-pair"):
        return [
            args[args.index("--revision") + 1] for name, args in calls if name == helper
        ]

    def _write_cfg(self, **extra):
        self.cfg_path.write_text(
            json.dumps(
                {
                    "MANIFEST": self.manifest,
                    "KERNEL": self.kernel,
                    "RUNTIME_HASH": self.runtime_hash,
                    **extra,
                }
            )
        )

    def enable(self):
        self.modprobe_conf.write_text("blacklist nouveau\n")

    def _activate_argv(self, extra_args=()):
        return [
            str(SCRIPT),
            "--handoff-dir",
            str(self.handoff),
            "--extensions-dir",
            str(self.extensions),
            "--store",
            str(self.store),
            "--cmdline-path",
            str(self.cmdline),
            "--modprobe-conf",
            str(self.modprobe_conf),
            "--firmware-dir",
            str(self.firmware_dir),
            "--firmware-path-param",
            str(self.firmware_param),
            "--keyring",
            str(self.root / "keyring"),
            "--verify-pair",
            str(self.verify),
            "--load-pair",
            str(self.load),
            "--modprobe-cmd",
            str(self.modprobe),
            "--udevadm-cmd",
            str(self.udevadm),
            "--nouveau-module-path",
            str(self.nouveau_module),
            "--restorecon-cmd",
            str(self.restorecon),
            "--ldconfig-cmd",
            str(self.ldconfig),
            "--proc-dir",
            str(self.proc_dir),
            "--dev-dir",
            str(self.dev_dir),
            "--pin",
            str(self.pin),
            "--channel-file",
            str(self.channel_file),
            "--os-release",
            str(self.os_release),
            "--certificate",
            str(self.certificate),
            "--nvidia-pair",
            str(self.nvidia_pair),
            "--booted-kernel",
            self.kernel,
            "--sysext-cmd",
            str(self.sysext),
            *extra_args,
        ]

    def _write_proc_nvidia(
        self,
        devices_text: str | None = None,
        gpu_infos: dict[str, str | None] | None = None,
    ) -> None:
        if devices_text is None:
            devices_text = (
                "Character devices:\n"
                "  1 mem\n"
                "195 nvidia\n"
                "195 nvidiactl\n"
                "195 nvidia-modeset\n"
                "509 nvidia-uvm\n"
                "\nBlock devices:\n"
                "259 blkext\n"
            )
        (self.proc_dir / "devices").write_text(devices_text)
        if gpu_infos is None:
            gpu_infos = {
                "0000:01:00.0": "Model: NVIDIA GeForce RTX 3050 Laptop GPU\nDevice Minor: 0\n"
            }
        gpus_root = self.proc_dir / "driver/nvidia/gpus"
        gpus_root.mkdir(parents=True, exist_ok=True)
        for pci_id, info_text in gpu_infos.items():
            gpu_dir = gpus_root / pci_id
            gpu_dir.mkdir(parents=True, exist_ok=True)
            if info_text is not None:
                (gpu_dir / "information").write_text(info_text)

    def run_activate(self, extra_args=(), **extra_env):
        self._write_cfg(**extra_env)
        command = self._activate_argv(extra_args)
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=15, check=False
        )
        calls = (
            [json.loads(line) for line in self.log.read_text().splitlines()]
            if self.log.exists()
            else []
        )
        return result, calls

    def test_newest_revision_is_loaded_first(self):
        self.add_revision("rev_620.70.06-2")
        self.add_revision("rev_620.70.06-10")
        _, calls = self.run_activate()
        self.assertEqual(self.tried(calls), ["rev_620.70.06-10"])

    def test_unverifiable_revision_falls_back_to_the_previous_one(self):
        self.add_revision("rev_620.70.06-2")
        result, calls = self.run_activate(BAD_REVISIONS=["rev_620.70.06-2"])
        self.assertEqual(self.tried(calls), ["rev_620.70.06-2", REVISION])
        self.assertEqual(self.tried(calls, "load-pair"), [REVISION])
        self.assertNotIn(["modprobe", ["-q", "nouveau"]], calls)
        self.assertIn("rev_620.70.06-2: verification failed", result.stderr)

    def test_unloadable_revision_falls_back_to_the_previous_one(self):
        self.add_revision("rev_620.70.06-2")
        _, calls = self.run_activate(UNLOADABLE_REVISIONS=["rev_620.70.06-2"])
        self.assertEqual(self.tried(calls, "load-pair"), ["rev_620.70.06-2", REVISION])
        self.assertNotIn(["modprobe", ["-q", "nouveau"]], calls)
        record = json.loads((self.handoff / "handoff.json").read_text())
        self.assertEqual(record["revision"], REVISION)

    def test_partial_load_never_tries_another_revision(self):
        self.add_revision("rev_620.70.06-2")
        result, calls = self.run_activate(LOAD_CODE=2)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.tried(calls, "load-pair"), ["rev_620.70.06-2"])

    def test_a_unit_timeout_still_gets_a_display_driver(self):
        argv_tail = ["--after-stop", "--nvidia-module-path", str(self.root / "loaded")]
        for result, loaded, falls_back in (
            ("timeout", False, True),
            ("oom-kill", False, True),
            ("core-dump", False, True),
            ("timeout", True, False),
            ("success", False, False),
            ("exit-code", False, False),
        ):
            with self.subTest(result=result, loaded=loaded):
                self.enable()
                (self.root / "loaded").unlink(missing_ok=True)
                if loaded:
                    (self.root / "loaded").touch()
                self.log.unlink(missing_ok=True)
                self._write_cfg()
                run = subprocess.run(
                    [*self._activate_argv(), *argv_tail],
                    env=os.environ | {"SERVICE_RESULT": result},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(run.returncode, 0, run.stderr)
                probed = self.log.exists() and "modprobe" in self.log.read_text()
                self.assertEqual(probed, falls_back)
                self.assertEqual(self.modprobe_conf.exists(), not falls_back)

    def test_pin_restores_an_older_revision(self):
        self.add_revision("rev_620.70.06-2")
        self.pin.write_text(REVISION + "\n")
        _, calls = self.run_activate()
        self.assertEqual(self.tried(calls), [REVISION])

    def test_pin_to_a_missing_revision_is_ignored(self):
        self.add_revision("rev_620.70.06-2")
        self.pin.write_text("rev_620.70.06-9\n")
        result, calls = self.run_activate()
        self.assertIn("not downloaded", result.stderr)
        self.assertEqual(self.tried(calls, "load-pair"), ["rev_620.70.06-2"])

    def test_no_download_for_this_kernel_keeps_nouveau(self):
        shutil.rmtree(self.store / self.kernel)
        result, calls = self.run_activate()
        self.assertEqual(result.returncode, 1)
        self.assertIn("updatectl update", result.stderr)
        self.assertIn(["modprobe", ["-q", "nouveau"]], calls)
        self.assertFalse(self.modprobe_conf.exists())

    def test_unenrolled_key_keeps_nouveau_without_loading(self):
        result, calls = self.run_activate(
            MOK={"allow_activation": False, "status": "not_enrolled"}
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("mokutil --import", result.stderr)
        self.assertEqual(self.tried(calls), [])
        self.assertIn(["modprobe", ["-q", "nouveau"]], calls)

    def test_inconclusive_mok_check_leaves_the_decision_to_the_kernel(self):
        _, calls = self.run_activate(MOK={"allow_activation": False, "status": "error"})
        self.assertEqual(self.tried(calls, "load-pair"), [REVISION])

    def test_defaults_use_generic_firmware_path_and_libexec_helpers(self):
        module = runpy.run_path(str(SCRIPT))
        self.assertEqual(module["DEFAULT_FIRMWARE_DIR"], "/run/luminusos/firmware")
        self.assertEqual(
            module["DEFAULT_MODPROBE_CONF"], "/run/modprobe.d/luminusos-nvidia.conf"
        )
        self.assertEqual(
            module["DEFAULT_VERIFY_PAIR"], "/usr/libexec/luminusos/verify-pair"
        )
        self.assertEqual(
            module["DEFAULT_LOAD_PAIR"], "/usr/libexec/luminusos/load-pair"
        )

    def test_safe_mode_removes_blacklist_and_stays_inactive(self):
        self.enable()
        self.cmdline.write_text("quiet luminusos.nvidia=1 luminusos.safe-mode=1\n")
        result, calls = self.run_activate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"status": "inactive"})
        self.assertFalse(self.modprobe_conf.exists())
        self.assertEqual(calls, [])

    def test_not_selected_at_boot_stays_inactive_with_nouveau_untouched(self):
        self.enable()
        self.modprobe_conf.unlink()
        result, calls = self.run_activate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"status": "inactive"})
        self.assertEqual(calls, [])

    def test_symlinked_blacklist_is_not_a_selection(self):
        target = self.root / "target"
        target.write_text("blacklist nouveau\n")
        self.modprobe_conf.unlink()
        self.modprobe_conf.symlink_to(target)
        result, calls = self.run_activate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"status": "inactive"})
        self.assertEqual(calls, [])

    def test_refuses_to_load_while_nouveau_is_loaded(self):
        self.enable()
        self.nouveau_module.mkdir()
        result, calls = self.run_activate()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("nouveau is already loaded", result.stderr)
        self.assertEqual(calls, [])
        self.assertFalse(self.modprobe_conf.exists())
        self.assertFalse((self.handoff / "handoff.json").exists())

    def test_selection_needs_neither_kernel_argument_nor_marker(self):
        self.cmdline.write_text("quiet splash\n")
        result, calls = self.run_activate(VERIFY_CODE=1)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(calls[0][0], "verify-pair")
        self.assertIn(["modprobe", ["-q", "nouveau"]], calls)
        self.assertFalse(self.modprobe_conf.exists())

    def test_happy_path_verifies_loads_and_activates(self):
        self.enable()
        self._write_proc_nvidia()
        self._write_cfg()
        mknod_calls = []

        def fake_mknod(name, mode, dev, *, dir_fd=None):
            self.assertIsNotNone(dir_fd)
            fd = os.open(
                name,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                mode & 0o777,
                dir_fd=dir_fd,
            )
            os.close(fd)
            mknod_calls.append((name, mode, os.major(dev), os.minor(dev)))

        main = runpy.run_path(str(SCRIPT))["main"]
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            mock.patch.object(sys, "argv", self._activate_argv()),
            mock.patch.object(os, "mknod", side_effect=fake_mknod),
            mock.patch.object(sys, "stdout", stdout),
            mock.patch.object(sys, "stderr", stderr),
        ):
            code = main()
        self.assertEqual(code, 0, stderr.getvalue())
        self.assertEqual(json.loads(stdout.getvalue())["status"], "activated")
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual(
            [c[0] for c in calls],
            [
                "verify-pair",
                "modprobe",
                "modprobe",
                "modprobe",
                "load-pair",
                "restorecon",
                "ldconfig",
            ],
        )
        self.assertEqual(
            [c[1] for c in calls if c[0] == "modprobe"],
            [["-q", "video"], ["-q", "drm_display_helper"], ["-q", "drm_ttm_helper"]],
        )
        self.assertEqual(
            mknod_calls,
            [
                ("nvidiactl", stat.S_IFCHR | 0o666, 195, 255),
                ("nvidia-modeset", stat.S_IFCHR | 0o666, 195, 254),
                ("nvidia0", stat.S_IFCHR | 0o666, 195, 0),
                ("nvidia-uvm", stat.S_IFCHR | 0o666, 509, 0),
                ("nvidia-uvm-tools", stat.S_IFCHR | 0o666, 509, 1),
            ],
        )
        for name in (
            "nvidiactl",
            "nvidia-modeset",
            "nvidia0",
            "nvidia-uvm",
            "nvidia-uvm-tools",
        ):
            self.assertEqual(stat.S_IMODE((self.dev_dir / name).stat().st_mode), 0o666)
        self.assertEqual([c[1] for c in calls if c[0] == "ldconfig"], [["-X"]])
        self.assertEqual(
            self.firmware_param.read_bytes(), os.fsencode(self.firmware_dir)
        )
        self.assertTrue((self.extensions / "luminus-nvidia.raw").is_file())
        self.assertTrue((self.handoff / "runtime-activated.json").is_file())
        self.assertTrue(self.modprobe_conf.exists())

    def test_missing_device_majors_fails_activation_without_publishing_runtime(self):
        self.enable()
        self._write_proc_nvidia(
            devices_text=(
                "Character devices:\n"
                "  1 mem\n"
                "509 nvidia-uvm\n"
                "\nBlock devices:\n"
                "259 blkext\n"
            )
        )
        result, calls = self.run_activate()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("missing NVIDIA character device major(s)", result.stderr)
        self.assertIn("nvidia, nvidiactl, nvidia-modeset", result.stderr)
        self.assertFalse((self.extensions / "luminus-nvidia.raw").exists())
        self.assertFalse((self.handoff / "runtime-activated.json").exists())
        failure = json.loads((self.handoff / "runtime-handoff-failed.json").read_text())
        self.assertEqual(failure["stage"], "device-nodes")
        self.assertIn("missing NVIDIA character device major(s)", failure["cause"])
        self.assertNotIn(["modprobe", ["-q", "nouveau"]], calls)

    def test_device_nodes_failure_retry_re_runs_nodes_without_reloading_modules(self):
        self.enable()
        self._write_proc_nvidia(
            devices_text=(
                "Character devices:\n"
                "  1 mem\n"
                "509 nvidia-uvm\n"
                "\nBlock devices:\n"
                "259 blkext\n"
            )
        )
        run1, calls1 = self.run_activate()
        self.assertEqual(run1.returncode, 1)
        self.assertEqual(run1.stdout, "")
        self.assertTrue((self.handoff / "handoff.json").is_file())
        failure1 = json.loads(
            (self.handoff / "runtime-handoff-failed.json").read_text()
        )
        self.assertEqual(failure1["stage"], "device-nodes")
        self.assertEqual(
            [c[0] for c in calls1],
            ["verify-pair", "modprobe", "modprobe", "modprobe", "load-pair"],
        )

        self.log.unlink()
        run2, calls2 = self.run_activate()
        self.assertEqual(run2.returncode, 1)
        self.assertEqual(run2.stdout, "")
        self.assertIn("missing NVIDIA character device major(s)", run2.stderr)
        self.assertEqual(calls2, [])
        self.assertFalse((self.extensions / "luminus-nvidia.raw").exists())
        self.assertFalse((self.handoff / "runtime-activated.json").exists())
        failure2 = json.loads(
            (self.handoff / "runtime-handoff-failed.json").read_text()
        )
        self.assertEqual(failure2["stage"], "device-nodes")

        self._write_proc_nvidia()
        mknod_calls = []

        def fake_mknod(name, mode, dev, *, dir_fd=None):
            self.assertIsNotNone(dir_fd)
            fd = os.open(
                name,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                mode & 0o777,
                dir_fd=dir_fd,
            )
            os.close(fd)
            mknod_calls.append((name, mode, os.major(dev), os.minor(dev)))

        main = runpy.run_path(str(SCRIPT))["main"]
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            mock.patch.object(sys, "argv", self._activate_argv()),
            mock.patch.object(os, "mknod", side_effect=fake_mknod),
            mock.patch.object(sys, "stdout", stdout),
            mock.patch.object(sys, "stderr", stderr),
        ):
            code = main()
        self.assertEqual(code, 0, stderr.getvalue())
        self.assertEqual(json.loads(stdout.getvalue())["status"], "activated")
        calls3 = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual([c[0] for c in calls3], ["restorecon", "ldconfig"])
        self.assertEqual(
            mknod_calls,
            [
                ("nvidiactl", stat.S_IFCHR | 0o666, 195, 255),
                ("nvidia-modeset", stat.S_IFCHR | 0o666, 195, 254),
                ("nvidia0", stat.S_IFCHR | 0o666, 195, 0),
                ("nvidia-uvm", stat.S_IFCHR | 0o666, 509, 0),
                ("nvidia-uvm-tools", stat.S_IFCHR | 0o666, 509, 1),
            ],
        )
        self.assertFalse((self.handoff / "runtime-handoff-failed.json").exists())
        self.assertTrue((self.extensions / "luminus-nvidia.raw").is_file())
        self.assertTrue((self.handoff / "runtime-activated.json").is_file())

    def test_symlink_failure_record_is_rejected(self):
        self.enable()
        self.handoff.mkdir()
        (self.handoff / "handoff.json").write_text(
            json.dumps(
                {
                    "revision": REVISION,
                    "kernel": self.kernel,
                    "driver": "620.70.06",
                    "runtime_sha256": self.runtime_hash,
                    "early_sha256": "c" * 64,
                    "status": "loaded",
                }
            )
        )
        target = self.root / "fake-failure.json"
        target.write_text(json.dumps({"stage": "device-nodes", "cause": "x"}))
        (self.handoff / "runtime-handoff-failed.json").symlink_to(target)
        result, _ = self.run_activate()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertFalse((self.extensions / "luminus-nvidia.raw").exists())
        self.assertFalse((self.handoff / "runtime-activated.json").exists())

    def test_verify_failure_sanitizes_stderr_and_falls_back_to_nouveau(self):
        self.enable()
        result, calls = self.run_activate(
            VERIFY_CODE=1, VERIFY_ERR="bad\x1b[31m" + "x" * 260 + "\n"
        )
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("\x1b", result.stderr)
        self.assertIn("bad?[31m", result.stderr)
        self.assertFalse(self.modprobe_conf.exists())
        self.assertEqual(
            [c[0] for c in calls], ["verify-pair", "udevadm", "modprobe", "udevadm"]
        )
        self.assertEqual(calls[1], ["udevadm", ["control", "--reload"]])
        self.assertEqual(calls[2], ["modprobe", ["-q", "nouveau"]])
        self.assertIn("--settle", calls[3][1])
        self.assertFalse((self.extensions / "luminus-nvidia.raw").exists())

    def test_load_failure_exit_1_rolls_back_firmware_and_falls_back(self):
        self.enable()
        result, calls = self.run_activate(LOAD_CODE=1, LOAD_ERR="insmod EKEYREJECTED\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("insmod EKEYREJECTED", result.stderr)
        self.assertEqual(self.firmware_param.read_bytes(), b"\0")
        self.assertFalse(self.firmware_dir.exists())
        self.assertFalse(self.firmware_dir.parent.exists())
        self.assertFalse(self.modprobe_conf.exists())
        self.assertIn(["modprobe", ["-q", "nouveau"]], calls)
        self.assertFalse((self.extensions / "luminus-nvidia.raw").exists())

    def test_load_failure_exit_2_preserves_firmware_and_skips_nouveau(self):
        self.enable()
        result, calls = self.run_activate(LOAD_CODE=2, LOAD_ERR="partial\n")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(
            self.firmware_param.read_bytes(), os.fsencode(self.firmware_dir)
        )
        self.assertTrue(self.firmware_dir.is_dir())
        self.assertTrue(self.modprobe_conf.exists())
        self.assertNotIn(["modprobe", ["-q", "nouveau"]], calls)
        self.assertFalse((self.extensions / "luminus-nvidia.raw").exists())

    def test_unsafe_firmware_configuration_falls_back_to_nouveau(self):
        for kind in ("symlink", "conflict", "too-long", "dotdot"):
            with self.subTest(kind=kind):
                self.setUp()
                self.enable()
                if kind == "symlink":
                    target = self.root / "fw-target"
                    target.mkdir()
                    self.firmware_dir.parent.mkdir(parents=True)
                    self.firmware_dir.symlink_to(target, target_is_directory=True)
                elif kind == "conflict":
                    self.firmware_param.write_text("/third-party\n")
                elif kind == "too-long":
                    self.firmware_dir = self.root / ("a" * 260)
                else:
                    self.firmware_dir = Path(str(self.root) + "/a/../firmware")
                result, calls = self.run_activate()
                self.assertEqual(result.returncode, 1)
                self.assertNotIn("load-pair", [c[0] for c in calls])
                self.assertIn(["modprobe", ["-q", "nouveau"]], calls)
                if kind == "conflict":
                    self.assertEqual(self.firmware_param.read_text(), "/third-party\n")

    def test_create_nvidia_device_nodes_620_layout_and_umask_077(self):
        module = runpy.run_path(str(SCRIPT))
        self._write_proc_nvidia()
        preexisting = self.dev_dir / "nvidiactl"
        preexisting.touch()
        preexisting.chmod(0o600)

        mknod_calls = []
        observed_umasks = []

        def fake_mknod(name, mode, dev, *, dir_fd=None):
            self.assertIsNotNone(dir_fd)
            active_umask = os.umask(0)
            os.umask(active_umask)
            observed_umasks.append(active_umask)
            if name == "nvidiactl":
                raise FileExistsError
            fd = os.open(
                name,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
                dir_fd=dir_fd,
            )
            os.close(fd)
            mknod_calls.append((name, mode, os.major(dev), os.minor(dev)))

        existing_stat = mock.Mock(
            st_mode=stat.S_IFCHR | 0o600, st_rdev=os.makedev(195, 255)
        )

        old_umask = os.umask(0o077)
        try:
            with (
                mock.patch.object(os, "mknod", side_effect=fake_mknod),
                mock.patch.object(os, "lstat", return_value=existing_stat),
            ):
                nodes = module["create_nvidia_device_nodes"](
                    str(self.proc_dir), str(self.dev_dir), str(self.restorecon)
                )
            current_umask = os.umask(0o077)
            os.umask(current_umask)
        finally:
            os.umask(old_umask)

        self.assertEqual(observed_umasks, [0, 0, 0, 0, 0])
        self.assertEqual(current_umask, 0o077)
        self.assertEqual(
            mknod_calls,
            [
                ("nvidia-modeset", stat.S_IFCHR | 0o666, 195, 254),
                ("nvidia0", stat.S_IFCHR | 0o666, 195, 0),
                ("nvidia-uvm", stat.S_IFCHR | 0o666, 509, 0),
                ("nvidia-uvm-tools", stat.S_IFCHR | 0o666, 509, 1),
            ],
        )
        self.assertEqual(
            nodes,
            [
                str(self.dev_dir / name)
                for name in (
                    "nvidiactl",
                    "nvidia-modeset",
                    "nvidia0",
                    "nvidia-uvm",
                    "nvidia-uvm-tools",
                )
            ],
        )
        for node in nodes:
            self.assertEqual(stat.S_IMODE(Path(node).stat().st_mode), 0o666)
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual(calls, [["restorecon", ["--", *nodes]]])

    def test_create_nvidia_device_nodes_legacy_nvidia_frontend(self):
        module = runpy.run_path(str(SCRIPT))
        self._write_proc_nvidia(
            devices_text=(
                "Character devices:\n"
                "  1 mem\n"
                "195 nvidia-frontend\n"
                "509 nvidia-uvm\n"
                "\nBlock devices:\n"
                "259 blkext\n"
            )
        )
        mknod_calls = []

        def fake_mknod(name, mode, dev, *, dir_fd=None):
            self.assertIsNotNone(dir_fd)
            fd = os.open(
                name,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                mode & 0o777,
                dir_fd=dir_fd,
            )
            os.close(fd)
            mknod_calls.append((name, mode, os.major(dev), os.minor(dev)))

        with mock.patch.object(os, "mknod", side_effect=fake_mknod):
            nodes = module["create_nvidia_device_nodes"](
                str(self.proc_dir), str(self.dev_dir), str(self.restorecon)
            )
        self.assertEqual(
            mknod_calls,
            [
                ("nvidiactl", stat.S_IFCHR | 0o666, 195, 255),
                ("nvidia-modeset", stat.S_IFCHR | 0o666, 195, 254),
                ("nvidia0", stat.S_IFCHR | 0o666, 195, 0),
                ("nvidia-uvm", stat.S_IFCHR | 0o666, 509, 0),
                ("nvidia-uvm-tools", stat.S_IFCHR | 0o666, 509, 1),
            ],
        )
        self.assertEqual(len(nodes), 5)
        for node in nodes:
            self.assertEqual(stat.S_IMODE(Path(node).stat().st_mode), 0o666)
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual(calls, [["restorecon", ["--", *nodes]]])

    def test_create_nvidia_device_nodes_rejects_missing_majors_and_block_devices(self):
        module = runpy.run_path(str(SCRIPT))
        cases = (
            ("missing-devices-file", None, "missing proc devices file"),
            (
                "missing-nvidia",
                "Character devices:\n195 nvidiactl\n195 nvidia-modeset\n",
                "nvidia",
            ),
            (
                "missing-nvidiactl",
                "Character devices:\n195 nvidia\n195 nvidia-modeset\n",
                "nvidiactl",
            ),
            (
                "missing-nvidia-modeset",
                "Character devices:\n195 nvidia\n195 nvidiactl\n",
                "nvidia-modeset",
            ),
            (
                "zero-and-non-ascii-majors-ignored",
                ("Character devices:\n  0 nvidia\n² nvidiactl\n195 nvidia-modeset\n"),
                r"missing NVIDIA character device major\(s\)",
            ),
            (
                "block-devices-ignored",
                (
                    "Character devices:\n"
                    "  1 mem\n"
                    "\nBlock devices:\n"
                    "195 nvidia\n"
                    "195 nvidiactl\n"
                    "195 nvidia-modeset\n"
                    "509 nvidia-uvm\n"
                ),
                r"missing NVIDIA character device major\(s\)",
            ),
        )
        for case_name, devices_text, expected in cases:
            with self.subTest(case=case_name):
                self.setUp()
                if devices_text is not None:
                    self._write_proc_nvidia(devices_text=devices_text)
                with (
                    mock.patch.object(os, "mknod") as mknod_mock,
                    self.assertRaisesRegex(RuntimeError, expected),
                ):
                    module["create_nvidia_device_nodes"](
                        str(self.proc_dir), str(self.dev_dir), str(self.restorecon)
                    )
                mknod_mock.assert_not_called()

    def test_create_nvidia_device_nodes_gpu_minor_validation_and_fallbacks(self):
        module = runpy.run_path(str(SCRIPT))

        for bad_minor in ("248", "254", "255", "-1", "abc", "²"):
            with self.subTest(bad_minor=bad_minor):
                self.setUp()
                self._write_proc_nvidia(
                    gpu_infos={"0000:01:00.0": f"Device Minor: {bad_minor}\n"}
                )
                with (
                    mock.patch.object(os, "mknod") as mknod_mock,
                    self.assertRaisesRegex(
                        ValueError, "invalid NVIDIA GPU device minor"
                    ),
                ):
                    module["create_nvidia_device_nodes"](
                        str(self.proc_dir), str(self.dev_dir), str(self.restorecon)
                    )
                mknod_mock.assert_not_called()

        with self.subTest(case="no-gpu-dirs"):
            self.setUp()
            self._write_proc_nvidia(gpu_infos={})
            with (
                mock.patch.object(os, "mknod") as mknod_mock,
                self.assertRaisesRegex(RuntimeError, "no NVIDIA GPU device nodes"),
            ):
                module["create_nvidia_device_nodes"](
                    str(self.proc_dir), str(self.dev_dir), str(self.restorecon)
                )
            mknod_mock.assert_not_called()

        with self.subTest(case="multi-gpu-without-minor-does-not-fallback"):
            self.setUp()
            self._write_proc_nvidia(
                gpu_infos={
                    "0000:01:00.0": "Model: GPU0\n",
                    "0000:02:00.0": "Model: GPU1\n",
                }
            )
            with (
                mock.patch.object(os, "mknod") as mknod_mock,
                self.assertRaisesRegex(RuntimeError, "no NVIDIA GPU device nodes"),
            ):
                module["create_nvidia_device_nodes"](
                    str(self.proc_dir), str(self.dev_dir), str(self.restorecon)
                )
            mknod_mock.assert_not_called()

        with self.subTest(case="single-gpu-without-minor-falls-back-to-0-and-max-247"):
            self.setUp()
            self._write_proc_nvidia(
                devices_text=(
                    "Character devices:\n"
                    "195 nvidia\n"
                    "195 nvidiactl\n"
                    "195 nvidia-modeset\n"
                    "\nBlock devices:\n"
                    "509 nvidia-uvm\n"
                ),
                gpu_infos={"0000:01:00.0": "Model: Single GPU\n"},
            )
            mknod_calls = []

            def fake_mknod(name, mode, dev, *, dir_fd=None):
                fd = os.open(
                    name,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                    mode & 0o777,
                    dir_fd=dir_fd,
                )
                os.close(fd)
                mknod_calls.append((name, os.major(dev), os.minor(dev)))

            with mock.patch.object(os, "mknod", side_effect=fake_mknod):
                nodes = module["create_nvidia_device_nodes"](
                    str(self.proc_dir), str(self.dev_dir), str(self.restorecon)
                )
            self.assertEqual(
                mknod_calls,
                [
                    ("nvidiactl", 195, 255),
                    ("nvidia-modeset", 195, 254),
                    ("nvidia0", 195, 0),
                ],
            )
            self.assertEqual(len(nodes), 3)

            self.setUp()
            self._write_proc_nvidia(
                devices_text=(
                    "Character devices:\n"
                    "195 nvidia\n"
                    "195 nvidiactl\n"
                    "195 nvidia-modeset\n"
                ),
                gpu_infos={"0000:01:00.0": "Device Minor: 247\n"},
            )
            mknod_calls.clear()
            with mock.patch.object(os, "mknod", side_effect=fake_mknod):
                nodes = module["create_nvidia_device_nodes"](
                    str(self.proc_dir), str(self.dev_dir), str(self.restorecon)
                )
            self.assertIn(("nvidia247", 195, 247), mknod_calls)
            self.assertEqual(len(nodes), 3)

    def test_create_nvidia_device_nodes_multi_gpu_tab_padded_minors(self):
        module = runpy.run_path(str(SCRIPT))
        self._write_proc_nvidia(
            gpu_infos={
                "0000:01:00.0": "Model:\t\t NVIDIA GPU 0\nDevice Minor: \t 0\n",
                "0000:02:00.0": "Model:\t\t NVIDIA GPU 1\nDevice Minor: \t 1\n",
            }
        )
        mknod_calls = []

        def fake_mknod(name, mode, dev, *, dir_fd=None):
            fd = os.open(
                name,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                mode & 0o777,
                dir_fd=dir_fd,
            )
            os.close(fd)
            mknod_calls.append((name, mode, os.major(dev), os.minor(dev)))

        with mock.patch.object(os, "mknod", side_effect=fake_mknod):
            nodes = module["create_nvidia_device_nodes"](
                str(self.proc_dir), str(self.dev_dir), str(self.restorecon)
            )
        self.assertEqual(
            mknod_calls,
            [
                ("nvidiactl", stat.S_IFCHR | 0o666, 195, 255),
                ("nvidia-modeset", stat.S_IFCHR | 0o666, 195, 254),
                ("nvidia0", stat.S_IFCHR | 0o666, 195, 0),
                ("nvidia1", stat.S_IFCHR | 0o666, 195, 1),
                ("nvidia-uvm", stat.S_IFCHR | 0o666, 509, 0),
                ("nvidia-uvm-tools", stat.S_IFCHR | 0o666, 509, 1),
            ],
        )
        self.assertEqual(len(nodes), 6)
        for node in nodes:
            self.assertEqual(stat.S_IMODE(Path(node).stat().st_mode), 0o666)
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual(calls, [["restorecon", ["--", *nodes]]])

    def test_create_nvidia_device_nodes_rejects_bad_existing_node_and_unsafe_dev_dir(
        self,
    ):
        module = runpy.run_path(str(SCRIPT))

        with self.subTest(case="preexisting-symlink"):
            self.setUp()
            self._write_proc_nvidia()
            target = self.root / "symlink-target"
            target.write_text("do-not-chmod")
            target.chmod(0o600)
            (self.dev_dir / "nvidia-modeset").symlink_to(target)
            real_chmod = os.chmod
            chmod_names = []

            def track_chmod(name, mode, *, dir_fd=None):
                chmod_names.append(name)
                return real_chmod(name, mode, dir_fd=dir_fd)

            def fake_mknod(name, mode, dev, *, dir_fd=None):
                fd = os.open(
                    name,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                    mode & 0o777,
                    dir_fd=dir_fd,
                )
                os.close(fd)

            with (
                mock.patch.object(os, "mknod", side_effect=fake_mknod),
                mock.patch.object(os, "chmod", side_effect=track_chmod),
                self.assertRaisesRegex(
                    ValueError, "unexpected existing device node: nvidia-modeset"
                ),
            ):
                module["create_nvidia_device_nodes"](
                    str(self.proc_dir), str(self.dev_dir), str(self.restorecon)
                )
            self.assertNotIn("nvidia-modeset", chmod_names)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            self.assertFalse((self.dev_dir / "nvidiactl").exists())
            self.assertTrue((self.dev_dir / "nvidia-modeset").is_symlink())

        with self.subTest(case="wrong-major-minor"):
            self.setUp()
            self._write_proc_nvidia()
            real_chmod = os.chmod
            chmod_names = []

            def track_chmod(name, mode, *, dir_fd=None):
                chmod_names.append(name)
                return real_chmod(name, mode, dir_fd=dir_fd)

            def fake_mknod(name, mode, dev, *, dir_fd=None):
                if name == "nvidia-modeset":
                    raise FileExistsError
                fd = os.open(
                    name,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                    mode & 0o777,
                    dir_fd=dir_fd,
                )
                os.close(fd)

            wrong_stat = mock.Mock(
                st_mode=stat.S_IFCHR | 0o666, st_rdev=os.makedev(195, 253)
            )
            with (
                mock.patch.object(os, "mknod", side_effect=fake_mknod),
                mock.patch.object(os, "lstat", return_value=wrong_stat),
                mock.patch.object(os, "chmod", side_effect=track_chmod),
                self.assertRaisesRegex(
                    ValueError, "unexpected existing device node: nvidia-modeset"
                ),
            ):
                module["create_nvidia_device_nodes"](
                    str(self.proc_dir), str(self.dev_dir), str(self.restorecon)
                )
            self.assertNotIn("nvidia-modeset", chmod_names)
            self.assertFalse((self.dev_dir / "nvidiactl").exists())

        for bad_mode in (0o775, 0o777):
            with self.subTest(bad_dev_dir_mode=oct(bad_mode)):
                self.setUp()
                self._write_proc_nvidia()
                self.dev_dir.chmod(bad_mode)
                with (
                    mock.patch.object(os, "mknod") as mknod_mock,
                    self.assertRaisesRegex(
                        ValueError, "unsafe dev directory permissions"
                    ),
                ):
                    module["create_nvidia_device_nodes"](
                        str(self.proc_dir), str(self.dev_dir), str(self.restorecon)
                    )
                mknod_mock.assert_not_called()

    def test_sigterm_during_verify_forwards_term_without_nouveau_fallback(self):
        self.enable()
        ready = self.root / "verify-ready"
        caught = self.root / "verify-caught"
        self.verify.write_text(
            "#!/usr/bin/python3\n"
            "import pathlib, signal, time\n"
            f"def stop(*_): pathlib.Path({str(caught)!r}).write_text('term'); raise SystemExit(0)\n"
            "signal.signal(signal.SIGTERM, stop)\n"
            f"pathlib.Path({str(ready)!r}).write_text('ready')\n"
            "while True: time.sleep(1)\n"
        )
        self.verify.chmod(0o755)
        self._write_cfg()
        proc = subprocess.Popen(
            self._activate_argv(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 5
            while not ready.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(ready.exists())
            proc.send_signal(signal.SIGTERM)
            _, stderr = proc.communicate(timeout=10)
            self.assertEqual(proc.returncode, 1, stderr)
            self.assertTrue(caught.exists())
            self.assertTrue(self.modprobe_conf.exists())
            self.assertFalse(self.log.exists())
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def test_sigterm_during_load_forwards_term_and_records_partial_load(self):
        self.enable()
        ready = self.root / "load-ready"
        caught = self.root / "load-caught"
        self.load.write_text(
            "#!/usr/bin/python3\n"
            "import pathlib, signal, time\n"
            f"def stop(*_): pathlib.Path({str(caught)!r}).write_text('term'); raise SystemExit(0)\n"
            "signal.signal(signal.SIGTERM, stop)\n"
            f"pathlib.Path({str(ready)!r}).write_text('ready')\n"
            "while True: time.sleep(1)\n"
        )
        self.load.chmod(0o755)
        self._write_cfg()
        proc = subprocess.Popen(
            self._activate_argv(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 5
            while not ready.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(ready.exists())
            proc.send_signal(signal.SIGTERM)
            _, stderr = proc.communicate(timeout=10)
            self.assertEqual(proc.returncode, 2, stderr)
            self.assertTrue(caught.exists())
            self.assertTrue((self.handoff / "partial-load-failed.json").is_file())
            self.assertEqual(
                self.firmware_param.read_bytes(), os.fsencode(self.firmware_dir)
            )
            self.assertTrue(self.modprobe_conf.exists())
            self.assertFalse((self.extensions / "luminus-nvidia.raw").exists())
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    unittest.main()
