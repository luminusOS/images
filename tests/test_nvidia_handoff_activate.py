import hashlib
import json
import os
import runpy
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "editions/workstation/files/system/usr/libexec/luminusos/nvidia-handoff-activate"
)


class ActivationTests(unittest.TestCase):
    def test_missing_handoff_is_inactive(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [str(SCRIPT), "--handoff-dir", f"{directory}/missing"],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), {"status": "inactive"})

    def test_empty_handoff_is_inactive(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [str(SCRIPT), "--handoff-dir", directory],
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
            digest = "sha256:" + "a" * 64
            kernel = "6.12.1"
            runtime = bytearray(1152)
            runtime[1024:1028] = bytes.fromhex("e2e1f5e0")
            runtime_hash = hashlib.sha256(runtime).hexdigest()
            source = store / digest[7:] / kernel
            source.mkdir(parents=True)
            (source / "runtime.raw").write_bytes(runtime)
            (handoff / "handoff.json").write_text(
                json.dumps(
                    {
                        "digest": digest,
                        "kernel": kernel,
                        "driver": "620.70.06",
                        "runtime_sha256": runtime_hash,
                        "early_sha256": "b" * 64,
                        "status": "loaded",
                    }
                )
            )
            result = subprocess.run(
                [
                    str(SCRIPT),
                    "--handoff-dir",
                    str(handoff),
                    "--store",
                    str(store),
                    "--extensions-dir",
                    str(extensions),
                    "--booted-digest",
                    digest,
                    "--booted-kernel",
                    kernel,
                    "--sysext-cmd",
                    "/bin/true",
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
        self.digest = "sha256:" + "a" * 64
        self.kernel = "6.12.1"
        self.source = self.store / self.digest[7:] / self.kernel
        self.source.mkdir(parents=True)
        self.raw = self.source / "runtime.raw"
        image = bytearray(1152)
        image[1024:1028] = bytes.fromhex("e2e1f5e0")
        self.raw.write_bytes(image)
        self.record = {
            "digest": self.digest,
            "kernel": self.kernel,
            "driver": "620.70.06",
            "runtime_sha256": hashlib.sha256(image).hexdigest(),
            "early_sha256": "b" * 64,
            "status": "loaded",
        }
        self.write_record()
        self.command = [
            str(SCRIPT),
            "--handoff-dir",
            str(self.handoff),
            "--extensions-dir",
            str(self.extensions),
            "--store",
            str(self.store),
            "--booted-kernel",
            self.kernel,
            "--booted-digest",
            self.digest,
            "--sysext-cmd",
            "/bin/true",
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

    def test_digest_mismatch(self):
        self.record["digest"] = "sha256:" + "c" * 64
        self.write_record()
        self.assert_rejected("booted digest mismatch")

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

    def test_bootc_status_and_minimal_refresh_environment(self):
        marker = self.root / "environment.json"
        fake_bootc = self.root / "bootc"
        fake_bootc.write_text(
            "#!/usr/bin/python3\n"
            "import json, sys\n"
            "assert sys.argv[1:] == ['status', '--json']\n"
            f"print({json.dumps({'status': {'booted': {'image': {'imageDigest': self.digest}}}})!r})\n"
        )
        fake_bootc.chmod(0o755)
        fake_sysext = self.root / "sysext"
        fake_sysext.write_text(
            "#!/usr/bin/python3\n"
            "import json, os, sys\n"
            "assert sys.argv[1:] == ['refresh']\n"
            f"open({str(marker)!r}, 'w').write(json.dumps(dict(os.environ)))\n"
        )
        fake_sysext.chmod(0o755)
        command = self.command.copy()
        index = command.index("--booted-digest")
        del command[index : index + 2]
        command += ["--bootc-cmd", str(fake_bootc)]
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
            f"with open({str(marker)!r}, 'a') as output: output.write('refresh\\n')\n"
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


if __name__ == "__main__":
    unittest.main()
