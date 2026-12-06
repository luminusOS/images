import gzip
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import signal
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
LOADER = (
    ROOT
    / "editions/workstation/files/system/usr/lib/dracut/modules.d/95luminus-nvidia/load-pair"
)
SPEC = importlib.util.spec_from_file_location(
    "nvidia_early", ROOT / ".github/scripts/workflow/nvidia_early.py"
)
early = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(early)


class LoaderTests(unittest.TestCase):
    def load_script(self):
        source = importlib.machinery.SourceFileLoader("loader_test", str(LOADER))
        spec = importlib.util.spec_from_loader("loader_test", source)
        module = importlib.util.module_from_spec(spec)
        source.exec_module(module)
        return module

    def args(self):
        return [
            str(LOADER),
            "--snapshot-dir",
            str(self.snapshot),
            "--digest",
            self.digest,
            "--image-digest",
            self.image_digest,
            "--kernel",
            "test-kernel",
            "--handoff-dir",
            str(self.handoff),
            "--firmware-dir",
            str(self.firmware),
            "--insmod",
            str(self.insmod),
            "--probe-gate",
            str(self.gate),
        ]

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.image_digest = "sha256:" + "a" * 64
        self.snapshot = self.root / "snapshot"
        self.snapshot.mkdir(mode=0o700)
        self.handoff = self.root / "handoff"
        self.handoff.mkdir()
        self.firmware = self.root / "firmware"
        self.firmware.mkdir()
        modules = self.root / "modules"
        blobs = self.root / "blobs"
        modules.mkdir()
        blobs.mkdir()
        for name in early.MODULES:
            (modules / name).write_bytes(b"module" + early.SIGNATURE)
        for name in early.FIRMWARE:
            (blobs / name).write_bytes(name.encode())
        early.build(modules, blobs, "test-kernel", self.snapshot / "early.cpio.gz")
        runtime = bytearray(1152)
        runtime[1024:1028] = b"\xe2\xe1\xf5\xe0"
        (self.snapshot / "runtime.raw").write_bytes(runtime)
        self.log = self.root / "log"
        self.insmod = self.root / "insmod"
        self.insmod.write_text(
            "#!/bin/sh\n"
            f'echo "${{1##*/}}" >> "{self.log}"\n'
            '[ "${1##*/}" != "${FAIL_MODULE:-}" ]\n'
        )
        self.insmod.chmod(0o755)
        self.gate = self.root / "gate"
        self.gate.write_text(f'#!/bin/sh\necho "$1" >> "{self.log}"\nexit 0\n')
        self.gate.chmod(0o755)
        self.write_manifest()

    def write_manifest(self):
        def artifact(name):
            data = (self.snapshot / name).read_bytes()
            return {
                "filename": name,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }

        self.manifest = {
            "schema_version": 1,
            "feature": "nvidia",
            "kernel_release": "test-kernel",
            "driver_version": early.DRIVER,
            "early_cpio_gz": artifact("early.cpio.gz"),
            "runtime_raw": artifact("runtime.raw"),
        }
        self.save_manifest()

    def save_manifest(self):
        data = json.dumps(self.manifest).encode()
        (self.snapshot / "pair-manifest.json").write_bytes(data)
        self.digest = hashlib.sha256(data).hexdigest()
        (self.snapshot / "binding.json").write_text(
            json.dumps(
                {
                    "schema": 1,
                    "image_digest": self.image_digest,
                    "architecture": "x86_64",
                    "version": "45.0123456789ab",
                    "kernel": "test-kernel",
                    "snapshot_sha256": "c" * 64,
                    "pair_manifest_sha256": self.digest,
                }
            )
        )

    def run_loader(self):
        return subprocess.run(
            [
                str(LOADER),
                "--snapshot-dir",
                str(self.snapshot),
                "--digest",
                self.digest,
                "--image-digest",
                self.image_digest,
                "--kernel",
                "test-kernel",
                "--handoff-dir",
                str(self.handoff),
                "--firmware-dir",
                str(self.firmware),
                "--insmod",
                str(self.insmod),
                "--probe-gate",
                str(self.gate),
            ],
            check=False,
            capture_output=True,
            text=True,
        )

    def test_help(self):
        result = subprocess.run(
            [str(LOADER), "--help"], capture_output=True, check=False
        )
        self.assertEqual(result.returncode, 0)

    def test_probe_gate_is_required(self):
        result = subprocess.run(
            self.args()[:-2], capture_output=True, text=True, check=False
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("--probe-gate", result.stderr)
        self.assertFalse(self.log.exists())

    def test_fsync_failure_after_handoff_rename_releases_gate(self):
        loader = self.load_script()
        real_fsync = os.fsync
        observed = []

        def fsync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                observed.append((self.handoff / "handoff.json").exists())
                raise OSError("directory fsync failed")
            real_fsync(fd)

        with (
            mock.patch.object(loader.sys, "argv", self.args()),
            mock.patch.object(loader.os, "fsync", side_effect=fsync),
        ):
            result = loader.main()
        self.assertEqual(observed, [True])
        self.assertEqual(result, 1)
        self.assertFalse((self.handoff / "handoff.json").exists())
        self.assertEqual(self.log.read_text().splitlines(), ["release"])

    def test_real_insmod_receives_term_and_ignorer_receives_kill(self):
        for ignore in (False, True):
            with self.subTest(ignore=ignore):
                loader = self.load_script()
                loader.INSMOD_TIMEOUT = 0.5
                ready = self.root / "ready"
                received = self.root / "received"
                self.insmod.write_text(
                    "#!/usr/bin/python3\n"
                    "import signal, time\n"
                    "from pathlib import Path\n"
                    + (
                        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                        if ignore
                        else f"def stop(*args):\n Path({str(received)!r}).write_text('term')\n raise SystemExit(0)\n"
                        "signal.signal(signal.SIGTERM, stop)\n"
                    )
                    + f"Path({str(ready)!r}).write_text('ready')\n"
                    "while True: time.sleep(1)\n"
                )
                real_popen = subprocess.Popen
                real_killpg = os.killpg
                children = []
                before_kill = []

                def popen(*args, _popen=real_popen, _children=children, **kwargs):
                    proc = _popen(*args, **kwargs)
                    _children.append(proc)
                    return proc

                def killpg(
                    pid,
                    sig,
                    _received=received,
                    _children=children,
                    _before=before_kill,
                    _killpg=real_killpg,
                ):
                    if sig == signal.SIGKILL:
                        _before.append((_received.exists(), _children[0].poll()))
                    return _killpg(pid, sig)

                try:
                    with (
                        mock.patch.object(loader.sys, "argv", self.args()),
                        mock.patch.object(
                            loader.subprocess, "Popen", side_effect=popen
                        ),
                        mock.patch.object(loader.os, "killpg", side_effect=killpg),
                    ):
                        result = loader.main()
                    self.assertTrue(ready.exists())
                    self.assertEqual(result, 2)
                    self.assertEqual(before_kill[0][0], not ignore)
                    self.assertEqual(
                        children[0].returncode, -signal.SIGKILL if ignore else 0
                    )
                    self.assertFalse(self.log.exists())
                finally:
                    for child in children:
                        if child.poll() is None:
                            child.kill()
                            child.wait()
                    ready.unlink(missing_ok=True)
                    received.unlink(missing_ok=True)
                    for path in self.handoff.iterdir():
                        path.unlink()
                    firmware = self.firmware / "nvidia" / early.DRIVER
                    if firmware.exists():
                        for path in firmware.iterdir():
                            path.unlink()
                        firmware.rmdir()

    def test_happy_path(self):
        result = self.run_loader()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.log.read_text().splitlines(),
            ["nvidia.ko", "nvidia-modeset.ko", "nvidia-drm.ko", "nvidia-uvm.ko"],
        )
        self.assertEqual(
            json.loads((self.handoff / "handoff.json").read_text())["status"], "loaded"
        )
        for name in early.FIRMWARE:
            path = self.firmware / "nvidia" / early.DRIVER / name
            self.assertEqual(path.read_bytes(), name.encode())
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)

    def test_insmod_failure_before_or_after_first_success(self):
        for module, code in (("nvidia.ko", 1), ("nvidia-modeset.ko", 2)):
            with self.subTest(module=module):
                self.insmod.write_text(
                    f'#!/bin/sh\necho "${{1##*/}}" >> "{self.log}"\n'
                    f'[ "${{1##*/}}" != "{module}" ]\n'
                )
                result = self.run_loader()
                self.assertEqual(result.returncode, code, result.stderr)
                if code == 1:
                    self.assertIn("release", self.log.read_text())
                    self.assertFalse((self.handoff / "handoff.json").exists())
                else:
                    self.assertNotIn("release", self.log.read_text())
                    marker = json.loads(
                        (self.handoff / "partial-load-failed.json").read_text()
                    )
                    self.assertEqual(marker["loaded_modules"], ["nvidia.ko"])
                    self.assertEqual(marker["failed_module"], module)
                if self.log.exists():
                    self.log.unlink()

    def test_invalid_runtime_calls_release(self):
        (self.snapshot / "runtime.raw").write_bytes(b"x" * 1152)
        self.write_manifest()
        result = self.run_loader()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.log.read_text().strip(), "release")

    def test_hostile_entries(self):
        original = gzip.decompress((self.snapshot / "early.cpio.gz").read_bytes())
        trailer = early._entry("TRAILER!!!", b"", 0, 0)
        for name, mode, content, message in (
            ("../escape", early.FILE_MODE, b"x", "unsafe cpio path: ../escape"),
            ("/absolute", early.FILE_MODE, b"x", "unsafe cpio path: /absolute"),
            ("extra", early.FILE_MODE, b"x", "unexpected cpio entry: extra"),
            ("usr", stat.S_IFLNK | 0o777, b"target", "invalid cpio mode 120777: usr"),
            ("usr", stat.S_IFIFO | 0o644, b"", "invalid cpio mode 10644: usr"),
            ("usr", stat.S_IFCHR | 0o644, b"", "invalid cpio mode 20644: usr"),
        ):
            with self.subTest(name=name, mode=mode):
                self.log.unlink(missing_ok=True)
                archive = early._entry(name, content, mode, 123) + original
                (self.snapshot / "early.cpio.gz").write_bytes(gzip.compress(archive))
                self.write_manifest()
                result = self.run_loader()
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(message, result.stderr)
                self.assertEqual(self.log.read_text().splitlines(), ["release"])
        self.assertTrue(original.endswith(trailer))

    def test_snapshot_rejections(self):
        for name, kind in (
            ("early.cpio.gz", "symlink"),
            ("runtime.raw", "symlink"),
            ("runtime.raw", "fifo"),
            ("early.cpio.gz", "hardlink"),
        ):
            with self.subTest(name=name, kind=kind):
                self.log.unlink(missing_ok=True)
                path = self.snapshot / name
                saved = path.read_bytes()
                path.unlink()
                other = self.root / "other"
                if kind == "symlink":
                    other.write_bytes(saved)
                    path.symlink_to(other)
                elif kind == "fifo":
                    os.mkfifo(path)
                else:
                    other.write_bytes(saved)
                    os.link(other, path)
                result = self.run_loader()
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(self.log.read_text().splitlines(), ["release"])
                path.unlink()
                other.unlink(missing_ok=True)
                path.write_bytes(saved)

    def test_hash_kernel_and_release_failure(self):
        for key in ("hash", "kernel"):
            with self.subTest(key=key):
                self.write_manifest()
                if key == "hash":
                    self.manifest["runtime_raw"]["sha256"] = "0" * 64
                else:
                    self.manifest["kernel_release"] = "other"
                self.save_manifest()
                self.gate.write_text("#!/bin/sh\nexit 9\n")
                result = self.run_loader()
                self.assertEqual(result.returncode, 1)
                self.assertIn("mismatch", result.stderr)
                self.assertIn("release failed", result.stderr)

    def test_bounded_decompression(self):
        source = importlib.machinery.SourceFileLoader("loader", str(LOADER))
        spec = importlib.util.spec_from_loader("loader", source)
        loader = importlib.util.module_from_spec(spec)
        source.exec_module(loader)
        loader.UNCOMPRESSED_LIMIT = 1024
        with self.assertRaisesRegex(ValueError, "gzip uncompressed size exceeds limit"):
            loader.unpack(gzip.compress(b"\0" * 2048), "test-kernel")

    def test_first_insmod_timeout_is_indeterminate(self):
        loader = self.load_script()
        original_handler = signal.getsignal(signal.SIGTERM)
        original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        process = mock.Mock(pid=12345)
        process.wait.side_effect = [subprocess.TimeoutExpired("insmod", 30), 0, 0]
        with (
            mock.patch.object(loader.sys, "argv", self.args()),
            mock.patch.object(loader.subprocess, "Popen", return_value=process),
            mock.patch.object(loader.os, "killpg") as killpg,
        ):
            result = loader.main()
        self.assertEqual(result, 2)
        marker = json.loads((self.handoff / "partial-load-failed.json").read_text())
        self.assertEqual(marker["reason"], "timeout")
        self.assertEqual(marker["failed_module"], "nvidia.ko")
        self.assertFalse(self.log.exists())
        self.assertFalse(list(self.firmware.glob(".load-pair-*")))
        self.assertEqual(
            killpg.call_args_list,
            [mock.call(12345, signal.SIGTERM), mock.call(12345, signal.SIGKILL)],
        )
        self.assertEqual(signal.getsignal(signal.SIGTERM), original_handler)
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), original_mask)

    def test_sigterm_before_insmod_restores_signal_state(self):
        loader = self.load_script()
        original_handler = signal.getsignal(signal.SIGTERM)
        original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())

        def interrupt(_args):
            os.kill(os.getpid(), signal.SIGTERM)

        with (
            mock.patch.object(loader.sys, "argv", self.args()),
            mock.patch.object(loader, "snapshot", side_effect=interrupt),
        ):
            result = loader.main()
        self.assertEqual(result, 1)
        self.assertEqual(self.log.read_text().strip(), "release")
        self.assertFalse(list(self.handoff.iterdir()))
        self.assertFalse(list(self.firmware.iterdir()))
        self.assertEqual(signal.getsignal(signal.SIGTERM), original_handler)
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), original_mask)

    def test_sigterm_during_insmod_is_indeterminate(self):
        ready = self.root / "ready"
        self.insmod.write_text(f"#!/bin/sh\ntouch '{ready}'\nexec sleep 60\n")
        process = subprocess.Popen(
            self.args(), stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        try:
            deadline = time.monotonic() + 10
            while (
                not ready.exists()
                and process.poll() is None
                and time.monotonic() < deadline
            ):
                time.sleep(0.01)
            self.assertTrue(ready.exists())
            process.send_signal(signal.SIGTERM)
            _, stderr = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 2, stderr)
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()
        marker = json.loads((self.handoff / "partial-load-failed.json").read_text())
        self.assertEqual(marker["reason"], "interrupted")
        self.assertEqual(marker["failed_module"], "nvidia.ko")
        self.assertFalse(self.log.exists())
        self.assertFalse(list(self.firmware.glob(".load-pair-*")))

    def test_sigterm_during_insmod_restores_signal_state(self):
        loader = self.load_script()
        original_handler = signal.getsignal(signal.SIGTERM)
        original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        process = mock.Mock(pid=12345)

        waits = iter([True, False, False])

        def interrupt(*_args, **_kwargs):
            if next(waits):
                os.kill(os.getpid(), signal.SIGTERM)
            return 0

        process.wait.side_effect = interrupt
        with (
            mock.patch.object(loader.sys, "argv", self.args()),
            mock.patch.object(loader.subprocess, "Popen", return_value=process),
            mock.patch.object(loader.os, "killpg"),
        ):
            result = loader.main()
        self.assertEqual(result, 2)
        marker = json.loads((self.handoff / "partial-load-failed.json").read_text())
        self.assertEqual(marker["reason"], "interrupted")
        self.assertEqual(signal.getsignal(signal.SIGTERM), original_handler)
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), original_mask)

    def test_insmod_killed_by_signal_is_indeterminate(self):
        loader = self.load_script()
        process = mock.Mock(pid=12345)
        process.wait.side_effect = [-signal.SIGTERM, -signal.SIGTERM, -signal.SIGTERM]
        with (
            mock.patch.object(loader.sys, "argv", self.args()),
            mock.patch.object(loader.subprocess, "Popen", return_value=process),
            mock.patch.object(loader.os, "killpg"),
        ):
            result = loader.main()
        self.assertEqual(result, 2)
        marker = json.loads((self.handoff / "partial-load-failed.json").read_text())
        self.assertEqual(marker["reason"], "interrupted")
        self.assertFalse(self.log.exists())

    def test_cleanup_failure_preserves_primary_error_and_signal_state(self):
        loader = self.load_script()
        original_handler = signal.getsignal(signal.SIGTERM)
        original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        with (
            mock.patch.object(loader.sys, "argv", self.args()),
            mock.patch.object(
                loader, "run_insmod", side_effect=ValueError("primary failure")
            ),
            mock.patch.object(
                loader.shutil, "rmtree", side_effect=RuntimeError("cleanup failure")
            ),
            mock.patch("sys.stderr", new_callable=io.StringIO) as stderr,
        ):
            result = loader.main()
        self.assertEqual(result, 1)
        self.assertIn("primary failure", stderr.getvalue())
        self.assertIn("cleanup failure", stderr.getvalue())
        self.assertEqual(signal.getsignal(signal.SIGTERM), original_handler)
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), original_mask)

    def test_sigterm_during_cleanup_preserves_primary_error(self):
        loader = self.load_script()
        original_handler = signal.getsignal(signal.SIGTERM)
        original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        real_rmtree = loader.shutil.rmtree
        fired = False

        def interrupt_cleanup(path):
            nonlocal fired
            if not fired:
                fired = True
                os.kill(os.getpid(), signal.SIGTERM)
            real_rmtree(path)

        with (
            mock.patch.object(loader.sys, "argv", self.args()),
            mock.patch.object(
                loader, "run_insmod", side_effect=ValueError("primary failure")
            ),
            mock.patch.object(loader.shutil, "rmtree", side_effect=interrupt_cleanup),
            mock.patch("sys.stderr", new_callable=io.StringIO) as stderr,
        ):
            result = loader.main()
        self.assertEqual(result, 1)
        self.assertIn("primary failure", stderr.getvalue())
        self.assertEqual(self.log.read_text().strip(), "release")
        self.assertEqual(signal.getsignal(signal.SIGTERM), original_handler)
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), original_mask)

    def test_duplicate_hardlink_and_unsigned_module(self):
        original = gzip.decompress((self.snapshot / "early.cpio.gz").read_bytes())
        module_path = "usr/lib/modules/test-kernel/extra/nvidia/nvidia.ko"
        hardlink = bytearray(
            early._entry(module_path, b"x" + early.SIGNATURE, early.FILE_MODE, 1)
        )
        hardlink[38:46] = b"00000002"
        archives = (
            (
                early._entry("usr", b"", early.DIRECTORY_MODE, 999) + original,
                "duplicate cpio entry: usr",
            ),
            (bytes(hardlink) + original, f"invalid cpio nlink 2: {module_path}"),
            (
                original.replace(
                    b"module" + early.SIGNATURE,
                    b"module" + b"x" * len(early.SIGNATURE),
                    1,
                ),
                "unsigned module:",
            ),
        )
        for archive, message in archives:
            with self.subTest(message=message):
                self.log.unlink(missing_ok=True)
                (self.snapshot / "early.cpio.gz").write_bytes(gzip.compress(archive))
                self.write_manifest()
                result = self.run_loader()
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(message, result.stderr)
                self.assertEqual(self.log.read_text().splitlines(), ["release"])
