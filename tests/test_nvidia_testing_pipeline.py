import hashlib
import io
import json
import os
import signal
import struct
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import test_hardware_relay_archive as archive_tests
import test_nvidia_module_signer as signer_tests
from test_m20_candidate_receipt import example
from test_nvidia_early import python_tar, real_layout_entries

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / ".github/scripts/workflow")
)

import nvidia_testing_pipeline as pipeline


class PipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        signer_tests.NvidiaModuleSignerTests.setUpClass()

    @classmethod
    def tearDownClass(cls):
        signer_tests.NvidiaModuleSignerTests.tearDownClass()

    def setUp(self):
        self.fixture = signer_tests.NvidiaModuleSignerTests("runTest")
        self.fixture.setUp()
        self.original_signer = self.fixture.sign.read_text()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.root
        self.receipt = example()
        self.archive_fixture = archive_tests.ArchiveTests("runTest")
        self.archive_fixture.setUp()
        self.archive_fixture.target.update(
            version="45.abcdef123456",
            kernel=self.receipt["kernel"]["release"],
            manifest=self.receipt["manifest_digest"],
            kernel_devel_sha256=self.receipt["kernel_devel"]["sha256"],
        )
        self.source = self.root / "source.tar.gz"
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as archive:
            info = tarfile.TarInfo("source/LICENSE")
            info.size = 7
            archive.addfile(info, io.BytesIO(b"license"))
        self.source.write_bytes(out.getvalue())
        self.runtime = self.root / "runtime.raw"
        data = bytearray(1152)
        struct.pack_into("<I", data, 1024, 0xE0F5E1E2)
        self.runtime.write_bytes(data)
        self.files = {
            name: (self.fixture.modules / name).read_bytes()
            for name in pipeline.signer.MODULES
        }
        self.files["nvidia-firmware-ga10x-620.70.06.tar.gz"] = python_tar(
            real_layout_entries()
        )
        self.files["nvidia-runtime-620.70.06.tar.gz"] = b"runtime tar"
        self.files["source-and-notices.tar.gz"] = self.source.read_bytes()
        self.write_archive()

    def write_archive(self):
        fixture = self.archive_fixture
        fixture.files = {name: self.files[name] for name in pipeline.contract.FILES}
        fixture.target_shape = pipeline.contract.validate_untrusted_target(
            archive_tests.canonical(fixture.target)
        )
        fixture.manifest = archive_tests.canonical(
            {
                "schema": 1,
                "target": fixture.target,
                "producer": fixture.producer,
                "files": {
                    n: {"size": len(v), "sha256": archive_tests.digest(v)}
                    for n, v in fixture.files.items()
                },
            },
            newline=True,
        )
        raw = fixture.archive()
        self.archive = self.root / "candidate.tar"
        self.archive.write_bytes(raw)
        self.record = fixture.record(raw)

    def run_pipeline(self, **overrides):
        args = {
            "archive": self.archive,
            "target": self.archive_fixture.target_shape,
            "record": self.record,
            "receipt_raw": json.dumps(self.receipt).encode(),
            "expected_receipt": self.receipt,
            "expected_version": "45.abcdef123456",
            "runtime": self.runtime,
            "expected_runtime_sha256": archive_tests.digest(self.runtime.read_bytes()),
            "source": self.source,
            "output": self.root / "bundle",
            "sign_file": self.fixture.sign,
            "key": self.fixture.key,
            "cert": self.fixture.cert,
            "modinfo": self.fixture.modinfo,
        }
        args.update(overrides)
        return pipeline.build(**args)

    def assert_clean(self):
        self.assertFalse((self.root / "bundle").exists())
        self.assertFalse(
            any(
                p.name.startswith((".nvidia-pipeline-", ".nvidia-stage-"))
                for p in self.root.iterdir()
            )
        )

    def test_happy_path(self):
        result = self.run_pipeline()
        self.assertEqual(set(result["modules"]), set(pipeline.signer.MODULES))
        self.assertEqual(
            result["certificate_sha256"],
            hashlib.sha256(self.fixture.cert.read_bytes()).hexdigest(),
        )
        self.assertEqual(
            {p.name for p in (self.root / "bundle").iterdir()},
            {
                "early.cpio.gz",
                "runtime.raw",
                "source-and-notices.tar.gz",
                "pair-manifest.json",
            },
        )
        self.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_DFL)

    def test_identity_mismatches(self):
        for field, value in (
            ("kernel", "6.1-other.x86_64"),
            ("version", "45.111111111111"),
        ):
            with self.subTest(field=field):
                old = self.archive_fixture.target[field]
                self.archive_fixture.target[field] = value
                self.write_archive()
                with self.assertRaises(ValueError):
                    self.run_pipeline()
                self.assert_clean()
                self.archive_fixture.target[field] = old

    def test_wrong_abi_in_last_module_stops_before_any_signature(self):
        self.files[pipeline.signer.MODULES[-1]] = b"wrong kernel"
        self.write_archive()
        marker = self.root / "signed"
        self.fixture.sign.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 1\n")
        self.fixture.modinfo.write_text(
            "#!/usr/bin/env python3\n"
            "import pathlib,sys\n"
            "if sys.argv[2] == 'vermagic':\n"
            "    wrong = pathlib.Path(sys.argv[3]).read_bytes() == b'wrong kernel'\n"
            "    print('6.12.1-200.fc41.x86_64.extra SMP' if wrong else '6.12.1-200.fc41.x86_64 SMP')\n"
        )
        with self.assertRaisesRegex(ValueError, "vermagic"):
            self.run_pipeline()
        self.assertFalse(marker.exists())
        self.assert_clean()

    def test_signed_input(self):
        self.files["nvidia.ko"] += pipeline.signer.MAGIC
        self.write_archive()
        with self.assertRaises(ValueError):
            self.run_pipeline()
        self.assert_clean()

    def test_certificate_and_signing_failure(self):
        with self.assertRaises(ValueError):
            self.run_pipeline(cert=Path(self.fixture.keys.name) / "wrong.pem")
        self.fixture.sign.write_text("#!/bin/sh\nexit 1\n")
        with self.assertRaises(ValueError):
            self.run_pipeline()
        self.assert_clean()

    def test_bad_runtime_and_source(self):
        self.runtime.write_bytes(b"invalid")
        with self.assertRaises(ValueError):
            self.run_pipeline()
        self.assert_clean()
        self.runtime.write_bytes(
            b"\0" * 1024 + struct.pack("<I", 0xE0F5E1E2) + b"\0" * 124
        )
        self.source.write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            self.run_pipeline()
        self.source.unlink()
        with self.assertRaises((ValueError, OSError)):
            self.run_pipeline()
        self.assert_clean()

    def test_midflight_failure_cleans(self):
        old = signal.getsignal(signal.SIGTERM)
        with (
            patch.object(pipeline.early, "build", side_effect=RuntimeError("failed")),
            self.assertRaises(RuntimeError),
        ):
            self.run_pipeline()
        self.assertIs(signal.getsignal(signal.SIGTERM), old)
        self.assert_clean()

    def test_private_copies_and_directories_have_restrictive_modes(self):
        verify = pipeline.pair.verify_pair_bundle
        inspected = []

        def check(*args, **kwargs):
            stage = Path(args[1])
            if stage.name.startswith(".nvidia-stage-"):
                root = next(self.root.glob(".nvidia-pipeline-*"))
                directories = [root, root / "unsigned", root / "signed", stage]
                files = list((root / "unsigned").iterdir()) + [
                    root / pipeline.FIRMWARE,
                    stage / "runtime.raw",
                    stage / pipeline.SOURCE,
                ]
                self.assertTrue(
                    all(p.stat().st_mode & 0o777 == 0o700 for p in directories)
                )
                self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in files))
                inspected.append(True)
            return verify(*args, **kwargs)

        old = os.umask(0)
        try:
            with patch.object(pipeline.pair, "verify_pair_bundle", side_effect=check):
                self.run_pipeline()
        finally:
            os.umask(old)
        self.assertTrue(inspected)

    def test_sigterm_at_staging_verify_and_commit_sync(self):
        for where in ("verify", "sync"):
            with self.subTest(where=where):
                verify = pipeline.pair.verify_pair_bundle
                sync = pipeline.early.sync_directory

                def interrupt_verify(*args, where=where, verify=verify, **kwargs):
                    if where == "verify":
                        os.kill(os.getpid(), signal.SIGTERM)
                    return verify(*args, **kwargs)

                def interrupt_sync(path, where=where, sync=sync):
                    if (
                        where == "sync"
                        and Path(path) == self.root
                        and (self.root / "bundle").exists()
                    ):
                        os.kill(os.getpid(), signal.SIGTERM)
                    return sync(path)

                with (
                    patch.object(
                        pipeline.pair,
                        "verify_pair_bundle",
                        side_effect=interrupt_verify,
                    ),
                    patch.object(
                        pipeline.early, "sync_directory", side_effect=interrupt_sync
                    ),
                ):
                    try:
                        result = self.run_pipeline()
                    except InterruptedError:
                        self.assert_clean()
                    else:
                        self.assertNotEqual(where, "verify")
                        self.assertIn("manifest_sha256", result)
                        self.assertTrue(
                            (self.root / "bundle" / "pair-manifest.json").is_file()
                        )
                        import shutil

                        shutil.rmtree(self.root / "bundle")

    def test_real_nested_sigterm_handlers_and_second_signal_during_cleanup(self):
        for stage in ("signer", "early"):
            with self.subTest(stage=stage):
                ready_r, ready_w = os.pipe()
                ack_r, ack_w = os.pipe()
                marker = self.root / "sign-started"
                if stage == "signer":
                    self.fixture.sign.write_text(
                        "#!/usr/bin/env python3\n"
                        "import pathlib, time\n"
                        f"pathlib.Path({str(marker)!r}).write_text('started')\n"
                        "time.sleep(60)\n"
                    )
                pid = os.fork()
                if pid == 0:
                    os.close(ready_r)
                    os.close(ack_w)
                    tempfile.tempdir = str(self.root)
                    real_firmware = pipeline.early._firmware
                    real_remove = pipeline.shutil.rmtree

                    def sentinel(_signum, _frame):
                        pass

                    def pause_firmware(
                        path, ready_w=ready_w, real_firmware=real_firmware
                    ):
                        os.write(ready_w, b"R")
                        signal.pause()
                        return real_firmware(path)

                    def cleanup(
                        path,
                        *args,
                        ready_w=ready_w,
                        ack_r=ack_r,
                        real_remove=real_remove,
                        **kwargs,
                    ):
                        if Path(path).name.startswith(".nvidia-pipeline-"):
                            os.write(ready_w, b"C")
                            os.read(ack_r, 1)
                        return real_remove(path, *args, **kwargs)

                    signal.signal(signal.SIGTERM, sentinel)
                    try:
                        with (
                            patch.object(
                                pipeline.early, "_firmware", side_effect=pause_firmware
                            ),
                            patch.object(
                                pipeline.shutil, "rmtree", side_effect=cleanup
                            ),
                        ):
                            try:
                                self.run_pipeline()
                            except (InterruptedError, SystemExit):
                                pass
                        ok = signal.getsignal(signal.SIGTERM) is sentinel
                        ok &= not (self.root / "bundle").exists()
                        ok &= not any(
                            p.name.startswith(".nvidia-pipeline-")
                            for p in self.root.iterdir()
                        )
                        ok &= not any(
                            p.name.startswith(
                                (".nvidia-sign-", ".nvidia-early-", "nvidia-cert-")
                            )
                            for p in self.root.iterdir()
                        )
                        os.write(ready_w, b"Y" if ok else b"N")
                    finally:
                        os._exit(0)
                os.close(ready_w)
                os.close(ack_r)
                try:
                    if stage == "signer":
                        deadline = time.monotonic() + 10
                        while not marker.exists() and time.monotonic() < deadline:
                            time.sleep(0.01)
                        self.assertTrue(marker.exists())
                    else:
                        self.assertEqual(os.read(ready_r, 1), b"R")
                    os.kill(pid, signal.SIGTERM)
                    self.assertEqual(os.read(ready_r, 1), b"C")
                    os.kill(pid, signal.SIGTERM)
                    os.write(ack_w, b"1")
                    self.assertEqual(os.read(ready_r, 1), b"Y")
                    self.assertEqual(os.waitpid(pid, 0)[1], 0)
                finally:
                    os.close(ready_r)
                    os.close(ack_w)
                if marker.exists():
                    marker.unlink()
                if stage == "signer":
                    self.fixture.sign.write_text(self.original_signer)

    def test_final_verification_failure_removes_published_bundle(self):
        verify = pipeline.pair.verify_pair_bundle
        calls = 0

        def fail_final(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise ValueError("final verification failed")
            return verify(*args, **kwargs)

        with (
            patch.object(pipeline.pair, "verify_pair_bundle", side_effect=fail_final),
            self.assertRaisesRegex(ValueError, "final verification failed"),
        ):
            self.run_pipeline()
        self.assert_clean()

    def test_cleanup_failure_does_not_leave_published_bundle(self):
        remove = pipeline.shutil.rmtree
        failed = False

        def fail_once(path, *args, **kwargs):
            nonlocal failed
            if Path(path).name.startswith(".nvidia-pipeline-") and not failed:
                failed = True
                self.assertFalse((self.root / "bundle").exists())
                raise OSError("cleanup failed")
            return remove(path, *args, **kwargs)

        with (
            patch.object(pipeline.shutil, "rmtree", side_effect=fail_once),
            self.assertRaisesRegex(OSError, "cleanup failed"),
        ):
            self.run_pipeline()
        self.assert_clean()

    def test_sigterm_during_post_publication_verification(self):
        ready_r, ready_w = os.pipe()
        ack_r, ack_w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(ready_r)
            os.close(ack_w)
            verify = pipeline.pair.verify_pair_bundle
            calls = 0

            def pause_second(*args, **kwargs):
                nonlocal calls
                calls += 1
                if calls == 2:
                    if Path(args[1]) != self.root / "bundle":
                        os._exit(2)
                    os.write(ready_w, b"R")
                    os.read(ack_r, 1)
                return verify(*args, **kwargs)

            try:
                with patch.object(
                    pipeline.pair, "verify_pair_bundle", side_effect=pause_second
                ):
                    try:
                        result = self.run_pipeline()
                    except InterruptedError:
                        ok = not (self.root / "bundle").exists()
                    else:
                        ok = (
                            "manifest_sha256" in result
                            and (self.root / "bundle" / "pair-manifest.json").is_file()
                        )
                ok &= calls == 2
                os.write(ready_w, b"Y" if ok else b"N")
            finally:
                os._exit(0)
        os.close(ready_w)
        os.close(ack_r)
        try:
            self.assertEqual(os.read(ready_r, 1), b"R")
            os.kill(pid, signal.SIGTERM)
            os.write(ack_w, b"1")
            self.assertEqual(os.read(ready_r, 1), b"Y")
            self.assertEqual(os.waitpid(pid, 0)[1], 0)
        finally:
            os.close(ready_r)
            os.close(ack_w)

    def test_sigterm_during_build_and_cleanup_restores_handler(self):
        ready, writer = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(ready)
            original_rmtree = pipeline.shutil.rmtree

            def previous(_signum, _frame):
                pass

            def wait(*_args):
                os.write(writer, b"R")
                signal.pause()

            def cleanup(*args, **kwargs):
                if Path(args[0]).name.startswith(".nvidia-pipeline-"):
                    os.kill(os.getpid(), signal.SIGTERM)
                return original_rmtree(*args, **kwargs)

            signal.signal(signal.SIGTERM, previous)
            try:
                with (
                    patch.object(pipeline.early, "build", side_effect=wait),
                    patch.object(pipeline.shutil, "rmtree", side_effect=cleanup),
                ):
                    try:
                        self.run_pipeline()
                    except InterruptedError:
                        pass
                ok = signal.getsignal(signal.SIGTERM) is previous
                ok &= not (self.root / "bundle").exists()
                ok &= not any(
                    p.name.startswith(".nvidia-pipeline-") for p in self.root.iterdir()
                )
                os.write(writer, b"Y" if ok else b"N")
            finally:
                os._exit(0)
        os.close(writer)
        try:
            self.assertEqual(os.read(ready, 1), b"R")
            os.kill(pid, signal.SIGTERM)
            self.assertEqual(os.read(ready, 1), b"Y")
            _, status = os.waitpid(pid, 0)
            self.assertEqual(status, 0)
        finally:
            os.close(ready)


if __name__ == "__main__":
    unittest.main()
