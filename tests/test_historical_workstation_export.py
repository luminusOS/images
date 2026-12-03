import gzip
import hashlib
import importlib.util
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
import warnings
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from test_historical_workstation_executor import ExecutorTests, executor
from test_oci_layout import CONFIG, LAYER, REF, blob, encoded, sample, store_manifest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "historical_workstation_export",
    ROOT / ".github/scripts/workflow/historical_workstation_export.py",
)
exporter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(exporter)
exporter.executor = executor


class ExportTests(ExecutorTests):
    def transport_identity(self):
        return {
            "repository_id": self.env["GITHUB_REPOSITORY_ID"],
            "run_id": self.env["GITHUB_RUN_ID"],
            "run_attempt": self.env["GITHUB_RUN_ATTEMPT"],
            "workflow_sha": self.env["GITHUB_SHA"],
        }

    def test_supervisor_packs_verified_oci_before_removing_workspace(self):
        self.prepare()
        root = executor.workspace(self.env)
        output = root.parent / (root.name + "-transport")
        _, fake = self.fake_run()
        with mock.patch.object(exporter, "run_command", side_effect=fake):
            facts = exporter.export_and_pack(self.env, ROOT, self.transport_identity())
        self.assertFalse(root.exists())
        archive = output / "workstation-oci.zip"
        self.assertTrue(archive.is_file())
        self.assertEqual(
            hashlib.sha256(archive.read_bytes()).hexdigest(), facts["archive_sha256"]
        )
        with zipfile.ZipFile(archive) as contents:
            names = contents.namelist()
            self.assertIn("index.json", names)
            self.assertTrue(
                all(
                    name in ("index.json", "oci-layout")
                    or name.startswith("blobs/sha256/")
                    for name in names
                )
            )
            self.assertTrue(all(root.name not in name for name in names))

    def test_supervisor_rejects_truncated_zip_with_matching_byte_facts(self):
        self.prepare()
        root = executor.workspace(self.env)
        _, fake = self.fake_run()
        pack = exporter.transport.pack

        def truncated_pack(identity, layout, output, expected_digest):
            facts = pack(identity, layout, output, expected_digest)
            archive = output / "workstation-oci.zip"
            raw = archive.read_bytes()[:-32]
            archive.write_bytes(raw)
            facts["archive_sha256"] = hashlib.sha256(raw).hexdigest()
            facts["archive_size"] = str(len(raw))
            return facts

        with (
            mock.patch.object(exporter, "run_command", side_effect=fake),
            mock.patch.object(exporter.transport, "pack", side_effect=truncated_pack),
            self.assertRaises((ValueError, OSError, zipfile.BadZipFile)),
        ):
            exporter.export_and_pack(self.env, ROOT, self.transport_identity())
        self.assertTrue(root.exists())
        with self.assertRaises(RuntimeError):
            exporter.cleanup(self.env)

    def test_supervisor_rejects_changed_or_unexpected_zip_members(self):
        for corruption in ("blob", "extra", "duplicate"):
            with self.subTest(corruption=corruption):
                self.prepare()
                root = executor.workspace(self.env)
                output = root.parent / (root.name + "-transport")
                _, fake = self.fake_run()
                pack = exporter.transport.pack

                def corrupt_pack(
                    identity,
                    layout,
                    destination,
                    expected_digest,
                    *,
                    pack=pack,
                    corruption=corruption,
                ):
                    facts = pack(identity, layout, destination, expected_digest)
                    target = destination / "workstation-oci.zip"
                    with zipfile.ZipFile(target) as original:
                        entries = [
                            (name, original.read(name)) for name in original.namelist()
                        ]
                    buffer = io.BytesIO()
                    with (
                        warnings.catch_warnings(),
                        zipfile.ZipFile(buffer, "w") as altered,
                    ):
                        warnings.simplefilter("ignore", UserWarning)
                        changed = False
                        for name, data in entries:
                            if (
                                corruption == "blob"
                                and name.startswith("blobs/")
                                and not changed
                            ):
                                data = b"x" + data[1:]
                                changed = True
                            altered.writestr(name, data)
                        if corruption == "extra":
                            altered.writestr("private-extra", b"x")
                        if corruption == "duplicate":
                            altered.writestr(entries[0][0], entries[0][1])
                    raw = buffer.getvalue()
                    target.write_bytes(raw)
                    facts["archive_sha256"] = hashlib.sha256(raw).hexdigest()
                    facts["archive_size"] = str(len(raw))
                    return facts

                with (
                    mock.patch.object(exporter, "run_command", side_effect=fake),
                    mock.patch.object(
                        exporter.transport, "pack", side_effect=corrupt_pack
                    ),
                    self.assertRaises((ValueError, OSError, zipfile.BadZipFile)),
                ):
                    exporter.export_and_pack(self.env, ROOT, self.transport_identity())
                self.assertTrue(root.exists())
                with self.assertRaises(RuntimeError):
                    exporter.cleanup(self.env)
                shutil.rmtree(root)
                shutil.rmtree(output)

    def test_supervisor_archive_read_error_preserves_workspace(self):
        self.prepare()
        root = executor.workspace(self.env)
        _, fake = self.fake_run()
        with (
            mock.patch.object(exporter, "run_command", side_effect=fake),
            mock.patch.object(
                exporter.transport.core,
                "extract_archive",
                side_effect=OSError("read failed"),
            ),
            self.assertRaisesRegex(OSError, "read failed"),
        ):
            exporter.export_and_pack(self.env, ROOT, self.transport_identity())
        self.assertTrue(root.exists())
        with self.assertRaises(RuntimeError):
            exporter.cleanup(self.env)

    def test_supervisor_rejects_zip_mutated_during_verification(self):
        self.prepare()
        root = executor.workspace(self.env)
        archive = root.parent / (root.name + "-transport") / "workstation-oci.zip"
        _, fake = self.fake_run()
        extract = exporter.transport.core.extract_archive

        def mutate_after_extract(*args):
            extract(*args)
            with archive.open("ab") as stream:
                stream.write(b"changed")

        with (
            mock.patch.object(exporter, "run_command", side_effect=fake),
            mock.patch.object(
                exporter.transport.core,
                "extract_archive",
                side_effect=mutate_after_extract,
            ),
            self.assertRaisesRegex(ValueError, "archive changed"),
        ):
            exporter.export_and_pack(self.env, ROOT, self.transport_identity())
        self.assertTrue(root.exists())
        with self.assertRaises(RuntimeError):
            exporter.cleanup(self.env)

    def test_supervisor_rejects_corrupt_oci_without_archive(self):
        self.prepare()
        root = executor.workspace(self.env)
        _, fake = self.fake_run(corrupt=True)
        with (
            mock.patch.object(exporter, "run_command", side_effect=fake),
            self.assertRaises((ValueError, OSError)),
        ):
            exporter.export_and_pack(self.env, ROOT, self.transport_identity())
        self.assertTrue(root.exists())
        self.assertFalse(
            (root.parent / (root.name + "-transport") / "workstation-oci.zip").exists()
        )

    def test_supervisor_pack_failure_preserves_workspace(self):
        self.prepare()
        root = executor.workspace(self.env)
        _, fake = self.fake_run()
        with (
            mock.patch.object(exporter, "run_command", side_effect=fake),
            mock.patch.object(
                exporter.transport, "pack", side_effect=OSError("pack failed")
            ),
            self.assertRaisesRegex(OSError, "pack failed"),
        ):
            exporter.export_and_pack(self.env, ROOT, self.transport_identity())
        self.assertTrue(root.exists())
        with self.assertRaises(RuntimeError):
            exporter.cleanup(self.env)

    def test_supervisor_output_collision_fails_closed(self):
        self.prepare()
        root = executor.workspace(self.env)
        output = root.parent / (root.name + "-transport")
        output.mkdir()
        (output / "existing").write_text("keep")
        _, fake = self.fake_run()
        with (
            mock.patch.object(exporter, "run_command", side_effect=fake),
            self.assertRaises(FileExistsError),
        ):
            exporter.export_and_pack(self.env, ROOT, self.transport_identity())
        self.assertEqual((output / "existing").read_text(), "keep")
        self.assertTrue(root.exists())

    def test_supervisor_partial_pack_keeps_workspace_and_partial_output(self):
        self.prepare()
        root = executor.workspace(self.env)
        output = root.parent / (root.name + "-transport")
        _, fake = self.fake_run()
        with (
            mock.patch.object(exporter, "run_command", side_effect=fake),
            mock.patch.object(
                exporter.transport.zipfile.ZipFile,
                "writestr",
                side_effect=OSError("partial archive"),
            ),
            self.assertRaisesRegex(OSError, "partial archive"),
        ):
            exporter.export_and_pack(self.env, ROOT, self.transport_identity())
        self.assertTrue(root.exists())
        self.assertTrue((root / "recovery-required-v1").exists())
        self.assertTrue((output / "workstation-oci.zip").exists())
        with self.assertRaises(RuntimeError):
            exporter.cleanup(self.env)

    def test_supervisor_symlink_output_collision_preserves_target(self):
        self.prepare()
        root = executor.workspace(self.env)
        output = root.parent / (root.name + "-transport")
        output.symlink_to("missing")
        _, fake = self.fake_run()
        with (
            mock.patch.object(exporter, "run_command", side_effect=fake),
            self.assertRaises(FileExistsError),
        ):
            exporter.export_and_pack(self.env, ROOT, self.transport_identity())
        self.assertTrue(output.is_symlink())
        self.assertTrue(root.exists())

    def test_supervisor_partial_cleanup_reports_failure(self):
        self.prepare()
        root = executor.workspace(self.env)
        output = root.parent / (root.name + "-transport")
        _, fake = self.fake_run()
        with (
            mock.patch.object(exporter, "run_command", side_effect=fake),
            mock.patch.object(shutil, "rmtree", side_effect=OSError("partial cleanup")),
            self.assertRaisesRegex(OSError, "partial cleanup"),
        ):
            exporter.export_and_pack(self.env, ROOT, self.transport_identity())
        self.assertTrue(root.exists())
        self.assertTrue((output / "workstation-oci.zip").exists())

    def test_supervisor_each_success_path_fsync_failure_blocks_cleanup(self):
        self.prepare()
        root = executor.workspace(self.env)
        output = root.parent / (root.name + "-transport")
        fsync = os.fsync
        count = 0
        _, fake = self.fake_run()

        def counting_fsync(fd):
            nonlocal count
            count += 1
            return fsync(fd)

        with (
            mock.patch.object(exporter, "run_command", side_effect=fake),
            mock.patch.object(os, "fsync", side_effect=counting_fsync),
        ):
            exporter.export_and_pack(self.env, ROOT, self.transport_identity())
        self.assertGreater(count, 0)
        shutil.rmtree(output)
        for failure in range(1, count + 1):
            with self.subTest(fsync=failure):
                self.prepare()
                _, fake = self.fake_run()
                current = 0

                def failing_fsync(fd, *, failure=failure):
                    nonlocal current
                    current += 1
                    if current == failure:
                        raise OSError("injected fsync failure")
                    return fsync(fd)

                with (
                    mock.patch.object(exporter, "run_command", side_effect=fake),
                    mock.patch.object(os, "fsync", side_effect=failing_fsync),
                    self.assertRaisesRegex(OSError, "injected fsync"),
                ):
                    exporter.export_and_pack(self.env, ROOT, self.transport_identity())
                self.assertTrue(root.exists())
                with self.assertRaises(RuntimeError):
                    exporter.cleanup(self.env)
                shutil.rmtree(root)
                if output.exists():
                    shutil.rmtree(output)

    def test_export_unlink_failures_block_cleanup(self):
        for target in ("executor-clean-v3", "builder"):
            with self.subTest(target=target):
                self.prepare()
                root = exporter.executor.workspace(self.env)
                _, fake = self.fake_run()
                unlink = Path.unlink

                def failing_unlink(
                    path, *args, target=target, root=root, unlink=unlink, **kwargs
                ):
                    if path == root / target:
                        raise OSError("injected unlink failure")
                    return unlink(path, *args, **kwargs)

                with (
                    mock.patch.object(exporter, "run_command", side_effect=fake),
                    mock.patch.object(Path, "unlink", new=failing_unlink),
                    self.assertRaisesRegex(OSError, "injected unlink"),
                ):
                    exporter.export(self.env, ROOT)
                self.assertTrue(root.exists())
                with self.assertRaises(RuntimeError):
                    exporter.cleanup(self.env)
                shutil.rmtree(root)

    def test_export_each_success_path_fsync_failure_blocks_cleanup(self):
        self.prepare()
        root = exporter.executor.workspace(self.env)
        fsync = os.fsync
        count = 0
        _, fake = self.fake_run()

        def counting_fsync(fd):
            nonlocal count
            count += 1
            return fsync(fd)

        with (
            mock.patch.object(exporter, "run_command", side_effect=fake),
            mock.patch.object(os, "fsync", side_effect=counting_fsync),
        ):
            exporter.export(self.env, ROOT)
        self.assertGreater(count, 0)
        shutil.rmtree(root)
        for failure in range(1, count + 1):
            with self.subTest(fsync=failure):
                self.prepare()
                _, fake = self.fake_run()
                current = 0

                def failing_fsync(fd, *, failure=failure):
                    nonlocal current
                    current += 1
                    if current == failure:
                        raise OSError("injected fsync failure")
                    return fsync(fd)

                with (
                    mock.patch.object(exporter, "run_command", side_effect=fake),
                    mock.patch.object(os, "fsync", side_effect=failing_fsync),
                    self.assertRaisesRegex(OSError, "injected fsync"),
                ):
                    exporter.export(self.env, ROOT)
                self.assertTrue(root.exists())
                with self.assertRaises(RuntimeError):
                    exporter.cleanup(self.env)
                shutil.rmtree(root)

    def test_export_final_directory_fsync_failure_blocks_later_cleanup(self):
        self.prepare()
        root = exporter.executor.workspace(self.env)
        _, fake = self.fake_run()
        fsync = os.fsync

        def failing_fsync(fd):
            if (
                os.readlink(f"/proc/self/fd/{fd}") == str(root)
                and (root / "builder-removal-success-v3").exists()
                and not (root / "builder").exists()
            ):
                raise OSError("final directory fsync failed")
            return fsync(fd)

        with (
            mock.patch.object(exporter, "run_command", side_effect=fake),
            mock.patch.object(os, "fsync", side_effect=failing_fsync),
            self.assertRaisesRegex(OSError, "final directory"),
        ):
            exporter.export(self.env, ROOT)
        with self.assertRaises(RuntimeError):
            exporter.cleanup(self.env)
        self.assertTrue(root.exists())

    def test_export_crash_before_final_sync_requires_manual_recovery(self):
        self.prepare()
        root = exporter.executor.workspace(self.env)
        _, fake = self.fake_run()
        pid = os.fork()
        if pid == 0:
            fsync = os.fsync

            def crash(fd):
                if (
                    os.readlink(f"/proc/self/fd/{fd}") == str(root)
                    and (root / "builder-removal-success-v3").exists()
                    and not (root / "builder").exists()
                ):
                    os._exit(91)
                return fsync(fd)

            with (
                mock.patch.object(exporter, "run_command", side_effect=fake),
                mock.patch.object(os, "fsync", side_effect=crash),
            ):
                exporter.export(self.env, ROOT)
            os._exit(0)
        _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 91)
        self.assertTrue((root / "recovery-required-v1").exists())
        with self.assertRaisesRegex(RuntimeError, "manual recovery"):
            exporter.cleanup(self.env)
        self.assertTrue(root.exists())

    def test_export_guard_fsync_failure_blocks_builder_and_cleanup(self):
        for phase in ("file", "directory"):
            with self.subTest(phase=phase):
                self.prepare()
                root = exporter.executor.workspace(self.env)
                guard = root / "recovery-required-v1"
                calls, fake = self.fake_run()
                fsync = os.fsync

                def failing_fsync(
                    fd, *, phase=phase, root=root, guard=guard, fsync=fsync
                ):
                    target = os.readlink(f"/proc/self/fd/{fd}")
                    if (phase == "file" and target == str(guard)) or (
                        phase == "directory" and target == str(root) and guard.exists()
                    ):
                        raise OSError("guard fsync failure")
                    return fsync(fd)

                with (
                    mock.patch.object(exporter, "run_command", side_effect=fake),
                    mock.patch.object(os, "fsync", side_effect=failing_fsync),
                    self.assertRaisesRegex(OSError, "guard fsync"),
                ):
                    exporter.export(self.env, ROOT)
                self.assertFalse(
                    any(c[:3] == ["docker", "buildx", "create"] for c in calls)
                )
                with (
                    mock.patch.object(shutil, "rmtree") as remove,
                    self.assertRaisesRegex(RuntimeError, "manual recovery"),
                ):
                    exporter.cleanup(self.env)
                remove.assert_not_called()
                shutil.rmtree(root)

    def test_receipt_fsync_failure_keeps_marker_and_blocks_cleanup(self):
        for phase in ("file", "directory"):
            with self.subTest(phase=phase):
                self.prepare()
                root = exporter.executor.workspace(self.env)
                receipt = root / "builder-removal-success-v3"
                _, fake = self.fake_run()
                fsync = os.fsync

                def failing_fsync(
                    fd, *, phase=phase, receipt=receipt, root=root, fsync=fsync
                ):
                    target = os.readlink(f"/proc/self/fd/{fd}")
                    if (phase == "file" and target == str(receipt)) or (
                        phase == "directory"
                        and target == str(root)
                        and receipt.exists()
                    ):
                        raise OSError("simulated fsync failure")
                    return fsync(fd)

                with (
                    mock.patch.object(exporter, "run_command", side_effect=fake),
                    mock.patch.object(os, "fsync", side_effect=failing_fsync),
                    self.assertRaisesRegex(OSError, "fsync"),
                ):
                    exporter.export(self.env, ROOT)
                self.assertTrue((root / "builder").exists())
                self.assertTrue(receipt.exists())
                with self.assertRaisesRegex(RuntimeError, "builder"):
                    exporter.cleanup(self.env)
                self.assertTrue(root.exists())
                shutil.rmtree(root)

    def test_cleanup_rejects_receipt_with_builder_marker_or_symlink(self):
        for symlink in (False, True):
            with self.subTest(symlink=symlink):
                self.prepare()
                root = exporter.executor.workspace(self.env)
                (root / "builder-removal-success-v3").write_text(
                    exporter.executor.builder_name(self.env) + "\n"
                )
                (root / "builder-removal-success-v3").chmod(0o600)
                if symlink:
                    (root / "builder").symlink_to("missing")
                else:
                    (root / "builder").touch()
                with self.assertRaises(RuntimeError):
                    exporter.cleanup(self.env)
                self.assertTrue(root.exists())
                shutil.rmtree(root)

    def fake_run(self, corrupt=False, fail=False, unrelated=False):
        calls = []
        state = {"present": False}

        def run(argv, **kwargs):
            calls.append(argv)
            if argv[:3] == ["docker", "buildx", "version"]:
                return subprocess.CompletedProcess(
                    argv, 0, "github.com/docker/buildx v0.39.1 test"
                )
            if argv[:3] == ["docker", "context", "show"]:
                return subprocess.CompletedProcess(argv, 0, "default\n")
            if argv[:3] == ["docker", "context", "inspect"]:
                return subprocess.CompletedProcess(
                    argv, 0, "unix:///var/run/docker.sock\n"
                )
            if argv[:2] == ["docker", "info"]:
                return subprocess.CompletedProcess(argv, 0, "test-daemon-123456789\n")
            if argv[:3] == ["docker", "buildx", "inspect"]:
                name = exporter.executor.builder_name(self.env)
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    f"Name: {name}\nDriver: docker-container\nNodes:\nName: {name}0\nEndpoint: unix:///var/run/docker.sock\n",
                )
            if argv[:3] == ["docker", "volume", "ls"]:
                name = (
                    "buildx_buildkit_"
                    + exporter.executor.builder_name(self.env)
                    + "0_state\n"
                )
                return subprocess.CompletedProcess(
                    argv, 0, name if state["present"] else ""
                )
            if argv[:3] == ["docker", "buildx", "create"]:
                state["present"] = True
            if argv[:3] == ["docker", "buildx", "ls"]:
                output = (
                    exporter.executor.builder_name(self.env) + "\n"
                    if state["present"]
                    else ""
                )
                return subprocess.CompletedProcess(argv, 0, output)
            if argv[:3] == ["docker", "container", "ls"]:
                output = (
                    "buildx_buildkit_"
                    + exporter.executor.builder_name(self.env)
                    + "0\n"
                    if state["present"]
                    else ""
                )
                return subprocess.CompletedProcess(argv, 0, output)
            if argv[:3] == ["docker", "buildx", "rm"]:
                state["present"] = False
            if argv[:3] == ["docker", "buildx", "build"]:
                output = next(x for x in argv if x.startswith("--output="))
                self.assertNotIn("cacheonly", output)
                self.assertIn(
                    "type=oci,tar=false,name=workstation:workstation,dest=", output
                )
                dest = Path(output.split("dest=", 1)[1])
                manifest, digest = sample(dest)
                if unrelated:
                    stream = io.BytesIO()
                    with tarfile.open(fileobj=stream, mode="w") as archive:
                        entry = tarfile.TarInfo("different")
                        entry.size = 5
                        archive.addfile(entry, io.BytesIO(b"other"))
                    layer = stream.getvalue()
                    config = {
                        "os": "linux",
                        "architecture": "amd64",
                        "rootfs": {
                            "type": "layers",
                            "diff_ids": ["sha256:" + hashlib.sha256(layer).hexdigest()],
                        },
                    }
                    manifest["config"] = blob(dest, encoded(config), CONFIG)
                    manifest["layers"] = [
                        blob(dest, gzip.compress(layer, mtime=0), LAYER)
                    ]
                    digest = store_manifest(dest, manifest)
                index = json.loads((dest / "index.json").read_text())
                index["manifests"][0]["annotations"][REF] = "workstation"
                index["manifests"][0]["annotations"]["io.containerd.image.name"] = (
                    "docker.io/library/workstation:workstation"
                )
                (dest / "index.json").write_text(json.dumps(index))
                if corrupt:
                    (dest / "blobs/sha256" / digest[7:]).write_bytes(b"bad")
                if fail:
                    raise subprocess.CalledProcessError(1, argv)
            return subprocess.CompletedProcess(argv, 0, exporter.executor.BUILD_TREE)

        return calls, run

    def test_private_layout_and_digest(self):
        self.prepare()
        calls, run = self.fake_run()
        with mock.patch.object(exporter, "run_command", side_effect=run):
            digest = exporter.export(self.env, ROOT)
        root = exporter.executor.workspace(self.env)
        self.assertEqual(
            exporter.executor.oci.manifest_digest(
                root / "workstation-oci", "workstation"
            ),
            digest,
        )
        self.assertEqual(
            (root / "workstation-manifest-digest").read_text(), digest + "\n"
        )
        command = next(c for c in calls if c[:3] == ["docker", "buildx", "build"])
        self.assertFalse(any("push" in c or "cache-to" in c for c in command))
        with self.assertRaisesRegex(RuntimeError, "manual recovery"):
            exporter.cleanup(self.env)
        self.assertTrue(root.exists())

    def test_private_command_errors_remain_safe_through_builder_cleanup(self):
        for fail in (False, True):
            with self.subTest(fail=fail):
                self.env["GITHUB_RUN_ATTEMPT"] = "4" if fail else "5"
                self.prepare()
                calls, fake = self.fake_run()
                logs = io.StringIO()

                def command(argv, *, calls=calls, fail=fail, fake=fake, **kwargs):
                    if fail and argv[:3] == ["docker", "buildx", "build"]:
                        calls.append(argv)
                        raise subprocess.CalledProcessError(
                            1, ["private-kernel-guard"], "private-kernel-guard"
                        )
                    return fake(argv, **kwargs)

                with (
                    mock.patch.object(exporter, "_run_command", side_effect=command),
                    redirect_stdout(logs),
                    redirect_stderr(logs),
                ):
                    try:
                        exporter.export(self.env, ROOT)
                        self.assertFalse(fail)
                    except subprocess.CalledProcessError as error:
                        self.assertTrue(fail)
                        traceback.print_exception(error)
                for name in ("create", "build", "rm"):
                    self.assertTrue(
                        any(c[:3] == ["docker", "buildx", name] for c in calls)
                    )
                self.assertNotIn("private-kernel-guard", logs.getvalue())

    def test_successful_export_reaches_build_and_removes_builder(self):
        self.prepare()
        calls, run = self.fake_run()
        with mock.patch.object(exporter, "run_command", side_effect=run):
            exporter.export(self.env, ROOT)
        self.assertTrue(any(c[:3] == ["docker", "buildx", "build"] for c in calls))
        self.assertTrue(any(c[:3] == ["docker", "buildx", "rm"] for c in calls))
        root = exporter.executor.workspace(self.env)
        self.assertFalse((root / "builder").exists())
        with self.assertRaisesRegex(RuntimeError, "manual recovery"):
            exporter.cleanup(self.env)

    def test_build_and_cleanup_timeout_diagnostics_are_private_and_fail_closed(self):
        for phase in ("build", "rm"):
            with self.subTest(phase=phase):
                self.env["GITHUB_RUN_ATTEMPT"] = "41" if phase == "build" else "42"
                self.prepare()
                root = exporter.executor.workspace(self.env)
                _, fake = self.fake_run()
                logs = io.StringIO()

                def command(argv, *, phase=phase, fake=fake, **kwargs):
                    if argv[:3] == ["docker", "buildx", phase]:
                        if phase == "rm":
                            self.assertGreaterEqual(kwargs["timeout"], 300)
                        raise subprocess.TimeoutExpired(
                            ["private-argument"], kwargs["timeout"], "private-output"
                        )
                    return fake(argv, **kwargs)

                with (
                    mock.patch.object(exporter, "_run_command", side_effect=command),
                    redirect_stderr(logs),
                    self.assertRaises(subprocess.TimeoutExpired),
                ):
                    exporter.export(self.env, ROOT)
                self.assertIn("Workstation build phase", logs.getvalue())
                self.assertIn("Workstation builder cleanup phase", logs.getvalue())
                timed_out = (
                    "Workstation build phase timed out"
                    if phase == "build"
                    else "Workstation builder cleanup phase timed out"
                )
                self.assertIn(timed_out, logs.getvalue())
                self.assertNotIn("private-", logs.getvalue())
                self.assertFalse((root / "workstation-manifest-digest").exists())
                if phase == "rm":
                    self.assertTrue((root / "builder").exists())
                    self.assertFalse((root / "builder-removal-success-v3").exists())

    def test_failed_cleanup_verification_preserves_export_evidence(self):
        for scenario in ("container", "volume", "daemon", "partial"):
            with self.subTest(scenario=scenario):
                self.prepare()
                root = exporter.executor.workspace(self.env)
                _, fake = self.fake_run()
                removed = False

                def run(argv, *, scenario=scenario, fake=fake, **kwargs):
                    nonlocal removed
                    if argv[:3] == ["docker", "buildx", "rm"]:
                        removed = True
                        if scenario == "partial":
                            raise subprocess.CalledProcessError(1, argv)
                    if (
                        removed
                        and argv[:2] == ["docker", "info"]
                        and scenario == "daemon"
                    ):
                        return subprocess.CompletedProcess(
                            argv, 0, "other-daemon-123456\n"
                        )
                    if (
                        removed
                        and argv[:3] == ["docker", "container", "ls"]
                        and scenario == "container"
                    ):
                        name = (
                            "buildx_buildkit_"
                            + exporter.executor.builder_name(self.env)
                            + "0\n"
                        )
                        return subprocess.CompletedProcess(argv, 0, name)
                    if (
                        removed
                        and argv[:3] == ["docker", "volume", "ls"]
                        and scenario == "volume"
                    ):
                        name = (
                            "buildx_buildkit_"
                            + exporter.executor.builder_name(self.env)
                            + "0_state\n"
                        )
                        return subprocess.CompletedProcess(argv, 0, name)
                    return fake(argv, **kwargs)

                with (
                    mock.patch.object(exporter, "run_command", side_effect=run),
                    self.assertRaises((RuntimeError, subprocess.CalledProcessError)),
                ):
                    exporter.export(self.env, ROOT)
                self.assertTrue((root / "builder").exists())
                self.assertTrue((root / "workstation-oci").exists())
                self.assertFalse((root / "builder-removal-success-v3").exists())
                with self.assertRaises(RuntimeError):
                    exporter.cleanup(self.env)
                shutil.rmtree(root)

    def test_uncertain_create_preserves_marker_and_never_removes_builder(self):
        self.prepare()
        calls, fake = self.fake_run()

        def run(argv, **kwargs):
            if argv[:3] == ["docker", "buildx", "create"]:
                calls.append(argv)
                raise subprocess.CalledProcessError(1, argv)
            return fake(argv, **kwargs)

        with (
            mock.patch.object(exporter, "run_command", side_effect=run),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            exporter.export(self.env, ROOT)
        root = exporter.executor.workspace(self.env)
        self.assertTrue((root / "builder").exists())
        self.assertTrue((root / "workstation-oci").exists())
        self.assertFalse(any(c[:3] == ["docker", "buildx", "rm"] for c in calls))
        with self.assertRaisesRegex(RuntimeError, "export"):
            exporter.executor.cleanup(self.env)
        self.assertTrue((root / "builder").exists())

    def test_existing_marker_rejects_export_before_any_command(self):
        self.prepare()
        root = exporter.executor.workspace(self.env)
        (root / "builder").touch()
        with (
            mock.patch.object(exporter, "run_command") as command,
            self.assertRaisesRegex(ValueError, "builder"),
        ):
            exporter.export(self.env, ROOT)
        command.assert_not_called()
        self.assertTrue((root / "builder").exists())
        with self.assertRaisesRegex(RuntimeError, "builder"):
            exporter.executor.cleanup(self.env)

    def test_legacy_workspace_cannot_start_export_without_clean_evidence(self):
        self.prepare()
        root = exporter.executor.workspace(self.env)
        (root / "executor-clean-v3").unlink()
        with (
            mock.patch.object(exporter, "run_command") as command,
            self.assertRaisesRegex(RuntimeError, "evidence"),
        ):
            exporter.export(self.env, ROOT)
        command.assert_not_called()
        self.assertTrue((root / "state.json").exists())

    def test_invalid_or_failed_output_is_removed(self):
        for corrupt, fail in ((True, False), (False, True)):
            with self.subTest(corrupt=corrupt, fail=fail):
                self.prepare()
                _, run = self.fake_run(corrupt=corrupt, fail=fail)
                with (
                    mock.patch.object(exporter, "run_command", side_effect=run),
                    self.assertRaises((ValueError, subprocess.CalledProcessError)),
                ):
                    exporter.export(self.env, ROOT)
                root = exporter.executor.workspace(self.env)
                self.assertTrue((root / "workstation-oci").exists())
                self.assertFalse((root / "workstation-manifest-digest").exists())
                with self.assertRaisesRegex(RuntimeError, "manual recovery"):
                    exporter.cleanup(self.env)
                shutil.rmtree(root)

    def test_unrelated_but_valid_image_is_rejected(self):
        self.prepare()
        _, run = self.fake_run(unrelated=True)
        with (
            mock.patch.object(exporter, "run_command", side_effect=run),
            self.assertRaises(ValueError),
        ):
            exporter.export(self.env, ROOT)
        root = exporter.executor.workspace(self.env)
        self.assertTrue((root / "workstation-oci").exists())
        self.assertFalse((root / "workstation-manifest-digest").exists())
        with self.assertRaisesRegex(RuntimeError, "manual recovery"):
            exporter.cleanup(self.env)

    def test_budget_rejects_before_first_layer_hash(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "layout"
            sample(root)
            original = exporter.executor.oci.contents
            layers_read = []

            def observe(parent, name, limit, expected=None, **kwargs):
                if (
                    expected
                    and expected.get("mediaType") in exporter.executor.oci.LAYERS
                ):
                    layers_read.append(name)
                return original(parent, name, limit, expected, **kwargs)

            with (
                mock.patch.object(
                    exporter.executor.oci, "contents", side_effect=observe
                ),
                self.assertRaisesRegex(ValueError, "compressed"),
            ):
                exporter.bounded_image(root, "core", 1, 60)
            self.assertEqual(layers_read, [])

    def test_deadline_applies_before_first_read(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "layout"
            sample(root)
            with self.assertRaisesRegex(ValueError, "deadline"):
                exporter.bounded_image(root, "core", 1024 * 1024, 0)

    def test_budget_covers_both_hash_passes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "layout"
            manifest, _ = sample(root)
            compressed_size = manifest["layers"][0]["size"]
            with self.assertRaisesRegex(ValueError, "compressed"):
                exporter.bounded_image(root, "core", compressed_size, 60)
            digest, ids = exporter.bounded_image(root, "core", compressed_size * 2, 60)
            self.assertTrue(digest.startswith("sha256:"))
            self.assertEqual(len(ids), 1)

    def test_deadline_is_shared_with_first_blob_read(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "layout"
            sample(root)
            ticks = iter([0.0, 0.1, 1.1])
            original = exporter.executor.oci.contents
            with (
                mock.patch.object(
                    exporter.time, "monotonic", side_effect=lambda: next(ticks)
                ),
                self.assertRaisesRegex(ValueError, "deadline"),
            ):
                exporter.bounded_image(root, "core", 1024 * 1024, 1)
            self.assertIs(exporter.executor.oci.contents, original)

    def test_failed_builder_cleanup_keeps_recovery_marker(self):
        self.prepare()
        _, fake = self.fake_run()

        def run(argv, **kwargs):
            if argv[:3] == ["docker", "buildx", "rm"]:
                raise subprocess.CalledProcessError(1, argv)
            return fake(argv, **kwargs)

        with (
            mock.patch.object(exporter, "run_command", side_effect=run),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            exporter.export(self.env, ROOT)
        root = exporter.executor.workspace(self.env)
        self.assertTrue((root / "builder").exists())
        self.assertTrue((root / "workstation-oci").exists())
        self.assertFalse((root / "workstation-manifest-digest").exists())
        with self.assertRaisesRegex(RuntimeError, "export"):
            exporter.executor.cleanup(self.env)

    def test_signals_stop_owned_child_and_cleanup_export(self):
        for signum in (signal.SIGTERM, signal.SIGINT):
            with (
                self.subTest(signum=signum),
                tempfile.TemporaryDirectory() as temporary,
            ):
                self.run_interrupted_export(Path(temporary), signum)

    def test_signal_during_cleanup_is_deferred(self):
        with tempfile.TemporaryDirectory() as temporary:
            self.run_interrupted_export(Path(temporary), signal.SIGTERM, cleanup=True)

    def test_recovery_cleanup_failure_preserves_workspace(self):
        self.prepare()
        root = exporter.executor.workspace(self.env)
        (root / "builder").touch()
        with (
            mock.patch.object(
                exporter,
                "run_command",
                side_effect=subprocess.CalledProcessError(1, ["synthetic"]),
            ),
            self.assertRaisesRegex(RuntimeError, "authoritative"),
        ):
            exporter.cleanup(self.env)
        self.assertTrue((root / "builder").exists())
        self.assertTrue((root / "state.json").exists())
        with self.assertRaisesRegex(RuntimeError, "builder"):
            exporter.executor.cleanup(self.env)

    def test_shared_budget_covers_initial_core_verification(self):
        self.prepare()
        with (
            mock.patch.object(exporter, "MAX_COMPRESSED_READ_BYTES", 1),
            mock.patch.object(exporter, "run_command") as run,
            self.assertRaisesRegex(ValueError, "compressed"),
        ):
            exporter.export(self.env, ROOT)
        run.assert_not_called()
        with self.assertRaisesRegex(RuntimeError, "manual recovery"):
            exporter.executor.cleanup(self.env)

    def test_budget_is_shared_across_images(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "layout"
            manifest, _ = sample(root)
            size = manifest["layers"][0]["size"]
            with (
                mock.patch.object(exporter, "MAX_COMPRESSED_READ_BYTES", 2 * size),
                exporter.shared_verification_budget(),
            ):
                exporter.bounded_image(root, "core", 2 * size)
                with self.assertRaisesRegex(ValueError, "compressed"):
                    exporter.bounded_image(root, "core", 2 * size)

    def test_shared_deadline_stops_initial_verification(self):
        self.prepare()
        with (
            mock.patch.object(exporter, "MAX_VERIFY_SECONDS", 0),
            mock.patch.object(exporter, "run_command") as run,
            self.assertRaisesRegex(ValueError, "deadline"),
        ):
            exporter.export(self.env, ROOT)
        run.assert_not_called()
        with self.assertRaisesRegex(RuntimeError, "manual recovery"):
            exporter.executor.cleanup(self.env)

    def test_alternative_container_names_cannot_authorize_deletion(self):
        self.prepare()
        root = exporter.executor.workspace(self.env)
        (root / "builder").touch()
        replies = iter(
            [
                subprocess.CompletedProcess([], 0, ""),
                subprocess.CompletedProcess([], 0, "different-resource-name\n"),
            ]
        )
        with (
            mock.patch.object(
                exporter, "run_command", side_effect=lambda *a, **k: next(replies)
            ),
            self.assertRaisesRegex(RuntimeError, "authoritative"),
        ):
            exporter.cleanup(self.env)
        self.assertTrue((root / "builder").exists())
        self.assertTrue((root / "state.json").exists())
        with self.assertRaisesRegex(RuntimeError, "builder"):
            exporter.executor.cleanup(self.env)

    def test_missing_marker_cleanup_preserves_existing_workspace(self):
        self.prepare()
        root = exporter.executor.workspace(self.env)
        with self.assertRaisesRegex(RuntimeError, "authoritative"):
            exporter.cleanup(self.env)
        self.assertTrue((root / "state.json").exists())
        with self.assertRaisesRegex(RuntimeError, "manual recovery"):
            exporter.executor.cleanup(self.env)

    def test_export_rejects_existing_removal_receipt_before_creation(self):
        self.prepare()
        root = exporter.executor.workspace(self.env)
        (root / "builder-removal-success-v1").touch()
        with (
            mock.patch.object(exporter, "run_command") as command,
            self.assertRaisesRegex(ValueError, "builder"),
        ):
            exporter.export(self.env, ROOT)
        command.assert_not_called()
        self.assertTrue((root / "state.json").exists())
        self.assertTrue((root / "builder-removal-success-v1").exists())

    def test_lock_blocks_both_export_and_cleanup_in_separate_process(self):
        self.prepare()
        root = exporter.executor.workspace(self.env)
        ready = self.root / "ready-lock"
        release = self.root / "release-lock"
        script = f"""
import importlib.util,pathlib,time
s=importlib.util.spec_from_file_location('exp',{str(Path(exporter.__file__))!r})
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
env={self.env!r}
with m.operation_lock(env):
    pathlib.Path({str(ready)!r}).touch()
    stop=time.monotonic()+3
    while not pathlib.Path({str(release)!r}).exists() and time.monotonic()<stop:
        time.sleep(.01)
"""
        process = subprocess.Popen([sys.executable, "-c", script])
        try:
            deadline = time.monotonic() + 2
            while (
                not ready.exists()
                and process.poll() is None
                and time.monotonic() < deadline
            ):
                time.sleep(0.01)
            self.assertTrue(ready.exists())
            with mock.patch.object(exporter.executor, "verified_layout") as verified:
                with self.assertRaisesRegex(RuntimeError, "lock"):
                    exporter.export(self.env, ROOT)
                verified.assert_not_called()
            with self.assertRaisesRegex(RuntimeError, "lock"):
                exporter.cleanup(self.env)
            with self.assertRaisesRegex(RuntimeError, "lock"):
                exporter.executor.cleanup(self.env)
            self.assertTrue((root / "state.json").exists())
        finally:
            release.touch()
            process.wait(timeout=5)
        with self.assertRaisesRegex(RuntimeError, "manual recovery"):
            exporter.executor.cleanup(self.env)

    def test_build_time_does_not_consume_verification_budget(self):
        self.prepare()
        _, fake = self.fake_run()
        clock = [0.0]
        timeouts = []

        def run(argv, **kwargs):
            if argv[:3] == ["docker", "buildx", "build"]:
                timeouts.append(kwargs.get("timeout"))
                clock[0] += 10000
            return fake(argv, **kwargs)

        with (
            mock.patch.object(exporter.time, "monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(exporter, "run_command", side_effect=run),
        ):
            exporter.export(self.env, ROOT)
        self.assertEqual(timeouts, [exporter.MAX_BUILD_SECONDS])
        with self.assertRaisesRegex(RuntimeError, "manual recovery"):
            exporter.cleanup(self.env)

    def test_cleanup_retry_after_removal_before_marker_update(self):
        self.prepare()
        root = exporter.executor.workspace(self.env)
        (root / "builder").touch()
        with (
            mock.patch.object(exporter, "run_command") as run,
            self.assertRaisesRegex(RuntimeError, "authoritative"),
        ):
            exporter.cleanup(self.env)
        run.assert_not_called()
        self.assertTrue((root / "builder").exists())
        self.assertTrue((root / "state.json").exists())

    def test_signal_after_cleanup_success_records_removed_marker(self):
        self.prepare()
        root = exporter.executor.workspace(self.env)
        _, fake = self.fake_run()

        def run(argv, **kwargs):
            result = fake(argv, **kwargs)
            if argv[:3] == ["docker", "buildx", "rm"]:
                exporter.active_signals["pending"] = signal.SIGTERM
            return result

        with (
            mock.patch.object(exporter, "run_command", side_effect=run),
            self.assertRaises(exporter.Interrupted),
        ):
            exporter.export(self.env, ROOT)
        self.assertFalse((root / "builder").exists())
        self.assertTrue((root / "builder-removal-success-v3").exists())
        with self.assertRaisesRegex(RuntimeError, "manual recovery"):
            exporter.cleanup(self.env)
        self.assertTrue(root.exists())

    def test_still_present_builder_keeps_marker_and_receipt(self):
        self.prepare()
        root = exporter.executor.workspace(self.env)
        (root / "builder").touch()
        with (
            mock.patch.object(exporter, "run_command") as run,
            self.assertRaisesRegex(RuntimeError, "authoritative"),
        ):
            exporter.cleanup(self.env)
        run.assert_not_called()
        self.assertTrue((root / "builder").exists())
        self.assertFalse((root / "builder-removal-success-v1").exists())
        self.assertTrue((root / "state.json").exists())

    def test_presence_probe_checks_builder_and_container_lists(self):
        self.prepare()
        root = exporter.executor.workspace(self.env)
        (root / "builder").touch()
        with (
            mock.patch.object(exporter, "run_command") as run,
            self.assertRaisesRegex(RuntimeError, "authoritative"),
        ):
            exporter.cleanup(self.env)
        run.assert_not_called()
        self.assertTrue((root / "builder").exists())

    def test_orphan_container_refuses_removal_and_keeps_workspace(self):
        self.prepare()
        root = exporter.executor.workspace(self.env)
        (root / "builder").touch()
        with (
            mock.patch.object(exporter, "run_command") as run,
            self.assertRaisesRegex(RuntimeError, "authoritative"),
        ):
            exporter.cleanup(self.env)
        run.assert_not_called()
        self.assertTrue((root / "builder").exists())
        self.assertTrue((root / "state.json").exists())

    def test_retry_after_receipt_before_marker_removal(self):
        self.prepare()
        root = exporter.executor.workspace(self.env)
        _, fake = self.fake_run()
        unlink = Path.unlink

        def interrupted(path, *args, **kwargs):
            if path.name == "builder":
                raise OSError("simulated interruption")
            return unlink(path, *args, **kwargs)

        with (
            mock.patch.object(exporter, "run_command", side_effect=fake),
            mock.patch.object(Path, "unlink", interrupted),
            self.assertRaises(OSError),
        ):
            exporter.export(self.env, ROOT)
        self.assertTrue((root / "builder").exists())
        self.assertTrue((root / "builder-removal-success-v3").exists())
        with self.assertRaisesRegex(RuntimeError, "builder"):
            exporter.cleanup(self.env)
        self.assertTrue(root.exists())

    def test_verification_time_accumulates_across_paused_phases(self):
        clock = [0.0]
        budget = {"bytes": 1024, "seconds": 600}
        with mock.patch.object(
            exporter.time, "monotonic", side_effect=lambda: clock[0]
        ):
            with exporter.shared_verification_budget(budget):
                clock[0] = 400
            clock[0] = 10400
            with (
                self.assertRaisesRegex(ValueError, "deadline"),
                exporter.shared_verification_budget(budget),
            ):
                clock[0] = 10601
                exporter.executor.oci.contents(-1, "unused", 1)

    def test_byte_budget_accumulates_across_paused_phases(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "layout"
            manifest, _ = sample(root)
            size = manifest["layers"][0]["size"]
            budget = {"bytes": 2 * size, "seconds": 600}
            with exporter.shared_verification_budget(budget):
                exporter.bounded_image(root, "core", 2 * size)
            with (
                exporter.shared_verification_budget(budget),
                self.assertRaisesRegex(ValueError, "compressed"),
            ):
                exporter.bounded_image(root, "core", 2 * size)

    def test_build_timeout_terminates_only_owned_process(self):
        with exporter.interruptible(), self.assertRaises(subprocess.TimeoutExpired):
            exporter.run_command(
                [sys.executable, "-c", "import time; time.sleep(2)"],
                check=True,
                timeout=0.05,
            )

    def test_descendant_is_stopped_after_leader_exits(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            ready, survived, ended = (root / x for x in ("ready", "survived", "ended"))
            child = (
                "import os,signal,time,pathlib;"
                "signal.signal(signal.SIGTERM,signal.SIG_IGN);"
                f"pathlib.Path({str(ready)!r}).write_text('ready');"
                "time.sleep(1);"
                f"pathlib.Path({str(survived)!r}).write_text('alive')"
            )
            leader = (
                f"import pathlib,subprocess,sys,time; subprocess.Popen([sys.executable, '-c', {child!r}]); "
                f"p=pathlib.Path({str(ready)!r}); end=time.monotonic()+2; "
                "exec('while not p.exists() and time.monotonic()<end:\\n time.sleep(0.01)')"
            )
            script = f"""
import importlib.util,pathlib,sys
spec=importlib.util.spec_from_file_location('exporter',{str(Path(exporter.__file__))!r})
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
try:
    with m.interruptible():
        m.run_command([sys.executable,'-c',{leader!r}],capture_output=True,check=True)
except BaseException:
    pass
pathlib.Path({str(ended)!r}).write_text('done')
"""
            process = subprocess.Popen([sys.executable, "-c", script])
            try:
                deadline = time.monotonic() + 2
                while (
                    not ready.exists()
                    and process.poll() is None
                    and time.monotonic() < deadline
                ):
                    time.sleep(0.01)
                self.assertTrue(ready.exists())
                time.sleep(0.1)
                if process.poll() is None:
                    process.send_signal(signal.SIGTERM)
                process.wait(timeout=4)
                time.sleep(1.1)
                self.assertTrue(ended.exists())
                self.assertFalse(survived.exists())
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=4)

    def run_interrupted_export(self, root, signum, cleanup=False):
        ready = root / "ready"
        ended = root / "ended"
        script = f"""
import importlib.util, json, pathlib, signal, subprocess, sys
spec = importlib.util.spec_from_file_location('exporter', {str(Path(exporter.__file__))!r})
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
root = pathlib.Path({str(root)!r})
root = root / 'work'
root.mkdir(mode=0o700)
(root / 'executor-clean-v3').touch(mode=0o600)
module.executor.workspace = lambda env: root
module.executor.verified_layout = lambda env, path: (root / 'core', 'sha256:' + 'a' * 64)
module.executor.clean_env = lambda env, path: {{'DOCKER_CONFIG': str(path / 'docker')}}
module.executor.builder_name = lambda env: 'synthetic'
module.daemon_identity = lambda env: ('default', 'unix:///var/run/docker.sock', 'test-daemon-123456789')
module.builder_resources = lambda env, name: ([], [])
module.validate_builder = lambda env, name: None
builder = {{'present': True}}
module.builder_presence = lambda env, name: (builder['present'], builder['present'])
real_run = module.run_command
def run(argv, **kwargs):
    if argv[:3] == ['docker', 'buildx', 'version']:
        return subprocess.CompletedProcess(argv, 0, 'github.com/docker/buildx v0.39.1 test')
    if argv[:3] == ['docker', 'buildx', 'build']:
        (root / 'workstation-oci' / 'partial').write_text('synthetic')
        if not {cleanup!r}:
            return real_run([sys.executable, '-c', {f"import os,pathlib,time; pathlib.Path({str(ready)!r}).write_text(str(os.getpid())); time.sleep(3)"!r}], check=True)
    if argv[:3] == ['docker', 'buildx', 'rm']:
        if {cleanup!r}:
            real_run([sys.executable, '-c', {f"import os,pathlib,time; pathlib.Path({str(ready)!r}).write_text(str(os.getpid())); time.sleep(0.5)"!r}], check=True)
        (root / 'removed').write_text('yes')
        builder['present'] = False
    return subprocess.CompletedProcess(argv, 0, module.executor.BUILD_TREE)
module.run_command = run
old = signal.getsignal({int(signum)})
try:
    module.export({{}}, root)
except BaseException:
    pathlib.Path({str(ended)!r}).write_text(json.dumps({{
        'restored': signal.getsignal({int(signum)}) == old,
        'output': (root / 'workstation-oci').exists(),
        'builder': (root / 'builder').exists(),
        'removed': (root / 'removed').exists(),
    }}))
"""
        process = subprocess.Popen([sys.executable, "-c", script])
        try:
            deadline = time.monotonic() + 2
            while (
                not ready.exists()
                and process.poll() is None
                and time.monotonic() < deadline
            ):
                time.sleep(0.01)
            self.assertTrue(ready.exists())
            process.send_signal(signum)
            self.assertEqual(process.wait(timeout=5), 0)
            self.assertEqual(
                json.loads(ended.read_text()),
                {"restored": True, "output": True, "builder": False, "removed": True},
            )
            child_pid = int(ready.read_text())
            with self.assertRaises(ProcessLookupError):
                os.kill(child_pid, 0)
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
