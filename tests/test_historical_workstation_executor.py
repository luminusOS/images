import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import traceback
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from test_oci_layout import sample

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "historical_workstation_executor",
    ROOT / ".github/scripts/workflow/historical_workstation_executor.py",
)
executor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(executor)


class ExecutorTests(unittest.TestCase):
    def fake_command_output(self, argv):
        builder = executor.builder_name(self.env)
        if argv[:3] == ["docker", "buildx", "version"]:
            return "github.com/docker/buildx v0.39.1 test"
        if argv[:3] == ["docker", "context", "show"]:
            return "default"
        if argv[:3] == ["docker", "context", "inspect"]:
            return "unix:///var/run/docker.sock"
        if argv[:2] == ["docker", "info"]:
            return "test-daemon-123456789"
        if argv[:3] in (["docker", "container", "ls"], ["docker", "volume", "ls"]):
            return ""
        if argv[:3] == ["docker", "buildx", "inspect"]:
            return f"Name: {builder}\nDriver: docker-container\nName: {builder}0\nEndpoint: unix:///var/run/docker.sock\n"
        return executor.BUILD_TREE

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.env = {
            "RUNNER_TEMP": str(self.root),
            "GITHUB_REPOSITORY": "luminusOS/images",
            "GITHUB_REPOSITORY_ID": "1118572971",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_WORKFLOW_REF": "luminusOS/images/.github/workflows/historical-core-acquisition.yml@refs/heads/main",
            "GITHUB_SHA": "a" * 40,
            "GITHUB_RUN_ID": "123",
            "GITHUB_RUN_ATTEMPT": "2",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "R2_SECRET_ACCESS_KEY": "never-forward",
            "GH_TOKEN": "never-forward",
            "PATH": "/usr/bin:/bin",
        }

    def acquire(self, context, output):
        output.mkdir(mode=0o700)
        _, digest = sample(output / "layout")
        original = executor.historical.FACTS["manifest_digest"]
        self.addCleanup(
            executor.historical.FACTS.__setitem__, "manifest_digest", original
        )
        executor.historical.FACTS["manifest_digest"] = digest
        with executor.oci.directory(output / "layout") as root:
            diff_ids = executor.oci.verify_diff_ids(root, "core", digest)
            index = executor.oci.document(
                executor.oci.contents(root, "index.json", executor.oci.MAX_JSON_BYTES)
            )
            manifest = executor.oci.blob(
                root, index["manifests"][0], {executor.oci.MANIFEST}, json_blob=True
            )
        summary = {
            "kind": "authenticated-private-core-handoff",
            **executor.historical.FACTS,
            **executor.historical.POLICY,
            "production_ready": False,
            "runtime_verified": False,
            "release_authorized": False,
        }
        receipt = {
            "schema_version": 1,
            **summary,
            "layout": {
                "path": "layout",
                "manifest_digest": digest,
                "config_digest": manifest["config"]["digest"],
                "diff_ids": diff_ids,
                "os": "linux",
                "architecture": "amd64",
                "reference": "core",
            },
            "verification": executor.CHECKS,
        }
        raw = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
        (output / "acquisition-receipt.json").write_bytes(raw)
        return {
            **summary,
            "acquisition_receipt": {
                "path": "acquisition-receipt.json",
                "size_bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
            },
        }

    def test_acquire_records_and_reports_historical_limits(self):
        with (
            mock.patch.object(executor.historical, "acquire", side_effect=self.acquire),
            mock.patch("builtins.print") as output,
        ):
            executor.acquire(self.env)
        state = json.loads((executor.workspace(self.env) / "state.json").read_text())
        self.assertEqual(state["consumer_verification"], executor.HISTORICAL_PROFILE)
        self.assertIn("historical-testing-manifest-v1", str(output.call_args))
        self.assertIn("not_evaluated", str(output.call_args))

    def test_initial_clean_fsync_failure_blocks_subsequent_cleanup(self):
        root = executor.workspace(self.env)
        fsync = os.fsync

        def failing_fsync(fd):
            if os.readlink(f"/proc/self/fd/{fd}").endswith("/executor-clean-v3"):
                raise OSError("initial clean fsync failed")
            return fsync(fd)

        with (
            mock.patch.object(os, "fsync", side_effect=failing_fsync),
            self.assertRaisesRegex(OSError, "initial clean fsync"),
        ):
            executor.acquire(self.env)
        with self.assertRaises(RuntimeError):
            executor.cleanup(self.env)
        self.assertTrue(root.exists())

    def test_partial_cleanup_failure_reports_error(self):
        self.prepare()
        root = executor.workspace(self.env)
        evidence = root / "executor-clean-v3"

        def partial_remove(path):
            evidence.unlink()
            raise OSError("simulated partial cleanup")

        with (
            mock.patch.object(shutil, "rmtree", side_effect=partial_remove),
            mock.patch.object(
                executor.subprocess,
                "run",
                side_effect=lambda argv, **kw: subprocess.CompletedProcess(
                    argv, 0, self.fake_command_output(argv)
                ),
            ),
            self.assertRaisesRegex(OSError, "partial cleanup"),
        ):
            executor.build_and_cleanup(self.env, ROOT)
        self.assertFalse(evidence.exists())
        self.assertTrue(root.exists())

    def test_supervised_build_removes_workspace_on_success(self):
        self.prepare()
        root = executor.workspace(self.env)
        with mock.patch.object(
            executor.subprocess,
            "run",
            side_effect=lambda argv, **kw: subprocess.CompletedProcess(
                argv, 0, self.fake_command_output(argv)
            ),
        ):
            executor.build_and_cleanup(self.env, ROOT)
        self.assertFalse(root.exists())

    def test_supervised_build_fsync_failure_leaves_workspace_for_recovery(self):
        self.prepare()
        root = executor.workspace(self.env)
        fsync = os.fsync

        def failing_fsync(fd):
            if (
                os.readlink(f"/proc/self/fd/{fd}") == str(root)
                and (root / "executor-clean-v3").exists()
                and not (root / "builder").exists()
                and (root / "source").exists()
            ):
                raise OSError("final directory fsync failed")
            return fsync(fd)

        with (
            mock.patch.object(
                executor.subprocess,
                "run",
                side_effect=lambda argv, **kw: subprocess.CompletedProcess(
                    argv, 0, self.fake_command_output(argv)
                ),
            ),
            mock.patch.object(os, "fsync", side_effect=failing_fsync),
            self.assertRaisesRegex(OSError, "final directory"),
        ):
            executor.build_and_cleanup(self.env, ROOT)
        with self.assertRaises(RuntimeError):
            executor.cleanup(self.env)
        self.assertTrue(root.exists())

    def test_supervised_build_each_fsync_failure_preserves_workspace(self):
        self.prepare()
        root = executor.workspace(self.env)
        fsync = os.fsync
        count = 0

        def counting_fsync(fd):
            nonlocal count
            count += 1
            return fsync(fd)

        def fake_run(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 0, self.fake_command_output(argv))

        with (
            mock.patch.object(executor.subprocess, "run", side_effect=fake_run),
            mock.patch.object(os, "fsync", side_effect=counting_fsync),
        ):
            executor.build_and_cleanup(self.env, ROOT)
        self.assertGreater(count, 0)
        for failure in range(1, count + 1):
            with self.subTest(fsync=failure):
                self.prepare()
                current = 0

                def failing_fsync(fd, *, failure=failure):
                    nonlocal current
                    current += 1
                    if current == failure:
                        raise OSError("injected fsync failure")
                    return fsync(fd)

                with (
                    mock.patch.object(executor.subprocess, "run", side_effect=fake_run),
                    mock.patch.object(os, "fsync", side_effect=failing_fsync),
                    self.assertRaisesRegex(OSError, "injected fsync"),
                ):
                    executor.build_and_cleanup(self.env, ROOT)
                self.assertTrue(root.exists())
                with self.assertRaises(RuntimeError):
                    executor.cleanup(self.env)
                shutil.rmtree(root)

    def test_missing_or_changed_historical_limit_blocks_build(self):
        for profile in (None, {"profile": "historical-testing-manifest-v1"}):
            with self.subTest(profile=profile):
                self.prepare()
                state_path = executor.workspace(self.env) / "state.json"
                state = json.loads(state_path.read_text())
                state["consumer_verification"] = profile
                state_path.write_text(json.dumps(state))
                with (
                    mock.patch.object(executor.subprocess, "run") as run,
                    self.assertRaises(ValueError),
                ):
                    executor.build(self.env, ROOT)
                run.assert_not_called()
                with self.assertRaisesRegex(RuntimeError, "manual recovery"):
                    executor.cleanup(self.env)
                shutil.rmtree(executor.workspace(self.env))

    def prepare(self):
        with mock.patch.object(
            executor.historical, "acquire", side_effect=self.acquire
        ):
            executor.acquire(self.env)

    def test_executor_retains_workspace_when_rm_leaves_resources(self):
        self.prepare()
        root = executor.workspace(self.env)
        builder = executor.builder_name(self.env)
        removed = False

        def run(argv, **kwargs):
            nonlocal removed
            if argv[:3] == ["docker", "buildx", "rm"]:
                removed = True
            if argv[:3] == ["docker", "container", "ls"]:
                output = "buildx_buildkit_" + builder + "0\n" if removed else ""
            elif argv[:3] == ["docker", "volume", "ls"]:
                output = "buildx_buildkit_" + builder + "0_state\n" if removed else ""
            elif argv[:3] == ["docker", "buildx", "version"]:
                output = "github.com/docker/buildx v0.39.1 test"
            elif argv[:3] == ["docker", "context", "show"]:
                output = "default"
            elif argv[:3] == ["docker", "context", "inspect"]:
                output = "unix:///var/run/docker.sock"
            elif argv[:2] == ["docker", "info"]:
                output = "test-daemon-123456789"
            elif argv[:3] == ["docker", "buildx", "inspect"]:
                output = f"Name: {builder}\nDriver: docker-container\nName: {builder}0\nEndpoint: unix:///var/run/docker.sock\n"
            else:
                output = executor.BUILD_TREE
            return subprocess.CompletedProcess(argv, 0, output)

        with (
            mock.patch.object(executor.subprocess, "run", side_effect=run),
            self.assertRaises(RuntimeError),
        ):
            executor.build(self.env, ROOT)
        self.assertTrue((root / "builder").exists())
        with self.assertRaises(RuntimeError):
            executor.cleanup(self.env)
        self.assertTrue(root.exists())

    def test_executor_changed_daemon_or_partial_removal_preserves_marker(self):
        for scenario in ("daemon", "partial"):
            with self.subTest(scenario=scenario):
                self.env["GITHUB_RUN_ATTEMPT"] = "3" if scenario == "daemon" else "4"
                self.prepare()
                root = executor.workspace(self.env)
                removed = False

                def run(argv, *, scenario=scenario, **kwargs):
                    nonlocal removed
                    if argv[:3] == ["docker", "buildx", "rm"]:
                        removed = True
                        if scenario == "partial":
                            raise subprocess.CalledProcessError(1, argv)
                    output = self.fake_command_output(argv)
                    if (
                        removed
                        and scenario == "daemon"
                        and argv[:2] == ["docker", "info"]
                    ):
                        output = "other-daemon-12345678"
                    return subprocess.CompletedProcess(argv, 0, output)

                with (
                    mock.patch.object(executor.subprocess, "run", side_effect=run),
                    self.assertRaises((RuntimeError, subprocess.CalledProcessError)),
                ):
                    executor.build(self.env, ROOT)
                self.assertTrue((root / "builder").exists())
                self.assertFalse((root / "executor-clean-v3").exists())
                with self.assertRaises(RuntimeError):
                    executor.cleanup(self.env)

    def test_legacy_success_only_executor_receipt_is_not_accepted(self):
        self.prepare()
        root = executor.workspace(self.env)
        (root / "executor-clean-v3").unlink()
        (root / "executor-clean").touch(mode=0o600)
        with self.assertRaisesRegex(RuntimeError, "evidence"):
            executor.cleanup(self.env)
        self.assertTrue(root.exists())

    def test_executor_clean_fsync_failure_keeps_marker(self):
        self.prepare()
        root = executor.workspace(self.env)
        fsync = os.fsync

        def failing_fsync(fd):
            if os.readlink(f"/proc/self/fd/{fd}").endswith("/executor-clean-v3"):
                raise OSError("simulated fsync failure")
            return fsync(fd)

        with (
            mock.patch.object(
                executor.subprocess,
                "run",
                side_effect=lambda argv, **kw: subprocess.CompletedProcess(
                    argv, 0, self.fake_command_output(argv)
                ),
            ),
            mock.patch.object(os, "fsync", side_effect=failing_fsync),
            self.assertRaisesRegex(OSError, "fsync"),
        ):
            executor.build(self.env, ROOT)
        self.assertTrue((root / "builder").exists())
        with self.assertRaisesRegex(RuntimeError, "builder"):
            executor.cleanup(self.env)

    def test_executor_final_directory_fsync_failure_blocks_later_cleanup(self):
        self.prepare()
        root = executor.workspace(self.env)
        fsync = os.fsync

        def failing_fsync(fd):
            if (
                os.readlink(f"/proc/self/fd/{fd}") == str(root)
                and (root / "executor-clean-v3").exists()
                and not (root / "builder").exists()
                and (root / "source").exists()
            ):
                raise OSError("final directory fsync failed")
            return fsync(fd)

        with (
            mock.patch.object(
                executor.subprocess,
                "run",
                side_effect=lambda argv, **kw: subprocess.CompletedProcess(
                    argv, 0, self.fake_command_output(argv)
                ),
            ),
            mock.patch.object(os, "fsync", side_effect=failing_fsync),
            self.assertRaisesRegex(OSError, "final directory"),
        ):
            executor.build(self.env, ROOT)
        with self.assertRaises(RuntimeError):
            executor.cleanup(self.env)
        self.assertTrue(root.exists())

    def test_executor_crash_before_final_sync_requires_manual_recovery(self):
        self.prepare()
        root = executor.workspace(self.env)
        pid = os.fork()
        if pid == 0:
            fsync = os.fsync

            def crash(fd):
                if (
                    os.readlink(f"/proc/self/fd/{fd}") == str(root)
                    and (root / "executor-clean-v3").exists()
                    and not (root / "builder").exists()
                    and (root / "source").exists()
                ):
                    os._exit(91)
                return fsync(fd)

            with (
                mock.patch.object(
                    executor.subprocess,
                    "run",
                    side_effect=lambda argv, **kw: subprocess.CompletedProcess(
                        argv, 0, self.fake_command_output(argv)
                    ),
                ),
                mock.patch.object(os, "fsync", side_effect=crash),
            ):
                executor.build(self.env, ROOT)
            os._exit(0)
        _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 91)
        self.assertTrue((root / "recovery-required-v1").exists())
        with self.assertRaises(RuntimeError):
            executor.cleanup(self.env)
        self.assertTrue(root.exists())

    def test_recovery_guard_fsync_failure_blocks_builder_and_cleanup(self):
        for phase in ("file", "directory"):
            with self.subTest(phase=phase):
                self.prepare()
                root = executor.workspace(self.env)
                guard = root / "recovery-required-v1"
                fsync = os.fsync
                calls = []

                def run(argv, *, calls=calls, **kwargs):
                    calls.append(argv)
                    return subprocess.CompletedProcess(
                        argv, 0, self.fake_command_output(argv)
                    )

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
                    mock.patch.object(executor.subprocess, "run", side_effect=run),
                    mock.patch.object(os, "fsync", side_effect=failing_fsync),
                    self.assertRaisesRegex(OSError, "guard fsync"),
                ):
                    executor.build(self.env, ROOT)
                self.assertFalse(
                    any(c[:3] == ["docker", "buildx", "create"] for c in calls)
                )
                with (
                    mock.patch.object(shutil, "rmtree") as remove,
                    self.assertRaises(RuntimeError),
                ):
                    executor.cleanup(self.env)
                remove.assert_not_called()
                shutil.rmtree(root)

    def test_failed_acquisition_never_produces_buildable_state(self):
        with (
            mock.patch.object(executor.historical, "acquire", side_effect=ValueError),
            self.assertRaises(ValueError),
        ):
            executor.acquire(self.env)
        self.assertFalse((executor.workspace(self.env) / "state.json").exists())

    def test_exact_layout_only_and_credential_free_cacheonly(self):
        self.prepare()
        calls = []

        def run(argv, **kwargs):
            calls.append((argv, kwargs))
            return subprocess.CompletedProcess(argv, 0, self.fake_command_output(argv))

        with mock.patch.object(executor.subprocess, "run", side_effect=run):
            executor.build(self.env, ROOT)
        commands = [call[0] for call in calls]
        archive = next(cmd for cmd in commands if "archive" in cmd)
        self.assertEqual(archive[-1], "811d9e5e0e6b299a0bf205f23b4b281c741dba0d")
        self.assertNotEqual(archive[-1], self.env["GITHUB_SHA"])
        create = next(
            cmd for cmd in commands if cmd[:3] == ["docker", "buildx", "create"]
        )
        self.assertIn(
            "image=moby/buildkit@sha256:7583a0667093d941826bcd1d2878d6a360dfd08a82c93e6d6a6f6cce78801e12",
            create,
        )
        build = next(
            cmd for cmd in commands if cmd[:3] == ["docker", "buildx", "build"]
        )
        self.assertIn("--output=type=cacheonly", build)
        self.assertTrue(
            any("=oci-layout://" in arg and "@sha256:" in arg for arg in build)
        )
        self.assertFalse(any(arg in build for arg in ("--push", "--load", "--tag")))
        self.assertFalse(any(arg.startswith("--cache-to") for arg in build))
        self.assertFalse(any("skip_flatpaks" in arg for arg in build))
        self.assertIn(
            f"fedora_bootc_base=registry.fedoraproject.org/fedora-bootc@{executor.historical.BASE_MANIFEST}",
            build,
        )
        self.assertFalse(any("docker-image://" in arg for arg in build))
        for _, kwargs in calls:
            self.assertNotIn("R2_SECRET_ACCESS_KEY", kwargs["env"])
            self.assertNotIn("GH_TOKEN", kwargs["env"])
        removal = next(
            command for command in commands if command[:3] == ["docker", "buildx", "rm"]
        )
        self.assertNotIn("--keep-state", removal)

    def test_bad_digest_prevents_every_build_command(self):
        self.prepare()
        state_path = executor.workspace(self.env) / "state.json"
        state = json.loads(state_path.read_text())
        state["summary"]["manifest_digest"] = "sha256:" + "f" * 64
        state_path.write_text(json.dumps(state))
        with mock.patch.object(executor.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                executor.build(self.env, ROOT)
            run.assert_not_called()

    def test_wrong_input_tree_prevents_builder_creation(self):
        self.prepare()
        with (
            mock.patch.object(
                executor.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, "0" * 40),
            ) as run,
            self.assertRaisesRegex(ValueError, "tree mismatch"),
        ):
            executor.build(self.env, ROOT)
        self.assertFalse(
            any(call.args[0][0] == "docker" for call in run.call_args_list)
        )

    def test_other_consumer_attempt_is_rejected(self):
        self.prepare()
        changed = dict(self.env, GITHUB_RUN_ATTEMPT="3")
        with self.assertRaises((ValueError, OSError)):
            executor.build(changed, ROOT)

    def test_receipt_state_from_other_consumer_attempt_is_rejected(self):
        self.prepare()
        state_path = executor.workspace(self.env) / "state.json"
        state = json.loads(state_path.read_text())
        state["reader"]["GITHUB_RUN_ATTEMPT"] = "1"
        state_path.write_text(json.dumps(state))
        with mock.patch.object(executor.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                executor.build(self.env, ROOT)
            run.assert_not_called()

    def test_failed_build_removes_builder(self):
        self.prepare()
        calls = []

        def run(argv, **kwargs):
            calls.append(argv)
            if argv[:3] == ["docker", "buildx", "build"]:
                raise subprocess.CalledProcessError(1, argv)
            return subprocess.CompletedProcess(argv, 0, self.fake_command_output(argv))

        with (
            mock.patch.object(executor.subprocess, "run", side_effect=run),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            executor.build(self.env, ROOT)
        self.assertTrue(any(c[:3] == ["docker", "buildx", "rm"] for c in calls))
        self.assertEqual(sum(c[:3] == ["docker", "buildx", "build"] for c in calls), 1)

    def test_private_command_policy_covers_build_and_later_cleanup(self):
        for fail in (False, True):
            with self.subTest(fail=fail):
                self.env["GITHUB_RUN_ATTEMPT"] = "2" if fail else "3"
                self.prepare()
                calls = []
                output = io.StringIO()

                def run(argv, *, calls=calls, fail=fail, **kwargs):
                    calls.append(argv)
                    if not kwargs.get("capture_output"):
                        self.assertEqual(kwargs["stdout"], subprocess.DEVNULL)
                        self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
                    if fail and argv[:3] == ["docker", "buildx", "build"]:
                        raise subprocess.CalledProcessError(
                            1, ["private-kernel-guard"], "private-kernel-guard"
                        )
                    return subprocess.CompletedProcess(
                        argv, 0, self.fake_command_output(argv)
                    )

                with (
                    mock.patch.object(executor.subprocess, "run", side_effect=run),
                    redirect_stdout(output),
                    redirect_stderr(output),
                ):
                    try:
                        executor.build(self.env, ROOT)
                        self.assertFalse(fail)
                    except subprocess.CalledProcessError as error:
                        self.assertTrue(fail)
                        traceback.print_exception(error)
                for name in ("create", "build", "rm"):
                    self.assertTrue(
                        any(c[:3] == ["docker", "buildx", name] for c in calls)
                    )
                self.assertNotIn("private-kernel-guard", output.getvalue())

    def test_create_or_removal_failure_preserves_executor_evidence(self):
        for attempt, failing_command in enumerate(("create", "rm"), start=2):
            with self.subTest(command=failing_command):
                self.env["GITHUB_RUN_ATTEMPT"] = str(attempt)
                self.prepare()
                calls = []

                def run(
                    argv, *, calls=calls, failing_command=failing_command, **kwargs
                ):
                    calls.append(argv)
                    if argv[:3] == ["docker", "buildx", failing_command]:
                        raise subprocess.CalledProcessError(1, argv)
                    return subprocess.CompletedProcess(
                        argv, 0, self.fake_command_output(argv)
                    )

                with (
                    mock.patch.object(executor.subprocess, "run", side_effect=run),
                    self.assertRaises(subprocess.CalledProcessError),
                ):
                    executor.build(self.env, ROOT)
                root = executor.workspace(self.env)
                self.assertTrue((root / "builder").exists())
                self.assertFalse((root / "executor-clean-v3").exists())
                with self.assertRaisesRegex(RuntimeError, "builder"):
                    executor.cleanup(self.env)
                self.assertTrue((root / "state.json").exists())
                if failing_command == "create":
                    self.assertFalse(
                        any(c[:3] == ["docker", "buildx", "rm"] for c in calls)
                    )

    def test_tampered_receipt_refuses_before_cli(self):
        self.prepare()
        receipt = executor.workspace(self.env) / "acquired/acquisition-receipt.json"
        receipt.write_bytes(receipt.read_bytes() + b" ")
        with mock.patch.object(executor.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                executor.build(self.env, ROOT)
            run.assert_not_called()

    def test_altered_layout_refuses_before_cli(self):
        self.prepare()
        index = executor.workspace(self.env) / "acquired/layout/index.json"
        index.write_bytes(b'{"manifests":[]}')
        with mock.patch.object(executor.subprocess, "run") as run:
            with self.assertRaises((ValueError, IndexError)):
                executor.build(self.env, ROOT)
            run.assert_not_called()

    def test_main_acquisition_failure_does_not_launch_build(self):
        with (
            mock.patch.dict(os.environ, self.env, clear=True),
            mock.patch.object(sys, "argv", ["executor", "acquire"]),
            mock.patch.object(executor.historical, "acquire", side_effect=ValueError),
            mock.patch.object(
                executor.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, executor.BUILD_TREE),
            ) as run,
        ):
            with self.assertRaises(ValueError):
                executor.main()
            run.assert_not_called()

    def test_main_build_has_no_reader_credentials(self):
        self.prepare()
        with (
            mock.patch.dict(os.environ, self.env, clear=True),
            mock.patch.object(sys, "argv", ["executor", "build"]),
            mock.patch.object(
                executor.subprocess,
                "run",
                side_effect=lambda argv, **kw: subprocess.CompletedProcess(
                    argv, 0, self.fake_command_output(argv)
                ),
            ) as run,
        ):
            executor.main()
        self.assertTrue(
            any(
                c.args[0][:3] == ["docker", "buildx", "build"]
                for c in run.call_args_list
            )
        )
        for call in run.call_args_list:
            self.assertNotIn("R2_SECRET_ACCESS_KEY", call.kwargs["env"])
            self.assertNotIn("GH_TOKEN", call.kwargs["env"])

    def test_entrypoint_executes_fake_cli_and_tears_down(self):
        self.prepare()
        fake = self.root / "bin"
        fake.mkdir()
        log = self.root / "cli.jsonl"
        script = (
            "#!/usr/bin/python3\n"
            "import json, os, sys\n"
            f"with open({str(log)!r}, 'a') as f:\n"
            "    f.write(json.dumps({'argv': sys.argv, 'env': dict(os.environ)}) + '\\n')\n"
            f"if 'rev-parse' in sys.argv: print({executor.BUILD_TREE!r})\n"
            "elif sys.argv[1:3] == ['buildx', 'version']: print('buildx v0.39.1 test')\n"
            "elif sys.argv[1:3] == ['context', 'show']: print('default')\n"
            "elif sys.argv[1:3] == ['context', 'inspect']: print('unix:///var/run/docker.sock')\n"
            "elif sys.argv[1:2] == ['info']: print('test-daemon-123456789')\n"
            f"elif sys.argv[1:3] == ['buildx', 'inspect']: print('Name: {executor.builder_name(self.env)}\\nDriver: docker-container\\nName: {executor.builder_name(self.env)}0\\nEndpoint: unix:///var/run/docker.sock')\n"
        )
        for name in ("docker", "git", "tar"):
            tool = fake / name
            tool.write_text(script)
            tool.chmod(0o700)
        env = dict(self.env, PATH=str(fake))
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(sys, "argv", ["executor", "build"]),
        ):
            executor.main()
        calls = [json.loads(line) for line in log.read_text().splitlines()]
        builds = [c for c in calls if c["argv"][1:3] == ["buildx", "build"]]
        self.assertEqual(len(builds), 1)
        self.assertIn("--output=type=cacheonly", builds[0]["argv"])
        self.assertTrue(any(c["argv"][1:3] == ["buildx", "rm"] for c in calls))
        for call in calls:
            self.assertNotIn("R2_SECRET_ACCESS_KEY", call["env"])
            self.assertNotIn("GH_TOKEN", call["env"])

    def test_cleanup_preserves_workspace_when_builder_removal_is_unverified(self):
        self.prepare()
        (executor.workspace(self.env) / "builder").touch()
        with (
            mock.patch.object(
                executor.subprocess,
                "run",
                side_effect=subprocess.CalledProcessError(1, "docker"),
            ) as run,
            self.assertRaisesRegex(RuntimeError, "builder"),
        ):
            executor.cleanup(self.env)
        run.assert_not_called()
        self.assertTrue((executor.workspace(self.env) / "builder").exists())

    def test_legacy_workspace_without_proof_is_preserved(self):
        self.prepare()
        root = executor.workspace(self.env)
        (root / "executor-clean-v3").unlink(missing_ok=True)
        with (
            mock.patch.object(executor.subprocess, "run") as run,
            self.assertRaisesRegex(RuntimeError, "evidence"),
        ):
            executor.build(self.env, ROOT)
        run.assert_not_called()
        with self.assertRaisesRegex(RuntimeError, "evidence"):
            executor.cleanup(self.env)
        self.assertTrue((root / "state.json").exists())

    def test_standalone_cleanup_preserves_current_private_workspace(self):
        self.prepare()
        other = self.root / "unrelated"
        other.mkdir()
        with self.assertRaisesRegex(RuntimeError, "manual recovery"):
            executor.cleanup(self.env)
        self.assertTrue(executor.workspace(self.env).exists())
        self.assertTrue(other.exists())


if __name__ == "__main__":
    unittest.main()
