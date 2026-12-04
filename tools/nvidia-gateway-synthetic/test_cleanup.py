import contextlib
import errno
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import cleanup


class CleanupTest(unittest.TestCase):
    def test_removal_reports_closed_operation_without_path_or_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "private-workspace"
            root.mkdir()
            (root / "owner").write_text("gateway-123-2")

            def fail(path, *, onerror):
                try:
                    raise PermissionError(
                        errno.EACCES, "private message", "/secret/path"
                    )
                except OSError:
                    onerror(os.unlink, "/secret/path", sys.exc_info())

            with (
                mock.patch.object(cleanup.shutil, "rmtree", side_effect=fail),
                self.assertRaises(cleanup.CleanupError) as error,
            ):
                cleanup.clean(root, "gateway-123-2")
            output = io.StringIO()
            with contextlib.redirect_stderr(output):
                cleanup.report_error(error.exception)
            self.assertEqual(
                output.getvalue(),
                "Synthetic cleanup failed: workspace_remove "
                "(errno=EACCES, operation=unlink, object=unavailable, parent=unavailable).\n",
            )

    def test_identity_distinguishes_marker_missing_from_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "work"
            root.mkdir()
            for owner, operation in (
                (None, "read_owner"),
                ("foreign", "compare_owner"),
            ):
                if owner is not None:
                    (root / "owner").write_text(owner)
                with self.assertRaises(cleanup.CleanupError) as error:
                    cleanup.clean(root, "gateway-123-2")
                output = io.StringIO()
                with contextlib.redirect_stderr(output):
                    cleanup.report_error(error.exception)
                self.assertEqual(
                    output.getvalue(),
                    f"Synthetic cleanup failed: workspace_identity (operation={operation}).\n",
                )

    def test_unrecognized_operation_and_raced_symlink_are_not_inspected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "work"
            root.mkdir()
            (root / "owner").write_text("gateway-123-2")
            outside = Path(directory) / "outside"
            outside.mkdir()
            (outside / "secret").write_text("private content")
            victim = root / "victim"
            victim.symlink_to(outside, target_is_directory=True)

            def fail(path, *, onerror):
                try:
                    raise OSError(errno.ELOOP, "private message", str(victim))
                except OSError:
                    onerror(lambda: None, str(victim), sys.exc_info())

            with (
                mock.patch.object(cleanup.shutil, "rmtree", side_effect=fail),
                self.assertRaises(cleanup.CleanupError) as error,
            ):
                cleanup.clean(root, "gateway-123-2")
            output = io.StringIO()
            with (
                mock.patch.object(cleanup.os, "stat", side_effect=OSError("private")),
                mock.patch.object(cleanup.os, "open", side_effect=OSError("private")),
                contextlib.redirect_stderr(output),
            ):
                cleanup.report_error(error.exception)
            self.assertEqual(
                output.getvalue(),
                "Synthetic cleanup failed: workspace_remove (errno=ELOOP, "
                "operation=unavailable, object=unavailable, parent=unavailable).\n",
            )
            self.assertEqual((outside / "secret").read_text(), "private content")

    def test_cleanup_does_not_follow_nested_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "work"
            root.mkdir()
            (root / "owner").write_text("gateway-123-2")
            outside = Path(directory) / "outside"
            outside.mkdir()
            (outside / "secret").write_text("private content")
            (root / "link").symlink_to(outside, target_is_directory=True)
            cleanup.clean(root, "gateway-123-2")
            self.assertFalse(root.exists())
            self.assertEqual((outside / "secret").read_text(), "private content")

    def test_workspace_removal_errno_diagnostic_is_allowlisted(self):
        for number, expected in (
            (errno.EACCES, "EACCES"),
            (errno.EPERM, "EPERM"),
            (errno.ENOTEMPTY, "ENOTEMPTY"),
            (errno.EBUSY, "EBUSY"),
            (errno.EROFS, "EROFS"),
            (errno.ENOENT, "ENOENT"),
            (123456, "other"),
            (None, "other"),
        ):
            with (
                self.subTest(number=number),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory) / "work"
                root.mkdir()
                (root / "owner").write_text("gateway-123-2")
                with (
                    mock.patch.object(
                        cleanup.shutil,
                        "rmtree",
                        side_effect=OSError(number, "secret", "/private/path"),
                    ),
                    self.assertRaises(cleanup.CleanupError) as error,
                ):
                    cleanup.clean(root, "gateway-123-2")
                output = io.StringIO()
                with contextlib.redirect_stderr(output):
                    cleanup.report_error(error.exception)
                self.assertEqual(
                    output.getvalue(),
                    f"Synthetic cleanup failed: workspace_remove (errno={expected}, "
                    "operation=unavailable, object=unavailable, parent=unavailable).\n",
                )

    @unittest.skipIf(os.geteuid() == 0, "requires an unprivileged user")
    def test_real_readonly_directory_reports_permission_denied(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "gateway-synthetic-123-2"
            root.mkdir()
            (root / "owner").write_text("gateway-123-2")
            nested = root / "private"
            nested.mkdir()
            (nested / "secret").write_text("do not log")
            nested.chmod(0o555)
            try:
                result = subprocess.run(
                    [sys.executable, str(Path(cleanup.__file__))],
                    env=dict(
                        os.environ,
                        RUNNER_TEMP=directory,
                        GITHUB_RUN_ID="123",
                        GITHUB_RUN_ATTEMPT="2",
                        PYTHONDONTWRITEBYTECODE="1",
                    ),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertEqual(
                    result.stderr,
                    "Synthetic cleanup failed: workspace_remove (errno=EACCES, "
                    "operation=unlink, object=unavailable, parent=unavailable).\n",
                )
            finally:
                nested.chmod(0o700)

    def test_fixed_stage_diagnostics(self):
        name = "gateway-123-2"
        scenarios = (
            ("container_list", [cleanup.CleanupError("secret /path")]),
            ("container_inspect", [name, cleanup.CleanupError("secret /path")]),
            ("container_label", [name, "foreign"]),
            ("container_remove", [name, name, cleanup.CleanupError("secret /path")]),
            (
                "container_confirm",
                [name, name, "", cleanup.CleanupError("secret /path")],
            ),
            ("container_confirm", [name, name, "", name]),
            ("volume_list", ["", cleanup.CleanupError("secret /path")]),
            ("volume_inspect", ["", name, cleanup.CleanupError("secret /path")]),
            ("volume_label", ["", name, "foreign"]),
            ("volume_remove", ["", name, name, cleanup.CleanupError("secret /path")]),
            (
                "volume_confirm",
                ["", name, name, "", cleanup.CleanupError("secret /path")],
            ),
            ("volume_confirm", ["", name, name, "", name]),
        )
        for code, responses in scenarios:
            with (
                self.subTest(code=code, responses=responses),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory) / "work"
                root.mkdir()
                (root / "owner").write_text(name)
                (root / "active").touch()
                with (
                    mock.patch.object(
                        cleanup, "docker", side_effect=responses
                    ) as docker,
                    self.assertRaises(cleanup.CleanupError) as error,
                ):
                    cleanup.clean(root, name)
                self.assertEqual(str(error.exception), code)
                self.assertTrue((root / "owner").exists())
                if code.endswith("_label"):
                    self.assertFalse(
                        any(call.args[1:2] == ("rm",) for call in docker.call_args_list)
                    )

    def test_identity_diagnostics_and_no_foreign_removal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "work"
            root.mkdir()
            for owner in (None, "foreign", "\udcff"):
                with (
                    self.subTest(owner=owner),
                    mock.patch.object(cleanup, "docker") as docker,
                ):
                    marker = root / "owner"
                    if owner is not None:
                        marker.write_bytes(
                            owner.encode("utf-8", errors="surrogateescape")
                        )
                    with self.assertRaises(cleanup.CleanupError) as error:
                        cleanup.clean(root, "gateway-123-2")
                    self.assertEqual(str(error.exception), "workspace_identity")
                    docker.assert_not_called()
                    marker.unlink(missing_ok=True)

    def test_workspace_removal_failure_has_fixed_code(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "work"
            root.mkdir()
            (root / "owner").write_text("gateway-123-2")
            with (
                mock.patch.object(
                    cleanup.shutil,
                    "rmtree",
                    side_effect=PermissionError("private /path"),
                ) as removal,
                self.assertRaises(cleanup.CleanupError) as error,
            ):
                cleanup.clean(root, "gateway-123-2")
            self.assertEqual(str(error.exception), "workspace_remove")
            removal.assert_called_once_with(root, onerror=mock.ANY)

    def test_main_emits_only_fixed_code(self):
        output = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"GITHUB_RUN_ID": "bad"}, clear=True),
            contextlib.redirect_stderr(output),
            self.assertRaises(cleanup.CleanupError) as error,
        ):
            cleanup.main()
        self.assertEqual(str(error.exception), "runner_identity")
        for code in (
            "runner_identity",
            "workspace_identity",
            "workspace_remove",
            *(
                f"{kind}_{stage}"
                for kind in ("container", "volume")
                for stage in ("list", "inspect", "label", "remove", "confirm")
            ),
            "secret /path",
        ):
            with self.subTest(code=code):
                output = io.StringIO()
                with contextlib.redirect_stderr(output):
                    cleanup.report_error(cleanup.CleanupError(code))
                expected = "unknown" if code == "secret /path" else code
                self.assertEqual(
                    output.getvalue(), f"Synthetic cleanup failed: {expected}.\n"
                )

    def test_cli_hides_docker_stderr_and_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "gateway-synthetic-123-2"
            root.mkdir()
            (root / "owner").write_text("gateway-123-2")
            (root / "active").touch()
            stub = Path(directory) / "docker"
            stub.write_text("#!/bin/sh\necho 'private /path exception' >&2\nexit 1\n")
            stub.chmod(0o700)
            env = dict(
                os.environ,
                PATH=directory,
                RUNNER_TEMP=directory,
                GITHUB_RUN_ID="123",
                GITHUB_RUN_ATTEMPT="2",
                PYTHONDONTWRITEBYTECODE="1",
            )
            result = subprocess.run(
                [sys.executable, str(Path(cleanup.__file__))],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertEqual(
                result.stderr, "Synthetic cleanup failed: container_list.\n"
            )
            self.assertTrue(root.exists())

    def test_workflow_trap_preserves_failure_and_cleanup_failure(self):
        workflow = (
            Path(__file__).resolve().parents[2]
            / ".github/workflows/nvidia-gateway-synthetic.yml"
        ).read_text()
        self.assertIn("if: ${{ always() }}", workflow)
        self.assertNotIn("continue-on-error", workflow)
        body = workflow.split("          cleanup() {\n", 1)[1].split(
            "          trap cleanup EXIT\n", 1
        )[0]
        body = "\n".join(line[10:] for line in body.splitlines())
        with tempfile.TemporaryDirectory() as directory:
            stub = Path(directory) / "python3"
            stub.write_text('#!/bin/sh\nexit "$CLEANUP_EXIT"\n')
            stub.chmod(0o700)
            for work_exit, cleanup_exit, expected in (
                (0, 0, 0),
                (7, 0, 7),
                (0, 1, 1),
                (7, 1, 7),
            ):
                with self.subTest(work_exit=work_exit, cleanup_exit=cleanup_exit):
                    env = dict(
                        os.environ,
                        PATH=directory + ":" + os.environ["PATH"],
                        GITHUB_WORKSPACE=directory,
                        CLEANUP_EXIT=str(cleanup_exit),
                    )
                    script = (
                        f"cleanup() {{\n{body}\ntrap cleanup EXIT\nexit {work_exit}\n"
                    )
                    result = subprocess.run(
                        ["bash", "-c", script],
                        env=env,
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(result.returncode, expected)

    def test_removes_only_labelled_resources_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "gateway-synthetic-123-2"
            root.mkdir()
            (root / "owner").write_text("gateway-123-2")
            (root / "active").touch()
            state = {"container": True, "volume": True}

            def docker(*args):
                if args[:3] == ("container", "ls", "-a"):
                    return "gateway-123-2\nother\n" if state["container"] else "other\n"
                if args[:3] == ("volume", "ls", "-q"):
                    return "gateway-123-2\nother\n" if state["volume"] else "other\n"
                if args[:2] in (("container", "inspect"), ("volume", "inspect")):
                    return "gateway-123-2\n"
                if args[:2] == ("container", "rm"):
                    state["container"] = False
                    return ""
                if args[:2] == ("volume", "rm"):
                    state["volume"] = False
                    return ""
                raise AssertionError(args)

            with mock.patch.object(cleanup, "docker", side_effect=docker):
                cleanup.clean(root, "gateway-123-2")
                cleanup.clean(root, "gateway-123-2")
            self.assertFalse(root.exists())
            self.assertEqual(state, {"container": False, "volume": False})

    def test_foreign_resource_is_never_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "work"
            root.mkdir()
            (root / "owner").write_text("gateway-123-2")
            (root / "active").touch()
            with (
                mock.patch.object(
                    cleanup,
                    "docker",
                    side_effect=[
                        "gateway-123-2\n",
                        "foreign\n",
                    ],
                ) as docker,
                self.assertRaises(cleanup.CleanupError),
            ):
                cleanup.clean(root, "gateway-123-2")
            self.assertTrue(root.exists())
            self.assertFalse(
                any(
                    call.args[:2] == ("container", "rm")
                    for call in docker.call_args_list
                )
            )

    def test_failed_removal_and_unverifiable_listing_fail(self):
        for responses in (
            ["gateway-123-2\n", "gateway-123-2\n", cleanup.CleanupError()],
            [cleanup.CleanupError()],
        ):
            with (
                self.subTest(responses=responses),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory) / "work"
                root.mkdir()
                (root / "owner").write_text("gateway-123-2")
                (root / "active").touch()
                with (
                    mock.patch.object(cleanup, "docker", side_effect=responses),
                    self.assertRaises(cleanup.CleanupError),
                ):
                    cleanup.clean(root, "gateway-123-2")
                self.assertTrue(root.exists())

    def test_marker_required(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "work"
            root.mkdir()
            with mock.patch.object(cleanup, "docker") as docker:
                with self.assertRaises(cleanup.CleanupError):
                    cleanup.clean(root, "gateway-123-2")
                docker.assert_not_called()


if __name__ == "__main__":
    unittest.main()
