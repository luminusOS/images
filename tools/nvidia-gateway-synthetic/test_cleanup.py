import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import cleanup


class CleanupTest(unittest.TestCase):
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
