import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_historical_workstation_export import exporter


class CleanupGateTests(unittest.TestCase):
    def test_builder_metadata_rejects_multiple_nodes_or_wrong_endpoint(self):
        for output in (
            "Name: demo\nDriver: docker-container\nName: demo0\nEndpoint: other\n",
            "Name: demo\nDriver: docker-container\nName: demo0\nEndpoint: unix:///var/run/docker.sock\nName: demo1\nEndpoint: unix:///var/run/docker.sock\n",
        ):
            with (
                self.subTest(output=output),
                mock.patch.object(exporter, "command_output", return_value=output),
                self.assertRaises(RuntimeError),
            ):
                exporter.validate_builder({}, "demo")

    def test_resource_listing_checks_both_exact_names(self):
        with mock.patch.object(
            exporter,
            "command_output",
            side_effect=[
                "other\nbuildx_buildkit_demo0\n",
                "buildx_buildkit_demo0_state\n",
            ],
        ):
            self.assertEqual(
                exporter.builder_resources({}, "demo"),
                (["buildx_buildkit_demo0"], ["buildx_buildkit_demo0_state"]),
            )

    def test_successful_rm_with_leftover_resources_fails_closed(self):
        for containers, volumes in (
            ("buildx_buildkit_demo0\n", ""),
            ("", "buildx_buildkit_demo0_state\n"),
        ):
            with self.subTest(containers=containers, volumes=volumes):
                self.check_removal(containers=containers, volumes=volumes)

    def test_daemon_changed_fails_closed(self):
        self.check_removal(changed=True)

    def test_partial_removal_fails_closed(self):
        self.check_removal(fail=True)

    def check_removal(self, containers="", volumes="", changed=False, fail=False):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "builder").touch()
            calls = []

            def run(argv, **kwargs):
                calls.append(argv)
                if argv[:3] == ["docker", "buildx", "rm"] and fail:
                    raise subprocess.CalledProcessError(1, argv)
                return subprocess.CompletedProcess(argv, 0, "")

            original = ("default", "unix:///var/run/docker.sock", "daemon-a")
            snapshot = mock.Mock(
                side_effect=[
                    original,
                    original,
                    (
                        "default",
                        "unix:///var/run/docker.sock",
                        "daemon-b" if changed else "daemon-a",
                    ),
                    original,
                ]
            )
            with (
                mock.patch.object(exporter, "run_command", side_effect=run),
                mock.patch.object(exporter, "daemon_identity", snapshot, create=True),
                mock.patch.object(
                    exporter,
                    "builder_resources",
                    return_value=(containers.splitlines(), volumes.splitlines()),
                    create=True,
                ),
                mock.patch.object(exporter, "validate_builder", create=True),
                self.assertRaises((RuntimeError, subprocess.CalledProcessError)),
            ):
                exporter.remove_builder(path, {}, "demo")
            self.assertTrue((path / "builder").exists())
            self.assertFalse((path / "builder-removal-success-v3").exists())


if __name__ == "__main__":
    unittest.main()
