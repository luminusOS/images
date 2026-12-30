import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "ci_package", ROOT / ".github/scripts/ci-package.py"
)
ci_package = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ci_package)
HOST = importlib.util.spec_from_file_location(
    "run_packager", ROOT / ".github/scripts/run-packager.py"
)
launcher = importlib.util.module_from_spec(HOST)
HOST.loader.exec_module(launcher)

INDEX_IMAGE = f"ghcr.io/example/live@sha256:{'a' * 64}"
CHILD_DIGEST = f"sha256:{'b' * 64}"
MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"


def descriptor(
    os_name: str = "linux", architecture: str = "amd64"
) -> dict[str, object]:
    return {
        "mediaType": MANIFEST_TYPE,
        "digest": CHILD_DIGEST,
        "platform": {"os": os_name, "architecture": architecture},
    }


def index(*manifests: object) -> dict[str, object]:
    return {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": list(manifests),
    }


class ResolveImageTests(unittest.TestCase):
    def test_index_ignores_attestation_first(self) -> None:
        raw = index(descriptor("unknown", "unknown"), descriptor())
        self.assertEqual(
            launcher.select_manifest(INDEX_IMAGE, raw),
            f"ghcr.io/example/live@{CHILD_DIGEST}",
        )

    def test_simple_manifest_preserves_reference(self) -> None:
        for media_type in (
            MANIFEST_TYPE,
            "application/vnd.docker.distribution.manifest.v2+json",
        ):
            with self.subTest(media_type=media_type):
                manifest = {
                    "schemaVersion": 2,
                    "mediaType": media_type,
                    "config": {},
                    "layers": [],
                }
                self.assertEqual(
                    launcher.select_manifest(INDEX_IMAGE, manifest), INDEX_IMAGE
                )

    def test_docker_manifest_list_resolves_child(self) -> None:
        raw = index(descriptor("linux", "arm64"), descriptor())
        raw["mediaType"] = "application/vnd.docker.distribution.manifest.list.v2+json"
        self.assertEqual(
            launcher.select_manifest(INDEX_IMAGE, raw),
            f"ghcr.io/example/live@{CHILD_DIGEST}",
        )

    def test_missing_or_ambiguous_platform_is_rejected(self) -> None:
        for raw in (
            index(),
            index(descriptor("unknown", "unknown")),
            index(descriptor("linux", "arm64")),
            index(descriptor(), descriptor()),
        ):
            with (
                self.subTest(raw=raw),
                self.assertRaisesRegex(ValueError, "linux/amd64"),
            ):
                launcher.select_manifest(INDEX_IMAGE, raw)

    def test_malformed_manifest_is_rejected(self) -> None:
        bad_digest = descriptor()
        bad_digest["digest"] = "sha256:invalid"
        for raw in (
            [],
            {},
            index(bad_digest),
            index(None),
            index({}),
            index({**descriptor(), "platform": []}),
            index({**descriptor(), "mediaType": "unexpected"}),
            {**index(), "manifests": {}},
            {**index(), "schemaVersion": 1},
            {"schemaVersion": 2, "mediaType": MANIFEST_TYPE},
            {
                "schemaVersion": 2,
                "mediaType": MANIFEST_TYPE,
                "config": {},
                "layers": {},
            },
        ):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                launcher.select_manifest(INDEX_IMAGE, raw)

    def test_mutable_or_malformed_reference_is_rejected_before_inspect(self) -> None:
        for image in (
            "example/live:tag",
            "example/live@sha256:bad",
            f"@sha256:{'a' * 64}",
        ):
            with (
                self.subTest(image=image),
                patch.object(ci_package.subprocess, "run") as run,
            ):
                with self.assertRaises(ValueError):
                    launcher.build_inputs(
                        "iso",
                        {"WORKSTATION_ISO_IMAGE": image, "OUTPUT_NAME": "output.iso"},
                    )
                run.assert_not_called()


class PackageTests(unittest.TestCase):
    def test_only_the_release_disk_gets_the_workstation_update_channel(self):
        def jobs(name):
            return yaml.safe_load((ROOT / ".github/workflows" / name).read_text())[
                "jobs"
            ]

        publish = jobs("publish.yml")
        step = next(
            s
            for s in publish["qcow2"]["steps"]
            if "WORKSTATION_IMAGE" in s.get("env", {})
        )
        self.assertIn(
            "needs.publish-images.outputs.workstation_candidate",
            step["env"]["WORKSTATION_IMAGE"],
        )
        self.assertEqual(
            step["env"]["WORKSTATION_TARGET_IMAGE"],
            "ghcr.io/${{ needs.containers.outputs.image_namespace }}/luminusos-workstation:${{ needs.containers.outputs.branch_tag }}",
        )
        self.assertNotIn("WORKSTATION_TARGET_IMAGE", str(publish["iso"]))
        self.assertNotIn(
            "WORKSTATION_TARGET_IMAGE", str(jobs("installation-validation.yml")["disk"])
        )

    def test_published_disk_requires_a_channel_in_the_candidate_namespace(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "disk.qcow2"
            output.touch()
            env = {
                "WORKSTATION_IMAGE": f"{launcher.CANDIDATES}@{CHILD_DIGEST}",
                "OUTPUT_NAME": str(output),
            }
            for tag in ("testing-45", "45", "latest", "testing", "candidate-12", ""):
                target = f"{launcher.WORKSTATION}:{tag}" if tag else ""
                with (
                    self.subTest(tag=tag),
                    patch.dict(
                        os.environ,
                        env | {"WORKSTATION_TARGET_IMAGE": target},
                        clear=True,
                    ),
                    patch.object(sys, "argv", ["ci-package.py", "qcow2"]),
                    patch.object(ci_package.subprocess, "run") as run,
                ):
                    params = dict(
                        os.environ,
                        OUTPUT_NAME=output.name,
                        GITHUB_REF="refs/heads/release/45"
                        if tag == "45"
                        else "refs/heads/main",
                    )
                    if tag in ("testing-45", "45"):
                        self.assertEqual(
                            launcher.build_inputs("qcow2", params)[2], target
                        )
                        self.assertEqual(ci_package.main(), 0)
                        self.assertEqual(
                            run.call_args.args[0][-2:], ["--bootc-target-ref", target]
                        )
                    else:
                        with self.assertRaises(ValueError):
                            launcher.build_inputs("qcow2", params)
                        run.assert_not_called()

    def test_invalid_format_has_no_side_effects(self) -> None:
        with (
            patch.object(sys, "argv", ["ci-package.py", "bad"]),
            patch.object(ci_package.subprocess, "run") as run,
        ):
            with self.assertRaises(SystemExit):
                ci_package.main()
            run.assert_not_called()

    def test_iso_uses_the_live_image_and_preinstalled_tools(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "output.iso"
            output.touch()
            env = {
                "WORKSTATION_ISO_IMAGE": f"ghcr.io/example/live@{CHILD_DIGEST}",
                "OUTPUT_NAME": str(output),
            }
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(sys, "argv", ["ci-package.py", "iso"]),
                patch.object(ci_package.subprocess, "run") as run,
            ):
                self.assertEqual(ci_package.main(), 0)
                self.assertEqual(
                    os.environ["WORKSTATION_ISO_IMAGE"], env["WORKSTATION_ISO_IMAGE"]
                )
            calls = run.call_args_list
            self.assertEqual(len(calls), 3)
            self.assertEqual(Path(calls[0].args[0][1]).name, "ci-mount-probe.py")
            self.assertEqual(
                calls[1].args[0],
                ["podman", "pull", f"ghcr.io/example/live@{CHILD_DIGEST}"],
            )
            self.assertEqual(
                calls[2].args[0],
                [
                    "python3",
                    "./tools/package-artifact.py",
                    "iso",
                    f"ghcr.io/example/live@{CHILD_DIGEST}",
                    str(output),
                ],
            )
            self.assertEqual(
                calls[2].kwargs["env"]["IMAGE_BUILDER_CACHE"],
                str(Path.cwd() / ".osbuild-cache"),
            )

    def test_qcow2_uses_child_for_pull_and_packaging(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "output.qcow2"
            output.touch()
            child = f"ghcr.io/example/live@{CHILD_DIGEST}"
            env = {"WORKSTATION_IMAGE": child, "OUTPUT_NAME": str(output)}
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(sys, "argv", ["ci-package.py", "qcow2"]),
                patch.object(ci_package.subprocess, "run") as run,
            ):
                self.assertEqual(ci_package.main(), 0)
                self.assertEqual(os.environ["WORKSTATION_IMAGE"], child)
            commands = [call.args[0] for call in run.call_args_list]
            self.assertIn(["podman", "pull", child], commands)
            self.assertIn(
                ["python3", "./tools/package-artifact.py", "qcow2", child, str(output)],
                commands,
            )

    def test_probe_failure_stops_before_registry_access(self) -> None:
        for format_name, image_key in (
            ("iso", "WORKSTATION_ISO_IMAGE"),
            ("qcow2", "WORKSTATION_IMAGE"),
        ):
            with (
                self.subTest(format_name=format_name),
                patch.dict(
                    os.environ,
                    {
                        image_key: INDEX_IMAGE,
                        "OUTPUT_NAME": "output",
                        "GHCR_USER": "tester",
                        "GHCR_TOKEN": "test-secret",
                    },
                    clear=True,
                ),
                patch.object(sys, "argv", ["ci-package.py", format_name]),
                patch.object(ci_package.subprocess, "run") as run,
            ):
                run.side_effect = subprocess.CalledProcessError(1, ["mount-probe"])
                self.assertEqual(ci_package.main(), 1)
                self.assertEqual(len(run.call_args_list), 1)
                self.assertEqual(
                    Path(run.call_args_list[0].args[0][1]).name, "ci-mount-probe.py"
                )

    def test_inspect_failure_stops_before_pull_or_packaging(self) -> None:
        for failure in (
            subprocess.CalledProcessError(1, ["skopeo", "inspect"]),
            subprocess.CompletedProcess([], 0, b"not json"),
        ):
            with (
                tempfile.TemporaryDirectory() as tmp,
                self.subTest(failure=failure),
                patch.dict(
                    os.environ,
                    {
                        "WORKSTATION_IMAGE": f"{launcher.WORKSTATION}@{CHILD_DIGEST}",
                        "OUTPUT_NAME": "output.qcow2",
                        "GHCR_USER": "owner",
                        "GHCR_TOKEN": "test",
                        "FEDORA_VERSION": "45",
                        "RUNNER_TEMP": tmp,
                    },
                    clear=True,
                ),
                patch.object(subprocess, "run", side_effect=[None, failure]) as run,
            ):
                with self.assertRaises((subprocess.CalledProcessError, ValueError)):
                    launcher.package("qcow2")
                self.assertEqual(len(run.call_args_list), 2)
                self.assertEqual(
                    run.call_args.args[0][:3], ["skopeo", "inspect", "--raw"]
                )


if __name__ == "__main__":
    unittest.main()
