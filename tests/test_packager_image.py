import hashlib
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
RECIPE = ROOT / ".github/containers/packager/Containerfile"
RUNNER = ROOT / ".github/scripts/run-packager.py"


class PackagerImageTests(unittest.TestCase):
    def test_build_uses_fedora_tooling_and_has_no_checkout_or_credentials(self):
        recipe = RECIPE.read_text()
        self.assertRegex(
            recipe,
            r"(?m)^FROM registry\.fedoraproject\.org/fedora@sha256:[0-9a-f]{64}$",
        )
        self.assertIn(
            "org.opencontainers.image.source=https://github.com/luminusOS/images",
            recipe,
        )
        for package in (
            "image-builder-93.0.0",
            "osbuild-198",
            "podman",
            "skopeo",
            "bubblewrap",
        ):
            self.assertIn(package, recipe)
        self.assertNotRegex(
            recipe, r"(?im)^(?:ADD|COPY|ARG|ENV) |--nogpgcheck|copr|token"
        )

    def test_all_four_packaging_steps_use_the_same_launcher(self):
        for filename, job, kind in (
            ("publish", "iso", "iso"),
            ("publish", "qcow2", "qcow2"),
            ("installation-validation", "disk", "qcow2"),
            ("image-update-spike", "disk", "qcow2"),
        ):
            flow = yaml.safe_load(
                (ROOT / f".github/workflows/{filename}.yml").read_text()
            )
            selected = flow["jobs"][job]
            self.assertEqual(selected["permissions"]["packages"], "read")
            steps = [
                s for s in selected["steps"] if "run-packager.py" in s.get("run", "")
            ]
            self.assertEqual(len(steps), 1, (filename, job))
            step = steps[0]
            self.assertIn(
                f"python3 .github/scripts/run-packager.py {kind}", step["run"]
            )
            self.assertNotIn("dnf ", step["run"])
            self.assertNotIn("GHCR_TOKEN", step["run"])
            self.assertEqual(step["env"]["GHCR_TOKEN"], "${{ secrets.GITHUB_TOKEN }}")

    def setUp(self):
        spec = importlib.util.spec_from_file_location("run_packager", RUNNER)
        self.runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.runner)

    def test_private_builder_is_digest_pinned_and_auth_is_ephemeral(self):
        child = "sha256:" + "a" * 64
        raw = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "platform": {"os": "linux", "architecture": "amd64"},
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": child,
                    }
                ],
            }
        ).encode()
        source = self.runner.CANDIDATES + "@sha256:" + hashlib.sha256(raw).hexdigest()
        target = "ghcr.io/luminusos/luminusos-workstation:testing-45"
        for failure in (False, True):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                env = {
                    "GHCR_USER": "owner",
                    "GHCR_TOKEN": "test-token",
                    "WORKSTATION_IMAGE": source,
                    "WORKSTATION_TARGET_IMAGE": target,
                    "FEDORA_VERSION": "45",
                    "GITHUB_REF": "refs/heads/main",
                    "OUTPUT_NAME": "test.qcow2",
                    "RUNNER_TEMP": tmp,
                }
                calls = []

                def run(cmd, *, calls=calls, failure=failure, **kwargs):
                    calls.append(cmd)
                    self.assertTrue(kwargs["check"])
                    self.assertNotIn("test-token", repr(cmd))
                    self.assertNotIn("test-token", repr(kwargs["env"]))
                    auth = Path(cmd[cmd.index("--authfile") + 1])
                    self.assertEqual(auth.parent.parent, Path(tmp))
                    self.assertEqual(auth.parent.stat().st_mode & 0o777, 0o700)
                    if "login" in cmd:
                        self.assertEqual(kwargs["input"], "test-token")
                        self.assertIn("--password-stdin", cmd)
                        auth.write_text("temporary")
                    elif "inspect" in cmd:
                        if "--raw" in cmd:
                            self.assertEqual(cmd[-1], f"docker://{source}")
                            return subprocess.CompletedProcess(cmd, 0, raw)
                        self.assertEqual(
                            cmd[-1], f"docker://{self.runner.CANDIDATES}@{child}"
                        )
                        return subprocess.CompletedProcess(
                            cmd, 0, b'{"os":"linux","architecture":"amd64"}'
                        )
                    else:
                        self.assertEqual(cmd[:3], ["sudo", "podman", "run"])
                        self.assertIn("--rm", cmd)
                        self.assertIn("/var/lib/containers/storage", cmd)
                        self.assertEqual(
                            cmd[cmd.index("/var/lib/containers/storage") - 1], "-v"
                        )
                        self.assertTrue(auth.exists())
                        self.assertIn(f"{auth}:/run/ghcr.json:ro", cmd)
                        self.assertIn(f"WORKSTATION_TARGET_IMAGE={target}", cmd)
                        self.assertIn(
                            f"WORKSTATION_IMAGE={self.runner.CANDIDATES}@{child}", cmd
                        )
                        self.assertEqual(
                            cmd[-3:],
                            ["python3", ".github/scripts/ci-package.py", "qcow2"],
                        )
                        self.assertRegex(
                            cmd[-4],
                            r"^ghcr\.io/luminusos/images-packager@sha256:[0-9a-f]{64}$",
                        )
                        if failure:
                            raise subprocess.CalledProcessError(1, cmd)

                with (
                    patch.dict(os.environ, env),
                    patch.object(subprocess, "run", side_effect=run),
                ):
                    if failure:
                        with self.assertRaises(subprocess.CalledProcessError):
                            self.runner.package("qcow2")
                    else:
                        self.runner.package("qcow2")
                self.assertEqual(len(calls), 4)
                self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_public_base_never_receives_the_registry_token(self):
        manifest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {},
                "layers": [],
            }
        ).encode()
        env = {
            "GHCR_USER": "owner",
            "GHCR_TOKEN": "private-test-value",
            "FEDORA_VERSION": "45",
            "OUTPUT_NAME": "published-base.qcow2",
            "WORKSTATION_IMAGE": "ghcr.io/luminusos/luminusos-workstation@sha256:"
            + hashlib.sha256(manifest).hexdigest(),
        }
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, env | {"RUNNER_TEMP": tmp}, clear=True),
            patch.object(subprocess, "run") as run,
        ):
            run.side_effect = [
                None,
                subprocess.CompletedProcess([], 0, manifest),
                subprocess.CompletedProcess(
                    [], 0, b'{"os":"linux","architecture":"amd64"}'
                ),
                None,
            ]
            self.runner.package("qcow2")
            args = run.call_args.args[0]
            self.assertNotIn("private-test-value", repr(run.call_args))
            self.assertNotIn("REGISTRY_AUTH_FILE", str(args))
            self.assertNotIn("WORKSTATION_TARGET_IMAGE", str(args))
            self.assertIn("--rm", args)
            self.assertEqual(
                [args[i + 1] for i, arg in enumerate(args) if arg == "-v"],
                ["/var/lib/containers/storage", f"{Path.cwd()}:/work"],
            )

    def test_read_probe_checks_the_manifest_without_running_the_image(self):
        jobs = yaml.safe_load(
            (ROOT / ".github/workflows/build-containers.yml").read_text()
        )["jobs"]
        check = jobs["packager"]
        self.assertEqual(check["permissions"], {"contents": "read", "packages": "read"})
        self.assertIn(
            "github.event.pull_request.head.repo.id == github.event.repository.id",
            check["if"],
        )
        self.assertIn("run-packager.py check", check["steps"][-1]["run"])
        data = b"manifest"
        pin = (
            "ghcr.io/luminusos/images-packager@sha256:"
            + hashlib.sha256(data).hexdigest()
        )
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(
                os.environ,
                {
                    "RUNNER_TEMP": tmp,
                    "GHCR_TOKEN": "sensitive",
                    "GHCR_USER": "owner",
                    "FEDORA_VERSION": "45",
                },
                clear=True,
            ),
            patch.object(self.runner, "PACKAGER", pin),
            patch.object(subprocess, "run") as run,
        ):
            run.return_value.stdout = data
            self.runner.package("check")
            inspect = run.call_args.args[0]
            self.assertEqual(inspect[:3], ["skopeo", "inspect", "--raw"])
            self.assertNotIn("sensitive", repr(run.call_args))
            run.return_value.stdout = b"wrong"
            with self.assertRaises(ValueError):
                self.runner.package("check")

    def test_no_credentials_or_wrong_fedora_line_stop_before_login(self):
        for version, token in (("46", "value"), ("45", "")):
            with (
                patch.dict(
                    os.environ,
                    {
                        "FEDORA_VERSION": version,
                        "GHCR_TOKEN": token,
                        "GHCR_USER": "owner",
                    },
                    clear=True,
                ),
                patch.object(subprocess, "run") as run,
                self.assertRaises(ValueError),
            ):
                self.runner.package("iso")
            run.assert_not_called()

    def test_bad_sources_targets_and_architectures_never_start_a_privileged_container(
        self,
    ):
        manifest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {},
                "layers": [],
            }
        ).encode()
        source = (
            "ghcr.io/luminusos/luminusos-candidates@sha256:"
            + hashlib.sha256(manifest).hexdigest()
        )
        target = "ghcr.io/luminusos/luminusos-workstation:testing-45"
        with tempfile.TemporaryDirectory() as tmp:
            env = {
                "GITHUB_REF": "refs/heads/main",
                "FEDORA_VERSION": "45",
                "GHCR_TOKEN": "value",
                "GHCR_USER": "owner",
                "RUNNER_TEMP": tmp,
                "OUTPUT_NAME": "disk.qcow2",
                "WORKSTATION_IMAGE": source,
                "WORKSTATION_TARGET_IMAGE": target,
            }
            for change in (
                {"WORKSTATION_IMAGE": "ghcr.io/luminusos/luminusos-candidates:latest"},
                {
                    "WORKSTATION_IMAGE": source.replace("ghcr.io", "outside.test"),
                    "WORKSTATION_TARGET_IMAGE": "",
                },
                {"WORKSTATION_IMAGE": source.replace("luminusos/", "another/")},
                {"WORKSTATION_IMAGE": source[:-2] + "gg"},
                {"WORKSTATION_TARGET_IMAGE": target.replace("45", "46")},
                {"WORKSTATION_TARGET_IMAGE": target.replace("testing-", "")},
                {"WORKSTATION_TARGET_IMAGE": target.replace("luminusos/", "other/")},
                {"WORKSTATION_TARGET_IMAGE": ""},
                {"GITHUB_REF": "refs/heads/release/45"},
                {"OUTPUT_NAME": "../outside.qcow2"},
            ):
                with (
                    self.subTest(change=change),
                    patch.dict(os.environ, env | change, clear=True),
                    patch.object(subprocess, "run") as run,
                    self.assertRaises(ValueError),
                ):
                    self.runner.package("qcow2")
                run.assert_not_called()
            for raw, config in (
                (manifest, b'{"os":"linux","architecture":"arm64"}'),
                (manifest, b'{"os":"windows","architecture":"amd64"}'),
                (manifest + b" ", b'{"os":"linux","architecture":"amd64"}'),
            ):
                with (
                    self.subTest(config=config),
                    patch.dict(os.environ, env, clear=True),
                    patch.object(subprocess, "run") as run,
                ):
                    run.side_effect = [
                        None,
                        subprocess.CompletedProcess([], 0, raw),
                        subprocess.CompletedProcess([], 0, config),
                    ]
                    with self.assertRaises(ValueError):
                        self.runner.package("qcow2")
                    self.assertTrue(
                        all(c.args[0][0] != "sudo" for c in run.call_args_list)
                    )
