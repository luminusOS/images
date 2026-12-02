import hashlib
import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml
from test_core_build_acquisition import acquisition, base_metadata_fixture

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "historical_core_acquire",
    ROOT / ".github/scripts/workflow/historical_core_acquire.py",
)
historical = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(historical)


class HistoricalBaseTests(unittest.TestCase):
    def setUp(self):
        self.ids = ["sha256:" + "1" * 64, "sha256:" + "2" * 64]
        _, self.manifest, self.config = base_metadata_fixture(self.ids)
        self.manifest_digest = "sha256:" + hashlib.sha256(self.manifest).hexdigest()
        self.config_digest = "sha256:" + hashlib.sha256(self.config).hexdigest()
        self.constants = mock.patch.multiple(
            historical,
            BASE_MANIFEST=self.manifest_digest,
            BASE_MANIFEST_SIZE=len(self.manifest),
            BASE_CONFIG=self.config_digest,
            BASE_CONFIG_SIZE=len(self.config),
            BASE_LAYER_COUNT=2,
        )
        self.constants.start()
        self.addCleanup(self.constants.stop)
        self.transport = mock.Mock()
        self.transport.get.side_effect = self.get

    def get(self, kind, digest, deadline):
        values = {
            ("manifests", self.manifest_digest): self.manifest,
            ("blobs", self.config_digest): self.config,
        }
        return values[kind, digest]

    def verify(self):
        return historical.historical_base_diff_ids(
            acquisition, self.manifest_digest, transport=self.transport
        )

    def test_uses_only_immutable_manifest_and_config_despite_tag_movement(self):
        self.assertEqual(self.verify(), self.ids)
        self.assertEqual(
            [
                (call.args[0], call.args[1])
                for call in self.transport.get.call_args_list
            ],
            [("manifests", self.manifest_digest), ("blobs", self.config_digest)],
        )

    def test_tampered_manifest_or_config_is_rejected(self):
        for field in ("manifest", "config"):
            with self.subTest(field=field):
                original = getattr(self, field)
                setattr(self, field, original + b" ")
                with self.assertRaises(ValueError):
                    self.verify()
                setattr(self, field, original)

    def test_unknown_policy_digest_is_rejected_before_network(self):
        with self.assertRaises(ValueError):
            historical.historical_base_diff_ids(
                acquisition, "sha256:" + "f" * 64, transport=self.transport
            )
        self.transport.get.assert_not_called()

    def test_missing_metadata_fails_closed(self):
        self.transport.get.side_effect = OSError("unavailable")
        with self.assertRaises(OSError):
            self.verify()

    def test_registry_404_fails_without_fallback(self):
        connection = mock.Mock()
        connection.getresponse.return_value.status = 404
        with (
            mock.patch.object(
                historical.http.client, "HTTPSConnection", return_value=connection
            ) as connect,
            self.assertRaises(ValueError),
        ):
            historical.FedoraHistoricalTransport().get(
                "manifests", self.manifest_digest, historical.time.monotonic() + 10
            )
        connect.assert_called_once()
        self.assertIn(self.manifest_digest, connection.request.call_args.args[1])

    def test_wrong_platform_and_diffid_are_rejected(self):
        for field, value in (
            ("architecture", "arm64"),
            ("os", "windows"),
            ("rootfs", {"type": "layers", "diff_ids": ["invalid", "invalid"]}),
        ):
            config = json.loads(self.config)
            config[field] = value
            raw = json.dumps(config, separators=(",", ":")).encode()
            manifest = json.loads(self.manifest)
            manifest["config"]["digest"] = "sha256:" + hashlib.sha256(raw).hexdigest()
            manifest["config"]["size"] = len(raw)
            manifest_raw = json.dumps(manifest, separators=(",", ":")).encode()
            digest = "sha256:" + hashlib.sha256(manifest_raw).hexdigest()
            with (
                self.subTest(field=field),
                mock.patch.multiple(
                    historical,
                    BASE_MANIFEST=digest,
                    BASE_MANIFEST_SIZE=len(manifest_raw),
                    BASE_CONFIG=manifest["config"]["digest"],
                    BASE_CONFIG_SIZE=len(raw),
                ),
                self.assertRaises(ValueError),
            ):
                transport = mock.Mock()
                transport.get.side_effect = [manifest_raw, raw]
                historical.historical_base_diff_ids(
                    acquisition, digest, transport=transport
                )
        with self.assertRaises(ValueError):
            acquisition.oci.require_base_prefix(self.ids, ["sha256:" + "3" * 64])


class HistoricalAcquisitionTests(unittest.TestCase):
    def context(self):
        return {
            "GITHUB_REPOSITORY": "luminusOS/images",
            "GITHUB_REPOSITORY_ID": "1118572971",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_WORKFLOW_REF": "luminusOS/images/.github/workflows/historical-core-acquisition.yml@refs/heads/main",
            "GITHUB_SHA": "a" * 40,
            "GITHUB_RUN_ID": "123",
            "GITHUB_RUN_ATTEMPT": "1",
            "RUNNER_ENVIRONMENT": "github-hosted",
        }

    def test_reader_context_is_separate_from_historical_producer(self):
        historical.validate_context(self.context())
        self.assertNotEqual(
            self.context()["GITHUB_SHA"], historical.POLICY["source_sha"]
        )
        self.assertNotEqual(
            self.context()["GITHUB_RUN_ID"], historical.POLICY["run_id"]
        )

    def test_reader_identity_perturbations_are_rejected(self):
        bad = {
            "GITHUB_REPOSITORY": "luminusOS/other",
            "GITHUB_REPOSITORY_ID": "1118572972",
            "GITHUB_REF": "refs/heads/other",
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_WORKFLOW_REF": "luminusOS/images/.github/workflows/private-core-handoff.yml@refs/heads/main",
            "GITHUB_SHA": "f" * 39,
            "GITHUB_RUN_ID": "0",
            "GITHUB_RUN_ATTEMPT": "0",
            "RUNNER_ENVIRONMENT": "self-hosted",
        }
        for key, value in bad.items():
            with self.subTest(key=key):
                context = self.context()
                context[key] = value
                with self.assertRaises(ValueError):
                    historical.validate_context(context)

    def test_policy_digest_is_historical_not_reader_context(self):
        policy = {
            k: v
            for k, v in historical.POLICY.items()
            if k not in ("run_id", "run_attempt")
        }
        raw = json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(
            hashlib.sha256(raw).hexdigest(), historical.FACTS["policy_sha256"]
        )
        self.assertEqual(historical.POLICY["run_id"], "46312354101")
        self.assertEqual(historical.POLICY["run_attempt"], "1")

    def test_facts_are_frozen(self):
        self.assertEqual(
            historical.FACTS,
            {
                "archive_sha256": "1e9a45c8a1dd285a39846596351613d03b55a9a1a9274d7b15546f1957b376bf",
                "archive_size": "1105658630",
                "manifest_digest": "sha256:30639fce2431a391c8c1ecbc0b7db6e4dac951fb39e3d0835f5650b1217078c6",
                "object_key": "core-candidates/1118572971/46312354101/1/ea0b0e77c00b0ac93fc0cca7549ad69ff373b157/core-oci.zip",
                "policy_sha256": "bcebab9ac425c784619206a27bbf525b8943daba573bfb8a21368871e1f845fe",
            },
        )

    def test_original_native_provenance_constraints_and_wrong_attempt(self):
        statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [
                {
                    "name": "core-oci.zip",
                    "digest": {"sha256": historical.FACTS["archive_sha256"]},
                }
            ],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {
                "runDetails": {
                    "metadata": {
                        "invocationId": "https://github.com/luminusOS/images/actions/runs/46312354101/attempts/1",
                    }
                }
            },
        }
        command = mock.Mock(
            side_effect=lambda argv: json.dumps(
                [{"verificationResult": {"statement": statement}}]
            ).encode()
        )
        acquisition.verify_native(
            historical.POLICY,
            Path("/tmp/core-oci.zip"),
            historical.FACTS,
            command=command,
        )
        argv = command.call_args.args[0]
        self.assertEqual(
            argv[argv.index("--signer-digest") + 1],
            "1734020e942915d0da5d225a4ac5538091b89f58",
        )
        self.assertEqual(
            argv[argv.index("--source-digest") + 1], historical.POLICY["source_sha"]
        )
        self.assertIn("--deny-self-hosted-runners", argv)
        statement["predicate"]["runDetails"]["metadata"]["invocationId"] += "0"
        with self.assertRaises(ValueError):
            acquisition.verify_native(
                historical.POLICY,
                Path("/tmp/core-oci.zip"),
                historical.FACTS,
                command=command,
            )
        command.side_effect = ValueError("signature rejected")
        with self.assertRaises(ValueError):
            acquisition.verify_native(
                historical.POLICY,
                Path("/tmp/core-oci.zip"),
                historical.FACTS,
                command=command,
            )

    def test_fixed_facts_and_producer_are_passed_unchanged(self):
        context = self.context()
        context["CORE_HANDOFF_POLICY"] = '{"run_id":"7"}'
        context["CORE_HANDOFF_FACTS"] = '{"archive_sha256":"bad"}'
        acquire = mock.Mock()
        with mock.patch.object(historical, "load_acquisition", return_value=acquire):
            historical.acquire(context, Path("/tmp/private-output"))
        acquire.assert_called_once_with(
            historical.POLICY, historical.FACTS, Path("/tmp/private-output")
        )

    def test_invalid_context_never_loads_acquisition(self):
        context = self.context()
        context["GITHUB_REF"] = "refs/heads/other"
        with (
            mock.patch.object(historical, "load_acquisition") as load,
            self.assertRaises(ValueError),
        ):
            historical.acquire(context, Path("/tmp/private-output"))
        load.assert_not_called()

    def test_workflow_is_manual_opt_in_export_and_secrets_are_step_scoped(self):
        text = (ROOT / ".github/workflows/historical-core-acquisition.yml").read_text()
        workflow = yaml.load(text, Loader=yaml.BaseLoader)
        inputs = workflow["on"]["workflow_dispatch"]["inputs"]
        self.assertEqual(set(inputs), {"private_pack", "private_retain"})
        self.assertEqual(inputs["private_pack"]["type"], "boolean")
        self.assertEqual(inputs["private_pack"]["default"], "false")
        self.assertEqual(inputs["private_retain"]["default"], "false")
        self.assertEqual(workflow["permissions"], {})
        job = workflow["jobs"]["acquire"]
        self.assertEqual(job["environment"], "core-candidate-reader")
        self.assertEqual(job["permissions"], {"contents": "read", "actions": "read"})
        self.assertEqual(len(job["steps"]), 7)
        for step in job["steps"][:3] + job["steps"][4:6]:
            self.assertNotIn("secrets.", json.dumps(step))
        source = ROOT / ".github/scripts/workflow/historical_core_acquire.py"
        self.assertIn(
            hashlib.sha256(source.read_bytes()).hexdigest(), job["steps"][2]["run"]
        )
        self.assertIn("registry_tag_index_selection", source.read_text())
        self.assertIn("historical_parent_index_binding", source.read_text())
        self.assertIn("not_evaluated", source.read_text())
        self.assertIn(
            "historical_workstation_executor.py acquire", job["steps"][3]["run"]
        )
        self.assertIn(
            "historical_workstation_executor.py build-and-cleanup",
            job["steps"][4]["run"],
        )
        self.assertEqual(job["steps"][0]["with"]["fetch-depth"], "0")
        preflight = job["steps"][2]["run"]
        self.assertIn("c5f1176ffa9f24ede347d6acafb75389fc926ece", preflight)
        self.assertIn("811d9e5e0e6b299a0bf205f23b4b281c741dba0d", preflight)
        self.assertIn("merge-base --is-ancestor", preflight)
        self.assertIn(
            "git diff --quiet 811d9e5e0e6b299a0bf205f23b4b281c741dba0d -- .dockerignore editions shared",
            preflight,
        )
        executor_source = (
            ROOT / ".github/scripts/workflow/historical_workstation_executor.py"
        )
        self.assertIn(
            hashlib.sha256(executor_source.read_bytes()).hexdigest(), preflight
        )
        build_step = job["steps"][4]["run"]
        self.assertEqual(job["steps"][4]["if"], "${{ !inputs.private_pack }}")
        self.assertEqual(job["steps"][5]["if"], "${{ inputs.private_pack }}")
        self.assertIn("workflow-pack", job["steps"][5]["run"])
        for name in (
            "historical_core_acquire.py",
            "historical_workstation_executor.py",
            "historical_workstation_export.py",
            "workstation_transport.py",
            "core_build_acquisition.py",
            "oci_layout.py",
        ):
            file = ROOT / ".github/scripts/workflow" / name
            self.assertIn(
                hashlib.sha256(file.read_bytes()).hexdigest(), job["steps"][5]["run"]
            )
        self.assertIn(
            hashlib.sha256(executor_source.read_bytes()).hexdigest(), build_step
        )
        oci_source = ROOT / ".github/scripts/workflow/oci_layout.py"
        for content in (preflight, build_step):
            self.assertIn(hashlib.sha256(oci_source.read_bytes()).hexdigest(), content)
            self.assertIn(hashlib.sha256(source.read_bytes()).hexdigest(), content)
        self.assertNotIn("upload-artifact", text)
        self.assertNotIn("publish", text)
        self.assertEqual(text.count("secrets.CORE_R2_READER_ACCESS_KEY_ID"), 1)
        self.assertEqual(text.count("secrets.CORE_R2_READER_SECRET_ACCESS_KEY"), 1)
        self.assertNotIn("secrets.CORE_R2_WRITER", text)

    def test_ci_quality_checkout_includes_history(self):
        workflow = yaml.load(
            (ROOT / ".github/workflows/ci.yml").read_text(), Loader=yaml.BaseLoader
        )
        checkout = workflow["jobs"]["quality"]["steps"][0]
        self.assertTrue(checkout["uses"].startswith("actions/checkout@"))
        self.assertEqual(checkout["with"]["fetch-depth"], "0")

    def test_runner_environment_is_step_scoped(self):
        workflow = yaml.load(
            (ROOT / ".github/workflows/historical-core-acquisition.yml").read_text(),
            Loader=yaml.BaseLoader,
        )
        job = workflow["jobs"]["acquire"]
        self.assertNotIn("RUNNER_ENVIRONMENT", job.get("env", {}))
        for step in job["steps"][3:6]:
            self.assertEqual(
                step["env"]["RUNNER_ENVIRONMENT"], "${{ runner.environment }}"
            )
        for step in job["steps"][4:6]:
            self.assertNotIn("secrets.", json.dumps(step["env"]))

    def test_acquisition_step_writes_summary_only_after_success(self):
        workflow = yaml.load(
            (ROOT / ".github/workflows/historical-core-acquisition.yml").read_text(),
            Loader=yaml.BaseLoader,
        )
        command = workflow["jobs"]["acquire"]["steps"][3]["run"]
        expected = (
            "existing\n"
            "profile: historical-testing-manifest-v1\n"
            "registry_tag_index_selection: not_evaluated\n"
            "historical_parent_index_binding: not_evaluated\n"
        )
        for exit_code in (0, 1):
            with (
                self.subTest(exit_code=exit_code),
                tempfile.TemporaryDirectory() as temp,
            ):
                root = Path(temp)
                python = root / "python3"
                python.write_text(f"#!/bin/sh\nexit {exit_code}\n")
                python.chmod(0o700)
                summary = root / "summary"
                summary.write_text("existing\n")
                result = subprocess.run(
                    ["/bin/sh", "-c", command],
                    cwd=root,
                    env={"PATH": str(root), "GITHUB_STEP_SUMMARY": str(summary)},
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode, exit_code)
                self.assertEqual(
                    summary.read_text(), expected if exit_code == 0 else "existing\n"
                )

    def test_preflight_rejects_changed_executor_before_acquisition(self):
        workflow = yaml.load(
            (ROOT / ".github/workflows/historical-core-acquisition.yml").read_text(),
            Loader=yaml.BaseLoader,
        )
        preflight = workflow["jobs"]["acquire"]["steps"][2]["run"]
        check = next(
            line
            for line in preflight.splitlines()
            if "historical_workstation_executor.py" in line
            and "sha256sum --check" in line
        )
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            script = (
                root / ".github/scripts/workflow/historical_workstation_executor.py"
            )
            script.parent.mkdir(parents=True)
            script.write_bytes(
                (
                    ROOT / ".github/scripts/workflow/historical_workstation_executor.py"
                ).read_bytes()
                + b"\n# tampered\n"
            )
            result = subprocess.run(
                ["sh", "-c", check + " && touch acquisition-started"],
                cwd=root,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((root / "acquisition-started").exists())

    def test_preflight_rejects_changed_recipe_before_acquisition(self):
        workflow = yaml.load(
            (ROOT / ".github/workflows/historical-core-acquisition.yml").read_text(),
            Loader=yaml.BaseLoader,
        )
        preflight = workflow["jobs"]["acquire"]["steps"][2]["run"]
        check = next(
            line
            for line in preflight.splitlines()
            if line.startswith("git diff --quiet ")
        )
        with tempfile.TemporaryDirectory() as temp:
            checkout = Path(temp) / "source"
            subprocess.run(
                [
                    "git",
                    "clone",
                    "-q",
                    "--shared",
                    "--no-checkout",
                    str(ROOT),
                    str(checkout),
                ],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    "git",
                    "checkout",
                    "-q",
                    "--detach",
                    "811d9e5e0e6b299a0bf205f23b4b281c741dba0d",
                ],
                cwd=checkout,
                check=True,
                capture_output=True,
            )
            recipe = checkout / "editions/workstation/Containerfile.private-kernel"
            recipe.write_bytes(recipe.read_bytes() + b"\n# tampered\n")
            result = subprocess.run(
                ["sh", "-c", check + " && touch acquisition-started"],
                cwd=checkout,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((checkout / "acquisition-started").exists())


if __name__ == "__main__":
    unittest.main()
