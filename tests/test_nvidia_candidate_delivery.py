import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock, patch

import test_hardware_relay_archive as fixtures
import test_target_attestation_consumer as target
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".github/scripts/workflow"))

import nvidia_candidate_delivery as delivery


def packed(files):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return output.getvalue()


def workflow(name):
    return yaml.load(
        (ROOT / ".github/workflows" / name).read_text(), Loader=yaml.BaseLoader
    )


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.api = Mock(repository="luminusOS/system-extensions")
        repo = {"id": 1474434141, "full_name": self.api.repository}
        self.run = {
            "id": 12,
            "run_attempt": 1,
            "head_sha": "c" * 40,
            "repository": repo,
            "head_repository": repo,
            "head_branch": "main",
            "event": "workflow_dispatch",
            "path": ".github/workflows/nvidia-open-handoff.yml",
            "status": "completed",
            "conclusion": "success",
        }
        self.api.run.return_value = self.run
        self.fixture = fixtures.ArchiveTests()
        self.fixture.setUp()
        manifest = json.loads(self.fixture.manifest)
        manifest["producer"].update(
            repository=repo["full_name"], workflow=self.run["path"]
        )
        self.fixture.manifest = fixtures.canonical(manifest, newline=True)
        self.raw = self.fixture.archive()
        self.data = packed({"candidate.tar": self.raw, "candidate.bundle": b"proof"})
        self.artifact = {
            "name": "nvidia-candidate-12-1",
            "id": 77,
            "expired": False,
            "size_in_bytes": len(self.data),
            "digest": "sha256:" + fixtures.digest(self.data),
            "workflow_run": {
                "id": 12,
                "head_branch": "main",
                "head_sha": self.run["head_sha"],
                "repository_id": repo["id"],
                "head_repository_id": repo["id"],
            },
        }
        self.page = {"total_count": 1, "artifacts": [self.artifact]}
        self.api.api.return_value = self.page
        self.result = json.loads(target.verified_result(self.raw))[0][
            "verificationResult"
        ]
        self.result["signature"]["certificate"].update(
            sourceRepositoryIdentifier="1474434141",
            runInvocationURI="https://github.com/luminusOS/system-extensions/actions/runs/12/attempts/1",
            buildSignerURI="https://github.com/luminusOS/system-extensions/.github/workflows/nvidia-open-handoff.yml@refs/heads/main",
        )
        self.result["statement"]["subject"][0]["name"] = "candidate.tar"
        self.enterContext(patch.object(subprocess, "run", side_effect=self.gh))

    def gh(self, command, **kwargs):
        if command[1] == "api":
            self.assertIn(
                "repos/luminusOS/system-extensions/actions/artifacts/77/zip", command
            )
            kwargs["stdout"].write(self.data)
            return
        self.assertEqual(command[:3], ["gh", "attestation", "verify"])
        self.assertEqual(Path(command[3]).read_bytes(), self.raw)
        self.assertIn("--deny-self-hosted-runners", command)
        for flag, value in (
            ("--signer-digest", "c" * 40),
            ("--source-digest", "c" * 40),
            (
                "--signer-workflow",
                "luminusOS/system-extensions/.github/workflows/nvidia-open-handoff.yml",
            ),
            ("--source-ref", "refs/heads/main"),
            ("--repo", self.api.repository),
        ):
            self.assertEqual(command[command.index(flag) + 1], value)
        self.assertEqual(
            Path(command[command.index("--bundle") + 1]).read_bytes(), b"proof"
        )
        kwargs["stdout"].write(
            json.dumps([{"verificationResult": self.result}]).encode()
        )

    def receive(self, **kwargs):
        return delivery.receive(
            self.api,
            12,
            "c" * 40,
            self.fixture.target_shape.canonical_json,
            self.directory / "candidate.tar",
            **kwargs,
        )

    def test_only_verified_archive_survives(self):
        self.assertEqual(self.receive(), hashlib.sha256(self.raw).hexdigest())
        archive = self.directory / "candidate.tar"
        self.assertEqual(list(self.directory.iterdir()), [archive])
        self.assertEqual(archive.read_bytes(), self.raw)

    def test_rejects_substitution_and_unsuccessful_runs_before_download(self):
        for name, value in (
            ("id", 13),
            ("run_attempt", 2),
            ("head_sha", "0" * 40),
            ("repository", self.run["repository"] | {"id": 3}),
            ("head_repository", self.run["repository"] | {"full_name": "wrong/repo"}),
            ("head_branch", "pr"),
            ("event", "push"),
            ("path", "other.yml"),
            ("conclusion", "failure"),
            ("conclusion", None),
        ):
            self.api.run.return_value = self.run | {name: value}
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.receive()
        subprocess.run.assert_not_called()

    def test_waits_for_exact_run_and_times_out_without_retrying_dispatch(self):
        pending = self.run | {"status": "in_progress", "conclusion": None}
        self.api.run.side_effect = [pending, self.run, self.run]
        with patch.object(delivery.time, "sleep"):
            self.receive()
        self.api.run.side_effect = None
        self.api.run.return_value = pending
        with (
            patch.object(delivery.time, "monotonic", side_effect=[0, 10000]),
            self.assertRaises(TimeoutError),
        ):
            delivery.wait_for_run(self.api, delivery.PRODUCER, 12, 1, "c" * 40)
        self.api.dispatch.assert_not_called()

    def test_expired_ambiguous_truncated_or_substituted_artifacts_are_rejected(self):
        for replacement in (
            {"expired": True},
            {"expired": None},
            {"id": 0},
            {"size_in_bytes": 2**32},
            {"digest": "sha256:" + "a" * 64},
            {"name": "nvidia-candidate-12-2"},
            {"workflow_run": self.artifact["workflow_run"] | {"id": 13}},
        ):
            self.page["artifacts"] = [self.artifact | replacement]
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                self.receive()
        for count, entries in (
            (2, [self.artifact] * 2),
            (101, [self.artifact]),
            (0, []),
        ):
            self.api.api.return_value = {"total_count": count, "artifacts": entries}
            with self.subTest(count=count), self.assertRaises(ValueError):
                self.receive()
        self.assertFalse(list(self.directory.iterdir()))

    def test_untrusted_zip_is_never_extracted_by_member_name(self):
        valid = {"candidate.tar": self.raw, "candidate.bundle": b"proof"}
        for files in (
            {"candidate.tar": self.raw},
            valid | {"../outside": b"x"},
            valid | {"candidate.bundle": b""},
            valid | {"candidate.tar": self.raw[:-1]},
            valid | {"candidate.bundle": b"x" * (4 * 1024 * 1024 + 1)},
        ):
            self.data = packed(files)
            self.artifact.update(
                size_in_bytes=len(self.data),
                digest="sha256:" + fixtures.digest(self.data),
            )
            with self.assertRaises(ValueError):
                self.receive()
            self.assertFalse(list(self.directory.iterdir()))

    def test_attestation_must_match_the_exact_run_and_bytes(self):
        cert = self.result["signature"]["certificate"]
        for field, value in (
            ("runInvocationURI", cert["runInvocationURI"].replace("/12/", "/13/")),
            ("runInvocationURI", cert["runInvocationURI"][:-1] + "2"),
            ("sourceRepositoryIdentifier", "1"),
            ("buildSignerURI", "other"),
        ):
            with patch.dict(cert, {field: value}), self.assertRaises(ValueError):
                self.receive()
        self.result["statement"]["subject"][0]["digest"]["sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            self.receive()
        with (
            patch.object(
                subprocess, "run", side_effect=subprocess.CalledProcessError(1, "gh")
            ),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            self.receive()
        self.assertFalse(list(self.directory.iterdir()))

    def test_wrong_target_or_payload_cannot_be_delivered_even_with_new_zip_digest(self):
        for raw in (
            self.raw.replace(b"6.1-test", b"6.2-test"),
            self.raw.replace(b"nvidia.ko" * 2, b"x" * 18),
            self.raw.replace(b'"attempt":1', b'"attempt":2'),
        ):
            self.assertNotEqual(raw, self.raw)
            self.data = packed({"candidate.tar": raw, "candidate.bundle": b"proof"})
            self.artifact.update(
                size_in_bytes=len(self.data),
                digest="sha256:" + fixtures.digest(self.data),
            )
            with self.assertRaises(ValueError):
                self.receive()
            self.assertFalse(list(self.directory.iterdir()))

    def test_dispatch_uses_protected_producer_head_before_build(self):
        self.api.dispatch.return_value = 12
        branch = {"name": "main", "protected": True, "commit": {"sha": "c" * 40}}
        self.api.api.side_effect = lambda path: (
            branch if path else self.run["repository"]
        )
        self.assertEqual(delivery.request(self.api, target.TARGET), (12, "c" * 40))
        self.api.api.assert_called_with("branches/main")
        self.api.dispatch.assert_called_once()
        workflow_name, inputs = self.api.dispatch.call_args.args
        self.assertEqual(workflow_name, "nvidia-open-handoff.yml")
        self.assertEqual(inputs["target_json"], target.TARGET.decode())
        self.assertEqual(inputs["dry_run"], "false")
        self.assertEqual(inputs["github_artifact"], "true")
        self.assertTrue(
            inputs["kernel_devel_url"].endswith("/kernel-devel-6.1-1.x86_64.rpm")
        )
        for update in (
            {"protected": False},
            {"name": "other"},
            {"commit": {"sha": "bad"}},
        ):
            self.api.api.side_effect = [self.run["repository"], branch | update]
            with self.assertRaises(ValueError):
                delivery.request(self.api, target.TARGET)
        self.assertEqual(self.api.dispatch.call_count, 1)
        self.api.api.side_effect = [self.run["repository"] | {"id": 111}]
        with self.assertRaises(ValueError):
            delivery.request(self.api, target.TARGET)

    def test_retries_never_repeat_an_accepted_dispatch(self):
        summary = self.directory / "summary"
        for step in ("request", "candidate"):
            with (
                patch.dict(
                    os.environ,
                    {"GITHUB_RUN_ATTEMPT": "2", "GITHUB_STEP_SUMMARY": str(summary)},
                ),
                self.assertRaises(ValueError),
            ):
                delivery.main(step)
        self.assertIn("check", summary.read_text().lower())
        subprocess.run.assert_not_called()

    def test_lost_dispatch_response_requires_manual_reconciliation(self):
        summary = self.directory / "summary"
        self.api.dispatch.side_effect = ValueError("no run returned")
        with (
            patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}),
            self.assertRaises(ValueError),
        ):
            delivery.dispatch(self.api, "nvidia-open-handoff.yml", {})
        self.api.dispatch.assert_called_once()
        self.assertIn("nvidia-open-handoff.yml", summary.read_text())

    def test_generic_snapd_target_cannot_authorize_nvidia(self):
        repo = {"id": 1118572971, "full_name": "luminusOS/images"}
        self.api.run.return_value = self.run | {
            "repository": repo,
            "head_repository": repo,
            "path": ".github/workflows/nvidia-testing-target.yml",
        }
        self.artifact["name"] = "testing-feature-target-12-1"
        self.artifact["workflow_run"].update(
            repository_id=repo["id"], head_repository_id=repo["id"]
        )
        with self.assertRaisesRegex(ValueError, "nvidia-target-12-1"):
            delivery.frozen_target(self.api, 12, 1, "c" * 40, target.MANIFEST)
        subprocess.run.assert_not_called()

    def test_publication_requires_the_current_attempt_and_valid_bundle(self):
        env = {
            "GITHUB_RUN_ID": "12",
            "GITHUB_RUN_ATTEMPT": "3",
            "VERSION": "45.20261229.1",
            "KERNEL": "7.3.11-300.fc45.x86_64",
            "IMAGE_DIGEST": "sha256:" + "b" * 64,
            "REVISION": "",
            "BUNDLE_KEY": "nvidia-testing-bundles/45.20261229.1/7.3.11-300.fc45.x86_64/12/3/nvidia-testing-bundle.tar",
            "BUNDLE_SHA256": "a" * 64,
        }
        with patch.object(
            delivery.release_chain.GitHub, "dispatch", return_value=123
        ) as dispatch:
            for field, bad in (
                ("GITHUB_RUN_ATTEMPT", "4"),
                ("GITHUB_RUN_ID", "9"),
                ("BUNDLE_SHA256", ""),
                ("KERNEL", "wrong"),
            ):
                with (
                    patch.dict(os.environ, env | {field: bad}),
                    self.assertRaises(ValueError),
                ):
                    delivery.main("publish")
            dispatch.assert_not_called()
            with patch.dict(os.environ, env):
                delivery.main("publish")
            name, values = dispatch.call_args.args
            self.assertEqual(name, "nvidia-testing-publish.yml")
            self.assertEqual(values["bundle_sha256"], env["BUNDLE_SHA256"])
            self.assertEqual(values["dry_run"], "false")


class WorkflowTests(unittest.TestCase):
    def test_delivery_does_not_expose_signer_or_relay_credentials(self):
        flow = workflow("nvidia-testing-candidate.yml")
        self.assertEqual(
            set(flow["on"]["workflow_dispatch"]["inputs"]),
            {
                "target_run_id",
                "target_run_attempt",
                "image_digest",
                "mode",
                "revision",
            },
        )
        jobs = flow["jobs"]
        self.assertEqual(
            flow["on"]["workflow_dispatch"]["inputs"]["mode"]["default"], "verify"
        )
        for job, permission in (("request", "write"), ("verify", "read")):
            task = jobs[job]
            self.assertIn("github.ref_protected", task["if"])
            self.assertNotIn("environment", task)
            self.assertNotIn("secrets.", str(task))
            step = next(
                s
                for s in task["steps"]
                if "create-github-app-token@" in s.get("uses", "")
            )
            self.assertEqual(step["with"]["repositories"], "system-extensions")
            self.assertEqual(step["with"]["permission-actions"], permission)
            self.assertNotIn("private-key", step["with"])
        self.assertNotIn("NVIDIA_RELAY_R2", str(flow))
        self.assertIn("inputs.mode == 'publish'", jobs["sign-modules"]["if"])
        self.assertIn("verify", jobs["sign-modules"]["needs"])
        self.assertNotIn("id-token", jobs["sign-modules"]["permissions"])
        self.assertNotIn("secrets.", str(jobs["publish"]))
        self.assertIn("stage-snapshot", jobs["publish"]["needs"])
        self.assertIn(
            "needs.stage-snapshot.outputs.bundle_sha256", str(jobs["publish"])
        )
        self.assertNotIn("github.run_attempt", jobs["publish"]["if"])
        self.assertNotIn("actions", jobs["stage-snapshot"]["permissions"])

    def test_target_keeps_existing_default_and_uses_authenticated_manifest(self):
        flow = workflow("nvidia-testing-target.yml")
        self.assertEqual(
            flow["on"]["workflow_dispatch"]["inputs"]["driver"]["default"],
            "target-only",
        )
        request = flow["jobs"]["request-driver"]
        self.assertEqual(request["needs"], "target")
        self.assertNotIn("github.run_attempt", request["if"])
        self.assertIn("needs.target.outputs.platform_manifest_digest", str(request))
        self.assertEqual(
            request["permissions"], {"actions": "write", "contents": "read"}
        )
        self.assertNotIn("actions", flow["jobs"]["target"]["permissions"])

    def test_only_the_pinned_certificate_from_inside_the_image_can_authorize_delivery(
        self,
    ):
        steps = workflow("nvidia-testing-target.yml")["jobs"]["target"]["steps"]
        check = next(s for s in steps if s.get("id") == "certificate")
        self.assertEqual(
            check["if"], "inputs.driver == 'verify' || inputs.driver == 'publish'"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mount = root / "mount"
            certificate = Path(
                "usr/share/luminusos/secureboot/nvidia-module-signing.der"
            )
            approved = ROOT / "editions/workstation/files/system" / certificate
            der = mount / certificate
            der.parent.mkdir(parents=True)
            scratch = root / "nvidia-target-12-1"
            scratch.mkdir()
            (scratch / "mount").write_text(str(mount))
            output = root / "output"
            env = os.environ | {
                "GITHUB_RUN_ID": "12",
                "GITHUB_RUN_ATTEMPT": "1",
                "RUNNER_TEMP": tmp,
                "GITHUB_OUTPUT": str(output),
            }
            for case in ("missing", "mismatched", "escape", "valid"):
                der.unlink(missing_ok=True)
                output.write_text("")
                if case == "mismatched":
                    der.write_bytes(b"another certificate")
                elif case == "escape":
                    der.symlink_to(approved)
                elif case == "valid":
                    der.write_bytes(approved.read_bytes())
                result = subprocess.run(
                    ["bash", "-ec", 'sudo() { "$@"; }\n' + check["run"]],
                    env=env,
                    cwd=ROOT,
                    capture_output=True,
                    check=False,
                )
                with self.subTest(case=case):
                    self.assertEqual(
                        result.returncode == 0, case == "valid", result.stderr
                    )
                    self.assertEqual(
                        output.read_text(), "verified=true\n" if case == "valid" else ""
                    )
