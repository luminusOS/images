import copy
import hashlib
import importlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".github/scripts/workflow"))

consumer = importlib.import_module("private_declaration_consumer")
composition = importlib.import_module("local_verification_composition")
feature_policy = importlib.import_module("testing_feature_policy")
policy = importlib.import_module("verified_attestation_policy")

NEW = "luminusOS/system-extensions"
OLD = "luminusOS/hardware-support"
REPO_ID = "1474434141"
WORKFLOW = ".github/workflows/nvidia-open-handoff.yml"
REF = "refs/heads/main"
COMMIT = "a" * 40
DECLARATION = b'{"synthetic":"not an attestation"}'
DIGEST = hashlib.sha256(DECLARATION).hexdigest()
BUNDLE = b'{"synthetic":true}'


def expected(repo):
    return {
        "repository_id": REPO_ID,
        "producer": {
            "repository": repo,
            "workflow": WORKFLOW,
            "commit": COMMIT,
            "run_id": 77,
            "attempt": 3,
        },
        "feature": "nvidia-driver",
        "source_ref": REF,
        "workflow_uri": f"https://github.com/{repo}/{WORKFLOW}@{REF}",
    }


def verifier_output(repo):
    return [
        {
            "verificationResult": {
                "signature": {
                    "certificate": {
                        "issuer": "https://token.actions.githubusercontent.com",
                        "sourceRepositoryIdentifier": REPO_ID,
                        "runInvocationURI": (
                            f"https://github.com/{repo}/actions/runs/77/attempts/3"
                        ),
                        "buildSignerURI": f"https://github.com/{repo}/{WORKFLOW}@{REF}",
                    }
                },
                "statement": {
                    "_type": "https://in-toto.io/Statement/v1",
                    "predicateType": "https://slsa.dev/provenance/v1",
                    "subject": [
                        {"name": "declaration.json", "digest": {"sha256": DIGEST}}
                    ],
                },
            }
        }
    ]


def apply_policy(output, repo):
    return policy.require_verified_attestation(
        json.dumps(output).encode(),
        repository_id=REPO_ID,
        workflow_uri=f"https://github.com/{repo}/{WORKFLOW}@{REF}",
        invocation_uri=f"https://github.com/{repo}/actions/runs/77/attempts/3",
        subject_name="declaration.json",
        subject_sha256=DIGEST,
    )


class IdentityAttestationMatrix(unittest.TestCase):
    def test_simulated_verifier_output_identity_matrix(self):
        self.assertIsNone(apply_policy(verifier_output(NEW), NEW))
        self.assertIsNone(apply_policy(verifier_output(OLD), OLD))
        with self.assertRaises(ValueError):
            apply_policy(verifier_output(OLD), NEW)
        with self.assertRaises(ValueError):
            apply_policy(verifier_output(NEW), OLD)

        for field, value in (
            ("sourceRepositoryIdentifier", "1474434142"),
            (
                "runInvocationURI",
                f"https://github.com/{OLD}/actions/runs/77/attempts/3",
            ),
            (
                "runInvocationURI",
                f"https://github.com/{NEW}/actions/runs/78/attempts/3",
            ),
            ("buildSignerURI", f"https://github.com/{OLD}/{WORKFLOW}@{REF}"),
            ("buildSignerURI", f"https://github.com/{NEW}/{WORKFLOW}@{'b' * 40}"),
        ):
            with self.subTest(field=field, value=value):
                result = verifier_output(NEW)
                signature = result[0]["verificationResult"]["signature"]
                certificate = signature["certificate"]
                certificate[field] = value
                with self.assertRaises(ValueError):
                    apply_policy(result, NEW)

        for name, digest in (("other.json", DIGEST), ("declaration.json", "0" * 64)):
            with self.subTest(subject=name, digest=digest):
                result = verifier_output(NEW)
                result[0]["verificationResult"]["statement"]["subject"] = [
                    {"name": name, "digest": {"sha256": digest}}
                ]
                with self.assertRaises(ValueError):
                    apply_policy(result, NEW)
        split = verifier_output(NEW) + copy.deepcopy(verifier_output(NEW))
        split[0]["verificationResult"]["signature"]["certificate"][
            "sourceRepositoryIdentifier"
        ] = "1474434142"
        split[1]["verificationResult"]["signature"]["certificate"][
            "runInvocationURI"
        ] = f"https://github.com/{OLD}/actions/runs/77/attempts/3"
        with self.assertRaises(ValueError):
            apply_policy(split, NEW)

    def test_gh_arguments_and_simulated_output(self):
        for repo in (NEW, OLD):
            with (
                self.subTest(repo=repo),
                tempfile.TemporaryFile() as declaration,
                tempfile.TemporaryFile() as bundle,
            ):
                declaration.write(DECLARATION)
                declaration.flush()
                bundle.write(BUNDLE)
                bundle.flush()
                simulated = json.dumps(verifier_output(repo)).encode()
                calls = []

                def fake_run(
                    command, *, calls=calls, repo=repo, simulated=simulated, **kwargs
                ):
                    calls.append(command)
                    self.assertEqual(command[:3], ["gh", "attestation", "verify"])
                    self.assertEqual(
                        command[3], f"/proc/self/fd/{declaration.fileno()}"
                    )
                    self.assertEqual(command[4], "--bundle")
                    self.assertEqual(Path(command[5]).read_bytes(), BUNDLE)
                    self.assertEqual(
                        command[6:],
                        [
                            "--repo",
                            repo,
                            "--signer-workflow",
                            f"{repo}/{WORKFLOW}",
                            "--signer-digest",
                            COMMIT,
                            "--source-digest",
                            COMMIT,
                            "--source-ref",
                            REF,
                            "--deny-self-hosted-runners",
                            "--format",
                            "json",
                        ],
                    )
                    self.assertTrue(kwargs["check"])
                    self.assertEqual(kwargs["timeout"], 180)
                    self.assertEqual(kwargs["pass_fds"], (declaration.fileno(),))
                    kwargs["stdout"].write(simulated)
                    return subprocess.CompletedProcess(command, 0)

                with patch.object(consumer.subprocess, "run", side_effect=fake_run):
                    result = consumer.verify_with_gh(
                        declaration.fileno(), bundle.fileno(), expected(repo)
                    )
                self.assertEqual(len(calls), 1)
                self.assertEqual(result, simulated)
                self.assertIsNone(apply_policy(json.loads(result), repo))

    def test_feature_policy_requires_future_identity(self):
        producer = feature_policy.producer_for("nvidia-driver")
        self.assertEqual(producer.repository_id, int(REPO_ID))
        self.assertEqual(producer.repository, NEW)
        self.assertEqual(producer.workflow_ref, f"{NEW}/{WORKFLOW}@{REF}")
        self.assertNotIn(
            "nvidia-driver",
            {entry.feature_id for entry in feature_policy.ADMISSIONS.values()},
        )
        with self.assertRaises(ValueError):
            feature_policy.require_producer(
                "nvidia-driver",
                {
                    "repository_id": REPO_ID,
                    "repository": OLD,
                    "workflow_ref": f"{OLD}/{WORKFLOW}@{REF}",
                },
            )

    def test_composition_rejects_old_identity_before_verifying_image(self):
        evidence = {
            key: None
            for key in (
                "candidate",
                "signature",
                "candidate_bundle",
                "index_path",
                "manifest_path",
                "config_path",
                "target_raw",
                "target_bundle",
                "private_path",
                "image_expected",
                "target_expected",
            )
        }
        with patch.object(composition, "verify_image_target") as verify:
            with self.assertRaises(ValueError):
                composition.verify_local(**evidence, producer_expected=expected(OLD))
            verify.assert_not_called()
            verify.side_effect = RuntimeError("reached image verification")
            with self.assertRaisesRegex(RuntimeError, "reached image verification"):
                composition.verify_local(**evidence, producer_expected=expected(NEW))
            verify.assert_called_once()

    def test_signing_gate_remains_closed(self):
        with self.assertRaisesRegex(ValueError, "signing disabled"):
            composition.require_signing_gate()
