import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / ".github/scripts/workflow")
)

import testing_feature_policy as policy


class TestingFeaturePolicyTests(unittest.TestCase):
    def test_nvidia_producer_identity_is_selected_by_feature(self):
        result = policy.producer_for("nvidia-driver")
        self.assertEqual(result.repository_id, 1474434141)
        self.assertEqual(result.repository, "luminusOS/system-extensions")
        self.assertEqual(
            result.workflow_ref,
            "luminusOS/system-extensions/.github/workflows/nvidia-open-handoff.yml@refs/heads/main",
        )

    def test_snapd_has_a_separate_schema_2_producer(self):
        producer = policy.producer_for("snapd")
        self.assertEqual(producer.repository, "luminusOS/system-extensions")
        self.assertEqual(producer.repository_id, 1474434141)
        self.assertEqual(producer.manifest_schema, 2)
        self.assertEqual(
            producer.workflow_ref,
            "luminusOS/system-extensions/.github/workflows/feature-handoff.yml@refs/heads/main",
        )
        self.assertEqual(
            producer.archive_files,
            ("inventory.json", "luminusos-snapd.raw", "snappy.pp.bz2"),
        )
        with self.assertRaises(ValueError):
            policy.require_workflow("nvidia-driver", producer.workflow_ref)
        with self.assertRaises(ValueError):
            policy.require_workflow(
                "snapd", policy.producer_for("nvidia-driver").workflow_ref
            )

    def test_rejects_unapproved_feature_ids(self):
        for feature_id in ("", "nvidia", "snap", "../nvidia-driver", "NVIDIA-DRIVER"):
            with self.subTest(feature_id=feature_id), self.assertRaises(ValueError):
                policy.producer_for(feature_id)

    def test_synthetic_non_driver_is_independently_bound_to_its_producer(self):
        synthetic = policy.Producer(
            1474434141,
            "luminusOS/hardware-support",
            "luminusOS/hardware-support/.github/workflows/synthetic-feature.yml@refs/heads/main",
        )
        with patch.dict(policy.PRODUCERS, {"test-service": synthetic}):
            self.assertEqual(policy.producer_for("test-service"), synthetic)
            policy.require_workflow("test-service", synthetic.workflow_ref)
            with self.assertRaises(ValueError):
                policy.require_workflow(
                    "test-service", policy.producer_for("nvidia-driver").workflow_ref
                )

    def test_rejects_noncanonical_configured_feature_id(self):
        with (
            patch.dict(
                policy.PRODUCERS, {"../test": policy.producer_for("nvidia-driver")}
            ),
            self.assertRaises(ValueError),
        ):
            policy.producer_for("../test")

    def test_rejects_workflow_from_another_feature(self):
        approved = policy.producer_for("nvidia-driver")
        policy.require_workflow("nvidia-driver", approved.workflow_ref)
        for workflow in (
            "luminusOS/hardware-support/.github/workflows/synthetic-driver-ci.yml@refs/heads/main",
            approved.workflow_ref.replace("refs/heads/main", "refs/heads/testing"),
        ):
            with self.subTest(workflow=workflow), self.assertRaises(ValueError):
                policy.require_workflow("nvidia-driver", workflow)

    def test_authenticated_producer_must_match_entire_feature_policy(self):
        approved = policy.producer_for("nvidia-driver")
        expected = {
            "repository_id": str(approved.repository_id),
            "repository": approved.repository,
            "workflow_ref": approved.workflow_ref,
        }
        policy.require_producer("nvidia-driver", expected)
        for key, value in (
            ("repository_id", "7"),
            ("repository", "other/repository"),
            ("workflow_ref", approved.workflow_ref + "-other"),
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                policy.require_producer("nvidia-driver", expected | {key: value})

    def test_previous_name_and_mixed_identity_are_rejected_for_new_admission(self):
        new = "luminusOS/system-extensions"
        old = "luminusOS/hardware-support"
        workflow = ".github/workflows/nvidia-open-handoff.yml@refs/heads/main"
        future = {
            "repository_id": "1474434141",
            "repository": new,
            "workflow_ref": f"{new}/{workflow}",
        }
        policy.require_producer("nvidia-driver", future)
        for repository, workflow_repository, repository_id in (
            (old, old, "1474434141"),
            (old, new, "1474434141"),
            (new, old, "1474434141"),
            (new, new, "1474434142"),
        ):
            with (
                self.subTest(
                    repository=repository,
                    workflow_repository=workflow_repository,
                    repository_id=repository_id,
                ),
                self.assertRaises(ValueError),
            ):
                policy.require_producer(
                    "nvidia-driver",
                    {
                        "repository_id": repository_id,
                        "repository": repository,
                        "workflow_ref": f"{workflow_repository}/{workflow}",
                    },
                )

    def test_admission_expectations_are_selected_from_policy_not_payload(self):
        approved = policy.Admission(
            image_repository="luminusOS/images",
            image_repository_id="1118572971",
            image_workflow=".github/workflows/build.yml",
            image_source_sha="a" * 40,
            image_source_ref="refs/heads/main",
            image_run_id=100,
            image_run_attempt=2,
            image_digest="sha256:" + "b" * 64,
            candidate_key_sha256="c" * 64,
            target_run_id="200",
            target_run_attempt="3",
            target_workflow_sha="d" * 40,
            feature_id="nvidia-driver",
            producer_commit="e" * 40,
            producer_run_id=300,
            producer_attempt=4,
        )
        with patch.dict(policy.ADMISSIONS, {"example": approved}, clear=True):
            image, target, producer = policy.admission_for("example")
            self.assertEqual(image["run_id"], 100)
            self.assertEqual(image["image_digest"], "sha256:" + "b" * 64)
            self.assertEqual(target["target_run_id"], "200")
            self.assertEqual(target["target_run_attempt"], "3")
            self.assertEqual(producer["producer"]["run_id"], 300)
            self.assertEqual(producer["producer"]["attempt"], 4)
            image["run_id"] = 999
            self.assertEqual(policy.admission_for("example")[0]["run_id"], 100)
            with self.assertRaises(ValueError):
                policy.admission_for("unknown")

    def test_snapd_preview_pins_one_attempt_without_allowing_publication(self):
        name = "snapd-50557676790-1"
        self.assertEqual(set(policy.ADMISSIONS), {name})
        image, target, identity = policy.admission_for(name)
        self.assertEqual((image["run_id"], image["run_attempt"]), (50073010371, 2))
        self.assertEqual(
            (target["target_run_id"], target["target_run_attempt"]),
            ("50081777409", "1"),
        )
        self.assertEqual(identity["feature"], "snapd")
        producer = identity["producer"]
        self.assertEqual((producer["run_id"], producer["attempt"]), (50557676790, 1))
        with self.assertRaisesRegex(ValueError, "unapproved admission"):
            policy.admission_for("snapd-50557676790-2")
        with self.assertRaisesRegex(ValueError, "unapproved publication"):
            policy.publication_for(name)

    def test_cli_emits_only_trusted_repository_identity_after_validation(self):
        script = Path(policy.__file__)
        approved = policy.producer_for("nvidia-driver")
        env = os.environ | {"PRODUCER_WORKFLOW_REF": approved.workflow_ref}
        result = subprocess.run(
            [sys.executable, str(script), "nvidia-driver"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        self.assertEqual(result.stdout, "1474434141\tluminusOS/system-extensions\n")
        rejected = subprocess.run(
            [sys.executable, str(script), "nvidia-driver"],
            env=env | {"PRODUCER_WORKFLOW_REF": approved.workflow_ref + "-other"},
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        self.assertNotEqual(rejected.returncode, 0)
        self.assertEqual(rejected.stdout, "")


if __name__ == "__main__":
    unittest.main()
