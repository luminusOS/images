import subprocess
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / ".github/scripts/workflow")
)

import hosted_feature_preflight
import local_verification_composition
import testing_feature_policy


class NoIO:
    def __getattribute__(self, name):
        raise AssertionError(f"unexpected access: {name}")

    def __fspath__(self):
        raise AssertionError("unexpected filesystem access")


class AdmissionBoundaryTests(unittest.TestCase):
    def test_import_does_not_load_worker_or_signer(self):
        code = (
            "import sys; sys.path.insert(0, sys.argv[1]); "
            "import hosted_feature_preflight; "
            "assert 'nvidia_testing_pipeline' not in sys.modules; "
            "assert 'nvidia_module_signer' not in sys.modules; "
            "assert 'nvidia_relay_consume' not in sys.modules"
        )
        subprocess.run(
            [
                sys.executable,
                "-c",
                code,
                str(Path(hosted_feature_preflight.__file__).parent),
            ],
            check=True,
            env={"PYTHONDONTWRITEBYTECODE": "1"},
            timeout=10,
        )

    def test_contract_loads_by_path_without_script_directory_on_sys_path(self):
        path = Path(hosted_feature_preflight.__file__).with_name(
            "hardware_relay_contract.py"
        )
        code = (
            "import importlib.util, sys; "
            "spec=importlib.util.spec_from_file_location('standalone_contract',sys.argv[1]); "
            "mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)"
        )
        subprocess.run(
            [sys.executable, "-I", "-B", "-c", code, str(path)],
            check=True,
            env={"PYTHONDONTWRITEBYTECODE": "1"},
            timeout=10,
        )

    def test_contract_rejects_preloaded_policy_from_another_location(self):
        path = Path(hosted_feature_preflight.__file__).with_name(
            "hardware_relay_contract.py"
        )
        code = (
            "import importlib.util,sys,types\n"
            "fake=types.ModuleType('testing_feature_policy'); fake.__file__='/untrusted/policy.py'\n"
            "fake.NVIDIA_FILES=('forged',); sys.modules[fake.__name__]=fake\n"
            "s=importlib.util.spec_from_file_location('standalone_contract',sys.argv[1])\n"
            "m=importlib.util.module_from_spec(s)\n"
            "try:\n s.loader.exec_module(m)\n"
            "except (ImportError, ValueError):\n pass\n"
            "else:\n assert m.FILES != ('forged',)\n"
        )
        subprocess.run(
            [sys.executable, "-I", "-B", "-c", code, str(path)], check=True, timeout=10
        )

    def test_invalid_target_expectations_before_evidence_io(self):
        image = {
            "repository": "luminusOS/images",
            "repository_id": "1118572971",
            "workflow": ".github/workflows/publish.yml",
            "source_sha": "a" * 40,
            "source_ref": "refs/heads/main",
            "run_id": 1,
            "run_attempt": 1,
            "image_digest": "sha256:" + "b" * 64,
            "candidate_key_sha256": "c" * 64,
        }
        target = {
            "target_run_id": "bad",
            "target_run_attempt": "1",
            "workflow_sha": "a" * 40,
        }
        with self.assertRaisesRegex(ValueError, "target"):
            local_verification_composition.verify_image_target(
                candidate=NoIO(),
                signature=NoIO(),
                candidate_bundle=NoIO(),
                index_path=NoIO(),
                manifest_path=NoIO(),
                config_path=NoIO(),
                target_raw=b"",
                target_bundle=b"",
                image_expected=image,
                target_expected=target,
            )

    def test_admission_slice_has_no_build_entrypoint_and_stop_remains(self):
        self.assertFalse(
            hasattr(local_verification_composition, "build_verified_nvidia")
        )
        with self.assertRaisesRegex(ValueError, "signing disabled"):
            local_verification_composition.require_signing_gate()

    def test_unknown_admission_before_evidence_or_relay_io(self):
        self.assertNotIn("unknown", testing_feature_policy.ADMISSIONS)
        with self.assertRaisesRegex(ValueError, "unapproved admission"):
            hosted_feature_preflight.verify_producer("unknown", NoIO(), NoIO())
        with (
            self.assertRaisesRegex(ValueError, "unapproved admission"),
            local_verification_composition.open_authorized_relay(
                NoIO(), admission_id="unknown"
            ),
        ):
            self.fail("unknown admission accepted")

    def test_unknown_feature_in_policy_before_evidence_or_relay_io(self):
        fields = {
            field: "" for field in testing_feature_policy.Admission.__dataclass_fields__
        }
        fields["feature_id"] = "unknown-feature"
        admission = testing_feature_policy.Admission(**fields)
        self.assertNotIn("synthetic-unknown", testing_feature_policy.ADMISSIONS)
        testing_feature_policy.ADMISSIONS["synthetic-unknown"] = admission
        try:
            with self.assertRaisesRegex(ValueError, "unapproved feature"):
                hosted_feature_preflight.verify_producer(
                    "synthetic-unknown", NoIO(), NoIO()
                )
        finally:
            del testing_feature_policy.ADMISSIONS["synthetic-unknown"]

    def test_malformed_admission_before_evidence_io_in_both_entrypoints(self):
        admission = testing_feature_policy.Admission(
            image_repository="luminusOS/images",
            image_repository_id="1118572971",
            image_workflow=".github/workflows/publish.yml",
            image_source_sha="a" * 40,
            image_source_ref="refs/heads/main",
            image_run_id=1,
            image_run_attempt=1,
            image_digest="sha256:" + "b" * 64,
            candidate_key_sha256="c" * 64,
            target_run_id="1",
            target_run_attempt="1",
            target_workflow_sha="d" * 40,
            feature_id="nvidia-driver",
            producer_commit="e" * 40,
            producer_run_id=1,
            producer_attempt=1,
        )
        for invalid in (
            replace(admission, target_run_id="bad"),
            replace(admission, target_run_id=str(2**63)),
            replace(admission, target_run_attempt=str(2**63)),
            replace(admission, producer_commit="bad"),
            replace(admission, image_digest="bad"),
            replace(admission, producer_run_id=2**63),
        ):
            with self.subTest(invalid=invalid):
                testing_feature_policy.ADMISSIONS["synthetic-invalid"] = invalid
                try:
                    with self.assertRaises(ValueError):
                        hosted_feature_preflight.verify("synthetic-invalid", NoIO())
                    with self.assertRaises(ValueError):
                        hosted_feature_preflight.verify_producer(
                            "synthetic-invalid", NoIO(), NoIO()
                        )
                finally:
                    del testing_feature_policy.ADMISSIONS["synthetic-invalid"]

    def test_target_id_limit_applies_to_all_cli_modes(self):
        admission = testing_feature_policy.Admission(
            image_repository="luminusOS/images",
            image_repository_id="1118572971",
            image_workflow=".github/workflows/publish.yml",
            image_source_sha="a" * 40,
            image_source_ref="refs/heads/main",
            image_run_id=1,
            image_run_attempt=1,
            image_digest="sha256:" + "b" * 64,
            candidate_key_sha256="c" * 64,
            target_run_id="1",
            target_run_attempt="1",
            target_workflow_sha="d" * 40,
            feature_id="nvidia-driver",
            producer_commit="e" * 40,
            producer_run_id=1,
            producer_attempt=1,
        )
        for field in ("target_run_id", "target_run_attempt"):
            testing_feature_policy.ADMISSIONS["synthetic-invalid"] = replace(
                admission, **{field: str(2**63)}
            )
            try:
                for mode in (
                    [],
                    ["--producer"],
                    ["--assemble"],
                    ["--select-artifacts"],
                ):
                    with (
                        self.subTest(field=field, mode=mode),
                        patch.object(
                            sys,
                            "argv",
                            [
                                "preflight",
                                "--admission-id",
                                "synthetic-invalid",
                                "--evidence-dir",
                                "/missing",
                                *mode,
                            ],
                        ),
                        patch.object(
                            hosted_feature_preflight.image_candidate_identity,
                            "_read",
                            side_effect=AssertionError("evidence I/O"),
                        ),
                        patch.object(
                            hosted_feature_preflight,
                            "assemble",
                            side_effect=AssertionError("assemble I/O"),
                        ),
                        patch.object(
                            hosted_feature_preflight.nvidia_relay_consume,
                            "R2",
                            side_effect=AssertionError("relay I/O"),
                        ),
                        self.assertRaises(ValueError),
                    ):
                        hosted_feature_preflight.main()
            finally:
                del testing_feature_policy.ADMISSIONS["synthetic-invalid"]

    def test_target_id_maximum_is_accepted(self):
        for field in ("target_run_id", "target_run_attempt"):
            values = {
                "target_run_id": "1",
                "target_run_attempt": "1",
                "workflow_sha": "a" * 40,
            }
            values[field] = str(2**63 - 1)
            hosted_feature_preflight.target_attestation_consumer.validate_target_expectations(
                **values
            )

    def test_cli_rejects_unknown_admission_before_relay_configuration(self):
        result = subprocess.run(
            [
                sys.executable,
                str(Path(hosted_feature_preflight.__file__)),
                "--producer",
                "--admission-id",
                "unknown",
                "--evidence-dir",
                "/nonexistent-admission-evidence",
            ],
            env={"PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unapproved admission ID", result.stderr)


if __name__ == "__main__":
    unittest.main()
