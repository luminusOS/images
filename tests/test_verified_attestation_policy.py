import copy
import importlib.util
import json
import unittest
from pathlib import Path

MODULE = (
    Path(__file__).resolve().parents[1]
    / ".github/scripts/workflow/verified_attestation_policy.py"
)
spec = importlib.util.spec_from_file_location("verified_attestation_policy", MODULE)
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)

REPO_ID = "123456789"
WORKFLOW = (
    "https://github.com/example/images/.github/workflows/nvidia.yml@refs/heads/main"
)
INVOCATION = "https://github.com/example/images/actions/runs/42/attempts/2"
DIGEST = "a" * 64
SUBJECT = "synthetic-nvidia-payload.tar"


def synthetic_result():
    return {
        "verificationResult": {
            "signature": {
                "certificate": {
                    "issuer": "https://token.actions.githubusercontent.com",
                    "sourceRepositoryIdentifier": REPO_ID,
                    "runInvocationURI": INVOCATION,
                    "buildSignerURI": WORKFLOW,
                }
            },
            "statement": {
                "_type": "https://in-toto.io/Statement/v1",
                "predicateType": "https://slsa.dev/provenance/v1",
                "subject": [{"name": SUBJECT, "digest": {"sha256": DIGEST}}],
                "predicate": {"synthetic": True},
            },
        }
    }


def check(results, **overrides):
    expected = {
        "repository_id": REPO_ID,
        "workflow_uri": WORKFLOW,
        "invocation_uri": INVOCATION,
        "subject_name": SUBJECT,
        "subject_sha256": DIGEST,
    }
    expected.update(overrides)
    return policy.require_verified_attestation(json.dumps(results).encode(), **expected)


class VerifiedAttestationPolicyTests(unittest.TestCase):
    def test_synthetic_verified_result_matches(self):
        self.assertIsNone(check([synthetic_result()]))

    def test_missing_or_wrong_certificate_fields_rejected(self):
        for field, value in (
            ("sourceRepositoryIdentifier", 123456789),
            ("sourceRepositoryIdentifier", "0123456789"),
            ("runInvocationURI", INVOCATION + "/"),
            ("buildSignerURI", WORKFLOW + "x"),
            ("issuer", "https://attacker.example"),
        ):
            with self.subTest(field=field, value=value):
                result = synthetic_result()
                result["verificationResult"]["signature"]["certificate"][field] = value
                with self.assertRaises(ValueError):
                    check([result])
                del result["verificationResult"]["signature"]["certificate"][field]
                with self.assertRaises(ValueError):
                    check([result])

    def test_different_attestations_cannot_supply_different_fields(self):
        first = synthetic_result()
        second = copy.deepcopy(first)
        first["verificationResult"]["signature"]["certificate"]["runInvocationURI"] = (
            INVOCATION.replace("/42/", "/43/")
        )
        second["verificationResult"]["signature"]["certificate"][
            "sourceRepositoryIdentifier"
        ] = "999"
        with self.assertRaises(ValueError):
            check([first, second])
        with self.assertRaises(ValueError):
            check([synthetic_result(), synthetic_result()])

    def test_predicate_cannot_replace_certificate_or_subject(self):
        result = synthetic_result()
        verification = result["verificationResult"]
        verification["statement"]["predicate"] = {
            "sourceRepositoryIdentifier": REPO_ID,
            "runInvocationURI": INVOCATION,
            "subject": [{"name": SUBJECT, "digest": {"sha256": DIGEST}}],
        }
        verification["signature"]["certificate"]["runInvocationURI"] = "wrong"
        with self.assertRaises(ValueError):
            check([result])
        verification["signature"]["certificate"]["runInvocationURI"] = INVOCATION
        verification["statement"]["subject"][0]["digest"]["sha256"] = "b" * 64
        with self.assertRaises(ValueError):
            check([result])

    def test_predicate_is_not_identity_evidence(self):
        result = synthetic_result()
        result["verificationResult"]["statement"]["predicate"] = {
            "runInvocationURI": "https://attacker.invalid/fake",
            "sourceRepositoryIdentifier": "999",
        }
        self.assertIsNone(check([result]))

    def test_workflow_uri_rejects_invalid_components_and_refs(self):
        invalid = (
            WORKFLOW.replace("/example/", "/../"),
            WORKFLOW.replace("/images/", "/./"),
            WORKFLOW.replace("/images/", "//"),
            WORKFLOW + "?query=1",
            WORKFLOW + "#fragment",
            WORKFLOW.replace("main", "maín"),
            WORKFLOW.replace("main", "%6dain"),
            WORKFLOW.replace("refs/heads/main", ""),
            WORKFLOW.replace("refs/heads/main", "refs/heads/feature//branch"),
            WORKFLOW.replace("refs/heads/main", "refs/heads/.hidden"),
            WORKFLOW.replace("refs/heads/main", "refs/heads/a..b"),
            WORKFLOW.replace("refs/heads/main", "refs/heads/main.lock"),
            WORKFLOW.replace("refs/heads/main", "refs/heads/name.lock/branch"),
            WORKFLOW.replace("refs/heads/main", "refs/heads/main."),
            WORKFLOW.replace("refs/heads/main", "refs/heads/main/"),
            WORKFLOW.replace("refs/heads/main", "refs/heads/@{bad}"),
            WORKFLOW.replace("refs/heads/main", "refs/heads/a~b"),
            WORKFLOW.replace("refs/heads/main", "refs/heads/a^b"),
            WORKFLOW.replace("refs/heads/main", "refs/heads/a:b"),
            WORKFLOW.replace("refs/heads/main", "refs/heads/a\\b"),
            WORKFLOW.replace("refs/heads/main", "refs/heads/a[b"),
            WORKFLOW.replace("refs/heads/main", "refs/heads/a*b"),
        )
        for uri in invalid:
            result = synthetic_result()
            result["verificationResult"]["signature"]["certificate"][
                "buildSignerURI"
            ] = uri
            with self.subTest(uri=uri), self.assertRaises(ValueError):
                check([result], workflow_uri=uri)

    def test_workflow_uri_accepts_valid_github_refs_without_normalization(self):
        for ref in (
            "refs/heads/main",
            "refs/heads/feature/nvidia-fix",
            "refs/tags/v1.2.3",
            "refs/pull/123/merge",
            "0123456789abcdef" * 2 + "01234567",
        ):
            uri = WORKFLOW.replace("refs/heads/main", ref)
            result = synthetic_result()
            result["verificationResult"]["signature"]["certificate"][
                "buildSignerURI"
            ] = uri
            with self.subTest(ref=ref):
                self.assertIsNone(check([result], workflow_uri=uri))

    def test_duplicate_json_keys_are_rejected(self):
        raw = json.dumps([synthetic_result()]).replace(
            '"sourceRepositoryIdentifier": "123456789"',
            '"sourceRepositoryIdentifier": "999", "sourceRepositoryIdentifier": "123456789"',
        )
        with self.assertRaises(ValueError):
            policy.require_verified_attestation(
                raw.encode(),
                repository_id=REPO_ID,
                workflow_uri=WORKFLOW,
                invocation_uri=INVOCATION,
                subject_name=SUBJECT,
                subject_sha256=DIGEST,
            )

    def test_expected_values_and_subject_must_be_strict(self):
        for overrides in (
            {"repository_id": "01"},
            {"repository_id": 123456789},
            {"invocation_uri": INVOCATION + "?x=1"},
            {"invocation_uri": INVOCATION.replace("/attempts/2", "/attempts/02")},
            {"subject_sha256": DIGEST.upper()},
            {"workflow_uri": ""},
            {"subject_name": ""},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                check([synthetic_result()], **overrides)
        result = synthetic_result()
        result["verificationResult"]["statement"]["subject"].append(
            {"name": "other", "digest": {"sha256": DIGEST}}
        )
        with self.assertRaises(ValueError):
            check([result])

    def test_empty_malformed_and_unverified_input_rejected(self):
        for results in ([], [{}], None, {"verificationResult": {}}, [None]):
            with self.subTest(results=results), self.assertRaises(ValueError):
                check(results)
        for raw in (b"", b"not json", b"[NaN]"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                policy.require_verified_attestation(
                    raw,
                    repository_id=REPO_ID,
                    workflow_uri=WORKFLOW,
                    invocation_uri=INVOCATION,
                    subject_name=SUBJECT,
                    subject_sha256=DIGEST,
                )
