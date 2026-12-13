import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / ".github/scripts/workflow")
)

import image_candidate_identity as subject


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.expected = {
            "repository": "luminusOS/images",
            "repository_id": "123",
            "workflow": ".github/workflows/build.yml",
            "source_sha": "a" * 40,
            "source_ref": "refs/heads/main",
            "run_id": 456,
            "run_attempt": 2,
            "image_digest": "sha256:" + "b" * 64,
            "candidate_key_sha256": hashlib.sha256(
                (
                    Path(__file__).resolve().parents[1] / "shared/release/candidate.pub"
                ).read_bytes()
            ).hexdigest(),
        }
        self.candidate = {
            "version": 1,
            "release_kind": "full",
            "repository": self.expected["repository"],
            "source_sha": self.expected["source_sha"],
            "run_id": 456,
            "channel": "testing",
            "version_tag": "testing-42",
            "build_version": "42",
            "fedora_version": "42",
            "fedora_bootc_digest": "sha256:" + "1" * 64,
            "images": {
                "core": "ghcr.io/luminusos/luminusos-candidates@sha256:" + "1" * 64,
                "workstation": "ghcr.io/luminusos/luminusos-candidates@"
                + self.expected["image_digest"],
                "installer": "ghcr.io/luminusos/luminusos-candidates@sha256:"
                + "3" * 64,
            },
            "artifacts": {"disk.qcow2": "d" * 64, "live.iso": "e" * 64},
        }
        self.candidate_path = self.root / "candidate.json"
        self.signature = self.root / "candidate.json.sig"
        self.bundle = self.root / "candidate.bundle.json"
        for path in (self.signature, self.bundle):
            path.write_bytes(b"synthetic")
        self.write_candidate()

    def write_candidate(self):
        self.candidate_path.write_text(json.dumps(self.candidate))

    def run_verify(self, result=None, change=None):
        raw = self.candidate_path.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        statement = [
            {
                "verificationResult": {
                    "signature": {
                        "certificate": {
                            "issuer": "https://token.actions.githubusercontent.com",
                            "sourceRepositoryIdentifier": "123",
                            "runInvocationURI": "https://github.com/luminusOS/images/actions/runs/456/attempts/2",
                            "buildSignerURI": "https://github.com/luminusOS/images/.github/workflows/build.yml@refs/heads/main",
                        }
                    },
                    "statement": {
                        "_type": "https://in-toto.io/Statement/v1",
                        "predicateType": "https://slsa.dev/provenance/v1",
                        "subject": [
                            {"name": "candidate.json", "digest": {"sha256": sha}}
                        ],
                    },
                }
            }
        ]
        if change:
            change(statement[0]["verificationResult"])

        def fake_run(args, **kwargs):
            if args[0] == "cosign":
                self.assertEqual(args[1], "verify-blob")
                self.assertIn("--insecure-ignore-tlog", args)
                self.assertEqual(
                    hashlib.sha256(
                        Path(args[args.index("--key") + 1]).read_bytes()
                    ).hexdigest(),
                    self.expected["candidate_key_sha256"],
                )
            if args[0] == "gh":
                self.assertIn("--bundle", args)
                self.assertIn("--source-digest", args)
                self.assertEqual(Path(args[3]).read_bytes(), raw)
                kwargs["stdout"].write(
                    json.dumps(statement if result is None else result).encode()
                )
            return subprocess.CompletedProcess(args, 0)

        with patch.object(subject.subprocess, "run", side_effect=fake_run):
            return subject.verify_candidate(
                self.candidate_path,
                self.signature,
                self.bundle,
                expected=self.expected,
            )

    def test_accepts_matching_signed_and_attested_candidate(self):
        result = self.run_verify()
        self.assertEqual(
            result["candidate_sha256"],
            hashlib.sha256(self.candidate_path.read_bytes()).hexdigest(),
        )
        self.assertEqual(result["image_digest"], self.expected["image_digest"])

    def test_rejects_missing_or_mismatched_identity(self):
        for field, value in (
            ("repository", "other/repo"),
            ("source_sha", "c" * 40),
            ("run_id", 457),
        ):
            with self.subTest(field=field, value=value):
                original = self.candidate[field]
                self.candidate[field] = value
                self.write_candidate()
                with self.assertRaises(ValueError):
                    self.run_verify()
                self.candidate[field] = original

    def test_rejects_image_digest_and_attestation_mismatch(self):
        self.candidate["images"]["workstation"] = (
            "ghcr.io/luminusos/luminusos-candidates@sha256:" + "c" * 64
        )
        self.write_candidate()
        with self.assertRaises(ValueError):
            self.run_verify()
        self.candidate["images"]["workstation"] = (
            "ghcr.io/luminusos/luminusos-candidates@" + self.expected["image_digest"]
        )
        self.write_candidate()
        with self.assertRaises(ValueError):
            self.run_verify([])

    def test_rejects_missing_attempt_expectation_and_verifier_failure(self):
        del self.expected["run_attempt"]
        with self.assertRaises(ValueError):
            self.run_verify()
        self.expected["run_attempt"] = 2
        with (
            patch.object(
                subject.subprocess,
                "run",
                side_effect=subprocess.CalledProcessError(1, "cosign"),
            ),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            subject.verify_candidate(
                self.candidate_path,
                self.signature,
                self.bundle,
                expected=self.expected,
            )

    def test_wrong_key_hash_and_image_repository_rejected(self):
        self.expected["candidate_key_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            self.run_verify()
        self.expected["candidate_key_sha256"] = hashlib.sha256(
            (
                Path(__file__).resolve().parents[1] / "shared/release/candidate.pub"
            ).read_bytes()
        ).hexdigest()
        self.candidate["images"]["workstation"] = (
            "ghcr.io/other/candidates@" + self.expected["image_digest"]
        )
        self.write_candidate()
        with self.assertRaises(ValueError):
            self.run_verify()

    def test_attested_certificate_and_subject_must_match(self):
        for key, wrong in (
            (
                "runInvocationURI",
                "https://github.com/luminusOS/images/actions/runs/456/attempts/3",
            ),
            (
                "runInvocationURI",
                "https://github.com/luminusOS/images/actions/runs/456",
            ),
            (
                "buildSignerURI",
                "https://github.com/luminusOS/images/.github/workflows/other.yml@refs/heads/main",
            ),
            ("sourceRepositoryIdentifier", "124"),
        ):
            with self.subTest(key=key, wrong=wrong), self.assertRaises(ValueError):
                self.run_verify(
                    change=lambda result, key=key, wrong=wrong: result["signature"][
                        "certificate"
                    ].update({key: wrong})
                )
        with self.assertRaises(ValueError):
            self.run_verify(
                change=lambda result: result["statement"]["subject"][0][
                    "digest"
                ].update(sha256="f" * 64)
            )

    def test_duplicate_candidate_keys_rejected(self):
        self.candidate_path.write_bytes(b'{"kind":"candidate","kind":"candidate"}')
        with self.assertRaises(ValueError):
            self.run_verify()

    def test_rejects_extra_attempt_field_and_channel_ref_mismatch(self):
        self.candidate["run_attempt"] = 2
        self.write_candidate()
        with self.assertRaises(ValueError):
            self.run_verify()
        del self.candidate["run_attempt"]
        self.candidate["channel"] = "stable"
        self.write_candidate()
        with self.assertRaises(ValueError):
            self.run_verify()

    def test_rejects_image_attempt_mismatch_in_independent_expectations(self):
        for attempt in (3, 0, True):
            self.expected["run_attempt"] = attempt
            with self.subTest(attempt=attempt), self.assertRaises(ValueError):
                self.run_verify()


if __name__ == "__main__":
    unittest.main()
