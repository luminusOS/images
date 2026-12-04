import base64
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / ".github/scripts/workflow"))
import hardware_relay_archive

spec = importlib.util.spec_from_file_location(
    "hardware_relay_oidc", ROOT / ".github/scripts/workflow/hardware_relay_oidc.py"
)
oidc = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = oidc
spec.loader.exec_module(oidc)


class OidcTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(cls.key.public_key()))
        cls.jwk.update(kid="key-1", alg="RS256", use="sig")

    def setUp(self):
        now = int(time.time())
        self.claims = {
            "iss": "https://token.actions.githubusercontent.com",
            "aud": "relay-test",
            "sub": "trusted-subject",
            "repository": "owner/repo",
            "repository_id": "123",
            "ref": "refs/heads/main",
            "event_name": "workflow_dispatch",
            "workflow_ref": "owner/repo/.github/workflows/build.yml@refs/heads/main",
            "workflow_sha": "b" * 40,
            "sha": "a" * 40,
            "run_id": "456",
            "run_attempt": "2",
            "iat": now - 1,
            "nbf": now - 1,
            "exp": now + 60,
            "jti": "synthetic-id",
        }
        self.policy = oidc.Policy(
            audience="relay-test",
            subject="trusted-subject",
            repository="owner/repo",
            repository_id=123,
            ref="refs/heads/main",
            event="workflow_dispatch",
            workflow=".github/workflows/build.yml",
            workflow_sha="b" * 40,
        )
        self.producer = {
            "repository": "owner/repo",
            "commit": "a" * 40,
            "workflow": ".github/workflows/build.yml",
            "run_id": 456,
            "attempt": 2,
            "repository_id": 123,
        }

    def verify(self, claims=None, header=None, keys=None, producer=None):
        token = jwt.api_jws.encode(
            json.dumps(self.claims if claims is None else claims).encode(),
            self.key,
            algorithm="RS256",
            headers={"kid": "key-1"} if header is None else header,
        )
        return oidc.verify_identity(
            token,
            json.dumps({"keys": [self.jwk] if keys is None else keys}).encode(),
            self.policy,
            self.producer if producer is None else producer,
        )

    def test_valid_synthetic_identity(self):
        self.assertEqual(self.verify().jti, "synthetic-id")

    def test_direct_github_actions_identity_with_header_thumbprint(self):
        claims = {
            **self.claims,
            "job_workflow_ref": self.claims["workflow_ref"],
            "job_workflow_sha": self.claims["sha"],
        }
        header = {"kid": "key-1", "x5t": "eHh4eHh4eHh4eHh4eHh4eHh4eHg"}
        self.assertEqual(self.verify(claims=claims, header=header).jti, "synthetic-id")

    def test_direct_job_workflow_claims_without_thumbprint(self):
        claims = {
            **self.claims,
            "job_workflow_ref": self.claims["workflow_ref"],
            "job_workflow_sha": self.claims["sha"],
        }
        self.assertEqual(self.verify(claims=claims).jti, "synthetic-id")

    def test_header_thumbprint_without_job_workflow_claims(self):
        self.assertEqual(
            self.verify(header={"kid": "key-1", "x5t": "YQ"}).jti, "synthetic-id"
        )

    def test_header_thumbprint_does_not_replace_kid_or_signature(self):
        payload = json.dumps(self.claims).encode()
        self.reject_token(self.signed_raw(b'{"alg":"RS256","x5t":"YQ"}', payload))
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        token = jwt.encode(
            self.claims,
            other,
            algorithm="RS256",
            headers={"kid": "key-1", "x5t": "YQ"},
        )
        self.reject_token(token)

    def test_invalid_header_thumbprint_rejected(self):
        for value in ("", "%%%", "YQ=", "YR", "A", None, 12, []):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.verify(header={"kid": "key-1", "x5t": value})

    def test_invalid_direct_job_workflow_claims_rejected(self):
        direct = {
            "job_workflow_ref": self.claims["workflow_ref"],
            "job_workflow_sha": self.claims["sha"],
        }
        for extra in (
            {"job_workflow_ref": direct["job_workflow_ref"]},
            {"job_workflow_sha": direct["job_workflow_sha"]},
            {
                **direct,
                "job_workflow_ref": "owner/repo/.github/workflows/other.yml@refs/heads/main",
            },
            {**direct, "job_workflow_sha": "c" * 40},
            {**direct, "job_workflow_ref": ""},
            {**direct, "job_workflow_sha": ""},
            {**direct, "job_workflow_ref": None},
            {**direct, "job_workflow_sha": 123},
        ):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                self.verify(claims={**self.claims, **extra})

    def test_replay_store_rejects_sequential_reuse(self):
        with tempfile.TemporaryDirectory() as directory:
            store = oidc.ReplayStore(directory)
            identity = self.verify()
            store.consume(identity)
            with self.assertRaises(ValueError):
                store.consume(identity)

    def test_replay_store_removes_only_expired_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            store = oidc.ReplayStore(directory)
            expired = hashlib.sha256(b"expired").hexdigest()
            active = hashlib.sha256(b"active").hexdigest()
            Path(directory, expired).write_text(
                json.dumps({"exp": int(time.time()) - 1})
            )
            Path(directory, active).write_text(
                json.dumps({"exp": int(time.time()) + 60})
            )
            store.consume(self.verify())
            self.assertFalse(Path(directory, expired).exists())
            self.assertTrue(Path(directory, active).exists())

    def test_replay_store_removes_incomplete_orphan_without_losing_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            store = oidc.ReplayStore(directory)
            identity = self.verify()
            store.consume(identity)
            orphan = Path(directory, ".tmp.123.deadbeef")
            orphan.write_text('{"exp":')
            store.consume(oidc.Identity("another-id", identity.expires_at))
            self.assertFalse(orphan.exists())
            with self.assertRaises(ValueError):
                store.consume(identity)

    def test_replay_store_fails_closed_on_corrupt_published_record(self):
        with tempfile.TemporaryDirectory() as directory:
            published = Path(directory, hashlib.sha256(b"bad").hexdigest())
            published.write_text('{"exp":')
            with self.assertRaises(ValueError):
                oidc.ReplayStore(directory).consume(self.verify())
            self.assertTrue(published.exists())

    def test_replay_store_recovers_after_interruption_after_link(self):
        with tempfile.TemporaryDirectory() as directory:
            store = oidc.ReplayStore(directory)
            identity = self.verify()
            unlink = os.unlink

            def crash_after_link(path, *args, **kwargs):
                if str(path).startswith(".tmp."):
                    raise OSError("simulated interruption")
                return unlink(path, *args, **kwargs)

            with (
                patch.object(os, "unlink", side_effect=crash_after_link),
                self.assertRaises(OSError),
            ):
                store.consume(identity)
            with self.assertRaises(ValueError):
                store.consume(identity)
            self.assertFalse(
                any(name.startswith(".tmp.") for name in os.listdir(directory))
            )

    def test_replay_store_rejects_concurrent_reuse(self):
        with tempfile.TemporaryDirectory() as directory:
            identity = self.verify()

            def attempt():
                try:
                    oidc.ReplayStore(directory).consume(identity)
                    return True
                except ValueError:
                    return False

            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertEqual(
                    sorted(pool.map(lambda _: attempt(), range(2))), [False, True]
                )

    def test_admission_standard_oidc_and_binding_mismatches(self):
        token = jwt.encode(
            self.claims, self.key, algorithm="RS256", headers={"kid": "key-1"}
        )
        jwks = json.dumps({"keys": [self.jwk]}).encode()
        good_archive = hardware_relay_archive.PrivateArchive(
            None, "d" * 64, self.producer
        )
        binding = oidc.AuthenticatedArchiveBinding(
            archive_sha256="d" * 64,
            repository=self.claims["repository"],
            workflow_ref=self.claims["workflow_ref"],
            ref=self.claims["ref"],
            sha=self.claims["sha"],
            run_id=self.claims["run_id"],
            run_attempt=self.claims["run_attempt"],
            source="attestation",
        )
        with tempfile.TemporaryDirectory() as directory:
            store = oidc.ReplayStore(directory)
            for name, value in (
                ("archive_sha256", "e" * 64),
                ("run_attempt", "3"),
                ("sha", "f" * 40),
                ("workflow_ref", "evil"),
                ("source", "untrusted-header"),
            ):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    oidc.verify_admission(
                        token,
                        jwks,
                        self.policy,
                        self.producer,
                        good_archive,
                        replace(binding, **{name: value}),
                        store,
                    )
            oidc.verify_admission(
                token, jwks, self.policy, self.producer, good_archive, binding, store
            )
            with self.assertRaises(ValueError):
                oidc.verify_admission(
                    token,
                    jwks,
                    self.policy,
                    self.producer,
                    good_archive,
                    binding,
                    store,
                )

    def test_standard_oidc_binds_actual_sealed_archive(self):
        sys.path.insert(0, str(ROOT / "tests"))
        try:
            from test_hardware_relay_archive import ArchiveTests
        finally:
            sys.path.pop(0)
        fixture = ArchiveTests()
        fixture.setUp()
        raw = fixture.archive()
        record = fixture.record(raw)
        producer = {**fixture.producer, "repository_id": 7}
        workflow_ref = (
            f"{producer['repository']}/{producer['workflow']}@{self.policy.ref}"
        )
        claims = {
            **self.claims,
            "repository_id": "7",
            "workflow_ref": workflow_ref,
            "sha": producer["commit"],
            "run_id": str(producer["run_id"]),
            "run_attempt": str(producer["attempt"]),
        }
        policy = replace(self.policy, repository_id=7, workflow=producer["workflow"])
        token = jwt.encode(
            claims, self.key, algorithm="RS256", headers={"kid": "key-1"}
        )
        jwks = json.dumps({"keys": [self.jwk]}).encode()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "archive")
            path.write_bytes(raw)
            store_path = Path(directory, "replays")
            store_path.mkdir(mode=0o700)
            with hardware_relay_archive.private_archive(
                path, fixture.target_shape, record, max_size=len(raw)
            ) as archive:
                binding = oidc.AuthenticatedArchiveBinding(
                    archive.sha256,
                    claims["repository"],
                    workflow_ref,
                    claims["ref"],
                    claims["sha"],
                    claims["run_id"],
                    claims["run_attempt"],
                    "authenticated_tls",
                )
                oidc.verify_admission(
                    token,
                    jwks,
                    policy,
                    producer,
                    archive,
                    binding,
                    oidc.ReplayStore(store_path),
                )
                self.assertEqual(archive.stream.read(), raw)

    def test_claim_mismatches_and_wrong_types_rejected(self):
        for name in self.claims:
            with self.subTest(name=name):
                claims = self.claims.copy()
                claims[name] = None
                with self.assertRaises(ValueError):
                    self.verify(claims=claims)

    def test_untrusted_header_parameters_rejected(self):
        for name in ("jku", "x5u", "crit", "jwk"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.verify(header={"kid": "key-1", name: "bad"})

    def test_ambiguous_or_untrusted_key_rejected(self):
        for keys in ([], [self.jwk, self.jwk], [{**self.jwk, "use": "enc"}]):
            with self.subTest(keys=keys), self.assertRaises(ValueError):
                self.verify(keys=keys)

    def test_wrong_signature_rejected(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        token = jwt.encode(
            self.claims, other, algorithm="RS256", headers={"kid": "key-1"}
        )
        with self.assertRaises(ValueError):
            oidc.verify_identity(
                token,
                json.dumps({"keys": [self.jwk]}).encode(),
                self.policy,
                self.producer,
            )

    def test_reusable_workflow_denied(self):
        claims = {**self.claims, "job_workflow_ref": "owner/repo/reusable@main"}
        with self.assertRaises(ValueError):
            self.verify(claims=claims)

    def test_producer_is_not_policy(self):
        producer = {**self.producer, "repository": "../repo"}
        with self.assertRaises(ValueError):
            self.verify(producer=producer)

    def test_workflow_sha_is_not_source_sha(self):
        claims = {**self.claims, "workflow_sha": self.claims["sha"]}
        with self.assertRaises(ValueError):
            self.verify(claims=claims)

    def synthetic_certificate_metadata(self):
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "synthetic")])
        now = datetime.now(UTC)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(self.key.public_key())
            .serial_number(1)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=1))
            .sign(self.key, hashes.SHA256())
        )
        der = cert.public_bytes(serialization.Encoding.DER)
        url = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        return {
            "x5c": [base64.b64encode(der).decode()],
            "x5t": url(hashlib.sha1(der).digest()),
            "x5t#S256": url(hashlib.sha256(der).digest()),
        }

    def test_public_certificate_metadata_not_an_alternative_trust_source(self):
        metadata = self.synthetic_certificate_metadata()
        self.assertEqual(
            self.verify(keys=[{**self.jwk, **metadata}]).jti, "synthetic-id"
        )
        for field in metadata:
            self.assertEqual(
                self.verify(keys=[{**self.jwk, field: metadata[field]}]).jti,
                "synthetic-id",
            )
        mismatched_thumbprint = (
            base64.urlsafe_b64encode(b"x" * 20).rstrip(b"=").decode()
        )
        self.assertEqual(
            self.verify(
                keys=[{**self.jwk, **metadata, "x5t": mismatched_thumbprint}]
            ).jti,
            "synthetic-id",
        )
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        other_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(other.public_key()))
        other_jwk.update(kid="key-1", alg="RS256", use="sig", **metadata)
        with self.assertRaises(ValueError):
            self.verify(keys=[other_jwk])

    def test_invalid_certificate_metadata_rejected(self):
        for metadata in (
            {"x5c": []},
            {"x5c": [""]},
            {"x5c": ["%%%"]},
            {"x5c": "not-a-list"},
            {"x5c": [1]},
            {"x5c": ["YQ=="] * 9},
            {"x5c": ["YR=="]},
            {"x5t": "%%%"},
            {"x5t": ""},
            {"x5t": base64.urlsafe_b64encode(b"x" * 19).rstrip(b"=").decode()},
            {"x5t#S256": base64.urlsafe_b64encode(b"x" * 31).rstrip(b"=").decode()},
            {"x5t#S256": None},
            {"x5u": "https://invalid.example"},
        ):
            with self.subTest(metadata=metadata), self.assertRaises(ValueError):
                self.verify(keys=[{**self.jwk, **metadata}])

    def test_nonfinite_and_unpaired_surrogates_anywhere_in_claims_rejected(self):
        header = b'{"alg":"RS256","kid":"key-1","typ":"JWT"}'
        claims = json.dumps(self.claims).encode()
        for extra in (
            b'"extra":1e999',
            b'"extra":-1e999',
            b'"extra":{"nested":[1,{"value":1e999}]}',
            b'"extra":"\\ud800"',
            b'"extra":{"nested":["\\udfff"]}',
            b'"\\ud800":"invalid-key"',
        ):
            payload = claims[:-1] + b"," + extra + b"}"
            with self.subTest(extra=extra):
                self.reject_token(self.signed_raw(header, payload))
        payload = claims[:-1] + b',"extra":{"emoji":"\\ud83d\\ude00"}}'
        token = self.signed_raw(header, payload)
        self.assertEqual(
            oidc.verify_identity(
                token,
                json.dumps({"keys": [self.jwk]}).encode(),
                self.policy,
                self.producer,
            ).jti,
            "synthetic-id",
        )

    def test_nonfinite_and_unpaired_surrogates_in_jwks_rejected(self):
        token = jwt.encode(
            self.claims, self.key, algorithm="RS256", headers={"kid": "key-1"}
        )
        jwk = json.dumps(self.jwk).encode()
        for extra in (
            b'"kid":"other","nested":[1e999]',
            b'"kid":"other","nested":["\\ud800"]',
            b'"kid":"other","\\udfff":"invalid-key"',
        ):
            raw = b'{"keys":[' + jwk + b",{" + extra + b"}]}"
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                oidc.verify_identity(token, raw, self.policy, self.producer)

    def signed_raw(self, header, payload):
        def b64(value):
            return base64.urlsafe_b64encode(value).rstrip(b"=")

        message = b".".join((b64(header), b64(payload)))
        signature = self.key.sign(message, padding.PKCS1v15(), hashes.SHA256())
        return (message + b"." + b64(signature)).decode()

    def reject_token(self, token, keys=None, policy=None, producer=None):
        with self.assertRaises(ValueError):
            oidc.verify_identity(
                token,
                json.dumps({"keys": [self.jwk] if keys is None else keys}).encode(),
                self.policy if policy is None else policy,
                self.producer if producer is None else producer,
            )

    def test_duplicate_json_names_rejected_even_with_valid_signature(self):
        payload = json.dumps(self.claims).encode()
        header = b'{"alg":"RS256","kid":"key-1","typ":"JWT"}'
        for bad_header, bad_payload in (
            (b'{"alg":"RS256","alg":"RS256","kid":"key-1"}', payload),
            (header, payload[:-1] + b', "iss": "other"}'),
            (
                header,
                payload[:-1] + b', "iss": "' + self.claims["iss"].encode() + b'"}',
            ),
        ):
            with self.subTest(header=bad_header, payload=bad_payload):
                self.reject_token(self.signed_raw(bad_header, bad_payload))

    def test_token_segments_must_be_canonical_base64url(self):
        token = jwt.encode(
            self.claims, self.key, algorithm="RS256", headers={"kid": "key-1"}
        )
        segments = token.split(".")
        for index in range(3):
            for suffix in ("=", "!", "\n"):
                parts = segments.copy()
                parts[index] += suffix
                with self.subTest(index=index, suffix=suffix):
                    self.reject_token(".".join(parts))
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        signature = segments[2]
        self.assertEqual(len(signature) % 4, 2)
        last = alphabet.index(signature[-1])
        altered = signature[:-1] + alphabet[last + 1]
        self.assertEqual(
            base64.urlsafe_b64decode(signature + "=="),
            base64.urlsafe_b64decode(altered + "=="),
        )
        self.reject_token(".".join(segments[:2] + [altered]))

    def test_invalid_header_algorithms_kids_and_extensions(self):
        payload = json.dumps(self.claims).encode()
        for header in (
            b'{"alg":"none","kid":"key-1"}',
            b'{"alg":"HS256","kid":"key-1"}',
            b'{"alg":"RS256"}',
            b'{"alg":"RS256","kid":""}',
            b'{"alg":"RS256","kid":123}',
            b'{"alg":"RS256","kid":"unknown"}',
            b'{"alg":"RS256","kid":"key-1","x5u":"https://example.invalid"}',
            b'{"alg":"RS256","kid":"key-1","jku":"https://example.invalid"}',
            b'{"alg":"RS256","kid":"key-1","crit":["x"]}',
        ):
            with self.subTest(header=header):
                self.reject_token(self.signed_raw(header, payload))

    def test_jwk_selection_and_metadata(self):
        wrong = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        wrong_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(wrong.public_key()))
        wrong_jwk.update(kid="key-1", alg="RS256", use="sig")
        for keys in (
            [wrong_jwk],
            [self.jwk, wrong_jwk],
            [{**self.jwk, "kty": "EC"}],
            [{**self.jwk, "alg": "RS512"}],
            [{**self.jwk, "key_ops": ["sign"]}],
            [{**self.jwk, "d": "private-material-not-permitted"}],
            [{**self.jwk, "n": "!"}],
            [{**self.jwk, "kid": "other"}],
            [self.jwk] * (oidc.MAX_KEYS + 1),
        ):
            with self.subTest(keys=keys), self.assertRaises(ValueError):
                self.verify(keys=keys)
        self.verify(keys=[{**wrong_jwk, "kid": "other"}, self.jwk])

    def test_explicit_identity_mismatches(self):
        for name, value in (
            ("iss", "https://invalid.example"),
            ("aud", "wrong"),
            ("aud", ["relay-test"]),
            ("sub", "other"),
            ("repository", "../repo"),
            ("repository_id", "124"),
            ("ref", "refs/heads/other"),
            ("event_name", "push"),
            ("workflow_ref", "other"),
            ("workflow_sha", "c" * 40),
            ("sha", "c" * 40),
            ("run_id", "457"),
            ("run_attempt", "3"),
            ("jti", ""),
            ("jti", "x" * 257),
        ):
            with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                self.verify(claims={**self.claims, name: value})

    def test_missing_claims_fail_closed(self):
        for name in self.claims:
            claims = self.claims.copy()
            del claims[name]
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.verify(claims=claims)

    def test_claims_reject_json_types_other_than_expected(self):
        for name in self.claims:
            values = [None, [], {}, True, 1.5]
            if name not in ("iat", "nbf", "exp"):
                values.append(1)
            else:
                values.append("1")
            for value in values:
                with (
                    self.subTest(name=name, value=value),
                    self.assertRaises(ValueError),
                ):
                    self.verify(claims={**self.claims, name: value})

    def test_time_boundaries_and_types(self):
        now = int(time.time())
        for name, value in (
            ("iat", now + 120),
            ("nbf", now + 120),
            ("exp", now - 1),
            ("iat", now - 1000),
            ("iat", True),
            ("nbf", "1"),
            ("exp", 1.5),
            ("exp", 2**80),
            ("exp", []),
            ("nbf", {}),
        ):
            with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                self.verify(claims={**self.claims, name: value})

    def test_policy_and_producer_cannot_authorize_pathlike_identity(self):
        for repo in ("../repo", "owner/..", "/repo", "owner/repo/extra"):
            with self.subTest(repo=repo), self.assertRaises(ValueError):
                oidc.verify_identity(
                    "not.a.token",
                    json.dumps({"keys": [self.jwk]}).encode(),
                    replace(self.policy, repository=repo),
                    {**self.producer, "repository": repo},
                )
        for name, value in (
            ("repository_id", 124),
            ("repository_id", True),
            ("run_id", True),
            ("run_id", 0),
            ("attempt", 2**63),
            ("commit", "x" * 40),
            ("workflow", "../workflow.yml"),
        ):
            with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                self.verify(producer={**self.producer, name: value})

    def test_token_size_bounds(self):
        for token in ("", "x" * (oidc.MAX_TOKEN + 1), "a.b", "a.b.c.d", "á.b.c"):
            with self.subTest(token=token[:20]):
                self.reject_token(token)

    def test_small_rsa_key_rejected(self):
        weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        weak_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(weak.public_key()))
        weak_jwk.update(kid="key-1", alg="RS256", use="sig")
        token = jwt.encode(
            self.claims, weak, algorithm="RS256", headers={"kid": "key-1"}
        )
        self.reject_token(token, keys=[weak_jwk])

    def test_token_signature_must_not_be_missing_or_corrupt(self):
        token = jwt.encode(
            self.claims, self.key, algorithm="RS256", headers={"kid": "key-1"}
        )
        header, payload, signature = token.split(".")
        for invalid in ("", signature[:-2], "!" + signature[1:]):
            with self.subTest(signature=invalid[:10]):
                self.reject_token(f"{header}.{payload}.{invalid}")

    def test_jwks_must_be_strict_bounded_json(self):
        token = jwt.encode(
            self.claims, self.key, algorithm="RS256", headers={"kid": "key-1"}
        )
        jwk = json.dumps(self.jwk).encode()
        for raw in (
            b'{"keys":[],"keys":[' + jwk + b"]}",
            b'{"keys":[' + jwk[:-1] + b', "kid":"key-1"}]}',
            b'{"keys": [NaN]}',
            b" " * 65537,
            b'{"keys":[' + jwk + b"]}\xff",
        ):
            with self.subTest(raw=raw[:60]), self.assertRaises(ValueError):
                oidc.verify_identity(token, raw, self.policy, self.producer)


if __name__ == "__main__":
    unittest.main()
