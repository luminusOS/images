"""Experimental offline identity verification; this does not authenticate artifacts."""

import base64
import fcntl
import hashlib
import json
import math
import os
import re
import secrets
import stat
import time
from dataclasses import dataclass
from typing import Any

import hardware_relay_archive
import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

ISSUER = "https://token.actions.githubusercontent.com"
MAX_TOKEN = 16384
MAX_KEYS = 32
MAX_ID = 2**63 - 1
NAME = r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}"
SHA = r"[0-9a-f]{40}"


@dataclass(frozen=True)
class Policy:
    audience: str
    subject: str
    repository: str
    repository_id: int
    ref: str
    event: str
    workflow: str
    workflow_sha: str


@dataclass(frozen=True)
class Identity:
    jti: str
    expires_at: int


@dataclass(frozen=True)
class AuthenticatedArchiveBinding:
    archive_sha256: str
    repository: str
    workflow_ref: str
    ref: str
    sha: str
    run_id: str
    run_attempt: str
    source: str


class ReplayStore:
    def __init__(self, directory):
        self.directory = directory

    def consume(self, identity):
        _require(type(identity) is Identity and _text(identity.jti, 256))
        _require(type(identity.expires_at) is int)
        directory = os.open(
            self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )
        try:
            info = os.fstat(directory)
            _require(
                info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700
            )
            lock = os.open(
                ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=directory
            )
            try:
                fcntl.flock(lock, fcntl.LOCK_EX)
                now = int(time.time())
                _require(identity.expires_at > now)
                for name in os.listdir(directory):
                    if name == ".lock":
                        continue
                    if name.startswith(".tmp."):
                        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
                        _require(stat.S_ISREG(info.st_mode))
                        os.unlink(name, dir_fd=directory)
                        continue
                    _require(bool(re.fullmatch(r"[0-9a-f]{64}", name)))
                    entry = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
                    try:
                        metadata = os.fstat(entry)
                        _require(
                            stat.S_ISREG(metadata.st_mode) and metadata.st_size <= 64
                        )
                        data = os.read(entry, 65)
                        value = _json_object(data)
                        _require(set(value) == {"exp"})
                        _require(
                            type(value["exp"]) is int and 0 < value["exp"] <= MAX_ID
                        )
                    finally:
                        os.close(entry)
                    if value["exp"] <= now:
                        os.unlink(name, dir_fd=directory)
                name = hashlib.sha256(identity.jti.encode("ascii")).hexdigest()
                temporary = f".tmp.{os.getpid()}.{secrets.token_hex(16)}"
                entry = os.open(
                    temporary,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600,
                    dir_fd=directory,
                )
                try:
                    encoded_expiry = json.dumps({"exp": identity.expires_at}).encode(
                        "ascii"
                    )
                    _require(os.write(entry, encoded_expiry) == len(encoded_expiry))
                    os.fsync(entry)
                    try:
                        os.link(
                            temporary, name, src_dir_fd=directory, dst_dir_fd=directory
                        )
                    except FileExistsError as error:
                        raise ValueError("invalid OIDC identity") from error
                    os.unlink(temporary, dir_fd=directory)
                    os.fsync(directory)
                finally:
                    os.close(entry)
                    try:
                        os.unlink(temporary, dir_fd=directory)
                    except FileNotFoundError:
                        pass
            finally:
                os.close(lock)
        finally:
            os.close(directory)


def _require(condition: bool) -> None:
    if not condition:
        raise ValueError("invalid OIDC identity")


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        _require(key not in result)
        result[key] = value
    return result


def _json_object(raw: bytes) -> dict[str, Any]:
    try:
        parsed = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()),
        )
        pending = [parsed]
        while pending:
            value = pending.pop()
            if type(value) is dict:
                pending.extend(value.keys())
                pending.extend(value.values())
            elif type(value) is list:
                pending.extend(value)
            elif type(value) is str:
                value.encode("utf-8")
            elif type(value) is float:
                _require(math.isfinite(value))
    except (ValueError, UnicodeError, RecursionError) as error:
        raise ValueError("invalid OIDC identity") from error
    _require(type(parsed) is dict)
    return parsed


def _segment(value: str) -> dict[str, Any]:
    _require(bool(re.fullmatch(r"[A-Za-z0-9_-]+", value)))
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        _require(base64.urlsafe_b64encode(raw).decode().rstrip("=") == value)
    except ValueError as error:
        raise ValueError("invalid OIDC identity") from error
    return _json_object(raw)


def _text(value: Any, maximum: int = 1024) -> bool:
    return type(value) is str and 0 < len(value) <= maximum and value.isascii()


def _certificate_metadata(key: dict[str, Any]) -> None:
    if "x5c" in key:
        chain = key["x5c"]
        _require(type(chain) is list and 0 < len(chain) <= 8)
        for certificate in chain:
            _require(_text(certificate, 65536))
            try:
                decoded = base64.b64decode(certificate, validate=True)
                _require(bool(decoded))
                _require(base64.b64encode(decoded).decode("ascii") == certificate)
            except ValueError as error:
                raise ValueError("invalid OIDC identity") from error
    for name, size in (("x5t", 20), ("x5t#S256", 32)):
        if name in key:
            value = key[name]
            _require(_text(value, 43))
            _require(bool(re.fullmatch(r"[A-Za-z0-9_-]+", value)))
            try:
                decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
                _require(len(decoded) == size)
                _require(
                    base64.urlsafe_b64encode(decoded).decode().rstrip("=") == value
                )
            except ValueError as error:
                raise ValueError("invalid OIDC identity") from error


def _policy(policy: Policy) -> None:
    _require(type(policy) is Policy)
    _require(
        all(
            _text(v)
            for v in (
                policy.audience,
                policy.subject,
                policy.repository,
                policy.ref,
                policy.event,
                policy.workflow,
                policy.workflow_sha,
            )
        )
    )
    _require(bool(re.fullmatch(f"{NAME}/{NAME}", policy.repository)))
    _require(all(x not in {".", ".."} for x in policy.repository.split("/")))
    _require(type(policy.repository_id) is int and 0 < policy.repository_id <= MAX_ID)
    _require(
        bool(
            re.fullmatch(
                r"\.github/workflows/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}\.ya?ml",
                policy.workflow,
            )
        )
    )
    _require(bool(re.fullmatch(SHA, policy.workflow_sha)))


def verify_identity(
    token: str, jwks: bytes, policy: Policy, producer: dict[str, Any]
) -> Identity:
    """Verify an identity against independently provisioned policy and public keys."""
    _policy(policy)
    _require(type(token) is str and token.isascii() and 0 < len(token) <= MAX_TOKEN)
    segments = token.split(".")
    _require(len(segments) == 3)
    header, claims = _segment(segments[0]), _segment(segments[1])
    _require(
        set(header) <= {"alg", "kid", "typ", "x5t"} and header.get("alg") == "RS256"
    )
    _require(header.get("typ", "JWT") == "JWT" and _text(header.get("kid"), 128))
    if "x5t" in header:
        thumbprint = header["x5t"]
        _require(type(thumbprint) is str)
        _require(bool(re.fullmatch(r"[A-Za-z0-9_-]+", thumbprint)))
        try:
            decoded = base64.urlsafe_b64decode(
                thumbprint + "=" * (-len(thumbprint) % 4)
            )
            _require(
                base64.urlsafe_b64encode(decoded).decode().rstrip("=") == thumbprint
            )
        except ValueError as error:
            raise ValueError("invalid OIDC identity") from error
    _require(type(jwks) is bytes and 0 < len(jwks) <= 65536)
    document = _json_object(jwks)
    _require(set(document) == {"keys"})
    keys = document["keys"]
    _require(type(keys) is list and 0 < len(keys) <= MAX_KEYS)
    _require(all(type(k) is dict for k in keys))
    matching = [k for k in keys if k.get("kid") == header["kid"]]
    _require(len(matching) == 1)
    key = matching[0]
    metadata_names = {"x5c", "x5t", "x5t#S256"}
    _require(
        set(key) <= {"kty", "kid", "alg", "use", "key_ops", "n", "e"} | metadata_names
    )
    _require(key.get("kty") == "RSA" and key.get("alg") in (None, "RS256"))
    _require(key.get("use") in (None, "sig"))
    _require(key.get("key_ops") in (None, ["verify"]))
    _require(_text(key.get("n"), 1024) and _text(key.get("e"), 16))
    _certificate_metadata(key)
    verification_key = {
        name: value for name, value in key.items() if name not in metadata_names
    }
    try:
        public = jwt.PyJWK.from_dict(verification_key, algorithm="RS256").key
        _require(isinstance(public, RSAPublicKey) and 2048 <= public.key_size <= 4096)
        verified = jwt.decode(
            token,
            public,
            algorithms=["RS256"],
            audience=policy.audience,
            issuer=ISSUER,
            options={"require": ["iss", "aud", "exp", "iat", "nbf", "jti"]},
        )
    except (jwt.PyJWTError, ValueError, TypeError, OverflowError) as error:
        raise ValueError("invalid OIDC identity") from error
    _require(verified == claims)
    _require(
        type(producer) is dict
        and set(producer)
        == {"repository", "commit", "workflow", "run_id", "attempt", "repository_id"}
    )
    _require(producer["repository"] == policy.repository)
    _require(producer["workflow"] == policy.workflow)
    _require(
        type(producer["repository_id"]) is int
        and producer["repository_id"] == policy.repository_id
    )
    _require(
        type(producer["commit"]) is str and bool(re.fullmatch(SHA, producer["commit"]))
    )
    for name in ("run_id", "attempt"):
        _require(type(producer[name]) is int and 0 < producer[name] <= MAX_ID)
    expected = {
        "iss": ISSUER,
        "aud": policy.audience,
        "sub": policy.subject,
        "repository": policy.repository,
        "repository_id": str(policy.repository_id),
        "ref": policy.ref,
        "event_name": policy.event,
        "workflow_ref": f"{policy.repository}/{policy.workflow}@{policy.ref}",
        "workflow_sha": policy.workflow_sha,
        "sha": producer["commit"],
        "run_id": str(producer["run_id"]),
        "run_attempt": str(producer["attempt"]),
    }
    _require(
        all(type(claims.get(k)) is str and claims[k] == v for k, v in expected.items())
    )
    if "job_workflow_ref" in claims or "job_workflow_sha" in claims:
        for name, expected_name in (
            ("job_workflow_ref", "workflow_ref"),
            ("job_workflow_sha", "sha"),
        ):
            _require(_text(claims.get(name)) and claims[name] == claims[expected_name])
    _require(_text(claims.get("jti"), 256))
    for name in ("iat", "nbf", "exp"):
        _require(type(claims.get(name)) is int and 0 < claims[name] <= MAX_ID)
    now = int(time.time())
    _require(claims["iat"] <= now and claims["nbf"] <= now < claims["exp"])
    _require(claims["iat"] <= claims["exp"] and claims["nbf"] <= claims["exp"])
    _require(claims["exp"] - claims["iat"] <= 600)
    return Identity(claims["jti"], claims["exp"])


def verify_admission(token, jwks, policy, producer, archive, binding, replay_store):
    """Match a verified OIDC identity to independently authenticated evidence."""
    _require(type(archive) is hardware_relay_archive.PrivateArchive)
    _require(producer == archive.producer)
    archive_sha256 = archive.sha256
    _require(type(archive_sha256) is str)
    _require(bool(re.fullmatch(r"[0-9a-f]{64}", archive_sha256)))
    _require(type(binding) is AuthenticatedArchiveBinding)
    _require(binding.source in ("authenticated_tls", "attestation"))
    _require(binding.archive_sha256 == archive_sha256)
    identity = verify_identity(token, jwks, policy, producer)
    claims = _segment(token.split(".")[1])
    for name in ("repository", "workflow_ref", "ref", "sha", "run_id", "run_attempt"):
        value = getattr(binding, name)
        _require(type(value) is str and value == claims[name])
    replay_store.consume(identity)
    return identity
