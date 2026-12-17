"""Offline consistency checks for untrusted hardware relay claims.

These checks authenticate nothing and inspect no archive or RPM bytes. A valid
shape does not establish producer provenance, target authorization, kernel-devel
identity, or archive integrity. The version-1 target digest is the bare SHA-256
of its sorted, compact ASCII JSON without a trailing newline. A schema-1
candidate manifest uses the assembler's sorted compact JSON with one newline.
"""

import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import NamedTuple

policy_path = Path(__file__).resolve().with_name("testing_feature_policy.py")
policy = sys.modules.get("testing_feature_policy")
if policy is not None:
    loaded_path = getattr(policy, "__file__", None)
    if type(loaded_path) is not str or Path(loaded_path).resolve() != policy_path:
        raise ImportError("feature policy is not the adjacent module")
else:
    spec = importlib.util.spec_from_file_location("testing_feature_policy", policy_path)
    policy = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = policy
    try:
        spec.loader.exec_module(policy)
    except BaseException:
        del sys.modules[spec.name]
        raise

MAX_DOCUMENT_BYTES = 16 * 1024
MAX_FILE_BYTES = 384 << 20
MAX_ARCHIVE_BYTES = 512 << 20
MAX_GITHUB_ID = 2**63 - 1
TAR_RECORD_BYTES = 10240
FILES = policy.NVIDIA_FILES
TARGET = {
    "version": r"(?:[0-9]+\.[0-9]{8}\.[0-9]+|45\.[0-9a-f]{12})",
    "manifest": r"sha256:[0-9a-f]{64}",
    "architecture": r"x86_64",
    "kernel": r"[A-Za-z0-9][A-Za-z0-9._+-]*",
    "kernel_devel_sha256": r"[0-9a-f]{64}",
}
PRODUCER = {
    "repository": r"[\w.-]+/[\w.-]+",
    "commit": r"[0-9a-f]{40}",
    "workflow": r"\.github/workflows/[\w.-]+\.ya?ml",
    "run_id": None,
    "attempt": None,
}
DIGEST = r"[0-9a-f]{64}"


class ValidatedTargetShape(NamedTuple):
    canonical_json: bytes
    sha256: str


class ValidatedRecordShape(NamedTuple):
    canonical_json: bytes
    object_key: str


def _require(condition):
    if not condition:
        raise ValueError("invalid untrusted hardware relay document")


def _unique(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result)
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError("invalid JSON constant")


def _parse(raw, *, newline=False):
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_DOCUMENT_BYTES)
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique,
            parse_constant=_reject_constant,
        )
        canonical = json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
    except (UnicodeError, ValueError, TypeError, RecursionError) as error:
        raise ValueError("invalid untrusted hardware relay document") from error
    _require(raw == canonical + (b"\n" if newline else b""))
    return value


def _fields(value, names):
    _require(type(value) is dict and value.keys() == set(names))


def _digest(value):
    _require(type(value) is str and re.fullmatch(DIGEST, value, re.ASCII) is not None)


def _positive(value, maximum):
    _require(type(value) is int and 0 < value <= maximum)


def _identity(value, fields):
    _fields(value, fields)
    for name, pattern in fields.items():
        if pattern is None:
            _positive(value[name], MAX_GITHUB_ID)
        else:
            _require(
                type(value[name]) is str
                and re.fullmatch(pattern, value[name], re.ASCII) is not None
            )


def _hash(raw):
    return hashlib.sha256(raw).hexdigest()


def validate_untrusted_target(raw):
    value = _parse(raw)
    _identity(value, TARGET)
    return ValidatedTargetShape(raw, _hash(raw))


def validate_untrusted_record(raw, target):
    _require(type(target) is ValidatedTargetShape)
    _require(target == validate_untrusted_target(target.canonical_json))
    value = _parse(raw)
    _fields(
        value,
        (
            "schema",
            "target_sha256",
            "repository_id",
            "producer",
            "archive_size",
            "archive_sha256",
            "manifest_sha256",
        ),
    )
    _require(type(value["schema"]) is int and value["schema"] == 1)
    _digest(value["target_sha256"])
    _require(value["target_sha256"] == target.sha256)
    _positive(value["repository_id"], MAX_GITHUB_ID)
    _identity(value["producer"], PRODUCER)
    _positive(value["archive_size"], MAX_ARCHIVE_BYTES)
    _require(value["archive_size"] % TAR_RECORD_BYTES == 0)
    _digest(value["archive_sha256"])
    _digest(value["manifest_sha256"])
    producer = value["producer"]
    key = (
        f"candidates/{value['repository_id']}/{producer['run_id']}/"
        f"{producer['attempt']}/candidate.tar"
    )
    return ValidatedRecordShape(raw, key)


def validate_untrusted_manifest(raw, target, record, *, feature_id="nvidia-driver"):
    _require(type(record) is ValidatedRecordShape)
    _require(record == validate_untrusted_record(record.canonical_json, target))
    record_value = _parse(record.canonical_json)
    value = validate_manifest_contents(raw, feature_id=feature_id)
    _require(_hash(raw) == record_value["manifest_sha256"])
    _require(value["producer"] == record_value["producer"])
    _require(value["target"] == _parse(target.canonical_json))
    return value


def validate_manifest_contents(raw, *, feature_id):
    feature = policy.producer_for(feature_id)
    value = _parse(raw, newline=True)
    fields = ("schema", "producer", "target", "files")
    if feature.manifest_schema == 2:
        fields += ("feature_id",)
    _fields(value, fields)
    _require(
        type(value["schema"]) is int
        and value["schema"] == feature.manifest_schema
        and feature.manifest_schema in (1, 2)
    )
    if feature.manifest_schema == 2:
        _require(value["feature_id"] == feature_id)
    else:
        _require(feature_id == "nvidia-driver")
    _identity(value["producer"], PRODUCER)
    _identity(value["target"], TARGET)
    files = value["files"]
    _require(bool(feature.archive_files))
    _fields(files, feature.archive_files)
    for claim in files.values():
        _fields(claim, ("size", "sha256"))
        _positive(claim["size"], MAX_FILE_BYTES)
        _digest(claim["sha256"])
    return value
