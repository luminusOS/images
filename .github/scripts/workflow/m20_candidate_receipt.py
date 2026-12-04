"""Validate candidate metadata against independently trusted expectations.

A receipt is not an attestation and does not authenticate its producer. Callers
must establish provenance separately and derive their expectations independently.
This module does not verify an RPM or return bytes safe for consumption.
"""

import json
import re

_MAX_BYTES = 1024 * 1024
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_COMPONENT = re.compile(r"[A-Za-z0-9_+~.]+\Z")


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _keys(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError("invalid receipt fields")


def _match(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _nevra(value, name):
    _keys(value, ("name", "epoch", "version", "release", "arch"))
    if (
        value["name"] != name
        or not _match(value["epoch"], r"0|[1-9][0-9]*")
        or any(not _match(value[k], _COMPONENT) for k in ("version", "release", "arch"))
    ):
        raise ValueError("invalid kernel NEVRA")


def _validate(value):
    _keys(
        value,
        (
            "schema",
            "execution",
            "platform",
            "manifest_digest",
            "kernel",
            "kernel_devel",
        ),
    )
    if type(value["schema"]) is not int or value["schema"] != 1:
        raise ValueError("unsupported receipt schema")
    execution = value["execution"]
    _keys(
        execution,
        ("repository_id", "repository", "workflow", "revision", "run", "attempt"),
    )
    if (
        not _match(execution["repository_id"], r"[1-9][0-9]*")
        or not _match(
            execution["repository"],
            r"[A-Za-z0-9_-][A-Za-z0-9_.-]*/[A-Za-z0-9_-][A-Za-z0-9_.-]*",
        )
        or not _match(
            execution["workflow"],
            r"\.github/workflows/[A-Za-z0-9_-][A-Za-z0-9_.-]*\.ya?ml",
        )
        or not _match(execution["revision"], r"[0-9a-f]{40}")
        or any(not _match(execution[k], r"[1-9][0-9]*") for k in ("run", "attempt"))
        or value["platform"] not in ("linux/amd64", "linux/arm64")
        or not _match(value["manifest_digest"], r"sha256:[0-9a-f]{64}")
    ):
        raise ValueError("invalid execution or platform identity")
    kernel = value["kernel"]
    devel = value["kernel_devel"]
    _keys(kernel, ("release", "core"))
    _keys(devel, ("nevra", "sha256", "gpg_fingerprint"))
    _nevra(kernel["core"], "kernel-core")
    _nevra(devel["nevra"], "kernel-devel")
    core, dev = kernel["core"], devel["nevra"]
    expected_arch = {"linux/amd64": "x86_64", "linux/arm64": "aarch64"}[
        value["platform"]
    ]
    if (
        any(core[k] != dev[k] for k in ("epoch", "version", "release", "arch"))
        or core["arch"] != expected_arch
        or kernel["release"] != f"{core['version']}-{core['release']}.{core['arch']}"
        or not _match(devel["sha256"], _HEX)
        or not _match(devel["gpg_fingerprint"], r"[0-9A-F]{40}|[0-9A-F]{64}")
    ):
        raise ValueError("kernel identity mismatch")


def require_receipt(raw, *, expected):
    """Parse and match a receipt; expected must come from trusted evidence."""
    if not isinstance(raw, bytes) or not 0 < len(raw) <= _MAX_BYTES:
        raise ValueError("invalid receipt size")
    try:
        value = json.loads(
            raw,
            object_pairs_hook=_object,
            parse_constant=lambda _: (_ for _ in ()).throw(
                ValueError("invalid constant")
            ),
        )
        _validate(value)
        _validate(expected)
        if value != expected:
            raise ValueError("receipt does not match trusted expectations")
        return value
    except (KeyError, TypeError, UnicodeError, RecursionError) as exc:
        raise ValueError("invalid receipt") from exc
