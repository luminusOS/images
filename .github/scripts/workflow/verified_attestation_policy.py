"""Policy checks only for JSON obtained directly from a trusted verifier.

This module does not verify signatures or obtain attestations. Before using it,
the caller must successfully verify the artifact with gh and all required
identity and source flags, bind the result to an immutable artifact snapshot,
and consume that same snapshot. That precondition is not implemented here.
Neither this module nor a certificate establishes that the workflow built the
artifact, and this module does not authorize a product release.
"""

import json
import re

_MAX_RESULT_BYTES = 4 * 1024 * 1024
_INVOCATION = re.compile(
    r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"
    r"/actions/runs/[1-9][0-9]*/attempts/[1-9][0-9]*\Z"
)
_WORKFLOW = re.compile(
    r"https://github\.com/(?P<owner>[A-Za-z0-9_.-]+)/"
    r"(?P<repo>[A-Za-z0-9_.-]+)/\.github/workflows/"
    r"[A-Za-z0-9_.-]+\.ya?ml@(?P<ref>[A-Za-z0-9._/-]+)\Z"
)


def _valid_workflow_uri(value):
    match = _WORKFLOW.fullmatch(value)
    if match is None or any(match[name] in {".", ".."} for name in ("owner", "repo")):
        return False
    ref = match["ref"]
    if re.fullmatch(r"[0-9a-f]{40}", ref):
        return True
    components = ref.split("/")
    return (
        len(components) >= 2
        and components[0] == "refs"
        and ".." not in ref
        and not ref.endswith(".")
        and all(
            part and not part.startswith(".") and not part.endswith(".lock")
            for part in components
        )
    )


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError("invalid JSON constant")


def require_verified_attestation(
    raw,
    *,
    repository_id,
    workflow_uri,
    invocation_uri,
    subject_name,
    subject_sha256,
):
    """Apply extra policy to exactly one result from a trusted verifier.

    All expectations are independently trusted inputs. Passing unverified or
    caller-supplied JSON makes this check meaningless.
    """
    if (
        not isinstance(raw, bytes)
        or not 0 < len(raw) <= _MAX_RESULT_BYTES
        or not isinstance(repository_id, str)
        or re.fullmatch(r"[1-9][0-9]*", repository_id) is None
        or not isinstance(workflow_uri, str)
        or not _valid_workflow_uri(workflow_uri)
        or not isinstance(invocation_uri, str)
        or _INVOCATION.fullmatch(invocation_uri) is None
        or not isinstance(subject_name, str)
        or not subject_name
        or not isinstance(subject_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", subject_sha256) is None
    ):
        raise ValueError("invalid verification input")

    try:
        results = json.loads(
            raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant
        )
        if not isinstance(results, list) or len(results) != 1:
            raise ValueError("expected exactly one verified attestation")
        verification = results[0]["verificationResult"]
        certificate = verification["signature"]["certificate"]
        statement = verification["statement"]
        if (
            certificate["issuer"] != "https://token.actions.githubusercontent.com"
            or certificate["sourceRepositoryIdentifier"] != repository_id
            or certificate["runInvocationURI"] != invocation_uri
            or certificate["buildSignerURI"] != workflow_uri
            or statement["_type"] != "https://in-toto.io/Statement/v1"
            or statement["predicateType"] != "https://slsa.dev/provenance/v1"
            or statement["subject"]
            != [{"name": subject_name, "digest": {"sha256": subject_sha256}}]
        ):
            raise ValueError("verified attestation does not satisfy policy")
    except (KeyError, TypeError, IndexError, RecursionError, UnicodeError) as exc:
        raise ValueError("invalid verified attestation result") from exc
