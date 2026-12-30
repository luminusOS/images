import argparse
import hashlib
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath
from urllib.parse import parse_qs, unquote, urlsplit, urlunsplit

GRYPE_DB_MAX_AGE = timedelta(hours=120)

_local_spec = importlib.util.spec_from_file_location(
    "local_oci_scan", Path(__file__).with_name("local_oci_scan.py")
)
local_oci_scan = importlib.util.module_from_spec(_local_spec)
_local_spec.loader.exec_module(local_oci_scan)


class SupplyChainError(ValueError):
    pass


def authorize_bypass() -> bool:
    requested = os.environ.get("SECURITY_FINDINGS_BYPASS", "false")
    if requested == "false":
        return False
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    if (
        requested != "true"
        or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository)
        or os.environ.get("GITHUB_WORKFLOW_REF")
        != f"{repository}/.github/workflows/auto-testing.yml@refs/heads/main"
        or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
        or os.environ.get("GITHUB_REF") != "refs/heads/main"
        or os.environ.get("BYPASS_CHANNEL") != "testing"
        or any(
            os.environ.get(f"BYPASS_{field}")
            for field in (
                "CANDIDATE",
                "VALIDATION",
                "TESTING",
                "TESTING_VALIDATION",
                "VERSION",
            )
        )
        or not os.environ.get("GITHUB_ACTOR")
        or not re.fullmatch(r"[1-9][0-9]*", os.environ.get("GITHUB_RUN_ID", ""))
    ):
        raise SupplyChainError(
            "security findings bypass requires a fresh manual Auto Testing run on main"
        )
    return True


def _run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            argv, check=True, capture_output=True, text=True, **kwargs
        )
    except (OSError, subprocess.CalledProcessError) as error:
        raise SupplyChainError(f"command failed: {argv[0]}") from error
    return result


def _digest_image(image: str) -> str:
    match = re.fullmatch(r".+@sha256:([0-9a-f]{64})", image)
    if not match:
        raise SupplyChainError("image must be pinned to a sha256 digest")
    return match.group(1)


def _version(tool: str, expected: str) -> str:
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", expected):
        raise SupplyChainError(f"invalid expected {tool} version")
    result = _run([tool, "version"])
    reported = result.stdout.strip() or result.stderr.strip()
    match = re.search(
        r"(?m)^Version:\s*(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)\s*$", reported
    )
    if not match or match.group(1) != expected:
        raise SupplyChainError(f"unexpected {tool} version")
    return reported


def _json_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise SupplyChainError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _invalid_constant(value):
    raise SupplyChainError(f"invalid JSON constant: {value}")


def _decode_json(raw, label):
    try:
        return json.loads(
            raw, object_pairs_hook=_json_pairs, parse_constant=_invalid_constant
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise SupplyChainError(f"invalid JSON: {label}") from error


def _load_json(path: Path) -> object:
    try:
        return _decode_json(path.read_text(encoding="utf-8"), path.name)
    except (OSError, UnicodeError) as error:
        raise SupplyChainError(f"invalid JSON output: {path.name}") from error


def _require(condition, message):
    if not condition:
        raise SupplyChainError(message)


def _matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


EXACT_NAME = r"[A-Za-z0-9][A-Za-z0-9._+:/@-]*"
SHA256 = r"[0-9a-f]{64}"
ADVISORY = (
    r"(?:CVE-[0-9]{4}-[0-9]{4,}|"
    r"GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-"
    r"[23456789cfghjmpqrvwx]{4}|GO-[0-9]{4}-[0-9]{4,})"
)
SCOPE_FIELDS = ("edition", "component_scope", "channel", "fedora")
EXCEPTION_FIELDS = {
    "advisory",
    "package",
    "package_version",
    *SCOPE_FIELDS,
    "owner",
    "reason",
    "classification",
    "component_type",
    "evidence",
    "issued_at",
    "expires_at",
}


def _safe_bytes(path, limit=1024 * 1024):
    path = Path(path)
    _require(".." not in path.parts, "unsafe policy/evidence path")
    absolute = Path(os.path.abspath(path))
    directory = None
    try:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        directory = os.open(absolute.anchor, flags)
        for part in absolute.parts[1:-1]:
            child = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        descriptor = os.open(
            absolute.name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory,
        )
        with os.fdopen(descriptor, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            _require(
                stat.S_ISREG(metadata.st_mode) and 0 < metadata.st_size <= limit,
                "policy/evidence must be a bounded nonempty regular file",
            )
            data = stream.read(limit + 1)
            _require(0 < len(data) <= limit, "policy/evidence size limit exceeded")
            return data
    except OSError as error:
        raise SupplyChainError(f"cannot safely read policy/evidence: {path}") from error
    finally:
        if directory is not None:
            os.close(directory)


def _clock(now):
    value = datetime.now(UTC) if now is None else now
    _require(
        isinstance(value, datetime) and value.utcoffset() == timedelta(0),
        "evaluation clock must be an aware UTC datetime",
    )
    return value


def _timestamp(value):
    match = (
        re.fullmatch(
            r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})"
            r"(?:\.([0-9]+))?Z",
            value,
        )
        if isinstance(value, str)
        else None
    )
    _require(match is not None, "exception timestamps must use RFC3339 UTC Z")
    try:
        whole = datetime.fromisoformat(match[1]).replace(tzinfo=UTC)
    except ValueError as error:
        raise SupplyChainError("invalid exception calendar timestamp") from error
    return whole, (match[2] or "").rstrip("0")


def report_expiry(root, channel, fedora, *, now=None):
    _require(
        channel in ("testing", "stable") and _matches(r"[1-9][0-9]*", fedora),
        "invalid release line",
    )
    current = _clock(now)
    today = _timestamp(current.isoformat().replace("+00:00", "Z"))
    deadline = (today[0] + timedelta(days=7), today[1])
    suffix = "-stable" if channel == "stable" else ""
    paths = [f"base-trust-risk{suffix}.json", f"flatpak-scan-risk{suffix}.json"]
    for scope in (
        "core-core_payload",
        "workstation-workstation_payload",
        "workstation-installer_live",
    ):
        paths.append(f"exceptions/{scope}-{channel}-{fedora}.json")
    for name in paths:
        document = _decode_json(_safe_bytes(root / name), name)
        _require(isinstance(document, dict), f"invalid policy: {name}")
        if name.startswith("exceptions/"):
            entries = document.get("exceptions")
            _require(
                isinstance(entries, list)
                and all(
                    isinstance(entry, dict)
                    and entry.get("channel") == channel
                    and entry.get("fedora") == fedora
                    for entry in entries
                ),
                f"unexpected policy scope: {name}",
            )
        else:
            if name.startswith("base-trust-risk"):
                _require(
                    document.get("fedora_version") == fedora,
                    f"unexpected Fedora line: {name}",
                )
            entries = [document]
        counts = Counter()
        for entry in entries:
            expires = entry.get("expires_at")
            counts[_timestamp(expires), expires] += 1
        for (instant, expires), count in sorted(counts.items()):
            status = "expires" if count == 1 else "expire"
            if instant <= today:
                status = "expired"
            path = f"shared/release/{name}"
            prefix = f"::warning file={path}::" if instant <= deadline else ""
            print(f"{prefix}{path}: {count} {status} at {expires}")


def _grype_db(scan, now):
    descriptor = scan.get("descriptor") if isinstance(scan, dict) else None
    db = descriptor.get("db") if isinstance(descriptor, dict) else None
    status = db.get("status") if isinstance(db, dict) else None
    _require(isinstance(status, dict), "missing Grype database status")
    schema = status.get("schemaVersion")
    _require(
        isinstance(schema, str) and re.fullmatch(r"v6\.[0-9]+\.[0-9]+", schema),
        "invalid Grype database schema",
    )
    _require(status.get("valid") is True, "invalid Grype database status")
    built = status.get("built")
    try:
        timestamp = _timestamp(built)
    except SupplyChainError as error:
        raise SupplyChainError("invalid Grype database built timestamp") from error
    clock = (_clock(now).replace(microsecond=0), f"{now.microsecond:06d}".rstrip("0"))
    _require(
        (clock[0] - GRYPE_DB_MAX_AGE, clock[1]) <= timestamp <= clock,
        "Grype database is stale or built in the future",
    )
    source = status.get("from")
    _require(isinstance(source, str), "invalid Grype database source")
    try:
        url = urlsplit(source)
        query = parse_qs(url.query, keep_blank_values=True)
        checksums = query.get("checksum", [])
        valid_url = (
            url.scheme == "https"
            and url.netloc == "grype.anchore.io"
            and not url.fragment
        )
    except ValueError as error:
        raise SupplyChainError("invalid Grype database source") from error
    _require(
        valid_url
        and set(query) == {"checksum"}
        and len(checksums) == 1
        and re.fullmatch(r"sha256:[0-9a-f]{64}", checksums[0]),
        "invalid Grype database source or checksum",
    )
    return {
        "schema_version": schema,
        "built": built,
        "archive_sha256": checksums[0][7:],
        "source": urlunsplit((url.scheme, url.netloc, url.path, "", "")),
    }


def _scope(context):
    _require(
        isinstance(context, dict) and set(context) == set(SCOPE_FIELDS),
        "v2 exceptions require independent edition/component/channel/Fedora context",
    )
    scopes = {
        "core": {"core_payload"},
        "workstation": {"workstation_payload", "installer_live"},
    }
    _require(
        isinstance(context["edition"], str)
        and context["edition"] in scopes
        and isinstance(context["component_scope"], str)
        and context["component_scope"] in scopes[context["edition"]]
        and context["channel"] in ("testing", "stable")
        and _matches(r"[1-9][0-9]*", context["fedora"]),
        "unknown or incompatible exception scope",
    )


def _scan_exclusion(path, context, now):
    raw = _safe_bytes(path)
    record = _decode_json(raw, "scan exclusion")
    fields = {
        "schema_version",
        "kind",
        "excluded_path",
        "editions",
        "component_scopes",
        "owner",
        "accepted_at",
        "expires_at",
        "reason",
        "follow_up",
    }
    _require(
        isinstance(record, dict) and set(record) == fields,
        "invalid scan exclusion fields",
    )
    _require(
        type(record["schema_version"]) is int and record["schema_version"] == 1,
        "invalid scan exclusion schema",
    )
    _require(
        record["kind"] == "flatpak-preinstall-scan-exclusion"
        and record["excluded_path"] == "/var/lib/flatpak",
        "invalid scan exclusion kind or path",
    )
    _require(
        record["editions"] == ["workstation"]
        and record["component_scopes"] == ["workstation_payload", "installer_live"],
        "invalid scan exclusion scope",
    )
    _require(
        context["edition"] == "workstation"
        and context["component_scope"] in record["component_scopes"],
        "scan exclusion does not cover context",
    )
    for key in ("owner", "reason", "follow_up"):
        _require(
            isinstance(record[key], str) and bool(record[key].strip()),
            "invalid scan exclusion metadata",
        )
    accepted = _timestamp(record["accepted_at"])
    expires = _timestamp(record["expires_at"])
    clock = (_clock(now), "")
    _require(
        accepted <= clock < expires
        and expires[0] - accepted[0] <= timedelta(days=30)
        and (
            expires[0] - accepted[0] < timedelta(days=30) or expires[1] <= accepted[1]
        ),
        "scan exclusion is not in force or exceeds 30 days",
    )
    return {
        "path": record["excluded_path"],
        "record_sha256": hashlib.sha256(raw).hexdigest(),
        "expires_at": record["expires_at"],
    }


def _exception_key(entry):
    return tuple(
        entry[name]
        for name in ("advisory", "package", "package_version", *SCOPE_FIELDS)
    )


def _binary_identity(entry):
    # Identity is the location the scanner reports. Two entries on one ostree
    # object would both match it, whatever /usr path each asserts.
    binary = entry.get("binary")
    if binary is None:
        return None
    return binary.get("ostree_object", binary["path"])


def _exception_hash(entry):
    raw = (
        json.dumps(entry, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False)
        + "\n"
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _exceptions(path, *, context=None, now=None, expected_sha256=None):
    """Only exact reviewed advisory records authorize matches, never scanner aliases."""
    clock = _clock(now)
    if path is None:
        return {}, None
    _scope(context)
    _require(_matches(SHA256, expected_sha256), "v2 policy requires expected SHA-256")
    data = _safe_bytes(path)
    digest = hashlib.sha256(data).hexdigest()
    _require(digest == expected_sha256, "exception policy SHA-256 mismatch")
    try:
        raw = _decode_json(data.decode("utf-8"), Path(path).name)
    except UnicodeError as error:
        raise SupplyChainError("policy must be UTF-8 JSON") from error
    _require(
        isinstance(raw, dict)
        and set(raw) == {"kind", "schema_version", "evidence_class", "exceptions"}
        and raw["kind"] == "policy"
        and type(raw["schema_version"]) is int
        and raw["schema_version"] == 2
        and raw["evidence_class"] == "runtime"
        and isinstance(raw["exceptions"], list),
        "legacy, synthetic or malformed exception policy; scoped runtime v2 required",
    )
    approved = {}
    evaluation = (clock.replace(microsecond=0), f"{clock.microsecond:06d}".rstrip("0"))
    for entry in raw["exceptions"]:
        _require(isinstance(entry, dict), "exception must be an object")
        embedded = entry.get("component_type") in ("embedded_go", "linux_kernel")
        _require(
            set(entry) == EXCEPTION_FIELDS | ({"binary"} if embedded else set()),
            "unknown or missing exception fields",
        )
        _require(
            entry["component_type"]
            in ("rpm", "embedded_go", "linux_kernel", "linux_kernel_any"),
            "unknown component type",
        )
        # The owner accepted these kernel advisories for every kernel the
        # channel ships, so a kernel update does not stop testing releases.
        # Scope, expiry and evidence still bind the entry.
        _require(
            entry["component_type"] != "linux_kernel_any"
            or entry["package"] == "linux-kernel"
            and entry["package_version"] == "any",
            "any-version kernel exception must name linux-kernel and any",
        )
        _require(_matches(ADVISORY, entry["advisory"]), "invalid exact advisory")
        for field in ("package", "package_version"):
            _require(
                _matches(EXACT_NAME, entry[field]) and entry[field] != "all",
                f"invalid exact {field}",
            )
        _scope({name: entry[name] for name in SCOPE_FIELDS})
        _require(
            all(entry[name] == context[name] for name in SCOPE_FIELDS),
            "out-of-scope exception policy",
        )
        _require(
            isinstance(entry["owner"], str) and entry["owner"].strip(),
            "exception requires owner",
        )
        _require(
            isinstance(entry["reason"], str) and len(entry["reason"].strip()) >= 10,
            "exception requires reviewed reason",
        )
        _require(
            entry["classification"] in ("accepted_risk", "proven_false_positive"),
            "unknown exception classification",
        )
        issued, expires = (
            _timestamp(entry["issued_at"]),
            _timestamp(entry["expires_at"]),
        )
        try:
            deadline = (issued[0] + timedelta(days=30), issued[1])
        except OverflowError as error:
            raise SupplyChainError("invalid exception deadline") from error
        _require(
            issued <= evaluation < expires <= deadline,
            "exception is not currently valid for at most 30 days",
        )
        if embedded:
            binary = entry["binary"]
            _require(
                isinstance(binary, dict)
                and set(binary)
                in (
                    {"path", "sha256", "rpm_nevra"},
                    {"path", "sha256", "rpm_nevra", "ostree_object"},
                ),
                "embedded Go requires owning binary identity",
            )
            binary_path = binary["path"]
            _require(
                (
                    entry["component_type"] == "embedded_go"
                    and _matches(
                        r"/(?:usr/)?(?:s?bin|libexec)/[A-Za-z0-9._/-]+", binary_path
                    )
                    or entry["component_type"] == "linux_kernel"
                    and entry["package"] == "linux-kernel"
                    and binary_path
                    == f"/usr/lib/modules/{entry['package_version']}/vmlinuz"
                    and binary["rpm_nevra"] == f"kernel-core-{entry['package_version']}"
                )
                and PurePosixPath(binary_path).as_posix() == binary_path
                and ".." not in PurePosixPath(binary_path).parts
                and _matches(SHA256, binary["sha256"])
                and _matches(EXACT_NAME, binary["rpm_nevra"])
                and binary["rpm_nevra"] != "all",
                "invalid owning binary identity",
            )
            _require(
                "ostree_object" not in binary
                or _matches(
                    r"/sysroot/ostree/repo/objects/[0-9a-f]{2}/[0-9a-f]{62}\.file",
                    binary["ostree_object"],
                ),
                "invalid ostree object path",
            )
        evidence = entry["evidence"]
        _require(isinstance(evidence, list) and evidence, "exception requires evidence")
        seen = set()
        for descriptor in evidence:
            _require(
                isinstance(descriptor, dict)
                and set(descriptor) == {"path", "sha256", "size_bytes"},
                "invalid exception evidence descriptor",
            )
            name = descriptor["path"]
            _require(
                _matches(
                    r"[A-Za-z0-9_-][A-Za-z0-9._-]*(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)*",
                    name,
                )
                and not any(part in (".", "..") for part in name.split("/"))
                and name not in seen
                and _matches(SHA256, descriptor["sha256"])
                and type(descriptor["size_bytes"]) is int
                and descriptor["size_bytes"] > 0,
                "unsafe, duplicate or malformed exception evidence",
            )
            seen.add(name)
            content = _safe_bytes(Path(path).parent / name, 8 * 1024 * 1024)
            _require(
                len(content) == descriptor["size_bytes"]
                and hashlib.sha256(content).hexdigest() == descriptor["sha256"],
                "exception evidence bytes mismatch",
            )
        same_finding = approved.setdefault(_exception_key(entry), [])
        _require(
            all(
                _binary_identity(other) != _binary_identity(entry)
                for other in same_finding
            ),
            "duplicate or conflicting exception",
        )
        same_finding.append(entry)
    return approved, digest


def _rpm_nevra(package):
    identities = set()
    for ref in package.get("externalRefs", []):
        if not isinstance(ref, dict) or ref.get("referenceType") != "purl":
            continue
        locator = ref.get("referenceLocator")
        match = (
            re.fullmatch(r"pkg:rpm/[^/]+/([^@?]+)@([^?]+)\?(.+)", locator)
            if isinstance(locator, str)
            else None
        )
        if not match:
            continue
        query = parse_qs(match[3], keep_blank_values=True)
        arch, epoch = query.get("arch", []), query.get("epoch", ["0"])
        if len(arch) != 1 or len(epoch) != 1 or not _matches(r"[0-9]+", epoch[0]):
            continue
        version = unquote(match[2])
        if epoch[0] != "0":
            version = epoch[0] + ":" + version
        if (
            unquote(match[1]) == package.get("name")
            and version == package.get("versionInfo")
            and _matches(EXACT_NAME, arch[0])
        ):
            identities.add(f"{package['name']}-{version}.{arch[0]}")
    return identities


def _location_matches(binary, item):
    if not isinstance(item, dict):
        return False
    if "ostree_object" not in binary:
        return item.get("accessPath", item.get("path")) == binary["path"]
    # Grype reports some ostree objects (the kernel) with the object as path and
    # the hardlinked /usr file as accessPath; that access path must be the
    # reviewed one.
    obj = binary["ostree_object"]
    return item.get("path", item.get("accessPath")) == obj and item.get(
        "accessPath", obj
    ) in (obj, binary["path"])


def _binary_matches(binary, artifact, sbom):
    observed_path = binary.get("ostree_object", binary["path"])
    locations = artifact.get("locations")
    if not isinstance(locations, list) or not locations:
        return False
    if any(not _location_matches(binary, item) for item in locations):
        return False
    files, relationships = sbom.get("files"), sbom.get("relationships")
    if "ostree_object" in binary:
        if not isinstance(files, list):
            return False
        matching = [
            file
            for file in files
            if isinstance(file, dict)
            and isinstance(file.get("fileName"), str)
            and "/" + file["fileName"].removeprefix("/") == observed_path
        ]
        if not matching:
            return False
        for file in matching:
            checksums = file.get("checksums")
            if not isinstance(checksums, list):
                return False
            if any(
                not isinstance(item.get("checksumValue"), str)
                for item in checksums
                if isinstance(item, dict) and item.get("algorithm") == "SHA256"
            ):
                return False
            hashes = {
                item.get("checksumValue")
                for item in checksums
                if isinstance(item, dict) and item.get("algorithm") == "SHA256"
            }
            if hashes != {binary["sha256"]}:
                return False
        return True
    if not isinstance(files, list) or not isinstance(relationships, list):
        return False
    packages = sbom.get("packages")
    if not isinstance(packages, list):
        return False
    packages_by_id = {}
    for package in packages:
        if not isinstance(package, dict):
            return False
        package_id = package.get("SPDXID")
        if not _matches(r"[A-Za-z0-9.-]+", package_id):
            return False
        if package_id in packages_by_id:
            return False
        packages_by_id[package_id] = package
    identities = set()
    for file in files:
        if not isinstance(file, dict) or not isinstance(file.get("fileName"), str):
            return False
        if "/" + file["fileName"].removeprefix("/") != binary["path"]:
            continue
        checksums = file.get("checksums", [])
        if not isinstance(checksums, list):
            return False
        hashes = {
            item.get("checksumValue")
            for item in checksums
            if isinstance(item, dict)
            and item.get("algorithm") == "SHA256"
            and _matches(SHA256, item.get("checksumValue"))
        }
        if len(hashes) != 1 or not isinstance(file.get("SPDXID"), str):
            return False
        owners = []
        for item in relationships:
            if (
                not isinstance(item, dict)
                or item.get("relationshipType") != "CONTAINS"
                or item.get("relatedSpdxElement") != file["SPDXID"]
            ):
                continue
            owner = item.get("spdxElementId")
            if not _matches(r"[A-Za-z0-9.-]+", owner):
                return False
            if owner not in packages_by_id:
                return False
            owners.append(owner)
        if not owners:
            return False
        for owner in owners:
            nevras = _rpm_nevra(packages_by_id[owner])
            if len(nevras) != 1:
                return False
            identities.add((binary["path"], next(iter(hashes)), next(iter(nevras))))
    return identities == {(binary["path"], binary["sha256"], binary["rpm_nevra"])}


def _display(value):
    return json.dumps(value, ensure_ascii=True)[1:-1]


def _report_findings(summary, scope, groups):
    lines = [f"\n### Grype: {scope or 'image'}\n"]
    for (package, version), advisories in sorted(groups.items()):
        lines.append(f"    {_display(package)} {_display(version)}")
        for advisory in sorted(advisories):
            lines.append(f"      {_display(advisory)}")
    text = "\n".join(lines)
    with Path(summary).open("a", encoding="utf-8") as stream:
        if len(text) > 128_000:
            text = (
                text[:128_000] + "\n\nSee vulnerabilities.json for the complete scan."
            )
        stream.write(text + "\n\n")


def _inspect_image(
    image: str,
    output: Path,
    source_sha: str,
    exceptions: Path | None = None,
    *,
    expected_syft_version: str,
    expected_grype_version: str,
    edition: str | None = None,
    component_scope: str | None = None,
    channel: str | None = None,
    fedora: str | None = None,
    expected_policy_sha256: str | None = None,
    now: datetime | None = None,
    local_input: local_oci_scan.LocalOCIInput | None = None,
    scan_exclusion: Path | None = None,
    summary: Path | None = None,
) -> Path:
    bypass = authorize_bypass()
    run_id = os.environ.get("GITHUB_RUN_ID")
    run_attempt = os.environ.get("GITHUB_RUN_ATTEMPT")
    _require(
        run_id is None
        or (run_attempt is not None and re.fullmatch(r"[1-9][0-9]*", run_attempt)),
        "invalid or missing GitHub run attempt",
    )
    context = dict(zip(SCOPE_FIELDS, (edition, component_scope, channel, fedora)))
    if any(value is not None for value in context.values()):
        _scope(context)
    _clock(now)
    exclusion = (
        _scan_exclusion(scan_exclusion, context, now)
        if scan_exclusion is not None
        else None
    )
    digest = _digest_image(image)
    if not re.fullmatch(r"[0-9a-f]{40,64}", source_sha):
        raise SupplyChainError("invalid source commit")
    local_result = None
    if local_input is not None:
        _require(not bypass, "private local scans forbid findings bypass")
        _require(len(image) <= 512, "private logical image name too long")
        _require(exceptions is not None, "private local scans require reviewed policy")
        _exceptions(
            exceptions, context=context, now=now, expected_sha256=expected_policy_sha256
        )
        _require(
            expected_syft_version == "1.34.2" and expected_grype_version == "0.101.1",
            "unsupported local scanner versions",
        )
        _require(
            local_input.manifest_digest == "sha256:" + digest,
            "logical image and local manifest differ",
        )
        local_result = local_oci_scan.scan(
            local_input,
            output,
            now=now,
            **({"exclusion": exclusion["path"]} if exclusion else {}),
        )
        syft_version = local_result["tools"]["syft"]
        grype_version = local_result["tools"]["grype"]
    else:
        syft_version = _version("syft", expected_syft_version)
        grype_version = _version("grype", expected_grype_version)
    output.mkdir(parents=True, exist_ok=True)
    sbom_path = output / "sbom.spdx.json"
    vulnerabilities_path = output / "vulnerabilities.json"
    if local_input is None:
        _run(
            ["syft", image, "-o", "spdx-json", "--file", str(sbom_path)]
            + (["--exclude", exclusion["path"] + "/**"] if exclusion else [])
        )
    sbom = _load_json(sbom_path)
    if (
        not isinstance(sbom, dict)
        or sbom.get("spdxVersion") is None
        or not isinstance(sbom.get("packages"), list)
    ):
        raise SupplyChainError("malformed SPDX SBOM")
    if local_input is None:
        _run(
            ["grype", image, "-o", "json", "--file", str(vulnerabilities_path)]
            + (["--exclude", exclusion["path"] + "/**"] if exclusion else [])
        )
    scan = _load_json(vulnerabilities_path)
    matches = scan.get("matches") if isinstance(scan, dict) else None
    if not isinstance(matches, list):
        raise SupplyChainError("malformed Grype scan")
    evaluated_at = _clock(now)
    database = _grype_db(scan, evaluated_at)
    if exclusion:
        scan["scan"] = {"exclusions": [exclusion]}
        vulnerabilities_path.write_text(
            json.dumps(scan, sort_keys=True, indent=2) + "\n", encoding="utf-8"
        )
    approved, policy_hash = _exceptions(
        exceptions,
        context=context,
        now=evaluated_at,
        expected_sha256=expected_policy_sha256,
    )
    applied = {}
    blocked = set()
    if bypass and not summary:
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
    groups = defaultdict(set)
    for match in matches:
        if not isinstance(match, dict):
            raise SupplyChainError("malformed Grype match")
        vulnerability = match.get("vulnerability")
        artifact = match.get("artifact")
        if not isinstance(vulnerability, dict) or not isinstance(artifact, dict):
            raise SupplyChainError("malformed Grype vulnerability")
        vulnerability_id = vulnerability.get("id")
        package = artifact.get("name")
        severity = vulnerability.get("severity")
        if not isinstance(vulnerability_id, str) or not vulnerability_id.strip():
            raise SupplyChainError("malformed Grype vulnerability id")
        if not isinstance(package, str) or not package.strip():
            raise SupplyChainError("malformed Grype package name")
        version = artifact.get("version")
        if not isinstance(version, str) or not version.strip():
            raise SupplyChainError("malformed Grype package version")
        if not isinstance(severity, str) or severity not in {
            "Negligible",
            "Low",
            "Medium",
            "High",
            "Critical",
            "Unknown",
        }:
            raise SupplyChainError("unknown Grype severity")
        fix = vulnerability.get("fix", {})
        if not isinstance(fix, dict):
            raise SupplyChainError("malformed Grype fix")
        versions = fix.get("versions", [])
        if not isinstance(versions, list) or any(
            not isinstance(value, str) or not value.strip() for value in versions
        ):
            raise SupplyChainError("malformed Grype fix versions")
        if severity in {"High", "Critical", "Unknown"}:
            scope = tuple(context[name] for name in SCOPE_FIELDS)
            candidates = [
                candidate
                for candidate in approved.get(
                    (vulnerability_id, package, version, *scope), []
                )
                if candidate["component_type"] != "linux_kernel_any"
            ]
            if (
                artifact.get("type") == "linux-kernel"
                and package == "linux-kernel"
                and _matches(
                    # Release segments cover rc and git snapshot kernels; only the
                    # final dist tag may name a Fedora release.
                    r"[0-9]+(?:\.[0-9]+)*-[0-9][0-9A-Za-z_+~]*"
                    r"(?:\.(?!fc[0-9])[0-9A-Za-z_+~]+)*"
                    rf"\.fc{context['fedora']}\.(?:x86_64|aarch64)",
                    version,
                )
            ):
                candidates = candidates + [
                    candidate
                    for candidate in approved.get(
                        (vulnerability_id, package, "any", *scope), []
                    )
                    if candidate["component_type"] == "linux_kernel_any"
                ]
            entry = next(
                (
                    candidate
                    for candidate in candidates
                    if candidate["component_type"] == "rpm"
                    and artifact.get("type") == "rpm"
                    or candidate["component_type"] == "embedded_go"
                    and artifact.get("type") == "go-module"
                    and _binary_matches(candidate["binary"], artifact, sbom)
                    or candidate["component_type"] == "linux_kernel"
                    and artifact.get("type") == "linux-kernel"
                    and _binary_matches(candidate["binary"], artifact, sbom)
                    or candidate["component_type"] == "linux_kernel_any"
                    and artifact.get("type") == "linux-kernel"
                ),
                None,
            )
            if entry is not None:
                applied[_exception_hash(entry)] = entry
            else:
                fixes = ", ".join(versions)
                blocked.add(
                    f"{severity} {vulnerability_id}: {package} {version} "
                    f"(fixed versions: {fixes or 'unknown'})"
                )
                if summary and local_input is None:
                    groups[package, version].add(
                        f"{severity} {vulnerability_id} (fixed versions: {fixes or 'unknown'})"
                    )
    if groups:
        _report_findings(summary, component_scope, groups)
    if blocked and not bypass:
        raise SupplyChainError(
            "unexcepted vulnerabilities:\n" + "\n".join(map(_display, sorted(blocked)))
        )
    security = {
        "gate": "bypassed" if bypass else "success",
        "actor": os.environ.get("GITHUB_ACTOR"),
        "run_id": os.environ.get("GITHUB_RUN_ID"),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
        "run_url": _run_url(),
        "workflow_ref": os.environ.get("GITHUB_WORKFLOW_REF"),
        "findings": sorted(blocked),
        "decision": "diagnostic"
        if bypass
        else "accepted_risk"
        if applied or exclusion
        else "clean",
        "policy_sha256": policy_hash,
        "policy_schema_version": 2 if exceptions is not None else None,
        "evaluated_at": evaluated_at.isoformat().replace("+00:00", "Z"),
        "scope": context if exceptions is not None else None,
        "applied_exceptions": sorted(applied),
        "exception_summary": [applied[key] for key in sorted(applied)],
    }
    if bypass:
        message = (
            f"Security findings gate BYPASSED for {image}; "
            f"actor={security['actor']}, run={security['run_id']}, "
            f"findings={len(blocked)}. Diagnostic artifacts are NOT eligible for promotion."
        )
        print(f"::warning::{message}")
        if summary:
            with Path(summary).open("a", encoding="utf-8") as stream:
                stream.write(
                    f"\n### Security bypass: diagnostics only\n\n{message}\n\n"
                )
    provenance_path = output / "provenance.json"
    provenance = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://luminusos.org/provenance/v1",
        "subject": [{"name": image, "digest": {"sha256": digest}}],
        "predicate": {
            "security": security,
            "source": {
                "commit": source_sha,
                "repository": os.environ.get("GITHUB_REPOSITORY"),
                "ref": os.environ.get("GITHUB_REF"),
                "workflow": os.environ.get("GITHUB_WORKFLOW"),
                "run_id": os.environ.get("GITHUB_RUN_ID"),
                "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
                "run_url": _run_url(),
            },
            "inputs": {"exceptions_sha256": policy_hash},
            "tools": {"syft": syft_version, "grype": grype_version},
            "db": database,
            "materials": {
                "sbom.spdx.json": _file_hash(sbom_path),
                "vulnerabilities.json": _file_hash(vulnerabilities_path),
            },
        },
    }
    if local_result is not None:
        provenance["predicate"]["local_input"] = local_result
    provenance_path.write_text(
        json.dumps(provenance, sort_keys=True, indent=2) + "\n", encoding="utf-8"
    )
    manifest = output / "scan-evidence.json"
    manifest.write_text(
        json.dumps(
            {
                "image": image,
                "digest": digest,
                "source_sha": source_sha,
                "security": security,
                "policy_sha256": policy_hash,
                **({"local_input": local_result} if local_result is not None else {}),
                "scan": None
                if bypass and not exclusion
                else {
                    "decision": security["decision"],
                    "applied_exceptions": sorted(applied),
                    **({"exclusions": [exclusion]} if exclusion else {}),
                    "reports": [
                        {
                            "path": path.name,
                            "sha256": _file_hash(path),
                            "size_bytes": path.stat().st_size,
                        }
                        for path in (sbom_path, vulnerabilities_path)
                    ],
                },
                "tools": {"syft": syft_version, "grype": grype_version},
                "db": database,
                "files": {
                    name: _file_hash(output / name)
                    for name in (
                        "sbom.spdx.json",
                        "vulnerabilities.json",
                        "provenance.json",
                    )
                },
            },
            sort_keys=True,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    if local_input is not None:
        provenance_path.chmod(0o600)
        manifest.chmod(0o600)
    return manifest


def inspect_image(
    image: str,
    output: Path,
    source_sha: str,
    exceptions: Path | None = None,
    *,
    expected_syft_version: str,
    expected_grype_version: str,
    edition: str | None = None,
    component_scope: str | None = None,
    channel: str | None = None,
    fedora: str | None = None,
    expected_policy_sha256: str | None = None,
    now: datetime | None = None,
    local_input: local_oci_scan.LocalOCIInput | None = None,
    scan_exclusion: Path | None = None,
    summary: Path | None = None,
) -> Path:
    arguments = locals()
    if local_input is None:
        return _inspect_image(**arguments)
    try:
        local_oci_scan.validate_output_relationships(
            local_input, output, exceptions=exceptions
        )
        if scan_exclusion is not None:
            local_oci_scan.validate_output_relationships(
                local_input, output, exceptions=scan_exclusion
            )
    except (OSError, ValueError, TypeError, AttributeError) as error:
        raise SupplyChainError("invalid private scan output relationships") from error
    try:
        local_oci_scan._cleanup_managed(output)
        _require(
            os.environ.get("SECURITY_FINDINGS_BYPASS", "false") == "false",
            "private local scans forbid findings bypass",
        )
        return _inspect_image(**arguments)
    except BaseException as error:
        local_oci_scan._cleanup_failure(output, error)
        if isinstance(
            error,
            (
                OSError,
                ValueError,
                KeyError,
                TypeError,
                AttributeError,
                RecursionError,
                subprocess.SubprocessError,
            ),
        ):
            raise SupplyChainError("private local scan failed") from error
        raise


def _run_url() -> str | None:
    server = os.environ.get("GITHUB_SERVER_URL")
    repo = os.environ.get("GITHUB_REPOSITORY")
    run_id = os.environ.get("GITHUB_RUN_ID")
    return (
        f"{server}/{repo}/actions/runs/{run_id}" if server and repo and run_id else None
    )


def _file_hash(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def write_checksums(directory: Path) -> Path:
    allowed_suffixes = {".iso", ".qcow2"}
    allowed_names = {
        "sbom.spdx.json",
        "provenance.json",
        "vulnerabilities.json",
        "scan-evidence.json",
        "release-evidence.json",
        "candidate.json",
        "validation.json",
    }
    root = directory.resolve(strict=True)
    files = []
    for path in directory.rglob("*"):
        if path.name == "SHA256SUMS" or path.name.endswith(".sig"):
            continue
        if path.is_symlink():
            raise SupplyChainError("symlinks are not allowed in checksum inputs")
        if not path.is_file():
            continue
        relative = path.relative_to(directory).as_posix()
        if any(character in relative for character in "\r\n\\"):
            raise SupplyChainError("unsafe checksum path")
        resolved = path.resolve(strict=True)
        if resolved != root and root not in resolved.parents:
            raise SupplyChainError("checksum input escapes directory")
        if path.suffix.lower() in allowed_suffixes or path.name in allowed_names:
            files.append((relative, path))
    files.sort(key=lambda item: item[0])
    if not files:
        raise SupplyChainError("no allowed artifacts found")
    target = directory / "SHA256SUMS"
    target.write_text(
        "".join(f"{_file_hash(path)}  {name}\n" for name, path in files),
        encoding="utf-8",
    )
    return target


def sign_file(path: Path, public_key: Path) -> Path:
    if not os.environ.get("COSIGN_PRIVATE_KEY"):
        raise SupplyChainError("COSIGN_PRIVATE_KEY must use cosign's env:// provider")
    signature = Path(f"{path}.sig")
    _run(
        [
            "cosign",
            "sign-blob",
            "--key",
            "env://COSIGN_PRIVATE_KEY",
            "--tlog-upload=false",
            "--output-signature",
            str(signature),
            str(path),
        ]
    )
    _run(
        [
            "cosign",
            "verify-blob",
            "--insecure-ignore-tlog",
            "--key",
            str(public_key),
            "--signature",
            str(signature),
            str(path),
        ]
    )
    return signature


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("validate-bypass")
    expiry = commands.add_parser("expiry")
    expiry.add_argument("--channel", choices=("testing", "stable"), required=True)
    expiry.add_argument("--fedora", required=True)
    inspect = commands.add_parser("inspect")
    inspect.add_argument("--image", required=True)
    inspect.add_argument("--output", type=Path, required=True)
    inspect.add_argument("--source-sha", required=True)
    inspect.add_argument("--exceptions", type=Path)
    inspect.add_argument("--scan-exclusion", type=Path)
    inspect.add_argument("--edition")
    inspect.add_argument("--component-scope")
    inspect.add_argument("--channel")
    inspect.add_argument("--fedora")
    inspect.add_argument("--policy-sha256")
    inspect.add_argument("--syft-version", required=True)
    inspect.add_argument("--grype-version", required=True)
    checksums = commands.add_parser("checksums")
    checksums.add_argument("--directory", type=Path, required=True)
    sign = commands.add_parser("sign")
    sign.add_argument("--file", type=Path, required=True)
    sign.add_argument("--public-key", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "validate-bypass":
            authorize_bypass()
        elif args.command == "expiry":
            report_expiry(Path("shared/release"), args.channel, args.fedora)
        elif args.command == "inspect":
            inspect_image(
                args.image,
                args.output,
                args.source_sha,
                args.exceptions,
                expected_syft_version=args.syft_version,
                expected_grype_version=args.grype_version,
                edition=args.edition,
                component_scope=args.component_scope,
                channel=args.channel,
                fedora=args.fedora,
                expected_policy_sha256=args.policy_sha256,
                scan_exclusion=args.scan_exclusion,
                summary=os.environ.get("GITHUB_STEP_SUMMARY"),
            )
        elif args.command == "checksums":
            write_checksums(args.directory)
        else:
            sign_file(args.file, args.public_key)
    except SupplyChainError as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
