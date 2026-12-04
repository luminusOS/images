"""Verify a kernel-devel RPM snapshot against independent trusted inputs.

The returned metadata is not producer provenance and does not authorize release.
Consumers must use verified_kernel_devel_rpm and read its private snapshot
inside the context. The metadata-only wrapper does not retain that snapshot.
"""

import hashlib
import os
import re
import stat
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

DEFAULT_MAX_RPM_BYTES = 128 * 1024 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_FINGERPRINT = re.compile(r"(?:[0-9A-F]{40}|[0-9A-F]{64})\Z")
_COMPONENT = re.compile(r"[A-Za-z0-9_+~.]+\Z")
_HEADER_OK = re.compile(
    r"^\s*Header (?:OpenPGP )?(?:V[0-9]+ )?"
    r"(?P<algorithm>RSA/SHA(?:256|384|512)) [Ss]ignature\b.*: OK\s*$",
    re.MULTILINE,
)
_ALLOWED = re.compile(r"(RSA/SHA(?:256|384|512)), ")


def _run(args, root):
    env = {"PATH": "/usr/bin:/bin", "HOME": str(root), "LC_ALL": "C"}
    try:
        result = subprocess.run(
            args,
            env=env,
            capture_output=True,
            check=True,
            timeout=120,
        )
        return result.stdout.decode("utf-8", "strict")
    except (subprocess.SubprocessError, OSError, UnicodeError) as exc:
        raise ValueError("RPM verification command failed") from exc


def _snapshot(source, destination, *, max_size=None):
    try:
        fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as source_file:
            if not stat.S_ISREG(os.fstat(source_file.fileno()).st_mode):
                raise ValueError("input is not a regular file")
            digest = hashlib.sha256()
            size = 0
            out_fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(out_fd, "wb") as output:
                while chunk := source_file.read(1024 * 1024):
                    size += len(chunk)
                    if max_size is not None and size > max_size:
                        raise ValueError("input too large")
                    digest.update(chunk)
                    output.write(chunk)
            return digest.hexdigest()
    except OSError as exc:
        raise ValueError("cannot snapshot input") from exc


def _primary_fingerprint(key, root):
    home = root / "gpg"
    home.mkdir(mode=0o700)
    output = _run(
        [
            "gpg",
            "--no-options",
            "--homedir",
            str(home),
            "--batch",
            "--with-colons",
            "--import-options",
            "show-only",
            "--import",
            str(key),
        ],
        root,
    )
    primaries = []
    pending = False
    for line in output.splitlines():
        fields = line.split(":")
        if fields[0] in ("sec", "ssb"):
            raise ValueError("secret key material is not allowed")
        if fields[0] == "pub":
            if pending:
                raise ValueError("missing primary fingerprint")
            pending = True
        elif fields[0] == "sub":
            if pending:
                raise ValueError("missing primary fingerprint")
        elif fields[0] == "fpr" and pending:
            if len(fields) <= 9 or _FINGERPRINT.fullmatch(fields[9]) is None:
                raise ValueError("invalid primary fingerprint")
            primaries.append(fields[9])
            pending = False
    if pending or len(primaries) != 1:
        raise ValueError("expected exactly one primary public key")
    return primaries[0]


def _rpm_args(db):
    return ["rpm", "--noplugins", "--define", "_keyring rpmdb", "--dbpath", str(db)]


def _require_signature_tags(rsa, dsa, pgp, gpg):
    values = [rsa, dsa, pgp, gpg]
    present = [v for v in values if v != "(none)"]
    if rsa == "(none)" or not present:
        raise ValueError("missing header signature")
    for signature in present:
        if _ALLOWED.match(signature) is None:
            raise ValueError("unsupported signature algorithm")
    return _ALLOWED.match(rsa).group(1)


def _verify_signature(package, db, root):
    command = _rpm_args(db)
    output = _run(
        [*command, "--define", "_pkgverify_level all", "-Kv", str(package)], root
    )
    match = _HEADER_OK.search(output)
    if not match or re.search(
        r":\s*(?:BAD|NOKEY|NOTTRUSTED|NOT OK|FAIL|UNKNOWN)\b", output, re.IGNORECASE
    ):
        raise ValueError("RPM signature was not verified")
    tags = _run(
        [
            *command,
            "-qp",
            "--qf",
            "%{RSAHEADER:pgpsig}\\n%{DSAHEADER:pgpsig}\\n%{SIGPGP:pgpsig}\\n%{SIGGPG:pgpsig}\\n",
            str(package),
        ],
        root,
    ).splitlines()
    if len(tags) != 4 or _require_signature_tags(*tags) != match.group("algorithm"):
        raise ValueError("RPM signature tag does not match verification")


def _nevra(package, db, root):
    result = _run(
        [
            *_rpm_args(db),
            "-qp",
            "--qf",
            "%{NAME}\\n%{EPOCH}\\n%{VERSION}\\n%{RELEASE}\\n%{ARCH}\\n",
            str(package),
        ],
        root,
    ).splitlines()
    if len(result) != 5:
        raise ValueError("invalid RPM identity")
    name, epoch, version, release, arch = result
    epoch = "0" if epoch in ("", "(none)") else epoch
    if (
        name != "kernel-devel"
        or re.fullmatch(r"0|[1-9][0-9]*", epoch) is None
        or any(_COMPONENT.fullmatch(v) is None for v in (version, release, arch))
    ):
        raise ValueError("invalid RPM NEVRA")
    return {
        "name": name,
        "epoch": epoch,
        "version": version,
        "release": release,
        "arch": arch,
    }


@contextmanager
def verified_kernel_devel_rpm(
    path,
    *,
    key_path,
    expected_fingerprint,
    expected_sha256,
    expected_core,
    expected_release,
    max_rpm_bytes=DEFAULT_MAX_RPM_BYTES,
):
    """Yield verified metadata and the private RPM path until context exit.

    Expected values must be independently trusted. Read the returned path rather
    than the original, and do not modify it while consuming it.
    """
    if (
        not isinstance(expected_sha256, str)
        or _SHA256.fullmatch(expected_sha256) is None
        or not isinstance(expected_fingerprint, str)
        or _FINGERPRINT.fullmatch(expected_fingerprint) is None
        or type(max_rpm_bytes) is not int
        or max_rpm_bytes <= 0
    ):
        raise ValueError("invalid trusted digest, fingerprint or RPM size limit")
    if (
        not isinstance(expected_core, dict)
        or set(expected_core) != {"name", "epoch", "version", "release", "arch"}
        or expected_core.get("name") != "kernel-core"
    ):
        raise ValueError("invalid kernel-core identity")
    with tempfile.TemporaryDirectory(prefix="m20-rpm-") as tmp:
        root = Path(tmp)
        package, key, db = root / "package.rpm", root / "key.asc", root / "rpmdb"
        digest = _snapshot(path, package, max_size=max_rpm_bytes)
        if digest != expected_sha256:
            raise ValueError("RPM SHA-256 mismatch")
        _snapshot(key_path, key, max_size=1024 * 1024)
        fingerprint = _primary_fingerprint(key, root)
        if fingerprint != expected_fingerprint:
            raise ValueError("public key fingerprint mismatch")
        db.mkdir(mode=0o700)
        _run([*_rpm_args(db), "--import", str(key)], root)
        _verify_signature(package, db, root)
        nevra = _nevra(package, db, root)
        if (
            any(
                nevra[k] != expected_core[k]
                for k in ("epoch", "version", "release", "arch")
            )
            or expected_release
            != f"{nevra['version']}-{nevra['release']}.{nevra['arch']}"
        ):
            raise ValueError("kernel identity mismatch")
        with package.open("rb") as verified:
            if hashlib.file_digest(verified, "sha256").hexdigest() != digest:
                raise ValueError("RPM snapshot changed")
        yield (
            {"nevra": nevra, "sha256": digest, "gpg_fingerprint": fingerprint},
            package,
        )


def verify_kernel_devel(
    path,
    *,
    key_path,
    expected_fingerprint,
    expected_sha256,
    expected_core,
    expected_release,
    max_rpm_bytes=DEFAULT_MAX_RPM_BYTES,
):
    """Verify metadata only; use the context manager to consume the RPM."""
    with verified_kernel_devel_rpm(
        path,
        key_path=key_path,
        expected_fingerprint=expected_fingerprint,
        expected_sha256=expected_sha256,
        expected_core=expected_core,
        expected_release=expected_release,
        max_rpm_bytes=max_rpm_bytes,
    ) as (result, _):
        return result
