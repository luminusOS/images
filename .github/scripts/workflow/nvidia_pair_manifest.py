"""Manifest and offline verifier for the NVIDIA ``testing`` pair.

A pair bundle is one private directory holding three sibling artifacts:
``early.cpio.gz``, ``runtime.raw`` and ``source-and-notices.tar.gz``. The
manifest binds them to a version, a kernel release and the pinned driver. The
source and notices archive stays outside both the passive early archive and the
runtime image.

Checksums detect corruption and substitution inside a bundle; they do not
authenticate who produced it. Callers must supply the expected manifest digest,
version and kernel from an independent, authenticated source. EROFS detection
checks the superblock magic only, not that the image mounts. Module trailers are
presence checks, not signature validation. Source archive members must be
relative paths without a leading ``./``; ``tar -cf - dir`` output is accepted,
``tar -C dir .`` output is not. Source and notices correspondence to
the binaries needs a separate check.

SIGTERM handling matches ``nvidia_early``: ``write_pair_manifest`` stages in the
destination directory, blocks SIGTERM while creating and publishing the staging
file, and unlinks it on every exit it can observe. SIGKILL or power loss can
leave a ``.pair-manifest-*`` file behind, which ``verify_pair_bundle`` then
rejects as unexpected. SIGTERM delivered after the manifest was hard-linked
leaves a complete manifest while ``InterruptedError`` is raised.
"""

import contextlib
import hashlib
import json
import os
import re
import struct
import tarfile
import tempfile
from pathlib import Path

import nvidia_early as early

SCHEMA_VERSION = 1
FEATURE = "nvidia"
DRIVER = early.DRIVER
VERSION_RE = re.compile(r"(?:[0-9]+\.[0-9]{8}\.[0-9]+|45\.[0-9a-f]{12})")
FILENAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}")
EROFS_MAGIC = 0xE0F5E1E2
EROFS_MAGIC_OFFSET = 1024
EROFS_MIN_SIZE = EROFS_MAGIC_OFFSET + 128
MANIFEST_LIMIT = 64 << 10
RUNTIME_LIMIT = 2 << 30
SOURCE_LIMIT = 1 << 30
SOURCE_UNPACKED_LIMIT = 4 << 30
SOURCE_MEMBER_LIMIT = 100_000
CHUNK = 1 << 20
DEFAULT_NAMES = {
    "early_cpio_gz": "early.cpio.gz",
    "runtime_raw": "runtime.raw",
    "source_and_notices_tar_gz": "source-and-notices.tar.gz",
}
SUFFIXES = {
    "early_cpio_gz": ".cpio.gz",
    "runtime_raw": ".raw",
    "source_and_notices_tar_gz": ".tar.gz",
}
TOP_KEYS = frozenset(
    {"schema_version", "feature", "version", "kernel_release", "driver_version"}
    | set(DEFAULT_NAMES)
)
ARTIFACT_KEYS = frozenset({"filename", "size", "sha256"})


def _fail(message):
    raise ValueError(message)


def _limit(key):
    return {
        "early_cpio_gz": early.EARLY_COMPRESSED_LIMIT,
        "runtime_raw": RUNTIME_LIMIT,
        "source_and_notices_tar_gz": SOURCE_LIMIT,
    }[key]


def _check_filename(key, name):
    if not isinstance(name, str) or not FILENAME_RE.fullmatch(name) or ".." in name:
        _fail(f"unsafe {key} filename: {name!r}")
    if not name.endswith(SUFFIXES[key]):
        _fail(f"{key} filename must end with {SUFFIXES[key]}")
    return name


def _check_identity(version, kernel_release, driver_version):
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        _fail("version must be a release version or 45.<12 lowercase hex digits>")
    if not isinstance(kernel_release, str) or not early.KERNEL_RE.fullmatch(
        kernel_release
    ):
        _fail("invalid kernel release")
    if driver_version != DRIVER:
        _fail(f"driver_version must be {DRIVER}")


def _validate(manifest):
    if not isinstance(manifest, dict) or set(manifest) != TOP_KEYS:
        _fail("manifest must contain exactly the schema 1 keys")
    if type(manifest["schema_version"]) is not int or (
        manifest["schema_version"] != SCHEMA_VERSION
    ):
        _fail("unsupported schema_version")
    if manifest["feature"] != FEATURE:
        _fail(f"feature must be {FEATURE!r}")
    _check_identity(
        manifest["version"], manifest["kernel_release"], manifest["driver_version"]
    )
    names = []
    for key in DEFAULT_NAMES:
        entry = manifest[key]
        if not isinstance(entry, dict) or set(entry) != ARTIFACT_KEYS:
            _fail(f"{key} must contain exactly filename, size and sha256")
        names.append(_check_filename(key, entry["filename"]))
        size = entry["size"]
        if type(size) is not int or not 0 < size <= _limit(key):
            _fail(f"invalid {key} size")
        if not isinstance(entry["sha256"], str) or not early.SHA256_RE.fullmatch(
            entry["sha256"]
        ):
            _fail(f"invalid {key} sha256")
    if len(set(names)) != len(names):
        _fail("artifact filenames must be distinct")
    return manifest


def manifest_bytes(manifest):
    _validate(manifest)
    text = json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=True)
    return text.encode("ascii") + b"\n"


def _parse(data):
    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                _fail(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    def invalid_constant(value):
        _fail(f"invalid JSON constant: {value}")

    document = json.loads(
        data.decode("utf-8"),
        object_pairs_hook=unique_keys,
        parse_constant=invalid_constant,
    )
    return _validate(document)


def _open_directory(path):
    try:
        return os.open(
            path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        )
    except InterruptedError:
        raise
    except OSError as error:
        raise ValueError(f"cannot open bundle directory: {error.strerror}") from error


def _check_listing(dfd, names, manifest_name):
    present = set(os.listdir(dfd)) - ({manifest_name} if manifest_name else set())
    if present != set(names):
        _fail(
            "unexpected bundle contents: "
            f"extra={sorted(present - set(names))} missing={sorted(set(names) - present)}"
        )


def _inspect_runtime(dfd, name):
    stream, size = early.open_regular(name, RUNTIME_LIMIT, dir_fd=dfd)
    digest = hashlib.sha256()
    head = b""
    total = 0
    with stream:
        while chunk := stream.read(CHUNK):
            if len(head) < EROFS_MAGIC_OFFSET + 4:
                head += chunk[: EROFS_MAGIC_OFFSET + 4 - len(head)]
            digest.update(chunk)
            total += len(chunk)
    if total != size:
        _fail("runtime.raw changed while reading")
    if size < EROFS_MIN_SIZE:
        _fail("runtime image is too small to be EROFS")
    if struct.unpack_from("<I", head, EROFS_MAGIC_OFFSET)[0] != EROFS_MAGIC:
        _fail("runtime image lacks the EROFS magic at offset 1024")
    return {"filename": name, "size": size, "sha256": digest.hexdigest()}


def _member_name(name):
    parts = name.rstrip("/").split("/")
    if (
        not name
        or name.startswith("/")
        or "\\" in name
        or "\0" in name
        or any(part in ("", ".", "..") for part in parts)
    ):
        _fail(f"unsafe source archive path: {name!r}")
    return "/".join(parts)


def _inspect_source(dfd, name):
    stream, size = early.open_regular(name, SOURCE_LIMIT, dir_fd=dfd)
    with stream:
        reader = early.GzipReader(stream, size, SOURCE_UNPACKED_LIMIT)
        names = set()
        regular = 0
        try:
            with tarfile.open(
                fileobj=early.GzipTarStream(reader), mode="r|"
            ) as archive:
                for member in archive:
                    if len(names) >= SOURCE_MEMBER_LIMIT:
                        _fail("too many source archive members")
                    if not (member.isreg() or member.isdir()):
                        _fail(f"unsupported source archive member: {member.name!r}")
                    path = _member_name(member.name)
                    if path in names:
                        _fail(f"duplicate source archive member: {path}")
                    names.add(path)
                    regular += member.isreg()
        except tarfile.TarError as error:
            raise ValueError(f"invalid source archive: {error}") from error
        digest = reader.finish()
    if not regular:
        _fail("source archive contains no regular files")
    return {"filename": name, "size": size, "sha256": digest}


def _inspect(dfd, names, kernel_release, driver_version, expected_module_sha256):
    verified = early.verify_early_cpio_gz(
        names["early_cpio_gz"],
        expected_kernel_release=kernel_release,
        expected_driver_version=driver_version,
        expected_module_sha256=expected_module_sha256,
        dir_fd=dfd,
    )
    return {
        "early_cpio_gz": {
            "filename": names["early_cpio_gz"],
            "size": verified["size"],
            "sha256": verified["sha256"],
        },
        "runtime_raw": _inspect_runtime(dfd, names["runtime_raw"]),
        "source_and_notices_tar_gz": _inspect_source(
            dfd, names["source_and_notices_tar_gz"]
        ),
    }


def build_pair_manifest(
    bundle_dir,
    *,
    version,
    kernel_release,
    driver_version=DRIVER,
    early_filename=DEFAULT_NAMES["early_cpio_gz"],
    runtime_filename=DEFAULT_NAMES["runtime_raw"],
    source_filename=DEFAULT_NAMES["source_and_notices_tar_gz"],
    expected_module_sha256=None,
):
    _check_identity(version, kernel_release, driver_version)
    names = {
        "early_cpio_gz": _check_filename("early_cpio_gz", early_filename),
        "runtime_raw": _check_filename("runtime_raw", runtime_filename),
        "source_and_notices_tar_gz": _check_filename(
            "source_and_notices_tar_gz", source_filename
        ),
    }
    if len(set(names.values())) != 3:
        _fail("artifact filenames must be distinct")
    dfd = _open_directory(bundle_dir)
    try:
        _check_listing(dfd, names.values(), None)
        artifacts = _inspect(
            dfd, names, kernel_release, driver_version, expected_module_sha256
        )
    finally:
        os.close(dfd)
    return _validate(
        {
            "schema_version": SCHEMA_VERSION,
            "feature": FEATURE,
            "version": version,
            "kernel_release": kernel_release,
            "driver_version": driver_version,
            **artifacts,
        }
    )


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def write_pair_manifest(manifest, path):
    data = manifest_bytes(manifest)
    path = Path(path)
    with early.sigterm_guard():
        staged = None
        try:
            with early.sigterm_blocked():
                fd, staged = tempfile.mkstemp(prefix=".pair-manifest-", dir=path.parent)
            try:
                _write_all(fd, data)
                os.fchmod(fd, 0o644)
                os.fsync(fd)
            finally:
                os.close(fd)
            with early.sigterm_blocked():
                os.link(staged, path, follow_symlinks=False)
                early.sync_directory(path.parent)
        finally:
            if staged is not None:
                with early.sigterm_blocked(), contextlib.suppress(FileNotFoundError):
                    os.unlink(staged)


def _load_manifest(manifest_path):
    stream, size = early.open_regular(manifest_path, MANIFEST_LIMIT)
    with stream:
        data = stream.read(MANIFEST_LIMIT + 1)
    if len(data) != size:
        _fail("manifest changed while reading")
    return _parse(data), hashlib.sha256(data).hexdigest()


def _manifest_directory_matches(manifest_path, dfd):
    parent = os.stat(Path(manifest_path).parent)
    here = os.fstat(dfd)
    return (parent.st_dev, parent.st_ino) == (here.st_dev, here.st_ino)


def verify_pair_bundle(
    manifest_path,
    bundle_dir,
    *,
    expected_manifest_sha256=None,
    expected_version=None,
    expected_kernel_release=None,
    expected_module_sha256=None,
):
    manifest, manifest_sha256 = _load_manifest(manifest_path)
    if (
        expected_manifest_sha256 is not None
        and manifest_sha256 != expected_manifest_sha256
    ):
        _fail("manifest digest mismatch")
    if expected_version is not None and manifest["version"] != expected_version:
        _fail("manifest version mismatch")
    if (
        expected_kernel_release is not None
        and manifest["kernel_release"] != expected_kernel_release
    ):
        _fail("manifest kernel release mismatch")
    names = {key: manifest[key]["filename"] for key in DEFAULT_NAMES}
    dfd = _open_directory(bundle_dir)
    try:
        inside = (
            Path(manifest_path).name
            if _manifest_directory_matches(manifest_path, dfd)
            else None
        )
        _check_listing(dfd, names.values(), inside)
        actual = _inspect(
            dfd,
            names,
            manifest["kernel_release"],
            manifest["driver_version"],
            expected_module_sha256,
        )
    finally:
        os.close(dfd)
    for key in DEFAULT_NAMES:
        if actual[key]["size"] != manifest[key]["size"]:
            _fail(f"{key} size mismatch")
        if actual[key]["sha256"] != manifest[key]["sha256"]:
            _fail(f"{key} sha256 mismatch")
    return manifest
