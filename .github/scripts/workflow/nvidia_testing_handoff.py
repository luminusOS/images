import argparse
import copy
import datetime
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zlib
from collections.abc import Collection
from pathlib import Path
from urllib.parse import quote, urlsplit

SIGNED_NAMES = frozenset(
    ("early.cpio.gz", "runtime.raw", "source-and-notices.tar.gz", "pair-manifest.json")
)
REVISION_NAMES = SIGNED_NAMES | frozenset(
    ("snapshot.json", "binding.json", "binding.json.gpg")
)
LEGACY_NAMES = REVISION_NAMES | frozenset(("SHA256SUMS", "SHA256SUMS.gpg"))
# The sysupdate layout reuses these file names for different content, so they
# travel in the bundle under a prefix.
SYSUPDATE_MEMBER_PREFIX = "sysupdate-"
SYSUPDATE_MEMBERS = frozenset(
    SYSUPDATE_MEMBER_PREFIX + name
    for name in ("binding.json", "binding.json.gpg", "SHA256SUMS", "SHA256SUMS.gpg")
)
BUNDLE_NAMES = LEGACY_NAMES | SYSUPDATE_MEMBERS
DEFAULT_SYSUPDATE_CHANNEL = "testing"
DEFAULT_BEST_BEFORE_DAYS = 30
DEFAULT_MAX_REVISIONS = 5
SYSUPDATE_WRAPPED_NAMES = ("early.cpio.gz", "source-and-notices.tar.gz")
ARCH_TO_SYSUPDATE = {"x86_64": "x86-64"}
ZERO_HASH = "0" * 64
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
MAX_INDEX_BYTES = 1 << 20
DRIVER_VERSION_PATTERN = r"[0-9]+(?:\.[0-9]+)+"
REV_DIR_RE = re.compile(rf"rev_({DRIVER_VERSION_PATTERN})-([1-9][0-9]*)")
BEST_BEFORE_RE = re.compile(r"BEST-BEFORE-([0-9]{4}-[0-9]{2}-[0-9]{2})")
CERTIFICATE_SHA256 = "2ca997dfbf07eb866a9ff4bfde37c3980243712f02e399420aea38c6acb9eebc"
RUNTIME_FILE_CONTEXTS = (
    "/.*\tsystem_u:object_r:usr_t:s0\n"
    "/\t-d\tsystem_u:object_r:root_t:s0\n"
    "/usr\t-d\tsystem_u:object_r:usr_t:s0\n"
    "/usr/bin(/.*)?\tsystem_u:object_r:bin_t:s0\n"
    "/usr/bin/nvidia.*\t--\tsystem_u:object_r:xserver_exec_t:s0\n"
    "/usr/lib(/.*)?\tsystem_u:object_r:lib_t:s0\n"
    "/usr/lib64(/.*)?\tsystem_u:object_r:lib_t:s0\n"
    r"/usr/lib64/libcuda\.so(\.[^/]*)*"
    "\t--\tsystem_u:object_r:textrel_shlib_t:s0\n"
    r"/usr/lib64/libnvidia\.so(\.[^/]*)*"
    "\t--\tsystem_u:object_r:textrel_shlib_t:s0\n"
    "/usr/share(/.*)?\tsystem_u:object_r:usr_t:s0\n"
)


def _r2_request(
    endpoint,
    bucket,
    key,
    access_key_id,
    secret_access_key,
    method,
    digest,
    size=0,
    token="",
    timeout=300,
    *,
    if_match=None,
    query=None,
):
    url = urlsplit(endpoint)
    if (
        url.scheme not in ("http", "https")
        or not url.hostname
        or url.username
        or url.password
        or url.path not in ("", "/")
        or url.query
        or url.fragment
        or not access_key_id
        or not secret_access_key
        or (query is not None and (method != "GET" or key))
        or (
            query is None
            and (
                not key
                or any(part in ("", ".", "..") for part in key.split("/"))
                or not re.fullmatch(r"[A-Za-z0-9_./+~-]+", key)
            )
        )
        or not 0 < timeout <= 3600
    ):
        raise ValueError("invalid R2 request")
    if url.scheme == "http":
        try:
            loopback = ipaddress.ip_address(url.hostname).is_loopback
        except ValueError:
            loopback = url.hostname == "localhost"
        if not loopback:
            raise ValueError("insecure R2 endpoint")
    now = datetime.datetime.now(datetime.UTC)
    timestamp = now.strftime("%Y%m%dT%H%M%SZ")
    date = now.strftime("%Y%m%d")
    path = "/" + quote(bucket + "/" + key if key else bucket, safe="/-_.~")
    query_string = "&".join(
        f"{quote(name, safe='-_.~')}={quote(value, safe='-_.~')}"
        for name, value in sorted((query or {}).items())
    )
    headers = {
        "host": url.netloc,
        "x-amz-content-sha256": digest,
        "x-amz-date": timestamp,
    }
    if token:
        headers["x-amz-security-token"] = token
    if method == "PUT":
        if if_match is None:
            headers["if-none-match"] = "*"
        else:
            headers["if-match"] = if_match
        headers["content-length"] = str(size)
    names = ";".join(sorted(headers))
    canonical_headers = "".join(f"{name}:{headers[name]}\n" for name in sorted(headers))
    canonical = (
        f"{method}\n{path}\n{query_string}\n{canonical_headers}\n{names}\n{digest}"
    )
    scope = f"{date}/auto/s3/aws4_request"
    message = f"AWS4-HMAC-SHA256\n{timestamp}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}"
    signing = ("AWS4" + secret_access_key).encode()
    for part in (date, "auto", "s3", "aws4_request"):
        signing = hmac.new(signing, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(signing, message.encode(), hashlib.sha256).hexdigest()
    headers["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, "
        f"SignedHeaders={names}, Signature={signature}"
    )
    cls = (
        http.client.HTTPSConnection
        if url.scheme == "https"
        else http.client.HTTPConnection
    )
    if query_string:
        path = f"{path}?{query_string}"
    return cls(url.hostname, url.port, timeout=timeout), path, headers


def upload_r2_immutable(
    endpoint,
    bucket,
    key,
    path,
    access_key_id,
    secret_access_key,
    *,
    token="",
    timeout=300,
):
    if bucket != "luminusos-testing-features":
        raise ValueError("invalid R2 bucket")
    with _open_regular(Path(path)) as stream:
        size = os.fstat(stream.fileno()).st_size
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        stream.seek(0)
        connection, request_path, headers = _r2_request(
            endpoint,
            bucket,
            key,
            access_key_id,
            secret_access_key,
            "PUT",
            digest,
            size,
            token,
            timeout,
        )
        try:
            connection.request("PUT", request_path, body=stream, headers=headers)
            response = connection.getresponse()
            if response.status not in (200, 201):
                raise ValueError("R2 upload rejected")
        finally:
            connection.close()


def download_r2_verified(
    endpoint,
    bucket,
    key,
    dest,
    expected_sha256,
    expected_size,
    access_key_id,
    secret_access_key,
    *,
    token="",
    timeout=300,
    max_size=8 << 30,
):
    if (
        bucket not in {"luminusos-hardware-candidates", "luminusos-testing-features"}
        or not isinstance(expected_sha256, str)
        or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256)
        or type(expected_size) is not int
        or type(max_size) is not int
        or not 0 <= expected_size <= max_size
    ):
        raise ValueError("invalid R2 download expectations")
    dest = Path(dest)
    connection, request_path, headers = _r2_request(
        endpoint,
        bucket,
        key,
        access_key_id,
        secret_access_key,
        "GET",
        hashlib.sha256(b"").hexdigest(),
        token=token,
        timeout=timeout,
    )
    temporary = None
    try:
        connection.request("GET", request_path, headers=headers)
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError("R2 download rejected")
        fd, temporary = tempfile.mkstemp(prefix=".r2-download-", dir=dest.parent)
        digest = hashlib.sha256()
        count = 0
        with os.fdopen(fd, "wb") as stream:
            while chunk := response.read(min(1 << 20, expected_size + 1 - count)):
                count += len(chunk)
                if count > expected_size:
                    raise ValueError("R2 object exceeds expected size")
                digest.update(chunk)
                stream.write(chunk)
        if count != expected_size or digest.hexdigest() != expected_sha256:
            raise ValueError("R2 object does not match expectations")
        os.link(temporary, dest, follow_symlinks=False)
    finally:
        connection.close()
        if temporary is not None:
            os.unlink(temporary)


def prepare_runtime(archive: Path, tree: Path, output: Path, version: str) -> None:
    if not re.fullmatch(r"(?:[0-9]+\.[0-9]{8}\.[0-9]+|45\.[0-9a-f]{12})", version):
        raise ValueError("invalid version")
    if output.exists() or output.is_symlink():
        raise ValueError("runtime already exists")
    tree.mkdir(mode=0o755)
    os.chmod(tree, 0o755)
    try:
        with (
            _open_regular(archive) as stream,
            tarfile.open(fileobj=stream, mode="r:gz") as tar,
        ):
            entries = tar.getmembers()
            driver = re.fullmatch(
                rf"nvidia-runtime-({DRIVER_VERSION_PATTERN})\.tar\.gz", archive.name
            )
            wrapper = f"nvidia-runtime-{driver.group(1)}" if driver else None
            normalized = []
            wrapper_seen = False
            metadata_seen = set()
            for entry in entries:
                name = entry.name.rstrip("/")
                if wrapper and name == wrapper:
                    if wrapper_seen or not entry.isdir():
                        raise ValueError("invalid runtime wrapper")
                    wrapper_seen = True
                    continue
                if wrapper and name.startswith(wrapper + "/"):
                    name = name[len(wrapper) + 1 :]
                    if name in (".build-info", "SHA256SUMS"):
                        if (
                            name in metadata_seen
                            or not entry.isreg()
                            or entry.size > 16 * 1024 * 1024
                        ):
                            raise ValueError("invalid runtime metadata")
                        metadata_seen.add(name)
                        continue
                item = copy.copy(entry)
                item.name = name
                normalized.append(item)
            entries = normalized
            seen = set()
            total = 0
            for entry in entries:
                name = entry.name.rstrip("/")
                parts = name.split("/")
                if (
                    not name
                    or parts[0] != "usr"
                    or any(part in ("", ".", "..") for part in parts)
                    or name in seen
                    or not (entry.isdir() or entry.isreg() or entry.issym())
                    or name == "usr/lib/extension-release.d"
                    or name.startswith("usr/lib/extension-release.d/")
                ):
                    raise ValueError("invalid runtime member")
                seen.add(name)
                total += entry.size
                if len(seen) > 100000 or total > 4 << 30:
                    raise ValueError("runtime archive exceeds limits")
                if entry.issym():
                    target = entry.linkname
                    resolved = posixpath.normpath(
                        posixpath.join(posixpath.dirname(name), target)
                    )
                    if (
                        not target
                        or target.startswith("/")
                        or not (resolved == "usr" or resolved.startswith("usr/"))
                    ):
                        raise ValueError("unsafe runtime symlink")
            links = {
                entry.name.rstrip("/"): entry.linkname
                for entry in entries
                if entry.issym()
            }
            for name in links:
                resolved_parts = []
                pending = name.split("/")
                states = set()
                depth = 0
                while pending:
                    part = pending.pop(0)
                    if part in ("", "."):
                        continue
                    if part == "..":
                        if len(resolved_parts) <= 1:
                            raise ValueError("unsafe runtime symlink")
                        resolved_parts.pop()
                        continue
                    resolved_parts.append(part)
                    current = "/".join(resolved_parts)
                    if current in links:
                        state = (current, tuple(pending))
                        depth += 1
                        if state in states or depth > 16:
                            raise ValueError("cyclic or deep runtime symlink")
                        states.add(state)
                        resolved_parts.pop()
                        pending = links[current].split("/") + pending
            for entry in entries:
                name = entry.name.rstrip("/")
                destination = tree / name
                for parent in list(destination.parents)[:-1]:
                    if parent == tree:
                        break
                    if parent.is_symlink():
                        raise ValueError("symlink parent in runtime archive")
                destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                if entry.isdir():
                    destination.mkdir(mode=0o755, exist_ok=True)
                    if destination.is_symlink():
                        raise ValueError("symlink used as runtime directory")
                elif entry.issym():
                    destination.symlink_to(entry.linkname)
                else:
                    source = tar.extractfile(entry)
                    if source is None:
                        raise ValueError("missing runtime payload")
                    file_mode = entry.mode & 0o755
                    fd = os.open(
                        destination,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                        file_mode,
                    )
                    with source, os.fdopen(fd, "wb") as target:
                        os.fchmod(target.fileno(), file_mode)
                        shutil.copyfileobj(source, target, 1024 * 1024)
        for ancestor in (tree / "usr", tree / "usr/lib"):
            if ancestor.is_symlink():
                raise ValueError("symlink in extension release path")
        release = tree / "usr/lib/extension-release.d"
        release.mkdir(mode=0o755, parents=True)
        release_file = release / "extension-release.luminus-nvidia"
        os_version_id = version.split(".", 1)[0]
        release_file.write_text(
            f"ID=fedora\nIMAGE_ID=luminusos\nVERSION_ID={os_version_id}\n"
            "ARCHITECTURE=x86-64\nEXTENSION_RELOAD_MANAGER=1\n",
            encoding="utf-8",
        )
        os.chmod(release_file, 0o644)
        for dirpath, _dirnames, _filenames in os.walk(tree):
            os.chmod(dirpath, 0o755)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix=".runtime-file-contexts-",
            dir=tree.parent,
        ) as file_contexts:
            file_contexts.write(RUNTIME_FILE_CONTEXTS)
            file_contexts.flush()
            subprocess.run(
                [
                    "mkfs.erofs",
                    "--quiet",
                    "-zlz4hc",
                    "--all-root",
                    f"--file-contexts={file_contexts.name}",
                    str(output),
                    str(tree),
                ],
                check=True,
            )
        with _open_regular(output) as image:
            size = os.fstat(image.fileno()).st_size
            image.seek(1024)
            if not 1152 <= size <= 2 << 30 or image.read(4) != bytes.fromhex(
                "e2e1f5e0"
            ):
                raise ValueError("invalid runtime EROFS image")
    except BaseException:
        shutil.rmtree(tree)
        output.unlink(missing_ok=True)
        raise


def _open_regular(path: Path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError("not a regular file")
    return os.fdopen(fd, "rb")


def verify_certificate(path: Path) -> None:
    with _open_regular(path) as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != CERTIFICATE_SHA256:
            raise ValueError("certificate digest mismatch")


def output_line(name: str, value: str) -> str:
    if not re.fullmatch(r"[a-z][a-z0-9_]*", name) or not re.fullmatch(
        r"[A-Za-z0-9_./:+~-]+", value
    ):
        raise ValueError("invalid public output")
    return f"{name}={value}\n"


def pack_archive(source: Path, archive: Path, names: Collection[str]) -> None:
    names = frozenset(names)
    if names not in (SIGNED_NAMES, BUNDLE_NAMES):
        raise ValueError("invalid archive contract")
    if {path.name for path in source.iterdir()} != names:
        raise ValueError("unexpected archive input")
    fd = os.open(archive, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with (
            os.fdopen(fd, "wb") as destination,
            tarfile.open(
                fileobj=destination, mode="w", format=tarfile.USTAR_FORMAT
            ) as tar,
        ):
            for name in sorted(names):
                with _open_regular(source / name) as stream:
                    info = tarfile.TarInfo(name)
                    info.mode = 0o600
                    info.size = os.fstat(stream.fileno()).st_size
                    tar.addfile(info, stream)
    except BaseException:
        archive.unlink(missing_ok=True)
        raise


def extract_archive(archive: Path, output: Path, hashes: dict[str, str]) -> None:
    names = frozenset(hashes)
    if names not in (SIGNED_NAMES, BUNDLE_NAMES) or any(
        not re.fullmatch(r"[0-9a-f]{64}", digest) for digest in hashes.values()
    ):
        raise ValueError("invalid archive expectations")
    output.mkdir(mode=0o700)
    try:
        with (
            _open_regular(archive) as stream,
            tarfile.open(fileobj=stream, mode="r:") as tar,
        ):
            entries = tar.getmembers()
            if (
                len(entries) != len(names)
                or {entry.name for entry in entries} != names
                or any(not entry.isfile() for entry in entries)
            ):
                raise ValueError("invalid archive members")
            for entry in entries:
                source = tar.extractfile(entry)
                if source is None:
                    raise ValueError("missing archive payload")
                fd = os.open(
                    output / entry.name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                )
                digest = hashlib.sha256()
                with source, os.fdopen(fd, "wb") as target:
                    while chunk := source.read(1024 * 1024):
                        digest.update(chunk)
                        target.write(chunk)
                if digest.hexdigest() != hashes[entry.name]:
                    raise ValueError("archive member digest mismatch")
    except BaseException:
        shutil.rmtree(output)
        raise


def _relay_candidate(archive, expected, expected_hash):
    import hardware_relay_contract as contract
    import nvidia_relay_consume as consume

    client = consume.R2(
        {
            "NVIDIA_RELAY_R2_ENDPOINT": os.environ["NVIDIA_RELAY_R2_ENDPOINT"],
            "NVIDIA_RELAY_R2_BUCKET": os.environ["NVIDIA_RELAY_R2_BUCKET"],
            "AWS_ACCESS_KEY_ID": os.environ["NVIDIA_RELAY_R2_ACCESS_KEY_ID"],
            "AWS_SECRET_ACCESS_KEY": os.environ["NVIDIA_RELAY_R2_SECRET_ACCESS_KEY"],
        }
    )
    prefix = f"candidates/{expected['repository_id']}/{expected['run_id']}/{expected['run_attempt']}"
    key = prefix + "/candidate.tar"
    receipt = consume.fetch_receipt(client, prefix + "/receipt.json")
    consume.validate_receipt(receipt, expected, key, contract.MAX_ARCHIVE_BYTES)
    digest = consume.fetch_archive(client, key, archive, receipt, expected_hash)
    return digest, receipt["archive_size"]


def cmd_sign_and_stage(args: argparse.Namespace) -> None:
    import hardware_relay_archive as relay_archive
    import hardware_relay_contract as contract
    import m20_candidate_receipt as image_receipt
    import nvidia_relay_consume as consume
    import nvidia_testing_pipeline as pipeline

    verify_certificate(Path(args.cert))
    with _open_regular(Path(args.key_file)) as key:
        if stat.S_IMODE(os.fstat(key.fileno()).st_mode) != 0o600:
            raise ValueError("invalid private key permissions")
    if args.run_id < 1 or args.run_attempt < 1:
        raise ValueError("invalid staging identity")
    ids = {
        name: str(consume.identifier(getattr(args, "expected_" + name)))
        for name in ("repository_id", "run_id", "run_attempt")
    }
    expected = {
        **ids,
        **{
            name: getattr(args, "expected_" + name)
            for name in ("repository", "workflow_ref", "ref", "sha")
        },
    }
    prefix = expected["repository"] + "/"
    suffix = "@" + expected["ref"]
    consume.require(
        expected["workflow_ref"].startswith(prefix)
        and expected["workflow_ref"].endswith(suffix)
    )
    producer = {
        "repository": expected["repository"],
        "commit": expected["sha"],
        "workflow": expected["workflow_ref"][len(prefix) : -len(suffix)],
        "run_id": int(ids["run_id"]),
        "attempt": int(ids["run_attempt"]),
    }
    consume.require(args.expected_manifest_sha256 or args.expected_archive_sha256)
    if args.expected_manifest_sha256:
        consume.digest(args.expected_manifest_sha256)
    if args.expected_archive_sha256:
        consume.digest(args.expected_archive_sha256)
    target = contract.validate_untrusted_target(
        consume.read_bounded(args.target_json, contract.MAX_DOCUMENT_BYTES)
    )
    receipt_raw = consume.read_bounded(args.image_receipt_json, 1024 * 1024)
    expected_receipt = consume.strict_json(
        consume.read_bounded(args.expected_image_receipt_json, 1024 * 1024)
    )
    identity = image_receipt.require_receipt(receipt_raw, expected=expected_receipt)
    key = f"nvidia-signed-staging/{args.run_id}/{args.run_attempt}/signed-pair.tar"
    with tempfile.TemporaryDirectory(prefix="nvidia-sign-stage-") as temporary:
        directory = Path(temporary)
        if args.verified_archive is not None:
            archive = Path(args.verified_archive)
            archive_hash = consume.digest(args.expected_archive_sha256)
            with _open_regular(archive) as stream:
                archive_size = os.fstat(stream.fileno()).st_size
                manifest_hash = relay_archive.manifest_hash(stream)
            if args.expected_manifest_sha256:
                consume.require(manifest_hash == args.expected_manifest_sha256)
            staging_endpoint = os.environ["NVIDIA_STAGING_R2_ENDPOINT"]
        else:
            archive = directory / "candidate.tar"
            archive_hash, archive_size = _relay_candidate(
                archive, expected, args.expected_archive_sha256
            )
            manifest_hash = consume.authenticated_manifest_hash(
                archive, args.expected_manifest_sha256, args.expected_archive_sha256
            )
            staging_endpoint = os.environ.get(
                "NVIDIA_STAGING_R2_ENDPOINT", os.environ["NVIDIA_RELAY_R2_ENDPOINT"]
            )
        record_data = {
            "schema": 1,
            "target_sha256": target.sha256,
            "repository_id": int(ids["repository_id"]),
            "producer": producer,
            "archive_size": archive_size,
            "archive_sha256": archive_hash,
            "manifest_sha256": manifest_hash,
        }
        record = contract.validate_untrusted_record(
            json.dumps(record_data, sort_keys=True, separators=(",", ":")).encode(),
            target,
        )
        source = directory / pipeline.SOURCE
        runtime_archive = directory / pipeline.RUNTIME
        with (
            relay_archive.private_archive(
                archive, target, record, max_size=contract.MAX_ARCHIVE_BYTES
            ) as private,
            tarfile.open(fileobj=private.stream, mode="r:") as tar,
        ):
            candidate = contract.validate_untrusted_manifest(
                tar.extractfile("candidate.json").read(), target, record
            )
            target_data = candidate["target"]
            if (
                target_data["version"] != args.expected_version
                or target_data["kernel"] != identity["kernel"]["release"]
                or target_data["manifest"] != identity["manifest_digest"]
                or target_data["kernel_devel_sha256"]
                != identity["kernel_devel"]["sha256"]
            ):
                raise ValueError("candidate identity mismatch")
            for path in (source, runtime_archive):
                with tar.extractfile(path.name) as src, path.open("xb") as dest:
                    shutil.copyfileobj(src, dest, 1024 * 1024)
        runtime = directory / "runtime.raw"
        prepare_runtime(
            runtime_archive, directory / "tree", runtime, args.expected_version
        )
        with _open_regular(runtime) as stream:
            runtime_hash = hashlib.file_digest(stream, "sha256").hexdigest()
        signed = directory / "signed"
        pipeline.build(
            archive=archive,
            target=target,
            record=record,
            receipt_raw=receipt_raw,
            expected_receipt=expected_receipt,
            expected_version=args.expected_version,
            runtime=runtime,
            expected_runtime_sha256=runtime_hash,
            source=source,
            output=signed,
            sign_file=args.sign_file,
            key=args.key_file,
            cert=args.cert,
        )
        packed = directory / "signed-pair.tar"
        pack_archive(signed, packed, SIGNED_NAMES)
        with _open_regular(packed) as stream:
            packed_hash = hashlib.file_digest(stream, "sha256").hexdigest()
            packed_size = os.fstat(stream.fileno()).st_size
        hashes = {}
        for name in SIGNED_NAMES:
            with _open_regular(signed / name) as stream:
                hashes[name] = hashlib.file_digest(stream, "sha256").hexdigest()
        values = {
            "signed_pair_key": key,
            "signed_pair_sha256": packed_hash,
            "signed_pair_size": str(packed_size),
            "early_sha256": hashes["early.cpio.gz"],
            "runtime_sha256": hashes["runtime.raw"],
            "source_sha256": hashes[pipeline.SOURCE],
            "pair_manifest_sha256": hashes["pair-manifest.json"],
            "version": args.expected_version,
            "kernel": identity["kernel"]["release"],
            "image_digest": identity["manifest_digest"],
        }
        lines = "".join(output_line(name, value) for name, value in values.items())
        upload_r2_immutable(
            staging_endpoint,
            os.environ["NVIDIA_STAGING_R2_BUCKET"],
            key,
            packed,
            os.environ["NVIDIA_STAGING_R2_ACCESS_KEY_ID"],
            os.environ["NVIDIA_STAGING_R2_SECRET_ACCESS_KEY"],
        )
        with Path(args.github_output).open("a", encoding="utf-8") as stream:
            stream.write(lines)


def sysupdate_wrap(source: Path, target: Path) -> None:
    """Adds the compression layer systemd-sysupdate removes on download.

    url-file transfers decompress what they fetch, so a compressed file travels
    inside a second gzip layer for the host to receive the signed bytes. The
    layer only stores, and is written here by hand because a revision is
    immutable: its bytes must not depend on the zlib build."""
    crc = size = 0
    with _open_regular(source) as stream, target.open("xb") as output:
        output.write(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff")
        chunk = stream.read(0xFFFF)
        while True:
            following = stream.read(0xFFFF)
            length = len(chunk).to_bytes(2, "little")
            output.write(b"\x00" if following else b"\x01")
            output.write(length + bytes(byte ^ 0xFF for byte in length))
            output.write(chunk)
            crc = zlib.crc32(chunk, crc)
            size += len(chunk)
            if not following:
                break
            chunk = following
        output.write(crc.to_bytes(4, "little"))
        output.write((size & 0xFFFFFFFF).to_bytes(4, "little"))


def sysupdate_prefix(
    channel: str, kernel: str, architecture: str, cert_sha256: str
) -> str:
    if (
        not isinstance(channel, str)
        or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", channel)
        or not isinstance(kernel, str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", kernel)
        or ".." in kernel
        or architecture not in ARCH_TO_SYSUPDATE
        or not isinstance(cert_sha256, str)
        or not re.fullmatch(r"[0-9a-f]{64}", cert_sha256)
    ):
        raise ValueError("invalid sysupdate prefix components")
    return (
        f"sysupdate/{channel}/nvidia/{kernel}/"
        f"{ARCH_TO_SYSUPDATE[architecture]}/{cert_sha256[:16]}"
    )


def revision_dir_name(driver_version: str, revision: int) -> str:
    if (
        not isinstance(driver_version, str)
        or not re.fullmatch(DRIVER_VERSION_PATTERN, driver_version)
        or type(revision) is not int
        or not 1 <= revision <= 999999
    ):
        raise ValueError("invalid revision identity")
    return f"rev_{driver_version}-{revision}"


def parse_revision_sort_key(rev_dir: str) -> tuple[tuple[int, ...], int]:
    match = REV_DIR_RE.fullmatch(rev_dir)
    if not match:
        raise ValueError("invalid revision directory name")
    driver_parts = tuple(int(part) for part in match.group(1).split("."))
    return driver_parts, int(match.group(2))


def parse_sysupdate_sums(raw: bytes) -> tuple[str | None, dict[str, dict[str, str]]]:
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as error:
        raise ValueError("non-ASCII SHA256SUMS") from error
    if not text or not text.endswith("\n"):
        raise ValueError("invalid SHA256SUMS format")
    best_before: str | None = None
    revisions: dict[str, dict[str, str]] = {}
    for line in text.splitlines():
        match = re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", line)
        if not match:
            raise ValueError("invalid SHA256SUMS line")
        digest, relpath = match.groups()
        bb_match = BEST_BEFORE_RE.fullmatch(relpath)
        if bb_match:
            if best_before is not None:
                raise ValueError("duplicate BEST-BEFORE entry")
            if digest not in (ZERO_HASH, EMPTY_SHA256):
                raise ValueError("invalid BEST-BEFORE digest")
            datetime.date.fromisoformat(bb_match.group(1))
            best_before = bb_match.group(1)
            continue
        if (
            relpath.startswith(("/", "./", "../"))
            or "\\" in relpath
            or "%" in relpath
            or "//" in relpath
            or "/./" in relpath
            or "/../" in relpath
        ):
            raise ValueError("unsafe SHA256SUMS path")
        parts = relpath.split("/")
        if len(parts) != 2:
            raise ValueError("invalid SHA256SUMS path depth")
        rev_dir, filename = parts
        if not REV_DIR_RE.fullmatch(rev_dir) or filename not in REVISION_NAMES:
            raise ValueError("invalid SHA256SUMS entry")
        entries = revisions.setdefault(rev_dir, {})
        if filename in entries:
            raise ValueError("duplicate SHA256SUMS entry")
        entries[filename] = digest
    if not revisions:
        raise ValueError("empty SHA256SUMS")
    for entries in revisions.values():
        if set(entries) != REVISION_NAMES:
            raise ValueError("incomplete revision in SHA256SUMS")
    return best_before, revisions


def best_before_line(expiry: datetime.date) -> str:
    return f"{EMPTY_SHA256}  BEST-BEFORE-{expiry.isoformat()}\n"


def merge_sysupdate_sums(
    new_rev_dir: str,
    new_hashes: dict[str, str],
    *,
    existing_sums: bytes | None = None,
    best_before: datetime.date | None = None,
    max_revisions: int = DEFAULT_MAX_REVISIONS,
) -> bytes:
    if (
        not REV_DIR_RE.fullmatch(new_rev_dir)
        or set(new_hashes) != REVISION_NAMES
        or any(
            not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
            for digest in new_hashes.values()
        )
        or type(max_revisions) is not int
        or max_revisions < 1
    ):
        raise ValueError("invalid sysupdate revision inputs")
    revisions: dict[str, dict[str, str]] = {}
    if existing_sums is not None:
        _existing_bb, existing_revs = parse_sysupdate_sums(existing_sums)
        if new_rev_dir in existing_revs:
            if existing_revs[new_rev_dir] != new_hashes:
                raise ValueError("conflicting digest for existing revision")
        elif parse_revision_sort_key(new_rev_dir) <= max(
            map(parse_revision_sort_key, existing_revs)
        ):
            raise ValueError("new revision sorts below the newest published one")
        revisions.update(existing_revs)
    revisions[new_rev_dir] = dict(new_hashes)
    kept_revs = sorted(revisions, key=parse_revision_sort_key, reverse=True)[
        :max_revisions
    ]
    if best_before is None:
        best_before = datetime.datetime.now(datetime.UTC).date() + datetime.timedelta(
            days=DEFAULT_BEST_BEFORE_DAYS
        )
    lines = [best_before_line(best_before)]
    entries = sorted(
        (f"{rev_dir}/{name}", revisions[rev_dir][name])
        for rev_dir in kept_revs
        for name in REVISION_NAMES
    )
    for relpath, digest in entries:
        lines.append(f"{digest}  {relpath}\n")
    return "".join(lines).encode("ascii")


def next_revision(driver_version: str, existing_sums: bytes | None) -> int:
    if existing_sums is None:
        return 1
    published = [
        parse_revision_sort_key(rev_dir)
        for rev_dir in parse_sysupdate_sums(existing_sums)[1]
    ]
    driver = tuple(int(part) for part in driver_version.split("."))
    return (
        max((revision for key, revision in published if key == driver), default=0) + 1
    )


def check_index_successor(
    new_sums: bytes, new_rev_dir: str, live_sums: bytes | None
) -> None:
    """Reject a signed index that would drop or alter what is already live."""
    new_best_before, new_revs = parse_sysupdate_sums(new_sums)
    if new_best_before is None:
        raise ValueError("SHA256SUMS lacks BEST-BEFORE")
    if len(new_revs) > DEFAULT_MAX_REVISIONS or new_rev_dir not in new_revs:
        raise ValueError("invalid revision set in new index")
    live_best_before, live_revs = (
        parse_sysupdate_sums(live_sums) if live_sums is not None else (None, {})
    )
    if set(new_revs) - set(live_revs) - {new_rev_dir}:
        raise ValueError("new index lists revisions that are not published")
    if not live_revs:
        return
    if live_best_before is not None and new_best_before < live_best_before:
        raise ValueError("new index expires before the published one")
    if new_rev_dir not in live_revs and parse_revision_sort_key(new_rev_dir) <= max(
        map(parse_revision_sort_key, live_revs)
    ):
        raise ValueError("new revision sorts below the newest published one")
    oldest_kept = min(map(parse_revision_sort_key, new_revs))
    for rev_dir, entries in live_revs.items():
        if rev_dir in new_revs:
            if new_revs[rev_dir] != entries:
                raise ValueError("new index changes a published revision")
        elif (
            len(new_revs) < DEFAULT_MAX_REVISIONS
            or parse_revision_sort_key(rev_dir) >= oldest_kept
        ):
            raise ValueError("new index drops a published revision")


def _fetch_https_bytes(
    base_url: str, key: str, *, max_bytes: int = MAX_INDEX_BYTES, timeout: int = 60
) -> bytes | None:
    url = urlsplit(base_url)
    if (
        url.scheme not in ("http", "https")
        or not url.hostname
        or url.username
        or url.password
        or url.query
        or url.fragment
        or not key
        or any(part in ("", ".", "..") for part in key.split("/"))
        or not re.fullmatch(r"[A-Za-z0-9_./+~-]+", key)
    ):
        raise ValueError("invalid index URL")
    if url.scheme == "http":
        try:
            loopback = ipaddress.ip_address(url.hostname).is_loopback
        except ValueError:
            loopback = url.hostname == "localhost"
        if not loopback:
            raise ValueError("insecure index URL")
    base_path = url.path.rstrip("/")
    request_path = base_path + "/" + quote(key, safe="/-_.~")
    cls = (
        http.client.HTTPSConnection
        if url.scheme == "https"
        else http.client.HTTPConnection
    )
    connection = cls(url.hostname, url.port, timeout=timeout)
    try:
        connection.request("GET", request_path, headers={"Host": url.netloc})
        response = connection.getresponse()
        if response.status == 404:
            return None
        if response.status != 200:
            raise ValueError(f"failed to fetch existing index ({response.status})")
        chunks = []
        total = 0
        while chunk := response.read(min(65536, max_bytes + 1 - total)):
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("existing index exceeds size limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        connection.close()


def _verify_detached_gpg(
    data_path: Path,
    sig_path: Path,
    keyring: Path,
    home_parent: Path,
    *,
    expected_fingerprint: str | None = None,
) -> tuple[str, str]:
    home = Path(tempfile.mkdtemp(prefix=".gpg-verify-", dir=home_parent))
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "HOME": str(home),
        "GNUPGHOME": str(home),
        "LC_ALL": "C",
    }
    try:
        (home / "gpg-agent.conf").write_text(
            "allow-loopback-pinentry\npinentry-program /bin/false\n"
        )
        with _open_regular(keyring) as stream:
            key_bytes = stream.read(4 << 20)
        imported = subprocess.run(
            ["gpg", "--batch", "--no-tty", "--pinentry-mode", "loopback", "--import"],
            input=key_bytes,
            env=env,
            capture_output=True,
            timeout=30,
            check=False,
        )
        if imported.returncode:
            raise ValueError("keyring import failed")
        verified = subprocess.run(
            [
                "gpg",
                "--batch",
                "--no-tty",
                "--pinentry-mode",
                "loopback",
                "--status-fd",
                "1",
                "--verify",
                str(sig_path),
                str(data_path),
            ],
            env=env,
            capture_output=True,
            timeout=30,
            check=False,
        )
        lines = [
            line.split()
            for line in verified.stdout.decode("ascii", "replace").splitlines()
            if line.startswith("[GNUPG:] ")
        ]
        bad = {
            "EXPKEYSIG",
            "EXPSIG",
            "REVKEYSIG",
            "KEYEXPIRED",
            "SIGEXPIRED",
            "BADSIG",
            "ERRSIG",
            "NO_PUBKEY",
        }
        valid = [line for line in lines if len(line) > 2 and line[1] == "VALIDSIG"]
        if (
            verified.returncode
            or len(valid) != 1
            or any(len(line) > 1 and line[1] in bad for line in lines)
        ):
            raise ValueError("existing index signature invalid")
        signers = (valid[0][2], valid[0][-1])
        if expected_fingerprint is not None and expected_fingerprint not in signers:
            raise ValueError("existing index signer mismatch")
        return signers
    finally:
        subprocess.run(
            ["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        shutil.rmtree(home, ignore_errors=True)


def fetch_verified_existing_sums(
    base_url: str,
    prefix: str,
    keyring: Path,
    home_parent: Path,
    *,
    expected_fingerprint: str,
    timeout: int = 60,
) -> bytes | None:
    sums = _fetch_https_bytes(base_url, f"{prefix}/SHA256SUMS", timeout=timeout)
    sig = _fetch_https_bytes(base_url, f"{prefix}/SHA256SUMS.gpg", timeout=timeout)
    if sums is None and sig is None:
        return None
    if sums is None or sig is None:
        raise ValueError("incomplete existing sysupdate index")
    with tempfile.TemporaryDirectory(prefix=".existing-sums-", dir=home_parent) as tmp:
        stage = Path(tmp)
        sums_path = stage / "SHA256SUMS"
        sig_path = stage / "SHA256SUMS.gpg"
        sums_path.write_bytes(sums)
        sig_path.write_bytes(sig)
        _verify_detached_gpg(
            sums_path,
            sig_path,
            keyring,
            stage,
            expected_fingerprint=expected_fingerprint,
        )
    _best_before, revisions = parse_sysupdate_sums(sums)
    # The signature does not name the prefix, so an index signed for another
    # kernel or certificate would verify here.
    parts = prefix.split("/")
    for rev_dir, entries in revisions.items():
        binding_bytes = _fetch_https_bytes(
            base_url, f"{prefix}/{rev_dir}/binding.json", timeout=timeout
        )
        if (
            binding_bytes is None
            or hashlib.sha256(binding_bytes).hexdigest() != entries["binding.json"]
        ):
            raise ValueError(f"existing revision {rev_dir} is not under this prefix")
        binding = json.loads(binding_bytes)
        if (
            len(parts) != 6
            or not isinstance(binding, dict)
            or binding.get("channel") != parts[1]
            or binding.get("kernel") != parts[3]
            or ARCH_TO_SYSUPDATE.get(binding.get("architecture")) != parts[4]
            or str(binding.get("module_signing_cert_sha256"))[:16] != parts[5]
        ):
            raise ValueError(f"existing revision {rev_dir} is not under this prefix")
    return sums


def sign_sysupdate_sums(
    sums_bytes: bytes,
    directory: Path,
    signing_key: bytes,
    fingerprint: str,
    passphrase: str,
    keyring: Path,
) -> bytes:
    home = Path(tempfile.mkdtemp(prefix=".gpg-sign-", dir=directory))
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "HOME": str(home),
        "GNUPGHOME": str(home),
        "LC_ALL": "C",
    }
    try:
        (home / "gpg-agent.conf").write_text(
            "allow-loopback-pinentry\npinentry-program /bin/false\n"
        )
        sums_path = home / "SHA256SUMS"
        sig_path = home / "SHA256SUMS.gpg"
        sums_path.write_bytes(sums_bytes)
        imported = subprocess.run(
            [
                "gpg",
                "--batch",
                "--yes",
                "--no-tty",
                "--pinentry-mode",
                "loopback",
                "--import",
            ],
            input=signing_key,
            env=env,
            capture_output=True,
            timeout=30,
            check=False,
        )
        if imported.returncode:
            raise ValueError("OpenPGP key import failed")
        signed = subprocess.run(
            [
                "gpg",
                "--batch",
                "--yes",
                "--no-tty",
                "--pinentry-mode",
                "loopback",
                "--passphrase-fd",
                "0",
                "--local-user",
                fingerprint,
                "--output",
                str(sig_path),
                "--detach-sign",
                str(sums_path),
            ],
            input=passphrase.encode() + b"\n",
            env=env,
            capture_output=True,
            timeout=30,
            check=False,
        )
        if signed.returncode:
            raise ValueError("OpenPGP SHA256SUMS signing failed")
        _verify_detached_gpg(
            sums_path,
            sig_path,
            keyring,
            directory,
            expected_fingerprint=fingerprint,
        )
        return sig_path.read_bytes()
    finally:
        subprocess.run(
            ["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        shutil.rmtree(home, ignore_errors=True)


def cmd_snapshot_and_bundle(args: argparse.Namespace) -> None:
    import nvidia_testing_binding as binding
    import nvidia_testing_snapshot as snapshot

    if (
        not re.fullmatch(r"(?:[0-9]+\.[0-9]{8}\.[0-9]+|45\.[0-9a-f]{12})", args.version)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", args.kernel)
        or ".." in args.kernel
        or (args.revision is not None and not 1 <= args.revision <= 999999)
        or not 1 <= args.best_before_days <= 365
        or args.run_id < 1
        or args.run_attempt < 1
    ):
        raise ValueError("invalid bundle identity")
    cert_path = Path(args.cert)
    verify_certificate(cert_path)
    cert_sha256 = binding.cert_sha256(cert_path)
    os_version_id = args.version.split(".", 1)[0]
    channel = DEFAULT_SYSUPDATE_CHANNEL
    bucket = os.environ["TESTING_FEATURE_R2_BUCKET"]
    if bucket != "luminusos-testing-features":
        raise ValueError("invalid testing feature bucket")
    endpoint = os.environ.get("TESTING_FEATURE_R2_ENDPOINT")
    if endpoint is None:
        endpoint = f"https://{os.environ['TESTING_FEATURE_R2_ACCOUNT_ID']}.r2.cloudflarestorage.com"
    access_key = (
        os.environ.get("TESTING_FEATURE_R2_ACCESS_KEY_ID")
        or os.environ["AWS_ACCESS_KEY_ID"]
    )
    secret_key = (
        os.environ.get("TESTING_FEATURE_R2_SECRET_ACCESS_KEY")
        or os.environ["AWS_SECRET_ACCESS_KEY"]
    )
    token = os.environ.get("AWS_SESSION_TOKEN", "")
    signing_key = os.environ["TESTING_FEATURE_OPENPGP_KEY"].encode()
    passphrase = os.environ["TESTING_FEATURE_OPENPGP_PASSPHRASE"]
    fingerprint = os.environ["TESTING_FEATURE_OPENPGP_FINGERPRINT"]
    hashes = {
        "early.cpio.gz": args.early_sha256,
        "runtime.raw": args.runtime_sha256,
        "source-and-notices.tar.gz": args.source_sha256,
        "pair-manifest.json": args.manifest_sha256,
    }
    key = f"nvidia-testing-bundles/{args.version}/{args.kernel}/{args.run_id}/{args.run_attempt}/nvidia-testing-bundle.tar"
    output_line("bundle_key", key)
    root = Path(__file__).resolve().parents[3]
    with tempfile.TemporaryDirectory(prefix="nvidia-handoff-") as temporary:
        directory = Path(temporary)
        home = directory / "gpg"
        home.mkdir(mode=0o700)
        env = {
            "PATH": os.environ.get("PATH", os.defpath),
            "HOME": str(home),
            "GNUPGHOME": str(home),
        }
        try:
            archive = directory / "signed-pair.tar"
            download_r2_verified(
                endpoint,
                bucket,
                args.signed_key,
                archive,
                args.signed_sha256,
                args.signed_size,
                access_key,
                secret_key,
                token=token,
            )
            source = directory / "signed"
            extract_archive(archive, source, hashes)
            snapshot_dir = directory / "snapshot"
            document = snapshot.build_nvidia_testing_snapshot(
                source / "pair-manifest.json",
                source,
                snapshot_dir,
                signing_key=signing_key,
                expected_gpg_pubkey_path=args.keyring,
                expected_gpg_fingerprint=fingerprint,
                execution={
                    "repository": args.repository,
                    "workflow": args.workflow,
                    "sha": args.sha,
                    "run_id": args.run_id,
                    "run_attempt": args.run_attempt,
                },
                passphrase=passphrase,
            )
            if (
                document["version"] != args.version
                or document["kernel_release"] != args.kernel
            ):
                raise ValueError("snapshot identity mismatch")
            binding_dir = directory / "binding"
            binding_dir.mkdir(mode=0o700)
            binding.build_binding(
                snapshot_dir,
                output_dir=binding_dir,
                keyring=args.keyring,
                image_digest=args.image_digest,
                architecture="x86_64",
                signing_key=signing_key,
                passphrase=passphrase,
            )
            store = directory / "store"
            store.mkdir(mode=0o700)
            subprocess.run(
                [
                    sys.executable,
                    str(
                        root
                        / "editions/workstation/files/system/usr/libexec/luminusos/nvidia-pair"
                    ),
                    "publish",
                    "--source",
                    str(snapshot_dir),
                    "--binding",
                    str(binding_dir / "binding.json"),
                    "--binding-sig",
                    str(binding_dir / "binding.json.gpg"),
                    "--keyring",
                    str(args.keyring),
                    "--store",
                    str(store),
                    "--expected-image-digest",
                    args.image_digest,
                    "--expected-architecture",
                    "x86_64",
                    "--expected-kernel",
                    args.kernel,
                    "--expected-version",
                    args.version,
                ],
                check=True,
                env=env,
            )
            verified = directory / "verified"
            subprocess.run(
                [
                    sys.executable,
                    str(
                        root
                        / "editions/workstation/files/system/usr/libexec/luminusos/verify-pair"
                    ),
                    "--store",
                    str(store),
                    "--digest",
                    args.image_digest,
                    "--kernel",
                    args.kernel,
                    "--arch",
                    "x86_64",
                    "--keyring",
                    str(args.keyring),
                    "--snapshot-dir",
                    str(verified),
                ],
                check=True,
                env=env,
            )
            prefix = sysupdate_prefix(channel, args.kernel, "x86_64", cert_sha256)
            existing_sums = (
                fetch_verified_existing_sums(
                    args.existing_index_base_url,
                    prefix,
                    Path(args.keyring),
                    directory,
                    expected_fingerprint=fingerprint,
                )
                if args.existing_index_base_url
                else None
            )
            revision = args.revision
            if revision is None:
                revision = next_revision(document["driver_version"], existing_sums)
            rev_dir = revision_dir_name(document["driver_version"], revision)
            sysupdate_dir = directory / "sysupdate-binding"
            sysupdate_dir.mkdir(mode=0o700)
            binding.build_binding_v2(
                snapshot_dir,
                output_dir=sysupdate_dir,
                keyring=args.keyring,
                channel=channel,
                revision=revision,
                architecture="x86_64",
                os_version_id=os_version_id,
                module_signing_cert_sha256=cert_sha256,
                signing_key=signing_key,
                passphrase=passphrase,
            )
            for name in ("binding.json", "binding.json.gpg"):
                shutil.copyfile(
                    sysupdate_dir / name, verified / (SYSUPDATE_MEMBER_PREFIX + name)
                )
            rev_hashes = {}
            for name in REVISION_NAMES:
                member = (
                    SYSUPDATE_MEMBER_PREFIX + name
                    if name.startswith("binding.")
                    else name
                )
                served = verified / member
                if name in SYSUPDATE_WRAPPED_NAMES:
                    served = directory / f"served-{name}"
                    sysupdate_wrap(verified / member, served)
                with _open_regular(served) as stream:
                    rev_hashes[name] = hashlib.file_digest(stream, "sha256").hexdigest()
            parent_sums = merge_sysupdate_sums(
                rev_dir,
                rev_hashes,
                existing_sums=existing_sums,
                best_before=datetime.datetime.now(datetime.UTC).date()
                + datetime.timedelta(days=args.best_before_days),
            )
            (verified / (SYSUPDATE_MEMBER_PREFIX + "SHA256SUMS")).write_bytes(
                parent_sums
            )
            (verified / (SYSUPDATE_MEMBER_PREFIX + "SHA256SUMS.gpg")).write_bytes(
                sign_sysupdate_sums(
                    parent_sums,
                    directory,
                    signing_key,
                    fingerprint,
                    passphrase,
                    Path(args.keyring),
                )
            )
            bundle = directory / "nvidia-testing-bundle.tar"
            pack_archive(verified, bundle, BUNDLE_NAMES)
            with _open_regular(bundle) as stream:
                bundle_sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
            artifacts = {}
            for name in sorted(BUNDLE_NAMES):
                with _open_regular(verified / name) as stream:
                    artifacts[name] = hashlib.file_digest(stream, "sha256").hexdigest()
            receipt = {
                "bundle_key": key,
                "bundle_sha256": bundle_sha256,
                "bundle_size": bundle.stat().st_size,
                "artifacts": artifacts,
                "channel": channel,
                "driver_version": document["driver_version"],
                "revision": revision,
                "os_version_id": os_version_id,
                "module_signing_cert_sha256": cert_sha256,
                "sysupdate_prefix": prefix,
                "revision_dir": rev_dir,
                "version": args.version,
                "kernel": args.kernel,
                "image_digest": args.image_digest,
            }
            lines = "".join(
                output_line(name, value)
                for name, value in (
                    ("bundle_key", key),
                    ("bundle_sha256", bundle_sha256),
                    ("bundle_size", str(receipt["bundle_size"])),
                )
            )
            upload_r2_immutable(
                endpoint, bucket, key, bundle, access_key, secret_key, token=token
            )
            with Path(args.receipt_out).open("x", encoding="utf-8") as stream:
                json.dump(receipt, stream, sort_keys=True, indent=2)
                stream.write("\n")
            with Path(args.github_output).open("a", encoding="utf-8") as stream:
                stream.write(lines)
        finally:
            subprocess.run(
                ["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )


def main(argv: list[str] | None = None) -> None:
    root = Path(__file__).resolve().parents[3]
    default_cert = str(
        root
        / "editions/workstation/files/system/usr/share/luminusos/secureboot/nvidia-module-signing.der"
    )
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    sign = commands.add_parser("sign-and-stage")
    for name in (
        "target-json",
        "image-receipt-json",
        "expected-image-receipt-json",
        "expected-repository-id",
        "expected-repository",
        "expected-workflow-ref",
        "expected-ref",
        "expected-sha",
        "expected-run-id",
        "expected-run-attempt",
        "expected-version",
        "sign-file",
        "key-file",
        "cert",
        "github-output",
    ):
        sign.add_argument("--" + name, required=True)
    sign.add_argument("--verified-archive")
    sign.add_argument("--expected-archive-sha256")
    sign.add_argument("--expected-manifest-sha256")
    sign.add_argument("--run-id", type=int, required=True)
    sign.add_argument("--run-attempt", type=int, required=True)
    sign.set_defaults(func=cmd_sign_and_stage)
    command = commands.add_parser("snapshot-and-bundle")
    for name in (
        "signed-key",
        "signed-sha256",
        "early-sha256",
        "runtime-sha256",
        "source-sha256",
        "manifest-sha256",
        "image-digest",
        "version",
        "kernel",
        "repository",
        "workflow",
        "sha",
        "keyring",
        "receipt-out",
        "github-output",
    ):
        command.add_argument("--" + name, required=True)
    command.add_argument("--revision", type=int)
    command.add_argument("--cert", default=default_cert)
    command.add_argument("--existing-index-base-url", default="")
    command.add_argument(
        "--best-before-days", type=int, default=DEFAULT_BEST_BEFORE_DAYS
    )
    for name in ("signed-size", "run-id", "run-attempt"):
        command.add_argument("--" + name, type=int, required=True)
    command.set_defaults(func=cmd_snapshot_and_bundle)
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
