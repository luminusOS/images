"""Offline assembly and verification of the NVIDIA early-boot overlay.

The overlay is a canonical ``newc`` cpio archive, gzip-compressed with a zero
timestamp and no file name. It holds the four signed ``.ko`` files and the two
GA10x firmware blobs, and nothing else.

Modules and firmware sit where the early-boot consumer looks for them:
``usr/lib/modules/<kernel>/extra/nvidia/`` and
``usr/lib/firmware/nvidia/<driver>/``.

The gzip stream is reproducible for one zlib implementation and version: the
header carries no name or timestamp, but another zlib build (for example
zlib-ng) may compress the same cpio to different bytes. ``verify_early_cpio_gz``
therefore checks the canonical cpio content, not the gzip bytes; pin the digest
of the archive that was actually produced.

A module trailer check proves that a signature blob is appended, not that the
signature is valid. Inputs must already have passed the protected signing and
admission checks.

SIGTERM handling: ``build`` runs on the main thread, blocks SIGTERM while it
creates its private staging directory and while it publishes, and removes the
staging directory on every exit path it can observe. Residual windows that no
user-space code can close: SIGKILL, power loss or a kernel panic can leave a
``.nvidia-early-*`` directory behind, and SIGTERM delivered after the output
was hard-linked leaves a complete, valid output while ``build`` raises
``InterruptedError``. The output is never partial.
"""

import contextlib
import gzip
import hashlib
import os
import re
import shutil
import signal
import stat
import tarfile
import tempfile
import threading
import zlib
from pathlib import Path

MODULES = frozenset(
    f"{name}.ko" for name in ("nvidia", "nvidia-drm", "nvidia-modeset", "nvidia-uvm")
)
FIRMWARE = frozenset(("gsp_ga10x.bin", "ucodes_ga10x.bin"))
SIGNATURE = b"~Module signature appended~\n"
DRIVER = "620.70.06"
KERNEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}")
DRIVER_RE = re.compile(r"[0-9]+(?:\.[0-9]+)+")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
MODULE_LIMIT = 128 << 20
FIRMWARE_LIMIT = 256 << 20
TARBALL_LIMIT = 512 << 20
METADATA_LIMIT = 1 << 20
FIRMWARE_TAR_OVERHEAD = 4 << 20
FIRMWARE_TAR_MEMBER_LIMIT = 32
EARLY_COMPRESSED_LIMIT = 768 << 20
EARLY_UNCOMPRESSED_LIMIT = 1280 << 20
CPIO_HEADER = 110
CPIO_NAME_LIMIT = 1024
CHUNK = 1 << 20
FILE_MODE = stat.S_IFREG | 0o644
DIRECTORY_MODE = stat.S_IFDIR | 0o755
OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def _terminated(signum, frame):
    raise InterruptedError("assembly interrupted")


@contextlib.contextmanager
def sigterm_guard():
    if threading.current_thread() is not threading.main_thread():
        raise ValueError("this operation must run on the main thread")
    previous = signal.signal(signal.SIGTERM, _terminated)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


@contextlib.contextmanager
def sigterm_blocked():
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


class InputSizeError(ValueError):
    """An input file is empty or larger than its explicit limit."""


def open_regular(path, limit, *, dir_fd=None):
    try:
        fd = os.open(path, OPEN_FLAGS, dir_fd=dir_fd)
    except InterruptedError:
        raise
    except OSError as error:
        raise ValueError(f"cannot open {path}: {error.strerror}") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"not a regular file: {path}")
        if not 0 < info.st_size <= limit:
            raise InputSizeError(f"size of {path} outside 1..{limit}")
        return os.fdopen(fd, "rb"), info.st_size
    except BaseException:
        os.close(fd)
        raise


def _read(path, limit):
    stream, size = open_regular(path, limit)
    with stream:
        data = stream.read(limit + 1)
    if len(data) != size:
        raise ValueError(f"input changed while reading: {path}")
    return data


def _directory(path, names, limit):
    if path.is_symlink() or not path.is_dir():
        raise ValueError(f"input directory is missing or a symlink: {path}")
    if {item.name for item in path.iterdir()} != names:
        raise ValueError(f"unexpected files in {path}")
    return {name: _read(path / name, limit) for name in sorted(names)}


def _firmware_layout():
    wrapper = f"nvidia-firmware-ga10x-{DRIVER}"
    blob_dir = f"{wrapper}/usr/lib/firmware/nvidia/{DRIVER}"
    license_dir = f"{wrapper}/usr/share/licenses/nvidia-{DRIVER}"
    directories = {
        wrapper,
        f"{wrapper}/usr",
        f"{wrapper}/usr/lib",
        f"{wrapper}/usr/lib/firmware",
        f"{wrapper}/usr/lib/firmware/nvidia",
        blob_dir,
        f"{wrapper}/usr/share",
        f"{wrapper}/usr/share/licenses",
        license_dir,
    }
    metadata = {
        f"{wrapper}/.build-info",
        f"{wrapper}/SHA256SUMS",
        f"{license_dir}/LICENSE",
    }
    blobs = {f"{blob_dir}/{name}": name for name in FIRMWARE}
    return directories, metadata, blobs


def _firmware(path):
    """Return the GA10x blobs from a directory or the packaged tarball.

    The tarball layout is the one ``package-nvidia.sh`` writes: GNU tar output
    rooted at ``nvidia-firmware-ga10x-<driver>/``, holding the two blobs under
    ``usr/lib/firmware/nvidia/<driver>/`` plus ``.build-info``, ``SHA256SUMS``
    and ``usr/share/licenses/nvidia-<driver>/LICENSE``. The metadata files are
    size-checked and otherwise ignored; only the blobs reach the overlay. Any
    other member, a missing member or a duplicate is refused.
    """
    if path.is_dir() and not path.is_symlink():
        return _directory(path, FIRMWARE, FIRMWARE_LIMIT)
    directories, metadata, blobs = _firmware_layout()
    expected = directories | metadata | set(blobs)
    unpacked_limit = (
        2 * FIRMWARE_LIMIT + len(metadata) * METADATA_LIMIT + FIRMWARE_TAR_OVERHEAD
    )
    found = {}
    seen = set()
    stream, size = open_regular(path, TARBALL_LIMIT)
    with stream:
        reader = GzipReader(stream, size, unpacked_limit)
        try:
            with tarfile.open(fileobj=GzipTarStream(reader), mode="r|") as tar:
                for member in tar:
                    name = member.name
                    if len(seen) >= FIRMWARE_TAR_MEMBER_LIMIT:
                        raise ValueError("too many firmware archive members")
                    if name in seen:
                        raise ValueError(f"duplicate firmware archive member: {name!r}")
                    seen.add(name)
                    if name in directories and member.isdir():
                        continue
                    if name in metadata and member.isreg():
                        if not 0 < member.size <= METADATA_LIMIT:
                            raise ValueError(f"invalid size for {name!r}")
                        continue
                    if name in blobs and member.isreg():
                        if not 0 < member.size <= FIRMWARE_LIMIT:
                            raise ValueError(f"invalid firmware size: {name!r}")
                        data = tar.extractfile(member).read(member.size + 1)
                        if len(data) != member.size:
                            raise ValueError("truncated firmware")
                        found[blobs[name]] = data
                        continue
                    raise ValueError(f"unexpected firmware archive member: {name!r}")
        except tarfile.TarError as error:
            raise ValueError(f"invalid firmware archive: {error}") from error
        reader.finish()
    if seen != expected:
        raise ValueError(
            f"incomplete firmware archive: missing {sorted(expected - seen)}"
        )
    return found


def _entry(name, data, mode, inode):
    encoded = name.encode() + b"\0"
    fields = (inode, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(encoded), 0)
    header = b"070701" + b"".join(f"{value:08x}".encode() for value in fields)
    result = header + encoded
    result += b"\0" * (-len(result) % 4)
    result += data
    return result + b"\0" * (-len(result) % 4)


def _tree(kernel_release, driver_version):
    modules = f"usr/lib/modules/{kernel_release}/extra/nvidia"
    firmware = f"usr/lib/firmware/nvidia/{driver_version}"
    files = {f"{modules}/{name}": "module" for name in MODULES}
    files.update({f"{firmware}/{name}": "firmware" for name in FIRMWARE})
    directories = set()
    for name in files:
        parent = Path(name).parent
        while str(parent) != ".":
            directories.add(str(parent))
            parent = parent.parent
    return directories, files


def build(modules, firmware, kernel_release, output):
    modules, firmware, output = Path(modules), Path(firmware), Path(output)
    if not KERNEL_RE.fullmatch(kernel_release):
        raise ValueError("invalid kernel release")
    with sigterm_guard():
        scratch = None
        try:
            with sigterm_blocked():
                scratch = tempfile.mkdtemp(prefix=".nvidia-early-", dir=output.parent)
            mod = _directory(modules, MODULES, MODULE_LIMIT)
            if any(not data.endswith(SIGNATURE) for data in mod.values()):
                raise ValueError("unsigned module")
            blobs = _firmware(firmware)
            directories, kinds = _tree(kernel_release, DRIVER)
            contents = {}
            for path, kind in kinds.items():
                source = mod if kind == "module" else blobs
                contents[path] = source[path.rsplit("/", 1)[1]]
            staged = Path(scratch) / "early.cpio.gz"
            with (
                staged.open("xb") as raw,
                gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz,
            ):
                for inode, name in enumerate(sorted(directories | set(contents)), 1):
                    if name in directories:
                        gz.write(_entry(name, b"", DIRECTORY_MODE, inode))
                    else:
                        gz.write(_entry(name, contents[name], FILE_MODE, inode))
                gz.write(_entry("TRAILER!!!", b"", 0, 0))
            _finalize(staged)
            with sigterm_blocked():
                os.link(staged, output, follow_symlinks=False)
                sync_directory(output.parent)
        finally:
            if scratch is not None:
                with sigterm_blocked():
                    shutil.rmtree(scratch, ignore_errors=True)


def _finalize(path):
    fd = os.open(path, OPEN_FLAGS)
    try:
        os.fchmod(fd, 0o644)
        os.fsync(fd)
    finally:
        os.close(fd)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class GzipReader:
    """Bounded single-member gzip reader that tracks the compressed digest.

    ``read`` demands exact lengths; ``read_some`` returns what is available.
    ``finish`` requires only zero bytes after the payload and no data after the
    gzip member.
    """

    def __init__(self, stream, size, uncompressed_limit):
        self.stream = stream
        self.size = size
        self.limit = uncompressed_limit
        self.inflater = zlib.decompressobj(wbits=31)
        self.buffer = bytearray()
        self.total = 0
        self.consumed = 0
        self.digest = hashlib.sha256()

    def _more(self):
        chunk = self.inflater.unconsumed_tail
        if not chunk:
            chunk = self.stream.read(CHUNK // 16)
            if not chunk:
                raise ValueError("truncated gzip stream")
            self.consumed += len(chunk)
            self.digest.update(chunk)
        try:
            out = self.inflater.decompress(chunk, CHUNK)
        except zlib.error as error:
            raise ValueError(f"invalid gzip stream: {error}") from error
        self.total += len(out)
        if self.total > self.limit:
            raise ValueError("uncompressed size exceeds limit")
        self.buffer += out

    def read(self, count):
        while len(self.buffer) < count:
            if self.inflater.eof:
                raise ValueError("truncated archive stream")
            self._more()
        data = bytes(self.buffer[:count])
        del self.buffer[:count]
        return data

    def read_some(self, count):
        while not self.buffer and not self.inflater.eof:
            self._more()
        data = bytes(self.buffer[:count])
        del self.buffer[:count]
        return data

    def zeros(self, count):
        if any(self.read(count)):
            raise ValueError("non-zero cpio padding")

    def finish(self):
        while True:
            if any(self.buffer):
                raise ValueError("data after end of archive")
            self.buffer.clear()
            if self.inflater.eof:
                break
            self._more()
        if self.inflater.unused_data or self.stream.read(1):
            raise ValueError("trailing data after gzip stream")
        if self.consumed != self.size:
            raise ValueError("input changed while reading")
        return self.digest.hexdigest()


class GzipTarStream:
    """File-like adapter for ``tarfile`` stream mode over a ``GzipReader``.

    ``tarfile`` asks for fixed-size blocks and expects a short read at the end of
    the data, whatever blocking factor produced the archive. The reader's
    uncompressed limit still applies to every byte.
    """

    def __init__(self, reader):
        self.reader = reader

    def read(self, size):
        if size <= 0:
            raise ValueError("bounded reads only")
        chunks = []
        while size > 0:
            data = self.reader.read_some(size)
            if not data:
                break
            chunks.append(data)
            size -= len(data)
        return b"".join(chunks)


def _header(raw):
    if raw[:6] != b"070701":
        raise ValueError("unsupported cpio format")
    fields = []
    for offset in range(6, CPIO_HEADER, 8):
        text = raw[offset : offset + 8]
        if not re.fullmatch(rb"[0-9a-fA-F]{8}", text):
            raise ValueError("malformed cpio header")
        fields.append(int(text, 16))
    names = [
        "inode",
        "mode",
        "uid",
        "gid",
        "nlink",
        "mtime",
        "size",
        "devmajor",
        "devminor",
        "rdevmajor",
        "rdevminor",
        "namesize",
        "check",
    ]
    return dict(zip(names, fields, strict=True))


def _entry_name(raw):
    if not raw or raw[-1] != 0 or b"\0" in raw[:-1]:
        raise ValueError("malformed cpio name")
    try:
        name = raw[:-1].decode("ascii")
    except UnicodeDecodeError as error:
        raise ValueError("non-ASCII cpio name") from error
    if name == "TRAILER!!!":
        return name
    parts = name.split("/")
    if "\\" in name or any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"unsafe cpio path: {name!r}")
    return name


def verify_early_cpio_gz(
    path,
    *,
    expected_kernel_release,
    expected_driver_version=DRIVER,
    expected_module_sha256=None,
    max_compressed_bytes=EARLY_COMPRESSED_LIMIT,
    max_uncompressed_bytes=EARLY_UNCOMPRESSED_LIMIT,
    dir_fd=None,
):
    if not KERNEL_RE.fullmatch(expected_kernel_release):
        raise ValueError("invalid expected kernel release")
    if not DRIVER_RE.fullmatch(expected_driver_version):
        raise ValueError("invalid expected driver version")
    if expected_module_sha256 is not None and (
        set(expected_module_sha256) != MODULES
        or not all(
            isinstance(value, str) and SHA256_RE.fullmatch(value)
            for value in expected_module_sha256.values()
        )
    ):
        raise ValueError("expected module digests must cover exactly the modules")
    directories, kinds = _tree(expected_kernel_release, expected_driver_version)
    try:
        stream, size = open_regular(path, max_compressed_bytes, dir_fd=dir_fd)
    except InputSizeError as error:
        raise InputSizeError(f"compressed size outside limit: {error}") from error
    with stream:
        inflate = GzipReader(stream, size, max_uncompressed_bytes)
        seen = set()
        modules = {}
        firmware = {}
        while True:
            header = _header(inflate.read(CPIO_HEADER))
            if not 0 < header["namesize"] <= CPIO_NAME_LIMIT:
                raise ValueError("invalid cpio name size")
            name = _entry_name(inflate.read(header["namesize"]))
            inflate.zeros(-(CPIO_HEADER + header["namesize"]) % 4)
            if name == "TRAILER!!!":
                if header["size"] or header["mode"]:
                    raise ValueError("malformed cpio trailer")
                break
            if name in seen:
                raise ValueError(f"duplicate cpio entry: {name}")
            seen.add(name)
            mode = header["mode"]
            expected_mode = (
                DIRECTORY_MODE
                if name in directories
                else FILE_MODE
                if name in kinds
                else None
            )
            if expected_mode is None or mode != expected_mode:
                raise ValueError(f"unexpected cpio entry: {name}")
            if (
                header["uid"]
                or header["gid"]
                or header["mtime"]
                or header["nlink"] != 1
                or header["devmajor"]
                or header["devminor"]
                or header["rdevmajor"]
                or header["rdevminor"]
                or header["check"]
            ):
                raise ValueError(f"non-canonical cpio metadata: {name}")
            length = header["size"]
            if name in directories:
                if length:
                    raise ValueError(f"directory with data: {name}")
                continue
            kind = kinds[name]
            limit = MODULE_LIMIT if kind == "module" else FIRMWARE_LIMIT
            if not 0 < length <= limit:
                raise ValueError(f"invalid size for cpio entry: {name}")
            digest = hashlib.sha256()
            tail = b""
            remaining = length
            while remaining:
                data = inflate.read(min(remaining, CHUNK))
                digest.update(data)
                tail = (tail + data)[-len(SIGNATURE) :]
                remaining -= len(data)
            inflate.zeros(-length % 4)
            base = name.rsplit("/", 1)[1]
            if kind == "module":
                if tail != SIGNATURE:
                    raise ValueError(f"unsigned module: {base}")
                modules[base] = digest.hexdigest()
            else:
                firmware[base] = digest.hexdigest()
        compressed_sha256 = inflate.finish()
    if seen != directories | set(kinds):
        raise ValueError("incomplete cpio contents")
    if expected_module_sha256 is not None and modules != dict(expected_module_sha256):
        raise ValueError("module digest mismatch")
    return {
        "size": size,
        "sha256": compressed_sha256,
        "kernel_release": expected_kernel_release,
        "driver_version": expected_driver_version,
        "modules": modules,
        "firmware": firmware,
        "uncompressed_size": inflate.total,
    }
