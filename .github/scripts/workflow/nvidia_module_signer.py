"""Sign admitted NVIDIA modules and independently verify their CMS signatures."""

import ctypes
import hashlib
import os
import re
import shutil
import signal
import stat
import struct
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

MODULES = ("nvidia.ko", "nvidia-modeset.ko", "nvidia-drm.ko", "nvidia-uvm.ko")
MAGIC = b"~Module signature appended~\n"
HEADER = struct.Struct(">BBBBB3xI")
MAX_MODULE_SIZE = 256 * 1024 * 1024
MAX_SIGNATURE_SIZE = 1024 * 1024


@contextmanager
def _terminate_cleanly():
    def terminate(signum, _frame):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise SystemExit(128 + signum)

    previous = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, terminate)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


def _run(args, *, data=None):
    try:
        process = subprocess.Popen(
            [str(arg) for arg in args],
            stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            stdout, _ = process.communicate(input=data, timeout=120)
        except BaseException:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            raise
        if process.returncode:
            raise ValueError("cryptographic or inspection command failed")
        return stdout
    except (OSError, subprocess.SubprocessError):
        raise ValueError("cryptographic or inspection command failed") from None


def _read_regular(path, limit):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
                raise ValueError("invalid file type or size")
            data = stream.read(limit + 1)
            if not 0 < len(data) <= limit:
                raise ValueError("invalid file size")
            return data
    except OSError:
        raise ValueError("unable to read regular file") from None


def _executable(path):
    try:
        info = os.stat(path, follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode) or not os.access(path, os.X_OK):
            raise ValueError("executable must be a regular executable file")
    except OSError:
        raise ValueError("executable unavailable") from None


def _certificate(cert):
    raw = _read_regular(cert, MAX_SIGNATURE_SIZE)
    encoding = (
        "PEM" if raw.lstrip().startswith(b"-----BEGIN CERTIFICATE-----") else "DER"
    )
    der = _run(["openssl", "x509", "-inform", encoding, "-outform", "DER"], data=raw)
    pem = _run(["openssl", "x509", "-inform", "DER", "-outform", "PEM"], data=der)
    _run(["openssl", "x509", "-checkend", "0", "-noout"], data=pem)
    with tempfile.TemporaryDirectory(prefix="nvidia-cert-") as temp:
        certificate = Path(temp) / "certificate.pem"
        certificate.write_bytes(pem)
        _run(
            [
                "openssl",
                "verify",
                "-purpose",
                "any",
                "-CAfile",
                certificate,
                certificate,
            ]
        )
    return der, pem


def _verify(data, original, pem, directory):
    if not data.endswith(MAGIC) or len(data) < len(MAGIC) + HEADER.size:
        raise ValueError("missing module signature")
    end = len(data) - len(MAGIC)
    algo, digest, sig_type, signer_len, key_len, sig_len = HEADER.unpack(
        data[end - HEADER.size : end]
    )
    start = end - HEADER.size - sig_len
    if (
        (algo, digest, sig_type, signer_len, key_len) != (0, 0, 2, 0, 0)
        or data[end - HEADER.size + 5 : end - HEADER.size + 8] != b"\0\0\0"
        or not 0 < sig_len <= MAX_SIGNATURE_SIZE
        or start <= 0
        or data[:start] != original
    ):
        raise ValueError("invalid module signature framing or content")
    signature = directory / "signature.der"
    content = directory / "unsigned.ko"
    certificate = directory / "certificate.pem"
    signature.write_bytes(data[start : end - HEADER.size])
    content.write_bytes(original)
    certificate.write_bytes(pem)
    details = _run(
        ["openssl", "cms", "-cmsout", "-print", "-inform", "DER", "-in", signature]
    )
    algorithms = re.findall(
        rb"digestAlgorithm(?:s)?:\s*(?:\n\s*)?algorithm:\s*([^\s(]+)", details
    )
    if len(algorithms) != 2 or any(value != b"sha512" for value in algorithms):
        raise ValueError("unexpected CMS digest algorithm")
    _run(
        [
            "openssl",
            "cms",
            "-verify",
            "-binary",
            "-inform",
            "DER",
            "-in",
            signature,
            "-content",
            content,
            "-certfile",
            certificate,
            "-CAfile",
            certificate,
            "-nointern",
            "-purpose",
            "any",
            "-out",
            os.devnull,
        ]
    )


@_terminate_cleanly()
def verify_signed(data, original, cert):
    _, pem = _certificate(cert)
    with tempfile.TemporaryDirectory(prefix="nvidia-verify-") as temp:
        _verify(data, original, pem, Path(temp))


def _rename_noreplace(source, target):
    libc = ctypes.CDLL(None, use_errno=True)
    rename = libc.renameat2
    rename.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    if rename(-100, os.fsencode(source), -100, os.fsencode(target), 1) != 0:
        raise ValueError("unable to publish output without replacement")


@_terminate_cleanly()
def sign_modules(*, source, output, sign_file, key, cert, kernel, modinfo=None):
    source, output = Path(source), Path(output)
    _executable(sign_file)
    if modinfo is None:
        modinfo = shutil.which("modinfo")
    if not modinfo:
        raise ValueError("modinfo is required")
    modinfo = Path(os.path.abspath(modinfo))
    _executable(modinfo.resolve())
    if output.exists() or output.is_symlink():
        raise ValueError("output already exists")
    try:
        if set(os.listdir(source)) != set(MODULES):
            raise ValueError("unexpected module set")
    except OSError:
        raise ValueError("unable to list modules") from None
    der, pem = _certificate(cert)
    _read_regular(key, MAX_SIGNATURE_SIZE)
    public = _run(
        [
            "openssl",
            "pkey",
            "-in",
            key,
            "-pubout",
            "-outform",
            "DER",
            "-passin",
            "pass:",
        ]
    )
    cert_public_pem = _run(["openssl", "x509", "-pubkey", "-noout"], data=pem)
    cert_public = _run(
        ["openssl", "pkey", "-pubin", "-outform", "DER"], data=cert_public_pem
    )
    if public != cert_public:
        raise ValueError("private key does not match certificate")
    receipt = {"certificate_sha256": hashlib.sha256(der).hexdigest(), "modules": {}}
    with tempfile.TemporaryDirectory(prefix=".nvidia-sign-", dir=output.parent) as temp:
        root = Path(temp)
        stage = root / "output"
        stage.mkdir(mode=0o700)
        verify = root / "verify"
        verify.mkdir(mode=0o700)
        signing_cert = root / "certificate.der"
        signing_cert.write_bytes(der)
        signing_cert.chmod(0o600)
        originals = {}
        for name in MODULES:
            original = _read_regular(source / name, MAX_MODULE_SIZE)
            originals[name] = original
            module = stage / name
            fd = os.open(module, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(original)
            if original.endswith(MAGIC):
                raise ValueError("input already signed")
            if _run([modinfo, "-F", "signer", module]).strip():
                raise ValueError("input already signed")
            vermagic = _run([modinfo, "-F", "vermagic", module]).splitlines()
            if len(vermagic) != 1 or vermagic[0].split()[:1] != [
                kernel.encode("ascii")
            ]:
                raise ValueError(
                    f"module vermagic does not match the target kernel: {name}"
                )
        for name in MODULES:
            original = originals[name]
            module = stage / name
            _run([sign_file, "sha512", key, signing_cert, module])
            signed = _read_regular(module, MAX_MODULE_SIZE + MAX_SIGNATURE_SIZE + 128)
            _verify(signed, original, pem, verify)
            signer = _run([modinfo, "-F", "signer", module]).strip()
            algorithm = _run([modinfo, "-F", "sig_hashalgo", module]).strip()
            if not signer or algorithm != b"sha512":
                raise ValueError("modinfo signature metadata mismatch")
            receipt["modules"][name] = {
                "unsigned_sha256": hashlib.sha256(original).hexdigest(),
                "signed_sha256": hashlib.sha256(signed).hexdigest(),
            }
        _rename_noreplace(stage, output)
    return receipt
