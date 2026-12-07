"""Consume a private relay object using independently authenticated expectations."""

import argparse
import datetime
import hashlib
import hmac
import http.client
import ipaddress
import json
import math
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import quote, urlsplit

import hardware_relay_contract as contract
import nvidia_early as early
import nvidia_testing_pipeline as pipeline

RECEIPT_LIMIT = 64 * 1024
CHUNK = 64 * 1024


def require(condition):
    if not condition:
        raise ValueError("invalid relay input")


def identifier(value):
    require(type(value) is str and re.fullmatch(r"[1-9][0-9]{0,18}", value))
    number = int(value)
    require(number <= contract.MAX_GITHUB_ID)
    return number


def digest(value):
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value))
    return value


def strict_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result)
            result[key] = value
        return result

    def reject(_value):
        raise ValueError("invalid JSON constant")

    try:
        value = json.loads(
            raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject
        )
        require(type(value) is dict)
        return value
    except (UnicodeError, RecursionError) as error:
        raise ValueError("invalid relay JSON") from error


def read_bounded(path, limit):
    with open(path, "rb") as stream:
        raw = stream.read(limit + 1)
    require(0 < len(raw) <= limit)
    return raw


def remaining_timeout(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("relay response deadline exceeded")
    return min(30, max(remaining, 0.001))


class DeadlineResponse:
    def __init__(self, response, deadline):
        self.response = response
        self.deadline = deadline
        self.socket = response.fp.raw._sock

    def read1(self, size):
        if self.response.isclosed():
            return b""
        self.socket.settimeout(remaining_timeout(self.deadline))
        result = self.response.read1(size)
        remaining_timeout(self.deadline)
        return result


class R2:
    def __init__(self, environ, timeout=300):
        endpoint = environ.get("NVIDIA_RELAY_R2_ENDPOINT", "")
        bucket = environ.get("NVIDIA_RELAY_R2_BUCKET", "")
        self.access = environ.get("AWS_ACCESS_KEY_ID", "")
        self.secret = environ.get("AWS_SECRET_ACCESS_KEY", "")
        self.token = environ.get("AWS_SESSION_TOKEN", "")
        require(
            type(timeout) in (int, float)
            and math.isfinite(timeout)
            and 0 < timeout <= 3600
        )
        self.timeout = timeout
        require(self.access and self.secret)
        require(re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket))
        self.url = urlsplit(endpoint)
        require(
            self.url.scheme in ("http", "https")
            and self.url.hostname
            and not self.url.username
            and not self.url.password
            and self.url.path in ("", "/")
            and not self.url.query
            and not self.url.fragment
        )
        if self.url.scheme == "http":
            host = self.url.hostname
            try:
                loopback = ipaddress.ip_address(host).is_loopback
            except ValueError:
                loopback = host == "localhost"
            require(loopback)
        self.bucket = bucket

    @contextmanager
    def get(self, key):
        now = datetime.datetime.now(datetime.UTC)
        timestamp = now.strftime("%Y%m%dT%H%M%SZ")
        date = now.strftime("%Y%m%d")
        path = "/" + quote(self.bucket + "/" + key, safe="/-_.~")
        empty = hashlib.sha256(b"").hexdigest()
        headers = {
            "host": self.url.netloc,
            "x-amz-content-sha256": empty,
            "x-amz-date": timestamp,
        }
        if self.token:
            headers["x-amz-security-token"] = self.token
        names = ";".join(sorted(headers))
        canonical_headers = "".join(f"{k}:{headers[k]}\n" for k in sorted(headers))
        canonical = f"GET\n{path}\n\n{canonical_headers}\n{names}\n{empty}"
        scope = f"{date}/auto/s3/aws4_request"
        to_sign = f"AWS4-HMAC-SHA256\n{timestamp}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}"

        def sign(key_bytes, data):
            return hmac.new(key_bytes, data.encode(), hashlib.sha256).digest()

        signing = sign(
            sign(sign(sign(("AWS4" + self.secret).encode(), date), "auto"), "s3"),
            "aws4_request",
        )
        signature = hmac.new(signing, to_sign.encode(), hashlib.sha256).hexdigest()
        headers["authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={self.access}/{scope}, "
            f"SignedHeaders={names}, Signature={signature}"
        )
        connection_type = (
            http.client.HTTPSConnection
            if self.url.scheme == "https"
            else http.client.HTTPConnection
        )
        deadline = time.monotonic() + self.timeout
        connection = connection_type(
            self.url.hostname, self.url.port, timeout=min(30, self.timeout)
        )

        def timeout_handler(_signum, _frame):
            raise TimeoutError("relay response deadline exceeded")

        previous = signal.getsignal(signal.SIGALRM)
        require(signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0))
        try:
            signal.signal(signal.SIGALRM, timeout_handler)
            signal.setitimer(
                signal.ITIMER_REAL, max(0.000001, deadline - time.monotonic())
            )
            connection.timeout = remaining_timeout(deadline)
            connection.request("GET", path, headers=headers)
            connection.sock.settimeout(remaining_timeout(deadline))
            response = connection.getresponse()
            require(response.status == 200)
            remaining_timeout(deadline)
            yield DeadlineResponse(response, deadline)
            require(time.monotonic() < deadline)
        finally:
            old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGALRM})
            try:
                signal.setitimer(signal.ITIMER_REAL, 0)
                if signal.SIGALRM in signal.sigpending():
                    signal.sigwait({signal.SIGALRM})
                signal.signal(signal.SIGALRM, previous)
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
            connection.close()


def fetch_receipt(client, key):
    with client.get(key) as response:
        raw = b""
        while len(raw) <= RECEIPT_LIMIT:
            part = response.read1(min(CHUNK, RECEIPT_LIMIT + 1 - len(raw)))
            if not part:
                break
            raw += part
        require(0 < len(raw) <= RECEIPT_LIMIT)
        value = strict_json(raw)
        canonical = (
            json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            + "\n"
        ).encode("utf-8")
        require(raw == canonical)
        return value


def validate_receipt(receipt, expected, archive_key, maximum):
    fields = {
        "schema",
        "archive_key",
        "archive_sha256",
        "archive_size",
        "jti",
        "received_at",
        "repository_id",
        "repository",
        "workflow_ref",
        "ref",
        "sha",
        "run_id",
        "run_attempt",
    }
    require(
        set(receipt) == fields
        and type(receipt["schema"]) is int
        and receipt["schema"] == 1
    )
    require(receipt["archive_key"] == archive_key)
    for name, value in expected.items():
        require(type(receipt[name]) is str and receipt[name] == value)
    require(type(receipt["jti"]) is str and 0 < len(receipt["jti"]) <= 256)
    require(all(32 <= ord(c) <= 126 for c in receipt["jti"]))
    require(
        type(receipt["received_at"]) is int
        and 0 < receipt["received_at"] <= contract.MAX_GITHUB_ID
    )
    digest(receipt["archive_sha256"])
    require(
        type(receipt["archive_size"]) is int and 0 < receipt["archive_size"] <= maximum
    )


def fetch_archive(client, key, path, receipt, expected_hash):
    expected_size = receipt["archive_size"]
    with client.get(key) as response:
        hasher = hashlib.sha256()
        size = 0
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            while chunk := response.read1(min(CHUNK, expected_size - size + 1)):
                size += len(chunk)
                require(size <= expected_size)
                hasher.update(chunk)
                stream.write(chunk)
        actual = hasher.hexdigest()
        require(size == expected_size and actual == receipt["archive_sha256"])
        require(expected_hash is None or actual == expected_hash)
        return actual


def authenticated_manifest_hash(path, expected_manifest, expected_archive):
    require(expected_manifest is not None or expected_archive is not None)
    if expected_manifest is not None:
        digest(expected_manifest)
    if expected_archive is not None:
        digest(expected_archive)
    with open(path, "rb") as stream, tarfile.open(fileobj=stream, mode="r:") as tar:
        entry = tar.next()
        require(entry is not None and entry.name == "candidate.json" and entry.isreg())
        require(0 < entry.size <= contract.MAX_DOCUMENT_BYTES)
        with tar.extractfile(entry) as manifest:
            actual = hashlib.sha256(manifest.read()).hexdigest()
    require(expected_manifest is None or expected_manifest == actual)
    return actual


class WorkerSubprocess:
    def __getattr__(self, name):
        return getattr(subprocess, name)

    def Popen(self, *args, **kwargs):
        kwargs["start_new_session"] = False
        return subprocess.Popen(*args, **kwargs)


class WorkerOS:
    def __getattr__(self, name):
        return getattr(os, name)

    def killpg(self, pid, sig):
        os.kill(pid, sig)


def worker():
    data = strict_json(sys.stdin.buffer.read(2 * 1024 * 1024))
    result_path = data.pop("result_path")
    target = contract.validate_untrusted_target(data.pop("target").encode())
    record = contract.validate_untrusted_record(data.pop("record").encode(), target)
    receipt_raw = data.pop("receipt_raw").encode()
    # Keep the signer's tools in the supervisor's process group.
    pipeline.signer.subprocess = WorkerSubprocess()
    pipeline.signer.os = WorkerOS()
    result = pipeline.build(
        target=target, record=record, receipt_raw=receipt_raw, **data
    )
    fd = os.open(
        result_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
    )
    with os.fdopen(fd, "wb") as stream:
        stream.write(result["manifest_sha256"].encode("ascii"))


def stop_group(process, grace):
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        if os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
            break
        time.sleep(min(0.02, max(0, deadline - time.monotonic())))
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def supervised_build(*, grace, **kwargs):
    require(math.isfinite(grace) and 0 < grace <= 30)
    payload = {
        key: (
            value.canonical_json.decode()
            if key in ("target", "record")
            else value.decode()
            if key == "receipt_raw"
            else str(value)
            if isinstance(value, Path)
            else value
        )
        for key, value in kwargs.items()
    }
    result_path = Path(kwargs["output"]).parent / ".worker-result"
    payload["result_path"] = str(result_path)
    scratch = str(Path(kwargs["output"]).parent.resolve())
    child_env = {
        key: os.environ[key]
        for key in ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ")
        if key in os.environ
    }
    child_env.update(
        HOME=scratch,
        TMPDIR=scratch,
        PYTHONNOUSERSITE="1",
        PYTHONDONTWRITEBYTECODE="1",
    )
    process = None
    try:
        with early.sigterm_blocked():
            process = subprocess.Popen(
                [sys.executable, str(Path(__file__)), "--relay-worker"],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=child_env,
                start_new_session=True,
            )
        with process.stdin:
            process.stdin.write(json.dumps(payload).encode())
        os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT)
    finally:
        if process is not None:
            with early.sigterm_blocked():
                stop_group(process, grace)
    require(process.returncode == 0)
    result = digest(read_bounded(result_path, 64).decode("ascii"))
    result_path.unlink()
    return {"manifest_sha256": result}


def consume(args, environ):
    ids = {
        k: str(identifier(getattr(args, "expected_" + k)))
        for k in ("repository_id", "run_id", "run_attempt")
    }
    expected = {
        **ids,
        **{
            k: getattr(args, "expected_" + k)
            for k in ("repository", "workflow_ref", "ref", "sha")
        },
    }
    require(
        args.expected_manifest_sha256 is not None
        or args.expected_archive_sha256 is not None
    )
    if args.expected_manifest_sha256 is not None:
        digest(args.expected_manifest_sha256)
    digest(args.expected_runtime_sha256)
    if args.expected_archive_sha256 is not None:
        digest(args.expected_archive_sha256)
    require(0 < args.max_archive_bytes <= contract.MAX_ARCHIVE_BYTES)
    prefix = f"candidates/{ids['repository_id']}/{ids['run_id']}/{ids['run_attempt']}"
    archive_key = prefix + "/candidate.tar"
    workflow_prefix = expected["repository"] + "/"
    workflow_suffix = "@" + expected["ref"]
    require(
        expected["workflow_ref"].startswith(workflow_prefix)
        and expected["workflow_ref"].endswith(workflow_suffix)
    )
    workflow = expected["workflow_ref"][len(workflow_prefix) : -len(workflow_suffix)]
    producer = {
        "repository": expected["repository"],
        "commit": expected["sha"],
        "workflow": workflow,
        "run_id": int(ids["run_id"]),
        "attempt": int(ids["run_attempt"]),
    }
    target = contract.validate_untrusted_target(
        read_bounded(args.target_json, contract.MAX_DOCUMENT_BYTES)
    )
    image_receipt = read_bounded(args.image_receipt_json, 1024 * 1024)
    expected_image_receipt = strict_json(
        read_bounded(args.expected_image_receipt_json, 1024 * 1024)
    )
    client = R2(environ, args.download_timeout)
    relay_receipt = fetch_receipt(client, prefix + "/receipt.json")
    validate_receipt(relay_receipt, expected, archive_key, args.max_archive_bytes)
    previous = signal.getsignal(signal.SIGTERM)

    def terminate(_signum, _frame):
        raise RuntimeError("terminated")

    signal.signal(signal.SIGTERM, terminate)
    directory = None
    published = False
    complete = False
    try:
        try:
            with early.sigterm_blocked():
                directory = Path(
                    tempfile.mkdtemp(
                        prefix=".nvidia-relay-", dir=Path(args.output).parent
                    )
                )
            archive_path = directory / "candidate.tar"
            archive_hash = fetch_archive(
                client,
                archive_key,
                archive_path,
                relay_receipt,
                args.expected_archive_sha256,
            )
            manifest_hash = authenticated_manifest_hash(
                archive_path,
                args.expected_manifest_sha256,
                args.expected_archive_sha256,
            )
            record_data = {
                "schema": 1,
                "target_sha256": target.sha256,
                "repository_id": int(ids["repository_id"]),
                "producer": producer,
                "archive_size": relay_receipt["archive_size"],
                "archive_sha256": archive_hash,
                "manifest_sha256": manifest_hash,
            }
            raw = json.dumps(record_data, sort_keys=True, separators=(",", ":")).encode(
                "ascii"
            )
            record = contract.validate_untrusted_record(raw, target)
            result = supervised_build(
                grace=args.termination_grace,
                archive=archive_path,
                target=target,
                record=record,
                receipt_raw=image_receipt,
                expected_receipt=expected_image_receipt,
                expected_version=args.expected_version,
                runtime=args.runtime,
                expected_runtime_sha256=args.expected_runtime_sha256,
                source=args.source,
                output=directory / "bundle",
                sign_file=args.sign_file,
                key=args.key,
                cert=args.cert,
                modinfo=args.modinfo,
            )
            summary = {
                "archive_sha256": archive_hash,
                "manifest_sha256": manifest_hash,
                "pair_manifest_sha256": result["manifest_sha256"],
            }
            archive_path.unlink()
            with early.sigterm_blocked():
                if signal.SIGTERM in signal.sigpending():
                    raise InterruptedError("terminated")
                pipeline.signer._rename_noreplace(
                    directory / "bundle", Path(args.output)
                )
                published = True
                directory.rmdir()
                directory = None
                if signal.SIGTERM in signal.sigpending():
                    raise InterruptedError("terminated")
                early.sync_directory(Path(args.output).parent)
                if signal.SIGTERM in signal.sigpending():
                    raise InterruptedError("terminated")
            complete = True
            return summary
        finally:
            with early.sigterm_blocked():
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
                try:
                    if published and not complete:
                        shutil.rmtree(args.output)
                finally:
                    if directory is not None:
                        shutil.rmtree(directory)
    finally:
        with early.sigterm_blocked():
            signal.signal(signal.SIGTERM, previous)


def main():
    parser = argparse.ArgumentParser()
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
        "runtime",
        "expected-runtime-sha256",
        "source",
        "sign-file",
        "key",
        "cert",
        "output",
    ):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--expected-archive-sha256")
    parser.add_argument("--expected-manifest-sha256")
    parser.add_argument(
        "--max-archive-bytes", type=int, default=contract.MAX_ARCHIVE_BYTES
    )
    parser.add_argument("--modinfo")
    parser.add_argument("--download-timeout", type=float, default=300)
    parser.add_argument("--termination-grace", type=float, default=2)
    args = parser.parse_args()
    try:
        print(json.dumps(consume(args, os.environ), sort_keys=True))
    except (
        ValueError,
        OSError,
        RuntimeError,
        http.client.HTTPException,
        KeyboardInterrupt,
    ):
        print("relay consumption failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--relay-worker"]:
        try:
            signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGTERM})
            worker()
        except (ValueError, OSError, RuntimeError):
            sys.exit(1)
    else:
        sys.exit(main())
