"""Consume a private relay object using independently authenticated expectations."""

import argparse
import hashlib
import http.client
import json
import math
import os
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

import hardware_relay_contract as contract
import nvidia_early as early
import nvidia_testing_pipeline as pipeline
import relay_transport
from relay_transport import (
    R2,
    digest,
    fetch_archive,
    fetch_receipt,
    identifier,
    read_bounded,
    require,
    strict_json,
    validate_receipt,
)

datetime = relay_transport.datetime
hmac = relay_transport.hmac
ipaddress = relay_transport.ipaddress
re = relay_transport.re
contextmanager = relay_transport.contextmanager
quote = relay_transport.quote
urlsplit = relay_transport.urlsplit
CHUNK = relay_transport.CHUNK
RECEIPT_LIMIT = relay_transport.RECEIPT_LIMIT
DeadlineResponse = relay_transport.DeadlineResponse
remaining_timeout = relay_transport.remaining_timeout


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
