"""Consume a private relay object using independently authenticated expectations."""

import datetime
import hashlib
import hmac
import http.client
import ipaddress
import json
import math
import os
import re
import signal
import time
from contextlib import contextmanager
from urllib.parse import quote, urlsplit

import hardware_relay_contract as contract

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
