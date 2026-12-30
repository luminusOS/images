import argparse
import json
import os
import re
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

from hardware_relay_contract import validate_untrusted_target
from m20_kernel_devel_rpm import (
    DEFAULT_MAX_RPM_BYTES,
    _snapshot,
    verify_kernel_devel,
)

FEDORA_FINGERPRINT = "4F50A6114CD5C6976A7F1179655A4B02F577861E"
ORIGIN = "kojipkgs.fedoraproject.org"


def validate_core(core):
    if (
        not isinstance(core, dict)
        or set(core) != {"name", "epoch", "version", "release", "arch"}
        or core["name"] != "kernel-core"
        or core["epoch"] != "0"
        or core["arch"] != "x86_64"
        or any(
            not isinstance(core[k], str)
            or re.fullmatch(r"[A-Za-z0-9_+~.]+", core[k], re.ASCII) is None
            or core[k] in (".", "..")
            for k in ("version", "release")
        )
    ):
        raise ValueError("invalid kernel-core NEVRA")


def target_core(target):
    version, release = target["kernel"].removesuffix(".x86_64").rsplit("-", 1)
    core = {
        "name": "kernel-core",
        "epoch": "0",
        "version": version,
        "release": release,
        "arch": target["architecture"],
    }
    validate_identity(target["version"], target["manifest"], core, target["kernel"])
    return core


def koji_url(core):
    validate_core(core)
    version, release = core["version"], core["release"]
    return (
        f"https://{ORIGIN}/packages/kernel/{version}/{release}/data/signed/"
        f"f577861e/x86_64/kernel-devel-{version}-{release}.x86_64.rpm"
    )


def validate_url(url, core):
    if url != koji_url(core):
        raise ValueError("kernel-devel URL is not canonical for kernel-core")
    return url


def validate_identity(version, manifest, core, kernel):
    validate_core(core)
    if (
        re.fullmatch(
            r"(?:[0-9]+\.[0-9]{8}\.[0-9]+|45\.[0-9a-f]{12})", version, re.ASCII
        )
        is None
        or re.fullmatch(r"sha256:[0-9a-f]{64}", manifest, re.ASCII) is None
        or kernel != f"{core['version']}-{core['release']}.x86_64"
    ):
        raise ValueError("invalid workstation identity")


class SameOriginRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        if (
            parsed.scheme != "https"
            or parsed.netloc != ORIGIN
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise ValueError("cross-origin redirect rejected")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url, core, directory):
    validate_url(url, core)
    opener = urllib.request.build_opener(SameOriginRedirect())
    fd, name = tempfile.mkstemp(prefix="kernel-devel-", suffix=".rpm", dir=directory)
    path = Path(name)
    try:
        with os.fdopen(fd, "wb") as output, opener.open(url, timeout=60) as response:
            if response.geturl() != url:
                raise ValueError("redirected kernel-devel URL rejected")
            size = 0
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                if size > DEFAULT_MAX_RPM_BYTES:
                    raise ValueError("kernel-devel RPM exceeds size limit")
                output.write(chunk)
            if not size:
                raise ValueError("empty kernel-devel RPM")
        return path
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def emit(version, manifest, core, kernel, rpm, key, url):
    validate_identity(version, manifest, core, kernel)
    validate_url(url, core)
    with tempfile.TemporaryDirectory(prefix="target-rpm-") as tmp:
        digest = _snapshot(rpm, Path(tmp) / "rpm", max_size=DEFAULT_MAX_RPM_BYTES)
        metadata = verify_kernel_devel(
            rpm,
            key_path=key,
            expected_fingerprint=FEDORA_FINGERPRINT,
            expected_sha256=digest,
            expected_core=core,
            expected_release=kernel,
        )
    target = {
        "version": version,
        "manifest": manifest,
        "architecture": "x86_64",
        "kernel": kernel,
        "kernel_devel_sha256": metadata["sha256"],
    }
    raw = json.dumps(
        target, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")
    validated = validate_untrusted_target(raw)
    return {
        "target_id": validated.sha256,
        "target_json": raw.decode("ascii"),
        "kernel_devel_url": url,
        "platform_manifest_digest": manifest,
        "kernel": kernel,
        "version": version,
    }


def public_outputs(values):
    allowed = {
        "target_id",
        "target_json",
        "kernel_devel_url",
        "platform_manifest_digest",
        "kernel",
        "version",
    }
    if set(values) != allowed or any(
        not isinstance(v, str)
        or not v.isascii()
        or any(ord(c) < 32 or ord(c) == 127 for c in v)
        for v in values.values()
    ):
        raise ValueError("invalid public output")
    return "".join(f"{key}={values[key]}\n" for key in sorted(values))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--core", required=True)
    parser.add_argument("--kernel", required=True)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--url", default="")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    args = parser.parse_args()
    core = json.loads(args.core)
    validate_identity(args.version, args.manifest, core, args.kernel)
    url = validate_url(args.url or koji_url(core), core)
    rpm = download(url, core, args.scratch)
    try:
        values = emit(
            args.version, args.manifest, core, args.kernel, rpm, args.key, url
        )
        text = public_outputs(values)
        args.output.write_bytes(values["target_json"].encode("ascii"))
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
            output.write(text)
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open(
            "a", encoding="utf-8"
        ) as summary:
            summary.write("## NVIDIA testing target\n\n```text\n" + text + "```\n")
    finally:
        rpm.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
