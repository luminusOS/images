"""Extend the BEST-BEFORE date of the published testing sysupdate indexes.

The three commands run in separate jobs so that the OpenPGP key and the public
bucket credentials never meet: `list` and `apply` write or read the bucket,
`sign` holds the key and reads the indexes over the public URL.
"""

import argparse
import datetime
import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from xml.etree import ElementTree

import nvidia_testing_handoff as handoff
import nvidia_testing_publish as publish

ROOT_PREFIX = f"sysupdate/{handoff.DEFAULT_SYSUPDATE_CHANNEL}/nvidia/"
PREFIX_RE = re.compile(
    re.escape(ROOT_PREFIX) + r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}/x86-64/[0-9a-f]{16}"
)
S3 = "{http://s3.amazonaws.com/doc/2006-03-01/}"
NEVER_MATCHING_ETAG = '"' + "0" * 32 + '"'
INDEX_ERRORS = (
    ValueError,
    OSError,
    subprocess.SubprocessError,
    http.client.HTTPException,
)


def today():
    return datetime.datetime.now(datetime.UTC).date()


def check_prefix(prefix):
    if not PREFIX_RE.fullmatch(prefix) or ".." in prefix:
        raise ValueError("invalid index prefix")
    return prefix


def public_client():
    return publish.client("R2_", "luminus-downloads")


def list_page(client_info, prefix, token):
    endpoint, bucket, access, secret = client_info
    query = {"list-type": "2", "prefix": prefix}
    if token:
        query["continuation-token"] = token
    connection, path, headers = handoff._r2_request(
        endpoint,
        bucket,
        "",
        access,
        secret,
        "GET",
        publish.EMPTY_HASH,
        query=query,
    )
    try:
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError("bucket listing rejected")
        data = response.read((8 << 20) + 1)
        if len(data) > 8 << 20:
            raise ValueError("bucket listing too large")
    finally:
        connection.close()
    try:
        root = ElementTree.fromstring(data)
    except ElementTree.ParseError as error:
        raise ValueError("invalid bucket listing") from error
    keys = [item.text or "" for item in root.iterfind(f"{S3}Contents/{S3}Key")]
    if root.findtext(f"{S3}IsTruncated") != "true":
        return keys, None
    following = root.findtext(f"{S3}NextContinuationToken")
    if not following or following == token:
        raise ValueError("invalid bucket listing")
    return keys, following


def list_keys(client_info, prefix):
    token = None
    while True:
        keys, token = list_page(client_info, prefix, token)
        yield from keys
        if token is None:
            return


def cmd_list(args):
    prefixes = set()
    for key in list_keys(public_client(), ROOT_PREFIX):
        prefix, _, name = key.rpartition("/")
        if name == "SHA256SUMS" and PREFIX_RE.fullmatch(prefix):
            prefixes.add(prefix)
    found = sorted(prefixes)
    if args.github_output:
        with Path(args.github_output).open("a", encoding="utf-8") as stream:
            stream.write(f"prefixes={' '.join(found)}\n")
    return found


def sign_index(args, prefix, destination, work):
    fingerprint = os.environ["TESTING_FEATURE_OPENPGP_FINGERPRINT"]
    sums = handoff.fetch_verified_existing_sums(
        args.base_url,
        prefix,
        Path(args.keyring),
        work,
        expected_fingerprint=fingerprint,
    )
    if sums is None:
        raise ValueError("published index is missing")
    best_before, _revisions = handoff.parse_sysupdate_sums(sums)
    if best_before is None:
        raise ValueError("SHA256SUMS lacks BEST-BEFORE")
    published = datetime.date.fromisoformat(best_before)
    if published <= today() and prefix != args.allow_expired:
        raise ValueError("published index is expired")
    renewed = today() + datetime.timedelta(days=args.best_before_days)
    if published >= renewed:
        return False
    renewed_sums = b"".join(
        handoff.best_before_line(renewed).encode() if b"BEST-BEFORE-" in line else line
        for line in sums.splitlines(keepends=True)
    )
    signature = handoff.sign_sysupdate_sums(
        renewed_sums,
        work,
        os.environ["TESTING_FEATURE_OPENPGP_KEY"].encode(),
        fingerprint,
        os.environ["TESTING_FEATURE_OPENPGP_PASSPHRASE"],
        Path(args.keyring),
    )
    destination.mkdir()
    (destination / "prefix").write_text(prefix + "\n")
    (destination / "SHA256SUMS").write_bytes(renewed_sums)
    (destination / "SHA256SUMS.gpg").write_bytes(signature)
    return True


def cmd_sign(args):
    if not 1 <= args.best_before_days <= 365:
        raise ValueError("invalid BEST-BEFORE period")
    prefixes = [check_prefix(prefix) for prefix in args.prefixes.split()]
    output = Path(args.output)
    output.mkdir(mode=0o700)
    signed = []
    failed = []
    with tempfile.TemporaryDirectory(prefix="nvidia-refresh-") as work:
        for number, prefix in enumerate(prefixes):
            try:
                if sign_index(args, prefix, output / str(number), Path(work)):
                    signed.append(prefix)
            except INDEX_ERRORS as error:
                failed.append(f"{prefix}: {error}")
    # One broken index must not let the others expire, so they are all tried.
    if failed:
        raise ValueError("; ".join(failed))
    return signed


def check_enforces_if_match(client_info, key, data, work):
    """Prove the store rejects a stale write by attempting a harmless one."""
    current = work / "current"
    current.write_bytes(data)
    status = publish.put_status(
        client_info,
        key,
        current,
        publish.content_type(key),
        cache_control=publish.INDEX_CACHE_CONTROL,
        if_match=NEVER_MATCHING_ETAG,
    )
    if status != 412:
        raise ValueError(f"R2 does not enforce If-Match (status {status})")


def check_no_unlisted_revision(client_info, prefix, revisions):
    """Refuse to renew an index that an older, replayed one could be."""
    newest = max(map(handoff.parse_revision_sort_key, revisions))
    for key in list_keys(client_info, f"{prefix}/"):
        directory = key.removeprefix(f"{prefix}/").split("/", 1)[0]
        if (
            handoff.REV_DIR_RE.fullmatch(directory)
            and handoff.parse_revision_sort_key(directory) > newest
        ):
            raise ValueError(f"unlisted newer revision {directory}")


def apply_index(client_info, staged, args, work):
    prefix = check_prefix((staged / "prefix").read_text().strip())
    new = {name: (staged / name).read_bytes() for name in publish.INDEX_ORDER}

    def verify(files, label):
        directory = work / label
        directory.mkdir()
        for name, data in files.items():
            (directory / name).write_bytes(data)
        handoff._verify_detached_gpg(
            directory / "SHA256SUMS",
            directory / "SHA256SUMS.gpg",
            Path(args.keyring),
            work,
        )

    verify(new, "staged")
    best_before, revisions = handoff.parse_sysupdate_sums(new["SHA256SUMS"])
    if best_before is None:
        raise ValueError("SHA256SUMS lacks BEST-BEFORE")
    if datetime.date.fromisoformat(best_before) <= today():
        raise ValueError("staged index is expired")
    keys = {name: f"{prefix}/{name}" for name in publish.INDEX_ORDER}
    live = {
        name: publish.read_index_object(client_info, keys[name])
        for name in publish.INDEX_ORDER
    }
    if None in live.values():
        raise ValueError("published index is incomplete")
    # Identical sums with the old signature is an interrupted refresh; the
    # predecessor was checked before the sums were written.
    if live["SHA256SUMS"][0] != new["SHA256SUMS"]:
        verify({name: item[0] for name, item in live.items()}, "live")
        live_best_before, live_revisions = handoff.parse_sysupdate_sums(
            live["SHA256SUMS"][0]
        )
        if live_revisions != revisions:
            raise ValueError("published revisions changed since signing")
        if live_best_before is not None and best_before <= live_best_before:
            return False
    writes = [name for name in publish.INDEX_ORDER if live[name][0] != new[name]]
    if not writes:
        return False
    check_no_unlisted_revision(client_info, prefix, revisions)
    check_enforces_if_match(client_info, keys[writes[0]], live[writes[0]][0], work)
    for name in writes:
        publish.put_object(
            client_info,
            keys[name],
            staged / name,
            publish.content_type(name),
            cache_control=publish.INDEX_CACHE_CONTROL,
            if_match=live[name][1],
        )
    return True


def cmd_apply(args):
    client_info = public_client()
    applied = []
    failed = []
    for staged in sorted(Path(args.input).iterdir()):
        with tempfile.TemporaryDirectory(prefix="nvidia-refresh-") as work:
            try:
                if apply_index(client_info, staged, args, Path(work)):
                    applied.append((staged / "prefix").read_text().strip())
            except INDEX_ERRORS as error:
                failed.append(f"{staged.name}: {error}")
    if failed:
        raise ValueError("; ".join(failed))
    return applied


def run(argv=None):
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("list")
    command.add_argument("--github-output")
    command.set_defaults(function=cmd_list)
    command = commands.add_parser("sign")
    for name in ("prefixes", "keyring", "output"):
        command.add_argument("--" + name, required=True)
    command.add_argument("--base-url", default="https://download.luminusos.org")
    command.add_argument("--allow-expired", default="", metavar="PREFIX")
    command.add_argument(
        "--best-before-days", type=int, default=handoff.DEFAULT_BEST_BEFORE_DAYS
    )
    command.set_defaults(function=cmd_sign)
    command = commands.add_parser("apply")
    for name in ("input", "keyring"):
        command.add_argument("--" + name, required=True)
    command.set_defaults(function=cmd_apply)
    args = parser.parse_args(argv)
    return args.function(args)


def main():
    try:
        print(json.dumps(run()))
    except (ValueError, OSError) as error:
        print(f"nvidia-testing-refresh: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
