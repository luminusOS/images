import http.client
import importlib.util
import json
import os
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

POLICY = {
    "repository": "luminusOS/images",
    "repository_id": "1118572971",
    "producer_sha": "1734020e942915d0da5d225a4ac5538091b89f58",
    "source_sha": "ea0b0e77c00b0ac93fc0cca7549ad69ff373b157",
    "caller_ref": "refs/heads/main",
    "caller_workflow": ".github/workflows/private-core-handoff.yml",
    "fedora": "45",
    "base_digest": "sha256:566a4f96263eadc8148e9e18dfc6f91bd729dff91ba94b148fae84d4bd8d0912",
    "actions_sha256": "f905df534e7eaae2423776b3e5444e9f855f9d3273425e2302992e1a92b0d0e0",
    "run_id": "46312354101",
    "run_attempt": "1",
}
FACTS = {
    "archive_sha256": "1e9a45c8a1dd285a39846596351613d03b55a9a1a9274d7b15546f1957b376bf",
    "archive_size": "1105658630",
    "manifest_digest": "sha256:30639fce2431a391c8c1ecbc0b7db6e4dac951fb39e3d0835f5650b1217078c6",
    "object_key": "core-candidates/1118572971/46312354101/1/ea0b0e77c00b0ac93fc0cca7549ad69ff373b157/core-oci.zip",
    "policy_sha256": "bcebab9ac425c784619206a27bbf525b8943daba573bfb8a21368871e1f845fe",
}
BASE_MANIFEST = POLICY["base_digest"]
BASE_MANIFEST_SIZE = 19967
BASE_CONFIG = "sha256:ed1fe40ce53b872fc64df154a9e06a2e0b9cb1407e2499ed72c38d7caf92d527"
BASE_CONFIG_SIZE = 11025
BASE_LAYER_COUNT = 65


class FedoraHistoricalTransport:
    def get(self, kind, digest, deadline):
        if (kind, digest) not in (
            ("manifests", BASE_MANIFEST),
            ("blobs", BASE_CONFIG),
        ):
            raise ValueError("historical Fedora metadata reference rejected")
        path = f"/v2/fedora-bootc/{kind}/{digest}"
        host = "registry.fedoraproject.org"
        for redirected in (False, True):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Fedora metadata deadline exceeded")
            connection = http.client.HTTPSConnection(host, timeout=min(15, remaining))
            try:
                connection.request(
                    "GET",
                    path,
                    headers={
                        "Accept": "application/vnd.oci.image.manifest.v1+json, application/octet-stream",
                        "Accept-Encoding": "identity",
                    },
                )
                response = connection.getresponse()
                if response.status == 302:
                    locations = response.headers.get_all("Location", [])
                    if redirected or kind != "blobs" or len(locations) != 1:
                        raise ValueError("Fedora metadata redirect rejected")
                    target = urlsplit(locations[0])
                    if (
                        target.scheme != "https"
                        or target.netloc != "cdn.registry.fedoraproject.org"
                        or target.path != path
                        or target.query
                        or target.fragment
                    ):
                        raise ValueError("Fedora metadata redirect rejected")
                    host = target.netloc
                    continue
                if response.status != 200:
                    raise ValueError("Fedora metadata request rejected")
                length = BASE_MANIFEST_SIZE if kind == "manifests" else BASE_CONFIG_SIZE
                if response.headers.get_all("Content-Length", []) != [str(length)]:
                    raise ValueError("Fedora metadata length rejected")
                if response.headers.get_all("Transfer-Encoding", []):
                    raise ValueError("Fedora metadata framing rejected")
                if response.headers.get_all("Content-Encoding", []) not in (
                    [],
                    ["identity"],
                ):
                    raise ValueError("Fedora metadata encoding rejected")
                expected_type = (
                    "application/vnd.oci.image.manifest.v1+json"
                    if kind == "manifests"
                    else "application/octet-stream"
                )
                if response.headers.get_all("Content-Type", []) != [expected_type]:
                    raise ValueError("Fedora metadata media type rejected")
                data = response.read(length + 1)
                if len(data) != length or time.monotonic() >= deadline:
                    raise ValueError("Fedora metadata truncated or timed out")
                return data
            finally:
                connection.close()
        raise ValueError("Fedora metadata redirect rejected")


def historical_base_diff_ids(module, expected, *, transport=None, phase=None):
    if expected != BASE_MANIFEST:
        raise ValueError("historical Fedora base digest rejected")
    transport = FedoraHistoricalTransport() if transport is None else transport
    deadline = time.monotonic() + module.BASE_METADATA_SECONDS
    descriptor = {
        "mediaType": module.oci.MANIFEST,
        "digest": BASE_MANIFEST,
        "size": BASE_MANIFEST_SIZE,
    }
    with module.r2_deadline(deadline):
        manifest = transport.get("manifests", BASE_MANIFEST, deadline)
        config_descriptor, layer_count = module.oci.base_manifest_config(
            manifest, descriptor
        )
        if (
            config_descriptor
            != {
                "mediaType": module.oci.CONFIG,
                "digest": BASE_CONFIG,
                "size": BASE_CONFIG_SIZE,
            }
            or layer_count != BASE_LAYER_COUNT
        ):
            raise ValueError("historical Fedora config or layer count rejected")
        config = transport.get("blobs", BASE_CONFIG, deadline)
        result = module.oci._base_diff_ids(manifest, config, descriptor)
        if time.monotonic() >= deadline:
            raise TimeoutError("Fedora metadata deadline exceeded")
        return result


def validate_context(context):
    expected = {
        "GITHUB_REPOSITORY": "luminusOS/images",
        "GITHUB_REPOSITORY_ID": "1118572971",
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_WORKFLOW_REF": "luminusOS/images/.github/workflows/historical-core-acquisition.yml@refs/heads/main",
        "RUNNER_ENVIRONMENT": "github-hosted",
    }
    if any(context.get(key) != value for key, value in expected.items()):
        raise ValueError("historical reader workflow context rejected")
    if not re.fullmatch(r"[0-9a-f]{40}", context.get("GITHUB_SHA", "")):
        raise ValueError("invalid reader source revision")
    for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"):
        if not re.fullmatch(r"[1-9][0-9]{0,19}", context.get(key, "")):
            raise ValueError("invalid reader run identity")


def load_acquisition():
    path = Path("trusted-tooling/.github/scripts/workflow/core_build_acquisition.py")
    spec = importlib.util.spec_from_file_location("core_build_acquisition", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.load_base_diff_ids = lambda expected, **kwargs: historical_base_diff_ids(
        module, expected, **kwargs
    )
    return module.acquire_private


def acquire(context, output):
    validate_context(context)
    return load_acquisition()(dict(POLICY), dict(FACTS), output)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("expected acquisition output path")
    result = acquire(os.environ, Path(sys.argv[1]))
    result["consumer_verification"] = {
        "profile": "historical-testing-manifest-v1",
        "registry_tag_index_selection": "not_evaluated",
        "historical_parent_index_binding": "not_evaluated",
    }
    print(json.dumps(result, sort_keys=True))
