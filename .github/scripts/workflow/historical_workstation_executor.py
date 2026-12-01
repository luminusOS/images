"""Testing-only historical Core consumer; never exports its build result."""

import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, Path(__file__).with_name(name + ".py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


historical = load("historical_core_acquire")
oci = load("oci_layout")
CHECKS = {
    **dict.fromkeys(
        (
            "archive",
            "oci",
            "diff_ids",
            "base_prefix",
            "attempt",
            "private_handoff_attestation",
        ),
        "completed",
    ),
    "upstream_signature": "not_evaluated",
    "vulnerability_policy": "not_evaluated",
    "vulnerability_scan": "not_run",
    "vm": "not_run",
}
RECIPE = "editions/workstation/Containerfile.private-kernel"
CONTEXT = "luminusos-core-context.invalid/core"
BUILD_COMMIT = "811d9e5e0e6b299a0bf205f23b4b281c741dba0d"
BUILD_TREE = "c5f1176ffa9f24ede347d6acafb75389fc926ece"
HISTORICAL_PROFILE = {
    "profile": "historical-testing-manifest-v1",
    "registry_tag_index_selection": "not_evaluated",
    "historical_parent_index_binding": "not_evaluated",
}


def workspace(env):
    historical.validate_context(env)
    return Path(env["RUNNER_TEMP"]) / (
        "historical-workstation-"
        + env["GITHUB_RUN_ID"]
        + "-"
        + env["GITHUB_RUN_ATTEMPT"]
    )


def private_dir(path):
    with oci.directory(path) as fd:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("private owned workspace required")


def identity(env):
    return {
        key: env[key]
        for key in (
            "GITHUB_REPOSITORY",
            "GITHUB_REPOSITORY_ID",
            "GITHUB_REF",
            "GITHUB_EVENT_NAME",
            "GITHUB_WORKFLOW_REF",
            "GITHUB_SHA",
            "GITHUB_RUN_ID",
            "GITHUB_RUN_ATTEMPT",
            "RUNNER_ENVIRONMENT",
        )
    }


def acquire(env):
    path = workspace(env)
    os.mkdir(path, 0o700)
    private_dir(path)
    result = historical.acquire(env, path / "acquired")
    state = {
        "reader": identity(env),
        "summary": result,
        "consumer_verification": HISTORICAL_PROFILE,
        "build_input": {"commit": BUILD_COMMIT, "tree": BUILD_TREE},
    }
    with (path / "state.json").open("x", encoding="utf-8") as stream:
        os.chmod(stream.name, 0o600)
        json.dump(state, stream, sort_keys=True, separators=(",", ":"))
    print(
        json.dumps(
            {
                "consumer_verification": HISTORICAL_PROFILE,
                "build_input": state["build_input"],
            },
            sort_keys=True,
        )
    )


def verified_layout(env, path):
    private_dir(path)
    with oci.directory(path) as root:
        state = oci.document(oci.contents(root, "state.json", 65536))
    if (
        set(state) != {"reader", "summary", "consumer_verification", "build_input"}
        or state["reader"] != identity(env)
        or state["consumer_verification"] != HISTORICAL_PROFILE
        or state["build_input"] != {"commit": BUILD_COMMIT, "tree": BUILD_TREE}
    ):
        raise ValueError("consumer run or attempt mismatch")
    summary = state["summary"]
    expected = {
        "kind": "authenticated-private-core-handoff",
        **historical.FACTS,
        **historical.POLICY,
        "production_ready": False,
        "runtime_verified": False,
        "release_authorized": False,
    }
    if (
        set(summary) != {*expected, "acquisition_receipt"}
        or any(summary[key] != value for key, value in expected.items())
        or any(
            summary[key] is not False
            for key in ("production_ready", "runtime_verified", "release_authorized")
        )
    ):
        raise ValueError("historical acquisition identity mismatch")
    acquired = path / "acquired"
    private_dir(acquired)
    with oci.directory(acquired) as root:
        raw = oci.contents(root, "acquisition-receipt.json", 65536)
        if summary["acquisition_receipt"] != {
            "path": "acquisition-receipt.json",
            "size_bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }:
            raise ValueError("receipt byte descriptor mismatch")
        receipt = oci.document(raw)
        if (
            set(receipt) != {*expected, "schema_version", "verification", "layout"}
            or any(receipt[key] != value for key, value in expected.items())
            or type(receipt["schema_version"]) is not int
            or receipt["schema_version"] != 1
            or any(
                receipt[key] is not False
                for key in (
                    "production_ready",
                    "runtime_verified",
                    "release_authorized",
                )
            )
        ):
            raise ValueError("receipt identity mismatch")
        if receipt["verification"] != CHECKS:
            raise ValueError("receipt verification mismatch")
        digest = expected["manifest_digest"]
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise ValueError("invalid Core digest")
        with oci.subdirectory(root, "layout") as layout:
            diff_ids = oci.verify_diff_ids(layout, "core", digest)
            index = oci.document(oci.contents(layout, "index.json", oci.MAX_JSON_BYTES))
            manifest = oci.blob(
                layout, index["manifests"][0], {oci.MANIFEST}, json_blob=True
            )
        if receipt["layout"] != {
            "path": "layout",
            "manifest_digest": digest,
            "config_digest": manifest["config"]["digest"],
            "diff_ids": diff_ids,
            "os": "linux",
            "architecture": "amd64",
            "reference": "core",
        }:
            raise ValueError("verified layout mismatch")
    layout_path = acquired / "layout"
    if any(c in str(layout_path) for c in "@:\r\n"):
        raise ValueError("unsupported layout path")
    return layout_path, digest


def builder_name(env):
    return "historical-ws-" + env["GITHUB_RUN_ID"] + "-" + env["GITHUB_RUN_ATTEMPT"]


def clean_env(env, path):
    home = path / "home"
    home.mkdir(mode=0o700, exist_ok=True)
    private_dir(home)
    return {
        "PATH": env.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "DOCKER_CONFIG": str(home / ".docker"),
        "LANG": "C.UTF-8",
    }


def build(env, source):
    path = workspace(env)
    layout, digest = verified_layout(env, path)
    run_env = clean_env(env, path)
    builder = builder_name(env)
    archive = path / "source.tar"
    extracted = path / "source"
    extracted.mkdir(mode=0o700)
    base = historical.POLICY["base_digest"]
    tree = subprocess.run(
        ["git", "-C", str(source), "rev-parse", BUILD_COMMIT + "^{tree}"],
        env=run_env,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if tree != BUILD_TREE:
        raise ValueError("approved build input tree mismatch")
    subprocess.run(
        [
            "git",
            "-C",
            str(source),
            "merge-base",
            "--is-ancestor",
            historical.POLICY["source_sha"],
            BUILD_COMMIT,
        ],
        env=run_env,
        check=True,
    )
    subprocess.run(
        [
            "git",
            "-C",
            str(source),
            "diff",
            "--quiet",
            BUILD_COMMIT,
            "--",
            ".dockerignore",
            "editions",
            "shared",
        ],
        env=run_env,
        check=True,
    )
    subprocess.run(
        [
            "git",
            "-C",
            str(source),
            "archive",
            "--format=tar",
            "--output",
            str(archive),
            BUILD_COMMIT,
        ],
        env=run_env,
        check=True,
    )
    subprocess.run(
        ["tar", "-xf", str(archive), "-C", str(extracted)], env=run_env, check=True
    )
    marker = path / "builder"
    marker.touch(exist_ok=False)
    try:
        subprocess.run(
            [
                "docker",
                "buildx",
                "create",
                "--name",
                builder,
                "--driver",
                "docker-container",
                "--driver-opt",
                "image=moby/buildkit@sha256:7583a0667093d941826bcd1d2878d6a360dfd08a82c93e6d6a6f6cce78801e12",
            ],
            env=run_env,
            check=True,
        )
        subprocess.run(
            [
                "docker",
                "buildx",
                "build",
                "--builder",
                builder,
                "--platform",
                "linux/amd64",
                "--no-cache",
                "--output=type=cacheonly",
                "--provenance=false",
                "--sbom=false",
                "--build-context",
                f"{CONTEXT}=oci-layout://{layout}@{digest}",
                "--build-arg",
                f"core_image={CONTEXT}",
                "--build-arg",
                f"fedora_bootc_base=registry.fedoraproject.org/fedora-bootc@{base}",
                "--build-arg",
                f"fedora_bootc_digest={base}",
                "--build-arg",
                "fedora_version=45",
                "--build-arg",
                f"image_version=45.{BUILD_COMMIT[:12]}",
                "--build-arg",
                "image_channel=testing",
                "--file",
                str(extracted / RECIPE),
                str(extracted),
            ],
            env=run_env,
            check=True,
        )
    finally:
        subprocess.run(
            ["docker", "buildx", "rm", "--force", builder], env=run_env, check=True
        )
        marker.unlink()


def cleanup(env):
    path = workspace(env)
    if not path.exists():
        return
    private_dir(path)
    try:
        if (path / "builder").exists():
            subprocess.run(
                ["docker", "buildx", "rm", "--force", builder_name(env)],
                env=clean_env(env, path),
                check=True,
            )
    finally:
        shutil.rmtree(path)


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("acquire", "build", "cleanup"):
        raise SystemExit("expected acquire, build or cleanup")
    if sys.argv[1] == "acquire":
        acquire(os.environ)
    elif sys.argv[1] == "build":
        build(os.environ, Path(__file__).resolve().parents[3])
    else:
        cleanup(os.environ)


if __name__ == "__main__":
    main()
