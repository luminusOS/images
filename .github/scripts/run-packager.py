import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

PACKAGER = "ghcr.io/luminusos/images-packager@sha256:c9bf27bce137d711d277d06134f6c8f279198517a64acde43be1496a9f8dcadc"
WORKSTATION = "ghcr.io/luminusos/luminusos-workstation"
CANDIDATES = "ghcr.io/luminusos/luminusos-candidates"
MANIFESTS = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}
INDEXES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}


def build_inputs(kind, env):
    if not re.fullmatch(
        r"[A-Za-z0-9_-][A-Za-z0-9_.-]*\." + kind, env.get("OUTPUT_NAME", "")
    ):
        raise ValueError("invalid artifact filename")
    key = "WORKSTATION_ISO_IMAGE" if kind == "iso" else "WORKSTATION_IMAGE"
    image = env.get(key, "")
    repo, _, digest = image.partition("@")
    if repo not in {WORKSTATION, CANDIDATES} or not re.fullmatch(
        r"sha256:[0-9a-f]{64}", digest
    ):
        raise ValueError("expected a pinned Workstation image")
    target = env.get("WORKSTATION_TARGET_IMAGE")
    if kind == "iso" and repo != CANDIDATES:
        raise ValueError("the live image must be a candidate")
    if kind == "qcow2" and repo == CANDIDATES:
        tag = {"refs/heads/main": "testing-45", "refs/heads/release/45": "45"}.get(
            env.get("GITHUB_REF")
        )
        if not tag or target != f"{WORKSTATION}:{tag}":
            raise ValueError("wrong Workstation update channel")
    elif target is not None:
        raise ValueError("only release disks accept an update channel")
    return key, image, target


def select_manifest(image, manifest):
    if not isinstance(manifest, dict) or manifest.get("schemaVersion") != 2:
        raise ValueError("invalid image manifest schema")
    media_type = manifest.get("mediaType")
    if media_type in MANIFESTS:
        if (
            not isinstance(manifest.get("config"), dict)
            or not isinstance(manifest.get("layers"), list)
            or "manifests" in manifest
        ):
            raise ValueError("invalid image manifest shape")
        return image
    if media_type not in INDEXES or not isinstance(manifest.get("manifests"), list):
        raise ValueError("invalid image index shape or media type")
    candidates = []
    for descriptor in manifest["manifests"]:
        if not isinstance(descriptor, dict) or "platform" not in descriptor:
            raise ValueError("invalid image index descriptor")
        platform = descriptor.get("platform")
        digest = descriptor.get("digest")
        if (
            not isinstance(platform, dict)
            or not isinstance(platform.get("os"), str)
            or not isinstance(platform.get("architecture"), str)
            or descriptor.get("mediaType") not in MANIFESTS
            or not isinstance(digest, str)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
        ):
            raise ValueError("invalid image index platform, media type or digest")
        if platform["os"] == "linux" and platform["architecture"] == "amd64":
            candidates.append(digest)
    if len(candidates) != 1:
        raise ValueError("image index must contain exactly one linux/amd64 manifest")
    return f"{image.split('@')[0]}@{candidates[0]}"


def inspect(image, auth, env, flag="--raw"):
    raw = subprocess.run(
        ["skopeo", "inspect", flag, "--authfile", auth, f"docker://{image}"],
        env=env,
        check=True,
        stdout=subprocess.PIPE,
    ).stdout
    if (
        flag == "--raw"
        and "sha256:" + hashlib.sha256(raw).hexdigest() != image.partition("@")[2]
    ):
        raise ValueError("registry manifest digest mismatch")
    return raw


def package(kind):
    env = os.environ.copy()
    token = env.pop("GHCR_TOKEN", "")
    if env.get("FEDORA_VERSION") != "45":
        raise ValueError("this packager supports Fedora 45 only")
    if not token or not env.get("GHCR_USER"):
        raise ValueError("the private packager requires registry read access")
    if kind != "check":
        key, image, target = build_inputs(kind, env)
    with tempfile.TemporaryDirectory(dir=env["RUNNER_TEMP"], prefix="packager-") as tmp:
        auth = str(Path(tmp) / "auth.json")
        subprocess.run(
            [
                "skopeo",
                "login",
                "--authfile",
                auth,
                "--username",
                env["GHCR_USER"],
                "--password-stdin",
                "ghcr.io",
            ],
            env=env,
            input=token,
            text=True,
            check=True,
        )
        if kind == "check":
            inspect(PACKAGER, auth, env)
            print(f"Verified read access to {PACKAGER}")
            return
        selected = select_manifest(image, json.loads(inspect(image, auth, env)))
        config = json.loads(inspect(selected, auth, env, "--config"))
        if (
            not isinstance(config, dict)
            or config.get("os") != "linux"
            or config.get("architecture") != "amd64"
        ):
            raise ValueError("packaging requires a linux/amd64 image")
        print(f"Packaging source: {image}; platform manifest: {selected}", flush=True)
        options = ["-e", f"{key}={selected}", "-e", f"OUTPUT_NAME={env['OUTPUT_NAME']}"]
        if target:
            options.extend(["-e", f"WORKSTATION_TARGET_IMAGE={target}"])
        if selected.startswith(CANDIDATES + "@"):
            options.extend(
                [
                    "-v",
                    f"{auth}:/run/ghcr.json:ro",
                    "-e",
                    "REGISTRY_AUTH_FILE=/run/ghcr.json",
                ]
            )
        subprocess.run(
            [
                "sudo",
                "podman",
                "run",
                "--rm",
                "--privileged",
                "--authfile",
                auth,
                "--security-opt",
                "label=type:unconfined_t",
                # Nested Podman needs a native backing filesystem. --rm removes the anonymous volume.
                "-v",
                "/var/lib/containers/storage",
                "-v",
                f"{Path.cwd()}:/work",
                "-w",
                "/work",
                *options,
                PACKAGER,
                "python3",
                ".github/scripts/ci-package.py",
                kind,
            ],
            env=env,
            check=True,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("format", choices=("check", "iso", "qcow2"))
    package(parser.parse_args().format)
