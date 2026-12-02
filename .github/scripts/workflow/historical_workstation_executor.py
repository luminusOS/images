"""Testing-only historical Core consumer; never exports its build result."""

import fcntl
import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from contextlib import contextmanager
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


@contextmanager
def operation_lock(env):
    path = workspace(env)
    with oci.directory(path.parent) as parent:
        info = os.fstat(parent)
        if info.st_uid not in (0, os.geteuid()) or stat.S_IMODE(info.st_mode) & 0o022:
            raise ValueError("trusted lock parent required")
        fd = os.open(
            "." + path.name + ".lock",
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=parent,
        )
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1
            ):
                raise ValueError("private owned lock file required")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError("operation lock is held") from None
            yield
        finally:
            os.close(fd)


def private_dir(path):
    with oci.directory(path) as fd:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("private owned workspace required")


def entry_exists(path):
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    return True


def sync_workspace(path):
    with oci.directory(path) as root:
        os.fsync(root)


def require_manual_recovery(path, builder, daemon):
    fd = os.open(
        path / "recovery-required-v1",
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )
    with os.fdopen(fd, "w", encoding="ascii") as stream:
        json.dump(
            {
                "schema_version": 1,
                "builder": builder,
                "node": builder + "0",
                "context": daemon[0],
                "endpoint": daemon[1],
                "daemon_id": daemon[2],
                "buildx_version": "0.39.1",
            },
            stream,
            sort_keys=True,
        )
        stream.flush()
        os.fsync(stream.fileno())
    sync_workspace(path)


def mark_executor_clean(path):
    fd = os.open(
        path / "executor-clean-v3",
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    sync_workspace(path)


def invalidate_executor_clean(path):
    (path / "executor-clean-v3").unlink(missing_ok=True)
    sync_workspace(path)


def require_executor_clean(path, *, supervised=False):
    names = ("builder", "export-protected")
    if not supervised:
        names += ("recovery-required-v1",)
    for name in names:
        evidence = path / name
        if entry_exists(evidence):
            raise RuntimeError("builder or export evidence requires recovery")
    try:
        fd = os.open(
            path / "executor-clean-v3", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        )
    except FileNotFoundError:
        raise RuntimeError("executor cleanup evidence is unavailable") from None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
            or stream.read(1)
        ):
            raise ValueError("invalid executor cleanup evidence")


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
    with operation_lock(env):
        _acquire(env)


def _acquire(env):
    path = workspace(env)
    os.mkdir(path, 0o700)
    private_dir(path)
    mark_executor_clean(path)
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


def private_run(argv, *, check=False, **kwargs):
    if not kwargs.get("capture_output"):
        kwargs["stdout"] = subprocess.DEVNULL
        kwargs["stderr"] = subprocess.DEVNULL
    failure = None
    try:
        return subprocess.run(argv, check=check, **kwargs)
    except subprocess.CalledProcessError as exc:
        failure = ("exit", exc.returncode)
    except subprocess.TimeoutExpired as exc:
        failure = ("timeout", exc.timeout)
    except (OSError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError):
        failure = ("error", None)
    if failure[0] == "exit":
        raise subprocess.CalledProcessError(failure[1], "private command")
    if failure[0] == "timeout":
        raise subprocess.TimeoutExpired("private command", failure[1])
    raise RuntimeError("private command failed")


def docker_output(argv, env):
    return private_run(
        argv, env=env, check=True, capture_output=True, text=True, timeout=30
    ).stdout


def daemon_identity(env):
    context = docker_output(["docker", "context", "show"], env).strip()
    endpoint = docker_output(
        [
            "docker",
            "context",
            "inspect",
            context,
            "--format",
            "{{.Endpoints.docker.Host}}",
        ],
        env,
    ).strip()
    daemon = docker_output(["docker", "info", "--format", "{{.ID}}"], env).strip()
    if context != "default" or endpoint != "unix:///var/run/docker.sock":
        raise RuntimeError("unexpected docker context or endpoint")
    if not re.fullmatch(r"[A-Za-z0-9:._-]{12,128}", daemon):
        raise RuntimeError("ambiguous docker daemon identity")
    return context, endpoint, daemon


def builder_resources(env, builder):
    container = "buildx_buildkit_" + builder + "0"
    containers = docker_output(
        ["docker", "container", "ls", "--all", "--format", "{{.Names}}"], env
    ).splitlines()
    volumes = docker_output(
        ["docker", "volume", "ls", "--format", "{{.Name}}"], env
    ).splitlines()
    if any(
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", n) for n in containers + volumes
    ):
        raise RuntimeError("ambiguous docker resource listing")
    if len(containers) != len(set(containers)) or len(volumes) != len(set(volumes)):
        raise RuntimeError("duplicate docker resource listing")
    return [n for n in containers if n == container], [
        n for n in volumes if n == container + "_state"
    ]


def validate_builder(env, builder):
    output = docker_output(["docker", "buildx", "inspect", builder], env)
    names = re.findall(r"^Name:\s*(\S+)\s*$", output, re.MULTILINE)
    drivers = re.findall(r"^Driver:\s*(\S+)\s*$", output, re.MULTILINE)
    endpoints = re.findall(r"^Endpoint:\s*(\S+)\s*$", output, re.MULTILINE)
    if (
        names != [builder, builder + "0"]
        or drivers != ["docker-container"]
        or endpoints != ["unix:///var/run/docker.sock"]
    ):
        raise RuntimeError("ambiguous builder nodes or endpoint")


def check_identity(env, expected):
    if daemon_identity(env) != expected:
        raise RuntimeError("docker daemon changed")


def build(env, source):
    with operation_lock(env):
        _build(env, source)


def build_and_cleanup(env, source):
    with operation_lock(env):
        _build(env, source)
        path = workspace(env)
        private_dir(path)
        if not entry_exists(path / "recovery-required-v1"):
            raise RuntimeError("supervisor recovery evidence is unavailable")
        require_executor_clean(path, supervised=True)
        shutil.rmtree(path)


def _build(env, source):
    path = workspace(env)
    private_dir(path)
    require_executor_clean(path)
    layout, digest = verified_layout(env, path)
    run_env = clean_env(env, path)
    builder = builder_name(env)
    archive = path / "source.tar"
    extracted = path / "source"
    extracted.mkdir(mode=0o700)
    base = historical.POLICY["base_digest"]
    tree = private_run(
        ["git", "-C", str(source), "rev-parse", BUILD_COMMIT + "^{tree}"],
        env=run_env,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if tree != BUILD_TREE:
        raise ValueError("approved build input tree mismatch")
    private_run(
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
    private_run(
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
    private_run(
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
    private_run(
        ["tar", "-xf", str(archive), "-C", str(extracted)], env=run_env, check=True
    )
    instance = Path(run_env["DOCKER_CONFIG"]) / "buildx" / "instances" / builder
    if entry_exists(instance):
        raise RuntimeError("builder instance already exists")
    version = docker_output(["docker", "buildx", "version"], run_env).strip()
    if not re.search(r"(?:^|\s)v0\.39\.1(?:\s|$)", version):
        raise RuntimeError("unsupported buildx version")
    daemon = daemon_identity(run_env)
    if any(builder_resources(run_env, builder)):
        raise RuntimeError("builder resources already exist")
    check_identity(run_env, daemon)
    require_manual_recovery(path, builder, daemon)
    invalidate_executor_clean(path)
    marker = path / "builder"
    marker.touch(exist_ok=False)
    sync_workspace(path)
    builder_created = False
    try:
        private_run(
            [
                "docker",
                "buildx",
                "create",
                "--name",
                builder,
                "--node",
                builder + "0",
                "--driver",
                "docker-container",
                "--driver-opt",
                "image=moby/buildkit@sha256:7583a0667093d941826bcd1d2878d6a360dfd08a82c93e6d6a6f6cce78801e12",
                "default",
            ],
            env=run_env,
            check=True,
        )
        builder_created = True
        check_identity(run_env, daemon)
        validate_builder(run_env, builder)
        check_identity(run_env, daemon)
        private_run(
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
        if builder_created:
            check_identity(run_env, daemon)
            validate_builder(run_env, builder)
            check_identity(run_env, daemon)
            private_run(
                ["docker", "buildx", "rm", "--force", builder],
                env=run_env,
                check=True,
                timeout=30,
            )
            check_identity(run_env, daemon)
            remaining = builder_resources(run_env, builder)
            check_identity(run_env, daemon)
            if any(remaining):
                raise RuntimeError("builder resources remain after removal")
            if entry_exists(instance):
                raise RuntimeError("builder instance remains after removal")
            mark_executor_clean(path)
            marker.unlink()
            sync_workspace(path)


def cleanup(env):
    with operation_lock(env):
        _cleanup(env)


def _cleanup(env):
    path = workspace(env)
    if not path.exists():
        return
    private_dir(path)
    require_executor_clean(path)
    raise RuntimeError("standalone cleanup requires manual recovery")


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in (
        "acquire",
        "build",
        "build-and-cleanup",
        "cleanup",
    ):
        raise SystemExit("expected acquire, build, build-and-cleanup or cleanup")
    if sys.argv[1] == "acquire":
        acquire(os.environ)
    elif sys.argv[1] == "build":
        build(os.environ, Path(__file__).resolve().parents[3])
    elif sys.argv[1] == "build-and-cleanup":
        build_and_cleanup(os.environ, Path(__file__).resolve().parents[3])
    else:
        cleanup(os.environ)


if __name__ == "__main__":
    main()
