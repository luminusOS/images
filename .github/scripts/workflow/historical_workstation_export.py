"""Opt-in local export; the resulting digest is not an admission decision."""

import importlib.util
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "historical_workstation_executor",
    Path(__file__).with_name("historical_workstation_executor.py"),
)
executor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(executor)

transport_spec = importlib.util.spec_from_file_location(
    "workstation_transport", Path(__file__).with_name("workstation_transport.py")
)
transport = importlib.util.module_from_spec(transport_spec)
transport_spec.loader.exec_module(transport)

MAX_COMPRESSED_READ_BYTES = 64 * 1024**3
MAX_VERIFY_SECONDS = 600
MAX_BUILD_SECONDS = 7200
MAX_BUILDER_REMOVAL_SECONDS = 300
active_signals = None


class Interrupted(BaseException):
    pass


@contextmanager
def interruptible():
    global active_signals
    previous = {}
    state = {
        "interrupted": False,
        "cleaning": False,
        "launching": False,
        "pending": None,
    }

    def handle(signum, frame):
        if state["cleaning"] or state["launching"]:
            state["pending"] = signum
        elif not state["interrupted"]:
            state["interrupted"] = True
            raise Interrupted(f"interrupted by signal {signum}")

    if threading.active_count() != 1:
        raise RuntimeError("export requires a single-threaded process")
    if active_signals is not None:
        raise RuntimeError("nested export is unsupported")
    active_signals = state
    try:
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous[signum] = signal.signal(signum, handle)
        yield state
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
        active_signals = None


def run_command(
    argv, *, env=None, check=False, capture_output=False, text=False, timeout=None
):
    failure = None
    try:
        return _run_command(
            argv,
            env=env,
            check=check,
            capture_output=capture_output,
            text=text,
            timeout=timeout,
        )
    except subprocess.CalledProcessError as exc:
        failure = ("exit", exc.returncode)
    except subprocess.TimeoutExpired as exc:
        if argv[:3] == ["docker", "buildx", "build"]:
            print("Workstation build phase timed out", file=sys.stderr, flush=True)
        elif argv[:3] == ["docker", "buildx", "rm"]:
            print(
                "Workstation builder cleanup phase timed out",
                file=sys.stderr,
                flush=True,
            )
        failure = ("timeout", exc.timeout)
    except (OSError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError):
        failure = ("error", None)
    if failure[0] == "exit":
        raise subprocess.CalledProcessError(failure[1], "private command")
    if failure[0] == "timeout":
        raise subprocess.TimeoutExpired("private command", failure[1])
    raise RuntimeError("private command failed")


def _run_command(
    argv, *, env=None, check=False, capture_output=False, text=False, timeout=None
):
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise RuntimeError("default SIGCHLD disposition required")
    proc = None
    reserved = False
    deadline = None if timeout is None else time.monotonic() + timeout
    with ExitStack() as stack:
        tmpdir = env.get("HOME") if env else None
        stdout_file = (
            stack.enter_context(tempfile.TemporaryFile(dir=tmpdir))
            if capture_output
            else None
        )
        stderr_file = (
            stack.enter_context(tempfile.TemporaryFile(dir=tmpdir))
            if capture_output
            else None
        )
        try:
            if active_signals is not None:
                active_signals["launching"] = True
            proc = subprocess.Popen(
                argv,
                env=env,
                stdout=stdout_file if capture_output else subprocess.DEVNULL,
                stderr=stderr_file if capture_output else subprocess.DEVNULL,
                start_new_session=True,
            )
            reserved = True
            if active_signals is not None:
                active_signals["launching"] = False
                if (
                    active_signals["pending"] is not None
                    and not active_signals["cleaning"]
                ):
                    active_signals["interrupted"] = True
                    raise Interrupted(
                        f"interrupted by signal {active_signals['pending']}"
                    )
            while (
                os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                is None
            ):
                if deadline is not None and time.monotonic() >= deadline:
                    raise subprocess.TimeoutExpired(argv, timeout)
                time.sleep(0.02)
            if deadline is not None and time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(argv, timeout)
            os.killpg(proc.pid, signal.SIGKILL)
            if active_signals is not None:
                active_signals["launching"] = True
            proc.wait()
            reserved = False
            if active_signals is not None:
                active_signals["launching"] = False
                if (
                    active_signals["pending"] is not None
                    and not active_signals["cleaning"]
                ):
                    active_signals["interrupted"] = True
                    raise Interrupted(
                        f"interrupted by signal {active_signals['pending']}"
                    )
        except BaseException:
            if proc is not None and reserved:
                previous_cleaning = (
                    active_signals["cleaning"] if active_signals else False
                )
                if active_signals is not None:
                    active_signals["cleaning"] = True
                try:
                    try:
                        os.killpg(proc.pid, signal.SIGTERM)
                        time.sleep(0.1)
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait(timeout=3)
                    reserved = False
                finally:
                    if active_signals is not None:
                        active_signals["cleaning"] = previous_cleaning
            raise
        finally:
            if active_signals is not None:
                active_signals["launching"] = False
        stdout = stderr = None
        if capture_output:
            stdout_file.seek(0)
            stderr_file.seek(0)
            stdout = stdout_file.read()
            stderr = stderr_file.read()
            if text:
                stdout = stdout.decode()
                stderr = stderr.decode()
        result = subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)
        if check:
            result.check_returncode()
        return result


def bounded_image(
    layout, ref, compressed_limit=MAX_COMPRESSED_READ_BYTES, seconds=MAX_VERIFY_SECONDS
):
    oci = executor.oci
    if (
        type(compressed_limit) is not int
        or not 0 < compressed_limit <= MAX_COMPRESSED_READ_BYTES
    ):
        raise ValueError("invalid compressed byte limit")
    if not isinstance(seconds, (int, float)) or not 0 <= seconds <= MAX_VERIFY_SECONDS:
        raise ValueError("invalid verification deadline")
    deadline = time.monotonic() + seconds
    remaining = compressed_limit
    original_contents = oci.contents
    original_hasher = oci.DiffIDHasher

    def limited_contents(parent, name, limit, expected=None, **kwargs):
        nonlocal remaining
        if time.monotonic() >= deadline:
            raise ValueError("OCI verification deadline exceeded")
        if expected is not None and expected.get("mediaType") in oci.LAYERS:
            size = expected.get("size")
            if type(size) is not int or size <= 0 or size > remaining:
                raise ValueError("compressed OCI byte budget exceeded")
            remaining -= size
        prior = kwargs.get("deadline")
        kwargs["deadline"] = min(prior, deadline) if prior is not None else deadline
        return original_contents(parent, name, limit, expected, **kwargs)

    class LimitedHasher(original_hasher):
        def __init__(self, compressed, remaining, current_deadline):
            super().__init__(compressed, remaining, min(current_deadline, deadline))

    oci.contents = limited_contents
    oci.DiffIDHasher = LimitedHasher
    try:
        with oci.directory(layout) as root:
            index = oci.document(oci.contents(root, "index.json", oci.MAX_JSON_BYTES))
            oci.require(
                isinstance(index.get("manifests"), list)
                and len(index["manifests"]) == 1,
                "OCI layout must contain exactly one manifest",
            )
            descriptor = index["manifests"][0]
            oci.require(isinstance(descriptor, dict), "invalid OCI descriptor")
            digest = descriptor.get("digest")
            oci.expected_digest(digest)
            manifest = oci.blob(root, descriptor, {oci.MANIFEST}, json_blob=True)
            layers = manifest.get("layers")
            oci.require(
                isinstance(layers, list) and len(layers) <= oci.MAX_LAYERS,
                "invalid OCI layers",
            )
            declared_bytes = 0
            for layer in layers:
                oci.require(isinstance(layer, dict), "invalid OCI layer")
                size = layer.get("size")
                oci.require(type(size) is int and size > 0, "invalid OCI layer size")
                declared_bytes += size
                oci.require(
                    declared_bytes * 2 <= compressed_limit,
                    "compressed OCI byte budget exceeded",
                )
            ids = oci.verify_diff_ids(root, ref, digest)
        if time.monotonic() >= deadline:
            raise ValueError("OCI verification deadline exceeded")
        return digest, ids
    finally:
        oci.contents = original_contents
        oci.DiffIDHasher = original_hasher


@contextmanager
def shared_verification_budget(budget=None):
    oci = executor.oci
    if budget is None:
        budget = {"bytes": MAX_COMPRESSED_READ_BYTES, "seconds": MAX_VERIFY_SECONDS}
    started = time.monotonic()
    deadline = started + budget["seconds"]
    original_contents = oci.contents
    original_hasher = oci.DiffIDHasher

    def limited_contents(parent, name, limit, expected=None, **kwargs):
        if time.monotonic() >= deadline:
            raise ValueError("OCI verification deadline exceeded")
        if expected is not None and expected.get("mediaType") in oci.LAYERS:
            size = expected.get("size")
            if type(size) is not int or size <= 0 or size > budget["bytes"]:
                raise ValueError("compressed OCI byte budget exceeded")
            budget["bytes"] -= size
        prior = kwargs.get("deadline")
        kwargs["deadline"] = min(prior, deadline) if prior is not None else deadline
        return original_contents(parent, name, limit, expected, **kwargs)

    class LimitedHasher(original_hasher):
        def __init__(self, compressed, remaining, current_deadline):
            super().__init__(compressed, remaining, min(current_deadline, deadline))

    oci.contents = limited_contents
    oci.DiffIDHasher = LimitedHasher
    try:
        yield budget
    finally:
        budget["seconds"] = max(0, budget["seconds"] - (time.monotonic() - started))
        oci.contents = original_contents
        oci.DiffIDHasher = original_hasher


def export(env, source):
    budget = {"bytes": MAX_COMPRESSED_READ_BYTES, "seconds": MAX_VERIFY_SECONDS}
    with operation_lock(env), interruptible() as state:
        return _export(env, source, state, budget)


def export_and_pack(env, source, identity):
    transport.object_key(identity)
    path = executor.workspace(env)
    output = path.parent / (path.name + "-transport")
    budget = {"bytes": MAX_COMPRESSED_READ_BYTES, "seconds": MAX_VERIFY_SECONDS}
    with operation_lock(env), interruptible() as state:
        if executor.entry_exists(output):
            raise FileExistsError("transport output already exists")
        digest = _export(env, source, state, budget)
        executor.private_dir(path)
        if not executor.entry_exists(path / "recovery-required-v1"):
            raise RuntimeError("supervisor recovery evidence is unavailable")
        if executor.entry_exists(path / "builder"):
            raise RuntimeError("builder evidence requires recovery")
        facts = transport.pack(identity, path / "workstation-oci", output, digest)
        transport.verify_packed(identity, output, facts, digest, path)
        shutil.rmtree(path)
        return facts


def workflow_pack(env, source):
    executor.historical.validate_context(env)
    identity = {
        "repository_id": env["GITHUB_REPOSITORY_ID"],
        "run_id": env["GITHUB_RUN_ID"],
        "run_attempt": env["GITHUB_RUN_ATTEMPT"],
        "workflow_sha": env["GITHUB_WORKFLOW_SHA"],
    }
    transport.object_key(identity)
    return export_and_pack(env, source, identity)


def workflow_pack_to_output(env, source):
    facts = workflow_pack(env, source)
    identity = {
        "repository_id": env["GITHUB_REPOSITORY_ID"],
        "run_id": env["GITHUB_RUN_ID"],
        "run_attempt": env["GITHUB_RUN_ATTEMPT"],
        "workflow_sha": env["GITHUB_WORKFLOW_SHA"],
    }
    transport.validate_facts(identity, facts)
    with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write("".join(f"{key}={value}\n" for key, value in facts.items()))


def operation_lock(env):
    return executor.operation_lock(env)


def command_output(argv, env):
    return run_command(
        argv, env=env, check=True, capture_output=True, text=True, timeout=30
    ).stdout


def daemon_identity(env):
    context = command_output(["docker", "context", "show"], env).strip()
    endpoint = command_output(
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
    daemon = command_output(["docker", "info", "--format", "{{.ID}}"], env).strip()
    if context != "default" or endpoint != "unix:///var/run/docker.sock":
        raise RuntimeError("unexpected docker context or endpoint")
    if not re.fullmatch(r"[A-Za-z0-9:._-]{12,128}", daemon):
        raise RuntimeError("ambiguous docker daemon identity")
    return context, endpoint, daemon


def builder_resources(env, builder):
    container = "buildx_buildkit_" + builder + "0"
    volume = container + "_state"
    containers = command_output(
        ["docker", "container", "ls", "--all", "--format", "{{.Names}}"], env
    ).splitlines()
    volumes = command_output(
        ["docker", "volume", "ls", "--format", "{{.Name}}"], env
    ).splitlines()
    if any(
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", n) for n in containers + volumes
    ):
        raise RuntimeError("ambiguous docker resource listing")
    if len(containers) != len(set(containers)) or len(volumes) != len(set(volumes)):
        raise RuntimeError("duplicate docker resource listing")
    return [n for n in containers if n == container], [
        n for n in volumes if n == volume
    ]


def validate_builder(env, builder):
    output = command_output(["docker", "buildx", "inspect", builder], env)
    names = re.findall(r"^Name:\s*(\S+)\s*$", output, re.MULTILINE)
    drivers = re.findall(r"^Driver:\s*(\S+)\s*$", output, re.MULTILINE)
    endpoints = re.findall(r"^Endpoint:\s*(\S+)\s*$", output, re.MULTILINE)
    if (
        names != [builder, builder + "0"]
        or drivers != ["docker-container"]
        or endpoints != ["unix:///var/run/docker.sock"]
    ):
        raise RuntimeError("ambiguous builder nodes or endpoint")


def remove_builder(path, run_env, builder, expected_identity=None):
    identity = daemon_identity(run_env)
    if expected_identity is not None and identity != expected_identity:
        raise RuntimeError("docker daemon changed before removal")
    validate_builder(run_env, builder)
    if daemon_identity(run_env) != identity:
        raise RuntimeError("docker daemon changed before removal")
    run_command(
        ["docker", "buildx", "rm", "--force", builder],
        env=run_env,
        check=True,
        timeout=MAX_BUILDER_REMOVAL_SECONDS,
    )
    if daemon_identity(run_env) != identity:
        raise RuntimeError("docker daemon changed after removal")
    containers, volumes = builder_resources(run_env, builder)
    if daemon_identity(run_env) != identity:
        raise RuntimeError("docker daemon changed during verification")
    if containers or volumes:
        raise RuntimeError("builder resources remain after removal")
    instance = Path(run_env["DOCKER_CONFIG"]) / "buildx" / "instances" / builder
    if executor.entry_exists(instance):
        raise RuntimeError("builder instance remains after removal")
    receipt = path / "builder-removal-success-v3"
    fd = os.open(receipt, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write((builder + "\n").encode("ascii"))
        stream.flush()
        os.fsync(stream.fileno())
    with executor.oci.directory(path) as root:
        os.fsync(root)
    (path / "builder").unlink()
    with executor.oci.directory(path) as root:
        os.fsync(root)


def cleanup(env):
    with operation_lock(env), interruptible():
        path = executor.workspace(env)
        if not path.exists() and not path.is_symlink():
            return
        executor.private_dir(path)
        if executor.entry_exists(path / "recovery-required-v1"):
            raise RuntimeError("authoritative builder manual recovery required")
        marker = path / "builder"
        if executor.entry_exists(marker):
            raise RuntimeError("authoritative builder evidence requires recovery")
        receipt = path / "builder-removal-success-v3"
        try:
            fd = os.open(receipt, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            raise RuntimeError(
                "authoritative removal evidence is unavailable"
            ) from None
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1
                or stream.read(512)
                != (executor.builder_name(env) + "\n").encode("ascii")
            ):
                raise ValueError("invalid removal evidence")
        shutil.rmtree(path)


def _export(env, source, state, budget):
    path = executor.workspace(env)
    for name in (
        "builder",
        "builder-removal-success-v1",
        "builder-removal-success-v2",
        "builder-removal-success-v3",
    ):
        evidence = path / name
        if evidence.exists() or evidence.is_symlink():
            raise ValueError("previous builder evidence exists")
    executor.private_dir(path)
    executor.require_executor_clean(path)
    with shared_verification_budget(budget):
        layout, core_digest = executor.verified_layout(env, path)
    destination = path / "workstation-oci"
    receipt = path / "workstation-manifest-digest"
    if any(c in str(destination) for c in ",\r\n"):
        raise ValueError("unsupported exporter destination")
    if (
        destination.exists()
        or destination.is_symlink()
        or receipt.exists()
        or receipt.is_symlink()
    ):
        raise ValueError("export destination already exists")
    run_env = executor.clean_env(env, path)
    builder = executor.builder_name(env)
    instance = Path(run_env["DOCKER_CONFIG"]) / "buildx" / "instances" / builder
    if executor.entry_exists(instance):
        raise RuntimeError("builder instance already exists")
    version = command_output(["docker", "buildx", "version"], run_env).strip()
    if not re.search(r"(?:^|\s)v0\.39\.1(?:\s|$)", version):
        raise RuntimeError("unsupported buildx version")
    identity = daemon_identity(run_env)
    if any(builder_resources(run_env, builder)):
        raise RuntimeError("builder resources already exist")
    if daemon_identity(run_env) != identity:
        raise RuntimeError("docker daemon changed before creation")
    archive = path / "source.tar"
    extracted = path / "source"
    extracted.mkdir(mode=0o700)
    base = executor.historical.POLICY["base_digest"]
    tree = run_command(
        ["git", "-C", str(source), "rev-parse", executor.BUILD_COMMIT + "^{tree}"],
        env=run_env,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if tree != executor.BUILD_TREE:
        raise ValueError("approved build input tree mismatch")
    for args in (
        [
            "merge-base",
            "--is-ancestor",
            executor.historical.POLICY["source_sha"],
            executor.BUILD_COMMIT,
        ],
        [
            "diff",
            "--quiet",
            executor.BUILD_COMMIT,
            "--",
            ".dockerignore",
            "editions",
            "shared",
        ],
        ["archive", "--format=tar", "--output", str(archive), executor.BUILD_COMMIT],
    ):
        run_command(["git", "-C", str(source), *args], env=run_env, check=True)
    run_command(
        ["tar", "-xf", str(archive), "-C", str(extracted)], env=run_env, check=True
    )
    marker = path / "builder"
    created = False
    executor.require_manual_recovery(path, builder, identity)
    try:
        previous = signal.pthread_sigmask(
            signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM}
        )
        try:
            os.mkdir(destination, 0o700)
            created = True
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous)
        protected = path / "export-protected"
        protected_fd = os.open(
            protected, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
        )
        try:
            os.fsync(protected_fd)
        finally:
            os.close(protected_fd)
        with executor.oci.directory(path) as root:
            os.fsync(root)
        executor.invalidate_executor_clean(path)
        marker_fd = os.open(
            marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
        )
        try:
            os.fsync(marker_fd)
        finally:
            os.close(marker_fd)
        with executor.oci.directory(path) as root:
            os.fsync(root)
        builder_created = False
        try:
            run_command(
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
            if daemon_identity(run_env) != identity:
                raise RuntimeError("docker daemon changed after creation")
            validate_builder(run_env, builder)
            if daemon_identity(run_env) != identity:
                raise RuntimeError("docker daemon changed before build")
            print("Workstation build phase", file=sys.stderr, flush=True)
            run_command(
                [
                    "docker",
                    "buildx",
                    "build",
                    "--builder",
                    builder,
                    "--platform",
                    "linux/amd64",
                    "--no-cache",
                    f"--output=type=oci,tar=false,name=workstation:workstation,dest={destination}",
                    "--provenance=false",
                    "--sbom=false",
                    "--build-context",
                    f"{executor.CONTEXT}=oci-layout://{layout}@{core_digest}",
                    "--build-arg",
                    f"core_image={executor.CONTEXT}",
                    "--build-arg",
                    f"fedora_bootc_base=registry.fedoraproject.org/fedora-bootc@{base}",
                    "--build-arg",
                    f"fedora_bootc_digest={base}",
                    "--build-arg",
                    "fedora_version=45",
                    "--build-arg",
                    f"image_version=45.{executor.BUILD_COMMIT[:12]}",
                    "--build-arg",
                    "image_channel=testing",
                    "--file",
                    str(extracted / executor.RECIPE),
                    str(extracted),
                ],
                env=run_env,
                check=True,
                timeout=MAX_BUILD_SECONDS,
            )
        finally:
            if builder_created:
                state["cleaning"] = True
                try:
                    print(
                        "Workstation builder cleanup phase", file=sys.stderr, flush=True
                    )
                    remove_builder(path, run_env, builder, identity)
                finally:
                    state["cleaning"] = False
        if state["pending"] is not None:
            raise Interrupted(f"interrupted by signal {state['pending']}")
        with shared_verification_budget(budget):
            digest, workstation_diff_ids = bounded_image(destination, "workstation")
            with executor.oci.directory(layout) as root:
                core_diff_ids = executor.oci.verify_diff_ids(root, "core", core_digest)
        executor.oci.require_base_prefix(core_diff_ids, workstation_diff_ids)
        fd = os.open(
            receipt, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
        )
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write(digest + "\n")
        return digest
    except BaseException:
        if not executor.entry_exists(marker) and not executor.entry_exists(
            path / "recovery-required-v1"
        ):
            if created and destination.is_symlink():
                destination.unlink()
            elif created and destination.exists():
                shutil.rmtree(destination)
            receipt.unlink(missing_ok=True)
        raise


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("export", "cleanup", "workflow-pack"):
        raise SystemExit("expected export, cleanup or workflow-pack")
    if sys.argv[1] == "export":
        export(os.environ, Path(__file__).resolve().parents[3])
    elif sys.argv[1] == "workflow-pack":
        workflow_pack_to_output(os.environ, Path(__file__).resolve().parents[3])
    else:
        cleanup(os.environ)
