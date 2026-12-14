import hashlib
import hmac
import json
import os
import shlex
import signal
import subprocess
import sys
import threading
import time
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import test_nvidia_testing_pipeline as pipeline_tests

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / ".github/scripts/workflow")
)

import nvidia_relay_consume as consumer


@contextmanager
def relay():
    pipeline_tests.PipelineTests.setUpClass()
    fixture = pipeline_tests.PipelineTests("runTest")
    fixture.setUp()
    root = fixture.root
    target = root / "target.json"
    target.write_bytes(fixture.archive_fixture.target_shape.canonical_json)
    image = root / "image.json"
    image.write_text(json.dumps(fixture.receipt))
    producer = fixture.archive_fixture.producer
    prefix = "/test-bucket/candidates/7/12/1/"
    receipt = {
        "schema": 1,
        "archive_key": prefix.removeprefix("/test-bucket/") + "candidate.tar",
        "archive_sha256": hashlib.sha256(fixture.archive.read_bytes()).hexdigest(),
        "archive_size": fixture.archive.stat().st_size,
        "repository_id": "7",
        "repository": producer["repository"],
        "workflow_ref": f"{producer['repository']}/{producer['workflow']}@refs/heads/main",
        "ref": "refs/heads/main",
        "sha": producer["commit"],
        "run_id": "12",
        "run_attempt": "1",
        "jti": "jti",
        "received_at": 1796604606,
    }
    state = {"receipt": receipt, "archive": fixture.archive.read_bytes(), "paths": []}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            auth = self.headers["Authorization"]
            timestamp = self.headers["x-amz-date"]
            date = timestamp[:8]
            payload = hashlib.sha256(b"").hexdigest()
            canonical_headers = (
                f"host:{self.headers['Host']}\n"
                f"x-amz-content-sha256:{payload}\n"
                f"x-amz-date:{timestamp}\n"
            )
            names = "host;x-amz-content-sha256;x-amz-date"
            token = self.headers.get("x-amz-security-token")
            if token:
                canonical_headers += f"x-amz-security-token:{token}\n"
                names += ";x-amz-security-token"
            canonical = f"GET\n{self.path}\n\n{canonical_headers}\n{names}\n{payload}"
            scope = f"{date}/auto/s3/aws4_request"
            message = f"AWS4-HMAC-SHA256\n{timestamp}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}"
            key = b"AWS4secret-example"
            for part in (date, "auto", "s3", "aws4_request"):
                key = hmac.new(key, part.encode(), hashlib.sha256).digest()
            signature = hmac.new(key, message.encode(), hashlib.sha256).hexdigest()
            assert auth == (
                f"AWS4-HMAC-SHA256 Credential=access-example/{scope}, "
                f"SignedHeaders={names}, Signature={signature}"
            )
            state["paths"].append(self.path)
            if self.path == prefix + "receipt.json":
                content = state["receipt"]
                data = (
                    state.get(
                        "receipt_raw",
                        (
                            json.dumps(
                                content,
                                sort_keys=True,
                                separators=(",", ":"),
                                ensure_ascii=False,
                            )
                            + "\n"
                        ).encode(),
                    )
                    if content is not None
                    else None
                )
            elif self.path == prefix + "candidate.tar":
                data = state["archive"]
            else:
                data = None
            if data is None:
                self.send_response(404)
                self.end_headers()
                return
            if state.get("slow_headers") and self.path.endswith("receipt.json"):
                try:
                    for byte in b"HTTP/1.0 200 OK\r\nX-Slow: ":
                        self.connection.sendall(bytes([byte]))
                        time.sleep(0.05)
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.path.endswith(state.get("trickle", "<no-trickle>")):
                for byte in data:
                    try:
                        self.wfile.write(bytes([byte]))
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError):
                        break
                    time.sleep(0.05)
            elif state.get("stall") and self.path.endswith("candidate.tar"):
                self.wfile.write(data[:1])
                self.wfile.flush()
                state["started"].set()
                state["release"].wait(10)
            else:
                self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "NVIDIA_RELAY_R2_ENDPOINT": f"http://127.0.0.1:{server.server_port}",
        "NVIDIA_RELAY_R2_BUCKET": "test-bucket",
        "AWS_ACCESS_KEY_ID": "access-example",
        "AWS_SECRET_ACCESS_KEY": "secret-example",
    }
    args = {
        "target-json": target,
        "image-receipt-json": image,
        "expected-image-receipt-json": image,
        "expected-repository-id": "7",
        "expected-repository": producer["repository"],
        "expected-workflow-ref": receipt["workflow_ref"],
        "expected-ref": receipt["ref"],
        "expected-sha": producer["commit"],
        "expected-run-id": "12",
        "expected-run-attempt": "1",
        "expected-manifest-sha256": hashlib.sha256(
            fixture.archive_fixture.manifest
        ).hexdigest(),
        "expected-version": "45.abcdef123456",
        "runtime": fixture.runtime,
        "expected-runtime-sha256": hashlib.sha256(
            fixture.runtime.read_bytes()
        ).hexdigest(),
        "source": fixture.source,
        "sign-file": fixture.fixture.sign,
        "key": fixture.fixture.key,
        "cert": fixture.fixture.cert,
        "modinfo": fixture.fixture.modinfo,
        "output": root / "bundle",
    }
    command = [sys.executable, str(Path(consumer.__file__))]
    for name, value in args.items():
        command.extend(["--" + name, str(value)])
    try:
        yield state, args, command, env, root
    finally:
        state.get("release", threading.Event()).set()
        server.shutdown()
        server.server_close()
        thread.join()
        fixture.doCleanups()
        pipeline_tests.PipelineTests.tearDownClass()


def assert_clean(root):
    assert not (root / "bundle").exists()
    assert not list(root.glob(".nvidia-*"))


def worker_python_shim(root):
    shim = root / "worker-python"
    shim.write_text(
        "#!/bin/sh\n"
        f"export PYTHONPATH={shlex.quote(str(root))}\n"
        f'exec {shlex.quote(sys.executable)} "$@"\n'
    )
    shim.chmod(0o700)
    return shim


def _case_happy_path_real_pipeline_and_signed_http(relay):
    state, _args, command, env, root = relay
    result = subprocess.run(
        command, env=env, capture_output=True, text=True, timeout=30, check=False
    )
    assert result.returncode == 0, result.stderr
    assert (
        json.loads(result.stdout)["archive_sha256"]
        == state["receipt"]["archive_sha256"]
    )
    assert "secret-example" not in result.stdout + result.stderr
    assert (root / "bundle" / "pair-manifest.json").is_file()
    assert not list(root.glob(".nvidia-*"))
    assert len(state["paths"]) == 2


def _case_rejects_invalid_receipt_or_archive(relay, field, value):
    state, _args, command, env, root = relay
    state["receipt"][field] = value
    result = subprocess.run(
        command, env=env, capture_output=True, text=True, timeout=30, check=False
    )
    assert result.returncode != 0
    assert "secret-example" not in result.stderr
    assert_clean(root)


def _case_missing_objects(relay, missing):
    state, _args, command, env, root = relay
    state[missing] = None
    result = subprocess.run(
        command, env=env, capture_output=True, text=True, timeout=30, check=False
    )
    assert result.returncode != 0
    assert_clean(root)


def _case_wrong_manifest_fails_before_publication(relay):
    _state, _args, command, env, root = relay
    command[command.index("--expected-manifest-sha256") + 1] = "a" * 64
    result = subprocess.run(
        command, env=env, capture_output=True, text=True, timeout=30, check=False
    )
    assert result.returncode != 0
    assert_clean(root)


def _case_independent_archive_hash_is_enforced(relay):
    _state, _args, command, env, root = relay
    command.extend(["--expected-archive-sha256", "a" * 64])
    result = subprocess.run(
        command, env=env, capture_output=True, text=True, timeout=30, check=False
    )
    assert result.returncode != 0
    assert_clean(root)


def _case_existing_output_is_never_replaced(relay):
    _state, _args, command, env, root = relay
    output = root / "bundle"
    output.mkdir()
    (output / "existing").write_text("preserve")
    result = subprocess.run(
        command, env=env, capture_output=True, text=True, timeout=30, check=False
    )
    assert result.returncode != 0
    assert (output / "existing").read_text() == "preserve"
    assert not list(root.glob(".nvidia-*"))


def _case_sigterm_cleans_interrupted_download(relay):
    state, _args, command, env, root = relay
    state.update(stall=True, started=threading.Event(), release=threading.Event())
    process = subprocess.Popen(
        command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    try:
        assert state["started"].wait(10)
        process.send_signal(signal.SIGTERM)
        process.communicate(timeout=10)
        assert process.returncode != 0
        assert_clean(root)
    finally:
        state["release"].set()
        if process.poll() is None:
            process.kill()
            process.wait()


def _case_rejects_noncanonical_receipt(relay, variant):
    state, _args, command, env, root = relay
    receipt = state["receipt"]
    if variant == "order":
        data = json.dumps(receipt, separators=(",", ":")) + "\n"
    elif variant == "indent":
        data = json.dumps(receipt, sort_keys=True, indent=2) + "\n"
    else:
        data = json.dumps(receipt, sort_keys=True, separators=(",", ":"))
    state["receipt_raw"] = data.encode()
    result = subprocess.run(
        command, env=env, capture_output=True, text=True, timeout=10, check=False
    )
    assert result.returncode != 0
    assert_clean(root)


def _case_slow_trickle_exceeds_total_deadline(relay):
    state, _args, command, env, root = relay
    state["receipt_raw"] = (
        json.dumps(state["receipt"], sort_keys=True, separators=(",", ":")) + "\n"
    ).encode()
    state["trickle"] = "candidate.tar"
    command.extend(["--download-timeout", "0.3"])
    started = time.monotonic()
    result = subprocess.run(
        command, env=env, capture_output=True, text=True, timeout=5, check=False
    )
    assert time.monotonic() - started < 3
    assert result.returncode != 0
    assert len(state["paths"]) == 2
    assert_clean(root)


def _case_slow_receipt_exceeds_total_deadline(relay):
    state, _args, command, env, root = relay
    state["trickle"] = "receipt.json"
    command.extend(["--download-timeout", "0.3"])
    started = time.monotonic()
    result = subprocess.run(
        command, env=env, capture_output=True, text=True, timeout=5, check=False
    )
    assert time.monotonic() - started < 3
    assert result.returncode != 0
    assert len(state["paths"]) == 1
    assert_clean(root)


def _case_slow_headers_exceed_total_deadline(relay):
    state, _args, command, env, root = relay
    state["slow_headers"] = True
    command.extend(["--download-timeout", "0.3"])
    started = time.monotonic()
    result = subprocess.run(
        command, env=env, capture_output=True, text=True, timeout=5, check=False
    )
    assert time.monotonic() - started < 3
    assert result.returncode != 0
    assert len(state["paths"]) == 1
    assert_clean(root)


def _case_signing_tool_does_not_inherit_r2_credentials(relay):
    _state, args, command, env, root = relay
    sign = Path(args["sign-file"])
    script = sign.read_text()
    marker = root / "leaked"
    sign.write_text(
        script.replace(
            "import pathlib, struct, subprocess, sys, tempfile",
            "import json, os, pathlib, struct, subprocess, sys, tempfile\n"
            f"pathlib.Path({str(marker)!r}).write_text(json.dumps(dict(os.environ)))",
        )
    )
    env["AWS_SESSION_TOKEN"] = "token-example"
    env["AWS_OTHER_SECRET"] = "other-example"
    env["GH_TOKEN"] = "gh-token-example"
    env["GITHUB_TOKEN"] = "github-token-example"
    env["SIGNING_PASSPHRASE"] = "passphrase-example"
    env["UNKNOWN_SECRET"] = "unknown-example"
    env["PYTHONPATH"] = str(root / "untrusted-python-path")
    env["HOME"] = str(root / "ambient-home")
    env["TMPDIR"] = str(root)
    result = subprocess.run(
        command, env=env, capture_output=True, text=True, timeout=30, check=False
    )
    assert result.returncode == 0, result.stderr
    child_env = json.loads(marker.read_text())
    assert child_env["PATH"] == env["PATH"]
    assert set(child_env) <= {
        "PATH",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TZ",
        "HOME",
        "TMPDIR",
        "PYTHONNOUSERSITE",
        "PYTHONDONTWRITEBYTECODE",
    }
    assert child_env["HOME"] == child_env["TMPDIR"]
    assert Path(child_env["HOME"]).parent == root
    assert Path(child_env["HOME"]).name.startswith(".nvidia-relay-")
    assert not set(child_env) & {
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_OTHER_SECRET",
        "NVIDIA_RELAY_R2_ENDPOINT",
        "NVIDIA_RELAY_R2_BUCKET",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "SIGNING_PASSPHRASE",
        "UNKNOWN_SECRET",
    }


def _case_sigterm_during_pipeline_publication_restores_handler(relay):
    state, _args, command, env, root = relay
    state["receipt_raw"] = (
        json.dumps(state["receipt"], sort_keys=True, separators=(",", ":")) + "\n"
    ).encode()
    marker = root / "in-publication"
    (root / "sitecustomize.py").write_text(
        "import sys, time\n"
        "if '--relay-worker' in sys.argv:\n"
        f"    sys.path.insert(0, {str(Path(consumer.__file__).parent)!r})\n"
        "    import nvidia_testing_pipeline as p\n"
        "    verify = p.pair.verify_pair_bundle\n"
        "    def pause(manifest, *args, **kwargs):\n"
        "        if manifest.parent.name == 'bundle':\n"
        f"            open({str(marker)!r}, 'w').close()\n"
        "            time.sleep(3)\n"
        "        return verify(manifest, *args, **kwargs)\n"
        "    p.pair.verify_pair_bundle = pause\n"
    )
    shim = worker_python_shim(root)
    wrapper = root / "run-consumer.py"
    wrapper.write_text(
        "import signal, sys, time\n"
        f"sys.path.insert(0, {str(Path(consumer.__file__).parent)!r})\n"
        "import nvidia_relay_consume as c\n"
        f"c.sys.executable = {str(shim)!r}\n"
        "old = lambda *_: None\n"
        "signal.signal(signal.SIGTERM, old)\n"
        "verify = c.pipeline.pair.verify_pair_bundle\n"
        "def pause(manifest, *args, **kwargs):\n"
        "    if manifest.parent.name == 'bundle':\n"
        f"        open({str(marker)!r}, 'w').close()\n"
        "        time.sleep(3)\n"
        "    return verify(manifest, *args, **kwargs)\n"
        "c.pipeline.pair.verify_pair_bundle = pause\n"
        "try:\n"
        "    result = c.main()\n"
        "finally:\n"
        "    print('handler-restored=' + str(signal.getsignal(signal.SIGTERM) is old), file=sys.stderr)\n"
        "sys.exit(result)\n"
    )
    command[1] = str(wrapper)
    process = subprocess.Popen(
        command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    try:
        deadline = time.monotonic() + 20
        while not marker.exists() and time.monotonic() < deadline:
            assert process.poll() is None
            time.sleep(0.02)
        assert marker.exists()
        process.send_signal(signal.SIGTERM)
        _stdout, stderr = process.communicate(timeout=10)
        assert process.returncode != 0
        assert "handler-restored=True" in stderr
        assert_clean(root)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def _case_sigterm_kills_ignoring_worker_and_descendant(relay):
    _state, _args, command, env, root = relay
    marker = root / "worker-pids"
    (root / "sitecustomize.py").write_text(
        "import os, signal, subprocess, sys, time\n"
        "if '--relay-worker' in sys.argv:\n"
        "    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "    child = subprocess.Popen([sys.executable, '-c', "
        "'import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'])\n"
        "    time.sleep(.3)\n"
        f"    open({str(marker)!r}, 'w').write(f'{{os.getpid()}} {{child.pid}}')\n"
        "    while True: time.sleep(1)\n"
    )
    shim = worker_python_shim(root)
    wrapper = root / "wait-supervisor.py"
    wrapper.write_text(
        "import signal, sys\n"
        f"sys.path.insert(0, {str(Path(consumer.__file__).parent)!r})\n"
        "import nvidia_relay_consume as c\n"
        f"c.sys.executable = {str(shim)!r}\n"
        "old = lambda *_: None\n"
        "signal.signal(signal.SIGTERM, old)\n"
        "try:\n"
        "    result = c.main()\n"
        "finally:\n"
        "    print('handler-restored=' + str(signal.getsignal(signal.SIGTERM) is old), file=sys.stderr)\n"
        "sys.exit(result)\n"
    )
    command[1] = str(wrapper)
    command.extend(["--termination-grace", "0.3"])
    process = subprocess.Popen(
        command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    pids = []
    try:
        deadline = time.monotonic() + 20
        while not marker.exists() and time.monotonic() < deadline:
            assert process.poll() is None
            time.sleep(0.02)
        assert marker.exists()
        pids = [int(value) for value in marker.read_text().split()]
        started = time.monotonic()
        process.send_signal(signal.SIGTERM)
        _stdout, stderr = process.communicate(timeout=5)
        assert time.monotonic() - started < 3
        assert process.returncode != 0
        assert "handler-restored=True" in stderr
        for pid in pids:
            assert not Path(f"/proc/{pid}").exists()
        assert_clean(root)
    finally:
        for pid in pids:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if process.poll() is None:
            process.kill()
            process.wait()


def _case_failed_worker_does_not_leave_descendant(relay):
    _state, _args, command, env, root = relay
    marker = root / "orphan-pid"
    (root / "sitecustomize.py").write_text(
        "import os, signal, subprocess, sys, time\n"
        "if '--relay-worker' in sys.argv:\n"
        "    child = subprocess.Popen([sys.executable, '-c', "
        "'import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'])\n"
        "    time.sleep(.3)\n"
        f"    open({str(marker)!r}, 'w').write(str(child.pid))\n"
        "    os._exit(1)\n"
    )
    shim = worker_python_shim(root)
    wrapper = root / "failed-supervisor.py"
    wrapper.write_text(
        "import sys\n"
        f"sys.path.insert(0, {str(Path(consumer.__file__).parent)!r})\n"
        "import nvidia_relay_consume as c\n"
        f"c.sys.executable = {str(shim)!r}\n"
        "sys.exit(c.main())\n"
    )
    command[1] = str(wrapper)
    command.extend(["--termination-grace", "0.3"])
    process = subprocess.Popen(
        command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    try:
        process.communicate(timeout=5)
        assert process.returncode != 0
        pid = int(marker.read_text())
        assert not Path(f"/proc/{pid}").exists()
        assert_clean(root)
    finally:
        if marker.exists():
            try:
                os.kill(int(marker.read_text()), signal.SIGKILL)
            except ProcessLookupError:
                pass
        if process.poll() is None:
            process.kill()
            process.wait()


def _case_sigterm_after_final_rename_rolls_back(relay):
    _state, _args, command, env, root = relay
    wrapper = root / "run-rename.py"
    wrapper.write_text(
        "import os, signal, sys\n"
        f"sys.path.insert(0, {str(Path(consumer.__file__).parent)!r})\n"
        "import nvidia_relay_consume as c\n"
        "old = lambda *_: None\n"
        "signal.signal(signal.SIGTERM, old)\n"
        "rename = c.pipeline.signer._rename_noreplace\n"
        "def interrupt(source, destination):\n"
        "    rename(source, destination)\n"
        f"    if str(destination) == {str(root / 'bundle')!r}:\n"
        "        os.kill(os.getpid(), signal.SIGTERM)\n"
        "c.pipeline.signer._rename_noreplace = interrupt\n"
        "try:\n"
        "    result = c.main()\n"
        "finally:\n"
        "    print('handler-restored=' + str(signal.getsignal(signal.SIGTERM) is old), file=sys.stderr)\n"
        "sys.exit(result)\n"
    )
    command[1] = str(wrapper)
    result = subprocess.run(
        command, env=env, capture_output=True, text=True, timeout=30, check=False
    )
    assert result.returncode != 0
    assert "handler-restored=True" in result.stderr
    assert_clean(root)


class ReceiptIdentityComparisonTests(unittest.TestCase):
    def test_original_and_future_identity_are_compared_separately(self):
        workflow = ".github/workflows/nvidia-open-handoff.yml@refs/heads/main"
        repository_id = "1474434141"
        archive_key = f"candidates/{repository_id}/12/1/candidate.tar"
        repositories = ("luminusOS/hardware-support", "luminusOS/system-extensions")
        for repository in repositories:
            with self.subTest(repository=repository):
                receipt = {
                    "schema": 1,
                    "archive_key": archive_key,
                    "archive_sha256": "a" * 64,
                    "archive_size": 10240,
                    "repository_id": repository_id,
                    "repository": repository,
                    "workflow_ref": f"{repository}/{workflow}",
                    "ref": "refs/heads/main",
                    "sha": "b" * 40,
                    "run_id": "12",
                    "run_attempt": "1",
                    "jti": "synthetic",
                    "received_at": 1796604606,
                }
                raw = json.dumps(
                    receipt, sort_keys=True, separators=(",", ":")
                ).encode()
                parsed = consumer.strict_json(raw)
                expected = {
                    name: receipt[name]
                    for name in (
                        "repository_id",
                        "repository",
                        "workflow_ref",
                        "ref",
                        "sha",
                        "run_id",
                        "run_attempt",
                    )
                }
                consumer.validate_receipt(parsed, expected, archive_key, 512 << 20)
                self.assertEqual(
                    json.dumps(parsed, sort_keys=True, separators=(",", ":")).encode(),
                    raw,
                )
                alternate = (
                    repositories[1]
                    if repository == repositories[0]
                    else repositories[0]
                )
                mutations = (
                    {"repository": alternate},
                    {"workflow_ref": f"{alternate}/{workflow}"},
                    {"repository_id": "1474434142"},
                    {
                        "repository": alternate,
                        "workflow_ref": f"{alternate}/{workflow}",
                    },
                )
                for mutation in mutations:
                    with self.subTest(mutation=mutation):
                        consumer.validate_receipt(
                            parsed | mutation,
                            expected | mutation,
                            archive_key,
                            512 << 20,
                        )
                        altered = parsed | mutation
                        for candidate, wanted in (
                            (parsed, expected | mutation),
                            (altered, expected),
                        ):
                            snapshot = json.dumps(
                                candidate, sort_keys=True, separators=(",", ":")
                            ).encode()
                            try:
                                consumer.validate_receipt(
                                    candidate, wanted, archive_key, 512 << 20
                                )
                            except ValueError as error:
                                self.assertEqual(str(error), "invalid relay input")
                                trace = error.__traceback__
                                frames = []
                                while trace is not None:
                                    if (
                                        trace.tb_frame.f_code
                                        is consumer.relay_transport.validate_receipt.__code__
                                    ):
                                        frames.append(trace.tb_frame)
                                    trace = trace.tb_next
                                self.assertEqual(len(frames), 1)
                                local = frames[0].f_locals
                                self.assertIn(local.get("name"), mutation)
                                self.assertEqual(
                                    local.get("value"), wanted[local["name"]]
                                )
                                self.assertNotEqual(
                                    candidate[local["name"]], local["value"]
                                )
                            else:
                                self.fail("identity mismatch was accepted")
                            self.assertEqual(
                                json.dumps(
                                    candidate, sort_keys=True, separators=(",", ":")
                                ).encode(),
                                snapshot,
                            )
                        self.assertEqual(
                            json.dumps(
                                parsed, sort_keys=True, separators=(",", ":")
                            ).encode(),
                            raw,
                        )


class RelayInputTests(unittest.TestCase):
    def test_identifier_rejects_noncanonical_values(self):
        for value in ("0", "01", "-1", "../1", "١", str(2**63)):
            with self.subTest(value=value), self.assertRaises(ValueError):
                consumer.identifier(value)

    def test_identifier_accepts_canonical_value(self):
        self.assertEqual(consumer.identifier("123"), 123)

    def test_credentials_and_insecure_endpoint_rejected(self):
        with self.assertRaises(ValueError):
            consumer.R2({})
        with self.assertRaises(ValueError):
            consumer.R2(
                {
                    "NVIDIA_RELAY_R2_ENDPOINT": "http://example.com",
                    "NVIDIA_RELAY_R2_BUCKET": "test-bucket",
                    "AWS_ACCESS_KEY_ID": "test",
                    "AWS_SECRET_ACCESS_KEY": "test",
                }
            )

    def test_strict_json_rejects_ambiguous_documents(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b"[]"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                consumer.strict_json(raw)


class RelayConsumerTests(unittest.TestCase):
    def setUp(self):
        self.relay = self.enterContext(relay())

    def test_happy_path_real_pipeline_and_signed_http(self):
        _case_happy_path_real_pipeline_and_signed_http(self.relay)

    def test_wrong_manifest_fails_before_publication(self):
        _case_wrong_manifest_fails_before_publication(self.relay)

    def test_independent_archive_hash_is_enforced(self):
        _case_independent_archive_hash_is_enforced(self.relay)

    def test_archive_hash_can_authenticate_manifest(self):
        state, _args, command, env, root = self.relay
        index = command.index("--expected-manifest-sha256")
        del command[index : index + 2]
        command.extend(
            ["--expected-archive-sha256", state["receipt"]["archive_sha256"]]
        )
        result = subprocess.run(
            command, env=env, capture_output=True, text=True, timeout=30, check=False
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((root / "bundle/pair-manifest.json").is_file())

    def test_received_at_requires_positive_int64(self):
        state, _args, _command, _env, _root = self.relay
        receipt = state["receipt"]
        for value in (True, 0, -1, 1.0, "", "1796604606", 2**63):
            receipt["received_at"] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                consumer.validate_receipt(
                    receipt, {}, receipt["archive_key"], 512 << 20
                )
        for value in (1, 1796604606, 2**63 - 1):
            receipt["received_at"] = value
            consumer.validate_receipt(receipt, {}, receipt["archive_key"], 512 << 20)

    def test_existing_output_is_never_replaced(self):
        _case_existing_output_is_never_replaced(self.relay)

    def test_sigterm_cleans_interrupted_download(self):
        _case_sigterm_cleans_interrupted_download(self.relay)

    def test_slow_trickle_exceeds_total_deadline(self):
        _case_slow_trickle_exceeds_total_deadline(self.relay)

    def test_slow_receipt_exceeds_total_deadline(self):
        _case_slow_receipt_exceeds_total_deadline(self.relay)

    def test_slow_headers_exceed_total_deadline(self):
        _case_slow_headers_exceed_total_deadline(self.relay)

    def test_signing_tool_does_not_inherit_r2_credentials(self):
        _case_signing_tool_does_not_inherit_r2_credentials(self.relay)

    def test_sigterm_during_pipeline_publication_restores_handler(self):
        _case_sigterm_during_pipeline_publication_restores_handler(self.relay)

    def test_sigterm_kills_ignoring_worker_and_descendant(self):
        _case_sigterm_kills_ignoring_worker_and_descendant(self.relay)

    def test_failed_worker_does_not_leave_descendant(self):
        _case_failed_worker_does_not_leave_descendant(self.relay)

    def test_sigterm_after_final_rename_rolls_back(self):
        _case_sigterm_after_final_rename_rolls_back(self.relay)


class RelayParameterizedTests(unittest.TestCase):
    def test_rejects_invalid_receipt_or_archive(self):
        cases = (
            ("archive_key", "wrong"),
            ("repository_id", "8"),
            ("workflow_ref", "wrong"),
            ("sha", "a" * 40),
            ("run_id", "13"),
            ("run_attempt", "2"),
            ("archive_sha256", "a" * 64),
            ("archive_size", 1),
            ("archive_size", 99999999),
        )
        for field, value in cases:
            with self.subTest(field=field, value=value), relay() as fixture:
                _case_rejects_invalid_receipt_or_archive(fixture, field, value)

    def test_missing_objects(self):
        for missing in ("receipt", "archive"):
            with self.subTest(missing=missing), relay() as fixture:
                _case_missing_objects(fixture, missing)

    def test_rejects_noncanonical_receipt(self):
        for variant in ("order", "indent", "no-newline"):
            with self.subTest(variant=variant), relay() as fixture:
                _case_rejects_noncanonical_receipt(fixture, variant)
