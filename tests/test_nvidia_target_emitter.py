import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / ".github/scripts/workflow"
sys.path.insert(0, str(SCRIPTS))
SPEC = importlib.util.spec_from_file_location(
    "nvidia_target_emitter", SCRIPTS / "nvidia_target_emitter.py"
)
emitter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(emitter)
import hardware_relay_contract
import m20_kernel_devel_rpm

RPM_TEST_TOOLS = (
    all(shutil.which(name) for name in ("rpm", "rpmbuild", "gpg", "gpgconf"))
    and subprocess.run(
        [sys.executable, "-c", "import rpm; assert callable(rpm.addSign)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=30,
    ).returncode
    == 0
)


class TargetEmitterTests(unittest.TestCase):
    def setUp(self):
        self.core = {
            "name": "kernel-core",
            "epoch": "0",
            "version": "7.3.6",
            "release": "300.fc45",
            "arch": "x86_64",
        }

    def test_url_is_canonical_and_bound_to_core(self):
        url = emitter.koji_url(self.core)
        self.assertEqual(
            url,
            "https://kojipkgs.fedoraproject.org/packages/kernel/7.3.6/"
            "300.fc45/data/signed/f577861e/x86_64/"
            "kernel-devel-7.3.6-300.fc45.x86_64.rpm",
        )
        self.assertEqual(emitter.validate_url(url, self.core), url)
        for bad in (
            url.replace("7.3.6", "7.3.5", 1),
            url + "?x=1",
            url.replace("https:", "http:"),
        ):
            with self.subTest(url=bad), self.assertRaises(ValueError):
                emitter.validate_url(bad, self.core)

    def test_target_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            rpm = Path(tmp) / "rpm"
            rpm.write_bytes(b"rpm")
            metadata = {"sha256": "a" * 64}
            with patch.object(emitter, "verify_kernel_devel", return_value=metadata):
                result = emitter.emit(
                    "45." + "1" * 12,
                    "sha256:" + "2" * 64,
                    self.core,
                    "7.3.6-300.fc45.x86_64",
                    rpm,
                    Path(tmp) / "key",
                    emitter.koji_url(self.core),
                )
            parsed = hardware_relay_contract.validate_untrusted_target(
                result["target_json"].encode()
            )
            self.assertEqual(parsed.sha256, result["target_id"])
            self.assertEqual(
                json.loads(parsed.canonical_json)["kernel_devel_sha256"], "a" * 64
            )

    def test_reject_invalid_identity(self):
        for version, digest in (
            ("45.A" + "1" * 11, "sha256:" + "2" * 64),
            ("45.latest", "sha256:" + "2" * 64),
            ("45.20261125", "sha256:" + "2" * 64),
            ("45.20261125.1/../x", "sha256:" + "2" * 64),
            ("45.20261125.1\n", "sha256:" + "2" * 64),
            ("45." + "1" * 12, "sha256:bad"),
        ):
            with self.subTest(version=version), self.assertRaises(ValueError):
                emitter.validate_identity(
                    version, digest, self.core, "7.3.6-300.fc45.x86_64"
                )
        with self.assertRaises(ValueError):
            emitter.validate_identity(
                "45." + "1" * 12, "sha256:" + "2" * 64, self.core, "different"
            )

    def test_accepts_release_version(self):
        emitter.validate_identity(
            "45.20261125.1", "sha256:" + "2" * 64, self.core, "7.3.6-300.fc45.x86_64"
        )

    def test_redirect_cross_origin_rejected(self):
        handler = emitter.SameOriginRedirect()
        with self.assertRaises(ValueError):
            handler.redirect_request(None, None, 302, "", {}, "https://example.org/x")

    def test_output_rejects_newlines(self):
        values = {
            "target_id": "a",
            "target_json": "{}",
            "kernel_devel_url": "https://example.org",
            "platform_manifest_digest": "sha256:x",
            "kernel": "x",
            "version": "x\nbad=y",
        }
        with self.assertRaises(ValueError):
            emitter.public_outputs(values)

    def test_verifier_failure_is_propagated(self):
        with tempfile.TemporaryDirectory() as tmp:
            rpm = Path(tmp) / "rpm"
            rpm.write_bytes(b"rpm")
            with (
                patch.object(
                    emitter,
                    "verify_kernel_devel",
                    side_effect=ValueError("bad signature"),
                ),
                self.assertRaises(ValueError),
            ):
                emitter.emit(
                    "45." + "1" * 12,
                    "sha256:" + "2" * 64,
                    self.core,
                    "7.3.6-300.fc45.x86_64",
                    rpm,
                    Path(tmp) / "key",
                    emitter.koji_url(self.core),
                )

    def test_symlink_rpm_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "file").write_bytes(b"rpm")
            (root / "link").symlink_to(root / "file")
            with self.assertRaises(ValueError):
                emitter.emit(
                    "45." + "1" * 12,
                    "sha256:" + "2" * 64,
                    self.core,
                    "7.3.6-300.fc45.x86_64",
                    root / "link",
                    root / "key",
                    emitter.koji_url(self.core),
                )

    def test_real_verifier_rejects_wrong_key_unsigned_and_mismatched_nevra(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rpm, key = root / "rpm", root / "key"
            rpm.write_bytes(b"rpm")
            key.write_bytes(b"key")
            bad_nevra = dict(self.core, name="kernel-devel", version="7.3.5")
            scenarios = (
                ("wrong key", "F" * 40, None, bad_nevra),
                (
                    "unsigned",
                    emitter.FEDORA_FINGERPRINT,
                    ValueError("unsigned"),
                    bad_nevra,
                ),
                ("mismatch", emitter.FEDORA_FINGERPRINT, None, bad_nevra),
            )
            for label, fingerprint, signature_error, nevra in scenarios:
                with (
                    self.subTest(label=label),
                    patch.object(
                        m20_kernel_devel_rpm,
                        "_primary_fingerprint",
                        return_value=fingerprint,
                    ),
                    patch.object(m20_kernel_devel_rpm, "_run"),
                    patch.object(
                        m20_kernel_devel_rpm,
                        "_verify_signature",
                        side_effect=signature_error,
                    ),
                    patch.object(m20_kernel_devel_rpm, "_nevra", return_value=nevra),
                    self.assertRaises(ValueError),
                ):
                    emitter.emit(
                        "45." + "1" * 12,
                        "sha256:" + "2" * 64,
                        self.core,
                        "7.3.6-300.fc45.x86_64",
                        rpm,
                        key,
                        emitter.koji_url(self.core),
                    )


class WorkflowTests(unittest.TestCase):
    def test_bootc_key_resolution(self):
        text = (ROOT / ".github/workflows/nvidia-testing-target.yml").read_text()
        script = text.split("          key_file=", 1)[1].split("          core=", 1)[0]
        for scenario in (
            "usr-share",
            "usr-share-precedence",
            "etc",
            "usr-etc",
            "internal",
            "absolute",
            "relative",
            "missing",
        ):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                mount = root / "mount"
                mount.mkdir()
                candidate = (
                    mount
                    / (
                        "usr/share"
                        if scenario.startswith("usr-share")
                        else "usr/etc"
                        if scenario == "usr-etc"
                        else "etc"
                    )
                    / "pki/rpm-gpg/RPM-GPG-KEY-fedora-45-primary"
                )
                candidate.parent.mkdir(parents=True)
                if scenario in ("usr-share", "usr-share-precedence", "etc", "usr-etc"):
                    candidate.write_text(scenario)
                    if scenario == "usr-share-precedence":
                        for prefix in ("etc", "usr/etc"):
                            fallback = mount / prefix / "pki/rpm-gpg" / candidate.name
                            fallback.parent.mkdir(parents=True)
                            fallback.write_text("fallback")
                    if scenario == "etc":
                        fallback = mount / "usr/etc/pki/rpm-gpg" / candidate.name
                        fallback.parent.mkdir(parents=True)
                        fallback.write_text("fallback")
                elif scenario != "missing":
                    target = (
                        mount / "usr/share/key"
                        if scenario == "internal"
                        else root / "outside"
                    )
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text("key")
                    candidate.symlink_to(
                        target
                        if scenario == "absolute"
                        else os.path.relpath(target, candidate.parent)
                    )
                fake = root / "sudo"
                fake.write_text('#!/bin/bash\n"$@"\n')
                fake.chmod(0o755)
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        "set -Eeuo pipefail\n"
                        + textwrap.dedent("          key_file=" + script),
                    ],
                    env={
                        **os.environ,
                        "PATH": f"{root}:{os.environ['PATH']}",
                        "mount": str(mount),
                        "root": str(root),
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if scenario in (
                    "usr-share",
                    "usr-share-precedence",
                    "etc",
                    "usr-etc",
                    "internal",
                ):
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(
                        (root / "key").read_text(),
                        "key" if scenario == "internal" else scenario,
                    )
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse((root / "key").exists())

    def test_bootc_rpmdb_resolution(self):
        text = (ROOT / ".github/workflows/nvidia-testing-target.yml").read_text()
        script = text.split("          rpmdb=\n", 1)[1].split("          key_file=", 1)[
            0
        ]
        for path, filename in (
            ("usr/share/rpm", "rpmdb.sqlite"),
            ("usr/lib/sysimage/rpm", "rpmdb.sqlite"),
            ("var/lib/rpm", "Packages"),
        ):
            with self.subTest(path=path), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                db = root / "mount" / path
                db.mkdir(parents=True)
                (db / filename).touch()
                if path == "usr/share/rpm":
                    fallback = root / "mount/usr/lib/sysimage/rpm"
                    fallback.mkdir(parents=True)
                    (fallback / "rpmdb.sqlite").touch()
                fake = root / "sudo"
                fake.write_text(
                    '#!/bin/bash\nif [[ "$1" == rpm ]]; then '
                    'printf "%s\\n" "$@" > "$ARGS"; else "$@"; fi\n'
                )
                fake.chmod(0o755)
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        "set -Eeuo pipefail\nrpmdb=\n" + textwrap.dedent(script),
                    ],
                    env={
                        **os.environ,
                        "PATH": f"{root}:{os.environ['PATH']}",
                        "mount": str(root / "mount"),
                        "root": str(root),
                        "ARGS": str(root / "args"),
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                args = (root / "args").read_text().splitlines()
                self.assertIn(str(db), args)
                self.assertNotIn("--root", args)
                self.assertEqual(
                    "_db_backend sqlite" in args, filename == "rpmdb.sqlite"
                )

    def test_bootc_rpmdb_rejects_symlinks_outside_mount(self):
        text = (ROOT / ".github/workflows/nvidia-testing-target.yml").read_text()
        script = text.split("          rpmdb=\n", 1)[1].split("          key_file=", 1)[
            0
        ]
        for link_type in (
            "absolute-directory",
            "relative-directory",
            "absolute-file",
            "relative-file",
        ):
            with (
                self.subTest(link_type=link_type),
                tempfile.TemporaryDirectory() as tmp,
            ):
                root = Path(tmp)
                mount = root / "mount"
                outside = root / "outside"
                outside.mkdir()
                (outside / "rpmdb.sqlite").touch()
                candidate = mount / "usr/share/rpm"
                candidate.parent.mkdir(parents=True)
                target = (
                    outside
                    if link_type.endswith("directory")
                    else outside / "rpmdb.sqlite"
                )
                if link_type.endswith("file"):
                    candidate.mkdir()
                    link = candidate / "rpmdb.sqlite"
                else:
                    link = candidate
                link.symlink_to(
                    target
                    if link_type.startswith("absolute")
                    else os.path.relpath(target, link.parent)
                )
                fake = root / "sudo"
                fake.write_text(
                    '#!/bin/bash\nif [[ "$1" == rpm ]]; then touch "$CALLED"; '
                    'else "$@"; fi\n'
                )
                fake.chmod(0o755)
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        "set -Eeuo pipefail\nrpmdb=\n" + textwrap.dedent(script),
                    ],
                    env={
                        **os.environ,
                        "PATH": f"{root}:{os.environ['PATH']}",
                        "mount": str(mount),
                        "root": str(root),
                        "CALLED": str(root / "called"),
                    },
                    capture_output=True,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((root / "called").exists())

    def test_bootc_rpmdb_missing_fails_closed(self):
        text = (ROOT / ".github/workflows/nvidia-testing-target.yml").read_text()
        script = text.split("          rpmdb=\n", 1)[1].split("          key_file=", 1)[
            0
        ]
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "sudo"
            fake.write_text('#!/bin/bash\n"$@"\n')
            fake.chmod(0o755)
            result = subprocess.run(
                [
                    "bash",
                    "-c",
                    "set -Eeuo pipefail\nrpmdb=\n" + textwrap.dedent(script),
                ],
                env={
                    **os.environ,
                    "PATH": f"{tmp}:{os.environ['PATH']}",
                    "mount": tmp,
                    "root": tmp,
                },
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)

    def test_workflow_hardening(self):
        text = (ROOT / ".github/workflows/nvidia-testing-target.yml").read_text()
        for value in (
            "permissions: {}",
            "1118572971",
            "refs/heads/main",
            "workflow_dispatch",
            "luminusOS/images",
            "always()",
            "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6",
        ):
            self.assertIn(value, text)
        for line in text.splitlines():
            if "uses:" in line:
                self.assertRegex(line, r"@[0-9a-f]{40}(?:\s|$)")
        attest = text.split("uses: actions/attest@", 1)[1].split("      - ", 1)[0]
        self.assertIn("push-to-registry: false", attest)
        self.assertIn("create-storage-record: false", attest)
        blocks = re.findall(
            r"(?ms)^        run: \|\n(.*?)(?=^      - |^  [a-z-]+:|\Z)", text
        )
        self.assertTrue(blocks)
        for block in blocks:
            self.assertNotIn("${{ inputs.", block)
            for line in block.splitlines():
                if line.lstrip().startswith("sudo ") and "|" not in line:
                    self.assertNotRegex(line, r">\s*(?!/dev/null)\S+")
            result = subprocess.run(
                ["bash", "-n"],
                input=textwrap.dedent(block),
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_workstation_reference_validation_and_repository_preservation(self):
        text = (ROOT / ".github/workflows/nvidia-testing-target.yml").read_text()
        block = text.split("          root=", 1)[0]
        validation = next(
            line.strip()
            for line in block.splitlines()
            if '[[ "$WORKSTATION_REF" =~' in line
        )
        digest = "a" * 64
        for repository in ("luminusos-workstation", "luminusos-candidates"):
            ref = f"ghcr.io/luminusos/{repository}@sha256:{digest}"
            result = subprocess.run(
                ["bash", "-c", validation],
                env={**os.environ, "WORKSTATION_REF": ref},
                check=False,
            )
            self.assertEqual(result.returncode, 0, ref)
        for ref in (
            "ghcr.io/luminusos/luminusos-workstation:testing",
            f"ghcr.io/luminusos/workstation@sha256:{digest}",
            f"ghcr.io/other/luminusos-workstation@sha256:{digest}",
            f"ghcr.io/luminusos/luminusos-candidates@sha256:{digest[:-1]}",
            f"ghcr.io/luminusos/luminusos-candidates@sha256:{digest.upper()}",
            f"ghcr.io/luminusos/luminusos-workstation@sha256:{digest}\n",
        ):
            with self.subTest(ref=ref):
                result = subprocess.run(
                    ["bash", "-c", validation],
                    env={**os.environ, "WORKSTATION_REF": ref},
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
        self.assertIn('image="${WORKSTATION_REF%@*}@$manifest"', text)
        self.assertIn("shared/release/candidate.pub", text)
        self.assertIn("--authfile", text)

    def test_unsigned_signature_tags_rejected(self):
        with self.assertRaises(ValueError):
            m20_kernel_devel_rpm._require_signature_tags(
                "(none)", "(none)", "(none)", "(none)"
            )


@unittest.skipUnless(RPM_TEST_TOOLS, "rpm, rpmbuild, gpg and Python rpm required")
class RealRPMTests(unittest.TestCase):
    def test_signed_unsigned_wrong_key_and_mismatched_nevra(self):
        with tempfile.TemporaryDirectory(prefix="target-real-rpm-") as temp:
            root = Path(temp)
            home = root / "gnupg"
            home.mkdir(mode=0o700)
            (home / "gpg-agent.conf").write_text(
                "pinentry-program /bin/false\nallow-loopback-pinentry\n"
            )
            (home / "gpg.conf").write_text(
                "batch\nyes\nno-tty\npinentry-mode loopback\ndigest-algo SHA256\n"
            )
            env = {
                key: value
                for key, value in os.environ.items()
                if key
                not in (
                    "DISPLAY",
                    "WAYLAND_DISPLAY",
                    "DBUS_SESSION_BUS_ADDRESS",
                    "GPG_TTY",
                    "PINENTRY_USER_DATA",
                )
            }
            env.update(GNUPGHOME=str(home), HOME=str(root), LC_ALL="C")

            def run(*args):
                return subprocess.run(
                    args, env=env, check=True, capture_output=True, timeout=120
                ).stdout

            try:
                fingerprints = []
                for name in ("first", "second"):
                    run(
                        "gpg",
                        "--batch",
                        "--yes",
                        "--no-tty",
                        "--pinentry-mode",
                        "loopback",
                        "--passphrase",
                        "",
                        "--quick-generate-key",
                        f"{name} <{name}@example.invalid>",
                        "rsa2048",
                        "sign",
                        "1d",
                    )
                    (root / f"{name}.asc").write_bytes(
                        run(
                            "gpg",
                            "--batch",
                            "--yes",
                            "--no-tty",
                            "--armor",
                            "--export",
                            name,
                        )
                    )
                    lines = (
                        run(
                            "gpg",
                            "--batch",
                            "--yes",
                            "--no-tty",
                            "--with-colons",
                            "--list-keys",
                            name,
                        )
                        .decode()
                        .splitlines()
                    )
                    fingerprints.append(
                        next(
                            line.split(":")[9]
                            for line in lines
                            if line.startswith("fpr:")
                        )
                    )
                spec = root / "fixture.spec"
                spec.write_text("""Name: kernel-devel
Version: 7.3.6
Release: 300.fc45
Summary: fixture
License: MIT
AutoReqProv: no
%global __os_install_post %{nil}
%description
fixture
%install
mkdir -p %{buildroot}/usr/share
echo fixture > %{buildroot}/usr/share/fixture
%files
/usr/share/fixture
""")
                run(
                    "rpmbuild",
                    "-bb",
                    "--target",
                    "x86_64",
                    "--define",
                    f"_topdir {root}",
                    str(spec),
                )
                unsigned = next((root / "RPMS").rglob("*.rpm"))
                signed = root / "signed.rpm"
                shutil.copyfile(unsigned, signed)
                run(
                    sys.executable,
                    "-c",
                    "import rpm,sys; rpm.addMacro('_gpg_name',sys.argv[1]); "
                    "assert rpm.addSign(sys.argv[2])",
                    fingerprints[0],
                    str(signed),
                )
                core = {
                    "name": "kernel-core",
                    "epoch": "0",
                    "version": "7.3.6",
                    "release": "300.fc45",
                    "arch": "x86_64",
                }

                def emit(rpm, key, identity):
                    kernel = f"{identity['version']}-{identity['release']}.{identity['arch']}"
                    return emitter.emit(
                        "45." + "1" * 12,
                        "sha256:" + "2" * 64,
                        identity,
                        kernel,
                        rpm,
                        key,
                        emitter.koji_url(identity),
                    )

                with patch.object(emitter, "FEDORA_FINGERPRINT", fingerprints[0]):
                    result = emit(signed, root / "first.asc", core)
                    target = hardware_relay_contract.validate_untrusted_target(
                        result["target_json"].encode("ascii")
                    )
                    self.assertEqual(target.sha256, result["target_id"])
                    self.assertEqual(
                        json.loads(target.canonical_json)["kernel_devel_sha256"],
                        hashlib.sha256(signed.read_bytes()).hexdigest(),
                    )
                    tampered = root / "tampered.rpm"
                    data = bytearray(signed.read_bytes())
                    data[-1] ^= 1
                    tampered.write_bytes(data)
                    for label, rpm, key, identity in (
                        ("unsigned", unsigned, root / "first.asc", core),
                        ("tampered", tampered, root / "first.asc", core),
                        ("wrong key", signed, root / "second.asc", core),
                        (
                            "NEVRA mismatch",
                            signed,
                            root / "first.asc",
                            dict(core, version="7.3.5"),
                        ),
                    ):
                        with self.subTest(label=label), self.assertRaises(ValueError):
                            emit(rpm, key, identity)
            finally:
                subprocess.run(
                    ["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"],
                    env=env,
                    check=True,
                    capture_output=True,
                    timeout=30,
                )


if __name__ == "__main__":
    unittest.main()
