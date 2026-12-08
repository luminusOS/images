import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = (
    ROOT / "editions/workstation/files/system/usr/lib/dracut/modules.d/95luminus-nvidia"
)


class InitramfsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.sysroot = self.root / "sysroot"
        self.sysroot.mkdir()
        (self.sysroot / "ostree/repo").mkdir(parents=True)
        self.fake = self.root / "ostree"
        self.fake.write_text(
            "#!/bin/sh\n"
            'case "$*" in *--print-metadata-key=ostree.manifest\\ *) '
            'test -f "$MANIFEST" || exit 1; cat "$MANIFEST"; exit;; esac\n'
            'case "$*" in\n'
            "  *aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa*) "
            'cat "$METADATA_A" ;;\n'
            "  *bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb*) "
            'cat "$METADATA_B" ;;\n'
            "  *) exit 1 ;;\n"
            "esac\n"
        )
        self.fake.chmod(0o755)
        self.env = dict(os.environ)
        self.manifest = self.root / "manifest"
        self.manifest.write_text(
            '\'{"mediaType":"application/vnd.oci.image.manifest.v1+json",'
            '"config":{},"layers":[]}\'\n'
        )
        self.env["MANIFEST"] = str(self.manifest)
        for char in "ab":
            metadata = self.root / char
            metadata.write_text("'sha256:" + char * 64 + "'\n")
            self.env[f"METADATA_{char.upper()}"] = str(metadata)
            deployment = self.sysroot / f"ostree/deploy/test/deploy/{char * 64}.0"
            deployment.mkdir(parents=True)
            boot = self.sysroot / f"ostree/boot.1/test/{char * 64}"
            boot.mkdir(parents=True)
            (boot / "0").symlink_to(deployment)
        self.devices = self.root / "pci/devices"
        self.devices.mkdir(parents=True)
        (self.devices.parent / "drivers_probe").write_text("")
        self.state = self.root / "run/state"
        self.state.parent.mkdir()
        self.store = self.root / "store"
        self.opt = self.root / "opt-in"
        self.store.mkdir()
        self.opt.touch()
        for bdf, vendor, cls in (
            ("0000:00:02.0", "0x8086", "0x030000"),
            ("0000:01:00.0", "0x10de", "0x030000"),
            ("0000:02:00.0", "0x10de", "0x030200"),
            ("0000:01:00.1", "0x10de", "0x040300"),
        ):
            dev = self.devices / bdf
            dev.mkdir()
            (dev / "vendor").write_text(vendor + "\n")
            (dev / "class").write_text(cls + "\n")
            (dev / "driver_override").write_text("\n")

    def resolve(self, cmdline):
        return subprocess.run(
            [
                str(MODULE / "resolve-deployment"),
                "--sysroot",
                str(self.sysroot),
                "--cmdline",
                cmdline,
                "--ostree",
                str(self.fake),
            ],
            env=self.env,
            text=True,
            capture_output=True,
            check=False,
        )

    def selector(self, char):
        return f"ostree=/ostree/boot.1/test/{char * 64}/0"

    def gate(self, action, extra=(), env=None):
        return subprocess.run(
            [
                str(MODULE / "probe-gate"),
                action,
                "--sysfs",
                str(self.devices),
                "--state-dir",
                str(self.state),
                "--inert-store",
                str(self.store),
                "--opt-in",
                str(self.opt),
                "--release-retries",
                "2",
                "--retry-delay",
                "0",
                *extra,
            ],
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )

    def override(self, bdf):
        return (self.devices / bdf / "driver_override").read_text()

    def test_distinct_deployments(self):
        for char in "ab":
            result = self.resolve(self.selector(char))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "sha256:" + char * 64 + "\n")

    def test_invalid_selectors(self):
        for cmdline in (
            "quiet",
            self.selector("a") + " " + self.selector("b"),
            "ostree=/../x",
        ):
            with self.subTest(cmdline=cmdline):
                result = self.resolve(cmdline)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")

    def test_kernel_command_line_quoted_values(self):
        quoted = self.selector("a").replace("=", '="', 1) + '"'
        result = self.resolve(f'foo="a ostree=/bad" foo_ostree=/bad {quoted}')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "sha256:" + "a" * 64 + "\n")

    def test_kernel_command_line_does_not_split_quoted_other_values(self):
        result = self.resolve('foo="a ostree=/bad"')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_deployment_symlink_escape(self):
        outside = self.root / "outside"
        outside.mkdir()
        selector = self.sysroot / f"ostree/boot.1/test/{'a' * 64}/0"
        selector.unlink()
        selector.symlink_to(outside)
        result = self.resolve(self.selector("a"))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_invalid_metadata(self):
        for value in (
            "",
            "'sha256:" + "a" * 64 + "'\n'sha256:" + "b" * 64 + "'",
            "'sha256:" + "A" * 64 + "'",
        ):
            (self.root / "a").write_text(value)
            result = self.resolve(self.selector("a"))
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")

    def test_manifest_platform_and_index(self):
        for media in (
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.v2+json",
        ):
            self.manifest.write_text(
                f"""'{{"mediaType":"{media}","config":{{}},"layers":[]}}'\n"""
            )
            self.assertEqual(self.resolve(self.selector("a")).returncode, 0)
        for value in (
            '\'{"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}\'\n',
            '\'{"config":{},"layers":[],"manifests":[]}\'\n',
        ):
            self.manifest.write_text(value)
            result = self.resolve(self.selector("a"))
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
        self.manifest.unlink()
        self.assertNotEqual(self.resolve(self.selector("a")).returncode, 0)

    def test_hold_release_only_nvidia_display(self):
        result = self.gate("hold")
        self.assertEqual(result.returncode, 0, result.stderr)
        for bdf in ("0000:01:00.0", "0000:02:00.0"):
            self.assertNotEqual(self.override(bdf).strip(), "")
        for bdf in ("0000:00:02.0", "0000:01:00.1"):
            self.assertEqual(self.override(bdf), "\n")
        result = self.gate("release")
        self.assertEqual(result.returncode, 0, result.stderr)
        for bdf in ("0000:01:00.0", "0000:02:00.0"):
            self.assertEqual(self.override(bdf).strip(), "")
        self.assertIn(
            (self.devices.parent / "drivers_probe").read_text().strip(),
            ("0000:01:00.0", "0000:02:00.0"),
        )
        self.assertFalse(self.state.exists())
        self.assertFalse((self.root / "etc").exists())

    def test_bind_nvidia_clears_overrides_and_state(self):
        self.assertEqual(self.gate("hold").returncode, 0)
        driver = self.devices.parent / "drivers/nvidia"
        driver.mkdir(parents=True)
        for bdf in ("0000:01:00.0", "0000:02:00.0"):
            (self.devices / bdf / "driver").symlink_to(driver)
        result = self.gate("bind-nvidia")
        self.assertEqual(result.returncode, 0, result.stderr)
        for bdf in ("0000:01:00.0", "0000:02:00.0"):
            self.assertEqual(self.override(bdf), "\n")
        self.assertFalse(self.state.exists())

    def test_bind_nvidia_failure_retains_gate(self):
        self.assertEqual(self.gate("hold").returncode, 0)
        probe = self.devices.parent / "drivers_probe"
        probe.unlink()
        probe.mkdir()
        result = self.gate("bind-nvidia")
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(self.state.exists())

    def test_bind_nvidia_requires_actual_driver_binding(self):
        self.assertEqual(self.gate("hold").returncode, 0)
        driver = self.devices.parent / "drivers/nvidia"
        driver.mkdir(parents=True)
        result = self.gate("bind-nvidia")
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(self.state.exists())
        self.assertIn(
            "nvidia\n",
            (self.override("0000:01:00.0"), self.override("0000:02:00.0")),
        )

    def test_module_is_included_and_installs_hooks(self):
        result = subprocess.run(
            [
                "bash",
                "-c",
                'source "$1"; check',
                "test",
                str(MODULE / "module-setup.sh"),
            ],
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0)
        setup = (MODULE / "module-setup.sh").read_text()
        for name in (
            "probe-gate",
            "resolve-deployment",
            "verify-pair",
            "load-pair",
            "nvidia-initramfs-run",
        ):
            self.assertIn(name, setup)
        self.assertIn("inst_hook pre-udev", setup)
        self.assertIn("inst_hook pre-pivot", setup)
        for dependency in (
            "python3",
            "gpg",
            "gpgconf",
            "gpg-agent",
            "gpg-connect-agent",
            "insmod",
            "ostree",
            "jq",
            "realpath",
        ):
            self.assertIn(dependency, setup)
        self.assertIn("sysconfig.get_path", setup)
        self.assertIn("luminusos.pgp", setup)
        self.assertIn("inst_dir /usr/lib/firmware", setup)

    def test_initramfs_rebuild_after_overlay_and_desktop_packages(self):
        containerfile = (ROOT / "editions/workstation/Containerfile").read_text()
        rebuild = containerfile.index("/scripts/rebuild-initramfs.py")
        self.assertGreater(
            rebuild, containerfile.index("COPY editions/workstation/files/system/ /")
        )
        self.assertGreater(rebuild, containerfile.index("gnome-shell \\\n"))
        self.assertGreater(rebuild, containerfile.index("isolated_feature_keyring"))

    def test_hooks_opt_in_and_runner_outcomes(self):
        cmdline = self.root / "cmdline"
        log = self.root / "hook-log"
        ready = self.root / "ready"
        inert = self.root / "inert"
        opt = self.root / "opt"
        handoff = self.root / "handoff"
        gate = self.root / "hook-gate"
        gate.write_text(f'#!/bin/bash\nprintf "%s\\n" "$1" >> "{log}"\n')
        gate.chmod(0o755)
        runner = self.root / "runner"
        runner.write_text(
            "#!/bin/bash\n"
            'printf "runner\\n" >> "$HOOK_LOG"\n'
            "if [[ ${RUNNER_RESULT:-0} == 0 && ${RUNNER_HANDOFF:-0} == 1 ]]; then\n"
            ' mkdir -p "$NVIDIA_RUN_DIR"; : > "$NVIDIA_RUN_DIR/handoff.json"\n'
            "fi\n"
            'exit "${RUNNER_RESULT:-0}"\n'
        )
        runner.chmod(0o755)
        env = os.environ | {
            "NVIDIA_CMDLINE_PATH": str(cmdline),
            "NVIDIA_GATE": str(gate),
            "NVIDIA_GATE_READY": str(ready),
            "NVIDIA_INERT_STORE": str(inert),
            "NVIDIA_OPT_IN": str(opt),
            "NVIDIA_SYSROOT": str(self.sysroot),
            "NVIDIA_RUN_DIR": str(handoff),
            "NVIDIA_RUNNER": str(runner),
            "HOOK_LOG": str(log),
        }

        def hook(name, **extra):
            return subprocess.run(
                ["bash", str(MODULE / name)],
                env=env | extra,
                capture_output=True,
                text=True,
                check=False,
            )

        for token in ("quiet", "x=luminusos.nvidia=1", "luminusos.nvidia=10"):
            cmdline.write_text(token + "\n")
            hook("pre-udev.sh")
            hook("pre-pivot.sh")
            self.assertFalse(log.exists())
            self.assertFalse(inert.exists())
            self.assertFalse(opt.exists())
        cmdline.write_text("quiet luminusos.nvidia=1 splash\n")
        hook("pre-udev.sh")
        self.assertEqual(log.read_text().splitlines(), ["hold"])
        self.assertEqual(inert.stat().st_mode & 0o777, 0o700)
        self.assertEqual(opt.stat().st_mode & 0o777, 0o600)
        hook("pre-pivot.sh")
        self.assertEqual(log.read_text().splitlines(), ["hold", "release"])
        marker = self.sysroot / "var/lib/luminusos/nvidia/enabled"
        marker.parent.mkdir(parents=True)
        marker.touch()
        for result, has_handoff, expected in (
            ("0", "0", ["runner", "release"]),
            ("0", "1", ["runner", "bind-nvidia"]),
            ("2", "0", ["runner"]),
            ("3", "0", ["runner"]),
        ):
            with self.subTest(result=result, has_handoff=has_handoff):
                log.write_text("")
                (handoff / "handoff.json").unlink(missing_ok=True)
                hook("pre-pivot.sh", RUNNER_RESULT=result, RUNNER_HANDOFF=has_handoff)
                self.assertEqual(log.read_text().splitlines(), expected)

    def test_pre_udev_kernel_token_boundaries_and_quotes(self):
        for cmdline, enabled in (
            ('quiet other="foo luminusos.nvidia=1 bar"', False),
            ("quiet\tluminusos.nvidia=1\tsplash", True),
            ("quiet\nluminusos.nvidia=1\rsplash", True),
            ("luminusos.nvidia=1 quiet", True),
            ("quiet luminusos.nvidia=1 splash", True),
            ("quiet luminusos.nvidia=1", True),
            ("xluminusos.nvidia=1", False),
            ("luminusos.nvidia=10", False),
            ('luminusos.nvidia="1"', False),
            ('"luminusos.nvidia=1"', False),
            ('other="foo luminusos.nvidia=1', False),
        ):
            with self.subTest(cmdline=cmdline), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source = root / "cmdline"
                source.write_text(cmdline + "\n")
                gate = root / "gate"
                gate.write_text('#!/bin/bash\nprintf "%s\\n" "$1" > "$CALLS"\n')
                gate.chmod(0o755)
                env = os.environ | {
                    "NVIDIA_CMDLINE_PATH": str(source),
                    "NVIDIA_INERT_STORE": str(root / "inert"),
                    "NVIDIA_OPT_IN": str(root / "opt"),
                    "NVIDIA_GATE_READY": str(root / "ready"),
                    "NVIDIA_GATE": str(gate),
                    "CALLS": str(root / "calls"),
                }
                result = subprocess.run(
                    ["bash", str(MODULE / "pre-udev.sh")],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                for name in ("inert", "opt", "ready", "calls"):
                    self.assertEqual((root / name).exists(), enabled, name)
                if enabled:
                    self.assertEqual((root / "calls").read_text(), "hold\n")

    def test_pre_pivot_releases_after_real_runner_rejects_pair(self):
        ready = self.root / "ready"
        ready.touch()
        marker = self.sysroot / "var/lib/luminusos/nvidia/enabled"
        marker.parent.mkdir(parents=True)
        marker.touch()
        log = self.root / "calls"
        gate = self.root / "gate"
        gate.write_text(f'#!/bin/bash\nprintf "%s\\n" "$1" >> "{log}"\n')
        gate.chmod(0o755)
        resolver = self.root / "resolver"
        resolver.write_text("#!/bin/bash\nprintf 'sha256:%064d\\n' 0\n")
        resolver.chmod(0o755)
        verifier = self.root / "verifier"
        verifier.write_text("#!/bin/bash\nexit 1\n")
        verifier.chmod(0o755)
        env = os.environ | {
            "NVIDIA_GATE": str(gate),
            "NVIDIA_PROBE_GATE": str(gate),
            "NVIDIA_GATE_READY": str(ready),
            "NVIDIA_SYSROOT": str(self.sysroot),
            "NVIDIA_RUN_DIR": str(self.root / "handoff"),
            "NVIDIA_RUNNER": str(MODULE / "nvidia-initramfs-run"),
            "NVIDIA_RESOLVE_DEPLOYMENT": str(resolver),
            "NVIDIA_VERIFY_PAIR": str(verifier),
            "NVIDIA_LOAD_PAIR": str(self.root / "must-not-load"),
        }
        result = subprocess.run(
            ["bash", str(MODULE / "pre-pivot.sh")],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("falling back", result.stderr)
        self.assertEqual(log.read_text().splitlines(), ["release", "release"])

    def test_pre_pivot_separate_var_read_only_and_cleanup(self):
        ready = self.root / "ready"
        ready.touch()
        (self.sysroot / "etc").mkdir()
        (self.sysroot / "etc/fstab").write_text(
            "# ignored\nUUID=abcd /var btrfs rw,subvol=var,user,exec 0 0\n"
        )
        log = self.root / "calls"
        bindir = self.root / "bin"
        bindir.mkdir()
        scripts = {
            "mount": 'printf "mount %s\\n" "$*" >> "$CALLS"\n'
            '[[ ${FAIL_FIRST:-0} == 0 || "$*" == *nologreplay* ]] || exit 1\n'
            'target=${!#}\nmkdir -p "$target/lib/luminusos/nvidia"\n'
            '[[ ${WITH_MARKER:-1} == 0 ]] || touch "$target/lib/luminusos/nvidia/enabled"\n',
            "umount": 'printf "umount %s\\n" "$*" >> "$CALLS"\n'
            'rm -f "$1/lib/luminusos/nvidia/enabled"\n'
            'rmdir "$1/lib/luminusos/nvidia" "$1/lib/luminusos" "$1/lib"\n',
            "modprobe": 'printf "modprobe %s\\n" "$*" >> "$CALLS"\n',
            "gate": 'printf "gate %s\\n" "$*" >> "$CALLS"\n',
            "runner": 'printf "runner %s\\n" "$*" >> "$CALLS"\nexit "${RUNNER_RESULT:-0}"\n',
        }
        for name, body in scripts.items():
            path = bindir / name
            path.write_text("#!/bin/bash\n" + body)
            path.chmod(0o755)
        env = os.environ | {
            "PATH": f"{bindir}:{os.environ['PATH']}",
            "NVIDIA_GATE_READY": str(ready),
            "NVIDIA_SYSROOT": str(self.sysroot),
            "NVIDIA_GATE": str(bindir / "gate"),
            "NVIDIA_RUNNER": str(bindir / "runner"),
            "NVIDIA_RUN_DIR": str(self.root / "handoff"),
            "NVIDIA_VAR_TMPDIR": str(self.root),
            "CALLS": str(log),
        }
        for marker, code, fallback in (
            ("1", "0", "0"),
            ("1", "2", "0"),
            ("0", "0", "0"),
            ("1", "0", "1"),
        ):
            with self.subTest(marker=marker, code=code, fallback=fallback):
                log.write_text("")
                subprocess.run(
                    ["bash", str(MODULE / "pre-pivot.sh")],
                    env=env
                    | {
                        "WITH_MARKER": marker,
                        "RUNNER_RESULT": code,
                        "FAIL_FIRST": fallback,
                    },
                    capture_output=True,
                    check=True,
                )
                lines = log.read_text().splitlines()
                self.assertIn("ro,nosuid,nodev,noexec,subvol=var", lines[0])
                self.assertNotIn("nologreplay", lines[0])
                self.assertEqual(
                    any("nologreplay" in line for line in lines), fallback == "1"
                )
                self.assertNotIn(",rw", lines[0])
                self.assertTrue(any(line.startswith("umount ") for line in lines))
                self.assertFalse(list(self.root.glob("luminusos-nvidia-var.*")))
                self.assertEqual(
                    any(line.startswith("runner ") for line in lines), marker == "1"
                )
                if marker == "0":
                    self.assertIn("gate release", lines)

        for fstab, allowed in (
            ("LABEL=data\\040disk\t/var\tbtrfs\trw,subvol=my\\040var 0 0", True),
            ("UUID=a /var btrfs subvol=var 0 0\nUUID=b /var btrfs defaults 0 0", False),
            ("UUID=a /var btrfs subvol=var;evil 0 0", False),
            ("UUID=a /var btrfs subvol=var\\011evil 0 0", False),
            ("UUID=a /var btrfs subvol=var\\134evil 0 0", False),
        ):
            with self.subTest(fstab=fstab):
                (self.sysroot / "etc/fstab").write_text(fstab)
                log.write_text("")
                subprocess.run(
                    ["bash", str(MODULE / "pre-pivot.sh")],
                    env=env,
                    capture_output=True,
                    check=True,
                )
                lines = log.read_text().splitlines()
                self.assertEqual(
                    any(line.startswith("mount ") for line in lines), allowed
                )
                if allowed:
                    self.assertIn("LABEL=data disk", lines[0])
                    self.assertIn("subvol=my var", lines[0])
                else:
                    self.assertIn("gate release", lines)

    def test_absent_opt_in_or_store(self):
        for missing in (self.opt, self.store):
            if missing.is_dir():
                missing.rmdir()
            else:
                missing.unlink()
            self.assertEqual(self.gate("hold").returncode, 0)
            self.assertEqual(self.override("0000:01:00.0"), "\n")
            if missing == self.opt:
                missing.touch()
            else:
                missing.mkdir()

    def test_partial_hold_rollback(self):
        (self.devices / "0000:02:00.0/driver_override").unlink()
        result = self.gate("hold")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.override("0000:01:00.0").strip(), "")
        self.assertFalse(self.state.exists())

    def test_bound_driver_rolls_back_previous_devices(self):
        (self.devices / "0000:02:00.0/driver").mkdir()
        result = self.gate("hold")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("hold", result.stderr.lower())
        self.assertEqual(self.override("0000:01:00.0").strip(), "")
        self.assertFalse(self.state.exists())

    def test_rollback_failure_is_reported(self):
        (self.devices / "0000:02:00.0/driver").mkdir()
        probe = self.devices.parent / "drivers_probe"
        probe.unlink()
        probe.mkdir()
        result = self.gate("hold")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("hold", result.stderr.lower())
        self.assertIn("rollback", result.stderr.lower())
        self.assertTrue((self.state / "release-failed").is_file())

    def test_release_persistent_failure_records_remaining_bdfs(self):
        self.assertEqual(self.gate("hold").returncode, 0)
        override = self.devices / "0000:02:00.0/driver_override"
        override.unlink()
        override.mkdir()
        result = self.gate("release")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.state / "0000:01:00.0").exists())
        self.assertTrue((self.state / "0000:02:00.0").exists())
        self.assertEqual((self.state / "release-failed").read_text(), "0000:02:00.0\n")

    def test_release_retry_recovers(self):
        self.assertEqual(self.gate("hold").returncode, 0)
        probe = self.devices.parent / "drivers_probe"
        probe.unlink()
        probe.mkdir()
        bindir = self.root / "bin"
        bindir.mkdir()
        sleep = bindir / "sleep"
        sleep.write_text(f'#!/bin/sh\nrmdir "{probe}"\n: > "{probe}"\n')
        sleep.chmod(0o755)
        env = dict(os.environ, PATH=f"{bindir}:" + os.environ["PATH"])
        result = self.gate("release", env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.state.exists())

    def test_status_is_read_only(self):
        result = self.gate("status")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0000:01:00.0 available", result.stdout)
        self.assertIn("0000:02:00.0 available", result.stdout)
        self.assertNotIn("0000:00:02.0", result.stdout)
        self.assertNotIn("0000:01:00.1", result.stdout)
        self.assertFalse(self.state.exists())

    def test_symlink_device_rejected_and_rolled_back(self):
        (self.devices / "0000:03:00.0").symlink_to(
            self.devices / "0000:01:00.0", target_is_directory=True
        )
        result = self.gate("hold")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.override("0000:01:00.0").strip(), "")
        self.assertEqual(self.override("0000:02:00.0").strip(), "")

    def test_shell_syntax(self):
        for name in ("module-setup.sh", "resolve-deployment", "probe-gate"):
            subprocess.run(["bash", "-n", str(MODULE / name)], check=True)


if __name__ == "__main__":
    unittest.main()
