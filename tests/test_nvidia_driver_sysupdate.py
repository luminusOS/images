import configparser
import contextlib
import hashlib
import io
import json
import os
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SYSTEM = ROOT / "editions/workstation/files/system"
DEFINITIONS = SYSTEM / "usr/share/luminusos/nvidia-sysupdate"
TESTING_UNITS = DEFINITIONS / "root/usr/lib/systemd/system"
FETCH = SYSTEM / "usr/libexec/luminusos/nvidia-driver-fetch"
CERTIFICATE = SYSTEM / "usr/share/luminusos/secureboot/nvidia-module-signing.der"
KEYRING = "/usr/share/luminusos/sysupdate/luminusos.pgp"
STORE = "/var/lib/luminusos/nvidia/sysupdate"


def read_ini(path):
    parser = configparser.ConfigParser(interpolation=None, delimiters=("=",))
    parser.optionxform = str
    parser.read_string(path.read_text())
    return {section: dict(parser[section]) for section in parser.sections()}


class DefinitionTests(unittest.TestCase):
    def test_feature_is_disabled_by_default(self):
        feature = read_ini(DEFINITIONS / "nvidia-driver.feature")["Feature"]
        self.assertEqual(feature["Enabled"], "false")

    def test_every_published_file_has_a_transfer_bound_to_the_feature(self):
        handoff = runpy.run_path(
            str(ROOT / ".github/scripts/workflow/nvidia_testing_handoff.py")
        )
        cert = hashlib.sha256(CERTIFICATE.read_bytes()).hexdigest()
        names = set()
        for path in sorted(DEFINITIONS.glob("*.transfer")):
            transfer = read_ini(path)
            self.assertEqual(transfer["Transfer"]["Features"], "nvidia-driver")
            self.assertEqual(transfer["Transfer"]["Verify"], "yes")
            name = transfer["Source"]["MatchPattern"].removeprefix("rev_@v/")
            names.add(name)
            self.assertEqual(
                transfer["Source"]["Path"],
                "https://download.luminusos.org/sysupdate/testing/nvidia/"
                f"%v/%a/{cert[:16]}/",
            )
            self.assertEqual(transfer["Target"]["Path"], f"{STORE}/%v")
            self.assertEqual(transfer["Target"]["MatchPattern"], f"rev_@v/{name}")
            self.assertEqual(transfer["Target"]["InstancesMax"], "2")
        self.assertEqual(names, set(handoff["REVISION_NAMES"]))

    def test_updatectl_verifies_with_the_luminusos_keyring(self):
        for unit in (
            "systemd-sysupdated.service",
            "systemd-sysupdate.service",
            "systemd-sysupdate@.service",
            "systemd-sysupdate-update.service",
            "luminusos-nvidia-fetch.service",
        ):
            with self.subTest(unit=unit):
                path = TESTING_UNITS / f"{unit}.d/50-luminusos-keyring.conf"
                if not path.exists():
                    path = TESTING_UNITS / unit
                self.assertIn(
                    f"Environment=SYSTEMD_OPENPGP_KEYRING={KEYRING}\n",
                    path.read_text(),
                )

    def test_testing_replaces_import_keys_and_defers_activation_to_boot(self):
        recipe = (ROOT / "editions/workstation/Containerfile").read_text()
        start = recipe.index("testing:0|testing:1)")
        install = recipe[start : recipe.index("*) exit 1 ;;", start)]
        self.assertIn(
            f"install -m 0644 {KEYRING} /usr/lib/systemd/import-pubring.pgp",
            install,
        )
        self.assertIn(
            "systemd-sysupdate-notify-sysext.socket",
            install.split("systemctl mask ", 1)[1],
        )
        self.assertIn("sha256sum < /usr/lib/systemd/import-pubring.pgp", recipe)
        self.assertIn(
            "systemctl is-enabled systemd-sysupdate-notify-sysext.socket", recipe
        )

    def test_stable_images_do_not_install_the_feature(self):
        recipe = (ROOT / "editions/workstation/Containerfile").read_text()
        stable = recipe.index("stable:0) ;;")
        testing = recipe.index("testing:0|testing:1)", stable)
        install = recipe.index("/usr/share/luminusos/nvidia-sysupdate/*.transfer")
        self.assertLess(testing, install)
        self.assertLess(install, recipe.index("*) exit 1 ;;", testing))
        self.assertFalse((SYSTEM / "usr/lib/sysupdate.d").exists())
        tree = DEFINITIONS / "root"
        shipped = [p.relative_to(tree) for p in tree.rglob("*") if p.is_file()]
        self.assertTrue(shipped)
        self.assertFalse([p for p in shipped if (SYSTEM / p).exists()])
        copy = recipe.index("cp -r /usr/share/luminusos/nvidia-sysupdate/root/. /")
        self.assertLess(testing, copy)
        self.assertLess(copy, recipe.index("*) exit 1 ;;", testing))

    def test_a_staged_update_triggers_a_download(self):
        watch = read_ini(TESTING_UNITS / "luminusos-nvidia-fetch.path")
        self.assertEqual(watch["Path"]["PathChanged"], "/run/ostree/staged-deployment")
        service = (TESTING_UNITS / "luminusos-nvidia-fetch.service").read_text()
        self.assertIn("ExecCondition=", service)
        self.assertIn("GENERAL.METERED", service)
        recipe = (ROOT / "editions/workstation/Containerfile").read_text()
        self.assertIn(
            "systemctl enable luminusos-nvidia-fetch.timer luminusos-nvidia-fetch.path",
            recipe,
        )


class PolicyTests(unittest.TestCase):
    def test_a_relabel_keeps_the_updatectl_drop_in_replaceable(self):
        policy = (DEFINITIONS / "luminusos-nvidia.cil").read_text()
        self.assertIn(
            r"/etc/sysupdate\.d/nvidia-driver\.feature\.d/50-systemd-sysupdate-enabled\.conf",
            policy,
        )
        self.assertIn("object_r etc_runtime_t", policy)
        self.assertNotRegex(policy, r"\(allow init_t etc_t ")


class FetchTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = self.root / "store"
        self.sysroot = self.root / "sysroot"
        self.log = self.root / "log"
        self.running = "7.3.8-300.fc45.x86_64"
        self.staged = "7.3.9-300.fc45.x86_64"
        self.sysupdate = self.executable(
            "systemd-sysupdate",
            "import json, pathlib, sys\n"
            f"root = pathlib.Path({str(self.root)!r})\n"
            "if sys.argv[1] == 'features':\n"
            "    print(json.dumps({'enabled': (root / 'enabled').exists()}))\n"
            "    raise SystemExit(0)\n"
            "directory = pathlib.Path(sys.argv[1].split('=', 1)[1])\n"
            "files = {p.name: p.read_text() for p in directory.iterdir()}\n"
            f"with open({str(self.log)!r}, 'a') as log: log.write(json.dumps(files) + '\\n')\n"
            "raise SystemExit(1 if (root / 'fail').exists() else 0)\n",
        )
        self.status = {}
        self.bootc = self.executable(
            "bootc",
            "import pathlib\n"
            f"print(pathlib.Path({str(self.root / 'status.json')!r}).read_text())\n",
        )
        self.deploy("booted", "a" * 64, self.running)

    def executable(self, name, body):
        path = self.root / name
        path.write_text("#!/usr/bin/python3\n" + body)
        path.chmod(0o755)
        return path

    def deploy(self, name, checksum, kernel):
        modules = (
            self.sysroot
            / f"ostree/deploy/default/deploy/{checksum}.0/usr/lib/modules/{kernel}"
        )
        modules.mkdir(parents=True, exist_ok=True)
        (modules / "vmlinuz").touch()
        self.status[name] = {"ostree": {"checksum": checksum, "deploySerial": 0}}
        (self.root / "status.json").write_text(json.dumps({"status": self.status}))

    def stored(self, kernel):
        (self.store / kernel).mkdir(parents=True)

    def run_fetch(self, definitions=DEFINITIONS):
        argv = [
            str(FETCH),
            "--definitions",
            str(definitions),
            "--store",
            str(self.store),
            "--sysroot",
            str(self.sysroot),
            "--pin",
            str(self.root / "pin"),
            "--sysupdate",
            str(self.sysupdate),
            "--bootc",
            str(self.bootc),
            "--running-kernel",
            self.running,
        ]
        main = runpy.run_path(str(FETCH))["main"]
        err = io.StringIO()
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(err):
            code = main()
        downloads = (
            [json.loads(line) for line in self.log.read_text().splitlines()]
            if self.log.exists()
            else []
        )
        return code, downloads, err.getvalue()

    def kernels(self, downloads):
        found = []
        for files in downloads:
            text = next(text for name, text in files.items() if "runtime.raw" in name)
            found.append(text.split("/testing/nvidia/")[1].split("/")[0])
        return found

    def test_disabled_feature_downloads_nothing(self):
        self.stored("old")
        code, downloads, _ = self.run_fetch()
        self.assertEqual((code, downloads), (0, []))
        self.assertFalse((self.store / "old").exists())

    def test_downloads_for_the_running_and_staged_kernels(self):
        (self.root / "enabled").touch()
        self.deploy("staged", "b" * 64, self.staged)
        code, downloads, err = self.run_fetch()
        self.assertEqual(code, 0, err)
        self.assertEqual(self.kernels(downloads), [self.running, self.staged])
        for files in downloads:
            self.assertEqual(len(files), 8)
            self.assertIn("Enabled=yes", files["nvidia-driver.feature"])
            self.assertFalse(
                [text for text in files.values() if "%v" in text],
            )

    def test_prefetch_ignores_a_different_feature_with_the_same_prefix(self):
        (self.root / "enabled").touch()
        definitions = self.root / "definitions"
        definitions.mkdir()
        for source in (*DEFINITIONS.glob("*.transfer"), *DEFINITIONS.glob("*.feature")):
            (definitions / source.name).symlink_to(source)
        (definitions / "60-nvidia-driver-tools.transfer").write_text(
            "[Transfer]\nFeatures=nvidia-driver-tools\n"
        )
        code, downloads, err = self.run_fetch(definitions)
        self.assertEqual(code, 0, err)
        self.assertEqual(self.kernels(downloads), [self.running])
        self.assertNotIn("60-nvidia-driver-tools.transfer", downloads[0])

    def test_downloads_protect_the_pinned_revision(self):
        (self.root / "enabled").touch()
        for content, expected in (
            ("rev_620.70.06-1\n", True),
            ("620.70.06-1\nProtectVersion=x\n", False),
        ):
            with self.subTest(content=content):
                (self.root / "pin").write_text(content)
                self.log.unlink(missing_ok=True)
                _, downloads, _ = self.run_fetch()
                transfers = [
                    text
                    for name, text in downloads[0].items()
                    if name.endswith(".transfer")
                ]
                self.assertEqual(len(transfers), 7)
                for text in transfers:
                    self.assertEqual(
                        "[Transfer]\nProtectVersion=620.70.06-1\n" in text, expected
                    )

    def test_an_update_staged_during_the_download_is_fetched(self):
        (self.root / "enabled").touch()
        later = self.root / "later.json"
        self.deploy("staged", "b" * 64, self.staged)
        later.write_text((self.root / "status.json").read_text())
        del self.status["staged"]
        self.deploy("booted", "a" * 64, self.running)
        text = self.sysupdate.read_text().replace(
            "raise SystemExit(1 if",
            f"(root / 'status.json').write_text(pathlib.Path({str(later)!r})"
            ".read_text())\nraise SystemExit(1 if",
        )
        self.sysupdate.write_text(text)
        code, downloads, err = self.run_fetch()
        self.assertEqual(code, 0, err)
        self.assertEqual(self.kernels(downloads), [self.running, self.staged])

    def test_same_kernel_is_downloaded_once(self):
        (self.root / "enabled").touch()
        self.deploy("staged", "b" * 64, self.running)
        _, downloads, _ = self.run_fetch()
        self.assertEqual(self.kernels(downloads), [self.running])

    def test_keeps_the_drivers_of_every_deployment(self):
        self.deploy("rollback", "c" * 64, "7.3.7-300.fc45.x86_64")
        for kernel in (self.running, "7.3.7-300.fc45.x86_64", "7.3.1-300.fc45.x86_64"):
            self.stored(kernel)
        code, _, err = self.run_fetch()
        self.assertEqual(code, 0, err)
        self.assertEqual(
            sorted(os.listdir(self.store)),
            ["7.3.7-300.fc45.x86_64", self.running],
        )

    def test_unknown_deployments_never_prune(self):
        (self.root / "enabled").touch()
        (self.root / "status.json").write_text("not json")
        self.stored("old")
        code, downloads, _ = self.run_fetch()
        self.assertEqual(code, 1)
        self.assertEqual(self.kernels(downloads), [self.running])
        self.assertTrue((self.store / "old").exists())

    def test_failed_download_is_reported(self):
        (self.root / "enabled").touch()
        (self.root / "fail").touch()
        code, _, err = self.run_fetch()
        self.assertEqual(code, 1)
        self.assertIn(f"no driver downloaded for kernel {self.running}", err)


if __name__ == "__main__":
    unittest.main()
