import gzip
import hashlib
import io
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/scripts/workflow"
sys.path.insert(0, str(WORKFLOW))

import nvidia_early as early

KERNEL = "6.12.1-200.fc43.x86_64"
DRIVER = "620.70.06"


def module_bytes(name):
    return b"module:" + name.encode() + early.SIGNATURE


def populate(root, order=1, mtime=None):
    modules = root / "modules"
    firmware = root / "firmware"
    modules.mkdir()
    firmware.mkdir()
    for name in sorted(early.MODULES, reverse=order < 0):
        (modules / name).write_bytes(module_bytes(name))
    for name in sorted(early.FIRMWARE, reverse=order < 0):
        (firmware / name).write_bytes(b"firmware:" + name.encode())
    if mtime is not None:
        for path in [*modules.iterdir(), *firmware.iterdir()]:
            os.utime(path, (mtime, mtime))
    return modules, firmware


WRAPPER = f"nvidia-firmware-ga10x-{DRIVER}"
FIRMWARE_DIR = f"{WRAPPER}/usr/lib/firmware/nvidia/{DRIVER}"
LICENSE_DIR = f"{WRAPPER}/usr/share/licenses/nvidia-{DRIVER}"
MTIME_EPOCH = 1793454652


def real_layout_entries(blobs=None):
    blobs = blobs or {n: b"firmware:" + n.encode() for n in early.FIRMWARE}
    entries = [
        (name, tarfile.DIRTYPE, b"")
        for name in (
            WRAPPER,
            f"{WRAPPER}/usr",
            f"{WRAPPER}/usr/lib",
            f"{WRAPPER}/usr/lib/firmware",
            f"{WRAPPER}/usr/lib/firmware/nvidia",
            FIRMWARE_DIR,
            f"{WRAPPER}/usr/share",
            f"{WRAPPER}/usr/share/licenses",
            LICENSE_DIR,
        )
    ]
    entries += [
        (f"{WRAPPER}/.build-info", tarfile.REGTYPE, b"{}\n"),
        (f"{WRAPPER}/SHA256SUMS", tarfile.REGTYPE, b"sums\n"),
        (f"{LICENSE_DIR}/LICENSE", tarfile.REGTYPE, b"licence"),
    ]
    entries += [(f"{FIRMWARE_DIR}/{n}", tarfile.REGTYPE, d) for n, d in blobs.items()]
    return entries


def python_tar(entries, **pax):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz", format=tarfile.GNU_FORMAT) as stream:
        for name, kind, data in entries:
            member = tarfile.TarInfo(name)
            member.type = kind
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                member.linkname = "/etc/passwd"
                stream.addfile(member)
            elif kind == tarfile.REGTYPE:
                member.size = len(data)
                stream.addfile(member, io.BytesIO(data))
            else:
                stream.addfile(member)
    return out.getvalue()


def gnu_pipeline_tarball(parent, blocking_factor=None):
    command = [
        "tar",
        "--format=gnu",
        "--sort=name",
        "--owner=0",
        "--group=0",
        "--numeric-owner",
        f"--mtime=@{MTIME_EPOCH}",
    ]
    if blocking_factor:
        command.append(f"--blocking-factor={blocking_factor}")
    command += ["-C", str(parent), "-cf", "-", WRAPPER]
    archive = subprocess.run(command, capture_output=True, check=True).stdout
    return subprocess.run(
        ["gzip", "-n", "-9"], input=archive, capture_output=True, check=True
    ).stdout


def stage_real_layout(parent, blobs):
    for name, kind, data in real_layout_entries(blobs):
        path = parent / name
        if kind == tarfile.DIRTYPE:
            path.mkdir(parents=True, exist_ok=True)
        else:
            path.write_bytes(data)


def canonical_entries(kernel=KERNEL, driver=DRIVER):
    modules = f"usr/lib/modules/{kernel}/extra/nvidia"
    firmware = f"usr/lib/firmware/nvidia/{driver}"
    entries = []
    for directory in (
        "usr",
        "usr/lib",
        "usr/lib/firmware",
        "usr/lib/firmware/nvidia",
        firmware,
        "usr/lib/modules",
        f"usr/lib/modules/{kernel}",
        f"usr/lib/modules/{kernel}/extra",
        modules,
    ):
        entries.append((directory, b"", stat.S_IFDIR | 0o755))
    for name in sorted(early.MODULES):
        entries.append((f"{modules}/{name}", module_bytes(name), stat.S_IFREG | 0o644))
    for name in sorted(early.FIRMWARE):
        entries.append(
            (f"{firmware}/{name}", b"firmware:" + name.encode(), stat.S_IFREG | 0o644)
        )
    return entries


def archive(entries, *, trailer=True, mtime=0, magic=None, tail=b""):
    raw = b""
    for inode, (name, data, mode) in enumerate(entries, 1):
        entry = early._entry(name, data, mode, inode)
        if magic:
            entry = magic + entry[6:]
        raw += entry
    if trailer:
        raw += early._entry("TRAILER!!!", b"", 0, 0)
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=mtime) as stream:
        stream.write(raw + tail)
    return out.getvalue()


def verify(path, **kwargs):
    kwargs.setdefault("expected_kernel_release", KERNEL)
    return early.verify_early_cpio_gz(path, **kwargs)


class BuildTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_output_is_identical_for_different_order_and_mtimes(self):
        first = self.root / "a"
        second = self.root / "b"
        first.mkdir()
        second.mkdir()
        modules_a, firmware_a = populate(first, order=1, mtime=111)
        modules_b, firmware_b = populate(second, order=-1, mtime=987654321)
        early.build(modules_a, firmware_a, KERNEL, self.root / "a.gz")
        early.build(modules_b, firmware_b, KERNEL, self.root / "b.gz")
        self.assertEqual(
            (self.root / "a.gz").read_bytes(), (self.root / "b.gz").read_bytes()
        )

    def test_gzip_header_is_canonical(self):
        modules, firmware = populate(self.root)
        early.build(modules, firmware, KERNEL, self.root / "out.gz")
        header = (self.root / "out.gz").read_bytes()[:10]
        self.assertEqual(header[:4], b"\x1f\x8b\x08\x00")
        self.assertEqual(header[4:8], b"\0\0\0\0")

    def test_real_package_firmware_tarball_matches_directory_input(self):
        modules, firmware = populate(self.root)
        blobs = {n: (firmware / n).read_bytes() for n in early.FIRMWARE}
        early.build(modules, firmware, KERNEL, self.root / "dir.gz")
        for factor in (None, 1, 2):
            with self.subTest(blocking_factor=factor):
                stage = self.root / f"stage-{factor}"
                stage.mkdir()
                stage_real_layout(stage, blobs)
                tarball = self.root / f"firmware-{factor}.tar.gz"
                tarball.write_bytes(gnu_pipeline_tarball(stage, factor))
                output = self.root / f"tar-{factor}.gz"
                early.build(modules, tarball, KERNEL, output)
                self.assertEqual(
                    (self.root / "dir.gz").read_bytes(), output.read_bytes()
                )

    def test_firmware_metadata_is_not_copied_into_the_overlay(self):
        modules, firmware = populate(self.root)
        stage = self.root / "stage"
        stage.mkdir()
        stage_real_layout(
            stage, {n: (firmware / n).read_bytes() for n in early.FIRMWARE}
        )
        tarball = self.root / "firmware.tar.gz"
        tarball.write_bytes(gnu_pipeline_tarball(stage))
        early.build(modules, tarball, KERNEL, self.root / "out.gz")
        verify(self.root / "out.gz")

    def test_unsigned_module_rejected(self):
        modules, firmware = populate(self.root)
        (modules / "nvidia.ko").write_bytes(b"unsigned")
        with self.assertRaisesRegex(ValueError, "unsigned"):
            early.build(modules, firmware, KERNEL, self.root / "bad.gz")
        self.assertFalse((self.root / "bad.gz").exists())

    def test_missing_and_extra_module_rejected(self):
        modules, firmware = populate(self.root)
        (modules / "extra.ko").write_bytes(module_bytes("extra.ko"))
        with self.assertRaises(ValueError):
            early.build(modules, firmware, KERNEL, self.root / "bad.gz")
        (modules / "extra.ko").unlink()
        (modules / "nvidia-uvm.ko").unlink()
        with self.assertRaises(ValueError):
            early.build(modules, firmware, KERNEL, self.root / "bad.gz")

    def test_symlinked_input_rejected(self):
        modules, firmware = populate(self.root)
        victim = self.root / "victim"
        victim.write_bytes(module_bytes("x"))
        (firmware / "gsp_ga10x.bin").unlink()
        (firmware / "gsp_ga10x.bin").symlink_to(victim)
        with self.assertRaises(ValueError):
            early.build(modules, firmware, KERNEL, self.root / "bad.gz")

    def test_oversized_module_rejected(self):
        modules, firmware = populate(self.root)
        original = early.MODULE_LIMIT
        early.MODULE_LIMIT = 16
        self.addCleanup(setattr, early, "MODULE_LIMIT", original)
        with self.assertRaises(ValueError):
            early.build(modules, firmware, KERNEL, self.root / "bad.gz")

    def firmware_rejected(self, data, label="bad"):
        path = self.root / f"{label}.tar.gz"
        path.write_bytes(data)
        with self.assertRaises(ValueError):
            early._firmware(path)

    def test_real_layout_fixture_is_accepted(self):
        path = self.root / "ok.tar.gz"
        path.write_bytes(python_tar(real_layout_entries()))
        self.assertEqual(set(early._firmware(path)), early.FIRMWARE)

    def test_firmware_tar_layout_violations_rejected(self):
        base = real_layout_entries()
        blob = f"{FIRMWARE_DIR}/gsp_ga10x.bin"
        regular = tarfile.REGTYPE
        cases = {
            "traversal": base + [("../gsp_ga10x.bin", regular, b"x")],
            "traversal inside wrapper": base + [(f"{WRAPPER}/../evil", regular, b"x")],
            "absolute": base + [("/gsp_ga10x.bin", regular, b"x")],
            "dot prefix": [("./" + n, k, d) for n, k, d in base],
            "unwrapped legacy layout": [
                (n.removeprefix(WRAPPER + "/"), k, d)
                for n, k, d in base
                if n != WRAPPER
            ],
            "wrong wrapper": [
                (n.replace(WRAPPER, "nvidia-firmware-ga10x-999.1.1"), k, d)
                for n, k, d in base
            ],
            "symlink blob": [
                (n, tarfile.SYMTYPE if n == blob else k, d) for n, k, d in base
            ],
            "hardlink blob": [
                (n, tarfile.LNKTYPE if n == blob else k, d) for n, k, d in base
            ],
            "symlink license": [
                (n, tarfile.SYMTYPE if n.endswith("/LICENSE") else k, d)
                for n, k, d in base
            ],
            "file where directory expected": [
                (
                    n,
                    regular if n == f"{WRAPPER}/usr" else k,
                    b"x" if n == f"{WRAPPER}/usr" else d,
                )
                for n, k, d in base
            ],
            "directory where metadata expected": [
                (n, tarfile.DIRTYPE if n.endswith("SHA256SUMS") else k, d)
                for n, k, d in base
            ],
            "directory where blob expected": [
                (n, tarfile.DIRTYPE if n == blob else k, d) for n, k, d in base
            ],
            "hardlink metadata": [
                (n, tarfile.LNKTYPE if n.endswith(".build-info") else k, d)
                for n, k, d in base
            ],
            "device": base + [(f"{WRAPPER}/dev", tarfile.CHRTYPE, b"")],
            "fifo": base + [(f"{WRAPPER}/fifo", tarfile.FIFOTYPE, b"")],
            "extra blob": base + [(f"{FIRMWARE_DIR}/evil.bin", regular, b"x")],
            "extra top-level file": base + [(f"{WRAPPER}/extra", regular, b"x")],
            "extra directory": base + [(f"{WRAPPER}/etc", tarfile.DIRTYPE, b"")],
            "embedded source": base
            + [(f"{WRAPPER}/source-and-notices.tar.gz", regular, b"x")],
            "duplicate blob": base + [(blob, regular, b"x")],
            "duplicate directory": base + [(f"{WRAPPER}/usr", tarfile.DIRTYPE, b"")],
            "missing blob": [e for e in base if e[0] != blob],
            "missing build-info": [e for e in base if not e[0].endswith(".build-info")],
            "missing sums": [e for e in base if not e[0].endswith("SHA256SUMS")],
            "missing license": [e for e in base if not e[0].endswith("/LICENSE")],
            "missing directory": [e for e in base if e[0] != f"{WRAPPER}/usr/share"],
            "empty blob": [(n, k, b"" if n == blob else d) for n, k, d in base],
            "empty": [],
        }
        for label, entries in cases.items():
            with self.subTest(label):
                self.firmware_rejected(python_tar(entries))

    def test_firmware_tar_size_and_count_limits(self):
        base = real_layout_entries()
        for name, value in (("FIRMWARE_LIMIT", 4), ("METADATA_LIMIT", 2)):
            with self.subTest(name):
                original = getattr(early, name)
                setattr(early, name, value)
                try:
                    self.firmware_rejected(python_tar(base))
                finally:
                    setattr(early, name, original)
        original = early.FIRMWARE_TAR_MEMBER_LIMIT
        early.FIRMWARE_TAR_MEMBER_LIMIT = 3
        self.addCleanup(setattr, early, "FIRMWARE_TAR_MEMBER_LIMIT", original)
        self.firmware_rejected(python_tar(base))

    def test_firmware_gzip_stream_forms_rejected(self):
        good = python_tar(real_layout_entries())
        for label, data in (
            ("truncated", good[:-12]),
            ("trailing bytes", good + b"\0"),
            ("second member", good + gzip.compress(b"x", mtime=0)),
            ("not gzip", b"ustar" * 100),
            ("plain tar", gzip.decompress(good)),
        ):
            with self.subTest(label):
                self.firmware_rejected(data, label.replace(" ", "-"))

    def test_firmware_small_gzip_exceeding_unpacked_limit_rejected(self):
        original = early.FIRMWARE_LIMIT
        early.FIRMWARE_LIMIT = 1 << 20
        self.addCleanup(setattr, early, "FIRMWARE_LIMIT", original)
        buffer = io.BytesIO()
        with tarfile.open(
            fileobj=buffer,
            mode="w:gz",
            format=tarfile.PAX_FORMAT,
            pax_headers={"comment": "x" * (16 << 20)},
        ) as stream:
            member = tarfile.TarInfo(WRAPPER)
            member.type = tarfile.DIRTYPE
            stream.addfile(member)
        data = buffer.getvalue()
        self.assertLess(len(data), 64 << 10)
        path = self.root / "bomb.tar.gz"
        path.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "uncompressed"):
            early._firmware(path)

    def test_firmware_tarball_streams_without_loading_the_compressed_file(self):
        original = early.TARBALL_LIMIT
        early.TARBALL_LIMIT = 16
        self.addCleanup(setattr, early, "TARBALL_LIMIT", original)
        self.firmware_rejected(python_tar(real_layout_entries()))

    def test_firmware_directory_with_symlink_rejected(self):
        modules, firmware = populate(self.root)
        link = self.root / "firmware-link"
        link.symlink_to(firmware)
        with self.assertRaises(ValueError):
            early.build(modules, link, KERNEL, self.root / "bad.gz")

    def test_existing_output_is_not_overwritten(self):
        modules, firmware = populate(self.root)
        output = self.root / "out.gz"
        output.write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            early.build(modules, firmware, KERNEL, output)
        self.assertEqual(output.read_bytes(), b"keep")
        self.assertEqual(
            sorted(path.name for path in self.root.iterdir()),
            ["firmware", "modules", "out.gz"],
        )

    def test_invalid_kernel_release_rejected(self):
        modules, firmware = populate(self.root)
        for kernel in ("../x", "a/b", "", "-x", "a b"):
            with self.subTest(kernel), self.assertRaises(ValueError):
                early.build(modules, firmware, kernel, self.root / "bad.gz")

    def test_sigterm_cleans_staging_before_any_output(self):
        self.run_interrupted("_directory")

    def test_sigterm_cleans_partial_staged_archive(self):
        self.run_interrupted("_entry", after_calls=4)

    def run_interrupted(self, target, after_calls=1):
        modules, firmware = populate(self.root)
        out = self.root / "out"
        out.mkdir()
        script = (
            "import os, signal, sys\n"
            f"sys.path.insert(0, {str(WORKFLOW)!r})\n"
            "import nvidia_early as m\n"
            f"original = m.{target}\n"
            "calls = 0\n"
            "def interrupt(*args):\n"
            "    global calls\n"
            "    calls += 1\n"
            f"    if calls == {after_calls}:\n"
            "        os.kill(os.getpid(), signal.SIGTERM)\n"
            "    return original(*args)\n"
            f"m.{target} = interrupt\n"
            f"m.build({str(modules)!r}, {str(firmware)!r}, {KERNEL!r}, "
            f"{str(out / 'early.gz')!r})\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            env=os.environ | {"PYTHONDONTWRITEBYTECODE": "1"},
            check=False,
        )
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"assembly interrupted", result.stderr)
        self.assertEqual(list(out.iterdir()), [])


class VerifyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.path = self.root / "early.cpio.gz"

    def write(self, entries=None, **kwargs):
        if entries is None:
            entries = canonical_entries()
        self.path.write_bytes(archive(entries, **kwargs))

    def test_built_archive_verifies_and_reports_digests(self):
        modules, firmware = populate(self.root)
        early.build(modules, firmware, KERNEL, self.path)
        result = verify(self.path)
        data = self.path.read_bytes()
        self.assertEqual(result["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(result["size"], len(data))
        self.assertEqual(set(result["modules"]), early.MODULES)
        self.assertEqual(
            result["modules"]["nvidia.ko"],
            hashlib.sha256(module_bytes("nvidia.ko")).hexdigest(),
        )
        self.assertEqual(set(result["firmware"]), early.FIRMWARE)

    def test_expected_module_hashes_enforced(self):
        self.write()
        good = {
            name: hashlib.sha256(module_bytes(name)).hexdigest()
            for name in early.MODULES
        }
        verify(self.path, expected_module_sha256=good)
        bad = dict(good, **{"nvidia.ko": "0" * 64})
        with self.assertRaisesRegex(ValueError, "module digest"):
            verify(self.path, expected_module_sha256=bad)
        with self.assertRaises(ValueError):
            verify(self.path, expected_module_sha256={"nvidia.ko": good["nvidia.ko"]})

    def test_wrong_kernel_or_driver_rejected(self):
        self.write()
        with self.assertRaises(ValueError):
            verify(self.path, expected_kernel_release="6.99.0")
        with self.assertRaises(ValueError):
            verify(self.path, expected_driver_version="999.1.1")
        with self.assertRaises(ValueError):
            verify(self.path, expected_kernel_release="../x")

    def test_unexpected_entries_rejected(self):
        base = canonical_entries()
        modules = f"usr/lib/modules/{KERNEL}/extra/nvidia"
        regular = stat.S_IFREG | 0o644
        cases = {
            "embedded source": base + [("source-and-notices.tar.gz", b"x", regular)],
            "extra file": base + [(f"{modules}/extra.ko", b"x", regular)],
            "extra directory": base + [("etc", b"", stat.S_IFDIR | 0o755)],
            "symlink": base
            + [(f"{modules}/link", b"/etc/passwd", stat.S_IFLNK | 0o777)],
            "device": base + [("dev", b"", stat.S_IFCHR | 0o600)],
            "fifo": base + [("fifo", b"", stat.S_IFIFO | 0o600)],
            "traversal": base + [("usr/../etc/passwd", b"x", regular)],
            "absolute": base + [("/etc/passwd", b"x", regular)],
            "empty component": base + [("usr//x", b"x", regular)],
            "duplicate": base + [base[-1]],
            "missing module": [e for e in base if not e[0].endswith("nvidia-uvm.ko")],
            "missing firmware": [e for e in base if not e[0].endswith("gsp_ga10x.bin")],
            "unsigned module": [
                (n, b"unsigned" if n.endswith("/nvidia.ko") else d, m)
                for n, d, m in base
            ],
            "empty firmware": [
                (n, b"" if n.endswith("gsp_ga10x.bin") else d, m) for n, d, m in base
            ],
            "executable mode": [
                (n, d, m | 0o111 if n.endswith("/nvidia.ko") else m) for n, d, m in base
            ],
            "directory mode": [
                (n, d, m | 0o2 if m & stat.S_IFDIR else m) for n, d, m in base
            ],
            "wrong kernel tree": canonical_entries("6.1.0"),
            "wrong driver tree": canonical_entries(driver="999.1.1"),
        }
        for label, entries in cases.items():
            with self.subTest(label):
                self.write(entries)
                with self.assertRaises(ValueError):
                    verify(self.path)

    def test_non_canonical_container_rejected(self):
        cases = {
            "crc magic": {"magic": b"070702"},
            "missing trailer": {"trailer": False},
            "garbage after trailer": {"tail": b"junk"},
        }
        for label, kwargs in cases.items():
            with self.subTest(label):
                self.write(**kwargs)
                with self.assertRaises(ValueError):
                    verify(self.path)

    def test_zero_padding_after_trailer_is_accepted(self):
        self.write(tail=b"\0" * 300)
        verify(self.path)

    def test_nonzero_uid_or_mtime_rejected(self):
        base = early._entry
        for label, index in (("uid", 6 + 2 * 8), ("mtime", 6 + 5 * 8)):
            with self.subTest(label):
                raw = bytearray(
                    base(canonical_entries()[0][0], b"", stat.S_IFDIR | 0o755, 1)
                )
                raw[index : index + 8] = b"00000001"
                body = bytes(raw)
                for name, data, mode in canonical_entries()[1:]:
                    body += base(name, data, mode, 2)
                body += base("TRAILER!!!", b"", 0, 0)
                self.path.write_bytes(gzip.compress(body, mtime=0))
                with self.assertRaises(ValueError):
                    verify(self.path)

    def test_corrupt_gzip_forms_rejected(self):
        self.write()
        good = self.path.read_bytes()
        cases = {
            "truncated": good[:-12],
            "trailing bytes": good + b"\0",
            "second member": good + gzip.compress(b"x", mtime=0),
            "not gzip": b"070701" + b"0" * 200,
            "empty": None,
        }
        for label, data in cases.items():
            with self.subTest(label):
                if data is None:
                    self.path.write_bytes(b"")
                else:
                    self.path.write_bytes(data)
                with self.assertRaises(ValueError):
                    verify(self.path)

    def test_size_limits_rejected(self):
        self.write()
        with self.assertRaisesRegex(ValueError, "compressed"):
            verify(self.path, max_compressed_bytes=64)
        with self.assertRaisesRegex(ValueError, "uncompressed"):
            verify(self.path, max_uncompressed_bytes=1024)

    def test_gzip_bomb_stops_at_uncompressed_limit(self):
        entries = canonical_entries()
        modules = f"usr/lib/modules/{KERNEL}/extra/nvidia/nvidia.ko"
        entries = [
            (n, b"\0" * (64 << 20) if n == modules else d, m) for n, d, m in entries
        ]
        self.write(entries)
        self.assertLess(self.path.stat().st_size, 1 << 20)
        with self.assertRaisesRegex(ValueError, "uncompressed"):
            verify(self.path, max_uncompressed_bytes=8 << 20)

    def test_oversized_member_rejected(self):
        self.write()
        original = early.MODULE_LIMIT
        early.MODULE_LIMIT = 16
        self.addCleanup(setattr, early, "MODULE_LIMIT", original)
        with self.assertRaises(ValueError):
            verify(self.path)

    def test_symlink_and_non_regular_input_rejected(self):
        self.write()
        link = self.root / "link.gz"
        link.symlink_to(self.path)
        with self.assertRaises(ValueError):
            verify(link)
        with self.assertRaises(ValueError):
            verify(self.root)

    def test_nested_source_archive_in_gzip_payload_rejected(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as stream:
            member = tarfile.TarInfo("NOTICE")
            member.size = 1
            stream.addfile(member, io.BytesIO(b"x"))
        entries = canonical_entries() + [
            ("source-and-notices.tar.gz", buffer.getvalue(), stat.S_IFREG | 0o644)
        ]
        self.write(entries)
        with self.assertRaisesRegex(ValueError, "unexpected"):
            verify(self.path)

    def test_size_violation_uses_a_dedicated_exception(self):
        self.write()
        with self.assertRaises(early.InputSizeError):
            early.open_regular(self.path, 8)
        (self.root / "empty").write_bytes(b"")
        with self.assertRaises(early.InputSizeError):
            early.open_regular(self.root / "empty", 8)
        self.assertTrue(issubclass(early.InputSizeError, ValueError))

    def test_reader_errors_do_not_mention_cpio_for_other_formats(self):
        stream = io.BytesIO(gzip.compress(b"abc", mtime=0)[:-6])
        reader = early.GzipReader(stream, len(stream.getvalue()), 1024)
        with self.assertRaises(ValueError) as caught:
            reader.read(100)
        self.assertNotIn("cpio", str(caught.exception))
        stream = io.BytesIO(gzip.compress(b"abc" + b"\1", mtime=0))
        reader = early.GzipReader(stream, len(stream.getvalue()), 1024)
        reader.read(3)
        with self.assertRaises(ValueError) as caught:
            reader.finish()
        self.assertNotIn("cpio", str(caught.exception))

    def test_tar_stream_adapter_returns_short_reads_at_eof(self):
        data = gzip.compress(b"x" * 700, mtime=0)
        reader = early.GzipReader(io.BytesIO(data), len(data), 4096)
        adapter = early.GzipTarStream(reader)
        self.assertEqual(adapter.read(512), b"x" * 512)
        self.assertEqual(adapter.read(10240), b"x" * 188)
        self.assertEqual(adapter.read(10240), b"")
        reader.finish()

    def test_tar_stream_adapter_enforces_uncompressed_limit(self):
        data = gzip.compress(b"\0" * (1 << 20), mtime=0)
        reader = early.GzipReader(io.BytesIO(data), len(data), 4096)
        with self.assertRaisesRegex(ValueError, "uncompressed"):
            early.GzipTarStream(reader).read(1 << 20)


if __name__ == "__main__":
    unittest.main()
