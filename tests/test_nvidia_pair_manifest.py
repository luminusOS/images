import gzip
import hashlib
import io
import json
import os
import stat
import struct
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
import nvidia_pair_manifest as pair

KERNEL = "6.12.1-200.fc43.x86_64"
VERSION = "45.20261125.1"
EROFS_MAGIC = struct.pack("<I", 0xE0F5E1E2)
SOURCE = "source-and-notices.tar.gz"
ARTIFACTS = ("early_cpio_gz", "runtime_raw", "source_and_notices_tar_gz")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def module_bytes(name):
    return b"m:" + name.encode() + early.SIGNATURE


def erofs_image(size=8192, magic=EROFS_MAGIC, offset=1024):
    image = bytearray(b"\0" * size)
    image[offset : offset + 4] = magic
    image[4096:4112] = b"payload-bytes!!!"
    return bytes(image)


def source_tarball(members=None):
    if members is None:
        members = [
            ("nvidia/COPYING", tarfile.REGTYPE, b"licence text"),
            ("nvidia/src.tar", tarfile.REGTYPE, b"source bytes"),
        ]
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as stream:
        for name, kind, data in members:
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


def gnu_source_tarball(parent, members, blocking_factor=None):
    command = ["tar", "--format=gnu", "--sort=name", "--owner=0", "--group=0"]
    command.append("--numeric-owner")
    if blocking_factor:
        command.append(f"--blocking-factor={blocking_factor}")
    command += ["-C", str(parent), "-cf", "-", *members]
    archive = subprocess.run(command, capture_output=True, check=True).stdout
    return subprocess.run(
        ["gzip", "-n", "-9"], input=archive, capture_output=True, check=True
    ).stdout


def early_entries(kernel):
    modules = f"usr/lib/modules/{kernel}/extra/nvidia"
    firmware = f"usr/lib/firmware/nvidia/{early.DRIVER}"
    entries = [
        (name, b"", stat.S_IFDIR | 0o755)
        for name in (
            "usr",
            "usr/lib",
            "usr/lib/firmware",
            "usr/lib/firmware/nvidia",
            firmware,
            "usr/lib/modules",
            f"usr/lib/modules/{kernel}",
            f"usr/lib/modules/{kernel}/extra",
            modules,
        )
    ]
    for name in sorted(early.MODULES):
        entries.append((f"{modules}/{name}", module_bytes(name), stat.S_IFREG | 0o644))
    for name in sorted(early.FIRMWARE):
        entries.append(
            (f"{firmware}/{name}", b"f:" + name.encode(), stat.S_IFREG | 0o644)
        )
    return entries


def cpio_gz(entries):
    raw = b""
    for inode, (name, data, mode) in enumerate(entries, 1):
        raw += early._entry(name, data, mode, inode)
    raw += early._entry("TRAILER!!!", b"", 0, 0)
    return gzip.compress(raw, mtime=0)


class PairTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bundle = self.root / "bundle"
        self.bundle.mkdir()
        inputs = self.root / "inputs"
        modules = inputs / "modules"
        firmware = inputs / "firmware"
        modules.mkdir(parents=True)
        firmware.mkdir()
        for name in early.MODULES:
            (modules / name).write_bytes(module_bytes(name))
        for name in early.FIRMWARE:
            (firmware / name).write_bytes(b"f:" + name.encode())
        early.build(modules, firmware, KERNEL, self.bundle / "early.cpio.gz")
        (self.bundle / "runtime.raw").write_bytes(erofs_image())
        (self.bundle / SOURCE).write_bytes(source_tarball())
        self.manifest_path = self.bundle / "pair.json"

    def build(self, **overrides):
        kwargs = {"version": VERSION, "kernel_release": KERNEL}
        kwargs.update(overrides)
        return pair.build_pair_manifest(self.bundle, **kwargs)

    def publish(self):
        manifest = self.build()
        pair.write_pair_manifest(manifest, self.manifest_path)
        return manifest

    def verify(self, **kwargs):
        return pair.verify_pair_bundle(self.manifest_path, self.bundle, **kwargs)

    def mutate(self, change):
        document = json.loads(self.manifest_path.read_text())
        change(document)
        self.manifest_path.write_text(json.dumps(document))

    def listing(self):
        return sorted(path.name for path in self.bundle.iterdir())


class HappyPathTest(PairTestCase):
    def test_build_write_and_verify(self):
        manifest = self.publish()
        self.assertEqual(manifest["schema_version"], 1)
        self.assertEqual(manifest["feature"], "nvidia")
        self.assertEqual(manifest["version"], VERSION)
        self.assertEqual(manifest["kernel_release"], KERNEL)
        self.assertEqual(manifest["driver_version"], "620.70.06")
        for key, name in zip(
            ARTIFACTS, ("early.cpio.gz", "runtime.raw", SOURCE), strict=True
        ):
            data = (self.bundle / name).read_bytes()
            self.assertEqual(
                manifest[key],
                {"filename": name, "size": len(data), "sha256": sha(data)},
            )
        self.assertEqual(self.verify(), manifest)
        self.assertEqual(self.manifest_path.stat().st_mode & 0o777, 0o644)

    def test_manifest_bytes_are_canonical_and_deterministic(self):
        manifest = self.build()
        first = self.root / "one.json"
        second = self.root / "two.json"
        pair.write_pair_manifest(manifest, first)
        pair.write_pair_manifest(dict(reversed(list(manifest.items()))), second)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        self.assertEqual(first.read_bytes(), pair.manifest_bytes(manifest))

    def test_manifest_outside_bundle_directory_verifies(self):
        manifest = self.build()
        outside = self.root / "pair.json"
        pair.write_pair_manifest(manifest, outside)
        self.assertEqual(pair.verify_pair_bundle(outside, self.bundle), manifest)

    def test_independent_expectations_are_enforced(self):
        self.publish()
        digest = sha(self.manifest_path.read_bytes())
        self.verify(
            expected_manifest_sha256=digest,
            expected_version=VERSION,
            expected_kernel_release=KERNEL,
        )
        with self.assertRaisesRegex(ValueError, "manifest digest"):
            self.verify(expected_manifest_sha256="0" * 64)
        with self.assertRaisesRegex(ValueError, "version"):
            self.verify(expected_version="45.ffffffffffff")
        with self.assertRaisesRegex(ValueError, "kernel"):
            self.verify(expected_kernel_release="6.99.0")

    def test_expected_module_hashes_are_forwarded(self):
        self.publish()
        good = {name: sha(module_bytes(name)) for name in early.MODULES}
        self.verify(expected_module_sha256=good)
        with self.assertRaises(ValueError):
            self.verify(expected_module_sha256=dict(good, **{"nvidia.ko": "1" * 64}))

    def test_existing_manifest_is_not_overwritten(self):
        manifest = self.publish()
        before = self.manifest_path.read_bytes()
        with self.assertRaises(FileExistsError):
            pair.write_pair_manifest(manifest, self.manifest_path)
        self.assertEqual(self.manifest_path.read_bytes(), before)
        self.assertEqual(
            self.listing(), ["early.cpio.gz", "pair.json", "runtime.raw", SOURCE]
        )

    def test_write_rejects_invalid_manifest(self):
        manifest = self.build()
        manifest["feature"] = "dummy"
        with self.assertRaises(ValueError):
            pair.write_pair_manifest(manifest, self.manifest_path)
        self.assertEqual(self.listing(), ["early.cpio.gz", "runtime.raw", SOURCE])


class RuntimeRejectionTest(PairTestCase):
    def test_runtime_without_erofs_magic_rejected_at_build(self):
        for label, image in (
            ("zeros", b"\0" * 8192),
            ("big endian", erofs_image(magic=EROFS_MAGIC[::-1])),
            ("wrong offset", erofs_image(offset=0)),
            ("wrong offset 1028", erofs_image(offset=1028)),
            ("short", EROFS_MAGIC),
            ("squashfs", b"hsqs" + b"\0" * 8192),
        ):
            with self.subTest(label):
                (self.bundle / "runtime.raw").write_bytes(image)
                with self.assertRaises(ValueError):
                    self.build()

    def test_tampered_runtime_rejected_at_verify(self):
        self.publish()
        image = bytearray((self.bundle / "runtime.raw").read_bytes())
        image[5000] ^= 1
        (self.bundle / "runtime.raw").write_bytes(bytes(image))
        with self.assertRaisesRegex(ValueError, "sha256"):
            self.verify()

    def test_resized_runtime_rejected_at_verify(self):
        self.publish()
        with open(self.bundle / "runtime.raw", "ab") as stream:
            stream.write(b"\0")
        with self.assertRaisesRegex(ValueError, "size"):
            self.verify()

    def test_runtime_losing_magic_rejected_at_verify(self):
        self.publish()
        (self.bundle / "runtime.raw").write_bytes(b"\0" * 8192)
        with self.assertRaises(ValueError):
            self.verify()

    def test_missing_runtime_rejected(self):
        self.publish()
        (self.bundle / "runtime.raw").unlink()
        with self.assertRaises(ValueError):
            self.verify()

    def test_symlinked_runtime_rejected(self):
        self.publish()
        real = self.root / "real.raw"
        real.write_bytes(erofs_image())
        (self.bundle / "runtime.raw").unlink()
        (self.bundle / "runtime.raw").symlink_to(real)
        with self.assertRaises(ValueError):
            self.verify()

    def test_oversized_runtime_rejected(self):
        original = pair.RUNTIME_LIMIT
        pair.RUNTIME_LIMIT = 4096
        self.addCleanup(setattr, pair, "RUNTIME_LIMIT", original)
        with self.assertRaises(ValueError):
            self.build()


class SourceRejectionTest(PairTestCase):
    def test_missing_source_rejected(self):
        self.publish()
        (self.bundle / SOURCE).unlink()
        with self.assertRaises(ValueError):
            self.verify()

    def test_tampered_source_rejected(self):
        self.publish()
        data = bytearray((self.bundle / SOURCE).read_bytes())
        data[-12] ^= 0xFF
        (self.bundle / SOURCE).write_bytes(bytes(data))
        with self.assertRaises(ValueError):
            self.verify()

    def test_replaced_valid_source_rejected_by_digest(self):
        self.publish()
        (self.bundle / SOURCE).write_bytes(
            source_tarball([("nvidia/COPYING", tarfile.REGTYPE, b"other")])
        )
        with self.assertRaisesRegex(ValueError, "sha256|size"):
            self.verify()

    def test_symlinked_source_rejected(self):
        self.publish()
        real = self.root / "real.tar.gz"
        real.write_bytes((self.bundle / SOURCE).read_bytes())
        (self.bundle / SOURCE).unlink()
        (self.bundle / SOURCE).symlink_to(real)
        with self.assertRaises(ValueError):
            self.verify()

    def test_unsafe_source_members_rejected(self):
        for label, name, kind in (
            ("symlink", "nvidia/link", tarfile.SYMTYPE),
            ("hardlink", "nvidia/hard", tarfile.LNKTYPE),
            ("device", "nvidia/dev", tarfile.CHRTYPE),
            ("fifo", "nvidia/fifo", tarfile.FIFOTYPE),
            ("traversal", "../escape", tarfile.REGTYPE),
            ("absolute", "/etc/escape", tarfile.REGTYPE),
            ("dot dot middle", "a/../../b", tarfile.REGTYPE),
            ("empty component", "a//b", tarfile.REGTYPE),
        ):
            with self.subTest(label):
                members = [
                    ("nvidia/COPYING", tarfile.REGTYPE, b"licence"),
                    (name, kind, b"x"),
                ]
                (self.bundle / SOURCE).write_bytes(source_tarball(members))
                with self.assertRaises(ValueError):
                    self.build()

    def test_duplicate_and_empty_source_rejected(self):
        duplicate = [
            ("nvidia/COPYING", tarfile.REGTYPE, b"a"),
            ("nvidia/COPYING", tarfile.REGTYPE, b"b"),
        ]
        (self.bundle / SOURCE).write_bytes(source_tarball(duplicate))
        with self.assertRaises(ValueError):
            self.build()
        (self.bundle / SOURCE).write_bytes(source_tarball([]))
        with self.assertRaises(ValueError):
            self.build()

    def test_non_gzip_source_rejected(self):
        for data in (
            b"not a tarball",
            b"",
            gzip.compress(b"not a tar", mtime=0),
            source_tarball()[:-20],
        ):
            with self.subTest(data[:8]):
                (self.bundle / SOURCE).write_bytes(data)
                with self.assertRaises(ValueError):
                    self.build()

    def test_source_with_trailing_garbage_rejected(self):
        (self.bundle / SOURCE).write_bytes(source_tarball() + b"garbage")
        with self.assertRaises(ValueError):
            self.build()

    def test_member_count_and_size_limits_rejected(self):
        for name in ("SOURCE_MEMBER_LIMIT", "SOURCE_LIMIT", "SOURCE_UNPACKED_LIMIT"):
            with self.subTest(name):
                original = getattr(pair, name)
                setattr(pair, name, 1 if name == "SOURCE_MEMBER_LIMIT" else 16)
                self.addCleanup(setattr, pair, name, original)
                with self.assertRaises(ValueError):
                    self.build()
                setattr(pair, name, original)

    def stage_source_tree(self):
        tree = self.root / "source-tree"
        (tree / "nvidia").mkdir(parents=True)
        (tree / "nvidia" / "COPYING").write_bytes(b"licence text")
        (tree / "nvidia" / "src.tar").write_bytes(b"source bytes" * 100)
        return tree

    def test_gnu_tar_with_any_blocking_factor_is_accepted(self):
        tree = self.stage_source_tree()
        for factor in (None, 1, 2, 7, 20):
            with self.subTest(blocking_factor=factor):
                data = gnu_source_tarball(tree, ["nvidia"], factor)
                (self.bundle / SOURCE).write_bytes(data)
                manifest = self.build()
                self.assertEqual(
                    manifest["source_and_notices_tar_gz"]["size"], len(data)
                )
                self.assertEqual(
                    manifest["source_and_notices_tar_gz"]["sha256"], sha(data)
                )

    def test_python_tarfile_default_blocking_is_accepted(self):
        (self.bundle / SOURCE).write_bytes(source_tarball())
        self.build()

    def test_dot_prefixed_source_members_are_rejected(self):
        tree = self.stage_source_tree()
        (self.bundle / SOURCE).write_bytes(gnu_source_tarball(tree, ["."]))
        with self.assertRaisesRegex(ValueError, "unsafe source archive path"):
            self.build()
        (self.bundle / SOURCE).write_bytes(gnu_source_tarball(tree, ["./nvidia"]))
        with self.assertRaisesRegex(ValueError, "unsafe source archive path"):
            self.build()

    def test_source_gzip_stream_forms_rejected_with_any_blocking_factor(self):
        tree = self.stage_source_tree()
        good = gnu_source_tarball(tree, ["nvidia"], 1)
        for label, data in (
            ("truncated", good[:-12]),
            ("trailing bytes", good + b"\0"),
            ("second member", good + gzip.compress(b"x", mtime=0)),
        ):
            with self.subTest(label):
                (self.bundle / SOURCE).write_bytes(data)
                with self.assertRaises(ValueError):
                    self.build()

    def test_non_zero_data_after_tar_end_rejected(self):
        raw = gzip.decompress(source_tarball())
        (self.bundle / SOURCE).write_bytes(gzip.compress(raw + b"junk", mtime=0))
        with self.assertRaises(ValueError):
            self.build()

    def test_source_embedded_in_early_archive_rejected(self):
        entries = early_entries(KERNEL)
        entries.append((SOURCE, (self.bundle / SOURCE).read_bytes(), 0o100644))
        (self.bundle / "early.cpio.gz").write_bytes(cpio_gz(entries))
        with self.assertRaisesRegex(ValueError, "unexpected"):
            self.build()

    def test_extra_entry_in_early_archive_rejected(self):
        entries = early_entries(KERNEL)
        entries.append(("etc/passwd", b"root", 0o100644))
        (self.bundle / "early.cpio.gz").write_bytes(cpio_gz(entries))
        with self.assertRaisesRegex(ValueError, "unexpected"):
            self.build()


class ManifestRejectionTest(PairTestCase):
    def test_invalid_versions_rejected_at_build(self):
        for version in (
            "45.ABCDEF012345",
            "45.latest",
            "45.20261125",
            "45.20261125.1/../x",
            " 45.20261125.1",
            "45.0123456789a",
            "45.0123456789abc",
            "46.0123456789ab",
            "45.0123456789ag",
            "45-0123456789ab",
            "",
            "45.0123456789ab\n",
        ):
            with self.subTest(version), self.assertRaises(ValueError):
                self.build(version=version)

    def test_invalid_kernel_release_rejected_at_build(self):
        for kernel in ("../x", "a/b", "", "6.12 x"):
            with self.subTest(kernel), self.assertRaises(ValueError):
                self.build(kernel_release=kernel)

    def test_kernel_mismatch_with_early_archive_rejected(self):
        with self.assertRaises(ValueError):
            self.build(kernel_release="6.99.0-1.fc43.x86_64")

    def test_driver_version_must_be_pinned(self):
        with self.assertRaises(ValueError):
            self.build(driver_version="620.70.07")
        self.publish()
        self.mutate(lambda d: d.update(driver_version="620.70.07"))
        with self.assertRaisesRegex(ValueError, "driver"):
            self.verify()

    def test_manifest_field_mutations_rejected(self):
        self.publish()
        original = self.manifest_path.read_text()
        mutations = {
            "schema 2": lambda d: d.update(schema_version=2),
            "schema bool": lambda d: d.update(schema_version=True),
            "schema string": lambda d: d.update(schema_version="1"),
            "feature": lambda d: d.update(feature="dummy"),
            "version": lambda d: d.update(version="45.ABCDEF012345"),
            "kernel": lambda d: d.update(kernel_release="6.99.0"),
            "extra key": lambda d: d.update(extra=1),
            "missing key": lambda d: d.pop("runtime_raw"),
            "nested extra key": lambda d: d["runtime_raw"].update(mode=1),
            "nested missing": lambda d: d["early_cpio_gz"].pop("size"),
            "size bool": lambda d: d["runtime_raw"].update(size=True),
            "size float": lambda d: d["runtime_raw"].update(size=8192.0),
            "size zero": lambda d: d["runtime_raw"].update(size=0),
            "size negative": lambda d: d["runtime_raw"].update(size=-1),
            "size wrong": lambda d: d["runtime_raw"].update(size=8193),
            "sha wrong": lambda d: d["runtime_raw"].update(sha256="0" * 64),
            "sha upper": lambda d: d["runtime_raw"].update(
                sha256=d["runtime_raw"]["sha256"].upper()
            ),
            "sha short": lambda d: d["runtime_raw"].update(sha256="ab"),
            "early sha wrong": lambda d: d["early_cpio_gz"].update(sha256="0" * 64),
            "source sha wrong": lambda d: d["source_and_notices_tar_gz"].update(
                sha256="0" * 64
            ),
            "not object": lambda d: d.update(runtime_raw="runtime.raw"),
        }
        for label, change in mutations.items():
            with self.subTest(label):
                self.manifest_path.write_text(original)
                self.mutate(change)
                with self.assertRaises(ValueError):
                    self.verify()

    def test_unsafe_filenames_rejected(self):
        self.publish()
        original = self.manifest_path.read_text()
        for field in ARTIFACTS:
            for name in (
                "../runtime.raw",
                "sub/runtime.raw",
                "/runtime.raw",
                "..",
                ".",
                "",
                "a\\b.raw",
                ".hidden.raw",
                "ru\x00ntime.raw",
                "x" * 200 + ".raw",
                "a..b.raw",
            ):
                with self.subTest(field=field, name=name):
                    self.manifest_path.write_text(original)
                    self.mutate(lambda d, f=field, n=name: d[f].update(filename=n))
                    with self.assertRaises(ValueError):
                        self.verify()

    def test_wrong_suffix_and_duplicate_filenames_rejected(self):
        self.publish()
        original = self.manifest_path.read_text()
        cases = {
            "early suffix": lambda d: d["early_cpio_gz"].update(filename="early.raw"),
            "runtime suffix": lambda d: d["runtime_raw"].update(filename="runtime.img"),
            "source suffix": lambda d: d["source_and_notices_tar_gz"].update(
                filename="source.zip"
            ),
            "source is early": lambda d: d["source_and_notices_tar_gz"].update(
                d["early_cpio_gz"]
            ),
        }
        for label, change in cases.items():
            with self.subTest(label):
                self.manifest_path.write_text(original)
                self.mutate(change)
                with self.assertRaises(ValueError):
                    self.verify()

    def test_duplicate_json_keys_rejected(self):
        manifest = self.publish()
        text = self.manifest_path.read_text()
        duplicated = text.replace(
            '"feature": "nvidia"', '"feature": "nvidia", "feature": "nvidia"'
        )
        self.assertNotEqual(text, duplicated)
        self.manifest_path.write_text(duplicated)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.verify()
        nested = json.dumps(manifest).replace(
            '"filename": "runtime.raw"',
            '"filename": "runtime.raw", "filename": "runtime.raw"',
        )
        self.manifest_path.write_text(nested)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.verify()

    def test_malformed_json_forms_rejected(self):
        self.publish()
        valid = self.manifest_path.read_text()
        for label, text in (
            ("empty", ""),
            ("array", "[]"),
            ("null", "null"),
            ("nan", '{"schema_version": NaN}'),
            ("truncated", '{"schema_version": 1'),
            ("trailing", valid + "{}"),
        ):
            with self.subTest(label):
                self.manifest_path.write_text(text)
                with self.assertRaises(ValueError):
                    self.verify()

    def test_invalid_utf8_and_oversized_manifest_rejected(self):
        self.publish()
        self.manifest_path.write_bytes(b"\xff\xfe{}")
        with self.assertRaises(ValueError):
            self.verify()
        self.manifest_path.write_bytes(b" " * (pair.MANIFEST_LIMIT + 1))
        with self.assertRaises(ValueError):
            self.verify()

    def test_missing_or_symlinked_manifest_rejected(self):
        self.publish()
        copy = self.root / "real.json"
        copy.write_bytes(self.manifest_path.read_bytes())
        self.manifest_path.unlink()
        with self.assertRaises(ValueError):
            self.verify()
        self.manifest_path.symlink_to(copy)
        with self.assertRaises(ValueError):
            self.verify()

    def test_symlinked_bundle_directory_rejected(self):
        self.publish()
        link = self.root / "link"
        link.symlink_to(self.bundle)
        with self.assertRaises(ValueError):
            pair.verify_pair_bundle(self.manifest_path, link)
        (self.manifest_path).unlink()
        with self.assertRaises(ValueError):
            pair.build_pair_manifest(link, version=VERSION, kernel_release=KERNEL)

    def test_unexpected_extra_file_rejected(self):
        self.publish()
        (self.bundle / "leftover").write_bytes(b"x")
        with self.assertRaisesRegex(ValueError, "unexpected"):
            self.verify()

    def test_missing_early_archive_rejected(self):
        self.publish()
        (self.bundle / "early.cpio.gz").unlink()
        with self.assertRaises(ValueError):
            self.verify()

    def test_tampered_early_archive_rejected(self):
        self.publish()
        data = bytearray((self.bundle / "early.cpio.gz").read_bytes())
        data[len(data) // 2] ^= 1
        (self.bundle / "early.cpio.gz").write_bytes(bytes(data))
        with self.assertRaises(ValueError):
            self.verify()

    def test_stale_manifest_blocks_build(self):
        self.publish()
        with self.assertRaisesRegex(ValueError, "unexpected"):
            self.build()


class SigtermTest(PairTestCase):
    def interrupt_write(self, fsync_call):
        manifest = self.build()
        script = (
            "import json, os, signal, sys\n"
            f"sys.path.insert(0, {str(WORKFLOW)!r})\n"
            "import nvidia_pair_manifest as m\n"
            "original = os.fsync\n"
            "calls = 0\n"
            "def interrupt(fd):\n"
            "    global calls\n"
            "    calls += 1\n"
            f"    if calls == {fsync_call}:\n"
            "        os.kill(os.getpid(), signal.SIGTERM)\n"
            "    return original(fd)\n"
            "os.fsync = interrupt\n"
            f"m.write_pair_manifest(json.loads({json.dumps(manifest)!r}), "
            f"{str(self.manifest_path)!r})\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            env=os.environ | {"PYTHONDONTWRITEBYTECODE": "1"},
            check=False,
        )
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"interrupted", result.stderr)

    def test_sigterm_before_publication_leaves_no_temp_or_output(self):
        self.interrupt_write(1)
        self.assertEqual(self.listing(), ["early.cpio.gz", "runtime.raw", SOURCE])

    def test_sigterm_after_publication_leaves_only_a_complete_manifest(self):
        self.interrupt_write(2)
        self.assertEqual(
            self.listing(), ["early.cpio.gz", "pair.json", "runtime.raw", SOURCE]
        )
        self.assertEqual(self.verify(), self.build_expected())

    def build_expected(self):
        return json.loads(self.manifest_path.read_text())


if __name__ == "__main__":
    unittest.main()
