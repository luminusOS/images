import hashlib
import io
import json
import os
import signal
import sys
import tarfile
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".github/scripts/workflow"))

import hardware_relay_archive as admission
import hardware_relay_contract as contract


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value, newline=False):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode() + (
        b"\n" if newline else b""
    )


class ShortReader:
    def __init__(self, raw):
        self.raw = io.BytesIO(raw)

    def read(self, size):
        return self.raw.read(min(size, 7))


class ArchiveTests(unittest.TestCase):
    @contextmanager
    def source_path(self, raw):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input"
            path.write_bytes(raw)
            yield path

    def setUp(self):
        self.target = {
            "version": "1.20260101.1",
            "manifest": "sha256:" + "a" * 64,
            "architecture": "x86_64",
            "kernel": "6.1-test",
            "kernel_devel_sha256": "b" * 64,
        }
        self.producer = {
            "repository": "owner/repo",
            "commit": "c" * 40,
            "workflow": ".github/workflows/test.yml",
            "run_id": 12,
            "attempt": 1,
        }
        self.files = {name: (name.encode() * 10) for name in contract.FILES}
        self.manifest = canonical(
            {
                "schema": 1,
                "target": self.target,
                "producer": self.producer,
                "files": {
                    name: {"size": len(data), "sha256": digest(data)}
                    for name, data in self.files.items()
                },
            },
            newline=True,
        )
        self.target_shape = contract.validate_untrusted_target(canonical(self.target))

    def archive(self, entries=None):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w|", format=tarfile.USTAR_FORMAT) as tar:
            for name, data, kind in entries or [
                ("candidate.json", self.manifest, tarfile.REGTYPE),
                *((name, data, tarfile.REGTYPE) for name, data in self.files.items()),
            ]:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o600
                info.uid = info.gid = info.mtime = 0
                info.uname = info.gname = ""
                info.type = kind
                tar.addfile(info, io.BytesIO(data))
        return out.getvalue()

    def record(self, raw, manifest=None, **overrides):
        value = {
            "schema": 1,
            "target_sha256": self.target_shape.sha256,
            "repository_id": 7,
            "producer": self.producer,
            "archive_size": len(raw),
            "archive_sha256": digest(raw),
            "manifest_sha256": digest(self.manifest if manifest is None else manifest),
        }
        value.update(overrides)
        return contract.validate_untrusted_record(canonical(value), self.target_shape)

    def validate(self, raw, *, record=None, reader=io.BytesIO):
        return admission.validate_archive(
            reader(raw), self.target_shape, record or self.record(raw)
        )

    def test_private_spool_preserves_validated_bytes(self):
        raw = self.archive()
        with (
            self.source_path(raw) as path,
            admission.private_archive(
                path, self.target_shape, self.record(raw), max_size=len(raw)
            ) as spool,
        ):
            self.assertEqual(spool.sha256, digest(raw))
            self.assertEqual(spool.stream.read(), raw)

    def test_private_spool_never_creates_disk_files(self):
        raw = self.archive()
        with self.source_path(raw) as path:
            original_open = os.open

            def no_named_creation(path, flags, *args, **kwargs):
                if flags & os.O_CREAT:
                    self.fail("named file created during spool")
                return original_open(path, flags, *args, **kwargs)

            with (
                patch.object(
                    tempfile,
                    "TemporaryDirectory",
                    side_effect=AssertionError("disk spool"),
                ),
                patch.object(
                    os, "mkdir", side_effect=AssertionError("spool directory")
                ),
                patch.object(os, "open", side_effect=no_named_creation),
                admission.private_archive(
                    path, self.target_shape, self.record(raw), max_size=len(raw)
                ) as spool,
            ):
                self.assertEqual(spool.stream.read(), raw)

    def test_private_spool_rejects_symlink_and_nonregular_source(self):
        raw = self.archive()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input"
            path.write_bytes(raw)
            link = Path(directory) / "link"
            link.symlink_to(path)
            for invalid in (link, Path(directory)):
                with (
                    self.subTest(invalid=invalid),
                    self.assertRaises((ValueError, OSError)),
                    admission.private_archive(
                        invalid, self.target_shape, self.record(raw), max_size=len(raw)
                    ),
                ):
                    self.fail("non-regular source accepted")

    def test_private_spool_rejects_unverified_seals(self):
        raw = self.archive()
        import fcntl

        original = fcntl.fcntl

        def missing_seals(fd, operation, *args):
            if operation == 1034:
                return 0
            return original(fd, operation, *args)

        with (
            self.source_path(raw) as path,
            patch.object(fcntl, "fcntl", side_effect=missing_seals),
            self.assertRaises(ValueError),
            admission.private_archive(
                path, self.target_shape, self.record(raw), max_size=len(raw)
            ),
        ):
            self.fail("kernel did not report required seals")

    def test_private_spool_rejects_size_over_limit(self):
        raw = self.archive()
        with (
            self.source_path(raw) as path,
            self.assertRaises(ValueError),
            admission.private_archive(
                path,
                self.target_shape,
                self.record(raw),
                max_size=len(raw) - 1,
            ),
        ):
            self.fail("archive exceeds maximum size")

    def test_private_spool_survives_input_path_replacement(self):
        raw = self.archive()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "archive"
            replacement = Path(directory) / "replacement"
            path.write_bytes(raw)
            replacement.write_bytes(b"attacker")
            original = os.read

            def replace_during_copy(fd, size):
                data = original(fd, size)
                if replacement.exists():
                    os.replace(replacement, path)
                return data

            with (
                patch.object(os, "read", side_effect=replace_during_copy),
                admission.private_archive(
                    path,
                    self.target_shape,
                    self.record(raw),
                    max_size=len(raw),
                ) as spool,
            ):
                self.assertEqual(spool.stream.read(), raw)
                with self.assertRaises(OSError):
                    spool.stream.write(b"modified")

    def test_private_spool_cleans_up_on_error(self):
        raw = self.archive()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input"
            path.write_bytes(raw[:-1])
            old = tempfile.tempdir
            tempfile.tempdir = directory
            try:
                with (
                    self.assertRaises(ValueError),
                    admission.private_archive(
                        path,
                        self.target_shape,
                        self.record(raw),
                        max_size=len(raw),
                    ),
                ):
                    self.fail("truncated stream")
                self.assertEqual(os.listdir(directory), ["input"])
            finally:
                tempfile.tempdir = old

    def test_private_spool_cleans_up_on_sigterm_during_validation(self):
        raw = self.archive()
        record = self.record(raw)
        for stage in ("copy", "validate"):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "input"
                path.write_bytes(raw)
                ready, writer = os.pipe()
                pid = os.fork()
                if pid == 0:
                    os.close(ready)
                    tempfile.tempdir = directory

                    def wait_in_stage(*args, writer=writer, **kwargs):
                        os.write(writer, b"1")
                        signal.pause()

                    target, name = (
                        (os, "read")
                        if stage == "copy"
                        else (admission, "validate_archive")
                    )
                    with (
                        patch.object(target, name, side_effect=wait_in_stage),
                        admission.private_archive(
                            path, self.target_shape, record, max_size=len(raw)
                        ),
                    ):
                        pass
                    os._exit(0)
                os.close(writer)
                try:
                    self.assertEqual(os.read(ready, 1), b"1")
                    os.kill(pid, signal.SIGTERM)
                    os.waitpid(pid, 0)
                    self.assertEqual(os.listdir(directory), ["input"])
                finally:
                    os.close(ready)

    def test_valid_stream_and_short_reads(self):
        raw = self.archive()
        self.assertIsNone(self.validate(raw))
        self.assertIsNone(self.validate(raw, reader=ShortReader))

    def test_record_archive_size_digest_and_eof(self):
        raw = self.archive()
        for record in (
            self.record(raw, archive_sha256="0" * 64),
            self.record(raw, archive_size=len(raw) + 10240),
        ):
            with self.subTest(record=record), self.assertRaises(ValueError):
                self.validate(raw, record=record)
        with self.assertRaises(ValueError):
            self.validate(raw + b"x", record=self.record(raw))
        with self.assertRaises(ValueError):
            self.validate(raw[:-1], record=self.record(raw))

    def test_rejects_impossible_size_before_reading_payload_headers(self):
        raw = self.archive()
        record = self.record(raw, archive_size=len(raw) + 10240)
        boundary = 512 + ((len(self.manifest) + 511) // 512) * 512

        class ManifestOnlyReader:
            def __init__(self, data):
                self.source = io.BytesIO(data)

            def read(self, size):
                if self.source.tell() + size > boundary:
                    raise AssertionError(
                        "read past manifest before checking archive size"
                    )
                return self.source.read(size)

        with self.assertRaises(ValueError):
            self.validate(raw, record=record, reader=ManifestOnlyReader)

    def test_manifest_digest_target_and_file_claims(self):
        raw = self.archive()
        with self.assertRaises(ValueError):
            self.validate(raw, record=self.record(raw, manifest=b"other"))
        altered = dict(self.files)
        altered[contract.FILES[0]] += b"x"
        entries = [("candidate.json", self.manifest, tarfile.REGTYPE)]
        entries += [(name, data, tarfile.REGTYPE) for name, data in altered.items()]
        with self.assertRaises(ValueError):
            self.validate(self.archive(entries))
        altered[contract.FILES[0]] = b"x" * len(self.files[contract.FILES[0]])
        entries = [("candidate.json", self.manifest, tarfile.REGTYPE)]
        entries += [(name, data, tarfile.REGTYPE) for name, data in altered.items()]
        with self.assertRaises(ValueError):
            self.validate(self.archive(entries))

    def test_missing_duplicate_extra_reordered_and_unsafe_members(self):
        entries = [("candidate.json", self.manifest, tarfile.REGTYPE)]
        entries += [(name, data, tarfile.REGTYPE) for name, data in self.files.items()]
        variants = [
            entries[:-1],
            entries + [entries[-1]],
            entries + [("extra", b"x", tarfile.REGTYPE)],
            entries[:1] + entries[2:3] + entries[1:2] + entries[3:],
            entries[:1]
            + [("../" + entries[1][0], entries[1][1], tarfile.REGTYPE)]
            + entries[2:],
            entries[:1]
            + [("/" + entries[1][0], entries[1][1], tarfile.REGTYPE)]
            + entries[2:],
            entries[:1]
            + [(entries[1][0], entries[1][1], tarfile.SYMTYPE)]
            + entries[2:],
            entries[:1]
            + [(entries[1][0], entries[1][1], tarfile.LNKTYPE)]
            + entries[2:],
            entries[:1]
            + [(entries[1][0], entries[1][1], tarfile.DIRTYPE)]
            + entries[2:],
            entries[:1]
            + [(entries[1][0], entries[1][1], tarfile.XHDTYPE)]
            + entries[2:],
        ]
        for variant in variants:
            with self.subTest(variant=variant[1][0]), self.assertRaises(ValueError):
                self.validate(self.archive(variant))

    def test_rejects_header_padding_trailer_and_truncation_even_with_matching_hash(
        self,
    ):
        raw = self.archive()
        manifest_end = 512 + ((len(self.manifest) + 511) // 512) * 512
        for index in (
            0,
            257,
            512 + len(self.manifest),
            manifest_end + 148,
            len(raw) - 1,
        ):
            with self.subTest(index=index):
                bad = bytearray(raw)
                bad[index] ^= 1
                with self.assertRaises(ValueError):
                    self.validate(bytes(bad))
        with self.assertRaises(ValueError):
            self.validate(raw[:-10240], record=self.record(raw))
        with self.assertRaises(ValueError):
            self.validate(raw + b"\0" * 10240)

    def test_truncation_uses_original_record(self):
        raw = self.archive()
        record = self.record(raw)
        manifest_end = 512 + ((len(self.manifest) + 511) // 512) * 512
        for cutoff in (1, 511, 512, manifest_end, manifest_end + 513, len(raw) - 512):
            with self.subTest(cutoff=cutoff), self.assertRaises(ValueError):
                self.validate(raw[:cutoff], record=record)

    def test_invalid_manifest_is_not_rescued_by_matching_record(self):
        entries = [(name, data, tarfile.REGTYPE) for name, data in self.files.items()]
        documents = [
            b'{"schema":1,"schema":1}\n',
            self.manifest.rstrip(b"\n"),
            self.manifest.replace(b'"schema":1', b'"schema":true'),
            self.manifest.replace(b'"size":', b'"size":0,"other":'),
        ]
        for manifest in documents:
            raw = self.archive(
                [("candidate.json", manifest, tarfile.REGTYPE)] + entries
            )
            with self.subTest(manifest=manifest[:40]), self.assertRaises(ValueError):
                self.validate(raw, record=self.record(raw, manifest=manifest))

    def test_manifest_limit_and_overreading_stream(self):
        raw = self.archive()
        bad = (
            admission._header("candidate.json", contract.MAX_DOCUMENT_BYTES + 1)
            + raw[512:]
        )
        with self.assertRaises(ValueError):
            self.validate(bad)

        class OverReader:
            def read(self, size):
                return b"x" * (size + 1)

        with self.assertRaises(ValueError):
            admission.validate_archive(
                OverReader(), self.target_shape, self.record(raw)
            )

    def test_invalid_file_limits_and_target_are_rejected(self):
        for change in ("zero", "oversized", "target"):
            manifest = json.loads(self.manifest)
            if change == "zero":
                manifest["files"][contract.FILES[0]]["size"] = 0
            elif change == "oversized":
                manifest["files"][contract.FILES[0]]["size"] = (
                    contract.MAX_FILE_BYTES + 1
                )
            else:
                manifest["target"]["kernel"] = "other-kernel"
            raw_manifest = canonical(manifest, newline=True)
            entries = [("candidate.json", raw_manifest, tarfile.REGTYPE)]
            entries += [
                (name, data, tarfile.REGTYPE) for name, data in self.files.items()
            ]
            raw = self.archive(entries)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.validate(raw, record=self.record(raw, manifest=raw_manifest))
        with self.assertRaises(ValueError):
            self.record(self.archive(), archive_size=contract.MAX_ARCHIVE_BYTES + 10240)

    def test_versioned_assembler_packer_fixture_and_corruption(self):
        raw = (ROOT / "tests/fixtures/hardware-relay/candidate.tar").read_bytes()
        self.assertEqual(len(raw), 10240)
        self.assertEqual(
            digest(raw),
            "603646dfe5137536c8612496184ff237ceb2b214d3e66f2d83edfc5fdb09d71c",
        )
        self.assertEqual(
            digest(self.manifest),
            "0cea9f373fa63f0d0e27998225351dad309039af6e07d3979baa37c1896c91df",
        )
        record = self.record(raw)
        self.assertIsNone(self.validate(raw, record=record))
        bad = bytearray(raw)
        offset = 512 + ((len(self.manifest) + 511) // 512) * 512 + 512
        bad[offset] ^= 1
        with self.assertRaises(ValueError):
            self.validate(bytes(bad), record=record)
        with self.assertRaises(ValueError):
            self.validate(bytes(bad), record=self.record(bytes(bad)))


if __name__ == "__main__":
    unittest.main()
