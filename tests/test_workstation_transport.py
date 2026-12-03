import hashlib
import importlib.util
import io
import json
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from test_release_pipeline import core_oci_sample

MODULE = (
    Path(__file__).resolve().parents[1]
    / ".github/scripts/workflow/workstation_transport.py"
)
spec = importlib.util.spec_from_file_location("workstation_transport", MODULE)
transport = importlib.util.module_from_spec(spec)
spec.loader.exec_module(transport)


class MemoryR2:
    def __init__(self):
        self.objects = {}

    def upload(self, key, source, facts):
        if key in self.objects:
            raise ValueError("object already exists")
        self.objects[key] = source.read()

    def stream(self, key, limit, deadline):
        yield self.objects[key]


class WorkstationTransportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.parent = Path(self.tmp.name)
        self.layout = self.parent / "source"
        self.layout.mkdir(mode=0o700)
        files, self.digest = core_oci_sample()
        index = json.loads(files["index.json"])
        index["manifests"][0]["annotations"]["org.opencontainers.image.ref.name"] = (
            "workstation"
        )
        files["index.json"] = json.dumps(index).encode()
        for name, data in files.items():
            path = self.layout / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        self.identity = {
            "repository_id": "1118572971",
            "run_id": "12",
            "run_attempt": "1",
            "workflow_sha": "a" * 40,
        }
        self.store = MemoryR2()

    def test_workstation_facts_accept_three_gib_and_reject_above_cap(self):
        facts = {
            "object_key": transport.object_key(self.identity),
            "archive_sha256": "a" * 64,
            "archive_size": str(3 * 1024**3),
            "manifest_digest": self.digest,
        }
        transport.validate_facts(self.identity, facts)
        facts["archive_size"] = str(3_758_096_384 + 1)
        with self.assertRaises(ValueError):
            transport.validate_facts(self.identity, facts)
        self.assertEqual(transport.core.MAX_ZIP, 2 * 1024**3)

    def test_pack_budget_failure_reports_only_aggregates(self):
        members = ({"private": b"x"}, {"secret": ({"size": 3_758_096_384}, set())})
        with (
            mock.patch.object(transport.oci, "verify_diff_ids"),
            mock.patch.object(transport, "verified_members", return_value=members),
            self.assertRaisesRegex(
                ValueError,
                r"^export budget exceeded: members=2/\d+ payload_bytes=3758096385/3757047808$",
            ),
        ):
            transport.pack(
                self.identity, self.layout, self.parent / "pack", self.digest
            )

    def test_pack_fails_before_writing_when_disk_space_is_insufficient(self):
        usage = mock.Mock(f_bavail=1, f_frsize=1)
        with (
            mock.patch.object(transport.os, "statvfs", return_value=usage),
            self.assertRaisesRegex(
                ValueError,
                r"^insufficient free disk space: required_bytes=\d+ available_bytes=1$",
            ),
        ):
            transport.pack(
                self.identity, self.layout, self.parent / "pack", self.digest
            )
        self.assertFalse((self.parent / "pack/workstation-oci.zip").exists())

    def test_pack_accepts_three_gib_payload_before_writing(self):
        members = ({}, {"blob": ({"size": 3 * 1024**3}, set())})
        usage = mock.Mock(f_bavail=8 * 1024**3, f_frsize=1)
        with (
            mock.patch.object(transport.oci, "verify_diff_ids"),
            mock.patch.object(transport, "verified_members", return_value=members),
            mock.patch.object(transport.os, "statvfs", return_value=usage),
            mock.patch.object(
                transport.oci, "new_oci_file", side_effect=RuntimeError("write")
            ),
            self.assertRaisesRegex(RuntimeError, "^write$"),
        ):
            transport.pack(
                self.identity, self.layout, self.parent / "pack", self.digest
            )

    def test_preflight_accepts_workstation_cap_with_matching_expansion(self):
        entry = zipfile.ZipInfo("blob")
        entry.file_size = 3_758_096_384
        archive = mock.Mock()
        archive.infolist.return_value = [entry]
        with mock.patch.object(transport.core, "require_space"):
            result = transport.core.zip_preflight(archive, 3_758_096_384, 0)
        self.assertEqual(result["expanded_bytes"], 3_758_096_384)

    def test_pack_upload_readback_same_bytes_and_checked_layout(self):
        facts = transport.pack(
            self.identity, self.layout, self.parent / "pack", self.digest
        )
        raw = (self.parent / "pack/workstation-oci.zip").read_bytes()
        self.assertEqual(facts["archive_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(
            facts["object_key"],
            "workstation-candidates/1118572971/12/1/"
            + "a" * 40
            + "/workstation-oci.zip",
        )
        transport.upload(
            self.identity, facts, self.parent / "pack", transport=self.store
        )
        transport.download(
            self.identity, facts, self.parent / "readback", transport=self.store
        )
        self.assertEqual(
            (self.parent / "readback/workstation-oci.zip").read_bytes(), raw
        )

    def test_wrong_manifest_and_noncanonical_identity_are_rejected(self):
        with self.assertRaises(ValueError):
            transport.pack(
                self.identity, self.layout, self.parent / "bad", "sha256:" + "0" * 64
            )
        for name, value in (
            ("repository_id", "1118572972"),
            ("run_id", "01"),
            ("run_attempt", "0"),
            ("workflow_sha", "A" * 40),
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                transport.object_key(dict(self.identity, **{name: value}))

    def test_mutated_upload_and_corrupt_readback_are_rejected(self):
        facts = transport.pack(
            self.identity, self.layout, self.parent / "pack", self.digest
        )
        archive = self.parent / "pack/workstation-oci.zip"
        original = archive.read_bytes()
        archive.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        with self.assertRaises(ValueError):
            transport.upload(
                self.identity, facts, self.parent / "pack", transport=self.store
            )
        archive.write_bytes(original)
        transport.upload(
            self.identity, facts, self.parent / "pack", transport=self.store
        )
        self.store.objects[facts["object_key"]] = original[:-1] + bytes(
            [original[-1] ^ 1]
        )
        with self.assertRaises(ValueError):
            transport.download(
                self.identity, facts, self.parent / "readback", transport=self.store
            )

    def test_r2_key_boundary_does_not_accept_core_or_noncanonical_key(self):
        r2 = transport.WorkstationR2Transport()
        with mock.patch.dict(
            "os.environ",
            {"R2_ACCESS_KEY_ID": "x" * 20, "R2_SECRET_ACCESS_KEY": "y" * 20},
        ):
            for key in (
                "core-candidates/1118572971/12/1/" + "a" * 40 + "/core-oci.zip",
                "workstation-candidates/1118572971/012/1/"
                + "a" * 40
                + "/workstation-oci.zip",
            ):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    next(r2.request("GET", key, hashlib.sha256(b"").hexdigest()))

    def test_r2_reuses_signed_fixed_endpoint_conditional_write_and_read(self):
        facts = transport.pack(
            self.identity, self.layout, self.parent / "pack", self.digest
        )
        raw = (self.parent / "pack/workstation-oci.zip").read_bytes()
        connection = mock.Mock()
        response = connection.getresponse.return_value
        response.status = 200
        response.getheader.return_value = str(len(raw))
        response.read.side_effect = [raw, b""]
        with (
            mock.patch.dict(
                "os.environ",
                {"R2_ACCESS_KEY_ID": "a" * 32, "R2_SECRET_ACCESS_KEY": "b" * 64},
            ),
            mock.patch.object(
                transport.core.http.client, "HTTPSConnection", return_value=connection
            ) as connect,
        ):
            r2 = transport.WorkstationR2Transport()
            r2.upload(facts["object_key"], io.BytesIO(raw), facts)
            connection.putheader.assert_any_call("if-none-match", "*")
            self.assertEqual(
                b"".join(
                    r2.stream(facts["object_key"], len(raw), time.monotonic() + 3)
                ),
                raw,
            )
            connect.assert_called_with(transport.core.R2_HOST, timeout=30)
            connection.putrequest.assert_called_with(
                "GET",
                "/" + transport.core.R2_BUCKET + "/" + facts["object_key"],
                skip_host=True,
                skip_accept_encoding=True,
            )

    def test_pack_rejects_output_inside_layout(self):
        with self.assertRaises(ValueError):
            transport.pack(
                self.identity, self.layout, self.layout / "output", self.digest
            )
        self.assertFalse((self.layout / "output").exists())

    def test_correct_hash_does_not_make_invalid_zip_a_valid_layout(self):
        facts = transport.pack(
            self.identity, self.layout, self.parent / "pack", self.digest
        )
        raw = b"not an OCI archive"
        facts.update(
            archive_size=str(len(raw)), archive_sha256=hashlib.sha256(raw).hexdigest()
        )
        self.store.objects[facts["object_key"]] = raw
        with self.assertRaises(zipfile.BadZipFile):
            transport.download(
                self.identity, facts, self.parent / "readback", transport=self.store
            )

    def test_pack_excludes_unreferenced_files(self):
        extras = (
            "private.txt",
            "blobs/sha256/" + "f" * 64,
            "blobs/sha256/nested/private",
            "nested/private",
        )
        for name in extras:
            path = self.layout / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("private")
        transport.pack(self.identity, self.layout, self.parent / "pack", self.digest)
        with zipfile.ZipFile(self.parent / "pack/workstation-oci.zip") as archive:
            for name in extras:
                self.assertNotIn(name, archive.namelist())

    def test_pack_excludes_unreferenced_symlinks(self):
        (self.layout / "private-link").symlink_to(self.parent / "private")
        transport.pack(self.identity, self.layout, self.parent / "pack", self.digest)
        with zipfile.ZipFile(self.parent / "pack/workstation-oci.zip") as archive:
            self.assertNotIn("private-link", archive.namelist())

    def test_pack_rejects_symlink_in_referenced_blob(self):
        index = json.loads((self.layout / "index.json").read_bytes())
        digest = index["manifests"][0]["digest"].split(":")[1]
        blob = self.layout / "blobs" / "sha256" / digest
        target = self.parent / "manifest"
        target.write_bytes(blob.read_bytes())
        blob.unlink()
        blob.symlink_to(target)
        with self.assertRaises(OSError):
            transport.pack(
                self.identity, self.layout, self.parent / "pack", self.digest
            )

    def test_pack_detects_blob_changed_after_validation_before_copy(self):
        original_blob = transport.oci.blob
        original_members = transport.verified_members
        changed = False
        ready = False

        def capture_members(*args):
            nonlocal ready
            result = original_members(*args)
            ready = True
            return result

        def replace_before_copy(root, descriptor, media_types, *args, **kwargs):
            nonlocal changed
            if ready and kwargs.get("sink") is not None and not changed:
                path = self.layout / "blobs" / "sha256" / descriptor["digest"][7:]
                original = path.read_bytes()
                path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
                changed = True
            return original_blob(root, descriptor, media_types, *args, **kwargs)

        with (
            mock.patch.object(transport.oci, "blob", side_effect=replace_before_copy),
            mock.patch.object(
                transport, "verified_members", side_effect=capture_members
            ),
            self.assertRaises(ValueError),
        ):
            transport.pack(
                self.identity, self.layout, self.parent / "pack", self.digest
            )
        self.assertTrue(changed)

    def test_pack_freezes_index_before_blob_copy(self):
        original_blob = transport.oci.blob
        original_members = transport.verified_members
        index_path = self.layout / "index.json"
        original_index = index_path.read_bytes()
        changed = False
        ready = False

        def capture_members(*args):
            nonlocal ready
            result = original_members(*args)
            ready = True
            return result

        def replace_index(root, descriptor, media_types, *args, **kwargs):
            nonlocal changed
            if ready and kwargs.get("sink") is not None and not changed:
                index_path.write_bytes(b'{"not":"an index"}')
                changed = True
            return original_blob(root, descriptor, media_types, *args, **kwargs)

        with (
            mock.patch.object(transport.oci, "blob", side_effect=replace_index),
            mock.patch.object(
                transport, "verified_members", side_effect=capture_members
            ),
        ):
            transport.pack(
                self.identity, self.layout, self.parent / "pack", self.digest
            )
        self.assertTrue(changed)
        with zipfile.ZipFile(self.parent / "pack/workstation-oci.zip") as archive:
            self.assertEqual(archive.read("index.json"), original_index)

    def test_readback_rejects_unreferenced_zip_members(self):
        facts = transport.pack(
            self.identity, self.layout, self.parent / "pack", self.digest
        )
        archive = self.parent / "pack/workstation-oci.zip"
        with zipfile.ZipFile(archive, "a") as target:
            target.writestr("private.txt", "private")
        raw = archive.read_bytes()
        facts.update(
            archive_size=str(len(raw)), archive_sha256=hashlib.sha256(raw).hexdigest()
        )
        self.store.objects[facts["object_key"]] = raw
        with self.assertRaises(ValueError):
            transport.download(
                self.identity, facts, self.parent / "readback", transport=self.store
            )
