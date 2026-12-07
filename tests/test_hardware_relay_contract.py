import copy
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "hardware_relay_contract",
    ROOT / ".github/scripts/workflow/hardware_relay_contract.py",
)
relay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relay)

FILES = (
    "nvidia.ko",
    "nvidia-drm.ko",
    "nvidia-modeset.ko",
    "nvidia-uvm.ko",
    "nvidia-runtime-620.70.06.tar.gz",
    "nvidia-firmware-ga10x-620.70.06.tar.gz",
    "source-and-notices.tar.gz",
)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def target():
    return {
        "version": "45.20261117.1",
        "manifest": "sha256:" + "a" * 64,
        "architecture": "x86_64",
        "kernel": "7.3.4-300.fc45.x86_64",
        "kernel_devel_sha256": "b" * 64,
    }


def producer():
    return {
        "repository": "luminusOS/hardware-support",
        "commit": "c" * 40,
        "workflow": ".github/workflows/producer.yml",
        "run_id": 456,
        "attempt": 2,
    }


def manifest():
    return {
        "schema": 1,
        "producer": producer(),
        "target": target(),
        "files": {name: {"size": 1, "sha256": "d" * 64} for name in FILES},
    }


def manifest_bytes(value=None):
    return encoded(manifest() if value is None else value) + b"\n"


def record():
    return {
        "schema": 1,
        "target_sha256": hashlib.sha256(encoded(target())).hexdigest(),
        "repository_id": 123,
        "producer": producer(),
        "archive_size": 10240,
        "archive_sha256": "e" * 64,
        "manifest_sha256": hashlib.sha256(manifest_bytes()).hexdigest(),
    }


class HardwareRelayContractTests(unittest.TestCase):
    def test_large_runtime_member_limit(self):
        shape = relay.validate_untrusted_target(encoded(target()))
        for size, valid in (
            (270_120_960, True),
            (384 << 20, True),
            ((384 << 20) + 1, False),
        ):
            data = manifest()
            data["files"]["nvidia-runtime-620.70.06.tar.gz"]["size"] = size
            raw = manifest_bytes(data)
            rec = record()
            rec["manifest_sha256"] = hashlib.sha256(raw).hexdigest()
            record_shape = relay.validate_untrusted_record(encoded(rec), shape)
            if valid:
                relay.validate_untrusted_manifest(raw, shape, record_shape)
            else:
                with self.assertRaises(ValueError):
                    relay.validate_untrusted_manifest(raw, shape, record_shape)

    def test_workstation_hex_version_and_near_misses(self):
        for version in ("45.012345abcdef", "45.20261117.1"):
            data = target()
            data["version"] = version
            with self.subTest(version=version):
                relay.validate_untrusted_target(encoded(data))

        for version in (
            "45.012345abcde",
            "45.012345abcdef0",
            "45.012345abcdeF",
            "45.012345abcdeg",
            "46.012345abcdef",
            "45.012345abcdef\n",
        ):
            data = target()
            data["version"] = version
            with self.subTest(version=version), self.assertRaises(ValueError):
                relay.validate_untrusted_target(encoded(data))

    def test_packer_format_and_derived_key(self):
        target_shape = relay.validate_untrusted_target(encoded(target()))
        record_shape = relay.validate_untrusted_record(encoded(record()), target_shape)
        self.assertEqual(record_shape.object_key, "candidates/123/456/2/candidate.tar")
        relay.validate_untrusted_manifest(manifest_bytes(), target_shape, record_shape)

    def test_substituted_target_and_producer_rejected(self):
        target_shape = relay.validate_untrusted_target(encoded(target()))
        other = target()
        other["kernel_devel_sha256"] = "f" * 64
        with self.assertRaises(ValueError):
            relay.validate_untrusted_record(
                encoded(record()), relay.validate_untrusted_target(encoded(other))
            )
        record_shape = relay.validate_untrusted_record(encoded(record()), target_shape)
        for field in ("target", "producer"):
            data = manifest()
            data[field] = copy.deepcopy(data[field])
            data[field]["kernel" if field == "target" else "commit"] = (
                "wrong" if field == "target" else "f" * 40
            )
            altered = record()
            altered["manifest_sha256"] = hashlib.sha256(
                manifest_bytes(data)
            ).hexdigest()
            shape = relay.validate_untrusted_record(encoded(altered), target_shape)
            with self.subTest(field=field), self.assertRaises(ValueError):
                relay.validate_untrusted_manifest(
                    manifest_bytes(data), target_shape, shape
                )
        with self.assertRaises(ValueError):
            relay.validate_untrusted_manifest(
                manifest_bytes(manifest()),
                target_shape,
                record_shape._replace(canonical_json=b"{}"),
            )

    def test_rejects_duplicates_extra_fields_and_noncanonical_target(self):
        bad = (
            encoded(target()).replace(
                b'"architecture":"x86_64"',
                b'"architecture":"x86_64","architecture":"x86_64"',
            ),
            json.dumps(target()).encode(),
            b"\xff",
            b'{"schema":NaN}',
        )
        for raw in bad:
            with self.subTest(raw=raw[:80]), self.assertRaises(ValueError):
                relay.validate_untrusted_target(raw)
        item = target()
        item["kernel_devel_nevra"] = "unexpected"
        with self.assertRaises(ValueError):
            relay.validate_untrusted_target(encoded(item))
        item = record()
        item["object_key"] = "attacker"
        with self.assertRaises(ValueError):
            relay.validate_untrusted_record(
                encoded(item), relay.validate_untrusted_target(encoded(target()))
            )

    def test_rejects_invalid_types_digests_and_archive_bounds(self):
        target_shape = relay.validate_untrusted_target(encoded(target()))
        for path, value in (
            (("schema",), True),
            (("repository_id",), True),
            (("producer", "run_id"), "456"),
            (("producer", "attempt"), 0),
            (("producer", "commit"), "A" * 40),
            (("archive_size",), 0),
            (("archive_size",), 10241),
            (("archive_size",), relay.MAX_ARCHIVE_BYTES + 10240),
            (("archive_sha256",), "A" * 64),
            (("manifest_sha256",), "sha256:" + "d" * 64),
        ):
            data = copy.deepcopy(record())
            obj = data
            for key in path[:-1]:
                obj = obj[key]
            obj[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                relay.validate_untrusted_record(encoded(data), target_shape)
        for key, value in (
            ("architecture", "amd64"),
            ("manifest", "sha256:" + "A" * 64),
            ("kernel_devel_sha256", "b" * 63),
            ("kernel", "../kernel"),
        ):
            data = target()
            data[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                relay.validate_untrusted_target(encoded(data))

    def test_packer_limit_and_manifest_integrity(self):
        target_shape = relay.validate_untrusted_target(encoded(target()))
        data = record()
        data["archive_size"] = relay.MAX_ARCHIVE_BYTES // 10240 * 10240
        shape = relay.validate_untrusted_record(encoded(data), target_shape)
        relay.validate_untrusted_manifest(manifest_bytes(), target_shape, shape)
        with self.assertRaises(ValueError):
            relay.validate_untrusted_manifest(
                manifest_bytes() + b" ", target_shape, shape
            )
        data = manifest()
        data["files"]["nvidia.ko"]["size"] = relay.MAX_FILE_BYTES + 1
        changed = record()
        changed["manifest_sha256"] = hashlib.sha256(manifest_bytes(data)).hexdigest()
        shape = relay.validate_untrusted_record(encoded(changed), target_shape)
        with self.assertRaises(ValueError):
            relay.validate_untrusted_manifest(manifest_bytes(data), target_shape, shape)

    def test_duplicate_manifest_fields_are_rejected_even_with_matching_digest(self):
        target_shape = relay.validate_untrusted_target(encoded(target()))
        raw = manifest_bytes().replace(b'"schema":1', b'"schema":1,"schema":1')
        data = record()
        data["manifest_sha256"] = hashlib.sha256(raw).hexdigest()
        shape = relay.validate_untrusted_record(encoded(data), target_shape)
        with self.assertRaises(ValueError):
            relay.validate_untrusted_manifest(raw, target_shape, shape)

    def test_untrusted_input_bounds(self):
        for raw in (b" " * (relay.MAX_DOCUMENT_BYTES + 1), "{}", bytearray(b"{}")):
            with self.subTest(kind=type(raw)), self.assertRaises(ValueError):
                relay.validate_untrusted_target(raw)
