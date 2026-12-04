import assert from "node:assert/strict";
import { test } from "node:test";

import { parseConfig } from "../src/config.js";
import { parseMultipartInit } from "../src/multipart.js";
import { createHarness } from "./support.mjs";

const MIB = 1024 * 1024;

test("multipart part limit defaults to 50 MiB and accepts values through 95 MiB", () => {
  const h = createHarness();
  assert.equal(parseConfig(h.env).maxPartBytes, 50 * MIB);
  assert.equal(parseConfig({ ...h.env, MAX_PART_BYTES: String(95 * MIB) }).maxPartBytes, 95 * MIB);
});

test("multipart init validates exact members, sizes and SHA-256", () => {
  const options = { maxArchiveBytes: 512 * MIB, maxPartBytes: 50 * MIB };
  const valid = { archive_sha256: "a".repeat(64), total_bytes: 10 * MIB + 10240, part_size: 5 * MIB };
  assert.deepEqual(parseMultipartInit(JSON.stringify(valid), options), {
    archiveSha256: valid.archive_sha256,
    totalBytes: valid.total_bytes,
    partSize: valid.part_size,
    partCount: 3,
  });
  for (const input of [
    { ...valid, extra: true },
    { ...valid, archive_sha256: "A".repeat(64) },
    { ...valid, total_bytes: 0 },
    { ...valid, total_bytes: 512 * MIB + 1 },
    { ...valid, total_bytes: 1.1 },
    { ...valid, total_bytes: 10239 },
    { ...valid, total_bytes: 10241 },
    { ...valid, total_bytes: 12 * MIB + 1 },
    { ...valid, part_size: 5 * MIB - 1 },
    { ...valid, part_size: 50 * MIB + 1 },
  ]) {
    assert.throws(() => parseMultipartInit(JSON.stringify(input), options), { code: "invalid_multipart_init" });
  }
  for (const size of [10240, 5 * MIB, 10 * MIB + 10240]) {
    assert.equal(parseMultipartInit(JSON.stringify({ ...valid, total_bytes: size }), options).totalBytes, size);
  }
  assert.throws(
    () => parseMultipartInit('{"archive_sha256":"a","archive_sha256":"b"}', options),
    { code: "invalid_multipart_init" },
  );
});

test("multipart part limit rejects unsafe or malformed values", () => {
  const h = createHarness();
  for (const value of ["0", String(5 * MIB - 1), String(95 * MIB + 1), "5e6", "-1"]) {
    assert.throws(() => parseConfig({ ...h.env, MAX_PART_BYTES: value }), { code: "misconfigured" });
  }
});
